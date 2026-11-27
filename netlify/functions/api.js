import { getStore } from "@netlify/blobs";
import crypto from "crypto";

export const handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return { statusCode: 405, body: JSON.stringify({ error: "Método no permitido" }) };
  }

  try {
    const store = getStore("video-store");
    const body = JSON.parse(event.body || "{}");
    const { action } = body;
    const ADMIN_PASS = process.env.ADMIN_PASSWORD || "admin1234";

    // --- 1. CLIENTES ---
    if (action === "login") {
      const { username, password } = body;
      const user = await store.get(`user:${username}`, { type: "json" });

      if (!user || user.password !== password) {
        return { statusCode: 401, body: JSON.stringify({ error: "Usuario o contraseña incorrectos." }) };
      }

      const now = Date.now();
      if (now > user.expiresAt) {
        await store.delete(`user:${username}`);
        return { statusCode: 403, body: JSON.stringify({ error: "Tu acceso ha caducado." }) };
      }

      if (user.activeToken && now - user.lastPing < 15000) {
        return { statusCode: 409, body: JSON.stringify({ error: "Esta cuenta ya está abierta en otro dispositivo." }) };
      }

      const config = await store.get("config", { type: "json" });
      if (!config || !config.videoUrl) {
        return { statusCode: 404, body: JSON.stringify({ error: "Aún no hay ningún vídeo configurado." }) };
      }

      const token = crypto.randomUUID();
      user.activeToken = token;
      user.lastPing = now;
      await store.setJSON(`user:${username}`, user);

      return {
        statusCode: 200,
        body: JSON.stringify({ token, expiresAt: user.expiresAt, videoUrl: config.videoUrl })
      };
    }

    if (action === "heartbeat") {
      const { username, token } = body;
      const user = await store.get(`user:${username}`, { type: "json" });

      if (!user || Date.now() > user.expiresAt) {
        if (user) await store.delete(`user:${username}`);
        return { statusCode: 403, body: JSON.stringify({ valid: false, reason: "Tu tiempo de acceso ha caducado." }) };
      }

      if (user.activeToken !== token) {
        return { statusCode: 409, body: JSON.stringify({ valid: false, reason: "Se ha iniciado sesión en otro dispositivo." }) };
      }

      user.lastPing = Date.now();
      await store.setJSON(`user:${username}`, user);
      return { statusCode: 200, body: JSON.stringify({ valid: true }) };
    }

    // --- 2. ADMINISTRADOR ---
    if (body.adminPass !== ADMIN_PASS) {
      return { statusCode: 401, body: JSON.stringify({ error: "Contraseña de administrador incorrecta." }) };
    }

    if (action === "admin_get") {
      const config = (await store.get("config", { type: "json" })) || { videoUrl: "" };
      const { blobs } = await store.list({ prefix: "user:" });
      const users = [];

      for (const item of blobs) {
        const u = await store.get(item.key, { type: "json" });
        if (u) users.push({ username: item.key.replace("user:", ""), ...u });
      }

      return { statusCode: 200, body: JSON.stringify({ videoUrl: config.videoUrl, users }) };
    }

    if (action === "admin_set_video") {
      await store.setJSON("config", { videoUrl: body.videoUrl });
      return { statusCode: 200, body: JSON.stringify({ ok: true }) };
    }

    if (action === "admin_create_user") {
      const { username, password, minutes } = body;
      await store.setJSON(`user:${username}`, {
        password,
        expiresAt: Date.now() + minutes * 60 * 1000,
        activeToken: null,
        lastPing: 0
      });
      return { statusCode: 200, body: JSON.stringify({ ok: true }) };
    }

    if (action === "admin_delete_user") {
      await store.delete(`user:${body.username}`);
      return { statusCode: 200, body: JSON.stringify({ ok: true }) };
    }

    return { statusCode: 400, body: JSON.stringify({ error: "Acción no válida" }) };
  } catch (err) {
    return { statusCode: 500, body: JSON.stringify({ error: "Error interno: " + err.message }) };
  }
};
