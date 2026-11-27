import { getStore } from "@netlify/blobs";
import crypto from "crypto";

export default async (req) => {
  if (req.method !== "POST") {
    return Response.json({ error: "Método no permitido" }, { status: 405 });
  }

  try {
    const store = getStore("video-store");
    const body = await req.json();
    const { action } = body;
    const ADMIN_PASS = Netlify.env.get("ADMIN_PASSWORD") || "Ldtyc4709.,";

    // --- 1. CLIENTES ---
    if (action === "login") {
      const { username, password } = body;
      const user = await store.get(`user:${username}`, { type: "json" });

      if (!user || user.password !== password) {
        return Response.json({ error: "Usuario o contraseña incorrectos." }, { status: 401 });
      }

      const now = Date.now();
      if (now > user.expiresAt) {
        await store.delete(`user:${username}`);
        return Response.json({ error: "Tu acceso ha caducado." }, { status: 403 });
      }

      // Margen de 45 segundos acorde al heartbeat de 30s
      if (user.activeToken && now - user.lastPing < 45000) {
        return Response.json({ error: "Esta cuenta ya está abierta en otro dispositivo." }, { status: 409 });
      }

      const config = await store.get("config", { type: "json" });
      if (!config || !config.videoUrl) {
        return Response.json({ error: "Aún no hay ningún vídeo configurado." }, { status: 404 });
      }

      const token = crypto.randomUUID();
      user.activeToken = token;
      user.lastPing = now;
      user.screenInfo = { state: "Entrando...", videoPos: "-", device: "-" };
      await store.setJSON(`user:${username}`, user);

      return Response.json({
        token,
        expiresAt: user.expiresAt,
        videoUrl: config.videoUrl
      });
    }

    if (action === "heartbeat") {
      const { username, token, screenInfo } = body;
      const user = await store.get(`user:${username}`, { type: "json" });

      if (!user || Date.now() > user.expiresAt) {
        if (user) await store.delete(`user:${username}`);
        return Response.json({ valid: false, reason: "Tu tiempo de acceso ha caducado." }, { status: 403 });
      }

      if (user.activeToken !== token) {
        return Response.json({ valid: false, reason: "Se ha iniciado sesión en otro dispositivo." }, { status: 409 });
      }

      user.lastPing = Date.now();
      if (screenInfo) {
        user.screenInfo = screenInfo;
      }
      await store.setJSON(`user:${username}`, user);
      return Response.json({ valid: true });
    }

    // --- 2. ADMINISTRADOR ---
    if (body.adminPass !== ADMIN_PASS) {
      return Response.json({ error: "Contraseña de administrador incorrecta." }, { status: 401 });
    }

    if (action === "admin_get") {
      const config = (await store.get("config", { type: "json" })) || { videoUrl: "" };
      const { blobs } = await store.list({ prefix: "user:" });
      const users = [];

      for (const item of blobs) {
        const u = await store.get(item.key, { type: "json" });
        if (u) users.push({ username: item.key.replace("user:", ""), ...u });
      }

      return Response.json({ videoUrl: config.videoUrl, users });
    }

    if (action === "admin_set_video") {
      await store.setJSON("config", { videoUrl: body.videoUrl });
      return Response.json({ ok: true });
    }

    if (action === "admin_create_user") {
      const { username, password, minutes } = body;
      await store.setJSON(`user:${username}`, {
        password,
        expiresAt: Date.now() + minutes * 60 * 1000,
        activeToken: null,
        lastPing: 0,
        screenInfo: null
      });
      return Response.json({ ok: true });
    }

    if (action === "admin_delete_user") {
      await store.delete(`user:${body.username}`);
      return Response.json({ ok: true });
    }

    return Response.json({ error: "Acción no válida" }, { status: 400 });
  } catch (err) {
    return Response.json({ error: "Error interno: " + err.message }, { status: 500 });
  }
};
