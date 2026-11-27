const SESSION_COOKIE = "__Host-nc_admin";
const SESSION_SECONDS = 8 * 60 * 60;
const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_WINDOW_SECONDS = 15 * 60;

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate",
      "Pragma": "no-cache",
      ...extraHeaders,
    },
  });
}

function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  for (const part of cookie.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return "";
}

function base64url(bytes) {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function hmac(message, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function createSession(env) {
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  const nonce = base64url(crypto.getRandomValues(new Uint8Array(24)));
  const payload = `${expires}.${nonce}`;
  const signature = base64url(await hmac(payload, env.SESSION_SECRET));
  return `${payload}.${signature}`;
}

async function validSession(request, env) {
  if (!env.SESSION_SECRET) return false;
  const token = cookieValue(request, SESSION_COOKIE);
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [expiresText, nonce, signature] = parts;
  const expires = Number(expiresText);
  if (!Number.isSafeInteger(expires) || expires <= Math.floor(Date.now() / 1000) || !nonce || !signature) return false;
  try {
    const expected = await hmac(`${expiresText}.${nonce}`, env.SESSION_SECRET);
    return constantTimeEqual(expected, fromBase64url(signature));
  } catch {
    return false;
  }
}

function cookieHeader(value, maxAge) {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  return !!origin && origin === new URL(request.url).origin;
}

async function readJson(request) {
  const type = request.headers.get("Content-Type") || "";
  if (!type.toLowerCase().includes("application/json")) throw new Error("Se esperaba contenido JSON.");
  return await request.json();
}

function youtubeId(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    const url = new URL(value.trim());
    const host = url.hostname.toLowerCase().replace(/^www\./, "");
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    if (host === "youtu.be") return url.pathname.split("/").filter(Boolean)[0] || null;
    if (["youtube.com", "m.youtube.com", "music.youtube.com"].includes(host)) {
      if (url.pathname.startsWith("/live/")) return url.pathname.split("/")[2] || null;
      if (url.pathname.startsWith("/embed/")) return url.pathname.split("/")[2] || null;
      if (url.pathname === "/watch") return url.searchParams.get("v");
    }
  } catch {}
  return null;
}

async function loginKey(request) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ip));
  return `login-fail:${base64url(digest)}`;
}

async function handleLogin(request, env) {
  if (!sameOrigin(request)) return json({ error: "Solicitud no autorizada." }, 403);
  if (!env.DB) return json({ error: "Falta configurar la base de datos del portal." }, 503);
  if (!env.ADMIN_USERNAME || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
    return json({ error: "La autenticación aún no está configurada en Cloudflare." }, 503);
  }

  const key = await loginKey(request);
  const attemptRow = await env.DB.prepare("SELECT attempts, expires_at FROM login_attempts WHERE ip_hash = ?").bind(key).first();
  const now = Math.floor(Date.now() / 1000);
  const attempts = attemptRow && attemptRow.expires_at > now ? Number(attemptRow.attempts) : 0;
  if (attempts >= MAX_LOGIN_ATTEMPTS) {
    return json({ error: "Demasiados intentos. Espera 15 minutos antes de volver a intentar." }, 429);
  }

  let body;
  try { body = await readJson(request); }
  catch { return json({ error: "Solicitud inválida." }, 400); }

  const username = typeof body.username === "string" ? body.username : "";
  const password = typeof body.password === "string" ? body.password : "";
  const supplied = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(password));
  const expected = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.ADMIN_PASSWORD));
  const userOk = username === env.ADMIN_USERNAME;
  const passwordOk = constantTimeEqual(new Uint8Array(supplied), new Uint8Array(expected));

  if (!userOk || !passwordOk) {
    await env.DB.prepare(`INSERT INTO login_attempts (ip_hash, attempts, expires_at) VALUES (?, 1, ?)
      ON CONFLICT(ip_hash) DO UPDATE SET
      attempts = CASE WHEN login_attempts.expires_at <= ? THEN 1 ELSE login_attempts.attempts + 1 END,
      expires_at = CASE WHEN login_attempts.expires_at <= ? THEN excluded.expires_at ELSE login_attempts.expires_at END`)
      .bind(key, now + LOGIN_WINDOW_SECONDS, now, now).run();
    return json({ error: "Usuario o contraseña incorrectos." }, 401);
  }

  await env.DB.prepare("DELETE FROM login_attempts WHERE ip_hash = ?").bind(key).run();
  const token = await createSession(env);
  return json({ ok: true }, 200, { "Set-Cookie": cookieHeader(token, SESSION_SECONDS) });
}

async function handleApi(request, env, url) {
  if (url.pathname === "/api/links" && request.method === "GET") {
    if (!env.DB) return json({ error: "La base de datos no está configurada." }, 503);
    const data = await env.DB.prepare("SELECT cam1, cam2 FROM camera_config WHERE id = ?").bind("main").first();
    return json({ cam1: data?.cam1 || "", cam2: data?.cam2 || "" });
  }

  if (url.pathname === "/api/login" && request.method === "POST") return handleLogin(request, env);

  if (url.pathname === "/api/session" && request.method === "GET") {
    return json({ authenticated: await validSession(request, env) });
  }

  if (url.pathname === "/api/logout" && request.method === "POST") {
    if (!sameOrigin(request)) return json({ error: "Solicitud no autorizada." }, 403);
    return json({ ok: true }, 200, { "Set-Cookie": cookieHeader("", 0) });
  }

  if (url.pathname === "/api/links" && request.method === "POST") {
    if (!sameOrigin(request)) return json({ error: "Solicitud no autorizada." }, 403);
    if (!(await validSession(request, env))) return json({ error: "Tu sesión expiró. Ingresa nuevamente." }, 401);
    if (!env.DB) return json({ error: "La base de datos no está configurada." }, 503);

    let body;
    try { body = await readJson(request); }
    catch { return json({ error: "Solicitud inválida." }, 400); }
    const cam1 = typeof body.cam1 === "string" ? body.cam1.trim() : "";
    const cam2 = typeof body.cam2 === "string" ? body.cam2.trim() : "";
    if ((cam1 && !youtubeId(cam1)) || (cam2 && !youtubeId(cam2))) {
      return json({ error: "Uno de los enlaces no es una URL válida de YouTube." }, 400);
    }
    await env.DB.prepare(`INSERT INTO camera_config (id, cam1, cam2, updated_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET cam1 = excluded.cam1, cam2 = excluded.cam2, updated_at = excluded.updated_at`)
      .bind("main", cam1, cam2, new Date().toISOString()).run();
    return json({ ok: true });
  }

  return json({ error: "Ruta no encontrada." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try { return await handleApi(request, env, url); }
      catch (error) {
        console.error("Portal API error:", error);
        return json({ error: "Ocurrió un error interno. Intenta nuevamente." }, 500);
      }
    }
    return env.ASSETS.fetch(request);
  },
};
