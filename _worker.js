// Sign up and log in with Cloudflare D1. Demo only: no rate limiting beyond a user cap.
const ITERATIONS = 100000; // the most Workers allows for PBKDF2
const MAX_USERS = 300;
const SESSION_SECONDS = 24 * 60 * 60;
const enc = new TextEncoder();

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (s) => Uint8Array.from(s.match(/../g), (h) => parseInt(h, 16));
const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS }, key, 256);
  return hex(bits);
}

async function sha256(text) {
  return hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

function sameText(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function sessionCookie(token, maxAge) {
  return `session=${{token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${{maxAge}`;
}

function cookieValue(request, name) {
  const header = request.headers.get("cookie") || "";
  for (const part of header.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return "";
}

async function startSession(env, userId) {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = hex(bytes);
  const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha256(token), userId, expires).run();
  return sessionCookie(token, SESSION_SECONDS);
}

async function currentUser(request, env) {
  const token = cookieValue(request, "session");
  if (!token) return null;
  const now = Math.floor(Date.now() / 1000);
  return env.DB.prepare(
    "SELECT users.id, users.email FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > ?"
  ).bind(await sha256(token), now).first();
}

async function signup(request, env) {
  const body = await request.json().catch(() => null);
  const email = String(body?.email ?? "").trim().toLowerCase();
  const password = String(body?.password ?? "");
  if (email.length > 254 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json({ error: "Enter a valid email." }, 400);
  if (password.length < 8 || password.length > 128) return json({ error: "Use a password of 8 to 128 characters." }, 400);

  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first();
  if (count.n >= MAX_USERS) return json({ error: "This demo is full." }, 503);

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const passwordHash = await hashPassword(password, salt);
  let result;
  try {
    result = await env.DB.prepare("INSERT INTO users (email, password_hash, salt, created_at) VALUES (?, ?, ?, ?)")
      .bind(email, passwordHash, hex(salt), Math.floor(Date.now() / 1000)).run();
  } catch (err) {
    if (String(err).includes("UNIQUE")) return json({ error: "That email is already registered." }, 409);
    throw err;
  }
  const cookie = await startSession(env, result.meta.last_row_id);
  return json({ email }, 201, { "set-cookie": cookie });
}

async function login(request, env) {
  const body = await request.json().catch(() => null);
  const email = String(body?.email ?? "").trim().toLowerCase();
  const password = String(body?.password ?? "");
  const user = await env.DB.prepare("SELECT id, password_hash, salt FROM users WHERE email = ?").bind(email).first();

  // Hash even when the email is unknown, so the response time does not reveal who has an account.
  const salt = user ? unhex(user.salt) : new Uint8Array(16);
  const attempt = await hashPassword(password, salt);
  if (!user || !sameText(attempt, user.password_hash)) return json({ error: "Wrong email or password." }, 401);

  const cookie = await startSession(env, user.id);
  return json({ email }, 200, { "set-cookie": cookie });
}

async function logout(request, env) {
  const token = cookieValue(request, "session");
  if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
  return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
}

async function handle(request, env) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);

  if (request.method === "GET" && url.pathname === "/api/me") {
    const user = await currentUser(request, env);
    return user ? json({ email: user.email }) : json({ error: "Not logged in." }, 401);
  }
  if (request.method !== "POST") return json({ error: "Not found." }, 404);

  const origin = request.headers.get("origin");
  if (origin && origin !== url.origin) return json({ error: "Bad origin." }, 403);

  if (url.pathname === "/api/signup") return signup(request, env);
  if (url.pathname === "/api/login") return login(request, env);
  if (url.pathname === "/api/logout") return logout(request, env);
  return json({ error: "Not found." }, 404);
}

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (err) {
      console.error(err);
      return json({ error: "Something went wrong." }, 500);
    }
  },
};
