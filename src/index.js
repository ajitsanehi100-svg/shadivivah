const SESSION_DAYS = 14;
const PBKDF2_ITERATIONS = 120000;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
  });
}
function randomId(bytes = 24) {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(value, b => b.toString(16).padStart(2, "0")).join("");
}
function toBase64Url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return toBase64Url(new Uint8Array(digest));
}
async function derivePassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: encoder.encode(salt), iterations: PBKDF2_ITERATIONS }, key, 256);
  return toBase64Url(new Uint8Array(bits));
}
function cookieValue(request, name) {
  const header = request.headers.get("Cookie") || "";
  const item = header.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : null;
}
function sessionCookie(token, maxAge) {
  return `js_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}
async function createSession(db, userId) {
  const token = randomId(32);
  const tokenHash = await sha256(token);
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await db.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)")
    .bind(randomId(16), userId, tokenHash, expires).run();
  return { token, expires };
}
async function currentUser(request, db) {
  const token = cookieValue(request, "js_session");
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await db.prepare(
    "SELECT u.id, u.email, p.full_name FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN profiles p ON p.user_id = u.id WHERE s.token_hash = ? AND s.expires_at > ? LIMIT 1"
  ).bind(tokenHash, new Date().toISOString()).first();
  return row || null;
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}
async function handleApi(request, env) {
  if (!env.db) return json({ error: "Database binding 'db' is not configured." }, 503);
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/api/health") {
    try {
      await env.db.prepare("SELECT 1 AS ok").first();
      return json({ status: "ok", database: true });
    } catch {
      return json({ status: "error", database: false }, 503);
    }
  }
  if (request.method === "POST" && ["/api/register", "/api/login", "/api/logout"].includes(url.pathname)) {
    const origin = request.headers.get("Origin");
    if (origin && origin !== url.origin) return json({ error: "Request origin not allowed." }, 403);
  }
  if (request.method === "POST" && url.pathname === "/api/register") {
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const fullName = String(body.full_name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (fullName.length < 2 || fullName.length > 100) return json({ error: "Enter a valid full name." }, 400);
    if (!validEmail(email)) return json({ error: "Enter a valid email address." }, 400);
    if (password.length < 8 || password.length > 128) return json({ error: "Password must be 8–128 characters." }, 400);
    const existing = await env.db.prepare("SELECT id FROM users WHERE email = ? COLLATE NOCASE").bind(email).first();
    if (existing) return json({ error: "An account with this email already exists. Please log in." }, 409);
    const userId = randomId(16);
    const salt = randomId(16);
    const passwordHash = await derivePassword(password, salt);
    try {
      await env.db.batch([
        env.db.prepare("INSERT INTO users (id, email, password_hash, password_salt) VALUES (?, ?, ?, ?)").bind(userId, email, passwordHash, salt),
        env.db.prepare("INSERT INTO profiles (user_id, full_name, visibility) VALUES (?, ?, ?)").bind(userId, fullName, "private"),
        env.db.prepare("INSERT INTO member_profiles (user_id, full_name, visibility) VALUES (?, ?, ?)").bind(userId, fullName, "private")
      ]);
      const session = await createSession(env.db, userId);
      return json({ ok: true, user: { id: userId, email, full_name: fullName } }, 201, { "set-cookie": sessionCookie(session.token, SESSION_DAYS * 86400) });
    } catch (error) {
      return json({ error: "Unable to create account. Please try again." }, 500);
    }
  }
  if (request.method === "POST" && url.pathname === "/api/login") {
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!validEmail(email) || !password) return json({ error: "Enter your email and password." }, 400);
    const user = await env.db.prepare("SELECT id, email, password_hash, password_salt FROM users WHERE email = ? COLLATE NOCASE LIMIT 1").bind(email).first();
    if (!user) return json({ error: "Email or password is incorrect." }, 401);
    const calculated = await derivePassword(password, user.password_salt);
    if (calculated !== user.password_hash) return json({ error: "Email or password is incorrect." }, 401);
    const session = await createSession(env.db, user.id);
    return json({ ok: true, user: { id: user.id, email: user.email } }, 200, { "set-cookie": sessionCookie(session.token, SESSION_DAYS * 86400) });
  }
  if (request.method === "GET" && url.pathname === "/api/me") {
    const user = await currentUser(request, env.db);
    return user ? json({ user }) : json({ error: "Not signed in." }, 401);
  }
  if (request.method === "POST" && url.pathname === "/api/logout") {
    const token = cookieValue(request, "js_session");
    if (token) await env.db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
  }
  if (url.pathname.startsWith("/api/")) return json({ error: "API endpoint not found." }, 404);
  return null;
}
function welcomePage(user) {
  const safeName = String(user.full_name || user.email).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>My Jeevan Saathi</title><style>body{font:16px Arial;background:#f5f8fa;color:#173b59;margin:0;padding:8vh 7vw}.card{max-width:680px;margin:auto;background:white;border-radius:14px;padding:36px;box-shadow:0 12px 40px #173b5915}a,button{background:#176ca5;color:white;padding:12px 18px;border:0;border-radius:7px;text-decoration:none;cursor:pointer}p{line-height:1.7;color:#647482}</style><div class="card"><h1>Welcome, ${safeName}!</h1><p>Your Jeevan Saathi account is active. Your profile is currently private. Profile editing, photo uploads, matching and messaging will be enabled in upcoming backend stages.</p><a href="/">Back to homepage</a> <button id="logout">Log out</button></div><script>document.getElementById('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST',credentials:'same-origin'});location.href='/'};</script></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      const apiResponse = await handleApi(request, env);
      if (apiResponse) return apiResponse;
      if (url.pathname === "/welcome") {
        const user = await currentUser(request, env.db);
        return user ? welcomePage(user) : Response.redirect(new URL("/", request.url), 302);
      }
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return new Response("Static asset binding is not configured.", { status: 503 });
    } catch (error) {
      return json({ error: "Unexpected server error." }, 500);
    }
  }
};
