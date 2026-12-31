const SESSION_DAYS = 14;
// Cloudflare Workers WebCrypto supports PBKDF2 up to 100,000 iterations.
const PBKDF2_ITERATIONS = 100000;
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
  await db.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(randomId(16), userId, tokenHash, expires, new Date().toISOString()).run();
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
    const checks = [
      ["database_connection", "SELECT 1 AS ok"],
      ["users_table", "SELECT id, email, password_hash, password_salt, created_at FROM users LIMIT 0"],
      ["sessions_table", "SELECT id, user_id, token_hash, expires_at, created_at FROM sessions LIMIT 0"],
      ["profiles_base_table", "SELECT user_id, full_name, date_of_birth, gender, city, state, country, preferred_language, education, occupation, about_me, visibility, created_at FROM profiles LIMIT 0"],
      ["profiles_creator", "SELECT created_for FROM profiles LIMIT 0"],
      ["profiles_matrimonial_fields", "SELECT religion, caste, sub_caste, marital_status, height_cm, diet, smoking, drinking, family_type, family_status, family_values, father_occupation, mother_occupation, siblings, annual_income, working_with, work_location, birth_time, birth_place, manglik, gotra, partner_age_min, partner_age_max, partner_religion, partner_caste, partner_location FROM profiles LIMIT 0"],
      ["profiles_photo_and_status", "SELECT photo_url, photo_visibility, featured, profile_completed FROM profiles LIMIT 0"],
      ["member_profiles_table", "SELECT user_id, full_name, visibility, created_at FROM member_profiles LIMIT 0"],
      ["interests_table", "SELECT id, from_user_id, to_user_id, status, created_at FROM interests LIMIT 0"],
      ["messages_table", "SELECT id, sender_id, receiver_id, message_text, created_at FROM messages LIMIT 0"],
      ["reports_table", "SELECT id, reporter_id, reported_user_id, reason, details, status, created_at FROM reports LIMIT 0"],
      ["blocks_table", "SELECT id, blocker_id, blocked_id, created_at FROM blocks LIMIT 0"],
      ["admin_roles_table", "SELECT user_id, role, created_at FROM admin_roles LIMIT 0"]
    ];
    for (const [name, sql] of checks) {
      try { await env.db.prepare(sql).all(); }
      catch (error) {
        console.error("Health check failed:", name, error?.message || "Database query failed");
        return json({ status: "error", database: name === "database_connection" ? false : true, failed_check: name, hint: "Check the D1 migration history and existing table schema." }, 503);
      }
    }
    return json({ status: "ok", database: true, schema: "current" });
  }
  if (["POST", "PATCH", "PUT", "DELETE"].includes(request.method)) {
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
    const dob = String(body.date_of_birth || "");
    const gender = String(body.gender || "");
    const city = String(body.city || "").trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dob) || new Date(dob + "T00:00:00Z") >= new Date(Date.now() - 18 * 365.2425 * 86400000)) return json({ error: "Registration is only available to adults aged 18 or above with a valid date of birth." }, 400);
    if (!["woman", "man", "other", "female", "male"].includes(gender)) return json({ error: "Choose a valid gender." }, 400);
    if (!city || city.length > 100) return json({ error: "Enter your city." }, 400);
    const existing = await env.db.prepare("SELECT id FROM users WHERE email = ? COLLATE NOCASE").bind(email).first();
    if (existing) return json({ error: "An account with this email already exists. Please log in." }, 409);
    const userId = randomId(16);
    const salt = randomId(16);
    const passwordHash = await derivePassword(password, salt);
    try {
      const now = new Date().toISOString();
      await env.db.batch([
        env.db.prepare("INSERT INTO users (id, email, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?)").bind(userId, email, passwordHash, salt, now),
        env.db.prepare("INSERT INTO profiles (user_id, full_name, date_of_birth, gender, city, country, preferred_language, visibility, created_for, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(userId, fullName, dob, gender, city, "India", String(body.preferred_language || ""), "private", String(body.created_for || "Myself").slice(0,40), now),
        env.db.prepare("INSERT INTO member_profiles (user_id, full_name, visibility, created_at) VALUES (?, ?, ?, ?)").bind(userId, fullName, "private", now)
      ]);
      const session = await createSession(env.db, userId);
      return json({ ok: true, user: { id: userId, email, full_name: fullName } }, 201, { "set-cookie": sessionCookie(session.token, SESSION_DAYS * 86400) });
    } catch (error) {
      return json({ error: "Unable to create account. Please try again." }, 500);
    }
  }
  if (request.method === "POST" && url.pathname === "/api/login") {
    try {
      let body;
      try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!validEmail(email) || !password) return json({ error: "Enter your email and password." }, 400);
      const user = await env.db.prepare("SELECT id, email, password_hash, password_salt FROM users WHERE email = ? COLLATE NOCASE LIMIT 1").bind(email).first();
      if (!user) return json({ error: "Email or password is incorrect." }, 401);
      if (!user.password_salt || !user.password_hash) {
        console.error("Login failed: account password fields are missing");
        return json({ error: "This account needs a password reset. Please contact support." }, 500);
      }
      const calculated = await derivePassword(password, user.password_salt);
      if (calculated !== user.password_hash) return json({ error: "Email or password is incorrect." }, 401);
      const session = await createSession(env.db, user.id);
      return json({ ok: true, user: { id: user.id, email: user.email } }, 200, { "set-cookie": sessionCookie(session.token, SESSION_DAYS * 86400) });
    } catch (error) {
      console.error("Login handler failed:", error?.name || "Error", error?.message || "Unknown error", error?.stack || "");
      return json({ error: "Login service temporarily unavailable. Please try again." }, 500);
    }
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
  if (request.method === "GET" && url.pathname === "/api/profiles") {
    const minAge = Math.max(18, Number(url.searchParams.get("minAge") || 18));
    const maxAge = Math.min(100, Number(url.searchParams.get("maxAge") || 100));
    const gender = url.searchParams.get("gender");
    const city = url.searchParams.get("city");
    const language = url.searchParams.get("language");
    const education = url.searchParams.get("education");
    const religion = url.searchParams.get("religion");
    const caste = url.searchParams.get("caste");
    const maritalStatus = url.searchParams.get("maritalStatus");
    const hasPhoto = url.searchParams.get("hasPhoto");
    const clauses = ["p.visibility = 'public'", "p.date_of_birth IS NOT NULL", "p.gender IS NOT NULL"];
    const values = [];
    const today = new Date();
    const latestDob = new Date(today.getFullYear() - minAge, today.getMonth(), today.getDate()).toISOString().slice(0,10);
    const earliestDob = new Date(today.getFullYear() - maxAge - 1, today.getMonth(), today.getDate()).toISOString().slice(0,10);
    clauses.push("p.date_of_birth <= ?", "p.date_of_birth > ?");
    values.push(latestDob, earliestDob);
    if (gender && gender !== "all") { clauses.push("p.gender = ?"); values.push(gender); }
    if (city) { clauses.push("p.city = ?"); values.push(city); }
    if (language) { clauses.push("p.preferred_language = ?"); values.push(language); }
    if (education) { clauses.push("p.education = ?"); values.push(education); }
    if (religion) { clauses.push("p.religion = ?"); values.push(religion); }
    if (caste) { clauses.push("p.caste = ?"); values.push(caste); }
    if (maritalStatus) { clauses.push("p.marital_status = ?"); values.push(maritalStatus); }
    if (hasPhoto === "1") clauses.push("p.photo_url != ''");
    const viewer = await currentUser(request, env.db);
    if (viewer) {
      clauses.push("p.user_id <> ?", "NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id=? AND b.blocked_id=p.user_id)", "NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id=p.user_id AND b.blocked_id=?)");
      values.push(viewer.id, viewer.id, viewer.id);
    }
    const limit = Math.min(50, Math.max(1, Number(url.searchParams.get("limit") || 12)));
    const offset = Math.max(0, Number(url.searchParams.get("offset") || 0));
    const rows = await env.db.prepare(
      "SELECT p.user_id, p.full_name, p.date_of_birth, p.gender, p.city, p.state, p.country, p.preferred_language, p.education, p.occupation, p.about_me, p.religion, p.caste, p.sub_caste, p.marital_status, p.height_cm, p.diet, p.smoking, p.drinking, p.family_type, p.family_status, p.family_values, p.annual_income, p.working_with, p.work_location, p.photo_url, p.photo_visibility, p.featured, p.profile_completed FROM profiles p WHERE " + clauses.join(" AND ") + " ORDER BY p.created_at DESC LIMIT ? OFFSET ?"
    ).bind(...values, limit + 1, offset).all();
    const result = (rows.results || []).map(p => {
      const birth = new Date(p.date_of_birth + "T00:00:00Z");
      let age = today.getUTCFullYear() - birth.getUTCFullYear();
      const monthDiff = today.getUTCMonth() - birth.getUTCMonth();
      if (monthDiff < 0 || (monthDiff === 0 && today.getUTCDate() < birth.getUTCDate())) age--;
      return { id: p.user_id, full_name: p.full_name, age, gender: p.gender, city: p.city, state: p.state, country: p.country, preferred_language: p.preferred_language, education: p.education, occupation: p.occupation, about_me: p.about_me, religion:p.religion, caste:p.caste, sub_caste:p.sub_caste, marital_status:p.marital_status, height_cm:p.height_cm, diet:p.diet, smoking:p.smoking, drinking:p.drinking, family_type:p.family_type, family_status:p.family_status, family_values:p.family_values, annual_income:p.annual_income, working_with:p.working_with, work_location:p.work_location, photo_url:(p.photo_visibility === 'public' || (viewer && p.photo_visibility === 'members')) ? p.photo_url : '', featured:!!p.featured, profile_completed:p.profile_completed };
    });
    return json({ profiles: result.slice(0, limit), has_more: result.length > limit, next_offset: offset + limit });
  }

  if (request.method === "GET" && url.pathname === "/api/profile-by-id") {
    const id = String(url.searchParams.get("id") || "").trim();
    if (!id || id.length > 80) return json({ error: "Enter a valid profile ID." }, 400);
    const viewer = await currentUser(request, env.db);
    const profile = await env.db.prepare("SELECT user_id, full_name, date_of_birth, gender, city, state, country, preferred_language, education, occupation, about_me, visibility, religion, caste, sub_caste, marital_status, height_cm, diet, smoking, drinking, family_type, family_status, family_values, annual_income, working_with, work_location, father_occupation, mother_occupation, siblings, birth_time, birth_place, manglik, gotra, partner_age_min, partner_age_max, partner_religion, partner_caste, partner_location, photo_url, photo_visibility, featured, profile_completed FROM profiles WHERE user_id=?").bind(id).first();
    if (!profile || (profile.visibility !== "public" && (!viewer || viewer.id !== id))) return json({ error: "Profile not found or private." }, 404);
    let age = null;
    if (profile.date_of_birth) { const d = new Date(profile.date_of_birth + "T00:00:00Z"); age = new Date().getUTCFullYear()-d.getUTCFullYear(); if (new Date().getUTCMonth()<d.getUTCMonth() || (new Date().getUTCMonth()===d.getUTCMonth() && new Date().getUTCDate()<d.getUTCDate())) age--; }
    return json({ profile: { id: profile.user_id, full_name: profile.full_name, age, gender: profile.gender, city: profile.city, state: profile.state, country: profile.country, preferred_language: profile.preferred_language, education: profile.education, occupation: profile.occupation, about_me: profile.about_me, religion:profile.religion, caste:profile.caste, sub_caste:profile.sub_caste, marital_status:profile.marital_status, height_cm:profile.height_cm, diet:profile.diet, smoking:profile.smoking, drinking:profile.drinking, family_type:profile.family_type, family_status:profile.family_status, family_values:profile.family_values, annual_income:profile.annual_income, working_with:profile.working_with, work_location:profile.work_location, father_occupation:profile.father_occupation, mother_occupation:profile.mother_occupation, siblings:profile.siblings, birth_time:profile.birth_time, birth_place:profile.birth_place, manglik:profile.manglik, gotra:profile.gotra, partner_age_min:profile.partner_age_min, partner_age_max:profile.partner_age_max, partner_religion:profile.partner_religion, partner_caste:profile.partner_caste, partner_location:profile.partner_location, profile_completed:profile.profile_completed, photo_url:(profile.photo_visibility === 'public' || (viewer && profile.photo_visibility === 'members')) ? profile.photo_url : '', featured:!!profile.featured } });
  }
  if (request.method === "POST" && url.pathname === "/api/block") {
    const user = await currentUser(request, env.db); if (!user) return json({ error: "Please log in." }, 401);
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const target = String(body.user_id || ""); if (!target || target === user.id) return json({ error: "Choose another member." }, 400);
    await env.db.prepare("INSERT OR IGNORE INTO blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)").bind(user.id, target, new Date().toISOString()).run();
    return json({ ok: true, message: "Member blocked." });
  }
  if (request.method === "POST" && url.pathname === "/api/report") {
    const user = await currentUser(request, env.db); if (!user) return json({ error: "Please log in." }, 401);
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const target = String(body.user_id || ""), reason = String(body.reason || "").trim(), details = String(body.details || "").trim();
    if (!target || target === user.id || !reason || reason.length > 80 || details.length > 1000) return json({ error: "Enter a valid report reason and details." }, 400);
    await env.db.prepare("INSERT INTO reports (reporter_id, reported_user_id, reason, details, status, created_at) VALUES (?, ?, ?, ?, 'open', ?)").bind(user.id, target, reason, details, new Date().toISOString()).run();
    return json({ ok: true, message: "Report submitted for review." }, 201);
  }
  if (request.method === "DELETE" && url.pathname === "/api/account") {
    const user = await currentUser(request, env.db); if (!user) return json({ error: "Please log in." }, 401);
    await env.db.batch([
      env.db.prepare("DELETE FROM wedding_car_bookings WHERE customer_user_id=? OR owner_user_id=?").bind(user.id,user.id),\n      env.db.prepare("DELETE FROM wedding_vehicles WHERE owner_user_id=?").bind(user.id),\n      env.db.prepare("DELETE FROM wedding_car_owners WHERE user_id=?").bind(user.id),\n      env.db.prepare("DELETE FROM admin_roles WHERE user_id=?").bind(user.id),
      env.db.prepare("DELETE FROM messages WHERE sender_id=? OR receiver_id=?").bind(user.id,user.id),
      env.db.prepare("DELETE FROM interests WHERE from_user_id=? OR to_user_id=?").bind(user.id,user.id),
      env.db.prepare("DELETE FROM reports WHERE reporter_id=? OR reported_user_id=?").bind(user.id,user.id),
      env.db.prepare("DELETE FROM blocks WHERE blocker_id=? OR blocked_id=?").bind(user.id,user.id),
      env.db.prepare("DELETE FROM sessions WHERE user_id=?").bind(user.id),
      env.db.prepare("DELETE FROM member_profiles WHERE user_id=?").bind(user.id),
      env.db.prepare("DELETE FROM profiles WHERE user_id=?").bind(user.id),
      env.db.prepare("DELETE FROM users WHERE id=?").bind(user.id)
    ]);
    return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
  }
  if (request.method === "GET" && url.pathname === "/api/admin") {
    const user = await currentUser(request, env.db); if (!user) return json({ error: "Please log in." }, 401);
    const role = await env.db.prepare("SELECT user_id FROM admin_roles WHERE user_id=?").bind(user.id).first();
    if (!role) return json({ error: "Admin access required." }, 403);
    const counts = await env.db.prepare("SELECT (SELECT COUNT(*) FROM users) AS members, (SELECT COUNT(*) FROM profiles WHERE visibility='public') AS public_profiles, (SELECT COUNT(*) FROM reports WHERE status='open') AS open_reports").first();
    const reports = await env.db.prepare("SELECT r.id,r.reporter_id,r.reported_user_id,r.reason,r.details,r.status,r.created_at,p.full_name AS reported_name FROM reports r LEFT JOIN profiles p ON p.user_id=r.reported_user_id ORDER BY r.created_at DESC LIMIT 100").all();
    return json({ counts, reports: reports.results || [] });
  }
  if (request.method === "PATCH" && url.pathname === "/api/admin/reports") {
    const user = await currentUser(request, env.db); if (!user) return json({ error: "Please log in." }, 401);
    const role = await env.db.prepare("SELECT user_id FROM admin_roles WHERE user_id=?").bind(user.id).first();
    if (!role) return json({ error: "Admin access required." }, 403);
    let body; try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const status = ["reviewed","dismissed"].includes(body.status) ? body.status : "";
    const id = Number(body.id); if (!id || !status) return json({ error: "Invalid moderation update." }, 400);
    await env.db.prepare("UPDATE reports SET status=? WHERE id=?").bind(status,id).run();
    return json({ ok: true });
  }
  if (request.method === "GET" && url.pathname === "/api/profile") {
    const user = await currentUser(request, env.db);
    if (!user) return json({ error: "Please log in." }, 401);
    const profile = await env.db.prepare("SELECT user_id, full_name, date_of_birth, gender, city, state, country, preferred_language, education, occupation, about_me, visibility, created_for, religion, caste, sub_caste, marital_status, height_cm, diet, smoking, drinking, family_type, family_status, family_values, father_occupation, mother_occupation, siblings, annual_income, working_with, work_location, birth_time, birth_place, manglik, gotra, partner_age_min, partner_age_max, partner_religion, partner_caste, partner_location, photo_url, photo_visibility, featured, profile_completed FROM profiles WHERE user_id = ?").bind(user.id).first();
    return json({ profile });
  }
  if (request.method === "POST" && url.pathname === "/api/profile") {
    const user = await currentUser(request, env.db);
    if (!user) return json({ error: "Please log in." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const fullName = String(body.full_name || "").trim();
    const dob = String(body.date_of_birth || "");
    const gender = String(body.gender || "");
    const city = String(body.city || "").trim();
    const language = String(body.preferred_language || "").trim();
    const visibility = body.visibility === "public" ? "public" : "private";
    if (fullName.length < 2 || fullName.length > 100) return json({ error: "Enter a valid full name." }, 400);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dob) || new Date(dob + "T00:00:00Z") >= new Date(Date.now() - 18 * 365.2425 * 86400000)) return json({ error: "You must be at least 18 and enter a valid date of birth." }, 400);
    if (!["woman", "man", "other", "female", "male"].includes(gender)) return json({ error: "Choose a valid gender." }, 400);
    if (!city || city.length > 100) return json({ error: "Enter your city." }, 400);
    const now = new Date().toISOString();
    const extraKeys = ["religion","caste","sub_caste","marital_status","height_cm","diet","smoking","drinking","family_type","family_status","family_values","father_occupation","mother_occupation","siblings","annual_income","working_with","work_location","birth_time","birth_place","manglik","gotra","partner_age_min","partner_age_max","partner_religion","partner_caste","partner_location","photo_url","photo_visibility"];
    const extraVals = extraKeys.map(k => { const v=body[k]; if(["height_cm","partner_age_min","partner_age_max"].includes(k)) { const n=Number(v); return v===""||v==null||!Number.isFinite(n)?null:Math.min(k==="height_cm"?250:100,Math.max(k==="height_cm"?100:18,n)); } if(k==="photo_visibility") return ["private","members","public"].includes(v)?v:"members"; return String(v||"").trim().slice(0,500); });
    if (extraVals[26] && !/^https:\/\//i.test(extraVals[26])) return json({ error: "Photo URL must use HTTPS." }, 400);
    if (extraVals[21] && extraVals[22] && extraVals[21] > extraVals[22]) return json({ error: "Preferred minimum age cannot exceed maximum age." }, 400);
    const baseKeys = ["user_id","full_name","date_of_birth","gender","city","state","country","preferred_language","education","occupation","about_me","visibility","created_for","created_at"];
    const baseVals = [user.id,fullName,dob,gender,city,String(body.state||"").slice(0,100),String(body.country||"India").slice(0,100),language.slice(0,60),String(body.education||"").slice(0,120),String(body.occupation||"").slice(0,120),String(body.about_me||"").slice(0,1000),visibility,String(body.created_for||"Myself").slice(0,40),now];
    const allKeys = baseKeys.concat(extraKeys), allVals = baseVals.concat(extraVals);
    const updates = allKeys.slice(1).filter(k=>k!=="created_at").map(k=>k+"=excluded."+k).join(",");
    await env.db.prepare("INSERT INTO profiles ("+allKeys.join(",")+") VALUES ("+allKeys.map(()=>"?").join(",")+") ON CONFLICT(user_id) DO UPDATE SET "+updates).bind(...allVals).run();
    await env.db.prepare("INSERT INTO member_profiles (user_id, full_name, visibility, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET full_name=excluded.full_name, visibility=excluded.visibility").bind(user.id, fullName, visibility, now).run();
    return json({ ok: true, message: "Profile saved.", visibility });
  }
  if (request.method === "POST" && url.pathname === "/api/interests") {
    const user = await currentUser(request, env.db);
    if (!user) return json({ error: "Please log in." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const target = String(body.to_user_id || "");
    if (!target || target === user.id) return json({ error: "Choose another member." }, 400);
    const exists = await env.db.prepare("SELECT user_id FROM profiles WHERE user_id=? AND visibility='public'").bind(target).first();
    if (!exists) return json({ error: "This profile is not available." }, 404);
    const prior = await env.db.prepare("SELECT id FROM interests WHERE from_user_id=? AND to_user_id=?").bind(user.id, target).first();
    if (prior) return json({ ok: true, message: "Interest already sent." });
    await env.db.prepare("INSERT INTO interests (from_user_id, to_user_id, status, created_at) VALUES (?, ?, 'pending', ?)").bind(user.id, target, new Date().toISOString()).run();
    return json({ ok: true, message: "Interest sent." }, 201);
  }
  if (request.method === "GET" && url.pathname === "/api/interests") {
    const user = await currentUser(request, env.db);
    if (!user) return json({ error: "Please log in." }, 401);
    const incoming = await env.db.prepare("SELECT i.id, i.from_user_id, i.status, i.created_at, p.full_name FROM interests i JOIN profiles p ON p.user_id=i.from_user_id WHERE i.to_user_id=? ORDER BY i.created_at DESC LIMIT 100").bind(user.id).all();
    const outgoing = await env.db.prepare("SELECT i.id, i.to_user_id, i.status, i.created_at, p.full_name FROM interests i JOIN profiles p ON p.user_id=i.to_user_id WHERE i.from_user_id=? ORDER BY i.created_at DESC LIMIT 100").bind(user.id).all();
    return json({ incoming: incoming.results || [], outgoing: outgoing.results || [] });
  }
  if (request.method === "PATCH" && url.pathname === "/api/interests") {
    const user = await currentUser(request, env.db);
    if (!user) return json({ error: "Please log in." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const status = body.status === "accepted" ? "accepted" : body.status === "rejected" ? "rejected" : "";
    const id = Number(body.id);
    if (!id || !status) return json({ error: "Invalid interest update." }, 400);
    const result = await env.db.prepare("UPDATE interests SET status=? WHERE id=? AND to_user_id=? AND status='pending'").bind(status, id, user.id).run();
    if (!result.meta?.changes) return json({ error: "Pending request not found." }, 404);
    return json({ ok: true, status });
  }
  if (request.method === "GET" && url.pathname === "/api/messages") {
    const user = await currentUser(request, env.db);
    if (!user) return json({ error: "Please log in." }, 401);
    const peer = String(url.searchParams.get("with") || "");
    if (!peer) return json({ error: "Select a member." }, 400);
    const allowed = await env.db.prepare("SELECT id FROM interests WHERE status='accepted' AND ((from_user_id=? AND to_user_id=?) OR (from_user_id=? AND to_user_id=?)) LIMIT 1").bind(user.id, peer, peer, user.id).first();
    if (!allowed) return json({ error: "Messaging is available after an interest is accepted." }, 403);
    const rows = await env.db.prepare("SELECT id, sender_id, receiver_id, message_text, created_at FROM messages WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?) ORDER BY created_at ASC LIMIT 200").bind(user.id, peer, peer, user.id).all();
    return json({ messages: rows.results || [] });
  }
  if (request.method === "POST" && url.pathname === "/api/messages") {
    const user = await currentUser(request, env.db);
    if (!user) return json({ error: "Please log in." }, 401);
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON body." }, 400); }
    const peer = String(body.receiver_id || "");
    const message = String(body.message_text || "").trim();
    if (!peer || peer === user.id || !message || message.length > 2000) return json({ error: "Enter a message up to 2,000 characters." }, 400);
    const allowed = await env.db.prepare("SELECT id FROM interests WHERE status='accepted' AND ((from_user_id=? AND to_user_id=?) OR (from_user_id=? AND to_user_id=?)) LIMIT 1").bind(user.id, peer, peer, user.id).first();
    if (!allowed) return json({ error: "Messaging is available after an interest is accepted." }, 403);
    await env.db.prepare("INSERT INTO messages (sender_id, receiver_id, message_text, created_at) VALUES (?, ?, ?, ?)").bind(user.id, peer, message, new Date().toISOString()).run();
    return json({ ok: true }, 201);
  }

  // Wedding car marketplace: isolated tables and routes; existing matrimonial APIs remain unchanged.
  if (request.method === "GET" && url.pathname === "/api/cars") {
    const district = String(url.searchParams.get("district") || "").trim().slice(0,100);
    const type = String(url.searchParams.get("type") || "").trim().slice(0,60);
    const date = String(url.searchParams.get("date") || "");
    const where = ["v.status='active'", "o.status='approved'"];
    const vals = [];
    if (district) { where.push("LOWER(v.district)=LOWER(?)"); vals.push(district); }
    if (type) { where.push("v.vehicle_type=?"); vals.push(type); }
    const rows = await env.db.prepare("SELECT v.id,v.title,v.vehicle_type,v.make_model,v.seats,v.district,v.city,v.price_per_day,v.price_per_km,v.decoration_included,v.description,v.photo_url,o.business_name FROM wedding_vehicles v JOIN wedding_car_owners o ON o.user_id=v.owner_user_id WHERE "+where.join(" AND ")+" ORDER BY v.created_at DESC LIMIT 100").bind(...vals).all();
    return json({ vehicles: rows.results || [] });
  }
  if (request.method === "POST" && url.pathname === "/api/car-owner") {
    const user = await currentUser(request, env.db); if (!user) return json({error:"Please log in to register as a car owner."},401);
    let b; try { b=await request.json(); } catch { return json({error:"Invalid JSON body."},400); }
    const business=String(b.business_name||"").trim(), phone=String(b.phone||"").trim(), district=String(b.district||"").trim(), city=String(b.city||"").trim();
    const address=String(b.address||"").trim(), doc=String(b.document_url||"").trim();
    if (business.length<2||business.length>120||!/^[0-9+() -]{8,20}$/.test(phone)||!district||district.length>100||!city||city.length>100||address.length>250|| (doc && !/^https:\/\//i.test(doc))) return json({error:"Enter valid business, phone, district, city and HTTPS document URL details."},400);
    const existing=await env.db.prepare("SELECT user_id FROM wedding_car_owners WHERE user_id=?").bind(user.id).first();
    if (existing) return json({error:"An owner registration already exists for this account."},409);
    await env.db.prepare("INSERT INTO wedding_car_owners (user_id,business_name,phone,district,city,address,document_url,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'pending',?,?)").bind(user.id,business,phone,district,city,address,doc,new Date().toISOString(),new Date().toISOString()).run();
    return json({ok:true,status:"pending",message:"Owner registration submitted for admin verification."},201);
  }
  if (request.method === "GET" && url.pathname === "/api/car-owner") {
    const user=await currentUser(request,env.db); if(!user)return json({error:"Please log in."},401);
    const owner=await env.db.prepare("SELECT user_id,business_name,phone,district,city,address,document_url,status,created_at FROM wedding_car_owners WHERE user_id=?").bind(user.id).first();
    const vehicles=owner?await env.db.prepare("SELECT * FROM wedding_vehicles WHERE owner_user_id=? ORDER BY created_at DESC").bind(user.id).all():{results:[]};
    const bookings=owner?await env.db.prepare("SELECT b.*,v.title AS vehicle_title FROM wedding_car_bookings b JOIN wedding_vehicles v ON v.id=b.vehicle_id WHERE b.owner_user_id=? ORDER BY b.created_at DESC LIMIT 100").bind(user.id).all():{results:[]};
    return json({owner,vehicles:vehicles.results||[],bookings:bookings.results||[]});
  }
  if (request.method === "POST" && url.pathname === "/api/car-vehicles") {
    const user=await currentUser(request,env.db); if(!user)return json({error:"Please log in."},401);
    const owner=await env.db.prepare("SELECT status FROM wedding_car_owners WHERE user_id=?").bind(user.id).first();
    if(!owner)return json({error:"Register as a car owner first."},403);
    if(owner.status!=="approved")return json({error:"Your owner profile must be approved before adding vehicles."},403);
    let b;try{b=await request.json();}catch{return json({error:"Invalid JSON body."},400);}
    const title=String(b.title||"").trim(), vehicleType=String(b.vehicle_type||""), model=String(b.make_model||"").trim(),district=String(b.district||"").trim(),city=String(b.city||"").trim(),description=String(b.description||"").trim(),photo=String(b.photo_url||"").trim();
    const seats=Number(b.seats),day=Number(b.price_per_day),km=Number(b.price_per_km);
    if(title.length<3||title.length>100||!["Luxury","Premium","SUV","Sedan","Vintage","Bus","Tempo Traveller","Other"].includes(vehicleType)||model.length<2||model.length>100||!district||district.length>100||!city||city.length>100||!Number.isInteger(seats)||seats<1||seats>60||!Number.isFinite(day)||day<0||day>10000000||!Number.isFinite(km)||km<0||km>100000||description.length>1000||(photo&&!/^https:\/\//i.test(photo)))return json({error:"Please check vehicle details, pricing and HTTPS photo URL."},400);
    const id=randomId(16),now=new Date().toISOString();
    await env.db.prepare("INSERT INTO wedding_vehicles (id,owner_user_id,title,vehicle_type,make_model,seats,district,city,price_per_day,price_per_km,decoration_included,description,photo_url,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'active',?,?)").bind(id,user.id,title,vehicleType,model,seats,district,city,day,km,b.decoration_included?1:0,description,photo,now,now).run();
    return json({ok:true,id},201);
  }
  if (request.method === "POST" && url.pathname === "/api/car-bookings") {
    const user=await currentUser(request,env.db);if(!user)return json({error:"Please log in to request a booking."},401);
    let b;try{b=await request.json();}catch{return json({error:"Invalid JSON body."},400);}
    const vehicleId=String(b.vehicle_id||""),date=String(b.wedding_date||""),district=String(b.district||"").trim(),city=String(b.city||"").trim(),venue=String(b.venue||"").trim(),hours=Number(b.hours||1),payment=String(b.payment_method||"");
    if(!vehicleId||!/^\d{4}-\d{2}-\d{2}$/.test(date)||date<new Date().toISOString().slice(0,10)||!district||!city||venue.length>250||!Number.isInteger(hours)||hours<1||hours>48||!["online","direct"].includes(payment))return json({error:"Enter a future wedding date, location, duration and valid payment preference."},400);
    const vehicle=await env.db.prepare("SELECT v.id,v.owner_user_id,v.price_per_day,v.status,o.status AS owner_status FROM wedding_vehicles v JOIN wedding_car_owners o ON o.user_id=v.owner_user_id WHERE v.id=?").bind(vehicleId).first();
    if(!vehicle||vehicle.status!=="active"||vehicle.owner_status!=="approved")return json({error:"This vehicle is not available for booking."},404);
    if(vehicle.owner_user_id===user.id)return json({error:"You cannot book your own vehicle."},400);
    const prior=await env.db.prepare("SELECT id FROM wedding_car_bookings WHERE vehicle_id=? AND wedding_date=? AND status IN ('pending','confirmed')").bind(vehicleId,date).first();
    if(prior)return json({error:"A booking request already exists for this vehicle and date. Contact the owner for availability."},409);
    const id=randomId(16),now=new Date().toISOString();
    await env.db.prepare("INSERT INTO wedding_car_bookings (id,vehicle_id,owner_user_id,customer_user_id,wedding_date,district,city,venue,hours,payment_method,payment_status,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,'pending','pending',?,?)").bind(id,vehicleId,vehicle.owner_user_id,user.id,date,district,city,venue,hours,payment,now,now).run();
    return json({ok:true,id,status:"pending",payment_status:"pending",message:payment==="online"?"Booking request saved. Online payment gateway is not connected yet; payment remains pending until a provider is configured.":"Booking request saved. Payment will be arranged directly with the owner."},201);
  }
  if (request.method === "GET" && url.pathname === "/api/my-car-bookings") {
    const user=await currentUser(request,env.db);if(!user)return json({error:"Please log in."},401);
    const rows=await env.db.prepare("SELECT b.*,v.title AS vehicle_title,v.make_model,o.business_name FROM wedding_car_bookings b JOIN wedding_vehicles v ON v.id=b.vehicle_id JOIN wedding_car_owners o ON o.user_id=b.owner_user_id WHERE b.customer_user_id=? ORDER BY b.created_at DESC LIMIT 100").bind(user.id).all();
    return json({bookings:rows.results||[]});
  }
  if (request.method === "PATCH" && url.pathname === "/api/car-bookings") {
    const user=await currentUser(request,env.db);if(!user)return json({error:"Please log in."},401);
    let b;try{b=await request.json();}catch{return json({error:"Invalid JSON body."},400);}
    const id=String(b.id||""),status=["confirmed","declined","completed","cancelled"].includes(b.status)?b.status:"";
    if(!id||!status)return json({error:"Invalid booking update."},400);
    const row=await env.db.prepare("SELECT id,status FROM wedding_car_bookings WHERE id=? AND owner_user_id=?").bind(id,user.id).first();
    if(!row||row.status!=="pending"&&status!=="completed")return json({error:"Booking not found or transition not allowed."},404);
    await env.db.prepare("UPDATE wedding_car_bookings SET status=?,updated_at=? WHERE id=? AND owner_user_id=?").bind(status,new Date().toISOString(),id,user.id).run();
    return json({ok:true,status});
  }
  if (request.method === "GET" && url.pathname === "/api/admin/car-marketplace") {
    const user=await currentUser(request,env.db);if(!user)return json({error:"Please log in."},401);
    const role=await env.db.prepare("SELECT user_id FROM admin_roles WHERE user_id=?").bind(user.id).first();if(!role)return json({error:"Admin access required."},403);
    const owners=await env.db.prepare("SELECT user_id,business_name,phone,district,city,address,document_url,status,created_at FROM wedding_car_owners ORDER BY created_at DESC LIMIT 200").all();
    const bookings=await env.db.prepare("SELECT b.id,b.wedding_date,b.status,b.payment_method,b.payment_status,v.title AS vehicle_title,o.business_name FROM wedding_car_bookings b JOIN wedding_vehicles v ON v.id=b.vehicle_id JOIN wedding_car_owners o ON o.user_id=b.owner_user_id ORDER BY b.created_at DESC LIMIT 100").all();
    return json({owners:owners.results||[],bookings:bookings.results||[]});
  }
  if (request.method === "PATCH" && url.pathname === "/api/admin/car-owners") {
    const user=await currentUser(request,env.db);if(!user)return json({error:"Please log in."},401);
    const role=await env.db.prepare("SELECT user_id FROM admin_roles WHERE user_id=?").bind(user.id).first();if(!role)return json({error:"Admin access required."},403);
    let b;try{b=await request.json();}catch{return json({error:"Invalid JSON body."},400);}
    const status=["approved","rejected","suspended"].includes(b.status)?b.status:"",ownerId=String(b.user_id||"");
    if(!status||!ownerId)return json({error:"Invalid owner moderation update."},400);
    await env.db.prepare("UPDATE wedding_car_owners SET status=?,updated_at=? WHERE user_id=?").bind(status,new Date().toISOString(),ownerId).run();
    return json({ok:true,status});
  }
  if (url.pathname.startsWith("/api/")) return json({ error: "API endpoint not found." }, 404);
  return null;
}
function welcomePage(user) {
  const safeName = String(user.full_name || user.email).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>My Jeevan Saathi</title><style>body{font:16px Arial;background:#f5f8fa;color:#173b59;margin:0;padding:8vh 7vw}.card{max-width:680px;margin:auto;background:white;border-radius:14px;padding:36px;box-shadow:0 12px 40px #173b5915}a,button{background:#176ca5;color:white;padding:12px 18px;border:0;border-radius:7px;text-decoration:none;cursor:pointer}p{line-height:1.7;color:#647482}</style><div class="card"><h1>Welcome, ${safeName}!</h1><p>Your Jeevan Saathi account is active. Your profile starts private. Return to the homepage and choose My account to complete your profile, publish it to member search, manage interest requests and message members after an interest is accepted. Photo upload and admin moderation are not enabled yet.</p><a href="/">Back to homepage</a> <button id="logout">Log out</button></div><script>document.getElementById('logout').onclick=async()=>{await fetch('/api/logout',{method:'POST',credentials:'same-origin'});location.href='/'};</script></html>`, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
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
      console.error("Worker request failed:", url.pathname, error?.name || "Error", error?.message || "Unknown error", error?.stack || "");
      return json({ error: "Unexpected server error." }, 500);
    }
  }
};
