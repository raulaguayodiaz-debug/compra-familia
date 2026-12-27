// =====================================================================================
// LISTA DE LA COMPRA \u2014 todo en un archivo (app + API + base de datos D1)
// P\u00e9galo entero en el editor de tu Worker de Cloudflare. Ver LEEME-movil.md
// Requiere: base de datos D1 enlazada con el nombre DB, y las variables TEAM_DOMAIN y POLICY_AUD.
// =====================================================================================
// Lista de la compra: API + base de datos D1 en un solo Worker de Cloudflare.
// - La identidad la da Cloudflare Access (el usuario entra con un c\u00f3digo que llega a su correo).
// - Aqu\u00ed se comprueba el token de Access y se aplican las mismas reglas que ten\u00eda Firebase.
// - Los datos tienen la misma forma de "\u00e1rbol JSON" que usaba la app (\u2026/listas/<id>/items.json, etc.).

const MAX_DOC = 1_500_000;          // D1 admite filas de hasta 2 MB; dejamos margen
const MAX_BODY = 6_000_000;
const COLLS = new Set(["items", "prices", "tickets", "trash", "pantry"]);
const SEG_OK = /^[^\/.#$\[\]]{1,200}$/;
const BAD_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CODE_OK = /^[A-Za-z0-9]{16,40}$/;
const DAY = 86400000;

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return serveStatic(request);
    try { return await handleApi(request, env, url, ctx); }
    catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.error(e);
      return json({ error: "Error interno" }, 500);
    }
  }
};

// ---------------------------------------------------------------- identidad (Cloudflare Access)
async function mkUser(email, via) {
  email = String(email || "").trim().toLowerCase();
  if (!email) throw new HttpError(401, "Sin correo");
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("lista-compra:" + email));
  const hex = [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return { email, via: via || "", uid: "u" + hex.slice(0, 27) };   // identificador estable de 28 caracteres
}
let jwks = null, jwksAt = 0;
const okTokens = new Map();
async function getKeys(env, force) {
  if (!force && jwks && Date.now() - jwksAt < 3600_000) return jwks;
  const r = await fetch(env.TEAM_DOMAIN.replace(/\/$/, "") + "/cdn-cgi/access/certs");
  if (!r.ok) throw new HttpError(502, "No se pudieron obtener las claves de Access");
  jwks = (await r.json()).keys || []; jwksAt = Date.now();
  return jwks;
}
function b64u(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
}
async function verifyAccessJwt(token, env) {
  const cached = okTokens.get(token);
  if (cached && cached.exp * 1000 > Date.now()) return cached;
  const parts = token.split(".");
  if (parts.length !== 3) throw new HttpError(401, "Token no v\u00e1lido");
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64u(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64u(parts[1])));
  } catch { throw new HttpError(401, "Token no v\u00e1lido"); }
  if (header.alg !== "RS256") throw new HttpError(401, "Token no v\u00e1lido");
  let jwk = (await getKeys(env, false)).find((k) => k.kid === header.kid);
  if (!jwk) jwk = (await getKeys(env, true)).find((k) => k.kid === header.kid);
  if (!jwk) throw new HttpError(401, "Token no v\u00e1lido");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64u(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
  if (!ok) throw new HttpError(401, "Token no v\u00e1lido");
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(env.POLICY_AUD)) throw new HttpError(401, "Token no v\u00e1lido");
  if (payload.iss !== env.TEAM_DOMAIN.replace(/\/$/, "")) throw new HttpError(401, "Token no v\u00e1lido");
  if (!(payload.exp * 1000 > Date.now()) || !payload.email) throw new HttpError(401, "Sesi\u00f3n caducada");
  okTokens.set(token, payload);
  if (okTokens.size > 200) okTokens.clear();
  return payload;
}
// ---------------------------------------------------------------- sesi\u00f3n con el "c\u00f3digo de la familia"
// Sin correos ni contrase\u00f1as guardadas: quien conoce el c\u00f3digo escribe su correo y recibe una cookie firmada (1 a\u00f1o).
const COOKIE = "lc_session";
const SESSION_DAYS = 365;
const RL_WINDOW = 15 * 60 * 1000;
let hmacKey = null, hmacFor = "";
async function sessionKey(env) {
  const secret = env.SESSION_SECRET || env.FAMILY_CODE;
  if (!secret) return null;
  if (hmacKey && hmacFor === secret) return hmacKey;
  hmacKey = await crypto.subtle.importKey("raw", new TextEncoder().encode("lista-compra-session:" + secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  hmacFor = secret;
  return hmacKey;
}
const b64uEnc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function makeSession(env, email) {
  const payload = b64uEnc(new TextEncoder().encode(JSON.stringify({ e: email, x: Math.floor(Date.now() / 1000) + SESSION_DAYS * 86400 })));
  const sig = await crypto.subtle.sign("HMAC", await sessionKey(env), new TextEncoder().encode(payload));
  return payload + "." + b64uEnc(sig);
}
async function readSession(request, env) {
  const key = await sessionKey(env);
  if (!key) return null;
  const m = (request.headers.get("Cookie") || "").match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)"));
  if (!m) return null;
  const parts = m[1].split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  let ok = false;
  try { ok = await crypto.subtle.verify("HMAC", key, b64u(parts[1]), new TextEncoder().encode(parts[0])); } catch { return null; }
  if (!ok) return null;
  let d; try { d = JSON.parse(new TextDecoder().decode(b64u(parts[0]))); } catch { return null; }
  if (!d || typeof d.e !== "string" || !(d.x > Date.now() / 1000)) return null;
  return d.e;
}
async function sameSecret(a, b) {                      // comparaci\u00f3n en tiempo constante
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([crypto.subtle.digest("SHA-256", enc.encode(a)), crypto.subtle.digest("SHA-256", enc.encode(b))]);
  const x = new Uint8Array(ha), y = new Uint8Array(hb);
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}
async function tooMany(env, key, max) {
  const { data } = await getDoc(env, "_rl", key);
  return !!(data && data.n >= max && Date.now() - data.t < RL_WINDOW);
}
async function bump(env, key) {
  await mutate(env, "_rl", key, (root) => { const now = Date.now(); if (!root.t || now - root.t > RL_WINDOW) { root.n = 0; root.t = now; } root.n += 1; });
}
async function login(request, env) {
  if (!env.FAMILY_CODE) throw new HttpError(500, "Falta configurar el c\u00f3digo de la familia (variable FAMILY_CODE)");
  if (String(env.FAMILY_CODE).length < 10) throw new HttpError(500, "El c\u00f3digo de la familia es demasiado corto (m\u00ednimo 10 caracteres)");
  const ip = (request.headers.get("CF-Connecting-IP") || "local").replace(/[^0-9a-fA-F:.]/g, "").slice(0, 45) || "local";
  const ipKey = "ip:" + ip;
  if ((await tooMany(env, ipKey, 8)) || (await tooMany(env, "global", 60))) throw new HttpError(429, "Demasiados intentos. Espera 15 minutos.");
  const b = await readBody(request, 2000);
  const email = String((b && b.email) || "").trim().toLowerCase(), code = String((b && b.code) || "");
  if (email.length > 200 || !/^[^@\s]{1,100}@[^@\s]{1,100}\.[^@\s]{2,}$/.test(email)) throw new HttpError(400, "Escribe un correo v\u00e1lido");
  if (!(await sameSecret(code, String(env.FAMILY_CODE)))) {
    await bump(env, ipKey); await bump(env, "global");
    throw new HttpError(403, "C\u00f3digo incorrecto");
  }
  await env.DB.prepare("DELETE FROM docs WHERE list_id = '_rl' AND name = ?1").bind(ipKey).run();
  const secure = env.DEV_MODE === "1" ? "" : "; Secure";
  return new Response(JSON.stringify({ ok: true }), { headers: {
    "Content-Type": "application/json", "Cache-Control": "no-store",
    "Set-Cookie": `${COOKIE}=${await makeSession(env, email)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure}`
  } });
}
function logout(env) {
  const secure = env.DEV_MODE === "1" ? "" : "; Secure";
  return new Response(JSON.stringify({ ok: true }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store", "Set-Cookie": `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}` } });
}

async function getUser(request, env, ctx) {
  // Solo para pruebas en local (DEV_MODE=1). En producci\u00f3n no existe esta variable.
  if (env.DEV_MODE === "1") { const e = request.headers.get("x-test-email"); if (e) return mkUser(e, "dev"); }
  // 1) C\u00f3digo de la familia: cookie de sesi\u00f3n firmada
  const sess = await readSession(request, env);
  if (sess) return mkUser(sess, "codigo");
  // 2) Cloudflare Access (opcional): le dice al Worker qui\u00e9n ha entrado
  if (ctx && ctx.access) {
    try { const id = await ctx.access.getIdentity(); if (id && id.email) return mkUser(id.email, "access"); } catch (e) { /* se prueba el token */ }
  }
  // 3) Access con token: comprobar el token con TEAM_DOMAIN y POLICY_AUD
  const accessCfg = env.TEAM_DOMAIN && env.POLICY_AUD && !/PEGA-AQUI|TU-EQUIPO/.test(env.TEAM_DOMAIN + env.POLICY_AUD);
  if (!accessCfg) {
    if (!env.FAMILY_CODE) throw new HttpError(500, "Falta configurar el acceso: define la variable FAMILY_CODE (c\u00f3digo de la familia)");
    throw new HttpError(401, "No autenticado");
  }
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!token) throw new HttpError(401, "No autenticado");
  return mkUser((await verifyAccessJwt(token, env)).email, "jwt");
}

// ---------------------------------------------------------------- documentos en D1
async function getRow(env, lid, name) {
  return await env.DB.prepare("SELECT data, rev FROM docs WHERE list_id = ?1 AND name = ?2").bind(lid, name).first();
}
async function getDoc(env, lid, name) {
  const row = await getRow(env, lid, name);
  return row ? { data: JSON.parse(row.data), rev: row.rev } : { data: null, rev: 0 };
}
async function saveDoc(env, lid, name, data, rev) {
  const s = JSON.stringify(data);
  if (s.length > MAX_DOC) throw new HttpError(413, "Los datos de esta lista ya son demasiado grandes");
  const now = Date.now();
  const r = rev === 0
    ? await env.DB.prepare("INSERT OR IGNORE INTO docs (list_id, name, data, rev, updated_at) VALUES (?1, ?2, ?3, 1, ?4)").bind(lid, name, s, now).run()
    : await env.DB.prepare("UPDATE docs SET data = ?3, rev = rev + 1, updated_at = ?4 WHERE list_id = ?1 AND name = ?2 AND rev = ?5").bind(lid, name, s, now, rev).run();
  return r.meta.changes === 1;
}
// Lee-modifica-guarda con control de versi\u00f3n (si dos personas escriben a la vez, se reintenta)
async function mutate(env, lid, name, fn) {
  for (let i = 0; i < 6; i++) {
    const { data, rev } = await getDoc(env, lid, name);
    const root = data && typeof data === "object" ? data : {};
    const result = fn(root);
    if (await saveDoc(env, lid, name, root, rev)) return result;
  }
  throw new HttpError(409, "Conflicto de edici\u00f3n, vuelve a intentarlo");
}

// ---------------------------------------------------------------- \u00e1rbol JSON (mismo comportamiento que Firebase)
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function normalize(v) {            // los arrays pasan a objetos con \u00edndices y se quitan los null, como hac\u00eda Firebase
  if (Array.isArray(v)) { const o = {}; v.forEach((x, i) => { const n = normalize(x); if (n !== null) o[i] = n; }); return o; }
  if (v && typeof v === "object") { const o = {}; for (const k of Object.keys(v)) { if (BAD_KEYS.has(k)) continue; const n = normalize(v[k]); if (n !== null) o[k] = n; } return o; }
  return v === undefined ? null : v;
}
function getAt(root, rest) {
  let n = root;
  for (const k of rest) { if (n === null || typeof n !== "object" || !own(n, k)) return null; n = n[k]; }
  return n;
}
function ensureAt(root, rest) {
  let n = root;
  for (const k of rest) { if (!own(n, k) || n[k] === null || typeof n[k] !== "object") n[k] = {}; n = n[k]; }
  return n;
}
function delAt(root, rest) {
  let n = root;
  for (let i = 0; i < rest.length - 1; i++) { if (!own(n, rest[i]) || typeof n[rest[i]] !== "object") return; n = n[rest[i]]; }
  delete n[rest[rest.length - 1]];
}
function pushId() {
  const r = crypto.getRandomValues(new Uint8Array(6));
  return Date.now().toString(36).padStart(9, "0") + [...r].map((b) => (b % 36).toString(36)).join("");
}
async function readBody(request, max = MAX_BODY) {
  if (Number(request.headers.get("content-length") || 0) > max) throw new HttpError(413, "Petici\u00f3n demasiado grande");
  const t = await request.text();
  if (t.length > max) throw new HttpError(413, "Petici\u00f3n demasiado grande");
  try { return JSON.parse(t); } catch { throw new HttpError(400, "JSON no v\u00e1lido"); }
}

// ---------------------------------------------------------------- rutas
async function handleApi(request, env, url, ctx) {
  // Las escrituras solo se aceptan desde la propia web (protege de peticiones lanzadas desde otras p\u00e1ginas)
  if (request.method !== "GET") {
    const o = request.headers.get("Origin");
    if (o && new URL(o).host !== url.host) throw new HttpError(403, "Origen no permitido");
  }
  const path = url.pathname.slice(5);               // sin "/api/"
  if (path === "login" && request.method === "POST") return login(request, env);
  if (path === "logout" && request.method === "POST") return logout(env);
  // Diagn\u00f3stico sencillo (solo indica si cada pieza est\u00e1 en su sitio; no revela datos)
  if (path === "diag") return json({ access: !!(ctx && ctx.access), jwtHeader: !!request.headers.get("Cf-Access-Jwt-Assertion"), variables: !!(env.TEAM_DOMAIN && env.POLICY_AUD && !/PEGA-AQUI|TU-EQUIPO/.test(env.TEAM_DOMAIN + env.POLICY_AUD)), baseDeDatos: !!env.DB, codigoFamilia: !!env.FAMILY_CODE, sesion: !!(await readSession(request, env)) });
  const user = await getUser(request, env, ctx);
  if (path === "me") return json({ uid: user.uid, email: user.email, via: user.via });
  if (path === "import" && request.method === "POST") return importData(request, env, user);
  if (path.startsWith("db/")) return dbApi(request, env, user, path.slice(3));
  throw new HttpError(404, "No existe");
}

async function dbApi(request, env, user, raw) {
  const method = request.method;
  const segs = raw.replace(/\.json$/, "").split("/").filter(Boolean).map((s) => { try { return decodeURIComponent(s); } catch { throw new HttpError(400, "Ruta no v\u00e1lida"); } });
  if (!segs.length || segs.some((s) => !SEG_OK.test(s) || BAD_KEYS.has(s))) throw new HttpError(400, "Ruta no v\u00e1lida");
  if (!["GET", "PUT", "PATCH", "POST", "DELETE"].includes(method)) throw new HttpError(405, "M\u00e9todo no permitido");
  if (segs[0] === "invites") return invitesApi(request, env, user, segs.slice(1));
  if (segs[0] !== "listas" || segs.length < 3) throw new HttpError(404, "No existe");

  const lid = segs[1], name = segs[2], rest = segs.slice(3);
  const owner = lid === user.uid;
  let member = false;
  if (!owner) {
    const m = (await getDoc(env, lid, "members")).data;
    member = !!(m && own(m, user.uid));
  }
  const canAccess = owner || member;

  if (method === "GET") {
    if (!canAccess) throw new HttpError(403, "Sin permiso");
    const row = await getRow(env, lid, name);
    if (!row) return new Response("null", { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
    if (!rest.length) return new Response(row.data, { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
    return json(getAt(JSON.parse(row.data), rest));
  }

  // ---- permisos de escritura (equivalen a las reglas de Firebase)
  let body = null;
  if (method !== "DELETE") body = await readBody(request);
  if (COLLS.has(name)) {
    if (!canAccess) throw new HttpError(403, "Sin permiso");
  } else if (name === "invite") {
    if (!owner) throw new HttpError(403, "Solo el propietario puede invitar");
    if (method !== "DELETE" && !(body && typeof body.code === "string" && CODE_OK.test(body.code) && typeof body.exp === "number"))
      throw new HttpError(400, "Invitaci\u00f3n no v\u00e1lida");
  } else if (name === "members") {
    if (rest.length !== 1) throw new HttpError(400, "Ruta no v\u00e1lida");
    const muid = rest[0];
    if (owner) { /* el propietario puede a\u00f1adir o quitar miembros */ }
    else if (muid === user.uid && method === "DELETE") { /* salir de una lista */ }
    else if (muid === user.uid && method === "PUT") {
      const ok = body && typeof body === "object" && typeof body.code === "string" && CODE_OK.test(body.code) &&
        typeof body.at === "number" && (body.email === undefined || (typeof body.email === "string" && body.email.length < 200)) &&
        Object.keys(body).every((k) => ["code", "at", "email"].includes(k));
      if (!ok) throw new HttpError(400, "Datos no v\u00e1lidos");
      const inv = (await getDoc(env, "_inv", body.code)).data;
      if (!inv || inv.list !== lid || !(inv.exp > Date.now())) throw new HttpError(403, "La invitaci\u00f3n no existe o ha caducado");
    } else throw new HttpError(403, "Sin permiso");
  } else throw new HttpError(404, "No existe");

  // ---- aplicar la escritura
  if (method === "POST") {
    if (rest.length) throw new HttpError(400, "Ruta no v\u00e1lida");
    const id = pushId(), val = normalize(body);
    await mutate(env, lid, name, (root) => { root[id] = val; });
    return json({ name: id });
  }
  if (method === "PUT") {
    const val = normalize(body);
    if (!rest.length) { if (val === null || typeof val !== "object") throw new HttpError(400, "Datos no v\u00e1lidos"); await mutate(env, lid, name, (root) => { for (const k of Object.keys(root)) delete root[k]; Object.assign(root, val); }); }
    else await mutate(env, lid, name, (root) => { const par = ensureAt(root, rest.slice(0, -1)); par[rest[rest.length - 1]] = val; });
    return json(body);
  }
  if (method === "PATCH") {
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new HttpError(400, "Datos no v\u00e1lidos");
    await mutate(env, lid, name, (root) => {
      const target = ensureAt(root, rest);
      for (const k of Object.keys(body)) {
        if (!SEG_OK.test(k) || BAD_KEYS.has(k)) continue;
        const v = normalize(body[k]);
        if (v === null) delete target[k]; else target[k] = v;
      }
    });
    return json(body);
  }
  // DELETE
  if (!rest.length) await mutate(env, lid, name, (root) => { for (const k of Object.keys(root)) delete root[k]; });
  else await mutate(env, lid, name, (root) => { delAt(root, rest); });
  return json(null);
}

async function invitesApi(request, env, user, rest) {
  const method = request.method;
  if (rest.length !== 1 || !CODE_OK.test(rest[0])) throw new HttpError(400, "C\u00f3digo no v\u00e1lido");
  const code = rest[0];
  if (method === "GET") {
    const inv = (await getDoc(env, "_inv", code)).data;
    return json(inv || null);
  }
  if (method === "PUT") {
    const b = await readBody(request, 10_000), now = Date.now();
    const ok = b && b.by === user.uid && b.list === user.uid && typeof b.exp === "number" && b.exp > now && b.exp < now + 8 * DAY &&
      Object.keys(b).every((k) => ["by", "list", "exp"].includes(k));
    if (!ok) throw new HttpError(403, "Invitaci\u00f3n no permitida");
    await mutate(env, "_inv", code, (root) => { for (const k of Object.keys(root)) delete root[k]; root.by = b.by; root.list = b.list; root.exp = b.exp; });
    return json(b);
  }
  if (method === "DELETE") {
    const inv = (await getDoc(env, "_inv", code)).data;
    if (!inv || inv.by !== user.uid) throw new HttpError(403, "Sin permiso");
    await env.DB.prepare("DELETE FROM docs WHERE list_id = '_inv' AND name = ?1").bind(code).run();
    return json(null);
  }
  throw new HttpError(405, "M\u00e9todo no permitido");
}

// Importa los datos exportados de Firebase a la lista personal de quien lo ejecuta
async function importData(request, env, user) {
  const body = await readBody(request, MAX_BODY);
  if (!body || typeof body !== "object") throw new HttpError(400, "Datos no v\u00e1lidos");
  const counts = {};
  for (const name of COLLS) {
    const inc = body[name];
    if (!inc || typeof inc !== "object") continue;
    const val = normalize(inc);
    await mutate(env, user.uid, name, (root) => { Object.assign(root, val); });
    counts[name] = Object.keys(val).length;
  }
  return json({ ok: true, counts });
}

// ================================================================================================
// ARCHIVOS DE LA APP (van dentro del propio Worker, as\u00ed no hace falta subir nada m\u00e1s)
// ================================================================================================
const SECURITY_HEADERS = {
  "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob: https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' blob: data: https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://tessdata.projectnaptha.com; worker-src 'self' blob:; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(self), microphone=(), geolocation=(), payment=()",
  "Cross-Origin-Opener-Policy": "same-origin"
};
const FILES = {
  "/index.html": { t: "text/html; charset=utf-8", c: "no-cache", b: [
    "<!DOCTYPE html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n<title>Lista de la compra familiar</title>\n<meta name=\"theme-color\" content=\"#10b981\">\n<meta name=\"referrer\" content=",
    "\"no-referrer\">\n<link rel=\"manifest\" href=\"manifest.webmanifest\" crossorigin=\"use-credentials\">\n<link rel=\"icon\" type=\"image/png\" href=\"icon-192.png\">\n<link rel=\"apple-touch-icon\" h",
    "ref=\"icon-192.png\">\n<meta name=\"mobile-web-app-capable\" content=\"yes\">\n<meta name=\"apple-mobile-web-app-capable\" content=\"yes\">\n<meta name=\"apple-mobile-web-app-title\" content=\"Com",
    "pra\">\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n<link href=\"https://fonts.googleapis.com/css2",
    "?family=Nunito:wght@500;600;700;800;900&display=swap\" rel=\"stylesheet\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, viewport-fit=cover\">\n<!-- Librer\u00eda PDF.j",
    "s para leer tickets en PDF directamente en el navegador -->\n<style>\n:root{--bg:#f3f5f9;--card:#ffffff;--text:#16202a;--muted:#6f7c8a;--accent:#10b981;--accent2:#0ea5a4;--accent-t:#",
    "fff;--line:#e6eaf0;--tint:#eaf7f2;--danger:#e5484d;--dsoft:#fdeceb;--shadow:0 1px 2px rgba(20,30,50,.06),0 6px 18px rgba(20,30,50,.06);--vvh:100dvh;--kb-offset:0px}\n@media (prefers",
    "-color-scheme:dark){:root{--bg:#0d1210;--card:#17201c;--text:#eaf2ee;--muted:#8fa399;--accent:#34d399;--accent2:#2dd4bf;--accent-t:#06231a;--line:#26332d;--tint:#1d2e27;--danger:#f",
    "f7b80;--dsoft:#3a2224;--shadow:0 1px 2px rgba(0,0,0,.4),0 6px 18px rgba(0,0,0,.3)}}\n*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}\nhtml,body{margin:0;min-height:v",
    "ar(--vvh);background:var(--bg);color:var(--text);font:16px/1.4 system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif}\n.hero{background:linear-gradient(135deg,#10b981 0%,#0ea5a4 55%,",
    "#0891b2 100%);color:#fff;padding:calc(env(safe-area-inset-top,0px) + 26px) 20px 56px;border-radius:0 0 32px 32px}\n.hero .in{max-width:560px;margin:0 auto}\n.hero-top{display:flex;al",
    "ign-items:flex-start;justify-content:space-between;gap:10px;flex-wrap:wrap}\nh1{font-size:28px;font-weight:800;letter-spacing:-.5px;margin:0 0 4px}\n.sub{margin:0;opacity:.9;font-siz",
    "e:14.5px}\n.user-row{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin-top:2px;font-size:13.5px}\n.user-email{opacity:.92;font-weight:600;word-break:break-all}\n.logout-li",
    "nk{background:rgba(255,255,255,.22);color:#fff;border:1px solid rgba(255,255,255,.35);border-radius:999px;padding:3px 11px;font-weight:700;font-size:12.5px}\n.logout-link:active{tra",
    "nsform:scale(.95)}\n.hero-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}\n.hero-badges{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-top:14px}\n.count",
    ",.total-pill{display:inline-flex;align-items:center;gap:5px;background:rgba(255,255,255,.22);backdrop-filter:blur(6px);padding:6px 14px;border-radius:999px;font-weight:700;font-siz",
    "e:13.5px}\n.total-pill{background:rgba(6,35,26,.28);border:1px solid rgba(255,255,255,.25)}\n.count:empty,.total-pill:empty{display:none}\n.clear-all-btn{margin-left:auto;display:inli",
    "ne-flex;align-items:center;gap:5px;background:rgba(229,72,77,.28);color:#fff;border:1px solid rgba(255,255,255,.35);backdrop-filter:blur(6px);padding:6px 13px;border-radius:999px;f",
    "ont-weight:700;font-size:13px;transition:transform .12s,background .15s}\n.clear-all-btn:hover{background:rgba(229,72,77,.48)}\n.clear-all-btn:active{transform:scale(.94)}\n.clear-all",
    "-btn[hidden]{display:none}\n.clear-all-btn svg{width:15px;height:15px}\n.ticket-btn{flex:0 0 auto;display:inline-flex;align-items:center;gap:6px;background:rgba(255,255,255,.22);colo",
    "r:#fff;border:1px solid rgba(255,255,255,.35);backdrop-filter:blur(6px);padding:9px 13px;border-radius:16px;font-weight:700;font-size:13.5px;transition:transform .12s,background .1",
    "5s}\n.ticket-btn:hover{background:rgba(255,255,255,.3)}\n.ticket-btn:active{transform:scale(.95)}\nmain{max-width:560px;margin:-30px auto 0;padding:0 14px calc(190px + var(--kb-offset",
    "))}\nul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:10px}\nli{display:flex;align-items:center;gap:10px;background:var(--card);border-radius:20px;padding",
    ":10px 8px 10px 10px;box-shadow:var(--shadow);transition:opacity .2s,background .2s,transform .15s}\nli.bought{opacity:.68;background:var(--bg);border:1px dashed var(--line);box-shad",
    "ow:none}\nli.bought span.t{text-decoration:line-through;color:var(--muted)}\nli.bought .ic{opacity:.75}\nli.bought .q{opacity:.75}\n\n/* Bot\u00f3n circular de tick para marcar como comprado",
    " */\n.chk{flex:0 0 34px;width:34px;height:34px;border-radius:50%;border:2.2px solid var(--muted);background:transparent;color:transparent;display:flex;align-items:center;justify-con",
    "tent:center;padding:0;transition:all .15s ease}\n.chk svg{width:17px;height:17px;stroke-width:3}\n.chk:hover{border-color:var(--accent);background:var(--tint)}\n.chk:active{transform:",
    "scale(.88)}\nli.bought .chk{border-color:var(--accent);background:linear-gradient(135deg,var(--accent),var(--accent2));color:var(--accent-t)}\n\n.ic{flex:0 0 46px;width:46px;height:46",
    "px;border-radius:15px;background:var(--tint);display:flex;align-items:center;justify-content:center;font-size:25px;line-height:1}\n.item-info{flex:1;min-width:0;display:flex;flex-di",
    "rection:column;gap:2px;cursor:pointer}\nli span.t{font-weight:600;font-size:17px;word-break:break-word;line-height:1.25}\n.meta-row{display:flex;flex-wrap:wrap;align-items:center;gap",
    ":6px}\n.q{background:var(--tint);color:var(--accent);border-radius:999px;padding:4px 11px;font-size:13.5px;font-weight:800;white-space:nowrap}\n.p-tag{font-size:12.5px;font-weight:70",
    "0;color:var(--muted);background:var(--bg);padding:2px 8px;border-radius:8px;white-space:nowrap}\n.p-tag.has-price{color:var(--accent2);background:var(--tint)}\nbutton{font:inherit;cu",
    "rsor:pointer}\n.ed,.del{border:0;border-radius:50%;width:40px;height:40px;padding:0;display:flex;align-items:center;justify-content:center;flex:0 0 auto;transition:transform .12s,ba",
    "ckground .12s}\n.ed{background:transparent;color:var(--muted)}\n.del{background:var(--dsoft);color:var(--danger)}\n.ed svg,.del svg{width:19px;height:19px}\n.ed:active,.del:active{tran",
    "sform:scale(.88)}\n.msg{color:var(--muted);text-align:center;padding:36px 12px;background:var(--card);border-radius:20px;box-shadow:var(--shadow);margin-bottom:10px}\n.msg:empty{disp",
    "lay:none}\n.err{color:var(--danger)}\n\n/* Barra inferior adaptable al teclado */\n.addbar{position:fixed;left:0;right:0;bottom:var(--kb-offset);padding:10px 12px calc(10px + env(safe-",
    "area-inset-bottom,0px));background:linear-gradient(to top,var(--bg) 68%,transparent);z-index:5;transition:bottom .12s ease-out}\n.add{position:relative;max-width:560px;margin:0 auto",
    ";display:flex;flex-direction:column;gap:8px;background:var(--card);padding:8px;border-radius:24px;box-shadow:0 8px 30px rgba(20,30,50,.18);border:1px solid var(--line)}\nbody.keyboa",
    "rd-open .add{padding:6px;gap:6px;border-radius:20px}\ninput{font:inherit;color:var(--text);background:var(--bg);border:2px solid transparent;border-radius:16px;padding:13px 14px;min",
    "-width:0;outline:none;transition:border-color .15s}\ninput:focus{border-color:var(--accent)}\n#txt{flex:none;width:100%}\nbody.keyboard-open #txt{padding:10px 12px;border-radius:13px;",
    "font-size:15.5px}\n.row2{display:flex;gap:8px}\n.qty{flex:0 0 68px;text-align:center;padding:13px 4px}\n.unit{flex:0 0 74px;font:inherit;color:var(--text);background:var(--bg);border:",
    "2px solid transparent;border-radius:16px;padding:0 4px;text-align:center;text-align-last:center}\n.btn{flex:1;background:linear-gradient(135deg,var(--accent),var(--accent2));color:v",
    "ar(--accent-t);border:0;border-radius:16px;padding:13px 18px;font-weight:800;font-size:16px}\nbody.keyboard-open .qty,body.keyboard-open .unit,body.keyboard-open .btn{padding-top:10",
    "px;padding-bottom:10px;border-radius:13px;font-size:15px}\n.btn:active{transform:scale(.95)}\n\n/* Men\u00fa de edici\u00f3n del art\u00edculo optimizado para teclado abierto */\nli.editing{display:g",
    "rid;grid-template-columns:1fr auto auto;gap:7px;padding:10px;opacity:1;background:var(--card);border:2px solid var(--accent);box-shadow:var(--shadow);scroll-margin-bottom:calc(140p",
    "x + var(--kb-offset))}\n.ein{grid-column:1 / -1;width:100%;padding:10px 12px;border-radius:13px;font-size:15.5px;font-weight:600}\n.edit-subrow{grid-column:1 / -1;display:flex;align-",
    "items:center;gap:6px}\nli.editing .qty{flex:0 0 62px;padding:9px 4px;border-radius:12px;font-size:14.5px}\nli.editing .unit{flex:0 0 64px;padding:9px 4px;height:40px;border-radius:12",
    "px;font-size:14px}\n.eprice{flex:1;min-width:74px;padding:9px 8px;border-radius:12px;text-align:right;font-size:14.5px;font-weight:700}\n.edit-actions{grid-column:1 / -1;display:flex",
    ";gap:8px}\n.sv,.cx{flex:1;border:0;border-radius:12px;height:40px;font-size:15px;font-weight:800;display:flex;align-items:center;justify-content:center;gap:4px}\n.sv{background:linea",
    "r-gradient(135deg,var(--accent),var(--accent2));color:var(--accent-t)}\n.cx{background:var(--line);color:var(--text)}\n\n/* Modales de revisi\u00f3n de tickets y gesti\u00f3n de precios */\n.mod",
    "al-backdrop{position:fixed;inset:0;background:rgba(10,18,15,.62);backdrop-filter:blur(4px);display:none;align-items:flex-end;justify-content:center;z-index:50;padding:12px}\n.modal-",
    "backdrop.open{display:flex}\n@media (min-width:600px){.modal-backdrop{align-items:center}}\n.modal{background:var(--card);color:var(--text);width:100%;max-width:540px;max-height:calc",
    "(var(--vvh) - 24px);border-radius:26px;box-shadow:0 20px 50px rgba(0,0,0,.35);display:flex;flex-direction:column;overflow:hidden;border:1px solid var(--line)}\n.modal-head{padding:1",
    "6px 18px 12px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:10px}\n.modal-head h2{margin:0;font-size:18.5px;font-weight:800}\n",
    ".modal-sub{margin:2px 0 0;font-size:12.5px;color:var(--muted)}\n.modal-close{border:0;background:var(--bg);color:var(--text);width:34px;height:34px;border-radius:50%;font-size:17px;",
    "font-weight:700;display:flex;align-items:center;justify-content:center;flex:0 0 auto}\n.modal-body{padding:12px 14px;overflow-y:auto;flex:1;display:flex;flex-direction:column;gap:7p",
    "x}\n.ticket-row{display:flex;align-items:center;gap:8px;background:var(--bg);padding:8px 10px;border-radius:16px}\n.ticket-row input[type=\"checkbox\"]{width:20px;height:20px;accent-co",
    "lor:var(--accent);flex:0 0 auto;cursor:pointer}\n.ticket-row .t-qty{flex:0 0 auto;font-size:12.5px;font-weight:900;color:var(--accent)}\n.ticket-row .t-name{flex:1;min-width:0;paddin",
    "g:8px 10px;border-radius:12px;background:var(--card);font-size:14.5px;font-weight:600}\n.ticket-row .t-price{flex:0 0 76px;padding:8px 6px;border-radius:12px;background:var(--card);",
    "text-align:right;font-weight:700;font-size:14.5px}\n.ticket-row .t-unit{flex:0 0 60px;padding:8px 2px;border-radius:12px;background:var(--card);color:var(--text);border:0;font-size:",
    "13.5px;text-align:center}\n\n/* Estilos espec\u00edficos para el gestor de precios */\n.price-search{width:100%;padding:9px 12px;border-radius:13px;background:var(--bg);border:1.5px solid ",
    "var(--line);font-size:14px;margin-bottom:2px}\n.price-search:focus{border-color:var(--accent)}\n.price-row{display:flex;align-items:center;gap:6px;background:var(--bg);padding:6px 8p",
    "x;border-radius:14px}\n.price-row .pm-ic{flex:0 0 28px;width:28px;height:28px;border-radius:9px;background:var(--card);display:flex;align-items:center;justify-content:center;font-si",
    "ze:16px}\n.price-row .pm-name{flex:1;min-width:0;padding:6px 8px;border-radius:10px;background:var(--card);font-size:13.5px;font-weight:600}\n.price-row .pm-val{flex:0 0 68px;padding",
    ":6px 5px;border-radius:10px;background:var(--card);text-align:right;font-weight:700;font-size:13.5px}\n.price-row .pm-unit{flex:0 0 54px;padding:6px 2px;border-radius:10px;backgroun",
    "d:var(--card);color:var(--text);border:0;font-size:12.5px;text-align:center}\n.price-row .pm-del{flex:0 0 30px;width:30px;height:30px;border:0;border-radius:50%;background:var(--dso",
    "ft);color:var(--danger);font-size:14px;font-weight:800;display:flex;align-items:center;justify-content:center}\n.pm-empty{text-align:center;color:var(--muted);padding:24px 12px;font",
    "-size:13.5px}\n\n.modal-foot{padding:12px 14px calc(12px + env(safe-area-inset-bottom,0px));border-top:1px solid var(--line);display:flex;gap:8px;align-items:center;justify-content:s",
    "pace-between}\n.btn-sec{background:var(--bg);color:var(--text);border:1px solid var(--line);border-radius:13px;padding:10px 13px;font-weight:700;font-size:13.5px}\n.btn-pri{flex:1;ba",
    "ckground:linear-gradient(135deg,var(--accent),var(--accent2));color:var(--accent-t);border:0;border-radius:13px;padding:10px 15px;font-weight:800;font-size:14.5px}\n.btn-danger{flex",
    ":1;background:var(--danger);color:#fff;border:0;border-radius:13px;padding:10px 15px;font-weight:800;font-size:14.5px;transition:transform .12s,opacity .15s}\n.btn-danger:active{tra",
    "nsform:scale(.96)}\n.btn-danger-soft{background:var(--dsoft);color:var(--danger);border:1px solid transparent;border-radius:13px;padding:10px 11px;font-weight:700;font-size:13px;tra",
    "nsition:transform .12s,opacity .15s;white-space:nowrap}\n.btn-danger-soft:active{transform:scale(.96)}\n.btn-danger-soft[hidden]{display:none}\n.confirm-copy{margin:4px 0;font-size:15",
    "px;line-height:1.5;color:var(--text)}\n.confirm-note{margin:0;font-size:13.5px;color:var(--muted)}\n.loader-box{text-align:center;padding:34px 16px;color:var(--muted)}\n.spinner{width",
    ":34px;height:34px;border:3.5px solid var(--line);border-top-color:var(--accent);border-radius:50%;margin:0 auto 12px;animation:spin .8s linear infinite}\n@keyframes spin{to{transfor",
    "m:rotate(360deg)}}\n.toast{position:fixed;top:16px;left:50%;transform:translateX(-50%) translateY(-100px);background:#16202a;color:#fff;padding:10px 18px;border-radius:999px;font-si",
    "ze:14px;font-weight:700;box-shadow:0 8px 24px rgba(0,0,0,.25);z-index:100;transition:transform .25s ease;pointer-events:none;white-space:nowrap}\n.toast.show{transform:translateX(-5",
    "0%) translateY(0)}\n\n/* Desplegable de autocompletado compacto limitado estrictamente al espacio visible sobre el teclado */\n.ac-box{position:absolute;left:0;right:0;bottom:calc(100",
    "% + 6px);background:var(--card);border:1px solid var(--line);border-radius:18px;box-shadow:0 10px 28px rgba(15,25,40,.22);max-height:var(--ac-max-h, min(32vh, 210px));overflow-y:au",
    "to;overscroll-behavior:contain;display:none;flex-direction:column;padding:4px;gap:2px;z-index:20}\nbody.keyboard-open .ac-box{max-height:var(--ac-max-h, 150px)}\n.ac-box.open{display",
    ":flex}\n.ac-item{display:flex;align-items:center;gap:8px;padding:5px 6px 5px 8px;border-radius:12px;cursor:pointer;transition:background .12s;user-select:none}\n.ac-item:hover,.ac-it",
    "em.active{background:var(--tint)}\n.ac-ic{flex:0 0 28px;width:28px;height:28px;border-radius:9px;background:var(--bg);display:flex;align-items:center;justify-content:center;font-siz",
    "e:16px}\n.ac-item.active .ac-ic{background:var(--card)}\n.ac-main{flex:1;min-width:0;display:flex;align-items:center;justify-content:space-between;gap:6px}\n.ac-name{font-weight:700;f",
    "ont-size:13.5px;line-height:1.2;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.ac-meta{display:flex;align-items:center;gap:4px;flex-shrink:0}\n.ac-bad",
    "ge{font-size:10px;font-weight:800;padding:1.5px 5px;border-radius:5px;text-transform:uppercase;letter-spacing:.2px}\n.ac-badge.ticket{background:var(--tint);color:var(--accent)}\n.ac",
    "-badge.catalog{background:var(--bg);color:var(--muted)}\n.ac-price{font-size:11.5px;font-weight:700;color:var(--accent2);white-space:nowrap}\n.ac-quick{flex:0 0 auto;border:0;backgro",
    "und:linear-gradient(135deg,var(--accent),var(--accent2));color:var(--accent-t);width:28px;height:28px;border-radius:9px;font-size:16px;font-weight:800;display:flex;align-items:cent",
    "er;justify-content:center;transition:transform .12s}\n.ac-quick:active{transform:scale(.88)}\n\n/* ===== Dise\u00f1o mejorado v2 ===== */\nhtml,body{font-family:\"Nunito\",system-ui,-apple-sy",
    "stem,\"Segoe UI\",Roboto,sans-serif}\n@media (prefers-color-scheme:light){:root{--bg:#ecf6f1;--shadow:0 2px 4px rgba(16,60,45,.04),0 12px 28px rgba(16,60,45,.10)}}\nhtml,body{backgroun",
    "d:radial-gradient(circle at 100% 38%,rgba(16,185,129,.10),transparent 42%),radial-gradient(circle at 0% 70%,rgba(14,165,164,.08),transparent 40%),var(--bg);background-attachment:fi",
    "xed}\n.hero{position:relative;overflow:hidden;background:linear-gradient(150deg,#064e3b 0%,#059669 36%,#10b981 68%,#2dd4bf 100%);border-radius:0 0 46px 46px;padding-bottom:78px;box-",
    "shadow:0 18px 40px rgba(5,150,105,.30)}\n.hero::before{content:\"\";position:absolute;width:280px;height:280px;right:-80px;top:-100px;border-radius:50%;background:rgba(255,255,255,.14",
    ")}\n.hero::after{content:\"\";position:absolute;width:200px;height:200px;left:-70px;bottom:-90px;border-radius:50%;background:rgba(255,255,255,.10)}\n.hero .in{position:relative;z-inde",
    "x:1}\n.hero-top{display:block}\nh1{font-size:33px;font-weight:900;letter-spacing:-1px;line-height:1.05;margin:0 0 10px;text-shadow:0 3px 12px rgba(0,0,0,.18)}\n.user-row{display:inlin",
    "e-flex;align-items:center;gap:8px;padding:4px;background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.3);border-radius:999px;backdrop-filter:blur(8px);max-width:100%;ma",
    "rgin:0}\n.avatar{flex:0 0 28px;width:28px;height:28px;border-radius:50%;background:#fff;color:#047857;display:grid;place-items:center;font-weight:900;font-size:14px;text-transform:u",
    "ppercase}\n.user-email{font-size:13px;font-weight:700;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:170px}\n.logout-link{background:#fff;color:#0478",
    "57;border:0;padding:6px 13px;font-size:12.5px;font-weight:900;border-radius:999px}\n.hero-actions{display:grid;grid-template-columns:1fr 1fr;gap:10px;width:100%;margin-top:18px}\n.ti",
    "cket-btn{flex-direction:column;justify-content:center;gap:3px;padding:12px 8px;border-radius:22px;background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.35);font-size:",
    "13.5px;font-weight:800;box-shadow:0 6px 16px rgba(0,0,0,.10)}\n.ticket-btn span:first-child{font-size:26px;line-height:1.1}\n.progress{height:10px;background:rgba(255,255,255,.22);bo",
    "rder-radius:99px;margin-top:18px;overflow:hidden}\n.progress i{display:block;height:100%;width:0;background:linear-gradient(90deg,#fff,#d1fae5);border-radius:99px;transition:width .",
    "5s ease;box-shadow:0 0 14px rgba(255,255,255,.8)}\n.progress[hidden]{display:none}\n.hero-badges{margin-top:14px}\n.count{padding:8px 16px;font-size:14px;background:rgba(255,255,255,.",
    "2);border:1px solid rgba(255,255,255,.3)}\n.total-pill{padding:8px 16px;font-size:14px;background:#fff;color:#047857;border:0;box-shadow:0 6px 16px rgba(0,0,0,.14)}\nmain{margin-top:",
    "-40px}\nul{gap:12px}\nli{border-radius:26px;padding:12px 10px 12px 12px;border:0;box-shadow:var(--shadow);animation:pop .4s ease backwards}\n@keyframes pop{from{opacity:0;transform:tr",
    "anslateY(10px) scale(.97)}to{opacity:1;transform:none}}\nli:nth-child(8n+1){--h:12}li:nth-child(8n+2){--h:34}li:nth-child(8n+3){--h:150}li:nth-child(8n+4){--h:190}li:nth-child(8n+5)",
    "{--h:215}li:nth-child(8n+6){--h:262}li:nth-child(8n+7){--h:325}li:nth-child(8n+8){--h:85}\n.ic{flex:0 0 50px;width:50px;height:50px;border-radius:18px;font-size:27px;border:0;backgr",
    "ound:hsl(var(--h,150) 90% 92%)}\n@media (prefers-color-scheme:dark){.ic{background:hsl(var(--h,150) 38% 26%)}}\nli span.t{font-weight:800;font-size:17.5px}\n.q{background:hsl(var(--h,",
    "150) 68% 38%);color:#fff;border:0;padding:4px 12px;box-shadow:0 3px 8px rgba(0,0,0,.12)}\n.chk{flex:0 0 36px;width:36px;height:36px;border:2.5px solid var(--line);background:var(--b",
    "g)}\nli.bought{opacity:.72;background:linear-gradient(135deg,rgba(16,185,129,.12),transparent 70%),var(--card);box-shadow:none;border:1px dashed var(--line)}\nli.bought .chk{box-shad",
    "ow:0 0 0 5px rgba(16,185,129,.18);border-color:transparent}\nli.bought .ic{filter:grayscale(.7)}\n.msg{border-radius:28px;font-weight:700;padding:44px 14px;border:2px dashed var(--li",
    "ne);box-shadow:none;background:transparent}\n.addbar{backdrop-filter:blur(12px)}\n.add{border-radius:32px;padding:10px;box-shadow:0 16px 44px rgba(5,150,105,.28),0 3px 10px rgba(20,3",
    "0,50,.12);border:0}\n#txt{padding:15px 18px;font-size:16.5px;font-weight:600;border-radius:20px}\n.btn{border-radius:20px;font-weight:900;font-size:16.5px;box-shadow:0 8px 20px rgba(",
    "16,185,129,.45)}\n.qty,.unit{border-radius:20px}\n.btn-pri{box-shadow:0 6px 14px rgba(16,185,129,.35)}\n.modal{border-radius:32px;border:0}\n#authModal{align-items:center;background:ra",
    "dial-gradient(circle at 15% 0%,rgba(45,212,191,.7),transparent 55%),radial-gradient(circle at 95% 100%,rgba(5,150,105,.8),transparent 55%),linear-gradient(160deg,#064e3b,#047857 60",
    "%,#0f766e)}\n#authModal .modal{box-shadow:0 30px 80px rgba(0,0,0,.4)}\n#authModal .modal-head{flex-direction:column;align-items:flex-start;gap:14px;padding:26px 22px 14px;border-bott",
    "om:0}\n#authModal .modal-head::before{content:\"\ud83d\uded2\";width:64px;height:64px;border-radius:22px;background:linear-gradient(135deg,#10b981,#0ea5a4);display:grid;place-items:center;font-s",
    "ize:34px;box-shadow:0 10px 24px rgba(16,185,129,.45)}\n#authModal .modal-head h2{font-size:26px;font-weight:900;letter-spacing:-.6px}\n#authModal .modal-sub{font-size:14px;margin-top",
    ":4px;line-height:1.4}\n#authModal .modal-body{padding:6px 22px 8px;gap:10px}\n#authModal input{padding:15px 18px;font-size:16px;border-radius:18px;background:var(--bg);font-weight:60",
    "0}\n#authModal .modal-foot{border-top:0;padding:10px 22px 22px}\n#authModal .btn-pri,#authModal .btn-sec{padding:15px 16px;font-size:15.5px;border-radius:18px}\n/* ===== Compacto v3 =",
    "==== */\n.hero{padding:calc(env(safe-area-inset-top,0px) + 14px) 16px 50px;border-radius:0 0 30px 30px;box-shadow:0 10px 26px rgba(5,150,105,.26)}\n.hero::before{width:200px;height:2",
    "00px;right:-70px;top:-90px}\n.hero::after{width:140px;height:140px;bottom:-70px}\n.hero-top{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;gap:8px 10px}\n.he",
    "ro-top>div:first-child{display:contents}\nh1{grid-column:1/-1;font-size:25px;margin:0;letter-spacing:-.6px}\n.user-row{justify-self:start;min-width:0;gap:6px;padding:3px}\n.avatar{fle",
    "x:0 0 24px;width:24px;height:24px;font-size:12px}\n.user-email{max-width:120px;font-size:12.5px}\n.logout-link{padding:4px 10px;font-size:12px}\n.hero-actions{display:flex;grid-templa",
    "te-columns:none;gap:8px;width:auto;margin:0}\n.ticket-btn{width:40px;height:40px;padding:0;border-radius:50%;flex-direction:row;justify-content:center;box-shadow:none}\n.ticket-btn s",
    "pan:first-child{font-size:19px}\n.ticket-btn span:last-child{display:none}\n.progress{height:6px;margin-top:10px}\n.hero-badges{margin-top:10px;gap:6px}\n.count,.total-pill{padding:5px",
    " 12px;font-size:13px}\nmain{margin-top:-30px}\nul{gap:8px}\nli{padding:8px 8px 8px 10px;border-radius:22px;gap:9px}\n.ic{flex:0 0 42px;width:42px;height:42px;border-radius:15px;font-si",
    "ze:23px}\n.chk{flex:0 0 32px;width:32px;height:32px}\nli span.t{font-size:16.5px}\n.q{padding:3px 10px;font-size:13px}\n/* ===== Productos m\u00e1s peque\u00f1os v4 ===== */\nul{gap:6px}\nli{paddi",
    "ng:6px 7px 6px 8px;border-radius:18px;gap:8px}\n.ic{flex:0 0 34px;width:34px;height:34px;border-radius:12px;font-size:19px}\n.chk{flex:0 0 28px;width:28px;height:28px;border-width:2.",
    "2px}\n.chk svg{width:14px;height:14px}\nli span.t{font-size:15px;line-height:1.2}\n.q{padding:2px 9px;font-size:12px}\n.p-tag{font-size:11.5px;padding:1px 7px}\n.ed,.del{width:34px;heig",
    "ht:34px}\n.ed svg,.del svg{width:17px;height:17px}\n/* ===== Cabecera m\u00ednima v5 ===== */\n.hero{padding:calc(env(safe-area-inset-top,0px) + 10px) 14px 14px;border-radius:0 0 24px 24px",
    ";box-shadow:0 6px 18px rgba(5,150,105,.22)}\n.hero::before{width:140px;height:140px;right:-50px;top:-70px}\n.hero::after{display:none}\n.hero-top{gap:6px 10px}\nh1{grid-column:1;grid-r",
    "ow:1;font-size:22px;letter-spacing:-.5px;text-shadow:none}\n.hero-actions{grid-column:2;grid-row:1;gap:6px}\n.ticket-btn{width:36px;height:36px}\n.ticket-btn span:first-child{font-siz",
    "e:17px}\n.user-row{grid-column:1/-1;grid-row:2;flex-wrap:nowrap;justify-self:start;max-width:100%}\n.user-email{max-width:150px}\n.logout-link{white-space:nowrap;flex:0 0 auto}\n.progr",
    "ess{height:4px;margin-top:8px}\n.hero-badges{margin-top:8px}\n.count,.total-pill,.clear-all-btn{padding:4px 11px;font-size:12.5px}\nmain{margin-top:10px}\n\n/* ===== Estad\u00edsticas ===== ",
    "*/\n.ticket-meta{display:grid;grid-template-columns:1fr 1fr;gap:8px;background:var(--tint);border:1px solid var(--line);border-radius:18px;padding:10px;margin-bottom:10px}\n.ticket-m",
    "eta .m-title{grid-column:1/-1;font-weight:900;font-size:13.5px}\n.ticket-meta .m-file{font-weight:600;color:var(--muted);word-break:break-all}\n.ticket-meta label{display:flex;flex-d",
    "irection:column;gap:3px;font-size:11.5px;font-weight:800;color:var(--muted)}\n.ticket-meta .m-store-l{grid-column:1/-1}\n.ticket-meta input{padding:9px 11px;font-size:15px;font-weigh",
    "t:700;border-radius:12px;background:var(--card);width:100%;box-sizing:border-box}\n.stat-cards{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:6px}\n.stat-card",
    "{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;border-radius:18px;padding:10px 8px;text-align:center}\n.stat-card b{display:block;font-size:17px;font-we",
    "ight:900;letter-spacing:-.3px}\n.stat-card span{font-size:11px;font-weight:700;opacity:.9}\n.st-month{display:flex;justify-content:space-between;align-items:baseline;margin:14px 2px ",
    "6px;font-weight:900;font-size:14px;text-transform:capitalize}\n.st-month em{font-style:normal;color:var(--accent)}\n.st-row{display:flex;align-items:center;gap:8px;background:var(--b",
    "g);border-radius:14px;padding:8px 8px 8px 11px;margin-bottom:6px}\n.st-date{flex:0 0 auto;font-size:12px;font-weight:800;color:var(--muted)}\n.st-store{flex:1;min-width:0;font-weight",
    ":800;font-size:14.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.st-amt{font-weight:900;font-size:14.5px;white-space:nowrap}\n.st-del{border:0;background:transparen",
    "t;color:var(--muted);font-weight:800;font-size:13px;padding:4px 8px;border-radius:10px}\n.st-del.armed{background:var(--dsoft);color:var(--danger)}\n.st-empty{text-align:center;color",
    ":var(--muted);font-weight:700;padding:26px 8px;line-height:1.5}\n\n.st-tabs{display:flex;gap:6px;margin-bottom:10px;overflow-x:auto;flex-shrink:0;-webkit-overflow-scrolling:touch}\n#s",
    "tatsBody>*{flex-shrink:0}\n.st-tab{flex:1 0 auto;border:0;background:var(--bg);color:var(--muted);font-weight:800;font-size:12.5px;padding:8px 10px;border-radius:12px;white-space:no",
    "wrap}\n.st-tab.on{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff}\n.st-rank{flex:0 0 22px;font-weight:900;color:var(--muted);font-size:13px;text-align:cen",
    "ter}\n.st-mid{flex:1;min-width:0;display:flex;flex-direction:column;gap:4px}\n.st-bar{height:6px;background:var(--line);border-radius:9px;overflow:hidden}\n.st-bar i{display:block;hei",
    "ght:100%;background:linear-gradient(90deg,var(--accent),var(--accent2));border-radius:9px}\n.st-search{width:100%;box-sizing:border-box;padding:10px 14px;border-radius:14px;border:1",
    "px solid var(--line);background:var(--bg);font-size:15px;font-weight:600;margin-bottom:8px}\n.st-trend{font-size:12px;font-weight:800;white-space:nowrap;color:var(--muted)}\n.st-tren",
    "d.up{color:var(--danger)}\n.st-trend.down{color:var(--accent)}\n.st-back{border:0;background:none;color:var(--accent);font-weight:800;font-size:14px;padding:4px 0;margin-bottom:6px}\n",
    ".st-h{font-size:17px;font-weight:900;margin:0 0 8px}\n.st-spark{width:100%;height:70px;color:var(--accent);margin:8px 0}\n.st-row.best{outline:2px solid var(--accent)}\n.st-edit{borde",
    "r:0;background:transparent;color:var(--accent);font-weight:900;font-size:16px;padding:4px 8px;border-radius:10px}\n.st-pin{width:84px;box-sizing:border-box;padding:6px 8px;border-ra",
    "dius:10px;border:1px solid var(--accent);background:var(--card);color:var(--text);font-size:16px;font-weight:800;text-align:right}\n.st-row.clickable{cursor:pointer}\n\n/* ===== Desha",
    "cer, compartir y sincronizaci\u00f3n ===== */\n.undo-bar{position:fixed;left:50%;bottom:calc(168px + var(--kb-offset) + env(safe-area-inset-bottom,0px));transform:translateX(-50%) transl",
    "ateY(16px);opacity:0;pointer-events:none;background:#16202a;color:#fff;border-radius:999px;padding:6px 6px 6px 16px;display:flex;align-items:center;gap:10px;font-size:14px;font-wei",
    "ght:700;box-shadow:0 8px 24px rgba(0,0,0,.28);z-index:60;transition:opacity .2s,transform .2s;white-space:nowrap;max-width:calc(100vw - 24px)}\n.undo-bar.show{opacity:1;transform:tr",
    "anslateX(-50%);pointer-events:auto}\n.undo-bar button{border:0;background:var(--accent);color:var(--accent-t);border-radius:999px;padding:8px 14px;font-weight:900;font-size:13.5px}\n",
    ".share-chip{background:rgba(255,255,255,.22);color:#fff;border:1px solid rgba(255,255,255,.4);white-space:nowrap;flex:0 0 auto}\n.user-email{max-width:96px}\n#shareLink{font-size:13p",
    "x;font-weight:600;width:100%}\n.share-row{display:flex;gap:8px}\n.share-row button{flex:1}\n.share-row select{flex:1.2;min-width:0;font:inherit;font-size:14px;font-weight:700;padding:",
    "11px 12px;border-radius:14px;border:1px solid var(--line);background:var(--bg);color:var(--text)}\n#memberList .st-row{margin-bottom:6px}\n#memberList .st-del{width:auto;padding:0 12",
    "px;font-size:12.5px}\n/* ===== Estad\u00edsticas ampliadas ===== */\n.st-chips{display:flex;gap:6px;margin:0 0 10px;overflow-x:auto}\n.st-chip{flex:0 0 auto;border:1px solid var(--line);ba",
    "ckground:var(--card);color:var(--muted);font-weight:800;font-size:12px;padding:6px 12px;border-radius:999px;white-space:nowrap}\n.st-chip.on{background:var(--tint);color:var(--accen",
    "t);border-color:var(--accent)}\n.st-sec{font-weight:900;font-size:14px;margin:16px 2px 8px}\n.st-sub{font-size:11.5px;font-weight:700;color:var(--muted);overflow:hidden;text-overflow",
    ":ellipsis;white-space:nowrap}\n.st-delta{font-size:12.5px;font-weight:800;color:var(--muted);margin:4px 2px 0}\n.st-delta.up{color:var(--danger)}\n.st-delta.down{color:var(--accent)}\n",
    ".st-chart{display:flex;gap:6px;height:128px;align-items:stretch;background:var(--bg);border-radius:16px;padding:10px 8px 8px}\n.st-col{flex:1;min-width:0;display:flex;flex-direction",
    ":column;align-items:center;gap:3px}\n.st-col em{font-style:normal;font-size:10px;font-weight:800;color:var(--muted);height:12px;white-space:nowrap}\n.st-bw{flex:1;width:100%;display:",
    "flex;align-items:flex-end}\n.st-bw i{display:block;width:100%;border-radius:8px 8px 4px 4px;background:var(--accent);opacity:.4}\n.st-col.cur .st-bw i{opacity:1;background:linear-gra",
    "dient(180deg,var(--accent),var(--accent2))}\n.st-col.cur em{color:var(--accent)}\n.st-col small{font-size:10.5px;font-weight:800;color:var(--muted);text-transform:capitalize}\n.st-det",
    "ail{background:var(--bg);border-radius:0 0 14px 14px;margin:-8px 0 6px;padding:10px 12px 6px}\n.st-detail[hidden]{display:none}\n.st-dline{display:flex;justify-content:space-between;",
    "gap:10px;font-size:13px;font-weight:700;padding:3px 0;color:var(--text)}\n.st-dline b{white-space:nowrap}\n.st-hero{background:linear-gradient(135deg,var(--accent),var(--accent2));co",
    "lor:#fff;border-radius:20px;padding:14px 16px;margin:4px 0 2px;text-align:center}\n.st-hero b{display:block;font-size:26px;font-weight:900;letter-spacing:-.5px}\n.st-hero span{font-s",
    "ize:12px;font-weight:700;opacity:.92;line-height:1.35;display:block;margin-top:2px}\n.st-export{width:100%;margin:16px 0 4px;border:1px solid var(--line);background:var(--card);colo",
    "r:var(--accent);font-weight:900;font-size:14px;padding:12px;border-radius:14px}\n/* ===== Aviso de instalaci\u00f3n ===== */\n.install-bar{position:fixed;left:12px;right:12px;top:calc(env",
    "(safe-area-inset-top,0px) + 10px);z-index:70;max-width:536px;margin:0 auto;display:flex;align-items:center;gap:10px;background:var(--card);color:var(--text);border:1px solid var(--",
    "accent);border-radius:18px;padding:10px 10px 10px 14px;box-shadow:0 10px 30px rgba(0,0,0,.28);font-size:13.5px;font-weight:700;line-height:1.3}\n.install-bar[hidden]{display:none}\n.",
    "install-bar span{flex:1;min-width:0}\n.install-bar .ib-go{border:0;background:linear-gradient(135deg,var(--accent),var(--accent2));color:var(--accent-t);font-weight:900;font-size:13",
    ".5px;padding:9px 14px;border-radius:12px;white-space:nowrap}\n.install-bar .ib-x{border:0;background:transparent;color:var(--muted);font-size:16px;font-weight:800;padding:6px 8px}\n/",
    "* ===== Papelera ===== */\nbutton.trash-chip{border:1px solid rgba(255,255,255,.3);font:inherit;font-size:13px;font-weight:800;color:#fff;cursor:pointer}\n.tr-row{display:flex;align-",
    "items:center;gap:10px;background:var(--bg);border-radius:14px;padding:10px 12px;margin-bottom:8px}\n.tr-row .ic{font-size:22px;flex:0 0 auto}\n.tr-row .mid{flex:1;min-width:0}\n.tr-ro",
    "w .mid b{display:block;font-size:14.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.tr-row .mid span{font-size:11.5px;font-weight:700;color:var(--muted)}\n.tr-btn{fl",
    "ex:0 0 auto;border:0;background:linear-gradient(135deg,var(--accent),var(--accent2));color:var(--accent-t);font-weight:900;font-size:13px;padding:9px 13px;border-radius:12px}\n/* ==",
    "=== Despensa ===== */\n.pa-opt{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:800;color:var(--muted);margin:0 0 12px}\n.pa-opt input{width:18px;height:18px;accent",
    "-color:var(--accent)}\n.pa-row{background:var(--bg);border-radius:14px;padding:10px 12px;margin-bottom:8px}\n.pa-top{display:flex;align-items:center;gap:10px}\n.pa-top .ic{font-size:2",
    "2px;flex:0 0 auto}\n.pa-top .mid{flex:1;min-width:0}\n.pa-top .mid b{display:block;font-size:14.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\n.pa-top .mid span{font-",
    "size:11.5px;font-weight:700;color:var(--muted)}\n.pa-row.warn{border:1px solid var(--danger)}\n.pa-row.warn .mid span.est{color:var(--danger)}\n.pa-actions{display:flex;gap:8px;margin",
    "-top:8px}\n.pa-actions button{flex:1;border:1px solid var(--line);background:var(--card);color:var(--accent);font-weight:900;font-size:12.5px;padding:8px;border-radius:12px}\n#pantry",
    "List .st-sec:first-child{margin-top:4px}\n</style>\n</head>\n<body>\n<header class=\"hero\"><div class=\"in\">\n  <div class=\"hero-top\">\n    <div>\n      <h1>\ud83d\uded2 Lista de la compra</h1>\n      ",
    "<div class=\"user-row\"><span id=\"userAvatar\" class=\"avatar\"></span><span id=\"userEmail\" class=\"user-email\"></span><button type=\"button\" id=\"shareBtn\" class=\"logout-link share-chip\" ",
    "aria-label=\"Compartir lista con la familia\">\ud83d\udc6a Compartir</button><button type=\"button\" id=\"logoutBtn\" class=\"logout-link\">Cerrar sesi\u00f3n</button></div>\n    </div>\n    <div class=\"her",
    "o-actions\">\n      <button class=\"ticket-btn\" id=\"statsBtn\" type=\"button\" title=\"Estad\u00edsticas de gasto\">\n        <span>\ud83d\udcca</span><span>Estad\u00edsticas</span>\n      </button>\n      <butto",
    "n class=\"ticket-btn\" id=\"openPricesBtn\" type=\"button\" title=\"Ver y modificar precios guardados\">\n        <span>\ud83c\udff7\ufe0f</span><span>Precios</span>\n      </button>\n      <button class=\"ti",
    "cket-btn\" id=\"uploadTicketBtn\" type=\"button\" title=\"Subir ticket en PDF o imagen para guardar precios\">\n        <span>\ud83e\uddfe</span><span>Ticket PDF</span>\n      </button>\n    </div>\n   ",
    " <input type=\"file\" id=\"ticketFileInput\" accept=\"application/pdf,image/*\" multiple hidden>\n  </div>\n  <div class=\"progress\" id=\"progress\" hidden><i id=\"progressBar\"></i></div>\n  <d",
    "iv class=\"hero-badges\">\n    <div class=\"count\" id=\"count\"></div>\n    <div class=\"total-pill\" id=\"totalPill\"></div>\n    <div class=\"count\" id=\"syncPill\" role=\"status\"></div>\n    <bu",
    "tton class=\"count trash-chip\" id=\"pantryBtn\" type=\"button\" title=\"Lo que tienes en casa seg\u00fan tus tickets\">\ud83c\udfe0 Despensa</button>\n    <button class=\"count trash-chip\" id=\"trashBtn\" ty",
    "pe=\"button\" title=\"Art\u00edculos borrados en los \u00faltimos 7 d\u00edas\">\ud83d\uddd1 Papelera</button>\n    <button class=\"clear-all-btn\" id=\"clearAllBtn\" type=\"button\" hidden title=\"Quitar de la lista l",
    "os art\u00edculos ya comprados\">\n      <svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M3 6h18\"/><p",
    "ath d=\"M8 6V4h8v2\"/><path d=\"M19 6l-1 14H6L5 6\"/><path d=\"M10 11v6\"/><path d=\"M14 11v6\"/></svg>\n      <span>Quitar comprados</span>\n    </button>\n  </div>\n</div></header>\n\n<main>\n ",
    " <div id=\"status\" class=\"msg\">Cargando\u2026</div>\n  <ul id=\"list\"></ul>\n</main>\n<div class=\"addbar\"><div class=\"add\" id=\"addContainer\">\n  <div class=\"ac-box\" id=\"acBox\" role=\"listbox\" ",
    "aria-label=\"Sugerencias de art\u00edculos\"></div>\n  <div class=\"row2\">\n    <input id=\"qty\" class=\"qty\" value=\"1\" maxlength=\"10\" inputmode=\"decimal\" aria-label=\"Cantidad\" placeholder=\"Ca",
    "nt.\">\n    <select id=\"unit\" class=\"unit\" aria-label=\"Unidad: unidades o peso\"><option value=\"ud\">ud</option><option value=\"kg\">kg</option><option value=\"g\">g</option><option value=",
    "\"l\">l</option></select>\n    <button class=\"btn\" id=\"addBtn\">\uff0b A\u00f1adir</button>\n  </div>\n  <input id=\"txt\" placeholder=\"A\u00f1adir art\u00edculo\u2026\" maxlength=\"80\" autocomplete=\"off\" enterkeyhi",
    "nt=\"done\">\n</div></div>\n\n<!-- Modal para revisar los productos y precios extra\u00eddos del ticket -->\n<div class=\"modal-backdrop\" id=\"ticketModal\" role=\"dialog\" aria-modal=\"true\" aria-",
    "labelledby=\"modalTitle\">\n  <div class=\"modal\">\n    <div class=\"modal-head\">\n      <div>\n        <h2 id=\"modalTitle\">\ud83e\uddfe Ticket y precios</h2>\n        <p class=\"modal-sub\" id=\"modalSu",
    "b\">Revisa los art\u00edculos detectados antes de guardarlos</p>\n      </div>\n      <button class=\"modal-close\" id=\"closeModalBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>",
    "\n    <div class=\"modal-body\" id=\"modalBody\"></div>\n    <div class=\"modal-foot\" id=\"modalFoot\">\n      <button class=\"btn-sec\" id=\"addManualRowBtn\" type=\"button\">+ L\u00ednea</button>\n   ",
    "   <button class=\"btn-pri\" id=\"savePricesBtn\" type=\"button\">Guardar precios</button>\n    </div>\n  </div>\n</div>\n\n<!-- Modal interactivo para consultar, modificar, a\u00f1adir y borrar p",
    "recios de art\u00edculos -->\n<div class=\"modal-backdrop\" id=\"pricesManagerModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"pricesModalTitle\">\n  <div class=\"modal\">\n    <div class",
    "=\"modal-head\">\n      <div>\n        <h2 id=\"pricesModalTitle\">\ud83c\udff7\ufe0f Precios de art\u00edculos</h2>\n        <p class=\"modal-sub\" id=\"pricesModalSub\">Modifica o a\u00f1ade precios compartidos con ",
    "la familia</p>\n      </div>\n      <button class=\"modal-close\" id=\"closePricesModalBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div class=\"modal-body\" id=\"price",
    "sModalBody\">\n      <input type=\"search\" id=\"priceFilterInput\" class=\"price-search\" placeholder=\"Buscar art\u00edculo en precios\u2026\" autocomplete=\"off\">\n      <div id=\"pricesRowsList\" styl",
    "e=\"display:flex;flex-direction:column;gap:6px;\"></div>\n    </div>\n    <div class=\"modal-foot\">\n      <button class=\"btn-sec\" id=\"addNewPriceBtn\" type=\"button\">+ Nuevo precio</butto",
    "n>\n      <button class=\"btn-danger-soft\" id=\"clearAllPricesBtn\" type=\"button\" title=\"Borrar todos los precios guardados\">Borrar todo</button>\n      <button class=\"btn-pri\" id=\"save",
    "AllPricesBtn\" type=\"button\">Guardar cambios</button>\n    </div>\n  </div>\n</div>\n\n<!-- Modal de confirmaci\u00f3n para borrar todos los precios guardados -->\n<div class=\"modal-backdrop\" ",
    "id=\"clearPricesConfirmModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"clearPricesConfirmTitle\">\n  <div class=\"modal\">\n    <div class=\"modal-head\">\n      <div>\n        <h2 i",
    "d=\"clearPricesConfirmTitle\">\ud83d\uddd1\ufe0f Borrar todos los precios</h2>\n        <p class=\"modal-sub\">Esta acci\u00f3n eliminar\u00e1 el cat\u00e1logo de precios para toda la familia</p>\n      </div>\n      <",
    "button class=\"modal-close\" id=\"closeClearPricesConfirmBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div class=\"modal-body\">\n      <p class=\"confirm-copy\" id=\"cl",
    "earPricesConfirmText\">\u00bfSeguro que quieres borrar todos los precios guardados de los art\u00edculos?</p>\n      <p class=\"confirm-note\">Los art\u00edculos que tengas en la lista de la compra s",
    "e mantendr\u00e1n, pero pasar\u00e1n a mostrarse sin precio.</p>\n    </div>\n    <div class=\"modal-foot\">\n      <button class=\"btn-sec\" id=\"cancelClearPricesBtn\" type=\"button\">Cancelar</butto",
    "n>\n      <button class=\"btn-danger\" id=\"confirmClearPricesBtn\" type=\"button\">S\u00ed, borrar precios</button>\n    </div>\n  </div>\n</div>\n\n<div class=\"modal-backdrop\" id=\"statsModal\" rol",
    "e=\"dialog\" aria-modal=\"true\" aria-labelledby=\"statsTitle\">\n  <div class=\"modal\">\n    <div class=\"modal-head\">\n      <div><h2 id=\"statsTitle\">\ud83d\udcca Estad\u00edsticas</h2><p class=\"modal-sub\"",
    ">Lo que hab\u00e9is gastado seg\u00fan los tickets subidos</p></div>\n      <button class=\"modal-close\" id=\"closeStatsBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div cla",
    "ss=\"modal-body\" id=\"statsBody\"></div>\n  </div>\n</div>\n\n<!-- Modal de confirmaci\u00f3n para vaciar toda la lista de la compra -->\n<div class=\"modal-backdrop\" id=\"loginModal\" role=\"dialo",
    "g\" aria-modal=\"true\" aria-labelledby=\"loginTitle\">\n  <div class=\"modal\">\n    <div class=\"modal-head\"><div><h2 id=\"loginTitle\">\ud83d\uded2 Entrar</h2><p class=\"modal-sub\">Lista de la compra f",
    "amiliar</p></div></div>\n    <div class=\"modal-body\">\n      <p class=\"confirm-copy\">Escribe tu correo y el c\u00f3digo de la familia.</p>\n      <input id=\"loginEmail\" type=\"email\" inputm",
    "ode=\"email\" autocomplete=\"username\" autocapitalize=\"none\" placeholder=\"Tu correo\">\n      <input id=\"loginCode\" type=\"password\" autocomplete=\"current-password\" placeholder=\"C\u00f3digo d",
    "e la familia\" style=\"margin-top:8px\">\n      <p id=\"loginErr\" role=\"alert\" style=\"color:var(--danger);font-weight:800;font-size:13px;margin:8px 0 0;min-height:1em\"></p>\n    </div>\n ",
    "   <div class=\"modal-foot\"><button class=\"btn-pri\" id=\"loginBtn\" type=\"button\" style=\"width:100%\">Entrar</button></div>\n  </div>\n</div>\n\n<div class=\"install-bar\" id=\"sessionBar\" ro",
    "le=\"alert\" hidden>\n  <span>\ud83d\udd12 Tu sesi\u00f3n ha caducado. Vuelve a entrar para seguir sincronizando.</span>\n  <button type=\"button\" class=\"ib-go\" onclick=\"location.reload()\">Entrar</butt",
    "on>\n</div>\n\n<div class=\"install-bar\" id=\"updateBar\" role=\"alert\" hidden>\n  <span>\ud83c\udd95 Hay una versi\u00f3n nueva de la app.</span>\n  <button type=\"button\" class=\"ib-go\" id=\"updateGo\">Actua",
    "lizar</button>\n  <button type=\"button\" class=\"ib-x\" id=\"updateX\" aria-label=\"Cerrar\">\u2715</button>\n</div>\n\n<div class=\"install-bar\" id=\"installBar\" role=\"dialog\" aria-label=\"Instalar ",
    "la app\" hidden>\n  <span id=\"installTxt\"></span>\n  <button type=\"button\" class=\"ib-go\" id=\"installGo\">Instalar</button>\n  <button type=\"button\" class=\"ib-x\" id=\"installX\" aria-label",
    "=\"Cerrar\">\u2715</button>\n</div>\n\n<div class=\"modal-backdrop\" id=\"shareModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"shareTitle\">\n  <div class=\"modal\">\n    <div class=\"modal-h",
    "ead\">\n      <div><h2 id=\"shareTitle\">Compartir lista</h2><p class=\"modal-sub\" id=\"shareSub\"></p></div>\n      <button class=\"modal-close\" id=\"closeShareBtn\" type=\"button\" aria-label",
    "=\"Cerrar\">\u2715</button>\n    </div>\n    <div class=\"modal-body\">\n      <div id=\"shareOwner\">\n        <p class=\"confirm-copy\">Crea un enlace de invitaci\u00f3n para tu familia. Elige cu\u00e1nto ",
    "tiempo vale; caduca solo y puedes anularlo cuando quieras.</p>\n        <div class=\"share-row\">\n          <select id=\"inviteDur\" aria-label=\"Duraci\u00f3n de la invitaci\u00f3n\">\n            ",
    "<option value=\"3600000\">1 hora</option>\n            <option value=\"86400000\" selected>24 horas</option>\n            <option value=\"604800000\">7 d\u00edas</option>\n          </select>\n  ",
    "        <button class=\"btn-pri\" id=\"inviteBtn\" type=\"button\">Crear enlace</button>\n        </div>\n        <div id=\"inviteBox\" hidden>\n          <input id=\"shareLink\" readonly aria-",
    "label=\"Enlace de invitaci\u00f3n\">\n          <p class=\"confirm-note\" id=\"inviteExp\"></p>\n          <div class=\"share-row\">\n            <button class=\"btn-sec\" id=\"copyLinkBtn\" type=\"but",
    "ton\">Copiar enlace</button>\n            <button class=\"btn-pri\" id=\"nativeShareBtn\" type=\"button\">Compartir\u2026</button>\n          </div>\n          <button class=\"btn-sec\" id=\"inviteR",
    "evokeBtn\" type=\"button\" style=\"margin-top:8px;width:100%\">Anular invitaci\u00f3n</button>\n        </div>\n        <div class=\"st-sec\">Miembros</div>\n        <div id=\"memberList\"></div>\n ",
    "     </div>\n      <div id=\"shareMember\" hidden>\n        <p class=\"confirm-copy\">Est\u00e1s usando la lista de otra persona. Solo quien cre\u00f3 la lista puede invitar o quitar miembros.</p>",
    "\n      </div>\n      <p class=\"confirm-note\" style=\"margin-top:10px\">\u00bfTe han invitado a una lista? Pega aqu\u00ed el enlace:</p>\n      <input id=\"joinInput\" placeholder=\"Enlace de invita",
    "ci\u00f3n\" autocomplete=\"off\">\n      <p class=\"confirm-note\" id=\"verTxt\" style=\"text-align:center;margin:12px 0 0;font-size:11.5px\"></p>\n    </div>\n    <div class=\"modal-foot\">\n      <b",
    "utton class=\"btn-sec\" id=\"leaveListBtn\" type=\"button\" hidden>Salir de esta lista</button>\n      <button class=\"btn-pri\" id=\"joinBtn\" type=\"button\">Unirme</button>\n    </div>\n  </di",
    "v>\n</div>\n\n<div class=\"modal-backdrop\" id=\"dupModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"dupTitle\">\n  <div class=\"modal\">\n    <div class=\"modal-head\">\n      <div>\n    ",
    "    <h2 id=\"dupTitle\">\ud83d\uded2 Ya est\u00e1 en la lista</h2>\n        <p class=\"modal-sub\">Evita a\u00f1adirlo dos veces</p>\n      </div>\n      <button class=\"modal-close\" id=\"closeDupBtn\" type=\"but",
    "ton\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div class=\"modal-body\">\n      <p class=\"confirm-copy\" id=\"dupText\"></p>\n      <p class=\"confirm-note\">\u00bfQuieres a\u00f1adirlo otra vez",
    " de todas formas?</p>\n    </div>\n    <div class=\"modal-foot\">\n      <button class=\"btn-sec\" id=\"dupNoBtn\" type=\"button\">No, dejarlo as\u00ed</button>\n      <button class=\"btn-pri\" id=\"d",
    "upYesBtn\" type=\"button\">S\u00ed, a\u00f1adir</button>\n    </div>\n  </div>\n</div>\n\n<div class=\"modal-backdrop\" id=\"trashModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"trashTitle\">\n  ",
    "<div class=\"modal\">\n    <div class=\"modal-head\">\n      <div><h2 id=\"trashTitle\">\ud83d\uddd1 Papelera</h2><p class=\"modal-sub\">Lo borrado se guarda 7 d\u00edas y luego se elimina solo</p></div>\n  ",
    "    <button class=\"modal-close\" id=\"closeTrashBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div class=\"modal-body\"><div id=\"trashList\"></div></div>\n    <div cla",
    "ss=\"modal-foot\">\n      <button class=\"btn-sec\" id=\"trashEmptyBtn\" type=\"button\">Vaciar papelera</button>\n      <button class=\"btn-pri\" id=\"trashDoneBtn\" type=\"button\">Cerrar</butto",
    "n>\n    </div>\n  </div>\n</div>\n\n<div class=\"modal-backdrop\" id=\"pantryModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"pantryTitle\">\n  <div class=\"modal\">\n    <div class=\"mod",
    "al-head\">\n      <div><h2 id=\"pantryTitle\">\ud83c\udfe0 Despensa</h2><p class=\"modal-sub\">Lo que tienes en casa seg\u00fan tus tickets (fechas estimadas)</p></div>\n      <button class=\"modal-close\"",
    " id=\"closePantryBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div class=\"modal-body\">\n      <label class=\"pa-opt\"><input type=\"checkbox\" id=\"pantryWarnChk\"> Avi",
    "sarme al a\u00f1adir algo que ya tengo</label>\n      <div id=\"pantryList\"></div>\n    </div>\n    <div class=\"modal-foot\">\n      <button class=\"btn-sec\" id=\"pantryRefreshBtn\" type=\"button",
    "\">Recalcular con mis tickets</button>\n      <button class=\"btn-pri\" id=\"pantryDoneBtn\" type=\"button\">Cerrar</button>\n    </div>\n  </div>\n</div>\n\n<div class=\"modal-backdrop\" id=\"hav",
    "eModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"haveTitle\">\n  <div class=\"modal\">\n    <div class=\"modal-head\">\n      <div><h2 id=\"haveTitle\">\ud83c\udfe0 Ya lo tienes en casa</h2><p ",
    "class=\"modal-sub\">Seg\u00fan tus tickets (estimaci\u00f3n)</p></div>\n      <button class=\"modal-close\" id=\"closeHaveBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div clas",
    "s=\"modal-body\">\n      <p class=\"confirm-copy\" id=\"haveText\"></p>\n      <button class=\"btn-sec\" id=\"haveGoneBtn\" type=\"button\" style=\"width:100%\">Ya no me queda \u2192 a\u00f1adir</button>\n  ",
    "  </div>\n    <div class=\"modal-foot\">\n      <button class=\"btn-sec\" id=\"haveNoBtn\" type=\"button\">No, ya tengo</button>\n      <button class=\"btn-pri\" id=\"haveYesBtn\" type=\"button\">A",
    "\u00f1adir igualmente</button>\n    </div>\n  </div>\n</div>\n\n<div class=\"modal-backdrop\" id=\"clearConfirmModal\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"clearConfirmTitle\">\n  <div",
    " class=\"modal\">\n    <div class=\"modal-head\">\n      <div>\n        <h2 id=\"clearConfirmTitle\">\ud83e\uddf9 Quitar comprados</h2>\n        <p class=\"modal-sub\">Se quitar\u00e1n de la lista para toda l",
    "a familia</p>\n      </div>\n      <button class=\"modal-close\" id=\"closeClearConfirmBtn\" type=\"button\" aria-label=\"Cerrar\">\u2715</button>\n    </div>\n    <div class=\"modal-body\">\n      <p",
    " class=\"confirm-copy\" id=\"clearConfirmText\">\u00bfQuitar los art\u00edculos comprados?</p>\n      <p class=\"confirm-note\">Los art\u00edculos sin comprar y los precios guardados se conservan.</p>\n ",
    "   </div>\n    <div class=\"modal-foot\">\n      <button class=\"btn-sec\" id=\"cancelClearAllBtn\" type=\"button\">Cancelar</button>\n      <button class=\"btn-danger\" id=\"confirmClearAllBtn\"",
    " type=\"button\">S\u00ed, quitarlos</button>\n    </div>\n  </div>\n</div>\n\n<div class=\"toast\" id=\"toast\"></div>\n\n<script>\n// Ajuste din\u00e1mico de viewport y teclado virtual en m\u00f3viles\n(functi",
    "on () {\n  var root = document.documentElement;\n  function syncViewport() {\n    var vv = window.visualViewport;\n    if (!vv) {\n      root.style.setProperty(\"--vvh\", window.innerHeig",
    "ht + \"px\");\n      root.style.setProperty(\"--kb-offset\", \"0px\");\n      document.body.classList.remove(\"keyboard-open\");\n      return;\n    }\n    var kb = Math.max(0, Math.round(windo",
    "w.innerHeight - vv.height - vv.offsetTop));\n    root.style.setProperty(\"--vvh\", Math.round(vv.height) + \"px\");\n    root.style.setProperty(\"--kb-offset\", kb + \"px\");\n    var addEl =",
    " document.getElementById(\"addContainer\");\n    if (addEl) {\n      var addH = addEl.offsetHeight || 105;\n      var avail = Math.max(96, Math.round(vv.height - addH - 24));\n      root",
    ".style.setProperty(\"--ac-max-h\", Math.min(avail, 230) + \"px\");\n    }\n    if (kb > 90) {\n      document.body.classList.add(\"keyboard-open\");\n      var active = document.activeElemen",
    "t;\n      if (active && (active.tagName === \"INPUT\" || active.tagName === \"SELECT\")) {\n        setTimeout(function () {\n          try { active.scrollIntoView({ block: \"nearest\", beh",
    "avior: \"smooth\" }); } catch (e) {}\n        }, 60);\n      }\n    } else {\n      document.body.classList.remove(\"keyboard-open\");\n    }\n  }\n  syncViewport();\n  if (window.visualViewpo",
    "rt) {\n    window.visualViewport.addEventListener(\"resize\", syncViewport);\n    window.visualViewport.addEventListener(\"scroll\", syncViewport);\n  }\n  window.addEventListener(\"resize\"",
    ", syncViewport);\n  document.addEventListener(\"focusin\", function (e) {\n    if (e.target && (e.target.tagName === \"INPUT\" || e.target.tagName === \"SELECT\")) {\n      setTimeout(funct",
    "ion () {\n        syncViewport();\n        try { e.target.scrollIntoView({ block: \"nearest\", behavior: \"smooth\" }); } catch (err) {}\n      }, 120);\n    }\n  });\n  document.addEventLis",
    "tener(\"focusout\", function () {\n    setTimeout(syncViewport, 120);\n  });\n})();\n\n// PDF.js se descarga solo cuando hace falta (al leer un PDF), no al abrir la app\nvar pdfLoading = n",
    "ull;\nfunction loadPdfJs() {\n  if (window.pdfjsLib) return Promise.resolve();\n  if (!pdfLoading) pdfLoading = new Promise(function (ok, ko) {\n    var sc = document.createElement(\"sc",
    "ript\");\n    sc.src = \"https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js\";\n    sc.onload = function () { if (!window.pdfjsLib) { pdfLoading = null; ko(new Error(\"pdf",
    "js\")); return; } pdfjsLib.GlobalWorkerOptions.workerSrc = \"https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js\"; ok(); };\n    sc.onerror = function () { pdfLoa",
    "ding = null; ko(new Error(\"pdfjs\")); };\n    document.head.appendChild(sc);\n  });\n  return pdfLoading;\n}\n\n// La base de datos vive en este mismo Worker de Cloudflare (ruta /api/db) ",
    "y el acceso lo controla Cloudflare Access.\nvar DB_URL = location.origin + \"/api/db\";\n\n// Cada persona tiene su propia lista; se rellenan al arrancar (el servidor dice qui\u00e9n eres en",
    " /api/me)\nvar LISTA = \"\", base = \"\", pricesBase = \"\", ticketsBase = \"\", trashBase = \"\";\n\nvar auth = null;   // { uid, email }\n// Al cerrar sesi\u00f3n se borran tambi\u00e9n la cach\u00e9 de la l",
    "ista y la cola de cambios (por si el m\u00f3vil lo usa otra persona)\nfunction wipeLocal() {\n  try {\n    localStorage.removeItem(\"cesta_queue\"); localStorage.removeItem(\"cesta_me\");\n    ",
    "Object.keys(localStorage).forEach(function (k) { if (k.indexOf(\"cesta_cache:\") === 0 || k.indexOf(\"cesta_pantry:\") === 0) localStorage.removeItem(k); });\n  } catch (e) {}\n}\nfunctio",
    "n logout() {\n  wipeLocal();\n  _fetch(\"/api/logout\", { method: \"POST\", credentials: \"same-origin\" }).catch(function () {}).then(function () { location.reload(); });\n}\n// Sesi\u00f3n cadu",
    "cada: Cloudflare pide volver a entrar con un c\u00f3digo por correo\nvar sessionShown = false;\nfunction sessionExpired() {\n  if (sessionShown) return;\n  sessionShown = true;\n  var bar = ",
    "document.getElementById(\"sessionBar\"); if (bar) bar.hidden = false;\n}\n\nvar _fetch = window.fetch.bind(window);\n// Peticiones a la base de datos (el acceso lo controla Cloudflare Ac",
    "cess con su cookie) y, si no hay conexi\u00f3n,\n// las escrituras se guardan en una cola local y se reenv\u00edan al volver a estar online.\nvar QUEUE_KEY = \"cesta_queue\";\nfunction qGet() { t",
    "ry { return JSON.parse(localStorage.getItem(QUEUE_KEY) || \"[]\"); } catch (e) { return []; } }\nfunction qSet(q) { try { localStorage.setItem(QUEUE_KEY, JSON.stringify(q)); } catch (",
    "e) {} if (window.updateSyncPill) updateSyncPill(); }\nasync function rawDb(url, opts) {\n  // redirect:\"manual\": si la sesi\u00f3n de Access ha caducado, Cloudflare redirige al inicio de ",
    "sesi\u00f3n y lo detectamos aqu\u00ed\n  var r = await _fetch(url, Object.assign({ credentials: \"same-origin\", redirect: \"manual\", cache: \"no-store\" }, opts || {}));\n  if (r.type === \"opaquer",
    "edirect\" || r.status === 401) { sessionExpired(); throw new Error(\"session\"); }\n  return r;\n}\nfunction queueWrite(method, url, opts) {\n  var out = {};\n  if (method === \"POST\") {\n  ",
    "  // Un POST de Firebase genera la clave en el servidor; offline la generamos aqu\u00ed y lo convertimos en PUT\n    var id = \"off\" + Date.now().toString(36) + Math.random().toString(36)",
    ".slice(2, 6);\n    url = url.replace(/\\.json$/, \"/\" + id + \".json\");\n    method = \"PUT\"; out = { name: id };\n  }\n  var q = qGet(); q.push({ m: method, u: url, b: (opts && opts.body)",
    " || null }); qSet(q);\n  return new Response(JSON.stringify(out), { status: 200, headers: { \"Content-Type\": \"application/json\" } });\n}\nvar flushing = null;\nfunction flushQueue() {\n ",
    " if (flushing) return flushing;\n  flushing = (async function () {\n    var q, dropped = false;\n    while ((q = qGet()).length) {\n      var e = q[0], r;\n      if (typeof e.u !== \"str",
    "ing\" || e.u.indexOf(DB_URL + \"/\") !== 0) { q = qGet(); q.shift(); qSet(q); continue; }\n      try { r = await rawDb(e.u, { method: e.m, body: e.b }); } catch (err) { break; }\n      ",
    "if (r.ok) { /* enviado */ }\n      else if (r.status >= 400 && r.status < 500) { dropped = true; }\n      else break;\n      q = qGet(); q.shift(); qSet(q);\n    }\n    if (dropped) sho",
    "wToast(\"Alg\u00fan cambio no se pudo sincronizar\");\n  })().then(function () { flushing = null; }, function () { flushing = null; });\n  return flushing;\n}\nwindow.fetch = async function (",
    "url, opts) {\n  if (typeof url === \"string\" && url.indexOf(DB_URL) === 0) {\n    var method = ((opts && opts.method) || \"GET\").toUpperCase();\n    if (method !== \"GET\" && url.indexOf(",
    "\"/prices\") > -1) lastPricesAt = 0;\n    try { return await rawDb(url, opts); }\n    catch (e) {\n      if (method !== \"GET\" && (e instanceof TypeError || (e && e.message === \"session\"",
    "))) { if (e instanceof TypeError) showToast(\"Sin conexi\u00f3n: se guardar\u00e1 al volver\"); return queueWrite(method, url, opts); }\n      throw e;\n    }\n  }\n  return _fetch(url, opts);\n};\n",
    "\nvar list = document.getElementById(\"list\"),\n    statusEl = document.getElementById(\"status\"),\n    txt = document.getElementById(\"txt\"),\n    qtyEl = document.getElementById(\"qty\"),",
    "\n    unitEl = document.getElementById(\"unit\"),\n    count = document.getElementById(\"count\"),\n    totalPill = document.getElementById(\"totalPill\"),\n    clearAllBtn = document.getEle",
    "mentById(\"clearAllBtn\");\n\nvar APP_VERSION = \"2026.12.27-1\";\nvar pantry = {}, pantryBase = \"\";\nvar loadBusy = 0, idlePolls = 0, pollTimer = null, lastPricesAt = 0;\nvar items = {}, p",
    "rices = {}, rows = {}, editingId = null, lastJson = \"\", lastPricesJson = \"\", unitManual = false;\n\nvar ICONS = [\n // CARNE\n [\"\ud83e\udd69\",\"solomillo entrecot chuleta chuletas costilla costil",
    "las lomo secreto presa pluma cordero cabrito conejo ternera cerdo buey vacuno filete filetes carne carnes picada hamburguesa albondiga albondigas cochinillo cecina morcillo rabo ca",
    "rrillera redondo aguja\"],\n [\"\ud83c\udf57\",\"pollo pavo pechuga muslo muslos contramuslo contramuslos alitas pato codorniz nuggets\"],\n [\"\ud83e\udd53\",\"bacon beicon panceta tocino\"],\n [\"\ud83c\udf2d\",\"salchicha sal",
    "chichas frankfurt chorizo longaniza butifarra morcilla sobrasada\"],\n [\"\ud83c\udf56\",\"jamon serrano iberico fiambre mortadela lacon paleta pernil chopped\"],\n // PESCADO\n [\"\ud83d\udc1f\",\"pescado atun sa",
    "lmon merluza bacalao lubina dorada sardina sardinas boqueron boquerones anchoa anchoas caballa trucha rape lenguado pescadilla rodaballo abadejo panga tilapia bonito emperador pez\"",
    "],\n [\"\ud83e\udd90\",\"gamba gambas langostino langostinos marisco camaron cigala cigalas\"],\n [\"\ud83e\udd91\",\"calamar calamares sepia pulpo chipiron\"],\n [\"\ud83e\udd80\",\"cangrejo centollo surimi bogavante langosta\"",
    "],\n [\"\ud83e\uddaa\",\"mejillon mejillones almeja almejas ostra ostras berberechos berberecho navajas\"],\n // LACTEOS Y HUEVOS\n [\"\ud83e\udd5b\",\"leche batido yogur yogures yogurt nata kefir natillas cuajad",
    "a flan colacao nesquik\"],\n [\"\ud83e\uddc0\",\"queso quesos mozzarella parmesano cheddar brie requeson feta gouda emmental burgos manchego cabra tetilla philadelphia\"],\n [\"\ud83c\udf66\",\"helado helados pol",
    "o polos\"],\n [\"\ud83e\udd5a\",\"huevo huevos\"],\n [\"\ud83e\uddc8\",\"mantequilla margarina\"],\n // PAN Y DULCES\n [\"\ud83e\udd56\",\"baguette barra chapata\"],\n [\"\ud83c\udf5e\",\"pan molde hogaza tostada tostadas panecillo panecillos bi",
    "mbo\"],\n [\"\ud83e\udd50\",\"croissant cruasan cruasanes bolleria napolitana ensaimada\"],\n [\"\ud83c\udf69\",\"donut donuts rosquilla rosquillas berlina\"],\n [\"\ud83e\uddc1\",\"magdalena magdalenas muffin cupcake\"],\n [\"\ud83c\udf6a\",\"",
    "galleta galletas\"],\n [\"\ud83c\udf70\",\"tarta pastel pasteles bizcocho\"],\n [\"\ud83c\udf6b\",\"chocolate cacao nutella turron turrones\"],\n [\"\ud83c\udf6c\",\"caramelo caramelos gominola gominolas chuche chuches\"],\n [\"\ud83c\udf6d\",",
    "\"piruleta piruletas\"],\n [\"\ud83c\udf7f\",\"palomitas palomita snack snacks aperitivo ganchitos\"],\n [\"\ud83c\udf5f\",\"patatas-fritas\"],\n [\"\ud83e\udd5e\",\"tortita tortitas crepe crepes\"],\n [\"\ud83c\udf2f\",\"wrap wraps tortilla-tri",
    "go\"],\n // FRUTA\n [\"\ud83c\udf4e\",\"manzana manzanas fruta frutas granada\"],\n [\"\ud83c\udf50\",\"pera peras\"],\n [\"\ud83c\udf4c\",\"platano platanos banana bananas\"],\n [\"\ud83c\udf4a\",\"naranja naranjas mandarina mandarinas clementi",
    "na clementinas pomelo\"],\n [\"\ud83c\udf4b\",\"limon limones lima\"],\n [\"\ud83c\udf47\",\"uva uvas\"],\n [\"\ud83c\udf53\",\"fresa fresas fresones fres\u00f3n\"],\n [\"\ud83c\udf49\",\"sandia\"],\n [\"\ud83c\udf48\",\"melon\"],\n [\"\ud83c\udf51\",\"melocoton melocotones nectar",
    "ina nectarinas paraguayo paraguayos ciruela ciruelas albaricoque albaricoques\"],\n [\"\ud83c\udf4d\",\"pina\"],\n [\"\ud83e\udd5d\",\"kiwi kiwis\"],\n [\"\ud83e\udd6d\",\"mango papaya\"],\n [\"\ud83c\udf52\",\"cereza cerezas picota\"],\n [\"\ud83e\uded0\",\"a",
    "randano arandanos frambuesa frambuesas moras frutos-rojos\"],\n [\"\ud83e\udd65\",\"coco\"],\n [\"\ud83e\udd51\",\"aguacate aguacates\"],\n // VERDURA\n [\"\ud83e\udd55\",\"zanahoria zanahorias\"],\n [\"\ud83c\udf45\",\"tomate tomates\"],\n [\"\ud83e\udd54\",\"",
    "patata patatas papa papas\"],\n [\"\ud83c\udf60\",\"boniato batata\"],\n [\"\ud83e\uddc5\",\"cebolla cebollas cebolleta puerro puerros\"],\n [\"\ud83e\uddc4\",\"ajo ajos\"],\n [\"\ud83e\udd52\",\"pepino pepinos calabacin calabacines pepinillo p",
    "epinillos\"],\n [\"\ud83e\udd6c\",\"lechuga espinaca espinacas acelga acelgas col repollo canonigos rucula escarola endivia berza\"],\n [\"\ud83e\udd57\",\"ensalada ensaladas\"],\n [\"\ud83e\udd66\",\"brocoli coliflor verdura ve",
    "rduras hortaliza hortalizas coles\"],\n [\"\ud83c\udf3d\",\"maiz mazorca\"],\n [\"\ud83e\uded1\",\"pimiento pimientos\"],\n [\"\ud83c\udf36\ufe0f\",\"guindilla picante chile pimenton\"],\n [\"\ud83c\udf46\",\"berenjena berenjenas\"],\n [\"\ud83c\udf44\",\"champinon",
    " champinones seta setas\"],\n [\"\ud83c\udf83\",\"calabaza\"],\n [\"\ud83c\udf3f\",\"perejil cilantro albahaca hierbabuena menta romero tomillo laurel oregano hierbas\"],\n [\"\ud83e\udedb\",\"guisante guisantes judia-verde judi",
    "as-verdes habas edamame\"],\n [\"\ud83e\uded8\",\"lenteja lentejas garbanzo garbanzos alubia alubias judia judias legumbre legumbres\"],\n [\"\ud83c\udf31\",\"esparrago esparragos alcachofa alcachofas apio remola",
    "cha rabano rabanos brotes\"],\n // DESPENSA\n [\"\ud83c\udf5d\",\"pasta espagueti espaguetis macarron macarrones fideo fideos tallarines lasana lasanas canelones tortellini ravioli\"],\n [\"\ud83c\udf5a\",\"arroz\"",
    "],\n [\"\ud83c\udf63\",\"sushi\"],\n [\"\ud83c\udf55\",\"pizza pizzas\"],\n [\"\ud83e\udd6b\",\"conserva conservas lata latas salsa-tomate tomate-frito ketchup mostaza mayonesa salsa salsas\"],\n [\"\ud83c\udf72\",\"caldo sopa sopas pure crema",
    "-verduras cocido guiso\"],\n [\"\ud83e\udd6a\",\"bocadillo bocadillos sandwich sandwiches\"],\n [\"\ud83e\udd5f\",\"empanada empanadilla empanadillas croquetas croqueta gyozas\"],\n [\"\ud83c\udf73\",\"tortilla\"],\n [\"\ud83c\udf6f\",\"miel me",
    "rmelada\"],\n [\"\ud83e\uddc2\",\"sal azucar pimienta especia especias\"],\n [\"\ud83c\udf3e\",\"harina levadura maicena\"],\n [\"\ud83e\udd5c\",\"cacahuete cacahuetes almendra almendras nuez nueces pistacho pistachos avellana a",
    "vellanas anacardo anacardos pipas frutos-secos\"],\n [\"\ud83e\udd63\",\"cereal cereales avena muesli\"],\n [\"\ud83e\uded2\",\"aceite aceituna aceitunas\"],\n [\"\ud83c\udf76\",\"vinagre\"],\n [\"\ud83e\uddca\",\"hielo congelado congelados\"],\n",
    " [\"\ud83e\uddc6\",\"tofu soja hummus pate\"],\n // BEBIDAS\n [\"\ud83d\udca7\",\"agua\"],\n [\"\ud83e\uddc3\",\"zumo zumos\"],\n [\"\ud83e\udd64\",\"refresco refrescos cola fanta sprite tonica gaseosa aquarius nestea redbull monster\"],\n [\"\ud83c\udf7a\",",
    "\"cerveza cervezas\"],\n [\"\ud83c\udf77\",\"vino vinos tinto blanco rosado\"],\n [\"\ud83c\udf7e\",\"cava champan sidra\"],\n [\"\ud83e\udd43\",\"whisky ron ginebra vodka licor brandy co\u00f1ac\"],\n [\"\u2615\",\"cafe capsulas\"],\n [\"\ud83c\udf75\",\"te i",
    "nfusion infusiones manzanilla poleo\"],\n // LIMPIEZA E HIGIENE\n [\"\ud83e\uddfb\",\"papel-higienico papel-cocina papel-de-cocina servilleta servilletas panuelos rollo rollos\"],\n [\"\ud83e\uddfc\",\"jabon gel m",
    "anos\"],\n [\"\ud83e\uddf4\",\"champu acondicionador desodorante crema colonia perfume detergente suavizante lejia fregasuelos limpiador lavavajillas quitagrasas amoniaco ambientador limpiacristal",
    "es\"],\n [\"\ud83e\udea5\",\"cepillo-dientes pasta-dientes pasta-de-dientes dentifrico enjuague\"],\n [\"\ud83e\uddfd\",\"esponja estropajo bayeta bayetas fregona\"],\n [\"\ud83e\uddf9\",\"escoba mopa recogedor\"],\n [\"\ud83d\uddd1\ufe0f\",\"bolsas",
    "-basura bolsa-basura bolsas-de-basura basura\"],\n [\"\ud83e\ude92\",\"cuchilla cuchillas maquinilla afeitar\"],\n [\"\ud83e\uddf7\",\"algodon bastoncillos toallitas\"],\n [\"\ud83d\udce6\",\"aluminio albal film papel-aluminio\"]",
    ",\n // BEBE, MASCOTAS, SALUD\n [\"\ud83c\udf7c\",\"biberon potito potitos\"],\n [\"\ud83d\udc76\",\"panal panales bebe\"],\n [\"\ud83d\udc36\",\"perro pienso-perro\"],\n [\"\ud83d\udc31\",\"gato arena-gato pienso-gato\"],\n [\"\ud83d\udc3e\",\"mascota pienso\"]",
    ",\n [\"\ud83d\udc8a\",\"medicina pastilla pastillas paracetamol ibuprofeno vitaminas jarabe\"],\n [\"\ud83e\ude79\",\"tirita tiritas\"],\n [\"\ud83d\ude37\",\"mascarilla mascarillas\"],\n // HOGAR Y OCASIONES\n [\"\ud83d\udd6f\ufe0f\",\"vela velas\"]",
    ",\n [\"\ud83d\udd0b\",\"pila pilas bateria\"],\n [\"\ud83d\udca1\",\"bombilla bombillas\"],\n [\"\ud83c\udf84\",\"navidad navide\u00f1o\"],\n [\"\ud83c\udf82\",\"cumpleanos\"],\n [\"\ud83c\udf81\",\"regalo regalos\"],\n [\"\ud83c\udf88\",\"globos globo\"],\n [\"\ud83d\udc90\",\"flores ramo\"],\n [",
    "\"\ud83e\udeb4\",\"planta plantas\"],\n [\"\u270f\ufe0f\",\"boli lapiz lapices rotulador cartulina cartulinas cuaderno\"],\n [\"\ud83d\udcc4\",\"folios folio\"],\n [\"\ud83e\udde6\",\"calcetines calcetin\"],\n [\"\ud83d\udc55\",\"camiseta camisetas ropa\"]\n]",
    ";\n\nfunction norm(t) {\n  return (t || \"\").toLowerCase().normalize(\"NFD\").replace(/[\\u0300-\\u036f]/g, \"\");\n}\n\nfunction cleanKey(t) {\n  return norm(t).replace(/[^a-z0-9\u00f1 ]+/g, \" \").re",
    "place(/\\s+/g, \" \").trim();\n}\n\nvar INDEX = {}, PHR = [];\nICONS.forEach(function(e){\n  e[1].split(\" \").forEach(function(k){\n    k = norm(k);\n    if (k.indexOf(\"-\") > -1) PHR.push([k.",
    "replace(/-/g, \" \"), e[0]]);\n    else if (!INDEX[k]) INDEX[k] = e[0];\n  });\n});\n\nfunction iconFor(text){\n  var t = cleanKey(text);\n  if (!t) return \"\ud83d\uded2\";\n  for (var p = 0; p < PHR.le",
    "ngth; p++) { if ((\" \" + t + \" \").indexOf(\" \" + PHR[p][0] + \" \") > -1) return PHR[p][1]; }\n  var words = t.split(\" \"), w, key;\n  for (w = 0; w < words.length; w++) {\n    var x = wor",
    "ds[w];\n    var forms = [x, x.replace(/s$/, \"\"), x.replace(/es$/, \"\")];\n    for (var f = 0; f < forms.length; f++) if (INDEX[forms[f]]) return INDEX[forms[f]];\n  }\n  for (w = 0; w <",
    " words.length; w++) {\n    var wd = words[w];\n    if (wd.length < 5) continue;\n    for (key in INDEX) {\n      if (key.length >= 5 && (wd.indexOf(key) === 0 || (key.indexOf(wd) === 0",
    " && wd.length >= 6))) return INDEX[key];\n    }\n  }\n  return \"\ud83d\uded2\";\n}\n\nvar WEIGHT_ICONS = \"\ud83e\udd69\ud83c\udf57\ud83e\udd53\ud83c\udf2d\ud83c\udf56\ud83d\udc1f\ud83e\udd90\ud83e\udd91\ud83e\udd80\ud83e\uddaa\ud83c\udf4e\ud83c\udf50\ud83c\udf4c\ud83c\udf4a\ud83c\udf4b\ud83c\udf47\ud83c\udf53\ud83c\udf49\ud83c\udf48\ud83c\udf51\ud83c\udf4d\ud83e\udd5d\ud83e\udd6d\ud83c\udf52\ud83e\uded0\ud83e\udd65\ud83e\udd55\ud83c\udf45\ud83e\udd54\ud83c\udf60\ud83e\uddc5\ud83e\udd52\ud83e\udd6c\ud83e\udd66\ud83c\udf3d\ud83e\uded1\ud83c\udf46\ud83c\udf44\ud83c\udf83\ud83c\udf31\ud83e\udedb\ud83e\uded8\ud83e\uddc0\";\n\n// Cat\u00e1logo base en espa\u00f1ol generado desde IC",
    "ONS + productos frecuentes del d\u00eda a d\u00eda\nvar EXTRA_CATALOG = [\n  \"Leche entera\", \"Leche semidesnatada\", \"Leche desnatada\", \"Pan de molde\", \"Barra de pan\",\n  \"Huevos camperos\", \"Pec",
    "huga de pollo\", \"Muslos de pollo\", \"Carne picada\", \"Filetes de ternera\",\n  \"Jam\u00f3n serrano\", \"Jam\u00f3n cocido\", \"Salm\u00f3n fresco\", \"At\u00fan en lata\", \"Yogur natural\",\n  \"Yogures de sabores\"",
    ", \"Queso rallado\", \"Queso fresco\", \"Mantequilla\", \"Aceite de oliva virgen extra\",\n  \"Aceite de girasol\", \"Arroz redondo\", \"Macarrones\", \"Espaguetis\", \"Tomate frito\",\n  \"Pl\u00e1tanos\", ",
    "\"Manzanas\", \"Naranjas\", \"Mandarinas\", \"Fresas\", \"Peras\", \"Kiwis\", \"Aguacates\", \"Limones\",\n  \"Tomates\", \"Patatas\", \"Cebollas\", \"Ajos\", \"Zanahorias\", \"Calabac\u00edn\", \"Pimiento rojo\", \"P",
    "imiento verde\",\n  \"Lechuga\", \"Espinacas\", \"Champi\u00f1ones\", \"Br\u00f3coli\", \"Pepino\", \"Garbanzos\", \"Lentejas\",\n  \"Agua mineral\", \"Zumo de naranja\", \"Cerveza\", \"Vino tinto\", \"Caf\u00e9 molido\", ",
    "\"C\u00e1psulas de caf\u00e9\",\n  \"Galletas\", \"Chocolate negro\", \"Cereales\", \"Mermelada\", \"Miel\", \"Az\u00facar\", \"Sal\", \"Harina\",\n  \"Papel higi\u00e9nico\", \"Papel de cocina\", \"Servilletas\", \"Gel de duch",
    "a\", \"Champ\u00fa\", \"Pasta de dientes\",\n  \"Detergente lavadora\", \"Suavizante\", \"Lavavajillas\", \"Lej\u00eda\", \"Bolsas de basura\", \"Papel de aluminio\"\n];\n\nvar BASE_SUGGESTIONS = (function () {\n",
    "  var map = {};\n  function register(label) {\n    var clean = label.trim();\n    if (!clean) return;\n    var formatted = clean.charAt(0).toUpperCase() + clean.slice(1);\n    var k = c",
    "leanKey(formatted);\n    if (!k || map[k]) return;\n    var ic = iconFor(formatted);\n    var u = WEIGHT_ICONS.indexOf(ic) > -1 ? \"kg\" : \"ud\";\n    map[k] = { name: formatted, key: k, ",
    "icon: ic, unit: u };\n  }\n  EXTRA_CATALOG.forEach(register);\n  ICONS.forEach(function (entry) {\n    entry[1].split(\" \").forEach(function (word) {\n      if (word.length >= 3) registe",
    "r(word.replace(/-/g, \" \"));\n    });\n  });\n  return Object.keys(map).map(function (k) { return map[k]; });\n})();\n\nfunction showToast(msg) {\n  var el = document.getElementById(\"toast",
    "\");\n  el.textContent = msg;\n  el.classList.add(\"show\");\n  clearTimeout(el._t);\n  el._t = setTimeout(function () { el.classList.remove(\"show\"); }, 2800);\n}\n\n// Aviso con bot\u00f3n \u00abDesh",
    "acer\u00bb (6 s)\nvar undoBar = null, undoTimer = null, undoFn = null;\nfunction hideUndo() { undoFn = null; clearTimeout(undoTimer); if (undoBar) undoBar.classList.remove(\"show\"); }\nfunc",
    "tion showUndo(msg, fn) {\n  if (!undoBar) {\n    undoBar = document.createElement(\"div\"); undoBar.className = \"undo-bar\"; undoBar.setAttribute(\"role\", \"status\");\n    var sp = documen",
    "t.createElement(\"span\"), bt = document.createElement(\"button\");\n    bt.type = \"button\"; bt.textContent = \"Deshacer\";\n    bt.onclick = function () { var f = undoFn; hideUndo(); if (",
    "f) f(); };\n    undoBar.appendChild(sp); undoBar.appendChild(bt); document.body.appendChild(undoBar);\n  }\n  undoBar.firstChild.textContent = msg; undoFn = fn;\n  undoBar.classList.ad",
    "d(\"show\");\n  clearTimeout(undoTimer); undoTimer = setTimeout(hideUndo, 6000);\n}\n\nfunction formatEur(num) {\n  return num.toFixed(2).replace(\".\", \",\") + \" \u20ac\";\n}\n\nfunction parseQty(qS",
    "tr) {\n  var n = parseFloat(String(qStr || \"1\").replace(\",\", \".\"));\n  return isNaN(n) || n <= 0 ? 1 : n;\n}\n\n// Busca el precio guardado que mejor encaja con el art\u00edculo de la lista\n",
    "function findPriceEntry(item) {\n  if (typeof item.manualPrice === \"number\" && !isNaN(item.manualPrice) && item.manualPrice > 0) {\n    return { price: item.manualPrice, unit: item.u",
    " || \"ud\", exact: true };\n  }\n  var target = cleanKey(item.text || \"\");\n  if (!target) return null;\n\n  if (prices[target] && typeof prices[target].price === \"number\") {\n    return p",
    "rices[target];\n  }\n\n  var stopWords = { \"de\":1, \"la\":1, \"el\":1, \"los\":1, \"las\":1, \"con\":1, \"sin\":1, \"en\":1, \"al\":1, \"del\":1, \"pack\":1, \"ud\":1, \"kg\":1, \"gr\":1, \"ml\":1 };\n  var tWord",
    "s = target.split(\" \").filter(function (w) { return w.length >= 3 && !stopWords[w]; });\n  if (!tWords.length) tWords = target.split(\" \");\n\n  var bestMatch = null;\n  var bestScore = ",
    "0;\n\n  Object.keys(prices).forEach(function (k) {\n    var entry = prices[k];\n    if (!entry || typeof entry.price !== \"number\") return;\n    var kWords = k.split(\" \").filter(function",
    " (w) { return w.length >= 3 && !stopWords[w]; });\n    if (!kWords.length) return;\n\n    var matches = 0;\n    tWords.forEach(function (tw) {\n      var twBase = tw.replace(/s$/, \"\");\n",
    "      for (var i = 0; i < kWords.length; i++) {\n        var kwBase = kWords[i].replace(/s$/, \"\");\n        if (twBase === kwBase || (twBase.length >= 4 && kwBase.indexOf(twBase) ===",
    " 0) || (kwBase.length >= 4 && twBase.indexOf(kwBase) === 0)) {\n          matches++;\n          break;\n        }\n      }\n    });\n\n    if (matches === tWords.length) {\n      var score",
    " = matches * 10 - Math.abs(kWords.length - tWords.length);\n      if (score > bestScore) {\n        bestScore = score;\n        bestMatch = entry;\n      }\n    }\n  });\n\n  return bestMa",
    "tch;\n}\n\n// Calcula el coste total de una l\u00ednea multiplicando cantidad y ajustando gramos/kg\nfunction calcLineTotal(item, priceEntry) {\n  if (!priceEntry) return null;\n  var q = par",
    "seQty(item.qty);\n  var itemU = item.u || \"ud\";\n  var priceU = priceEntry.unit || \"ud\";\n  var unitPrice = priceEntry.price;\n\n  if (itemU === \"g\" && priceU === \"kg\") {\n    return (q ",
    "/ 1000) * unitPrice;\n  }\n  if (itemU === \"kg\" && priceU === \"g\") {\n    return (q * 1000) * unitPrice;\n  }\n  return q * unitPrice;\n}\n\nfunction qtyLabel(it) { var u = it.u || \"ud\"; r",
    "eturn u === \"ud\" ? \"\u00d7\" + (it.qty || \"1\") : (it.qty || \"1\") + \" \" + u; }\nfunction setText(el, t) { if (el.textContent !== t) el.textContent = t; }\nfunction setStatus(m, err) { setTe",
    "xt(statusEl, m); statusEl.className = \"msg\" + (err ? \" err\" : \"\"); }\n\nvar SVG_TRASH = '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"r",
    "ound\" stroke-linejoin=\"round\"><path d=\"M3 6h18\"/><path d=\"M8 6V4h8v2\"/><path d=\"M19 6l-1 14H6L5 6\"/><path d=\"M10 11v6\"/><path d=\"M14 11v6\"/></svg>';\nvar SVG_EDIT = '<svg viewBox=\"0",
    " 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 20h9\"/><path d=\"M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z\"",
    "/></svg>';\nvar SVG_CHECK = '<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><polyline points=\"20 6 9 17 4 12\"/></svg>';\n\nf",
    "unction sigOf(it) {\n  var pe = findPriceEntry(it);\n  var pSig = pe ? pe.price + \":\" + (pe.unit || \"ud\") : \"none\";\n  var bSig = it.bought ? \"1\" : \"0\";\n  return (it.text || \"\") + \"|\"",
    " + (it.qty || \"1\") + \"|\" + (it.u || \"ud\") + \"|\" + pSig + \"|\" + bSig;\n}\n\nfunction toggleBought(id) {\n  if (!items[id]) return;\n  var nextBought = !items[id].bought;\n  items[id].boug",
    "ht = nextBought;\n  render();\n  showToast(nextBought ? \"\u2713 Marcado como comprado\" : \"Desmarcado de la compra\");\n  fetch(base + \"/\" + id + \".json\", {\n    method: \"PATCH\",\n    body: JS",
    "ON.stringify({ bought: nextBought })\n  }).catch(function () {\n    setStatus(\"No se pudo actualizar el estado de compra. Revisa la conexi\u00f3n.\", true);\n  });\n}\n\nfunction buildRow(id) ",
    "{\n  var it = items[id], li = document.createElement(\"li\");\n  if (it.bought) li.classList.add(\"bought\");\n\n  var chk = document.createElement(\"button\");\n  chk.type = \"button\";\n  chk.",
    "className = \"chk\";\n  chk.innerHTML = SVG_CHECK;\n  chk.setAttribute(\"aria-label\", it.bought ? \"Desmarcar como comprado\" : \"Marcar como comprado\");\n  chk.setAttribute(\"aria-pressed\",",
    " it.bought ? \"true\" : \"false\");\n  chk.onclick = function (e) {\n    e.stopPropagation();\n    toggleBought(id);\n  };\n\n  var ic = document.createElement(\"span\"); ic.className = \"ic\"; ",
    "ic.textContent = iconFor(it.text || \"\");\n\n  var info = document.createElement(\"div\"); info.className = \"item-info\";\n  var s = document.createElement(\"span\"); s.className = \"t\"; s.t",
    "extContent = it.text || \"\";\n\n  var meta = document.createElement(\"div\"); meta.className = \"meta-row\";\n  var pe = findPriceEntry(it);\n  var lineTotal = calcLineTotal(it, pe);\n  var ",
    "pTag = document.createElement(\"span\");\n  if (lineTotal !== null) {\n    pTag.className = \"p-tag has-price\";\n    var unitHint = pe.unit === \"kg\" ? \" (\" + formatEur(pe.price) + \"/kg)\"",
    " : \"\";\n    pTag.textContent = \"~\" + formatEur(lineTotal) + unitHint + (pe.store ? \" \u00b7 \" + String(pe.store).slice(0, 14) : \"\");\n  } else {\n    pTag.className = \"p-tag\";\n    pTag.tex",
    "tContent = \"Sin precio\";\n  }\n  meta.appendChild(pTag);\n  info.appendChild(s);\n  info.appendChild(meta);\n\n  var q = document.createElement(\"em\"); q.className = \"q\"; q.style.fontStyl",
    "e = \"normal\"; q.textContent = qtyLabel(it);\n  var ed = document.createElement(\"button\"); ed.type = \"button\"; ed.className = \"ed\"; ed.setAttribute(\"aria-label\", \"Editar\"); ed.innerH",
    "TML = SVG_EDIT;\n  var b = document.createElement(\"button\"); b.type = \"button\"; b.className = \"del\"; b.setAttribute(\"aria-label\", \"Borrar: ya est\u00e1 en el carro\"); b.innerHTML = SVG_T",
    "RASH;\n\n  var startEdit = function () { editingId = id; render(); };\n  ed.onclick = startEdit; info.onclick = startEdit;\n  b.onclick = function () {\n    var saved = items[id];\n    d",
    "elete items[id]; render();\n    fetch(base + \"/\" + id + \".json\", { method: \"DELETE\" }).catch(function () { setStatus(\"No se pudo borrar. Revisa la conexi\u00f3n.\", true); });\n    var one",
    " = {}; one[id] = saved; trashAdd(one);\n    showUndo(\"Art\u00edculo quitado\", function () {\n      trashDrop([id]);\n      items[id] = saved; render();\n      fetch(base + \"/\" + id + \".json",
    "\", { method: \"PUT\", body: JSON.stringify(saved) }).catch(function () { setStatus(\"No se pudo deshacer. Revisa la conexi\u00f3n.\", true); });\n    });\n  };\n\n  li.appendChild(chk);\n  li.ap",
    "pendChild(ic);\n  li.appendChild(info);\n  li.appendChild(q);\n  li.appendChild(ed);\n  li.appendChild(b);\n  return { li: li };\n}\n\nfunction buildEdit(id) {\n  var it = items[id], li = d",
    "ocument.createElement(\"li\"); li.className = \"editing\";\n  var ti = document.createElement(\"input\"); ti.className = \"ein\"; ti.value = it.text || \"\"; ti.maxLength = 80; ti.setAttribut",
    "e(\"aria-label\", \"Nombre\");\n\n  var subrow = document.createElement(\"div\"); subrow.className = \"edit-subrow\";\n  var qi = document.createElement(\"input\"); qi.className = \"qty\"; qi.val",
    "ue = it.qty || \"1\"; qi.maxLength = 10; qi.inputMode = \"decimal\"; qi.setAttribute(\"aria-label\", \"Cantidad\");\n  var ui = document.createElement(\"select\"); ui.className = \"unit\"; ui.s",
    "etAttribute(\"aria-label\", \"Unidad\");\n  [\"ud\", \"kg\", \"g\", \"l\"].forEach(function (o) { var op = document.createElement(\"option\"); op.value = o; op.textContent = o; ui.appendChild(op)",
    "; });\n  ui.value = it.u || \"ud\";\n\n  var existingPrice = findPriceEntry(it);\n  var pi = document.createElement(\"input\");\n  pi.className = \"eprice\";\n  pi.placeholder = \"\u20ac/\" + (ui.val",
    "ue === \"g\" ? \"kg\" : ui.value);\n  pi.inputMode = \"decimal\";\n  pi.setAttribute(\"aria-label\", \"Precio en euros\");\n  if (existingPrice) {\n    pi.value = String(existingPrice.price).rep",
    "lace(\".\", \",\");\n  }\n  ui.addEventListener(\"change\", function () {\n    pi.placeholder = \"\u20ac/\" + (ui.value === \"g\" ? \"kg\" : ui.value);\n  });\n\n  subrow.appendChild(qi);\n  subrow.append",
    "Child(ui);\n  subrow.appendChild(pi);\n\n  var actions = document.createElement(\"div\"); actions.className = \"edit-actions\";\n  var ok = document.createElement(\"button\"); ok.type = \"but",
    "ton\"; ok.className = \"sv\"; ok.textContent = \"\u2713 Guardar\"; ok.setAttribute(\"aria-label\", \"Guardar\");\n  var no = document.createElement(\"button\"); no.type = \"button\"; no.className = \"",
    "cx\"; no.textContent = \"\u2715 Cancelar\"; no.setAttribute(\"aria-label\", \"Cancelar\");\n  actions.appendChild(ok);\n  actions.appendChild(no);\n\n  var save = function () {\n    var nt = ti.val",
    "ue.trim(); if (!nt) { ti.focus(); return; }\n    var nq = qi.value.trim() || \"1\", nu = ui.value;\n    var rawP = parseFloat(pi.value.replace(\",\", \".\"));\n    var patchData = { text: n",
    "t, qty: nq, u: nu };\n\n    if (!isNaN(rawP) && rawP > 0) {\n      var priceUnit = (nu === \"g\" || nu === \"kg\") ? \"kg\" : \"ud\";\n      patchData.manualPrice = rawP;\n      items[id].manua",
    "lPrice = rawP;\n      var pKey = cleanKey(nt);\n      if (pKey) {\n        var priceObj = { name: nt, price: rawP, unit: priceUnit, updated: Date.now() };\n        prices[pKey] = price",
    "Obj;\n        fetch(pricesBase + \"/\" + encodeURIComponent(pKey) + \".json\", {\n          method: \"PUT\",\n          body: JSON.stringify(priceObj)\n        }).catch(function(){});\n      ",
    "}\n    } else if (pi.value.trim() === \"\") {\n      patchData.manualPrice = null;\n      delete items[id].manualPrice;\n    }\n\n    items[id].text = nt; items[id].qty = nq; items[id].u =",
    " nu; editingId = null; render();\n    fetch(base + \"/\" + id + \".json\", { method: \"PATCH\", body: JSON.stringify(patchData) })\n      .catch(function () { setStatus(\"No se pudo guardar",
    " el cambio. Revisa la conexi\u00f3n.\", true); });\n  };\n  var cancel = function () { editingId = null; render(); };\n  ok.onclick = save; no.onclick = cancel;\n  [ti, qi, pi].forEach(funct",
    "ion (inp) {\n    inp.addEventListener(\"keydown\", function (e) {\n      if (e.key === \"Enter\") { e.preventDefault(); save(); }\n      else if (e.key === \"Escape\") { e.preventDefault();",
    " cancel(); }\n    });\n  });\n  li.appendChild(ti); li.appendChild(subrow); li.appendChild(actions);\n  return { li: li, focus: ti };\n}\n\nfunction updateSummary(ids) {\n  var boughtCount",
    " = 0;\n  ids.forEach(function (id) { if (items[id].bought) boughtCount++; });\n  clearAllBtn.hidden = boughtCount === 0;\n\n  if (!ids.length) {\n    setText(count, \"\");\n  } else if (bo",
    "ughtCount > 0) {\n    setText(count, boughtCount + \"/\" + ids.length + \" comprados\");\n  } else {\n    setText(count, ids.length + (ids.length === 1 ? \" art\u00edculo\" : \" art\u00edculos\"));\n  }",
    "\n\n  var total = 0;\n  var pricedCount = 0;\n  ids.forEach(function (id) {\n    var pe = findPriceEntry(items[id]);\n    var lt = calcLineTotal(items[id], pe);\n    if (lt !== null) {\n  ",
    "    total += lt;\n      pricedCount++;\n    }\n  });\n  if (ids.length > 0 && pricedCount > 0) {\n    var suffix = pricedCount < ids.length ? \" (\" + pricedCount + \"/\" + ids.length + \")\"",
    " : \"\";\n    setText(totalPill, \"Total est.: \" + formatEur(total) + suffix);\n  } else {\n    setText(totalPill, \"\");\n  }\n}\n\nfunction render() {\n  // Ordena los art\u00edculos no comprados ",
    "primero y los comprados al final, conservando orden de creaci\u00f3n dentro de cada grupo\n  var ids = Object.keys(items).sort(function (a, b) {\n    var ba = items[a].bought ? 1 : 0;\n   ",
    " var bb = items[b].bought ? 1 : 0;\n    if (ba !== bb) return ba - bb;\n    return (items[a].created || 0) - (items[b].created || 0);\n  });\n  Object.keys(rows).forEach(function (id) ",
    "{\n    if (!items[id]) { var l = rows[id].li; if (l.parentNode) l.parentNode.removeChild(l); delete rows[id]; }\n  });\n  var focusEl = null;\n  ids.forEach(function (id, i) {\n    var ",
    "sig = id === editingId ? \"edit\" : sigOf(items[id]), r = rows[id];\n    if (!r || r.sig !== sig) {\n      var built = id === editingId ? buildEdit(id) : buildRow(id);\n      if (r && r",
    ".li.parentNode) r.li.parentNode.replaceChild(built.li, r.li);\n      r = rows[id] = { li: built.li, sig: sig };\n      if (built.focus) focusEl = built.focus;\n    }\n    if (list.chil",
    "dren[i] !== r.li) list.insertBefore(r.li, list.children[i] || null);\n  });\n  setStatus(ids.length ? \"\" : \"La lista est\u00e1 vac\u00eda. \u00a1A\u00f1ade lo primero!\");\n  updateSummary(ids);\n  if (foc",
    "usEl) {\n    focusEl.focus();\n    focusEl.select();\n    setTimeout(function () {\n      try { focusEl.scrollIntoView({ block: \"nearest\", behavior: \"smooth\" }); } catch (e) {}\n    }, ",
    "120);\n  }\n}\n\nfunction readCache() { try { return JSON.parse(localStorage.getItem(\"cesta_cache:\" + LISTA) || \"null\"); } catch (e) { return null; } }\nfunction load() {\n  // Si hay ca",
    "mbios pendientes de enviar, se env\u00edan primero para no pisarlos con datos antiguos\n  if (qGet().length) { flushQueue().then(function () { if (!qGet().length) loadNow(); }); return; ",
    "}\n  loadNow();\n}\nfunction loadNow() {\n  if (loadBusy && Date.now() - loadBusy < 15000) return;   // ya hay una consulta en curso\n  loadBusy = Date.now();\n  // Los precios casi no c",
    "ambian: se piden al empezar y cada minuto, no en cada consulta\n  var needPrices = !lastPricesAt || Date.now() - lastPricesAt > 60000;\n  Promise.all([\n    fetch(base + \".json\").then",
    "(function (r) { if (!r.ok) { var er = new Error(r.status); er.status = r.status; throw er; } return r.json(); }),\n    needPrices\n      ? fetch(pricesBase + \".json\").then(function (",
    "r) { if (!r.ok) return undefined; lastPricesAt = Date.now(); return r.json().then(function (v) { return v || {}; }); }).catch(function () { return undefined; })\n      : Promise.res",
    "olve(undefined),\n    needPrices\n      ? fetch(pantryBase + \".json\").then(function (r) { return r.ok ? r.json().then(function (v) { return v || {}; }) : undefined; }).catch(function",
    " () { return undefined; })\n      : Promise.resolve(undefined)\n  ]).then(function (res) {\n    if (res[2] !== undefined) {\n      var pj2 = JSON.stringify(res[2]);\n      if (pj2 !== J",
    "SON.stringify(pantry)) {\n        pantry = res[2]; updatePantryChip();\n        try { localStorage.setItem(\"cesta_pantry:\" + LISTA, pj2); } catch (e) {}\n        if (byId(\"pantryModal",
    "\").classList.contains(\"open\")) renderPantry();\n      }\n    }\n    if (editingId) return;\n    var data = res[0] || {};\n    var pData = res[1] === undefined ? prices : res[1];\n    var",
    " j = JSON.stringify(data);\n    var pj = res[1] === undefined ? lastPricesJson : JSON.stringify(pData);\n    if (j === lastJson && pj === lastPricesJson) { idlePolls++; return; }\n   ",
    " idlePolls = 0;\n    lastJson = j;\n    lastPricesJson = pj;\n    items = data;\n    prices = pData;\n    try { localStorage.setItem(\"cesta_cache:\" + LISTA, JSON.stringify({ items: data",
    ", prices: pData })); } catch (e) {}\n    render();\n  }).catch(function (err) {\n    if (err && (err.status === 401 || err.status === 403) && LISTA !== auth.uid) {\n      // Te han qui",
    "tado de la lista compartida (o la invitaci\u00f3n se anul\u00f3): volver a la lista propia\n      try { localStorage.removeItem(\"cesta_cache:\" + LISTA); } catch (e) {}\n      setCurrentList(\"\"",
    ");\n      showToast(\"Ya no tienes acceso a esa lista\");\n      setTimeout(function () { location.reload(); }, 1200);\n      return;\n    }\n    if (lastJson === null || lastJson === und",
    "efined || lastJson === \"\") {\n      var c = readCache();\n      if (c) {\n        items = c.items || {}; prices = c.prices || {};\n        lastJson = JSON.stringify(items); lastPricesJ",
    "son = JSON.stringify(prices);\n        render();\n        return;\n      }\n      setStatus(\"No se pudo cargar la lista. Revisa la conexi\u00f3n.\", true);\n    }\n  }).then(function () { load",
    "Busy = 0; });\n}\n// Consulta peri\u00f3dica: 3 s mientras hay actividad, 8 s si lleva un rato sin cambios, y parada con la app en segundo plano\nfunction schedulePoll() {\n  clearTimeout(p",
    "ollTimer);\n  pollTimer = setTimeout(function () { load(); schedulePoll(); }, idlePolls > 20 ? 8000 : 3000);\n}\n[\"pointerdown\", \"keydown\"].forEach(function (ev) { document.addEventLi",
    "stener(ev, function () { idlePolls = 0; }, { passive: true }); });\n\n// Producto repetido: avisa si ya hay uno igual sin comprar en la lista\nfunction findPending(v) {\n  var k = clea",
    "nKey(v).replace(/s$/, \"\");\n  if (!k) return null;\n  var ids = Object.keys(items);\n  for (var i = 0; i < ids.length; i++) {\n    var it = items[ids[i]];\n    if (it && !it.bought && c",
    "leanKey(it.text || \"\").replace(/s$/, \"\") === k) return it;\n  }\n  return null;\n}\nvar dupModal = document.getElementById(\"dupModal\");\nfunction closeDup() { dupModal.classList.remove(",
    "\"open\"); }\nfunction clearAddFields() { txt.value = \"\"; qtyEl.value = \"1\"; unitEl.value = \"ud\"; unitManual = false; }\ndocument.getElementById(\"closeDupBtn\").onclick = closeDup;\ndupM",
    "odal.onclick = function (e) { if (e.target === dupModal) closeDup(); };\ndocument.getElementById(\"dupNoBtn\").onclick = function () { closeDup(); clearAddFields(); txt.focus(); };\ndo",
    "cument.getElementById(\"dupYesBtn\").onclick = function () { closeDup(); add(true); };\n\nfunction add(force) {\n  var v = txt.value.trim();\n  if (!v) return;\n  if (force !== true) {\n  ",
    "  var dup = findPending(v);\n    if (dup) {\n      var q = String(dup.qty || \"1\") + (dup.u && dup.u !== \"ud\" ? \" \" + dup.u : \"\");\n      document.getElementById(\"dupText\").textContent",
    " = \"\u00ab\" + (dup.text || v) + \"\u00bb ya est\u00e1 en la lista (\u00d7\" + q + \").\";\n      dupModal.classList.add(\"open\");\n      return;\n    }\n    var have = pantryHave(v);\n    if (have) { showHave(h",
    "ave); return; }\n  }\n  var item = { text: v, qty: qtyEl.value.trim() || \"1\", u: unitEl.value, bought: false, created: Date.now() };\n  txt.value = \"\"; qtyEl.value = \"1\"; unitEl.value",
    " = \"ud\"; unitManual = false; txt.focus();\n  fetch(base + \".json\", { method: \"POST\", body: JSON.stringify(item) })\n    .then(function (r) { return r.json(); })\n    .then(function (r",
    "es) { items[res.name] = item; render(); })\n    .catch(function () { setStatus(\"No se pudo a\u00f1adir. Revisa la conexi\u00f3n.\", true); });\n}\n\ndocument.getElementById(\"addBtn\").onclick = ad",
    "d;\n\n// ============================================================================\n// VACIAR TODOS LOS ART\u00cdCULOS CON CONFIRMACI\u00d3N Y SINCRONIZACI\u00d3N\n// =============================",
    "===============================================\nvar clearConfirmModal = document.getElementById(\"clearConfirmModal\");\nvar clearConfirmText = document.getElementById(\"clearConfirmTe",
    "xt\");\n\nclearAllBtn.onclick = function () {\n  var n = Object.keys(items).filter(function (id) { return items[id].bought; }).length;\n  if (!n) return;\n  clearConfirmText.textContent ",
    "= n === 1\n    ? \"\u00bfQuitar el art\u00edculo comprado de la lista?\"\n    : \"\u00bfQuitar los \" + n + \" art\u00edculos comprados de la lista?\";\n  clearConfirmModal.classList.add(\"open\");\n};\n\nfunction ",
    "closeClearConfirmModal() {\n  clearConfirmModal.classList.remove(\"open\");\n}\n\ndocument.getElementById(\"closeClearConfirmBtn\").onclick = closeClearConfirmModal;\ndocument.getElementByI",
    "d(\"cancelClearAllBtn\").onclick = closeClearConfirmModal;\nclearConfirmModal.onclick = function (e) {\n  if (e.target === clearConfirmModal) closeClearConfirmModal();\n};\n\ndocument.get",
    "ElementById(\"confirmClearAllBtn\").onclick = async function () {\n  closeClearConfirmModal();\n  editingId = null;\n  var patch = {}, removed = {};\n  Object.keys(items).forEach(functio",
    "n (id) { if (items[id].bought) { patch[id] = null; removed[id] = items[id]; delete items[id]; } });\n  lastJson = JSON.stringify(items);\n  render();\n  trashAdd(removed);\n  showUndo(",
    "\"Comprados quitados\", function () {\n    trashDrop(Object.keys(removed));\n    Object.keys(removed).forEach(function (id) { items[id] = removed[id]; });\n    lastJson = JSON.stringify",
    "(items);\n    render();\n    fetch(base + \".json\", { method: \"PATCH\", body: JSON.stringify(removed) }).catch(function () { setStatus(\"No se pudo deshacer. Revisa la conexi\u00f3n.\", true)",
    "; });\n  });\n\n  try {\n    var res = await fetch(base + \".json\", { method: \"PATCH\", body: JSON.stringify(patch) });\n    if (!res.ok) throw new Error(res.status);\n  } catch (err) {\n  ",
    "  setStatus(\"No se pudo actualizar la lista en la nube. Revisa la conexi\u00f3n.\", true);\n  }\n};\ntxt.addEventListener(\"keydown\", function (e) {\n  if (acResults.length > 0 && acBox.class",
    "List.contains(\"open\")) {\n    if (e.key === \"ArrowDown\") {\n      e.preventDefault();\n      acActiveIndex = (acActiveIndex + 1) % acResults.length;\n      highlightAcItem();\n      ret",
    "urn;\n    }\n    if (e.key === \"ArrowUp\") {\n      e.preventDefault();\n      acActiveIndex = (acActiveIndex - 1 + acResults.length) % acResults.length;\n      highlightAcItem();\n      ",
    "return;\n    }\n    if (e.key === \"Enter\" && acActiveIndex >= 0 && acResults[acActiveIndex]) {\n      e.preventDefault();\n      applySuggestion(acResults[acActiveIndex], false);\n     ",
    " return;\n    }\n    if (e.key === \"Escape\") {\n      e.preventDefault();\n      closeAutocomplete();\n      return;\n    }\n  }\n  if (e.key === \"Enter\") {\n    closeAutocomplete();\n    ad",
    "d();\n  }\n});\nqtyEl.addEventListener(\"keydown\", function (e) { if (e.key === \"Enter\") add(); });\nqtyEl.addEventListener(\"focus\", function () { qtyEl.select(); closeAutocomplete(); }",
    ");\nunitEl.addEventListener(\"change\", function () { unitManual = true; });\ntxt.addEventListener(\"input\", function () {\n  var t = txt.value.trim();\n  if (!unitManual) {\n    unitEl.va",
    "lue = t && WEIGHT_ICONS.indexOf(iconFor(t)) > -1 ? \"kg\" : \"ud\";\n  }\n  updateAutocomplete();\n});\ntxt.addEventListener(\"focus\", function () {\n  updateAutocomplete();\n});\n\n// ========",
    "====================================================================\n// GESTOR INTERACTIVO DE PRECIOS DE ART\u00cdCULOS\n// ==============================================================",
    "==============\nvar pricesManagerModal = document.getElementById(\"pricesManagerModal\");\nvar openPricesBtn = document.getElementById(\"openPricesBtn\");\nvar closePricesModalBtn = docum",
    "ent.getElementById(\"closePricesModalBtn\");\nvar pricesRowsList = document.getElementById(\"pricesRowsList\");\nvar priceFilterInput = document.getElementById(\"priceFilterInput\");\nvar a",
    "ddNewPriceBtn = document.getElementById(\"addNewPriceBtn\");\nvar clearAllPricesBtn = document.getElementById(\"clearAllPricesBtn\");\nvar saveAllPricesBtn = document.getElementById(\"sav",
    "eAllPricesBtn\");\nvar clearPricesConfirmModal = document.getElementById(\"clearPricesConfirmModal\");\nvar clearPricesConfirmText = document.getElementById(\"clearPricesConfirmText\");\n\n",
    "// Estado temporal en memoria mientras se edita el modal de precios\nvar draftPriceEntries = [];\n\nfunction createPriceManagerRow(entryObj, index) {\n  var row = document.createElemen",
    "t(\"div\");\n  row.className = \"price-row\";\n  row.dataset.index = String(index);\n\n  var ic = document.createElement(\"span\");\n  ic.className = \"pm-ic\";\n  ic.textContent = iconFor(entry",
    "Obj.name || \"\");\n\n  var nameInp = document.createElement(\"input\");\n  nameInp.className = \"pm-name\";\n  nameInp.value = entryObj.name || \"\";\n  nameInp.placeholder = \"Nombre del art\u00edc",
    "ulo\";\n  nameInp.addEventListener(\"input\", function () {\n    ic.textContent = iconFor(nameInp.value);\n    entryObj.name = nameInp.value;\n  });\n\n  var valInp = document.createElement",
    "(\"input\");\n  valInp.className = \"pm-val\";\n  valInp.inputMode = \"decimal\";\n  valInp.value = (typeof entryObj.price === \"number\" && !isNaN(entryObj.price) && entryObj.price > 0)\n    ",
    "? String(entryObj.price.toFixed(2)).replace(\".\", \",\")\n    : \"\";\n  valInp.placeholder = \"0,00\";\n  valInp.addEventListener(\"input\", function () {\n    var num = parseFloat(valInp.valu",
    "e.replace(\",\", \".\"));\n    entryObj.price = isNaN(num) ? 0 : num;\n  });\n\n  var unitSel = document.createElement(\"select\");\n  unitSel.className = \"pm-unit\";\n  [\"ud\", \"kg\"].forEach(fu",
    "nction (u) {\n    var op = document.createElement(\"option\");\n    op.value = u;\n    op.textContent = \"\u20ac/\" + u;\n    unitSel.appendChild(op);\n  });\n  unitSel.value = entryObj.unit === ",
    "\"kg\" ? \"kg\" : \"ud\";\n  unitSel.addEventListener(\"change\", function () {\n    entryObj.unit = unitSel.value;\n  });\n\n  var delBtn = document.createElement(\"button\");\n  delBtn.type = \"b",
    "utton\";\n  delBtn.className = \"pm-del\";\n  delBtn.textContent = \"\u2715\";\n  delBtn.title = \"Eliminar precio\";\n  delBtn.setAttribute(\"aria-label\", \"Eliminar precio de \" + (entryObj.name ||",
    " \"art\u00edculo\"));\n  delBtn.onclick = function () {\n    entryObj._deleted = true;\n    renderPricesManagerRows();\n  };\n\n  row.appendChild(ic);\n  row.appendChild(nameInp);\n  row.appendCh",
    "ild(valInp);\n  row.appendChild(unitSel);\n  row.appendChild(delBtn);\n  return row;\n}\n\nfunction renderPricesManagerRows() {\n  var q = cleanKey(priceFilterInput.value || \"\");\n  prices",
    "RowsList.innerHTML = \"\";\n\n  var activeTotal = draftPriceEntries.filter(function (e) { return !e._deleted; }).length;\n  clearAllPricesBtn.hidden = activeTotal === 0;\n\n  var visibleC",
    "ount = 0;\n  draftPriceEntries.forEach(function (entry, idx) {\n    if (entry._deleted) return;\n    if (q && cleanKey(entry.name || \"\").indexOf(q) === -1) return;\n    pricesRowsList.",
    "appendChild(createPriceManagerRow(entry, idx));\n    visibleCount++;\n  });\n\n  if (visibleCount === 0) {\n    var empty = document.createElement(\"div\");\n    empty.className = \"pm-empt",
    "y\";\n    empty.textContent = q\n      ? \"No hay ning\u00fan precio que coincida con \\\"\" + priceFilterInput.value.trim() + \"\\\".\"\n      : \"Todav\u00eda no hay precios guardados. Pulsa \\\"+ Nuevo ",
    "precio\\\" o sube un Ticket PDF.\";\n    pricesRowsList.appendChild(empty);\n  }\n}\n\nfunction openPricesManager() {\n  priceFilterInput.value = \"\";\n  var keys = Object.keys(prices || {});",
    "\n  draftPriceEntries = keys.map(function (k) {\n    var p = prices[k] || {};\n    return {\n      originalKey: k,\n      name: p.name || k,\n      price: typeof p.price === \"number\" ? p",
    ".price : 0,\n      unit: p.unit === \"kg\" ? \"kg\" : \"ud\",\n      store: p.store || \"\",\n      _deleted: false\n    };\n  }).sort(function (a, b) {\n    return (a.name || \"\").localeCompare(",
    "b.name || \"\", \"es\", { sensitivity: \"base\" });\n  });\n\n  renderPricesManagerRows();\n  pricesManagerModal.classList.add(\"open\");\n}\n\nopenPricesBtn.onclick = openPricesManager;\nclosePri",
    "cesModalBtn.onclick = function () {\n  pricesManagerModal.classList.remove(\"open\");\n};\npricesManagerModal.onclick = function (e) {\n  if (e.target === pricesManagerModal) pricesManag",
    "erModal.classList.remove(\"open\");\n};\npriceFilterInput.addEventListener(\"input\", renderPricesManagerRows);\n\naddNewPriceBtn.onclick = function () {\n  priceFilterInput.value = \"\";\n  d",
    "raftPriceEntries.unshift({\n    originalKey: null,\n    name: \"\",\n    price: 0,\n    unit: \"ud\",\n    _deleted: false\n  });\n  renderPricesManagerRows();\n  var firstInput = pricesRowsLi",
    "st.querySelector(\".pm-name\");\n  if (firstInput) firstInput.focus();\n};\n\nsaveAllPricesBtn.onclick = async function () {\n  // Sincronizar valores actuales desde el DOM por si el usua",
    "rio no dispar\u00f3 input\n  var rowNodes = Array.from(pricesRowsList.querySelectorAll(\".price-row\"));\n  rowNodes.forEach(function (rn) {\n    var idx = Number(rn.dataset.index);\n    var ",
    "entry = draftPriceEntries[idx];\n    if (!entry) return;\n    entry.name = rn.querySelector(\".pm-name\").value.trim();\n    var pNum = parseFloat(rn.querySelector(\".pm-val\").value.repl",
    "ace(\",\", \".\"));\n    entry.price = isNaN(pNum) ? 0 : Math.round(pNum * 100) / 100;\n    entry.unit = rn.querySelector(\".pm-unit\").value === \"kg\" ? \"kg\" : \"ud\";\n  });\n\n  var nextPrice",
    "s = {};\n  var firebasePatch = {};\n  var savedCount = 0;\n\n  // Marcar claves eliminadas o renombradas para borrar en Firebase\n  draftPriceEntries.forEach(function (entry) {\n    var ",
    "newKey = cleanKey(entry.name || \"\");\n    if (entry.originalKey && (entry._deleted || !newKey || entry.price <= 0 || newKey !== entry.originalKey)) {\n      firebasePatch[entry.origi",
    "nalKey] = null;\n    }\n    if (!entry._deleted && newKey && entry.price > 0) {\n      var obj = {\n        name: entry.name,\n        price: entry.price,\n        unit: entry.unit,\n    ",
    "    updated: Date.now()\n      };\n      if (entry.store) obj.store = entry.store;\n      nextPrices[newKey] = obj;\n      firebasePatch[newKey] = obj;\n      savedCount++;\n    }\n  });\n",
    "\n  prices = nextPrices;\n  lastPricesJson = JSON.stringify(prices);\n  pricesManagerModal.classList.remove(\"open\");\n  render();\n  showToast(savedCount > 0 ? \"\u2713 Precios actualizados (",
    "\" + savedCount + \")\" : \"\u2713 Cambios de precios guardados\");\n\n  try {\n    await fetch(pricesBase + \".json\", {\n      method: \"PATCH\",\n      body: JSON.stringify(firebasePatch)\n    });\n",
    "  } catch (err) {\n    setStatus(\"No se pudieron sincronizar los precios con Firebase.\", true);\n  }\n};\n\n// Borrado masivo de todos los precios guardados con confirmaci\u00f3n\nclearAllPri",
    "cesBtn.onclick = function () {\n  var activeEntries = draftPriceEntries.filter(function (e) { return !e._deleted; });\n  var countActive = activeEntries.length;\n  clearPricesConfirmT",
    "ext.textContent = countActive === 1\n    ? \"\u00bfSeguro que quieres borrar el \u00fanico precio guardado?\"\n    : \"\u00bfSeguro que quieres borrar los \" + countActive + \" precios guardados?\";\n  cl",
    "earPricesConfirmModal.classList.add(\"open\");\n};\n\nfunction closeClearPricesConfirmModal() {\n  clearPricesConfirmModal.classList.remove(\"open\");\n}\n\ndocument.getElementById(\"closeClea",
    "rPricesConfirmBtn\").onclick = closeClearPricesConfirmModal;\ndocument.getElementById(\"cancelClearPricesBtn\").onclick = closeClearPricesConfirmModal;\nclearPricesConfirmModal.onclick ",
    "= function (e) {\n  if (e.target === clearPricesConfirmModal) closeClearPricesConfirmModal();\n};\n\ndocument.getElementById(\"confirmClearPricesBtn\").onclick = async function () {\n  cl",
    "oseClearPricesConfirmModal();\n  pricesManagerModal.classList.remove(\"open\");\n\n  draftPriceEntries = [];\n  prices = {};\n  lastPricesJson = JSON.stringify(prices);\n\n  // Limpiar tamb",
    "i\u00e9n cualquier precio manual fijado directamente en art\u00edculos de la lista\n  var itemPatches = {};\n  var hasManualPrices = false;\n  Object.keys(items).forEach(function (id) {\n    if ",
    "(typeof items[id].manualPrice === \"number\") {\n      delete items[id].manualPrice;\n      itemPatches[id + \"/manualPrice\"] = null;\n      hasManualPrices = true;\n    }\n  });\n  if (has",
    "ManualPrices) {\n    lastJson = JSON.stringify(items);\n  }\n\n  render();\n  showToast(\"Todos los precios han sido borrados\");\n\n  try {\n    var reqs = [fetch(pricesBase + \".json\", { me",
    "thod: \"DELETE\" })];\n    if (hasManualPrices) {\n      reqs.push(fetch(base + \".json\", { method: \"PATCH\", body: JSON.stringify(itemPatches) }));\n    }\n    var responses = await Promi",
    "se.all(reqs);\n    if (responses.some(function (r) { return !r.ok; })) throw new Error(\"Sync error\");\n  } catch (err) {\n    setStatus(\"No se pudieron borrar todos los precios en la ",
    "nube. Revisa la conexi\u00f3n.\", true);\n  }\n};\n\n// ============================================================================\n// AUTOCOMPLETADO INTELIGENTE (TICKETS GUARDADOS + CAT\u00c1LO",
    "GO EN ESPA\u00d1OL)\n// ============================================================================\nvar acBox = document.getElementById(\"acBox\");\nvar addContainer = document.getElementB",
    "yId(\"addContainer\");\nvar acResults = [];\nvar acActiveIndex = -1;\n\nfunction closeAutocomplete() {\n  acBox.classList.remove(\"open\");\n  acBox.innerHTML = \"\";\n  acResults = [];\n  acAct",
    "iveIndex = -1;\n}\n\nfunction highlightAcItem() {\n  var els = acBox.querySelectorAll(\".ac-item\");\n  els.forEach(function (el, idx) {\n    if (idx === acActiveIndex) {\n      el.classLis",
    "t.add(\"active\");\n      el.scrollIntoView({ block: \"nearest\" });\n    } else {\n      el.classList.remove(\"active\");\n    }\n  });\n}\n\nfunction getAutocompleteMatches(rawQuery) {\n  var q",
    " = cleanKey(rawQuery);\n  var matches = [];\n  var seenKeys = {};\n\n  Object.keys(prices).forEach(function (k) {\n    var entry = prices[k];\n    if (!entry || !entry.name) return;\n    ",
    "var normName = cleanKey(entry.name);\n    if (!normName) return;\n\n    var score = 0;\n    if (!q) {\n      score = 50;\n    } else if (normName === q) {\n      score = 120;\n    } else i",
    "f (normName.indexOf(q) === 0) {\n      score = 100;\n    } else if ((\" \" + normName).indexOf(\" \" + q) > -1) {\n      score = 85;\n    } else if (normName.indexOf(q) > -1) {\n      score",
    " = 70;\n    }\n\n    if (score > 0) {\n      seenKeys[normName] = true;\n      matches.push({\n        name: entry.name,\n        key: normName,\n        icon: iconFor(entry.name),\n       ",
    " price: typeof entry.price === \"number\" ? entry.price : null,\n        unit: entry.unit === \"kg\" ? \"kg\" : \"ud\",\n        source: \"ticket\",\n        score: score\n      });\n    }\n  });\n",
    "\n  if (q.length >= 1 || matches.length < 6) {\n    BASE_SUGGESTIONS.forEach(function (item) {\n      if (seenKeys[item.key]) return;\n      var score = 0;\n      if (!q) {\n        scor",
    "e = 10;\n      } else if (item.key === q) {\n        score = 65;\n      } else if (item.key.indexOf(q) === 0) {\n        score = 55;\n      } else if ((\" \" + item.key).indexOf(\" \" + q) ",
    "> -1) {\n        score = 40;\n      } else if (q.length >= 2 && item.key.indexOf(q) > -1) {\n        score = 25;\n      }\n\n      if (score > 0) {\n        seenKeys[item.key] = true;\n   ",
    "     matches.push({\n          name: item.name,\n          key: item.key,\n          icon: item.icon,\n          price: null,\n          unit: item.unit,\n          source: \"catalog\",\n  ",
    "        score: score\n        });\n      }\n    });\n  }\n\n  matches.sort(function (a, b) {\n    if (b.score !== a.score) return b.score - a.score;\n    return a.name.length - b.name.leng",
    "th;\n  });\n\n  return matches.slice(0, 14);\n}\n\nfunction applySuggestion(item, quickAdd) {\n  txt.value = item.name;\n  unitEl.value = item.unit === \"kg\" ? \"kg\" : \"ud\";\n  unitManual = t",
    "rue;\n  closeAutocomplete();\n\n  if (quickAdd) {\n    add();\n  } else {\n    qtyEl.focus();\n    qtyEl.select();\n  }\n}\n\nfunction updateAutocomplete() {\n  var query = txt.value;\n  var ma",
    "tches = getAutocompleteMatches(query);\n  acResults = matches;\n  acActiveIndex = -1;\n\n  if (!matches.length) {\n    closeAutocomplete();\n    return;\n  }\n\n  acBox.innerHTML = \"\";\n  ma",
    "tches.forEach(function (item) {\n    var row = document.createElement(\"div\");\n    row.className = \"ac-item\";\n    row.setAttribute(\"role\", \"option\");\n\n    var ic = document.createEle",
    "ment(\"span\");\n    ic.className = \"ac-ic\";\n    ic.textContent = item.icon;\n\n    var main = document.createElement(\"div\");\n    main.className = \"ac-main\";\n\n    var nameEl = document.",
    "createElement(\"div\");\n    nameEl.className = \"ac-name\";\n    nameEl.textContent = item.name;\n\n    var metaEl = document.createElement(\"div\");\n    metaEl.className = \"ac-meta\";\n\n    ",
    "var badge = document.createElement(\"span\");\n    badge.className = \"ac-badge \" + (item.source === \"ticket\" ? \"ticket\" : \"catalog\");\n    badge.textContent = item.source === \"ticket\" ",
    "? \"Ticket\" : \"Sug.\";\n    metaEl.appendChild(badge);\n\n    if (item.price !== null) {\n      var priceSpan = document.createElement(\"span\");\n      priceSpan.className = \"ac-price\";\n  ",
    "    priceSpan.textContent = formatEur(item.price) + (item.unit === \"kg\" ? \"/kg\" : \"\");\n      metaEl.appendChild(priceSpan);\n    }\n\n    main.appendChild(nameEl);\n    main.appendChil",
    "d(metaEl);\n\n    var quickBtn = document.createElement(\"button\");\n    quickBtn.type = \"button\";\n    quickBtn.className = \"ac-quick\";\n    quickBtn.textContent = \"\uff0b\";\n    quickBtn.set",
    "Attribute(\"aria-label\", \"A\u00f1adir \" + item.name + \" directamente\");\n    quickBtn.onclick = function (e) {\n      e.stopPropagation();\n      applySuggestion(item, true);\n    };\n\n    ro",
    "w.onclick = function () {\n      applySuggestion(item, false);\n    };\n\n    row.appendChild(ic);\n    row.appendChild(main);\n    row.appendChild(quickBtn);\n    acBox.appendChild(row);",
    "\n  });\n\n  acBox.classList.add(\"open\");\n  acBox.scrollTop = 0;\n  var vv = window.visualViewport;\n  var addEl = document.getElementById(\"addContainer\");\n  if (vv && addEl) {\n    var ",
    "avail = Math.max(96, Math.round(vv.height - (addEl.offsetHeight || 105) - 24));\n    document.documentElement.style.setProperty(\"--ac-max-h\", Math.min(avail, 230) + \"px\");\n  }\n}\n\ndo",
    "cument.addEventListener(\"pointerdown\", function (e) {\n  if (!addContainer.contains(e.target)) {\n    closeAutocomplete();\n  }\n});\n\n// ===============================================",
    "=============================\n// LECTURA DE TICKETS EN PDF E IMAGEN + EXTRACCI\u00d3N INTELIGENTE DE PRECIOS\n// =========================================================================",
    "===\nvar uploadTicketBtn = document.getElementById(\"uploadTicketBtn\");\nvar ticketFileInput = document.getElementById(\"ticketFileInput\");\nvar ticketModal = document.getElementById(\"t",
    "icketModal\");\nvar modalBody = document.getElementById(\"modalBody\");\nvar modalSub = document.getElementById(\"modalSub\");\nvar modalFoot = document.getElementById(\"modalFoot\");\n\nuploa",
    "dTicketBtn.onclick = function () {\n  loadPdfJs().catch(function () {});   // adelanta la descarga del lector de PDF mientras eliges el archivo\n  ticketFileInput.value = \"\";\n  ticke",
    "tFileInput.click();\n};\n\ndocument.getElementById(\"closeModalBtn\").onclick = function () {\n  ticketModal.classList.remove(\"open\");\n};\n\nticketModal.onclick = function (e) {\n  if (e.ta",
    "rget === ticketModal) ticketModal.classList.remove(\"open\");\n};\n\nvar tessLoading = null;\nfunction loadTesseract() {\n  if (window.Tesseract) return Promise.resolve();\n  if (!tessLoad",
    "ing) tessLoading = new Promise(function (ok, ko) {\n    var s = document.createElement(\"script\");\n    s.src = \"https://cdnjs.cloudflare.com/ajax/libs/tesseract.js/5.1.1/tesseract.mi",
    "n.js\";\n    s.onload = ok;\n    s.onerror = function () { tessLoading = null; ko(new Error(\"tesseract\")); };\n    document.head.appendChild(s);\n  });\n  return tessLoading;\n}\nasync fun",
    "ction extractTextFromImage(file) {\n  await loadTesseract();\n  var worker = await Tesseract.createWorker(\"spa\", 1, {\n    logger: function (m) {\n      var el = document.getElementByI",
    "d(\"ocrProgress\");\n      if (el && m.status === \"recognizing text\") el.textContent = \"Leyendo la imagen\u2026 \" + Math.round(m.progress * 100) + \"%\";\n      else if (el && /loading|initia",
    "liz/.test(m.status || \"\")) el.textContent = \"Preparando el lector (la primera vez tarda un poco)\u2026\";\n    }\n  });\n  try {\n    await worker.setParameters({ tessedit_pageseg_mode: \"6\",",
    " preserve_interword_spaces: \"1\" });\n    var r = await worker.recognize(file);\n    return (r.data && r.data.text) || \"\";\n  } finally { await worker.terminate(); }\n}\n\nasync function ",
    "extractTextFromPDF(file) {\n  await loadPdfJs();\n  var arrayBuffer = await file.arrayBuffer();\n  var pdf = await pdfjsLib.getDocument({ data: arrayBuffer }).promise;\n  var fullLines",
    " = [];\n\n  for (var p = 1; p <= pdf.numPages; p++) {\n    var page = await pdf.getPage(p);\n    var content = await page.getTextContent();\n    var rowsMap = {};\n    content.items.forE",
    "ach(function (item) {\n      var y = Math.round(item.transform[5] / 4) * 4;\n      if (!rowsMap[y]) rowsMap[y] = [];\n      rowsMap[y].push({ x: item.transform[4], str: item.str });\n ",
    "   });\n\n    var sortedYs = Object.keys(rowsMap).map(Number).sort(function (a, b) { return b - a; });\n    sortedYs.forEach(function (y) {\n      var lineItems = rowsMap[y].sort(funct",
    "ion (a, b) { return a.x - b.x; });\n      var lineText = lineItems.map(function (i) { return i.str; }).join(\" \").replace(/\\s+/g, \" \").trim();\n      if (lineText) fullLines.push(line",
    "Text);\n    });\n  }\n  return fullLines.join(\"\\n\");\n}\n\nfunction parseSpanishReceiptText(rawText) {\n  var lines = rawText.split(/\\r?\\n/).map(function (l) { return l.replace(/\\s+/g, \" ",
    "\").trim(); }).filter(Boolean);\n  var extracted = [], lineSum = 0, pending = null;\n  // L\u00edneas que no son productos (bolsas, donaciones, parking, pagos, IVA\u2026)\n  var skip = /\\b(subto",
    "tal|iva|base\\s*imponible|cuota|tarjeta|efectivo|cambio|entrega|entregado|ahorro|puntos|fecha|hora|ticket|factura|nif|cif|telefono|tel\\.|gracias|tienda|cajero|operacion|autorizacion",
    "|importe|pagado|mastercard|visa|recibo|devoluciones)\\b|donaci[o\u00f3]n|parking|aparcamiento|^bolsa\\s+(de\\s+)?(pl[a\u00e1]stico|papel|reutilizable|rafia)/i;\n  var promoLine = /^(promo|desc\\b",
    "|dto|descuento|oferta|cup[o\u00f3]n|ahorro)/i;\n  var weightRe = /^(\\d+[.,]\\d+)\\s*kg\\s*[x\u00d7*]\\s*(\\d+[.,]\\d{2})/i;\n  // Mercadona: \"0,826 kg 5,50 \u20ac/kg 4,54\" (l\u00ednea debajo del nombre)\n  var",
    " weightMercRe = /^(\\d+[.,]\\d{1,3})\\s*kg\\s+(\\d{1,3}[.,]\\d{2})\\s*(?:\u20ac|eur)?\\s*\\/\\s*kg\\s+(\\d{1,4}[.,]\\d{2})$/i;\n  var headerRe = /^cnt\\.?\\s+descripci[o\u00f3]n/i;\n  function num(s) { retur",
    "n parseFloat(String(s).replace(\",\", \".\")); }\n  function add(name, unitPrice, unit, qty, importe) {\n    lineSum += importe;\n    name = name.replace(/\\s+/g, \" \").trim();\n    if (/[a-",
    "zA-Z\u00e1\u00e9\u00ed\u00f3\u00fa\u00c1\u00c9\u00cd\u00d3\u00da\u00f1\u00d1]{2,}/.test(name) && !skip.test(name) && unitPrice > 0 && unitPrice < 300) {\n      extracted.push({ name: formatProductName(name, true), price: Math.round(unitPrice",
    " * 100) / 100, unit: unit, qty: qty > 1 ? qty : 1 });\n    }\n  }\n\n  var start = 0;\n  for (var h = 0; h < lines.length; h++) if (headerRe.test(lines[h])) { start = h + 1; break; }   ",
    "// ignorar la cabecera del ticket\n\n  for (var i = start; i < lines.length; i++) {\n    var line = lines[i], m;\n    if (/^(total|suma)\\b/i.test(line) && (extracted.length || lineSum)",
    ") break;      // despu\u00e9s del TOTAL ya no hay art\u00edculos\n\n    // Producto al peso: el nombre va en la l\u00ednea anterior sin precio\n    m = line.match(weightMercRe);\n    if (m) { if (pen",
    "ding) add(pending, num(m[2]), \"kg\", 1, num(m[3])); pending = null; continue; }\n    pending = null;\n\n    if (promoLine.test(line)) continue;                                  // PROM",
    "O LIDL PLUS, Desc., etc.\n    if (/-\\s*\\d+[.,]\\d{2}\\s*[A-D]?$/.test(line)) continue;               // importes negativos (descuentos)\n\n    // 0) \"2 PAN H BRIOCHE 1,10 3,30\"  \u2192 canti",
    "dad, nombre, precio unidad, importe\n    m = line.match(/^(\\d{1,2})\\s+(.+?)\\s+(\\d{1,3}[.,]\\d{2})\\s+(\\d{1,4}[.,]\\d{2})$/);\n    if (m && Math.abs(+m[1] * num(m[3]) - num(m[4])) < 0.01",
    "5) { add(m[2], num(m[3]), \"ud\", +m[1], num(m[4])); continue; }\n\n    // 1) \"NOMBRE 1,19x 2 2,38 B\"  \u2192 precio unitario x cantidad\n    m = line.match(/^(.+?)\\s+(\\d{1,3}[.,]\\d{2})\\s*[x",
    "\u00d7]\\s*(\\d{1,2})\\s+(\\d{1,4}[.,]\\d{2})(?:\\s*\u20ac)?(?:\\s+[A-D])?$/i);\n    if (m) { add(m[1], num(m[2]), \"ud\", +m[3], num(m[4])); continue; }\n\n    // 2) \"1 NOMBRE 1,82\" (+ l\u00ednea siguiente ",
    "\"0,732 kg x 2,49 EUR/kg\" si se vende al peso)\n    m = line.match(/^(?:(\\d{1,2})\\s+)?(.+?)\\s+(\\d{1,4}[.,]\\d{2})(?:\\s*\u20ac)?(?:\\s+[A-D])?$/);\n    if (!m) {\n      // l\u00ednea con nombre per",
    "o sin precio: puede ser un producto al peso\n      var pm = line.match(/^(?:\\d{1,2}\\s+)?(.+)$/);\n      if (pm && /[a-zA-Z\u00e1\u00e9\u00ed\u00f3\u00fa\u00c1\u00c9\u00cd\u00d3\u00da\u00f1\u00d1]{2,}/.test(pm[1])) pending = pm[1];\n      conti",
    "nue;\n    }\n    var name = m[2], unitPrice = num(m[3]), importe = num(m[3]), unit = \"ud\", qty = m[1] ? +m[1] : 1;\n    var dbl = name.match(/^(.+?)\\s+(\\d{1,3}[.,]\\d{2})$/);\n    if (d",
    "bl) { name = dbl[1]; unitPrice = num(dbl[2]); }\n    else if (qty > 1 && qty < 30) unitPrice = Math.round(unitPrice / qty * 100) / 100;\n    else qty = 1;\n    for (var j = i + 1; j <",
    " Math.min(i + 3, lines.length); j++) {\n      var w = lines[j].match(weightRe);\n      if (w) { unitPrice = num(w[2]); unit = \"kg\"; qty = 1; i = j; break; }\n      if (!promoLine.test",
    "(lines[j])) break;\n    }\n    add(name, unitPrice, unit, qty, importe);\n  }\n\n  // Agrupar l\u00edneas id\u00e9nticas (mismo producto y precio) sumando unidades\n  var merged = [], idx = {};\n  ",
    "extracted.forEach(function (it) {\n    var k = it.name.toLowerCase() + \"|\" + it.price + \"|\" + it.unit;\n    if (idx[k] !== undefined) merged[idx[k]].qty += it.qty;\n    else { idx[k] ",
    "= merged.length; merged.push(it); }\n  });\n  merged.lineSum = Math.round(lineSum * 100) / 100;\n  return merged;\n}\n\nfunction formatProductName(str, keepDigits) {\n  var cleaned = Stri",
    "ng(str).replace(keepDigits ? /^[\\s*.\\-]+/ : /^[\\d\\s*.-]+/, \"\").replace(/\\s{2,}/g, \" \").trim();\n  if (!cleaned) return \"\";\n  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1",
    ").toLowerCase();\n}\n\nfunction todayISO() {\n  var d = new Date();\n  return d.getFullYear() + \"-\" + (\"0\" + (d.getMonth() + 1)).slice(-2) + \"-\" + (\"0\" + d.getDate()).slice(-2);\n}\nfunct",
    "ion parseReceiptMeta(rawText) {\n  var meta = { store: \"\", date: \"\", total: 0 };\n  var lines = rawText.split(/\\r?\\n/).map(function (l) { return l.trim(); }).filter(Boolean);\n  var d",
    "m = rawText.match(/\\b(\\d{1,2})[\\/\\-.](\\d{1,2})[\\/\\-.](\\d{4}|\\d{2})\\b/);\n  if (dm) {\n    var dd = +dm[1], mm = +dm[2], yy = +dm[3]; if (yy < 100) yy += 2000;\n    if (dd >= 1 && dd <",
    "= 31 && mm >= 1 && mm <= 12) meta.date = yy + \"-\" + (\"0\" + mm).slice(-2) + \"-\" + (\"0\" + dd).slice(-2);\n  }\n  var best = 0;\n  for (var q = 0; q < lines.length && !best; q++) {\n    v",
    "ar tm = lines[q].match(/^total\\b\\D*?(\\d{1,4}[.,]\\d{2})/i);\n    if (tm) best = parseFloat(tm[1].replace(\",\", \".\"));\n  }\n  if (!best) lines.forEach(function (l) {\n    if (!/total/i.t",
    "est(l) || /subtotal|descuento|ahorro|iva|cuota|base/i.test(l)) return;\n    (l.match(/\\d{1,4}[.,]\\d{2}/g) || []).forEach(function (n) { var v = parseFloat(n.replace(\",\", \".\")); if (",
    "v > best) best = v; });\n  });\n  meta.total = best;\n  var chains = /(mercadona|carrefour|lidl|aldi|alcampo|eroski|consum|hipercor|el corte ingl[e\u00e9]s|supercor|bonpreu|esclat|condis|a",
    "horramas|gadis|froiz|family cash|caprabo|simply|sorli|coviran|hiperdino|makro|primaprix|\\bdia\\b)/i;\n  var head = lines.slice(0, 10).join(\" \");\n  var cm = head.match(chains);\n  if (",
    "cm) { meta.store = cm[1].toLowerCase().replace(/\\b\\w/g, function (c) { return c.toUpperCase(); }); if (meta.store === \"Dia\") meta.store = \"Dia\"; }\n  else {\n    var first = lines.fi",
    "lter(function (l) { return /[a-zA-Z\u00e1\u00e9\u00ed\u00f3\u00fa\u00f1\u00c1\u00c9\u00cd\u00d3\u00da\u00d1]{3,}/.test(l) && !/\\d{2}[\\/\\-.]\\d{2}/.test(l); })[0] || \"\";\n    meta.store = first.length > 34 ? first.slice(0, 34) : first;\n    met",
    "a.store = meta.store.charAt(0).toUpperCase() + meta.store.slice(1).toLowerCase();\n  }\n  return meta;\n}\nfunction mergeMeta(a, b) {\n  b = b || {};\n  return { store: a.store || b.stor",
    "e || \"\", date: a.date || b.date || \"\", total: a.total || Number(b.total) || 0 };\n}\nfunction buildMetaBlock(m, idx, n) {\n  var d = document.createElement(\"div\");\n  d.className = \"ti",
    "cket-meta\";\n  d.innerHTML = '<div class=\"m-title\">\ud83e\uddfe <span class=\"m-t\"></span><span class=\"m-file\"></span></div>' +\n    '<label>Fecha<input type=\"date\" class=\"m-date\"></label>' +\n  ",
    "  '<label>Total (\u20ac)<input type=\"text\" inputmode=\"decimal\" class=\"m-total\" placeholder=\"0,00\"></label>' +\n    '<label class=\"m-store-l\">Sitio<input type=\"text\" class=\"m-store\" place",
    "holder=\"Mercadona, Lidl\u2026\"></label>';\n  d.querySelector(\".m-t\").textContent = n > 1 ? \"Ticket \" + (idx + 1) + \" \u00b7 \" : \"Datos del ticket \u00b7 \";\n  d.querySelector(\".m-file\").textContent",
    " = m.name || \"\";\n  d.querySelector(\".m-date\").value = m.meta.date || todayISO();\n  d.querySelector(\".m-total\").value = m.meta.total ? String(m.meta.total).replace(\".\", \",\") : \"\";\n ",
    " d.querySelector(\".m-store\").value = m.meta.store || \"\";\n  return d;\n}\n\nasync function extractWithGemini(base64Data, mimeType) {\n  var apiKey = \"\";\n  if (!apiKey) throw new Error(\"",
    "sin clave\");\n  var apiUrl = \"https://generativelanguage.googleapis.com/v1beta/models/gemini-3-flash-preview:generateContent?key=\" + apiKey;\n  var prompt = \"Analiza este ticket de c",
    "ompra en espa\u00f1ol. Extrae todos los productos comprados con su precio unitario (si la cantidad es mayor que 1, divide el importe entre la cantidad) o el precio por kg si se vende al",
    " peso (unit = kg). Conserva los n\u00fameros que forman parte del nombre (12 HUEVOS, 200 SERVILLETAS). Ignora bolsas, donaciones, parking, subtotales, totales, IVA y descuentos globales",
    ". Devuelve tambi\u00e9n el nombre del comercio (store), la fecha del ticket en formato YYYY-MM-DD (date) y el importe total pagado (total).\";\n\n  var payload = {\n    contents: [{\n      r",
    "ole: \"user\",\n      parts: [\n        { text: prompt },\n        { inlineData: { mimeType: mimeType, data: base64Data } }\n      ]\n    }],\n    generationConfig: {\n      responseMimeTyp",
    "e: \"application/json\",\n      responseSchema: {\n        type: \"OBJECT\",\n        properties: {\n          store: { type: \"STRING\" }, date: { type: \"STRING\" }, total: { type: \"NUMBER\" ",
    "},\n          items: {\n            type: \"ARRAY\",\n            items: {\n              type: \"OBJECT\",\n              properties: {\n                name: { type: \"STRING\" },\n          ",
    "      price: { type: \"NUMBER\" },\n                unit: { type: \"STRING\", enum: [\"ud\", \"kg\"] }\n              },\n              required: [\"name\", \"price\", \"unit\"]\n            }\n     ",
    "     }\n        },\n        required: [\"items\"]\n      }\n    }\n  };\n\n  var response = await fetch(apiUrl, {\n    method: \"POST\",\n    headers: { \"Content-Type\": \"application/json\" },\n  ",
    "  body: JSON.stringify(payload)\n  });\n  if (!response.ok) throw new Error(\"API error\");\n  var result = await response.json();\n  var jsonText = result && result.candidates && result",
    ".candidates[0] && result.candidates[0].content && result.candidates[0].content.parts && result.candidates[0].content.parts[0].text;\n  if (!jsonText) return [];\n  var parsedAll = JS",
    "ON.parse(jsonText);\n  var parsed = Array.isArray(parsedAll) ? parsedAll : (parsedAll.items || []);\n  var outMeta = Array.isArray(parsedAll) ? {} : { store: parsedAll.store || \"\", d",
    "ate: /^\\d{4}-\\d{2}-\\d{2}$/.test(parsedAll.date || \"\") ? parsedAll.date : \"\", total: Number(parsedAll.total) || 0 };\n  var outItems = parsed.map(function (p) {\n    return {\n      na",
    "me: formatProductName(p.name || \"\"),\n      price: Number(p.price) || 0,\n      unit: p.unit === \"kg\" ? \"kg\" : \"ud\"\n    };\n  }).filter(function (p) { return p.name && p.price > 0; })",
    ";\n  outItems.meta = outMeta;\n  return outItems;\n}\n\nfunction fileToBase64(file) {\n  return new Promise(function (resolve, reject) {\n    var reader = new FileReader();\n    reader.onl",
    "oad = function () {\n      var res = reader.result || \"\";\n      resolve(res.split(\",\")[1] || \"\");\n    };\n    reader.onerror = reject;\n    reader.readAsDataURL(file);\n  });\n}\n\nfuncti",
    "on appendTicketReviewRow(item) {\n  var row = document.createElement(\"div\");\n  row.className = \"ticket-row\";\n  row.dataset.src = (item.src === undefined ? \"\" : item.src);\n\n  var cb ",
    "= document.createElement(\"input\");\n  cb.type = \"checkbox\";\n  cb.checked = true;\n\n  var nameInp = document.createElement(\"input\");\n  nameInp.className = \"t-name\";\n  nameInp.value = ",
    "item.name || \"\";\n  nameInp.placeholder = \"Producto\";\n\n  var priceInp = document.createElement(\"input\");\n  priceInp.className = \"t-price\";\n  priceInp.inputMode = \"decimal\";\n  priceI",
    "np.value = item.price ? String(item.price.toFixed(2)).replace(\".\", \",\") : \"\";\n  priceInp.placeholder = \"0,00\";\n\n  var unitSel = document.createElement(\"select\");\n  unitSel.classNam",
    "e = \"t-unit\";\n  [\"ud\", \"kg\"].forEach(function (u) {\n    var op = document.createElement(\"option\");\n    op.value = u;\n    op.textContent = \"\u20ac/\" + u;\n    unitSel.appendChild(op);\n  }",
    ");\n  unitSel.value = item.unit === \"kg\" ? \"kg\" : \"ud\";\n\n  var q = Number(item.qty) > 1 ? Math.round(Number(item.qty)) : 1;\n  row.dataset.qty = q;\n  row.appendChild(cb);\n  if (q > 1",
    ") { var qb = document.createElement(\"span\"); qb.className = \"t-qty\"; qb.textContent = \"\u00d7\" + q; qb.title = \"Unidades en el ticket\"; row.appendChild(qb); }\n  row.appendChild(nameInp)",
    ";\n  row.appendChild(priceInp);\n  row.appendChild(unitSel);\n  modalBody.appendChild(row);\n}\n\ndocument.getElementById(\"addManualRowBtn\").onclick = function () {\n  appendTicketReviewR",
    "ow({ name: \"\", price: 0, unit: \"ud\" });\n  modalBody.scrollTop = modalBody.scrollHeight;\n};\n\nticketFileInput.addEventListener(\"change\", async function (e) {\n  var files = Array.from",
    "(e.target.files || []);\n  if (!files.length) return;\n\n  ticketModal.classList.add(\"open\");\n  modalSub.textContent = \"Analizando \" + files.length + (files.length === 1 ? \" ticket\u2026\" ",
    ": \" tickets\u2026\");\n  modalFoot.style.display = \"none\";\n  modalBody.innerHTML = '<div class=\"loader-box\"><div class=\"spinner\"></div><div id=\"ocrProgress\">Leyendo productos y precios de",
    "l ticket\u2026</div></div>';\n\n  var allDetected = [];\n  var metas = [];\n\n  for (var i = 0; i < files.length; i++) {\n    var file = files[i];\n    var before = allDetected.length;\n    var",
    " meta = { store: \"\", date: \"\", total: 0 };\n    try {\n      if (file.type === \"application/pdf\" || file.name.toLowerCase().endsWith(\".pdf\")) {\n        var text = await extractTextFr",
    "omPDF(file);\n        var itemsFromText = parseSpanishReceiptText(text);\n        meta = parseReceiptMeta(text);\n        meta.lineSum = itemsFromText.lineSum;\n        if (itemsFromTe",
    "xt.length > 0) {\n          allDetected = allDetected.concat(itemsFromText);\n        } else {\n          var pdfB64 = await fileToBase64(file);\n          var ocrItems = await extract",
    "WithGemini(pdfB64, \"application/pdf\");\n          allDetected = allDetected.concat(ocrItems);\n          meta = mergeMeta(meta, ocrItems.meta);\n        }\n      } else if (file.type.i",
    "ndexOf(\"image/\") === 0) {\n        var imgItems = [];\n        try {\n          var ocrText = await extractTextFromImage(file);\n          imgItems = parseSpanishReceiptText(ocrText);\n",
    "          meta = parseReceiptMeta(ocrText);\n          meta.lineSum = imgItems.lineSum;\n        } catch (eOcr) {}\n        if (!imgItems.length) {\n          var imgB64 = await fileTo",
    "Base64(file);\n          imgItems = await extractWithGemini(imgB64, file.type);\n          meta = mergeMeta(meta, imgItems.meta);\n        }\n        allDetected = allDetected.concat(i",
    "mgItems);\n      }\n    } catch (err) {\n      // Continuar si alg\u00fan archivo no se puede leer autom\u00e1ticamente\n    }\n    if (!meta.date) { var fm = file.name.match(/(20\\d{2})[_\\-.](\\d{",
    "2})[_\\-.](\\d{2})/); if (fm) meta.date = fm[1] + \"-\" + fm[2] + \"-\" + fm[3]; }\n    for (var tg = before; tg < allDetected.length; tg++) allDetected[tg].src = metas.length;\n    metas.",
    "push({ name: file.name, meta: meta });\n  }\n\n  modalBody.innerHTML = \"\";\n  modalFoot.style.display = \"flex\";\n  metas.forEach(function (m, idx) { modalBody.appendChild(buildMetaBlock",
    "(m, idx, metas.length)); });\n\n  if (allDetected.length > 0) {\n    var warn = metas.filter(function (m) { return m.meta.total && m.meta.lineSum && Math.abs(m.meta.lineSum - m.meta.t",
    "otal) > 0.05; })\n      .map(function (m) { return \"Ojo: en \" + (m.name || \"un ticket\") + \" las l\u00edneas suman \" + formatEur(m.meta.lineSum) + \" y el total es \" + formatEur(m.meta.tot",
    "al) + \"; puede faltar alg\u00fan producto.\"; });\n    modalSub.textContent = \"Hemos detectado \" + allDetected.length + \" productos. Desmarca o edita si hace falta:\" + (warn.length ? \" \u26a0\ufe0f",
    " \" + warn.join(\" \") : \"\");\n    allDetected.forEach(appendTicketReviewRow);\n  } else {\n    modalSub.textContent = \"No se detectaron l\u00edneas autom\u00e1ticamente. Puedes a\u00f1adirlas aqu\u00ed:\";\n",
    "    appendTicketReviewRow({ name: \"\", price: 0, unit: \"ud\" });\n  }\n});\n\ndocument.getElementById(\"savePricesBtn\").onclick = async function () {\n  var ticketUpdates = {}, ticketCount",
    " = 0;\n  var itemsBySrc = {}, ticketIdxByKey = {};\n  Array.from(modalBody.querySelectorAll(\".ticket-meta\")).forEach(function (el, mi) {\n    var tot = parseFloat(el.querySelector(\".m",
    "-total\").value.replace(\",\", \".\"));\n    if (isNaN(tot) || tot <= 0) return;\n    var store = el.querySelector(\".m-store\").value.trim() || \"Sin nombre\";\n    var date = el.querySelecto",
    "r(\".m-date\").value || todayISO();\n    var slug = store.toLowerCase().normalize(\"NFD\").replace(/[^a-z0-9]/g, \"\").slice(0, 16) || \"x\";\n    var tkey = date + \"_\" + Math.round(tot * 10",
    "0) + \"_\" + slug;\n    ticketUpdates[tkey] = { date: date, store: store, total: Math.round(tot * 100) / 100, created: Date.now() };\n    ticketIdxByKey[tkey] = mi;\n    ticketCount++;\n",
    "  });\n  var metaStores = Array.from(modalBody.querySelectorAll(\".ticket-meta\")).map(function (el) { return el.querySelector(\".m-store\").value.trim(); });\n  var rowEls = Array.from(",
    "modalBody.querySelectorAll(\".ticket-row\"));\n  var updates = {};\n  var countSaved = 0;\n\n  rowEls.forEach(function (row) {\n    var checked = row.querySelector('input[type=\"checkbox\"]",
    "').checked;\n    if (!checked) return;\n    var name = row.querySelector(\".t-name\").value.trim();\n    var priceVal = parseFloat(row.querySelector(\".t-price\").value.replace(\",\", \".\"))",
    ";\n    var unitVal = row.querySelector(\".t-unit\").value;\n\n    var key = cleanKey(name);\n    if (key && !isNaN(priceVal) && priceVal > 0) {\n      var entry = {\n        name: name,\n  ",
    "      price: Math.round(priceVal * 100) / 100,\n        unit: unitVal,\n        updated: Date.now()\n      };\n      var st = metaStores[+row.dataset.src] || (metaStores.length === 1 ?",
    " metaStores[0] : \"\");\n      if (st) entry.store = st;\n      updates[key] = entry;\n      prices[key] = entry;\n      countSaved++;\n      var si = row.dataset.src === \"\" ? 0 : +row.da",
    "taset.src;\n      if (!(si >= 0 && si < metaStores.length)) si = 0;\n      var it = { n: name, p: entry.price, u: unitVal }; var qn = parseInt(row.dataset.qty, 10); if (qn > 1) it.q ",
    "= qn;\n      (itemsBySrc[si] = itemsBySrc[si] || []).push(it);\n    }\n  });\n\n  ticketModal.classList.remove(\"open\");\n\n  Object.keys(ticketUpdates).forEach(function (k) { ticketUpdate",
    "s[k].items = itemsBySrc[ticketIdxByKey[k]] || []; });\n  if (ticketCount) {\n    try { await fetch(ticketsBase + \".json\", { method: \"PATCH\", body: JSON.stringify(ticketUpdates) }); p",
    "antryRecord(ticketUpdates); }\n    catch (err) { setStatus(\"No se pudo guardar el ticket en estad\u00edsticas. Revisa la conexi\u00f3n.\", true); }\n  }\n\n  if (countSaved === 0) {\n    showToast",
    "(ticketCount ? \"\u2713 Ticket guardado en estad\u00edsticas\" : \"No se guard\u00f3 ning\u00fan precio\");\n    return;\n  }\n\n  render();\n  showToast(\"\u2713 \" + countSaved + (countSaved === 1 ? \" precio guarda",
    "do\" : \" precios guardados\") + (ticketCount ? \" y ticket en estad\u00edsticas\" : \"\"));\n\n  try {\n    await fetch(pricesBase + \".json\", {\n      method: \"PATCH\",\n      body: JSON.stringify(",
    "updates)\n    });\n  } catch (err) {\n    setStatus(\"No se pudieron sincronizar los precios. Revisa la conexi\u00f3n.\", true);\n  }\n};\n\n// ==================================================",
    "==========================\n// ESTAD\u00cdSTICAS DE GASTO (tickets guardados)\n// ============================================================================\nvar statsModal = document.ge",
    "tElementById(\"statsModal\"), statsBody = document.getElementById(\"statsBody\");\nvar MONTHS_ES = [\"enero\",\"febrero\",\"marzo\",\"abril\",\"mayo\",\"junio\",\"julio\",\"agosto\",\"septiembre\",\"octub",
    "re\",\"noviembre\",\"diciembre\"];\nfunction fmtDate(iso) { var p = String(iso || \"\").split(\"-\"); return p.length === 3 ? p[2] + \"/\" + p[1] + \"/\" + p[0] : (iso || \"\"); }\ndocument.getElem",
    "entById(\"statsBtn\").onclick = async function () {\n  statsModal.classList.add(\"open\");\n  statsBody.innerHTML = '<div class=\"loader-box\"><div class=\"spinner\"></div><div>Cargando\u2026</di",
    "v></div>';\n  try {\n    var r = await fetch(ticketsBase + \".json\");\n    if (!r.ok) throw new Error(r.status);\n    renderStats((await r.json()) || {});\n  } catch (e) { statsBody.text",
    "Content = \"No se pudieron cargar las estad\u00edsticas. Revisa la conexi\u00f3n.\"; }\n};\ndocument.getElementById(\"closeStatsBtn\").onclick = function () { statsModal.classList.remove(\"open\"); ",
    "};\nstatsModal.onclick = function (e) { if (e.target === statsModal) statsModal.classList.remove(\"open\"); };\nvar statsTab = \"gasto\", statsData = {}, histProduct = \"\";\nfunction ticke",
    "tItems(t) {\n  var a = t && t.items;\n  if (!a) return [];\n  return Array.isArray(a) ? a : Object.keys(a).map(function (k) { return a[k]; });\n}\nfunction priceTxt(p, u) { return forma",
    "tEur(p) + (u === \"kg\" ? \"/kg\" : \"\"); }\nfunction emptyMsg(txt) { var d = document.createElement(\"div\"); d.className = \"st-empty\"; d.textContent = txt; return d; }\nfunction collectPr",
    "oducts(data) {\n  var map = {};\n  Object.keys(data).forEach(function (k) {\n    var t = data[k];\n    var arr = t && t.items;\n    if (!arr) return;\n    Object.keys(arr).forEach(functi",
    "on (ik) {\n      var it = arr[ik];\n      if (!it || !it.n || !(Number(it.p) > 0)) return;\n      var key = cleanKey(it.n);\n      if (!key) return;\n      var e = map[key] || (map[key]",
    " = { name: it.n, entries: [] });\n      e.entries.push({ nm: it.n, date: t.date || \"\", store: t.store || \"\", price: Number(it.p), unit: it.u === \"kg\" ? \"kg\" : \"ud\", created: t.creat",
    "ed || 0, tk: k, ik: ik, q: Number(it.q) > 1 ? Number(it.q) : 1 });\n    });\n  });\n  Object.keys(map).forEach(function (k) {\n    map[k].entries.sort(function (a, b) { return String(b",
    ".date).localeCompare(String(a.date)) || b.created - a.created; });\n    map[k].name = map[k].entries[0].nm;\n  });\n  return map;\n}\n// ---------- helpers de estad\u00edsticas ----------\nfu",
    "nction mk(tag, cls, txt) { var e = document.createElement(tag); if (cls) e.className = cls; if (txt !== undefined && txt !== null) e.textContent = txt; return e; }\nfunction storeKe",
    "y(s) { return cleanKey(s || \"\").replace(/\\b(s a|sa|s l|sl|supermercados?|hipermercados?)\\b/g, \" \").replace(/\\s+/g, \" \").trim(); }\nfunction monthIdx(date) { var m = /^(\\d{4})-(\\d{2}",
    ")/.exec(String(date || \"\")); return m ? (+m[1]) * 12 + (+m[2] - 1) : null; }\nvar RANGES = [[\"mes\", \"Este mes\", 1], [\"3m\", \"3 meses\", 3], [\"12m\", \"A\u00f1o\", 12], [\"todo\", \"Todo\", Infini",
    "ty]];\nvar statsRange = \"3m\", topSort = \"veces\", openTickets = {};\nfunction rangeN() { for (var i = 0; i < RANGES.length; i++) if (RANGES[i][0] === statsRange) return RANGES[i][2]; ",
    "return Infinity; }\nfunction inWindow(mi, now, n, off) {\n  if (n === Infinity) return off === 0;\n  if (mi === null) return false;\n  var hi = now - off * n; return mi > hi - n && mi ",
    "<= hi;\n}\nfunction ticketList(data) {\n  return Object.keys(data).map(function (k) {\n    var t = data[k] || {};\n    return { k: k, t: t, date: t.date || \"\", store: t.store || \"\", tot",
    "al: Number(t.total) || 0, mi: monthIdx(t.date), sk: storeKey(t.store), created: t.created || 0 };\n  }).sort(function (a, b) { return String(b.date).localeCompare(String(a.date)) ||",
    " b.created - a.created; });\n}\nfunction chipRow(opts, cur, onPick) {\n  var r = mk(\"div\", \"st-chips\");\n  opts.forEach(function (o) { var b = mk(\"button\", \"st-chip\" + (o[0] === cur ? ",
    "\" on\" : \"\"), o[1]); b.type = \"button\"; b.onclick = function () { onPick(o[0]); }; r.appendChild(b); });\n  return r;\n}\nfunction statCards(list) {\n  var c = mk(\"div\", \"stat-cards\");\n",
    "  list.forEach(function (x) { var d = mk(\"div\", \"stat-card\"); d.appendChild(mk(\"b\", \"\", x[1])); d.appendChild(mk(\"span\", \"\", x[0])); c.appendChild(d); });\n  return c;\n}\n// Nombre l",
    "impio del s\u00faper: \"MERCADONA, S.A.\" -> \"Mercadona\"\nfunction storeLabel(raw) {\n  var t = String(raw || \"\").replace(/,?\\s*\\b(S\\.?\\s?A\\.?U?\\.?|S\\.?\\s?L\\.?)\\s*$/i, \"\").trim() || String(",
    "raw || \"\").trim();\n  if (t && t === t.toUpperCase()) t = t.toLowerCase().replace(/(^|\\s)(\\S)/g, function (m, a, b) { return a + b.toUpperCase(); });\n  return t;\n}\n// Agrupa las com",
    "pras de un producto por supermercado (entries ordenadas de m\u00e1s reciente a m\u00e1s antigua)\nfunction groupByStore(entries) {\n  var g = {};\n  entries.forEach(function (x) {\n    var k = s",
    "toreKey(x.store); if (!k) return;\n    var s = g[k] || (g[k] = { label: storeLabel(x.store), sum: 0, n: 0, last: x.price });\n    s.sum += x.price; s.n++;\n  });\n  return Object.keys(",
    "g).map(function (k) { var s = g[k]; s.avg = s.sum / s.n; return s; }).sort(function (a, b) { return a.avg - b.avg; });\n}\nfunction exportCsv() {\n  var rows = [[\"Fecha\", \"Tienda\", \"P",
    "roducto\", \"Cantidad\", \"Unidad\", \"Precio\", \"Total ticket\"]];\n  ticketList(statsData).forEach(function (x) {\n    var its = ticketItems(x.t).filter(function (i) { return i && i.n; });",
    "\n    if (!its.length) rows.push([x.date, x.store, \"\", \"\", \"\", \"\", x.total]);\n    else its.forEach(function (i, ix) { rows.push([x.date, x.store, i.n, Number(i.q) > 1 ? Number(i.q) ",
    ": 1, i.u === \"kg\" ? \"kg\" : \"ud\", Number(i.p) || 0, ix === 0 ? x.total : \"\"]); });\n  });\n  var csv = \"\\ufeff\" + rows.map(function (r) {\n    return r.map(function (c) {\n      var s =",
    " typeof c === \"number\" ? String(c).replace(\".\", \",\") : String(c == null ? \"\" : c);\n      return /[\";\\n]/.test(s) ? '\"' + s.replace(/\"/g, '\"\"') + '\"' : s;\n    }).join(\";\");\n  }).joi",
    "n(\"\\r\\n\");\n  var a = document.createElement(\"a\");\n  a.href = URL.createObjectURL(new Blob([csv], { type: \"text/csv;charset=utf-8\" }));\n  a.download = \"compras-\" + todayISO() + \".cs",
    "v\";\n  document.body.appendChild(a); a.click();\n  setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 800);\n}\n\nfunction renderStats(data) {\n  statsData = data;\n  st",
    "atsBody.innerHTML = \"\";\n  var tabs = mk(\"div\", \"st-tabs\");\n  [[\"gasto\", \"\ud83d\udcb6 Gasto\"], [\"top\", \"\ud83c\udfc6 Top\"], [\"precios\", \"\ud83d\udcc8 Precios\"], [\"ahorro\", \"\ud83d\udca1 Ahorro\"]].forEach(function (t) {\n    v",
    "ar b = mk(\"button\", \"st-tab\" + (statsTab === t[0] ? \" on\" : \"\"), t[1]);\n    b.type = \"button\";\n    b.onclick = function () { statsTab = t[0]; histProduct = \"\"; renderStats(statsDat",
    "a); };\n    tabs.appendChild(b);\n  });\n  statsBody.appendChild(tabs);\n  var host = mk(\"div\");\n  statsBody.appendChild(host);\n  if (statsTab === \"top\") renderTopTab(data, host);\n  el",
    "se if (statsTab === \"precios\") renderPricesTab(data, host);\n  else if (statsTab === \"ahorro\") renderSaveTab(data, host);\n  else renderSpendTab(data, host);\n}\nfunction renderTopTab(",
    "data, host) {\n  var map = collectProducts(data), keys = Object.keys(map);\n  if (!keys.length) { host.appendChild(emptyMsg(\"Aqu\u00ed ver\u00e1s los productos que m\u00e1s compr\u00e1is. Se rellena con",
    " los tickets que guardes a partir de ahora (los anteriores no incluyen productos).\")); return; }\n  host.appendChild(chipRow([[\"veces\", \"M\u00e1s veces\"], [\"gasto\", \"M\u00e1s gasto\"]], topSor",
    "t, function (v) { topSort = v; renderStats(statsData); }));\n  var list = keys.map(function (k) {\n    var e = map[k].entries, count = 0, spent = 0, dates = {};\n    e.forEach(functio",
    "n (x) { count += x.q; spent += x.price * x.q; if (x.date) dates[x.date] = 1; });\n    var ds = Object.keys(dates).sort(), every = 0;\n    if (ds.length > 1) every = Math.max(1, Math.",
    "round((Date.parse(ds[ds.length - 1] + \"T00:00:00\") - Date.parse(ds[0] + \"T00:00:00\")) / 86400000 / (ds.length - 1)));\n    return { name: map[k].name, count: count, spent: spent, ev",
    "ery: every, last: e[0] };\n  });\n  var byGasto = topSort === \"gasto\";\n  list.sort(function (a, b) { return byGasto ? b.spent - a.spent : (b.count - a.count || b.spent - a.spent); })",
    ";\n  var max = (byGasto ? list[0].spent : list[0].count) || 1;\n  list.slice(0, 30).forEach(function (p, i) {\n    var row = mk(\"div\", \"st-row\");\n    var mid = mk(\"div\", \"st-mid\");\n  ",
    "  mid.appendChild(mk(\"span\", \"st-store\", p.name));\n    var bar = mk(\"div\", \"st-bar\"), fill = mk(\"i\");\n    fill.style.width = Math.round((byGasto ? p.spent : p.count) / max * 100) +",
    " \"%\";\n    bar.appendChild(fill); mid.appendChild(bar);\n    var sub = (p.every ? \"cada ~\" + p.every + (p.every === 1 ? \" d\u00eda\" : \" d\u00edas\") : \"visto \" + fmtDate(p.last.date)) + (p.last",
    ".store ? \" \u00b7 \u00faltima en \" + p.last.store : \"\");\n    mid.appendChild(mk(\"span\", \"st-sub\", sub));\n    row.appendChild(mk(\"span\", \"st-rank\", i + 1)); row.appendChild(mid);\n    row.appe",
    "ndChild(mk(\"span\", \"st-amt\", byGasto ? formatEur(p.spent) : \"\u00d7\" + p.count));\n    host.appendChild(row);\n  });\n}\nfunction renderSaveTab(data, host) {\n  var map = collectProducts(dat",
    "a), keys = Object.keys(map);\n  if (!keys.length) { host.appendChild(emptyMsg(\"Aqu\u00ed ver\u00e1s d\u00f3nde os sale m\u00e1s barato cada producto y qu\u00e9 ha subido de precio. Se rellena con los ticket",
    "s que guardes con productos.\")); return; }\n  var cmp = [], ups = [], downs = [], totalSave = 0;\n  keys.forEach(function (k) {\n    var e = map[k].entries, unit = e[0].unit;\n    var ",
    "same = e.filter(function (x) { return x.unit === unit; });\n    var stores = groupByStore(same);\n    if (stores.length > 1) {\n      var cheap = stores[0].avg, dear = stores[stores.l",
    "ength - 1].avg, save = 0;\n      same.forEach(function (x) { if (storeKey(x.store)) save += Math.max(0, x.price - cheap) * x.q; });\n      if (dear - cheap >= 0.01) { cmp.push({ k: k",
    ", name: map[k].name, unit: unit, stores: stores, pct: (dear - cheap) / dear * 100, save: save }); totalSave += save; }\n    }\n    if (same.length > 1) {\n      var first = same[same.",
    "length - 1], last = same[0];\n      if (first.date !== last.date && first.price > 0) {\n        var pc = (last.price - first.price) / first.price * 100;\n        var o = { k: k, name:",
    " map[k].name, unit: unit, from: first.price, to: last.price, pct: pc, since: first.date };\n        if (pc >= 2) ups.push(o); else if (pc <= -2) downs.push(o);\n      }\n    }\n  });\n ",
    " function open(k) { statsTab = \"precios\"; histProduct = k; renderStats(statsData); }\n  function section(title) { host.appendChild(mk(\"div\", \"st-sec\", title)); }\n  function line(o, ",
    "subTxt, trendTxt, trendCls) {\n    var row = mk(\"div\", \"st-row clickable\"), mid = mk(\"div\", \"st-mid\");\n    mid.appendChild(mk(\"span\", \"st-store\", o.name)); mid.appendChild(mk(\"span\"",
    ", \"st-sub\", subTxt));\n    row.appendChild(mid); row.appendChild(mk(\"span\", \"st-trend \" + trendCls, trendTxt));\n    row.onclick = function () { open(o.k); };\n    host.appendChild(ro",
    "w);\n  }\n  if (totalSave >= 0.5) {\n    var hero = mk(\"div\", \"st-hero\");\n    hero.appendChild(mk(\"b\", \"\", \"\u2248 \" + formatEur(totalSave)));\n    hero.appendChild(mk(\"span\", \"\", \"de ahorr",
    "o posible si cada producto se hubiera comprado en el s\u00faper donde os sali\u00f3 m\u00e1s barato (estimaci\u00f3n)\"));\n    host.appendChild(hero);\n  }\n  section(\"\ud83c\udfea D\u00f3nde sale m\u00e1s barato\");\n  if (!c",
    "mp.length) host.appendChild(emptyMsg(\"Todav\u00eda no hay productos comprados en dos supermercados distintos. Cuando los haya, aqu\u00ed ver\u00e1s la comparaci\u00f3n.\"));\n  cmp.sort(function (a, b) ",
    "{ return b.save - a.save || b.pct - a.pct; }).slice(0, 12).forEach(function (c) {\n    line(c, c.stores.map(function (s) { return s.label + \" \" + priceTxt(s.avg, c.unit); }).join(\" ",
    "\u00b7 \"), \"\u2212\" + Math.round(c.pct) + \" %\", \"down\");\n  });\n  section(\"\u25b2 Lo que m\u00e1s ha subido\");\n  if (!ups.length) host.appendChild(emptyMsg(\"Nada ha subido de forma notable.\"));\n  ups.s",
    "ort(function (a, b) { return b.pct - a.pct; }).slice(0, 8).forEach(function (o) {\n    line(o, fmtDate(o.since) + \": \" + priceTxt(o.from, o.unit) + \" \u2192 \" + priceTxt(o.to, o.unit), \"",
    "\u25b2 +\" + Math.round(o.pct) + \" %\", \"up\");\n  });\n  if (downs.length) {\n    section(\"\u25bc Lo que ha bajado\");\n    downs.sort(function (a, b) { return a.pct - b.pct; }).slice(0, 5).forEach",
    "(function (o) {\n      line(o, fmtDate(o.since) + \": \" + priceTxt(o.from, o.unit) + \" \u2192 \" + priceTxt(o.to, o.unit), \"\u25bc \u2212\" + Math.round(-o.pct) + \" %\", \"down\");\n    });\n  }\n}\nfunctio",
    "n renderSpendTab(data, host) {\n  var all = ticketList(data);\n  if (!all.length) { host.appendChild(emptyMsg(\"A\u00fan no hay tickets. Sube uno con el bot\u00f3n \ud83e\uddfe y aqu\u00ed aparecer\u00e1n la fecha,",
    " el sitio y lo gastado.\")); return; }\n  var now = monthIdx(todayISO()), n = rangeN();\n  host.appendChild(chipRow(RANGES.map(function (r) { return [r[0], r[1]]; }), statsRange, func",
    "tion (v) { statsRange = v; renderStats(statsData); }));\n  var cur = all.filter(function (t) { return inWindow(t.mi, now, n, 0); });\n  var prev = all.filter(function (t) { return in",
    "Window(t.mi, now, n, 1); });\n  var sum = function (a) { return a.reduce(function (s, t) { return s + t.total; }, 0); };\n  var total = sum(cur), prevTotal = sum(prev);\n  host.append",
    "Child(statCards([[\"Gastado\", formatEur(total)], [\"Tickets\", String(cur.length)], [\"Ticket medio\", cur.length ? formatEur(total / cur.length) : \"\u2014\"]]));\n  if (n !== Infinity && prev",
    "Total > 0) {\n    var dp = (total - prevTotal) / prevTotal * 100, rd = Math.round(dp);\n    var txt = rd === 0 ? \"\u2248 Igual que \" : (dp > 0 ? \"\u25b2 \" + rd + \" % m\u00e1s que \" : \"\u25bc \" + (-rd) +",
    " \" % menos que \");\n    host.appendChild(mk(\"div\", \"st-delta \" + (rd > 0 ? \"up\" : rd < 0 ? \"down\" : \"\"), txt + (n === 1 ? \"el mes anterior\" : \"el periodo anterior\") + \" (\" + formatE",
    "ur(prevTotal) + \")\"));\n  }\n  if (!cur.length) host.appendChild(emptyMsg(\"No hay tickets en este periodo.\"));\n  // Gr\u00e1fico de los \u00faltimos 6 meses\n  var months = [], mx = 0;\n  for (v",
    "ar i = 5; i >= 0; i--) {\n    var idx = now - i, v = 0;\n    all.forEach(function (t) { if (t.mi === idx) v += t.total; });\n    months.push({ idx: idx, v: v, cur: i === 0 }); mx = Ma",
    "th.max(mx, v);\n  }\n  if (mx > 0) {\n    host.appendChild(mk(\"div\", \"st-sec\", \"\u00daltimos 6 meses\"));\n    var ch = mk(\"div\", \"st-chart\");\n    months.forEach(function (m) {\n      var col",
    " = mk(\"div\", \"st-col\" + (m.cur ? \" cur\" : \"\")), bw = mk(\"div\", \"st-bw\"), b = mk(\"i\");\n      b.style.height = (m.v > 0 ? Math.max(4, m.v / mx * 100) : 0) + \"%\";\n      bw.appendChild",
    "(b);\n      col.appendChild(mk(\"em\", \"\", m.v > 0 ? Math.round(m.v) + \"\u20ac\" : \"\")); col.appendChild(bw);\n      col.appendChild(mk(\"small\", \"\", MONTHS_ES[m.idx % 12].slice(0, 3)));\n    ",
    "  ch.appendChild(col);\n    });\n    host.appendChild(ch);\n  }\n  // Reparto por supermercado dentro del periodo\n  var st = {};\n  cur.forEach(function (t) { var k = t.sk || \"_\"; var s",
    " = st[k] || (st[k] = { label: t.sk ? storeLabel(t.store) : \"Sin sitio\", v: 0 }); s.v += t.total; });\n  var sl = Object.keys(st).map(function (k) { return st[k]; }).filter(function ",
    "(s) { return s.v > 0; }).sort(function (a, b) { return b.v - a.v; });\n  if (sl.length) {\n    host.appendChild(mk(\"div\", \"st-sec\", \"Por supermercado\"));\n    sl.slice(0, 6).forEach(f",
    "unction (s) {\n      var row = mk(\"div\", \"st-row\"), mid = mk(\"div\", \"st-mid\");\n      mid.appendChild(mk(\"span\", \"st-store\", s.label));\n      var bar = mk(\"div\", \"st-bar\"), f = mk(\"i",
    "\"); f.style.width = Math.round(s.v / sl[0].v * 100) + \"%\"; bar.appendChild(f); mid.appendChild(bar);\n      row.appendChild(mid); row.appendChild(mk(\"span\", \"st-amt\", formatEur(s.v)",
    " + \" \u00b7 \" + Math.round(s.v / total * 100) + \" %\"));\n      host.appendChild(row);\n    });\n  }\n  // Lista de tickets (toca uno para ver sus productos)\n  var groups = {}, order = [];\n ",
    " cur.forEach(function (t) { var m = String(t.date).slice(0, 7) || \"0000-00\"; if (!groups[m]) { groups[m] = []; order.push(m); } groups[m].push(t); });\n  order.forEach(function (m) ",
    "{\n    var parts = m.split(\"-\"), label = MONTHS_ES[(+parts[1]) - 1] ? MONTHS_ES[(+parts[1]) - 1] + \" \" + parts[0] : \"Sin fecha\";\n    var h = mk(\"div\", \"st-month\"); h.appendChild(mk(",
    "\"span\", \"\", label)); h.appendChild(mk(\"em\", \"\", formatEur(sum(groups[m]))));\n    host.appendChild(h);\n    groups[m].forEach(function (x) {\n      var k = x.k, wrap = mk(\"div\", \"st-t",
    "k\"), row = mk(\"div\", \"st-row clickable\");\n      row.appendChild(mk(\"span\", \"st-date\", fmtDate(x.date)));\n      row.appendChild(mk(\"span\", \"st-store\", x.store || \"Sin nombre\"));\n   ",
    "   row.appendChild(mk(\"span\", \"st-amt\", formatEur(x.total)));\n      var del = mk(\"button\", \"st-del\", \"\u2715\"); del.type = \"button\"; del.title = \"Borrar ticket\";\n      var armed = false",
    ", tm = null;\n      del.onclick = async function (ev) {\n        ev.stopPropagation();\n        if (!armed) { armed = true; del.textContent = \"\u00bfBorrar?\"; del.classList.add(\"armed\"); t",
    "m = setTimeout(function () { armed = false; del.textContent = \"\u2715\"; del.classList.remove(\"armed\"); }, 2500); return; }\n        clearTimeout(tm);\n        try { await fetch(ticketsBas",
    "e + \"/\" + k + \".json\", { method: \"DELETE\" }); delete data[k]; renderStats(data); }\n        catch (e2) { showToast(\"No se pudo borrar\"); }\n      };\n      row.appendChild(del);\n     ",
    " var det = mk(\"div\", \"st-detail\"); det.hidden = !openTickets[k];\n      var its = ticketItems(x.t).filter(function (i) { return i && i.n; });\n      if (!its.length) det.appendChild(",
    "mk(\"div\", \"st-dline\", \"Este ticket no incluye el detalle de productos.\"));\n      its.forEach(function (i) {\n        var l = mk(\"div\", \"st-dline\");\n        l.appendChild(mk(\"span\", ",
    "\"\", (Number(i.q) > 1 ? i.q + \"\u00d7 \" : \"\") + i.n));\n        l.appendChild(mk(\"b\", \"\", Number(i.p) > 0 ? priceTxt(Number(i.p), i.u) : \"\u2014\"));\n        det.appendChild(l);\n      });\n     ",
    " row.onclick = function () { openTickets[k] = !openTickets[k]; det.hidden = !openTickets[k]; };\n      wrap.appendChild(row); wrap.appendChild(det); host.appendChild(wrap);\n    });\n",
    "  });\n  var ex = mk(\"button\", \"st-export\", \"\u2b07 Exportar todo a Excel (CSV)\"); ex.type = \"button\"; ex.onclick = exportCsv;\n  host.appendChild(ex);\n}\n\nfunction renderPricesTab(data, h",
    "ost) {\n  var map = collectProducts(data), keys = Object.keys(map);\n  if (!keys.length) { host.appendChild(emptyMsg(\"Aqu\u00ed ver\u00e1s c\u00f3mo cambia el precio de cada producto y d\u00f3nde est\u00e1 m",
    "\u00e1s barato. Se rellena con los tickets que guardes a partir de ahora.\")); return; }\n  if (histProduct && map[histProduct]) { renderPriceDetail(map[histProduct], host); return; }\n  v",
    "ar q = document.createElement(\"input\"); q.type = \"search\"; q.className = \"st-search\"; q.placeholder = \"Buscar producto\u2026\";\n  var list = document.createElement(\"div\");\n  host.appendC",
    "hild(q); host.appendChild(list);\n  function draw() {\n    list.innerHTML = \"\";\n    var f = cleanKey(q.value);\n    keys.filter(function (k) { return !f || cleanKey(map[k].name).index",
    "Of(f) > -1; })\n      .sort(function (a, b) { return map[b].entries.length - map[a].entries.length || map[a].name.localeCompare(map[b].name, \"es\"); })\n      .forEach(function (k) {\n",
    "        var e = map[k].entries, last = e[0];\n        var row = document.createElement(\"div\"); row.className = \"st-row clickable\";\n        var nm = document.createElement(\"span\"); n",
    "m.className = \"st-store\"; nm.textContent = map[k].name;\n        var tr = document.createElement(\"span\"); tr.className = \"st-trend\";\n        if (e.length > 1) {\n          var d = Ma",
    "th.round((last.price - e[1].price) * 100) / 100;\n          if (d > 0) { tr.className += \" up\"; tr.textContent = \"\u25b2 +\" + formatEur(d); }\n          else if (d < 0) { tr.className += ",
    "\" down\"; tr.textContent = \"\u25bc \u2212\" + formatEur(-d); }\n          else tr.textContent = \"=\";\n        }\n        var am = document.createElement(\"span\"); am.className = \"st-amt\"; am.textC",
    "ontent = priceTxt(last.price, last.unit);\n        row.appendChild(nm); row.appendChild(tr); row.appendChild(am);\n        row.onclick = function () { histProduct = k; renderStats(st",
    "atsData); };\n        list.appendChild(row);\n      });\n  }\n  q.oninput = draw; draw();\n}\nfunction renderPriceDetail(p, host) {\n  var back = document.createElement(\"button\"); back.ty",
    "pe = \"button\"; back.className = \"st-back\"; back.textContent = \"\u2190 Todos los productos\";\n  back.onclick = function () { histProduct = \"\"; renderStats(statsData); };\n  var h = documen",
    "t.createElement(\"h3\"); h.className = \"st-h\"; h.textContent = p.name;\n  host.appendChild(back); host.appendChild(h);\n  var e = p.entries, prices = e.map(function (x) { return x.pric",
    "e; });\n  var min = Math.min.apply(null, prices), max = Math.max.apply(null, prices);\n  var cards = document.createElement(\"div\"); cards.className = \"stat-cards\";\n  [[\"\u00daltimo\", pric",
    "eTxt(e[0].price, e[0].unit)], [\"M\u00e1s barato\", priceTxt(min, e[0].unit)], [\"M\u00e1s caro\", priceTxt(max, e[0].unit)]].forEach(function (c) {\n    var d = document.createElement(\"div\"); d.",
    "className = \"stat-card\";\n    var b = document.createElement(\"b\"); b.textContent = c[1];\n    var s = document.createElement(\"span\"); s.textContent = c[0];\n    d.appendChild(b); d.ap",
    "pendChild(s); cards.appendChild(d);\n  });\n  host.appendChild(cards);\n  if (e.length > 1) {\n    var pts = prices.slice().reverse(), n = pts.length, W = 300, H = 70, pad = 8, span = ",
    "(max - min) || 1, poly = \"\", dots = \"\";\n    pts.forEach(function (v, i) {\n      var x = pad + i * (W - 2 * pad) / (n - 1), y = H - pad - (v - min) / span * (H - 2 * pad);\n      pol",
    "y += x.toFixed(1) + \",\" + y.toFixed(1) + \" \";\n      dots += '<circle cx=\"' + x.toFixed(1) + '\" cy=\"' + y.toFixed(1) + '\" r=\"3.5\" fill=\"currentColor\"/>';\n    });\n    var sp = docume",
    "nt.createElement(\"div\");\n    sp.innerHTML = '<svg class=\"st-spark\" viewBox=\"0 0 300 70\" preserveAspectRatio=\"none\"><polyline fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.5\" st",
    "roke-linejoin=\"round\" stroke-linecap=\"round\" points=\"' + poly + '\"/>' + dots + '</svg>';\n    host.appendChild(sp);\n  }\n  var sameUnit = e.filter(function (x) { return x.unit === e[",
    "0].unit; }), storesG = groupByStore(sameUnit);\n  if (storesG.length > 1) {\n    host.appendChild(mk(\"div\", \"st-sec\", \"Por supermercado (precio medio)\"));\n    storesG.forEach(functio",
    "n (s, i) {\n      var r2 = mk(\"div\", \"st-row\" + (i === 0 ? \" best\" : \"\"));\n      r2.appendChild(mk(\"span\", \"st-store\", s.label));\n      r2.appendChild(mk(\"span\", \"st-trend\", \"\u00d7\" + s",
    ".n));\n      r2.appendChild(mk(\"span\", \"st-amt\", priceTxt(s.avg, e[0].unit)));\n      host.appendChild(r2);\n    });\n  }\n  host.appendChild(mk(\"div\", \"st-sec\", \"Historial\"));\n  e.forE",
    "ach(function (x) {\n    var row = document.createElement(\"div\"); row.className = \"st-row\" + (x.price === min && e.length > 1 ? \" best\" : \"\");\n    var dt = document.createElement(\"sp",
    "an\"); dt.className = \"st-date\"; dt.textContent = fmtDate(x.date);\n    var st = document.createElement(\"span\"); st.className = \"st-store\"; st.textContent = x.store || \"Sin sitio\";\n ",
    "   var am = document.createElement(\"span\"); am.className = \"st-amt\"; am.textContent = priceTxt(x.price, x.unit);\n    var ed = document.createElement(\"button\"); ed.type = \"button\"; ",
    "ed.className = \"st-edit\"; ed.textContent = \"\u270e\"; ed.title = \"Editar precio\";\n    ed.onclick = function () {\n      var inp = document.createElement(\"input\"); inp.type = \"text\"; inp.i",
    "nputMode = \"decimal\"; inp.className = \"st-pin\";\n      inp.value = String(x.price).replace(\".\", \",\");\n      row.replaceChild(inp, am);\n      ed.textContent = \"\u2713\"; ed.title = \"Guarda",
    "r\";\n      inp.focus(); inp.select();\n      var saving = false;\n      async function save() {\n        if (saving) return; saving = true;\n        var v = parseFloat(inp.value.replace",
    "(\",\", \".\"));\n        if (isNaN(v) || v <= 0) { showToast(\"Precio no v\u00e1lido\"); saving = false; return; }\n        v = Math.round(v * 100) / 100;\n        try {\n          var r = await",
    " fetch(ticketsBase + \"/\" + x.tk + \"/items/\" + x.ik + \".json\", { method: \"PATCH\", body: JSON.stringify({ p: v }) });\n          if (!r.ok) throw new Error(r.status);\n          statsD",
    "ata[x.tk].items[x.ik].p = v;\n          showToast(\"\u2713 Precio actualizado\");\n          renderStats(statsData);\n        } catch (e2) { showToast(\"No se pudo guardar el precio\"); saving",
    " = false; }\n      }\n      ed.onclick = save;\n      inp.onkeydown = function (ev) { if (ev.key === \"Enter\") save(); };\n    };\n    row.appendChild(dt); row.appendChild(st); row.appen",
    "dChild(am); row.appendChild(ed);\n    host.appendChild(row);\n  });\n}\n\nfunction updateProgress() {\n  var all = list.querySelectorAll(\"li\").length, done = list.querySelectorAll(\"li.bo",
    "ught\").length;\n  var box = document.getElementById(\"progress\");\n  box.hidden = !all;\n  document.getElementById(\"progressBar\").style.width = (all ? Math.round(done / all * 100) : 0)",
    " + \"%\";\n}\ntry { new MutationObserver(updateProgress).observe(list, { childList: true, subtree: true, attributes: true, attributeFilter: [\"class\"] }); } catch (e) {}\n\n// Bot\u00f3n atr\u00e1s",
    " (tri\u00e1ngulo): hay que pulsarlo dos veces seguidas para salir\n(function () {\n  var armed = false, timer = null, ready = false;\n  function pushGuard() { try { history.pushState({ gua",
    "rd: 1 }, \"\", location.href); } catch (e) {} }\n  function init() { if (ready) return; ready = true; pushGuard(); }\n  [\"pointerdown\", \"keydown\", \"touchstart\"].forEach(function (ev) {",
    "\n    document.addEventListener(ev, init, { once: true, passive: true });\n  });\n  window.addEventListener(\"popstate\", function () {\n    if (!ready) return;\n    var open = document.q",
    "uerySelector(\".modal-backdrop.open:not(#loginModal)\");\n    if (open) { open.classList.remove(\"open\"); pushGuard(); return; }\n    if (!armed) {\n      armed = true;\n      pushGuard()",
    ";\n      showToast(\"Pulsa otra vez para salir\");\n      clearTimeout(timer);\n      timer = setTimeout(function () { armed = false; }, 2500);\n    } else {\n      armed = false;\n      r",
    "eady = false;\n      history.back();\n    }\n  });\n})();\n\n// ============================================================================\n// LISTAS COMPARTIDAS: el identificador de la",
    " lista act\u00faa como \u00abllave\u00bb del enlace\n// ============================================================================\nvar LIST_KEY = \"cesta_lista:\";\nvar pendingJoin = \"\";\nfunction c",
    "urrentListId() {\n  var l = \"\"; try { l = localStorage.getItem(LIST_KEY + auth.uid) || \"\"; } catch (e) {}\n  return l || auth.uid;\n}\nfunction setCurrentList(id) {\n  try { if (id && i",
    "d !== auth.uid) localStorage.setItem(LIST_KEY + auth.uid, id); else localStorage.removeItem(LIST_KEY + auth.uid); } catch (e) {}\n}\n// Invitaciones: c\u00f3digo aleatorio, con caducidad ",
    "y anulable. El acceso lo controlan las reglas de Firebase.\nfunction parseInvite(t) {\n  t = String(t || \"\").trim();\n  var m = t.match(/[?&]invita=([A-Za-z0-9]+)/);\n  if (m) t = m[1]",
    ";\n  return /^[A-Za-z0-9]{16,40}$/.test(t) ? t : \"\";\n}\nfunction isLegacyLink(t) { return /[?&]lista=/.test(String(t || \"\")); }\nfunction inviteUrl(code) { return location.href.split(",
    "/[?#]/)[0] + \"?invita=\" + code; }\nvar legacyJoin = isLegacyLink(location.search);\npendingJoin = parseInvite(location.search);\nfunction fmtWhen(ms) { return new Date(ms).toLocaleStr",
    "ing(\"es-ES\", { day: \"2-digit\", month: \"2-digit\", hour: \"2-digit\", minute: \"2-digit\" }); }\nfunction randomCode() {\n  var al = \"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456",
    "789\", a = new Uint8Array(24), out = \"\";\n  crypto.getRandomValues(a);\n  for (var i = 0; i < a.length; i++) out += al.charAt(a[i] % al.length);\n  return out;\n}\nasync function dbJson(",
    "method, path, body) {\n  var r = await rawDb(DB_URL + \"/\" + path + \".json\", { method: method, body: body === undefined ? undefined : JSON.stringify(body) });\n  if (!r.ok) { var er =",
    " new Error(\"http \" + r.status); er.status = r.status; throw er; }\n  return method === \"GET\" ? r.json() : null;\n}\n\nasync function joinWithCode(code) {\n  if (!code) { showToast(\"Invi",
    "taci\u00f3n no v\u00e1lida\"); return; }\n  var inv;\n  try { inv = await dbJson(\"GET\", \"invites/\" + code); } catch (e) { showToast(\"No se pudo comprobar la invitaci\u00f3n\"); return; }\n  if (!inv |",
    "| typeof inv.list !== \"string\" || !/^[A-Za-z0-9_-]{10,64}$/.test(inv.list)) { showToast(\"La invitaci\u00f3n no existe o fue anulada\"); return; }\n  if (!(inv.exp > Date.now())) { showToa",
    "st(\"La invitaci\u00f3n ha caducado. Pide una nueva\"); return; }\n  if (inv.list === auth.uid) { showToast(\"Esa es tu propia lista\"); return; }\n  if (inv.list === LISTA) { showToast(\"Ya e",
    "st\u00e1s en esa lista\"); return; }\n  try { await dbJson(\"PUT\", \"listas/\" + inv.list + \"/members/\" + auth.uid, { code: code, email: auth.email || \"\", at: Date.now() }); }\n  catch (e) { ",
    "showToast(\"No se pudo unir (\u00bfha caducado?)\"); return; }\n  setCurrentList(inv.list);\n  try { history.replaceState(null, \"\", location.href.split(/[?#]/)[0]); } catch (e) {}\n  locatio",
    "n.reload();\n}\nfunction handlePendingJoin() {\n  var code = pendingJoin, legacy = legacyJoin;\n  pendingJoin = \"\"; legacyJoin = false;\n  if (!code && !legacy) return;\n  try { history.",
    "replaceState(null, \"\", location.href.split(/[?#]/)[0]); } catch (e) {}\n  if (legacy) { showToast(\"Ese enlace ya no vale. Pide una invitaci\u00f3n nueva\"); return; }\n  if (confirm(\"\u00bfUnir",
    "te a la lista compartida?\\n\\nVer\u00e1s y editar\u00e1s su lista de la compra, precios y tickets.\")) joinWithCode(code);\n}\n\nvar shareModal = document.getElementById(\"shareModal\"), curInvite ",
    "= null;\nfunction byId(id) { return document.getElementById(id); }\nfunction showInvite(inv) {\n  curInvite = (inv && inv.code && inv.exp > Date.now()) ? inv : null;\n  byId(\"inviteBox",
    "\").hidden = !curInvite;\n  if (curInvite) {\n    byId(\"shareLink\").value = inviteUrl(curInvite.code);\n    byId(\"inviteExp\").textContent = \"Caduca el \" + fmtWhen(curInvite.exp) + \". H",
    "asta entonces, cualquiera con el enlace podr\u00e1 unirse.\";\n  }\n}\nasync function renderMembers() {\n  var box = byId(\"memberList\"); box.textContent = \"Cargando\u2026\";\n  var m;\n  try { m = a",
    "wait dbJson(\"GET\", \"listas/\" + LISTA + \"/members\"); } catch (e) { box.textContent = \"No se pudieron cargar los miembros.\"; return; }\n  box.textContent = \"\";\n  var me = mk(\"div\", \"s",
    "t-row\"); me.appendChild(mk(\"span\", \"st-store\", \"T\u00fa (propietario)\")); box.appendChild(me);\n  var ids = Object.keys(m && typeof m === \"object\" ? m : {});\n  if (!ids.length) { box.app",
    "endChild(mk(\"p\", \"confirm-note\", \"Todav\u00eda no se ha unido nadie.\")); return; }\n  ids.forEach(function (id) {\n    var v = m[id], row = mk(\"div\", \"st-row\"), mid = mk(\"div\", \"st-mid\");",
    "\n    var label = (v && v.email) || \"Miembro anterior\";\n    mid.appendChild(mk(\"span\", \"st-store\", label));\n    if (v && v.at) mid.appendChild(mk(\"span\", \"st-sub\", \"Se uni\u00f3 el \" + f",
    "mtWhen(v.at)));\n    row.appendChild(mid);\n    var b = mk(\"button\", \"st-del\", \"Quitar\"); b.type = \"button\";\n    b.onclick = async function () {\n      var extra = curInvite ? \"\\n\\nLa",
    " invitaci\u00f3n activa seguir\u00e1 funcionando: an\u00falala si no quieres que vuelva a entrar.\" : \"\";\n      if (!confirm(\"\u00bfQuitar a \" + label + \" de la lista? Dejar\u00e1 de verla y editarla.\" + ex",
    "tra)) return;\n      try { await dbJson(\"DELETE\", \"listas/\" + LISTA + \"/members/\" + id); showToast(\"Miembro quitado\"); renderMembers(); }\n      catch (e) { showToast(\"No se pudo qui",
    "tar\"); }\n    };\n    row.appendChild(b); box.appendChild(row);\n  });\n}\nasync function openShare() {\n  var owner = LISTA === auth.uid;\n  byId(\"shareSub\").textContent = owner ? \"Tu li",
    "sta personal\" : \"Est\u00e1s usando una lista compartida\";\n  byId(\"shareOwner\").hidden = !owner; byId(\"shareMember\").hidden = owner; byId(\"leaveListBtn\").hidden = owner;\n  byId(\"joinInpu",
    "t\").value = \"\"; byId(\"inviteBox\").hidden = true; curInvite = null;\n  byId(\"verTxt\").textContent = \"Versi\u00f3n de la app: \" + APP_VERSION;\n  shareModal.classList.add(\"open\");\n  if (own",
    "er) {\n    try { showInvite(await dbJson(\"GET\", \"listas/\" + LISTA + \"/invite\")); } catch (e) {}\n    renderMembers();\n  }\n}\nfunction copyText(t) {\n  if (navigator.clipboard && naviga",
    "tor.clipboard.writeText) return navigator.clipboard.writeText(t);\n  return new Promise(function (ok, ko) {\n    try { var i = byId(\"shareLink\"); i.select(); i.setSelectionRange(0, 9",
    "999); document.execCommand(\"copy\") ? ok() : ko(); } catch (e) { ko(e); }\n  });\n}\nbyId(\"shareBtn\").onclick = openShare;\nbyId(\"closeShareBtn\").onclick = function () { shareModal.clas",
    "sList.remove(\"open\"); };\nshareModal.onclick = function (e) { if (e.target === shareModal) shareModal.classList.remove(\"open\"); };\nbyId(\"inviteBtn\").onclick = async function () {\n  ",
    "var btn = this; btn.disabled = true;\n  var code = randomCode(), exp = Date.now() + parseInt(byId(\"inviteDur\").value, 10), old = curInvite;\n  try {\n    await dbJson(\"PUT\", \"invites/",
    "\" + code, { list: auth.uid, by: auth.uid, exp: exp });\n    await dbJson(\"PUT\", \"listas/\" + LISTA + \"/invite\", { code: code, exp: exp });\n  } catch (e) { btn.disabled = false; showT",
    "oast(\"No se pudo crear la invitaci\u00f3n (reglas de Firebase u hora del m\u00f3vil)\"); return; }\n  if (old && old.code) dbJson(\"DELETE\", \"invites/\" + old.code).catch(function () {});\n  show",
    "Invite({ code: code, exp: exp }); btn.disabled = false;\n};\nbyId(\"inviteRevokeBtn\").onclick = async function () {\n  if (!curInvite) return;\n  try { await dbJson(\"DELETE\", \"invites/\"",
    " + curInvite.code); await dbJson(\"DELETE\", \"listas/\" + LISTA + \"/invite\"); }\n  catch (e) { showToast(\"No se pudo anular la invitaci\u00f3n\"); return; }\n  showInvite(null); showToast(\"In",
    "vitaci\u00f3n anulada\");\n};\nbyId(\"copyLinkBtn\").onclick = function () {\n  copyText(byId(\"shareLink\").value).then(function () { showToast(\"Enlace copiado\"); }, function () { showToast(\"C",
    "opia el enlace a mano\"); });\n};\nbyId(\"nativeShareBtn\").onclick = function () {\n  var u = byId(\"shareLink\").value;\n  if (navigator.share) navigator.share({ title: \"Lista de la compr",
    "a\", text: \"\u00danete a nuestra lista de la compra (el enlace caduca):\", url: u }).catch(function () {});\n  else byId(\"copyLinkBtn\").onclick();\n};\nbyId(\"joinBtn\").onclick = function () ",
    "{\n  var v = byId(\"joinInput\").value;\n  if (isLegacyLink(v)) { showToast(\"Ese enlace ya no vale. Pide una invitaci\u00f3n nueva\"); return; }\n  var code = parseInvite(v);\n  if (!code) { s",
    "howToast(\"Pega un enlace de invitaci\u00f3n v\u00e1lido\"); return; }\n  if (confirm(\"\u00bfCambiar a esa lista compartida?\")) joinWithCode(code);\n};\nbyId(\"leaveListBtn\").onclick = function () {\n  ",
    "if (!confirm(\"\u00bfSalir de esta lista y volver a la tuya? La lista seguir\u00e1 existiendo para los dem\u00e1s.\")) return;\n  dbJson(\"DELETE\", \"listas/\" + LISTA + \"/members/\" + auth.uid).catch(f",
    "unction () {}).then(function () { setCurrentList(\"\"); location.reload(); });\n};\n\n// Indicador de conexi\u00f3n / cambios pendientes\nfunction updateSyncPill() {\n  var n = qGet().length, ",
    "el = document.getElementById(\"syncPill\");\n  if (!el) return;\n  el.textContent = !navigator.onLine ? (n ? \"\ud83d\udcf4 Sin conexi\u00f3n \u00b7 \" + n + \" pendiente\" + (n > 1 ? \"s\" : \"\") : \"\ud83d\udcf4 Sin conexi",
    "\u00f3n\")\n                  : (n ? \"\u23f3 Sincronizando \" + n : \"\");\n}\nwindow.updateSyncPill = updateSyncPill;\nwindow.addEventListener(\"offline\", updateSyncPill);\nwindow.addEventListener(\"o",
    "nline\", function () {\n  updateSyncPill();\n  if (appStarted) flushQueue().then(function () { updateSyncPill(); load(); });\n});\n\n// Evita que el navegador / gestor de contrase\u00f1as ofr",
    "ezca correos y contrase\u00f1as en los campos de la lista\nfunction hardenInput(el) {\n  if (!el || el.tagName !== \"INPUT\" || el.closest(\"#authModal, #loginModal\")) return;\n  if (el.type ",
    "=== \"file\" || el.type === \"checkbox\") return;\n  el.setAttribute(\"autocomplete\", \"off\");\n  el.setAttribute(\"data-lpignore\", \"true\");\n  el.setAttribute(\"data-1p-ignore\", \"true\");\n  e",
    "l.setAttribute(\"data-bwignore\", \"true\");\n  el.setAttribute(\"data-form-type\", \"other\");\n}\nfunction hardenAll(root) {\n  if (root.tagName === \"INPUT\") hardenInput(root);\n  if (root.qu",
    "erySelectorAll) root.querySelectorAll(\"input\").forEach(hardenInput);\n}\nhardenAll(document);\ntry {\n  new MutationObserver(function (ms) {\n    ms.forEach(function (m) { m.addedNodes.",
    "forEach(function (n) { if (n.nodeType === 1) hardenAll(n); }); });\n  }).observe(document.body, { childList: true, subtree: true });\n} catch (e) {}\n\n// ===== Instalaci\u00f3n como app (A",
    "ndroid/Chrome: bot\u00f3n directo; iPhone: instrucciones) =====\nvar deferredInstall = null;\nfunction isStandalone() { return (window.matchMedia && matchMedia(\"(display-mode: standalone)",
    "\").matches) || navigator.standalone === true; }\nfunction installDismissed() { try { return localStorage.getItem(\"cesta_install_x\") === \"1\"; } catch (e) { return false; } }\nfunction",
    " hideInstall(forever) { document.getElementById(\"installBar\").hidden = true; if (forever) { try { localStorage.setItem(\"cesta_install_x\", \"1\"); } catch (e) {} } }\nfunction maybeSho",
    "wInstall() {\n  if (!appStarted || isStandalone() || installDismissed()) return;\n  var bar = document.getElementById(\"installBar\"), txt = document.getElementById(\"installTxt\"), go =",
    " document.getElementById(\"installGo\");\n  var ios = /iphone|ipad|ipod/i.test(navigator.userAgent) && !window.MSStream;\n  if (deferredInstall) { txt.textContent = \"\ud83d\udcf2 Instala la lista",
    " en tu m\u00f3vil para abrirla como una app.\"; go.hidden = false; bar.hidden = false; }\n  else if (ios) { txt.textContent = \"\ud83d\udcf2 Para instalarla: toca Compartir (\u238b) y luego \u00abA\u00f1adir a pant",
    "alla de inicio\u00bb.\"; go.hidden = true; bar.hidden = false; }\n}\nwindow.addEventListener(\"beforeinstallprompt\", function (e) { e.preventDefault(); deferredInstall = e; maybeShowInstall",
    "(); });\nwindow.addEventListener(\"appinstalled\", function () { deferredInstall = null; hideInstall(true); showToast(\"\u2713 App instalada\"); });\ndocument.getElementById(\"installGo\").oncl",
    "ick = function () {\n  if (!deferredInstall) return;\n  var p = deferredInstall; deferredInstall = null; hideInstall(false);\n  p.prompt(); if (p.userChoice) p.userChoice.then(functio",
    "n (c) { if (c && c.outcome === \"dismissed\") hideInstall(true); });\n};\ndocument.getElementById(\"installX\").onclick = function () { hideInstall(true); };\n\n// ========================",
    "====================================================\n// DESPENSA: lo que tienes en casa, calculado a partir de los tickets\n// ======================================================",
    "======================\nvar PA_STOP = /^(de|del|la|el|los|las|con|sin|en|y|a|al|un|una|para|por|tipo|bio|pack|ud|uds|kg|gr|ml|cl|l)$/;\nfunction paSing(w) {\n  if (w.length < 4) retur",
    "n w;\n  if (/[lnrdz]es$/.test(w)) return w.slice(0, -2);\n  return /s$/.test(w) ? w.slice(0, -1) : w;\n}\nfunction pTokens(str) {\n  return cleanKey(str).split(\" \").filter(function (w) ",
    "{ return w.length > 1 && !PA_STOP.test(w) && !/\\d/.test(w); }).map(paSing);\n}\n// D\u00edas que dura aproximadamente cada alimento (estimaci\u00f3n orientativa)\nvar SHELF_PHRASES = [\n  [365, ",
    "[\"tomate frito\", \"tomate triturado\", \"salsa de tomate\", \"pan rallado\", \"leche condensada\", \"leche en polvo\"]],\n  [10, [\"pan de molde\", \"pan molde\", \"pan bimbo\"]],\n  [7, [\"jamon yor",
    "k\", \"queso fresco\"]],\n  [30, [\"jamon serrano\", \"jamon iberico\"]]\n];\nvar SHELF_WORDS = {\n  3: \"pollo pavo carne ternera cerdo cordero hamburguesa salchicha filete lomo chuleta costi",
    "lla pechuga muslo pescado merluza salmon lubina dorada bacalao gamba langostino calamar sepia pulpo marisco mejillon almeja\",\n  4: \"pan baguette barra croissant bollo napolitana\",\n",
    "  5: \"lechuga espinaca rucula ensalada fresa frambuesa arandano champinon champi\u00f1on seta platano banana uva melocoton nectarina ciruela cereza albaricoque aguacate mango pina pi\u00f1a ",
    "melon sandia\",\n  7: \"tomate pepino pimiento calabacin berenjena coliflor brocoli judia apio puerro esparrago acelga col repollo fiambre requeson nata hummus tortilla\",\n  10: \"leche",
    " bebida\",\n  12: \"manzana naranja mandarina pera limon kiwi pomelo granada\",\n  14: \"yogur kefir natilla flan zanahoria embutido chorizo salchichon fuet mortadela bacon panceta\",\n  2",
    "1: \"huevo queso jamon mantequilla margarina tofu\",\n  30: \"patata cebolla ajo calabaza batata mermelada miel chocolate turron nuez almendra\",\n  60: \"helado congelado croqueta empana",
    "dilla nugget\",\n  180: \"agua refresco cola cerveza vino zumo gaseosa tonica cava sidra cafe te infusion\",\n  365: \"arroz pasta macarron espagueti fideo lenteja garbanzo alubia legumb",
    "re harina azucar sal aceite vinagre conserva lata atun sardina salsa galleta cereal cacao sopa caldo especia pimenton levadura\"\n};\nvar SHELF_MAP = null;\nfunction shelfDays(name) {\n",
    "  var k = cleanKey(name), i, j;\n  for (i = 0; i < SHELF_PHRASES.length; i++) for (j = 0; j < SHELF_PHRASES[i][1].length; j++) if (k.indexOf(SHELF_PHRASES[i][1][j]) > -1) return SHE",
    "LF_PHRASES[i][0];\n  if (!SHELF_MAP) { SHELF_MAP = {}; Object.keys(SHELF_WORDS).forEach(function (d) { SHELF_WORDS[d].split(\" \").forEach(function (w) { SHELF_MAP[paSing(cleanKey(w))",
    "] = +d; }); }); }\n  var t = pTokens(name);\n  for (i = 0; i < t.length; i++) if (SHELF_MAP[t[i]]) return SHELF_MAP[t[i]];\n  return null;\n}\nfunction paKey(k) { return String(k).repla",
    "ce(/[.#$\\[\\]\\/]/g, \"\"); }\nfunction paAge(d) {\n  var a = Date.parse(String(d) + \"T00:00:00\"), b = Date.parse(todayISO() + \"T00:00:00\");\n  return isNaN(a) ? null : Math.max(0, Math.r",
    "ound((b - a) / 86400000));\n}\nfunction paWhen(age) { return age === 0 ? \"hoy\" : age === 1 ? \"ayer\" : \"hace \" + age + \" d\u00edas\"; }\n// Estado de un producto de la despensa (null si ya n",
    "o cuenta como \u00aben casa\u00bb)\nfunction paState(r) {\n  if (!r || !r.n || !/^\\d{4}-\\d{2}-\\d{2}$/.test(String(r.d || \"\"))) return null;\n  var age = paAge(r.d); if (age === null) return nul",
    "l;\n  if (r.g && r.g >= Date.parse(r.d + \"T00:00:00\")) return null;           // marcado como gastado\n  var shelf = shelfDays(r.n);\n  var visible = shelf ? Math.min(Math.round(shelf",
    " * 1.5) + 7, 120) : 21;   // pasado este tiempo se da por consumido\n  if (age > visible) return null;\n  var win = shelf ? Math.min(shelf, 45) : 5;                               // ",
    "ventana para el aviso \u00abya lo tienes\u00bb\n  return { age: age, shelf: shelf, left: shelf ? shelf - age : null, haveNow: age <= win };\n}\nfunction pantryMatch(v) {\n  var q = pTokens(v); i",
    "f (!q.length) return null;\n  var best = null;\n  Object.keys(pantry).forEach(function (k) {\n    var r = pantry[k], st = paState(r); if (!st) return;\n    var t = pTokens(r.n);\n    fo",
    "r (var i = 0; i < q.length; i++) if (t.indexOf(q[i]) < 0) return;\n    var score = t.length - q.length;\n    if (!best || score < best.score || (score === best.score && st.age < best",
    ".st.age)) best = { k: k, r: r, st: st, score: score };\n  });\n  return best;\n}\nfunction paWarnOn() { try { return localStorage.getItem(\"cesta_pantry_warn\") !== \"off\"; } catch (e) { ",
    "return true; } }\nfunction paSnoozed(key) {\n  try { var o = JSON.parse(localStorage.getItem(\"cesta_nowarn\") || \"{}\"); return !!(o[key] && o[key] > Date.now()); } catch (e) { return ",
    "false; }\n}\nfunction paSnooze(key) {\n  try { var o = JSON.parse(localStorage.getItem(\"cesta_nowarn\") || \"{}\"); o[key] = Date.now() + 3 * 86400000; localStorage.setItem(\"cesta_nowarn",
    "\", JSON.stringify(o)); } catch (e) {}\n}\nfunction pantryHave(v) {\n  if (!paWarnOn()) return null;\n  var key = pTokens(v).join(\" \"); if (!key || paSnoozed(key)) return null;\n  var m ",
    "= pantryMatch(v);\n  if (!m || !m.st.haveNow) return null;\n  m.qkey = key; m.text = v; return m;\n}\nvar haveCur = null, haveModal = byId(\"haveModal\");\nfunction showHave(m) {\n  haveCu",
    "r = m;\n  var r = m.r, q = String(r.q || 1) + (r.u === \"kg\" ? \" kg\" : \"\");\n  byId(\"haveText\").textContent = \"Compraste \u00ab\" + r.n + \"\u00bb \" + paWhen(m.st.age) + (r.s ? \" en \" + storeLabe",
    "l(r.s) : \"\") + \" (\u00d7\" + q + \").\" +\n    (m.st.left !== null ? (m.st.left >= 0 ? \" Deber\u00eda durar unos \" + m.st.left + \" d\u00edas m\u00e1s.\" : \" Puede que ya est\u00e9 pasado.\") : \"\");\n  haveModal.c",
    "lassList.add(\"open\");\n}\nfunction closeHave() { haveModal.classList.remove(\"open\"); }\nbyId(\"closeHaveBtn\").onclick = closeHave;\nhaveModal.onclick = function (e) { if (e.target === h",
    "aveModal) closeHave(); };\nbyId(\"haveNoBtn\").onclick = function () { closeHave(); clearAddFields(); txt.focus(); };\nbyId(\"haveYesBtn\").onclick = function () { var m = haveCur; close",
    "Have(); if (m) paSnooze(m.qkey); add(true); };\nbyId(\"haveGoneBtn\").onclick = function () { var m = haveCur; closeHave(); if (m) { paSnooze(m.qkey); pantryGone(m.k); } add(true); };",
    "\n\n// Marcar como gastado (compartido con la familia)\nfunction pantryGone(k) {\n  if (pantry[k]) pantry[k].g = Date.now();\n  persistPantry(); updatePantryChip();\n  fetch(pantryBase +",
    " \"/\" + encodeURIComponent(k) + \".json\", { method: \"PATCH\", body: JSON.stringify({ g: Date.now() }) }).catch(function () {});\n}\nfunction persistPantry() { try { localStorage.setItem",
    "(\"cesta_pantry:\" + LISTA, JSON.stringify(pantry)); } catch (e) {} }\n// Al guardar un ticket, anota cu\u00e1ndo se compr\u00f3 cada producto\nfunction pantryRecord(tickets) {\n  var recs = {};\n",
    "  Object.keys(tickets).forEach(function (tk) {\n    var t = tickets[tk]; if (!t || !/^\\d{4}-\\d{2}-\\d{2}$/.test(String(t.date || \"\"))) return;\n    (t.items || []).forEach(function (i",
    "t) {\n      if (!it || !it.n) return;\n      var key = paKey(cleanKey(it.n)); if (!key) return;\n      var old = recs[key] || pantry[key];\n      if (old && String(old.d) > t.date) ret",
    "urn;\n      recs[key] = { n: it.n, d: t.date, s: t.store || \"\", q: Number(it.q) > 1 ? Number(it.q) : 1, u: it.u === \"kg\" ? \"kg\" : \"ud\" };\n    });\n  });\n  if (!Object.keys(recs).leng",
    "th) return Promise.resolve();\n  Object.keys(recs).forEach(function (k) { pantry[k] = recs[k]; });\n  persistPantry(); updatePantryChip();\n  return fetch(pantryBase + \".json\", { meth",
    "od: \"PATCH\", body: JSON.stringify(recs) }).catch(function () {});\n}\n// Calcula la despensa a partir de todos los tickets que ya hay guardados\nasync function pantryBackfill() {\n  va",
    "r r = await fetch(ticketsBase + \".json\");\n  if (!r.ok) throw new Error(\"tickets \" + r.status);\n  var data = (await r.json()) || {}, map = collectProducts(data), recs = {}, n = 0;\n ",
    " Object.keys(map).forEach(function (k) {\n    var e = map[k].entries[0], key = paKey(k);\n    if (!key || !/^\\d{4}-\\d{2}-\\d{2}$/.test(String(e.date || \"\"))) return;\n    var old = pan",
    "try[key]; if (old && String(old.d) >= e.date) return;\n    recs[key] = { n: map[k].name, d: e.date, s: e.store || \"\", q: e.q || 1, u: e.unit === \"kg\" ? \"kg\" : \"ud\" }; n++;\n  });\n  i",
    "f (n) {\n    var w = await fetch(pantryBase + \".json\", { method: \"PATCH\", body: JSON.stringify(recs) });\n    if (!w.ok) throw new Error(\"pantry \" + w.status);\n    Object.keys(recs).",
    "forEach(function (k) { pantry[k] = recs[k]; });\n    persistPantry();\n  }\n  try { localStorage.setItem(\"cesta_pbf:\" + LISTA, \"1\"); } catch (e) {}\n  updatePantryChip();\n  return n;\n}",
    "\nfunction pantryItems() {\n  var out = [];\n  Object.keys(pantry).forEach(function (k) {\n    var st = paState(pantry[k]); if (st) out.push({ k: k, r: pantry[k], st: st });\n  });\n  re",
    "turn out;\n}\nfunction updatePantryChip() {\n  var soon = pantryItems().filter(function (x) { return x.st.left !== null && x.st.left <= 2; }).length;\n  byId(\"pantryBtn\").textContent =",
    " \"\ud83c\udfe0 Despensa\" + (soon ? \" (\" + soon + \"\u26a0)\" : \"\");\n}\nvar pantryModal = byId(\"pantryModal\");\nfunction paRow(x, warn) {\n  var r = x.r, row = mk(\"div\", \"pa-row\" + (warn ? \" warn\" : \"\")",
    "), top = mk(\"div\", \"pa-top\"), mid = mk(\"div\", \"mid\");\n  top.appendChild(mk(\"span\", \"ic\", iconFor(r.n)));\n  mid.appendChild(mk(\"b\", \"\", r.n));\n  var sub = \"comprado \" + paWhen(x.st.",
    "age) + (r.s ? \" \u00b7 \" + storeLabel(r.s) : \"\");\n  mid.appendChild(mk(\"span\", \"\", sub));\n  if (x.st.left !== null) {\n    var est = x.st.left > 0 ? \"gastar en unos \" + x.st.left + (x.st",
    ".left === 1 ? \" d\u00eda\" : \" d\u00edas\") : x.st.left === 0 ? \"gastar hoy\" : \"pas\u00f3 la fecha estimada hace \" + (-x.st.left) + (x.st.left === -1 ? \" d\u00eda\" : \" d\u00edas\");\n    mid.appendChild(mk(\"br",
    "\")); mid.appendChild(mk(\"span\", \"est\", \"\u2248 \" + est));\n  }\n  top.appendChild(mid); row.appendChild(top);\n  var act = mk(\"div\", \"pa-actions\");\n  var b1 = mk(\"button\", \"\", \"\u2713 Gastado\")",
    "; b1.type = \"button\";\n  b1.onclick = function () { pantryGone(x.k); renderPantry(); };\n  var b2 = mk(\"button\", \"\", \"+ A la lista\"); b2.type = \"button\";\n  b2.onclick = function () {",
    " txt.value = r.n; add(true); showToast(\"A\u00f1adido: \" + r.n); };\n  act.appendChild(b1); act.appendChild(b2); row.appendChild(act);\n  return row;\n}\nfunction renderPantry() {\n  var box ",
    "= byId(\"pantryList\"); box.textContent = \"\";\n  byId(\"pantryWarnChk\").checked = paWarnOn();\n  var list = pantryItems();\n  if (!list.length) {\n    box.appendChild(mk(\"p\", \"confirm-cop",
    "y\", \"Todav\u00eda no hay nada. Sube tus tickets (bot\u00f3n \ud83e\uddfe) y aqu\u00ed ver\u00e1s lo que has comprado y cu\u00e1ndo conviene gastarlo. Si ya tienes tickets guardados, pulsa \u00abRecalcular con mis tickets\u00bb",
    ".\"));\n    return;\n  }\n  var soon = list.filter(function (x) { return x.st.left !== null && x.st.left <= 2; }).sort(function (a, b) { return a.st.left - b.st.left; });\n  var rest = ",
    "list.filter(function (x) { return !(x.st.left !== null && x.st.left <= 2); }).sort(function (a, b) { return a.st.age - b.st.age; });\n  if (soon.length) { box.appendChild(mk(\"div\", ",
    "\"st-sec\", \"\u26a0\ufe0f Gastar pronto\")); soon.forEach(function (x) { box.appendChild(paRow(x, true)); }); }\n  if (rest.length) { box.appendChild(mk(\"div\", \"st-sec\", \"En casa (\" + rest.lengt",
    "h + \")\")); rest.forEach(function (x) { box.appendChild(paRow(x, false)); }); }\n  box.appendChild(mk(\"p\", \"confirm-note\", \"Las fechas son una estimaci\u00f3n seg\u00fan el tipo de alimento. R",
    "evisa siempre la fecha real del envase.\"));\n}\nbyId(\"pantryBtn\").onclick = function () { renderPantry(); pantryModal.classList.add(\"open\"); };\nbyId(\"closePantryBtn\").onclick = byId(",
    "\"pantryDoneBtn\").onclick = function () { pantryModal.classList.remove(\"open\"); };\npantryModal.onclick = function (e) { if (e.target === pantryModal) pantryModal.classList.remove(\"o",
    "pen\"); };\nbyId(\"pantryWarnChk\").onchange = function () { try { localStorage.setItem(\"cesta_pantry_warn\", this.checked ? \"on\" : \"off\"); } catch (e) {} };\nbyId(\"pantryRefreshBtn\").on",
    "click = async function () {\n  var b = this; b.disabled = true; b.textContent = \"Calculando\u2026\";\n  try { var n = await pantryBackfill(); showToast(n ? \"Despensa actualizada (\" + n + \"",
    " productos)\" : \"La despensa ya est\u00e1 al d\u00eda\"); }\n  catch (e) { showToast(\"No se pudo calcular. \u00bfHas actualizado las reglas de Firebase?\"); }\n  b.disabled = false; b.textContent = \"R",
    "ecalcular con mis tickets\"; renderPantry();\n};\n\n// ===== Papelera: lo borrado se guarda 7 d\u00edas =====\nvar TRASH_MS = 7 * 86400000, trashCount = 0, trashOk = true;\nfunction updateTra",
    "shChip() { byId(\"trashBtn\").textContent = \"\ud83d\uddd1 Papelera\" + (trashCount ? \" (\" + trashCount + \")\" : \"\"); }\nfunction trashAdd(map) {\n  var rec = {}, n = 0, t = Date.now();\n  Object.key",
    "s(map).forEach(function (id) {\n    var it = map[id]; if (!it) return;\n    var r = {}; Object.keys(it).forEach(function (k) { r[k] = it[k]; }); r.deletedAt = t; rec[id] = r; n++;\n  ",
    "});\n  if (!n) return;\n  trashCount += n; updateTrashChip();\n  fetch(trashBase + \".json\", { method: \"PATCH\", body: JSON.stringify(rec) }).catch(function () {});\n}\nfunction trashDrop",
    "(ids) {\n  var patch = {}; ids.forEach(function (id) { patch[id] = null; });\n  trashCount = Math.max(0, trashCount - ids.length); updateTrashChip();\n  fetch(trashBase + \".json\", { m",
    "ethod: \"PATCH\", body: JSON.stringify(patch) }).catch(function () {});\n}\n// Descarga la papelera y elimina lo que lleve m\u00e1s de 7 d\u00edas\nasync function loadTrash() {\n  var r = await fe",
    "tch(trashBase + \".json\");\n  if (!r.ok) { trashOk = false; throw new Error(\"trash \" + r.status); }\n  trashOk = true;\n  var data = (await r.json()) || {}, old = {}, any = false, now ",
    "= Date.now();\n  Object.keys(data).forEach(function (id) {\n    var d = data[id];\n    if (!d || !(d.deletedAt > now - TRASH_MS)) { old[id] = null; delete data[id]; any = true; }\n  })",
    ";\n  if (any) fetch(trashBase + \".json\", { method: \"PATCH\", body: JSON.stringify(old) }).catch(function () {});\n  trashCount = Object.keys(data).length; updateTrashChip();\n  return ",
    "data;\n}\nfunction ago(ms) {\n  var m = Math.round((Date.now() - ms) / 60000);\n  if (m < 2) return \"hace un momento\";\n  if (m < 60) return \"hace \" + m + \" min\";\n  var h = Math.round(m",
    " / 60); if (h < 24) return \"hace \" + h + (h === 1 ? \" hora\" : \" horas\");\n  var d = Math.round(h / 24); return \"hace \" + d + (d === 1 ? \" d\u00eda\" : \" d\u00edas\");\n}\nvar trashModal = byId(\"t",
    "rashModal\");\nasync function openTrash() {\n  var box = byId(\"trashList\");\n  box.textContent = \"Cargando\u2026\"; trashModal.classList.add(\"open\");\n  var data;\n  try { data = await loadTra",
    "sh(); }\n  catch (e) { box.textContent = trashOk ? \"No se pudo cargar la papelera. Revisa la conexi\u00f3n.\" : \"No se pudo abrir la papelera. \u00bfHas actualizado las reglas de Firebase?\"; r",
    "eturn; }\n  renderTrash(data);\n}\nfunction renderTrash(data) {\n  var box = byId(\"trashList\"); box.textContent = \"\";\n  var ids = Object.keys(data).sort(function (a, b) { return data[b",
    "].deletedAt - data[a].deletedAt; });\n  byId(\"trashEmptyBtn\").hidden = !ids.length;\n  if (!ids.length) { box.appendChild(mk(\"p\", \"confirm-copy\", \"La papelera est\u00e1 vac\u00eda. Lo que borr",
    "es de la lista aparecer\u00e1 aqu\u00ed durante 7 d\u00edas.\")); return; }\n  ids.forEach(function (id) {\n    var it = data[id], row = mk(\"div\", \"tr-row\"), mid = mk(\"div\", \"mid\");\n    row.appendCh",
    "ild(mk(\"span\", \"ic\", iconFor(it.text || \"\")));\n    mid.appendChild(mk(\"b\", \"\", it.text || \"Sin nombre\"));\n    var q = String(it.qty || \"1\") + (it.u && it.u !== \"ud\" ? \" \" + it.u : ",
    "\"\");\n    mid.appendChild(mk(\"span\", \"\", \"\u00d7\" + q + \" \u00b7 borrado \" + ago(it.deletedAt)));\n    row.appendChild(mid);\n    var b = mk(\"button\", \"tr-btn\", \"Restaurar\"); b.type = \"button\";",
    "\n    b.onclick = async function () {\n      var rec = {}; Object.keys(it).forEach(function (k) { if (k !== \"deletedAt\") rec[k] = it[k]; });\n      b.disabled = true;\n      items[id] ",
    "= rec; render();\n      try {\n        await fetch(base + \"/\" + id + \".json\", { method: \"PUT\", body: JSON.stringify(rec) });\n        await fetch(trashBase + \"/\" + id + \".json\", { met",
    "hod: \"DELETE\" });\n      } catch (e) { showToast(\"No se pudo restaurar. Revisa la conexi\u00f3n\"); b.disabled = false; return; }\n      delete data[id]; trashCount = Object.keys(data).len",
    "gth; updateTrashChip();\n      showToast(\"Restaurado: \" + (rec.text || \"art\u00edculo\")); renderTrash(data);\n    };\n    row.appendChild(b); box.appendChild(row);\n  });\n}\nbyId(\"trashBtn\")",
    ".onclick = openTrash;\nbyId(\"closeTrashBtn\").onclick = byId(\"trashDoneBtn\").onclick = function () { trashModal.classList.remove(\"open\"); };\ntrashModal.onclick = function (e) { if (e",
    ".target === trashModal) trashModal.classList.remove(\"open\"); };\nbyId(\"trashEmptyBtn\").onclick = async function () {\n  if (!confirm(\"\u00bfVaciar la papelera? Lo que hay dentro no se pod",
    "r\u00e1 recuperar.\")) return;\n  try { var r = await fetch(trashBase + \".json\", { method: \"DELETE\" }); if (!r.ok) throw new Error(r.status); }\n  catch (e) { showToast(\"No se pudo vaciar ",
    "la papelera\"); return; }\n  trashCount = 0; updateTrashChip(); renderTrash({}); showToast(\"Papelera vaciada\");\n};\n\n// ===== Aviso de versi\u00f3n nueva =====\nvar updateShown = false, las",
    "tUpdateCheck = 0;\nasync function checkForUpdate(force) {\n  if (updateShown || !navigator.onLine) return;\n  var now = Date.now();\n  if (!force && now - lastUpdateCheck < 600000) ret",
    "urn;\n  lastUpdateCheck = now;\n  try {\n    var r = await _fetch(location.href.split(/[?#]/)[0] + \"?chk=\" + now, { cache: \"no-store\" });\n    if (!r.ok) return;\n    var m = (await r.t",
    "ext()).match(/APP_VERSION\\s*=\\s*\"([^\"]+)\"/);\n    if (m && m[1] !== APP_VERSION) {\n      updateShown = true;\n      byId(\"installBar\").hidden = true; byId(\"updateBar\").hidden = false",
    ";\n    }\n  } catch (e) {}\n}\nbyId(\"updateGo\").onclick = function () { location.reload(); };\nbyId(\"updateX\").onclick = function () { byId(\"updateBar\").hidden = true; };\ndocument.addEv",
    "entListener(\"visibilitychange\", function () { if (!document.hidden) checkForUpdate(false); });\nsetInterval(function () { checkForUpdate(false); }, 1800000);\nsetTimeout(function () ",
    "{ checkForUpdate(true); }, 8000);\n\nvar appStarted = false;\nfunction startApp() {\n  if (appStarted) return;\n  appStarted = true;\n  LISTA = currentListId();\n  base = DB_URL + \"/lista",
    "s/\" + LISTA + \"/items\";\n  pricesBase = DB_URL + \"/listas/\" + LISTA + \"/prices\";\n  ticketsBase = DB_URL + \"/listas/\" + LISTA + \"/tickets\";\n  trashBase = DB_URL + \"/listas/\" + LISTA ",
    "+ \"/trash\";\n  pantryBase = DB_URL + \"/listas/\" + LISTA + \"/pantry\";\n  try { pantry = JSON.parse(localStorage.getItem(\"cesta_pantry:\" + LISTA) || \"{}\") || {}; } catch (e) { pantry =",
    " {}; }\n  document.getElementById(\"userEmail\").textContent = auth.email || \"\";\n  document.getElementById(\"userAvatar\").textContent = (auth.email || \"?\").charAt(0);\n  updateSyncPill(",
    ");\n  loadTrash().catch(function () {});\n  updatePantryChip();\n  setTimeout(function () {\n    var done = false; try { done = localStorage.getItem(\"cesta_pbf:\" + LISTA) === \"1\"; } ca",
    "tch (e) {}\n    if (!done && !Object.keys(pantry).length) pantryBackfill().catch(function () {});\n  }, 6000);\n  load();\n  handlePendingJoin();\n  setTimeout(maybeShowInstall, 1200);\n",
    "  schedulePoll();\n  document.addEventListener(\"visibilitychange\", function () {\n    if (document.hidden) { clearTimeout(pollTimer); return; }\n    idlePolls = 0; lastPricesAt = 0; l",
    "oad(); schedulePoll();\n  });\n}\n\ndocument.getElementById(\"logoutBtn\").onclick = async function () {\n  if (!confirm(\"\u00bfCerrar sesi\u00f3n en este dispositivo?\")) return;\n  try { if (naviga",
    "tor.onLine) await Promise.race([flushQueue(), new Promise(function (r) { setTimeout(r, 3000); })]); } catch (e) {}\n  var n = qGet().length;\n  if (n && !confirm(\"Hay \" + n + \" cambi",
    "o\" + (n > 1 ? \"s\" : \"\") + \" sin enviar que se perder\u00e1n. \u00bfCerrar sesi\u00f3n igualmente?\")) return;\n  logout();\n};\n\n// Pantalla de entrada: correo + c\u00f3digo de la familia\nfunction showLog",
    "in() {\n  byId(\"loginModal\").classList.add(\"open\");\n  try { var m = JSON.parse(localStorage.getItem(\"cesta_me\") || \"null\"); if (m && m.email) byId(\"loginEmail\").value = m.email; } c",
    "atch (e) {}\n}\nasync function doLogin() {\n  var email = byId(\"loginEmail\").value.trim(), code = byId(\"loginCode\").value, err = byId(\"loginErr\"), btn = byId(\"loginBtn\");\n  err.textCo",
    "ntent = \"\";\n  if (!email || !code) { err.textContent = \"Escribe tu correo y el c\u00f3digo de la familia.\"; return; }\n  btn.disabled = true;\n  try {\n    var r = await _fetch(\"/api/login",
    "\", { method: \"POST\", credentials: \"same-origin\", headers: { \"Content-Type\": \"application/json\" }, body: JSON.stringify({ email: email, code: code }) });\n    var j = {}; try { j = a",
    "wait r.json(); } catch (e) {}\n    if (!r.ok) { err.textContent = j.error || \"No se pudo entrar\"; btn.disabled = false; return; }\n    location.reload();\n  } catch (e) { err.textCont",
    "ent = \"Sin conexi\u00f3n. Int\u00e9ntalo de nuevo.\"; btn.disabled = false; }\n}\nbyId(\"loginBtn\").onclick = doLogin;\n[\"loginEmail\", \"loginCode\"].forEach(function (id) { byId(id).addEventListen",
    "er(\"keydown\", function (e) { if (e.key === \"Enter\") doLogin(); }); });\n\n// Arranque: el servidor dice qui\u00e9n eres; si no hay conexi\u00f3n se usa la \u00faltima identidad guardada\nasync funct",
    "ion boot() {\n  var me = null;\n  try {\n    var r = await _fetch(\"/api/me\", { credentials: \"same-origin\", redirect: \"manual\", cache: \"no-store\" });\n    if (r.ok) me = await r.json();",
    "\n    else if (r.status === 401) { showLogin(); return; }\n    else if (r.type === \"opaqueredirect\" || r.status === 403) { sessionExpired(); return; }\n    else { var ej = {}; try { e",
    "j = await r.json(); } catch (e2) {} if (ej.error) { setStatus(ej.error, true); return; } }\n  } catch (e) {}\n  if (me && me.uid) { try { localStorage.setItem(\"cesta_me\", JSON.string",
    "ify(me)); } catch (e) {} }\n  else { try { me = JSON.parse(localStorage.getItem(\"cesta_me\") || \"null\"); } catch (e) {} }\n  if (!me || !me.uid) { setStatus(\"No se pudo conectar. Revi",
    "sa la conexi\u00f3n e int\u00e9ntalo de nuevo.\", true); return; }\n  auth = me;\n  startApp();\n}\nboot();\nif (\"serviceWorker\" in navigator && /^https?:$/.test(location.protocol)) {\n  window.add",
    "EventListener(\"load\", function () { navigator.serviceWorker.register(\"sw.js\").catch(function () {}); });\n}\n</script>\n</body>\n</html>"
  ].join("") },
  "/sw.js": { t: "text/javascript; charset=utf-8", c: "no-cache", b: [
    "// Service worker: la app abre sin conexi\u00f3n. Los datos (API) nunca se cachean aqu\u00ed.\nconst CACHE = \"compra-v3\";\nconst SHELL = [\"./\", \"./index.html\", \"./manifest.webmanifest\", \"./ico",
    "n-192.png\", \"./icon-512.png\"];\n\nself.addEventListener(\"install\", (e) => {\n  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));\n});\nself.ad",
    "dEventListener(\"activate\", (e) => {\n  e.waitUntil(\n    caches.keys()\n      .then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))\n      .then(() => ",
    "self.clients.claim())\n  );\n});\nself.addEventListener(\"fetch\", (e) => {\n  const req = e.request;\n  if (req.method !== \"GET\") return;\n  if (req.cache === \"no-store\") return; // la co",
    "mprobaci\u00f3n de versi\u00f3n nueva va siempre a la red\n  const url = new URL(req.url);\n  // La API y las rutas de Cloudflare Access nunca se guardan en cach\u00e9 (los datos deben ser siempre ",
    "los actuales)\n  if (url.origin === location.origin && (url.pathname.startsWith(\"/api/\") || url.pathname.startsWith(\"/cdn-cgi/\"))) return;\n\n  // P\u00e1gina: primero red (para recibir ve",
    "rsiones nuevas), y si falla, la copia guardada\n  if (req.mode === \"navigate\") {\n    e.respondWith(\n      fetch(req)\n        .then((r) => { if (r.ok) { const cp = r.clone(); caches.",
    "open(CACHE).then((c) => c.put(\"./index.html\", cp)); } return r; })\n        .catch(() => caches.match(\"./index.html\").then((h) => h || caches.match(\"./\")))\n    );\n    return;\n  }\n  ",
    "// Recursos est\u00e1ticos propios y CDNs (pdf.js, fuentes): cach\u00e9 y actualizaci\u00f3n en segundo plano\n  if (url.origin === location.origin || /cdnjs\\.cloudflare\\.com|fonts\\.googleapis\\.co",
    "m|fonts\\.gstatic\\.com/.test(url.hostname)) {\n    e.respondWith(\n      caches.match(req).then((hit) => {\n        const net = fetch(req)\n          .then((r) => { if (r.ok || r.type =",
    "== \"opaque\") { const cp = r.clone(); caches.open(CACHE).then((c) => c.put(req, cp)); } return r; })\n          .catch(() => hit);\n        return hit || net;\n      })\n    );\n  }\n});\n"
  ].join("") },
  "/manifest.webmanifest": { t: "application/manifest+json; charset=utf-8", c: "no-cache", b: [
    "{\n  \"name\": \"Lista de la compra familiar\",\n  \"short_name\": \"Compra\",\n  \"description\": \"Lista de la compra compartida con precios y tickets\",\n  \"start_url\": \"./\",\n  \"scope\": \"./\",\n ",
    " \"display\": \"standalone\",\n  \"orientation\": \"portrait\",\n  \"background_color\": \"#ecf6f1\",\n  \"theme_color\": \"#10b981\",\n  \"lang\": \"es\",\n  \"icons\": [\n    { \"src\": \"icon-192.png\", \"sizes",
    "\": \"192x192\", \"type\": \"image/png\", \"purpose\": \"any\" },\n    { \"src\": \"icon-512.png\", \"sizes\": \"512x512\", \"type\": \"image/png\", \"purpose\": \"any\" },\n    { \"src\": \"icon-512.png\", \"sizes",
    "\": \"512x512\", \"type\": \"image/png\", \"purpose\": \"maskable\" }\n  ]\n}\n"
  ].join("") },
  "/qr.html": { t: "text/html; charset=utf-8", c: "no-cache", b: [
    "<!DOCTYPE html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"theme-color\" content=\"#10b981\">\n<tit",
    "le>QR para instalar la lista de la compra</title>\n<style>\n:root{--bg:#ecf6f1;--card:#fff;--text:#16202a;--muted:#5b6b78;--line:#d7e6df;--accent:#10b981;--accent2:#0d9488}\n@media (p",
    "refers-color-scheme:dark){:root{--bg:#0f1a17;--card:#17251f;--text:#eaf3ef;--muted:#9bb0a7;--line:#27403a}}\n*{box-sizing:border-box}\nbody{margin:0;background:var(--bg);color:var(--",
    "text);font-family:system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif;min-height:100vh;display:flex;justify-content:center;padding:20px 16px}\nmain{width:100%;max-width:420px}\nh1{f",
    "ont-size:22px;margin:4px 0 6px}\np{color:var(--muted);font-size:14px;line-height:1.45;margin:0 0 14px}\n.card{background:var(--card);border:1px solid var(--line);border-radius:22px;p",
    "adding:18px;text-align:center}\n.qr{background:#fff;border-radius:16px;padding:10px;display:inline-block;max-width:100%}\ncanvas{display:block;width:min(100%,320px);height:auto;image",
    "-rendering:pixelated}\n.cap{font-weight:800;font-size:15px;margin:12px 0 2px;color:#16202a}\n.cap2{font-size:12.5px;color:#5b6b78;margin:0}\nlabel{display:block;text-align:left;font-s",
    "ize:12.5px;font-weight:800;color:var(--muted);margin:16px 2px 6px}\ninput{width:100%;font:inherit;font-size:14px;padding:12px 14px;border-radius:14px;border:1px solid var(--line);ba",
    "ckground:var(--bg);color:var(--text)}\n.row{display:flex;gap:10px;margin-top:14px}\nbutton{flex:1;font:inherit;font-weight:900;font-size:15px;padding:13px;border-radius:14px;border:1",
    "px solid var(--line);background:var(--card);color:var(--accent);cursor:pointer}\nbutton.pri{border:0;background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff}\n.err",
    "{color:#dc2626;font-size:13px;font-weight:700;margin-top:10px;min-height:1em}\n@media print{body{background:#fff;padding:0}.no-print{display:none!important}.card{border:0}}\n</style>",
    "\n</head>\n<body>\n<main>\n  <h1 class=\"no-print\">\ud83d\udcf2 QR para instalar la app</h1>\n  <p class=\"no-print\">Al escanearlo con la c\u00e1mara se abre la lista y el m\u00f3vil te ofrece instalarla. Com",
    "p\u00e1rtelo o impr\u00edmelo para la familia.</p>\n  <div class=\"card\">\n    <div class=\"qr\"><canvas id=\"qr\" width=\"400\" height=\"400\" aria-label=\"C\u00f3digo QR\"></canvas></div>\n    <p class=\"cap\"",
    ">\ud83d\uded2 Lista de la compra</p>\n    <p class=\"cap2\">Escanea con la c\u00e1mara para abrir e instalar</p>\n    <div class=\"err\" id=\"err\" role=\"alert\"></div>\n  </div>\n  <label class=\"no-print\" f",
    "or=\"url\">Direcci\u00f3n de la app</label>\n  <input class=\"no-print\" id=\"url\" type=\"url\" inputmode=\"url\" autocomplete=\"off\" placeholder=\"https://\u2026\">\n  <div class=\"row no-print\">\n    <but",
    "ton class=\"pri\" id=\"dl\" type=\"button\">\u2b07 Descargar PNG</button>\n    <button id=\"pr\" type=\"button\">\ud83d\udda8 Imprimir</button>\n  </div>\n</main>\n<script>\n/* Generador de QR: QRCode for JavaSc",
    "ript, \u00a9 Kazuhiko Arase (licencia MIT), versi\u00f3n de qrcode-terminal. */\nvar __m={},__c={};\nfunction __req(n){n=String(n).replace('./','');if(__c[n])return __c[n].exports;var m={expor",
    "ts:{}};__c[n]=m;__m[n](m,m.exports,__req);return m.exports;}\n__m['QRMode']=function(module,exports,require){\nmodule.exports = {\n    MODE_NUMBER :       1 << 0,\n    MODE_ALPHA_NUM :",
    "    1 << 1,\n    MODE_8BIT_BYTE :    1 << 2,\n    MODE_KANJI :        1 << 3\n};\n\n};\n__m['QRErrorCorrectLevel']=function(module,exports,require){\nmodule.exports = {\n\tL : 1,\n\tM : 0,\n\tQ",
    " : 3,\n\tH : 2\n};\n\n\n};\n__m['QRMaskPattern']=function(module,exports,require){\nmodule.exports = {\n\tPATTERN000 : 0,\n\tPATTERN001 : 1,\n\tPATTERN010 : 2,\n\tPATTERN011 : 3,\n\tPATTERN100 : 4,\n",
    "\tPATTERN101 : 5,\n\tPATTERN110 : 6,\n\tPATTERN111 : 7\n};\n\n};\n__m['QRMath']=function(module,exports,require){\nvar QRMath = {\n\n\tglog : function(n) {\n\t\n\t\tif (n < 1) {\n\t\t\tthrow new Error(\"",
    "glog(\" + n + \")\");\n\t\t}\n\t\t\n\t\treturn QRMath.LOG_TABLE[n];\n\t},\n\t\n\tgexp : function(n) {\n\t\n\t\twhile (n < 0) {\n\t\t\tn += 255;\n\t\t}\n\t\n\t\twhile (n >= 256) {\n\t\t\tn -= 255;\n\t\t}\n\t\n\t\treturn QRMath.E",
    "XP_TABLE[n];\n\t},\n\t\n\tEXP_TABLE : new Array(256),\n\t\n\tLOG_TABLE : new Array(256)\n\n};\n\t\nfor (var i = 0; i < 8; i++) {\n\tQRMath.EXP_TABLE[i] = 1 << i;\n}\nfor (var i = 8; i < 256; i++) {\n\t",
    "QRMath.EXP_TABLE[i] = QRMath.EXP_TABLE[i - 4]\n\t\t^ QRMath.EXP_TABLE[i - 5]\n\t\t^ QRMath.EXP_TABLE[i - 6]\n\t\t^ QRMath.EXP_TABLE[i - 8];\n}\nfor (var i = 0; i < 255; i++) {\n\tQRMath.LOG_TAB",
    "LE[QRMath.EXP_TABLE[i] ] = i;\n}\n\nmodule.exports = QRMath;\n\n};\n__m['QRPolynomial']=function(module,exports,require){\nvar QRMath = require('./QRMath');\n\nfunction QRPolynomial(num, sh",
    "ift) {\n\tif (num.length === undefined) {\n\t\tthrow new Error(num.length + \"/\" + shift);\n\t}\n\n\tvar offset = 0;\n\n\twhile (offset < num.length && num[offset] === 0) {\n\t\toffset++;\n\t}\n\n\tthis",
    ".num = new Array(num.length - offset + shift);\n\tfor (var i = 0; i < num.length - offset; i++) {\n\t\tthis.num[i] = num[i + offset];\n\t}\n}\n\nQRPolynomial.prototype = {\n\n\tget : function(i",
    "ndex) {\n\t\treturn this.num[index];\n\t},\n\t\n\tgetLength : function() {\n\t\treturn this.num.length;\n\t},\n\t\n\tmultiply : function(e) {\n\t\n\t\tvar num = new Array(this.getLength() + e.getLength()",
    " - 1);\n\t\n\t\tfor (var i = 0; i < this.getLength(); i++) {\n\t\t\tfor (var j = 0; j < e.getLength(); j++) {\n\t\t\t\tnum[i + j] ^= QRMath.gexp(QRMath.glog(this.get(i) ) + QRMath.glog(e.get(j) ",
    ") );\n\t\t\t}\n\t\t}\n\t\n\t\treturn new QRPolynomial(num, 0);\n\t},\n\t\n\tmod : function(e) {\n\t\n\t\tif (this.getLength() - e.getLength() < 0) {\n\t\t\treturn this;\n\t\t}\n\t\n\t\tvar ratio = QRMath.glog(this.g",
    "et(0) ) - QRMath.glog(e.get(0) );\n\t\n\t\tvar num = new Array(this.getLength() );\n\t\t\n\t\tfor (var i = 0; i < this.getLength(); i++) {\n\t\t\tnum[i] = this.get(i);\n\t\t}\n\t\t\n\t\tfor (var x = 0; x ",
    "< e.getLength(); x++) {\n\t\t\tnum[x] ^= QRMath.gexp(QRMath.glog(e.get(x) ) + ratio);\n\t\t}\n\t\n\t\t// recursive call\n\t\treturn new QRPolynomial(num, 0).mod(e);\n\t}\n};\n\nmodule.exports = QRPoly",
    "nomial;\n\n};\n__m['QRUtil']=function(module,exports,require){\nvar QRMode = require('./QRMode');\nvar QRPolynomial = require('./QRPolynomial');\nvar QRMath = require('./QRMath');\nvar QR",
    "MaskPattern = require('./QRMaskPattern');\n\nvar QRUtil = {\n\n    PATTERN_POSITION_TABLE : [\n        [],\n        [6, 18],\n        [6, 22],\n        [6, 26],\n        [6, 30],\n        [6",
    ", 34],\n        [6, 22, 38],\n        [6, 24, 42],\n        [6, 26, 46],\n        [6, 28, 50],\n        [6, 30, 54],        \n        [6, 32, 58],\n        [6, 34, 62],\n        [6, 26, 46",
    ", 66],\n        [6, 26, 48, 70],\n        [6, 26, 50, 74],\n        [6, 30, 54, 78],\n        [6, 30, 56, 82],\n        [6, 30, 58, 86],\n        [6, 34, 62, 90],\n        [6, 28, 50, 72,",
    " 94],\n        [6, 26, 50, 74, 98],\n        [6, 30, 54, 78, 102],\n        [6, 28, 54, 80, 106],\n        [6, 32, 58, 84, 110],\n        [6, 30, 58, 86, 114],\n        [6, 34, 62, 90, 1",
    "18],\n        [6, 26, 50, 74, 98, 122],\n        [6, 30, 54, 78, 102, 126],\n        [6, 26, 52, 78, 104, 130],\n        [6, 30, 56, 82, 108, 134],\n        [6, 34, 60, 86, 112, 138],\n ",
    "       [6, 30, 58, 86, 114, 142],\n        [6, 34, 62, 90, 118, 146],\n        [6, 30, 54, 78, 102, 126, 150],\n        [6, 24, 50, 76, 102, 128, 154],\n        [6, 28, 54, 80, 106, 13",
    "2, 158],\n        [6, 32, 58, 84, 110, 136, 162],\n        [6, 26, 54, 82, 110, 138, 166],\n        [6, 30, 58, 86, 114, 142, 170]\n    ],\n\n    G15 : (1 << 10) | (1 << 8) | (1 << 5) | ",
    "(1 << 4) | (1 << 2) | (1 << 1) | (1 << 0),\n    G18 : (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0),\n    G15_MASK : (1 << 14) | (1 << 12) ",
    "| (1 << 10)    | (1 << 4) | (1 << 1),\n\n    getBCHTypeInfo : function(data) {\n        var d = data << 10;\n        while (QRUtil.getBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G15) >= 0)",
    " {\n            d ^= (QRUtil.G15 << (QRUtil.getBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G15) ) );    \n        }\n        return ( (data << 10) | d) ^ QRUtil.G15_MASK;\n    },\n\n    getB",
    "CHTypeNumber : function(data) {\n        var d = data << 12;\n        while (QRUtil.getBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G18) >= 0) {\n            d ^= (QRUtil.G18 << (QRUtil.ge",
    "tBCHDigit(d) - QRUtil.getBCHDigit(QRUtil.G18) ) );    \n        }\n        return (data << 12) | d;\n    },\n\n    getBCHDigit : function(data) {\n\n        var digit = 0;\n\n        while ",
    "(data !== 0) {\n            digit++;\n            data >>>= 1;\n        }\n\n        return digit;\n    },\n\n    getPatternPosition : function(typeNumber) {\n        return QRUtil.PATTERN_",
    "POSITION_TABLE[typeNumber - 1];\n    },\n\n    getMask : function(maskPattern, i, j) {\n        \n        switch (maskPattern) {\n            \n        case QRMaskPattern.PATTERN000 : ret",
    "urn (i + j) % 2 === 0;\n        case QRMaskPattern.PATTERN001 : return i % 2 === 0;\n        case QRMaskPattern.PATTERN010 : return j % 3 === 0;\n        case QRMaskPattern.PATTERN011",
    " : return (i + j) % 3 === 0;\n        case QRMaskPattern.PATTERN100 : return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 === 0;\n        case QRMaskPattern.PATTERN101 : return (i * ",
    "j) % 2 + (i * j) % 3 === 0;\n        case QRMaskPattern.PATTERN110 : return ( (i * j) % 2 + (i * j) % 3) % 2 === 0;\n        case QRMaskPattern.PATTERN111 : return ( (i * j) % 3 + (i",
    " + j) % 2) % 2 === 0;\n\n        default :\n            throw new Error(\"bad maskPattern:\" + maskPattern);\n        }\n    },\n\n    getErrorCorrectPolynomial : function(errorCorrectLengt",
    "h) {\n\n        var a = new QRPolynomial([1], 0);\n\n        for (var i = 0; i < errorCorrectLength; i++) {\n            a = a.multiply(new QRPolynomial([1, QRMath.gexp(i)], 0) );\n     ",
    "   }\n\n        return a;\n    },\n\n    getLengthInBits : function(mode, type) {\n\n        if (1 <= type && type < 10) {\n\n            // 1 - 9\n\n            switch(mode) {\n            ca",
    "se QRMode.MODE_NUMBER     : return 10;\n            case QRMode.MODE_ALPHA_NUM  : return 9;\n            case QRMode.MODE_8BIT_BYTE  : return 8;\n            case QRMode.MODE_KANJI   ",
    "   : return 8;\n            default :\n                throw new Error(\"mode:\" + mode);\n            }\n\n        } else if (type < 27) {\n\n            // 10 - 26\n\n            switch(mod",
    "e) {\n            case QRMode.MODE_NUMBER     : return 12;\n            case QRMode.MODE_ALPHA_NUM  : return 11;\n            case QRMode.MODE_8BIT_BYTE  : return 16;\n            case",
    " QRMode.MODE_KANJI      : return 10;\n            default :\n                throw new Error(\"mode:\" + mode);\n            }\n\n        } else if (type < 41) {\n\n            // 27 - 40\n\n",
    "            switch(mode) {\n            case QRMode.MODE_NUMBER     : return 14;\n            case QRMode.MODE_ALPHA_NUM  : return 13;\n            case QRMode.MODE_8BIT_BYTE  : retur",
    "n 16;\n            case QRMode.MODE_KANJI      : return 12;\n            default :\n                throw new Error(\"mode:\" + mode);\n            }\n\n        } else {\n            throw ",
    "new Error(\"type:\" + type);\n        }\n    },\n\n    getLostPoint : function(qrCode) {\n        \n        var moduleCount = qrCode.getModuleCount();\n        var lostPoint = 0;\n        va",
    "r row = 0; \n        var col = 0;\n\n        \n        // LEVEL1\n        \n        for (row = 0; row < moduleCount; row++) {\n\n            for (col = 0; col < moduleCount; col++) {\n\n    ",
    "            var sameCount = 0;\n                var dark = qrCode.isDark(row, col);\n\n                for (var r = -1; r <= 1; r++) {\n\n                    if (row + r < 0 || moduleCo",
    "unt <= row + r) {\n                        continue;\n                    }\n\n                    for (var c = -1; c <= 1; c++) {\n\n                        if (col + c < 0 || moduleCou",
    "nt <= col + c) {\n                            continue;\n                        }\n\n                        if (r === 0 && c === 0) {\n                            continue;\n          ",
    "              }\n\n                        if (dark === qrCode.isDark(row + r, col + c) ) {\n                            sameCount++;\n                        }\n                    }\n ",
    "               }\n\n                if (sameCount > 5) {\n                    lostPoint += (3 + sameCount - 5);\n                }\n            }\n        }\n\n        // LEVEL2\n\n        f",
    "or (row = 0; row < moduleCount - 1; row++) {\n            for (col = 0; col < moduleCount - 1; col++) {\n                var count = 0;\n                if (qrCode.isDark(row,     col",
    "    ) ) count++;\n                if (qrCode.isDark(row + 1, col    ) ) count++;\n                if (qrCode.isDark(row,     col + 1) ) count++;\n                if (qrCode.isDark(row",
    " + 1, col + 1) ) count++;\n                if (count === 0 || count === 4) {\n                    lostPoint += 3;\n                }\n            }\n        }\n\n        // LEVEL3\n\n      ",
    "  for (row = 0; row < moduleCount; row++) {\n            for (col = 0; col < moduleCount - 6; col++) {\n                if (qrCode.isDark(row, col) && \n                        !qrCod",
    "e.isDark(row, col + 1) && \n                         qrCode.isDark(row, col + 2) && \n                         qrCode.isDark(row, col + 3) && \n                         qrCode.isDark(",
    "row, col + 4) && \n                        !qrCode.isDark(row, col + 5) && \n                         qrCode.isDark(row, col + 6) ) {\n                    lostPoint += 40;\n           ",
    "     }\n            }\n        }\n\n        for (col = 0; col < moduleCount; col++) {\n            for (row = 0; row < moduleCount - 6; row++) {\n                if (qrCode.isDark(row, c",
    "ol) &&\n                        !qrCode.isDark(row + 1, col) &&\n                         qrCode.isDark(row + 2, col) &&\n                         qrCode.isDark(row + 3, col) &&\n     ",
    "                    qrCode.isDark(row + 4, col) &&\n                        !qrCode.isDark(row + 5, col) &&\n                         qrCode.isDark(row + 6, col) ) {\n                ",
    "    lostPoint += 40;\n                }\n            }\n        }\n\n        // LEVEL4\n        \n        var darkCount = 0;\n\n        for (col = 0; col < moduleCount; col++) {\n           ",
    " for (row = 0; row < moduleCount; row++) {\n                if (qrCode.isDark(row, col) ) {\n                    darkCount++;\n                }\n            }\n        }\n        \n     ",
    "   var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;\n        lostPoint += ratio * 10;\n\n        return lostPoint;       \n    }\n\n};\n\nmodule.exports = QRUtil",
    ";\n\n};\n__m['QRRSBlock']=function(module,exports,require){\nvar QRErrorCorrectLevel = require('./QRErrorCorrectLevel');\n\nfunction QRRSBlock(totalCount, dataCount) {\n\tthis.totalCount =",
    " totalCount;\n\tthis.dataCount  = dataCount;\n}\n\nQRRSBlock.RS_BLOCK_TABLE = [\n\n\t// L\n\t// M\n\t// Q\n\t// H\n\n\t// 1\n\t[1, 26, 19],\n\t[1, 26, 16],\n\t[1, 26, 13],\n\t[1, 26, 9],\n\t\n\t// 2\n\t[1, 44, 3",
    "4],\n\t[1, 44, 28],\n\t[1, 44, 22],\n\t[1, 44, 16],\n\n\t// 3\n\t[1, 70, 55],\n\t[1, 70, 44],\n\t[2, 35, 17],\n\t[2, 35, 13],\n\n\t// 4\t\t\n\t[1, 100, 80],\n\t[2, 50, 32],\n\t[2, 50, 24],\n\t[4, 25, 9],\n\t\n\t// ",
    "5\n\t[1, 134, 108],\n\t[2, 67, 43],\n\t[2, 33, 15, 2, 34, 16],\n\t[2, 33, 11, 2, 34, 12],\n\t\n\t// 6\n\t[2, 86, 68],\n\t[4, 43, 27],\n\t[4, 43, 19],\n\t[4, 43, 15],\n\t\n\t// 7\t\t\n\t[2, 98, 78],\n\t[4, 49, 3",
    "1],\n\t[2, 32, 14, 4, 33, 15],\n\t[4, 39, 13, 1, 40, 14],\n\t\n\t// 8\n\t[2, 121, 97],\n\t[2, 60, 38, 2, 61, 39],\n\t[4, 40, 18, 2, 41, 19],\n\t[4, 40, 14, 2, 41, 15],\n\t\n\t// 9\n\t[2, 146, 116],\n\t[3,",
    " 58, 36, 2, 59, 37],\n\t[4, 36, 16, 4, 37, 17],\n\t[4, 36, 12, 4, 37, 13],\n\t\n\t// 10\t\t\n\t[2, 86, 68, 2, 87, 69],\n\t[4, 69, 43, 1, 70, 44],\n\t[6, 43, 19, 2, 44, 20],\n\t[6, 43, 15, 2, 44, 16]",
    ",\n\n\t// 11\n\t[4, 101, 81],\n\t[1, 80, 50, 4, 81, 51],\n\t[4, 50, 22, 4, 51, 23],\n\t[3, 36, 12, 8, 37, 13],\n\n\t// 12\n\t[2, 116, 92, 2, 117, 93],\n\t[6, 58, 36, 2, 59, 37],\n\t[4, 46, 20, 6, 47, ",
    "21],\n\t[7, 42, 14, 4, 43, 15],\n\n\t// 13\n\t[4, 133, 107],\n\t[8, 59, 37, 1, 60, 38],\n\t[8, 44, 20, 4, 45, 21],\n\t[12, 33, 11, 4, 34, 12],\n\n\t// 14\n\t[3, 145, 115, 1, 146, 116],\n\t[4, 64, 40, ",
    "5, 65, 41],\n\t[11, 36, 16, 5, 37, 17],\n\t[11, 36, 12, 5, 37, 13],\n\n\t// 15\n\t[5, 109, 87, 1, 110, 88],\n\t[5, 65, 41, 5, 66, 42],\n\t[5, 54, 24, 7, 55, 25],\n\t[11, 36, 12],\n\n\t// 16\n\t[5, 122",
    ", 98, 1, 123, 99],\n\t[7, 73, 45, 3, 74, 46],\n\t[15, 43, 19, 2, 44, 20],\n\t[3, 45, 15, 13, 46, 16],\n\n\t// 17\n\t[1, 135, 107, 5, 136, 108],\n\t[10, 74, 46, 1, 75, 47],\n\t[1, 50, 22, 15, 51, ",
    "23],\n\t[2, 42, 14, 17, 43, 15],\n\n\t// 18\n\t[5, 150, 120, 1, 151, 121],\n\t[9, 69, 43, 4, 70, 44],\n\t[17, 50, 22, 1, 51, 23],\n\t[2, 42, 14, 19, 43, 15],\n\n\t// 19\n\t[3, 141, 113, 4, 142, 114]",
    ",\n\t[3, 70, 44, 11, 71, 45],\n\t[17, 47, 21, 4, 48, 22],\n\t[9, 39, 13, 16, 40, 14],\n\n\t// 20\n\t[3, 135, 107, 5, 136, 108],\n\t[3, 67, 41, 13, 68, 42],\n\t[15, 54, 24, 5, 55, 25],\n\t[15, 43, 1",
    "5, 10, 44, 16],\n\n\t// 21\n\t[4, 144, 116, 4, 145, 117],\n\t[17, 68, 42],\n\t[17, 50, 22, 6, 51, 23],\n\t[19, 46, 16, 6, 47, 17],\n\n\t// 22\n\t[2, 139, 111, 7, 140, 112],\n\t[17, 74, 46],\n\t[7, 54,",
    " 24, 16, 55, 25],\n\t[34, 37, 13],\n\n\t// 23\n\t[4, 151, 121, 5, 152, 122],\n\t[4, 75, 47, 14, 76, 48],\n\t[11, 54, 24, 14, 55, 25],\n\t[16, 45, 15, 14, 46, 16],\n\n\t// 24\n\t[6, 147, 117, 4, 148,",
    " 118],\n\t[6, 73, 45, 14, 74, 46],\n\t[11, 54, 24, 16, 55, 25],\n\t[30, 46, 16, 2, 47, 17],\n\n\t// 25\n\t[8, 132, 106, 4, 133, 107],\n\t[8, 75, 47, 13, 76, 48],\n\t[7, 54, 24, 22, 55, 25],\n\t[22,",
    " 45, 15, 13, 46, 16],\n\n\t// 26\n\t[10, 142, 114, 2, 143, 115],\n\t[19, 74, 46, 4, 75, 47],\n\t[28, 50, 22, 6, 51, 23],\n\t[33, 46, 16, 4, 47, 17],\n\n\t// 27\n\t[8, 152, 122, 4, 153, 123],\n\t[22,",
    " 73, 45, 3, 74, 46],\n\t[8, 53, 23, 26, 54, 24],\n\t[12, 45, 15, 28, 46, 16],\n\n\t// 28\n\t[3, 147, 117, 10, 148, 118],\n\t[3, 73, 45, 23, 74, 46],\n\t[4, 54, 24, 31, 55, 25],\n\t[11, 45, 15, 31",
    ", 46, 16],\n\n\t// 29\n\t[7, 146, 116, 7, 147, 117],\n\t[21, 73, 45, 7, 74, 46],\n\t[1, 53, 23, 37, 54, 24],\n\t[19, 45, 15, 26, 46, 16],\n\n\t// 30\n\t[5, 145, 115, 10, 146, 116],\n\t[19, 75, 47, 1",
    "0, 76, 48],\n\t[15, 54, 24, 25, 55, 25],\n\t[23, 45, 15, 25, 46, 16],\n\n\t// 31\n\t[13, 145, 115, 3, 146, 116],\n\t[2, 74, 46, 29, 75, 47],\n\t[42, 54, 24, 1, 55, 25],\n\t[23, 45, 15, 28, 46, 16",
    "],\n\n\t// 32\n\t[17, 145, 115],\n\t[10, 74, 46, 23, 75, 47],\n\t[10, 54, 24, 35, 55, 25],\n\t[19, 45, 15, 35, 46, 16],\n\n\t// 33\n\t[17, 145, 115, 1, 146, 116],\n\t[14, 74, 46, 21, 75, 47],\n\t[29, ",
    "54, 24, 19, 55, 25],\n\t[11, 45, 15, 46, 46, 16],\n\n\t// 34\n\t[13, 145, 115, 6, 146, 116],\n\t[14, 74, 46, 23, 75, 47],\n\t[44, 54, 24, 7, 55, 25],\n\t[59, 46, 16, 1, 47, 17],\n\n\t// 35\n\t[12, 1",
    "51, 121, 7, 152, 122],\n\t[12, 75, 47, 26, 76, 48],\n\t[39, 54, 24, 14, 55, 25],\n\t[22, 45, 15, 41, 46, 16],\n\n\t// 36\n\t[6, 151, 121, 14, 152, 122],\n\t[6, 75, 47, 34, 76, 48],\n\t[46, 54, 24",
    ", 10, 55, 25],\n\t[2, 45, 15, 64, 46, 16],\n\n\t// 37\n\t[17, 152, 122, 4, 153, 123],\n\t[29, 74, 46, 14, 75, 47],\n\t[49, 54, 24, 10, 55, 25],\n\t[24, 45, 15, 46, 46, 16],\n\n\t// 38\n\t[4, 152, 12",
    "2, 18, 153, 123],\n\t[13, 74, 46, 32, 75, 47],\n\t[48, 54, 24, 14, 55, 25],\n\t[42, 45, 15, 32, 46, 16],\n\n\t// 39\n\t[20, 147, 117, 4, 148, 118],\n\t[40, 75, 47, 7, 76, 48],\n\t[43, 54, 24, 22,",
    " 55, 25],\n\t[10, 45, 15, 67, 46, 16],\n\n\t// 40\n\t[19, 148, 118, 6, 149, 119],\n\t[18, 75, 47, 31, 76, 48],\n\t[34, 54, 24, 34, 55, 25],\n\t[20, 45, 15, 61, 46, 16]\n];\n\nQRRSBlock.getRSBlocks",
    " = function(typeNumber, errorCorrectLevel) {\n\t\n\tvar rsBlock = QRRSBlock.getRsBlockTable(typeNumber, errorCorrectLevel);\n\t\n\tif (rsBlock === undefined) {\n\t\tthrow new Error(\"bad rs bl",
    "ock @ typeNumber:\" + typeNumber + \"/errorCorrectLevel:\" + errorCorrectLevel);\n\t}\n\n\tvar length = rsBlock.length / 3;\n\t\n\tvar list = [];\n\t\n\tfor (var i = 0; i < length; i++) {\n\n\t\tvar c",
    "ount = rsBlock[i * 3 + 0];\n\t\tvar totalCount = rsBlock[i * 3 + 1];\n\t\tvar dataCount  = rsBlock[i * 3 + 2];\n\n\t\tfor (var j = 0; j < count; j++) {\n\t\t\tlist.push(new QRRSBlock(totalCount,",
    " dataCount) );\t\n\t\t}\n\t}\n\t\n\treturn list;\n};\n\nQRRSBlock.getRsBlockTable = function(typeNumber, errorCorrectLevel) {\n\n\tswitch(errorCorrectLevel) {\n\tcase QRErrorCorrectLevel.L :\n\t\tretur",
    "n QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];\n\tcase QRErrorCorrectLevel.M :\n\t\treturn QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];\n\tcase QRErrorCorrectLevel.Q :\n\t\tret",
    "urn QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];\n\tcase QRErrorCorrectLevel.H :\n\t\treturn QRRSBlock.RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];\n\tdefault :\n\t\treturn undefined;\n\t}",
    "\n};\n\nmodule.exports = QRRSBlock;\n\n};\n__m['QRBitBuffer']=function(module,exports,require){\nfunction QRBitBuffer() {\n\tthis.buffer = [];\n\tthis.length = 0;\n}\n\nQRBitBuffer.prototype = {",
    "\n\n\tget : function(index) {\n\t\tvar bufIndex = Math.floor(index / 8);\n\t\treturn ( (this.buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;\n\t},\n\t\n\tput : function(num, length) {\n\t\tfor (va",
    "r i = 0; i < length; i++) {\n\t\t\tthis.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);\n\t\t}\n\t},\n\t\n\tgetLengthInBits : function() {\n\t\treturn this.length;\n\t},\n\t\n\tputBit : function(bit) ",
    "{\n\t\n\t\tvar bufIndex = Math.floor(this.length / 8);\n\t\tif (this.buffer.length <= bufIndex) {\n\t\t\tthis.buffer.push(0);\n\t\t}\n\t\n\t\tif (bit) {\n\t\t\tthis.buffer[bufIndex] |= (0x80 >>> (this.len",
    "gth % 8) );\n\t\t}\n\t\n\t\tthis.length++;\n\t}\n};\n\nmodule.exports = QRBitBuffer;\n\n};\n__m['QR8bitByte']=function(module,exports,require){\nvar QRMode = require('./QRMode');\n\nfunction QR8bitBy",
    "te(data) {\n\tthis.mode = QRMode.MODE_8BIT_BYTE;\n\tthis.data = data;\n}\n\nQR8bitByte.prototype = {\n\n\tgetLength : function() {\n\t\treturn this.data.length;\n\t},\n\t\n\twrite : function(buffer) ",
    "{\n\t\tfor (var i = 0; i < this.data.length; i++) {\n\t\t\t// not JIS ...\n\t\t\tbuffer.put(this.data.charCodeAt(i), 8);\n\t\t}\n\t}\n};\n\nmodule.exports = QR8bitByte;\n\n};\n__m['index']=function(modu",
    "le,exports,require){\n//---------------------------------------------------------------------\n// QRCode for JavaScript\n//\n// Copyright (c) 2009 Kazuhiko Arase\n//\n// URL: http://www.",
    "d-project.com/\n//\n// Licensed under the MIT license:\n//   http://www.opensource.org/licenses/mit-license.php\n//\n// The word \"QR Code\" is registered trademark of \n// DENSO WAVE INCO",
    "RPORATED\n//   http://www.denso-wave.com/qrcode/faqpatent-e.html\n//\n//---------------------------------------------------------------------\n// Modified to work in node for this proj",
    "ect (and some refactoring)\n//---------------------------------------------------------------------\n\nvar QR8bitByte = require('./QR8bitByte');\nvar QRUtil = require('./QRUtil');\nvar ",
    "QRPolynomial = require('./QRPolynomial');\nvar QRRSBlock = require('./QRRSBlock');\nvar QRBitBuffer = require('./QRBitBuffer');\n\nfunction QRCode(typeNumber, errorCorrectLevel) {\n\tthi",
    "s.typeNumber = typeNumber;\n\tthis.errorCorrectLevel = errorCorrectLevel;\n\tthis.modules = null;\n\tthis.moduleCount = 0;\n\tthis.dataCache = null;\n\tthis.dataList = [];\n}\n\nQRCode.prototyp",
    "e = {\n\t\n\taddData : function(data) {\n\t\tvar newData = new QR8bitByte(data);\n\t\tthis.dataList.push(newData);\n\t\tthis.dataCache = null;\n\t},\n\t\n\tisDark : function(row, col) {\n\t\tif (row < 0",
    " || this.moduleCount <= row || col < 0 || this.moduleCount <= col) {\n\t\t\tthrow new Error(row + \",\" + col);\n\t\t}\n\t\treturn this.modules[row][col];\n\t},\n\n\tgetModuleCount : function() {\n\t",
    "\treturn this.moduleCount;\n\t},\n\t\n\tmake : function() {\n\t\t// Calculate automatically typeNumber if provided is < 1\n\t\tif (this.typeNumber < 1 ){\n\t\t\tvar typeNumber = 1;\n\t\t\tfor (typeNumb",
    "er = 1; typeNumber < 40; typeNumber++) {\n\t\t\t\tvar rsBlocks = QRRSBlock.getRSBlocks(typeNumber, this.errorCorrectLevel);\n\n\t\t\t\tvar buffer = new QRBitBuffer();\n\t\t\t\tvar totalDataCount =",
    " 0;\n\t\t\t\tfor (var i = 0; i < rsBlocks.length; i++) {\n\t\t\t\t\ttotalDataCount += rsBlocks[i].dataCount;\n\t\t\t\t}\n\n\t\t\t\tfor (var x = 0; x < this.dataList.length; x++) {\n\t\t\t\t\tvar data = this.d",
    "ataList[x];\n\t\t\t\t\tbuffer.put(data.mode, 4);\n\t\t\t\t\tbuffer.put(data.getLength(), QRUtil.getLengthInBits(data.mode, typeNumber) );\n\t\t\t\t\tdata.write(buffer);\n\t\t\t\t}\n\t\t\t\tif (buffer.getLengt",
    "hInBits() <= totalDataCount * 8)\n\t\t\t\t\tbreak;\n\t\t\t}\n\t\t\tthis.typeNumber = typeNumber;\n\t\t}\n\t\tthis.makeImpl(false, this.getBestMaskPattern() );\n\t},\n\t\n\tmakeImpl : function(test, maskPatt",
    "ern) {\n\t\t\n\t\tthis.moduleCount = this.typeNumber * 4 + 17;\n\t\tthis.modules = new Array(this.moduleCount);\n\t\t\n\t\tfor (var row = 0; row < this.moduleCount; row++) {\n\t\t\t\n\t\t\tthis.modules[r",
    "ow] = new Array(this.moduleCount);\n\t\t\t\n\t\t\tfor (var col = 0; col < this.moduleCount; col++) {\n\t\t\t\tthis.modules[row][col] = null;//(col + row) % 3;\n\t\t\t}\n\t\t}\n\t\n\t\tthis.setupPositionPro",
    "bePattern(0, 0);\n\t\tthis.setupPositionProbePattern(this.moduleCount - 7, 0);\n\t\tthis.setupPositionProbePattern(0, this.moduleCount - 7);\n\t\tthis.setupPositionAdjustPattern();\n\t\tthis.s",
    "etupTimingPattern();\n\t\tthis.setupTypeInfo(test, maskPattern);\n\t\t\n\t\tif (this.typeNumber >= 7) {\n\t\t\tthis.setupTypeNumber(test);\n\t\t}\n\t\n\t\tif (this.dataCache === null) {\n\t\t\tthis.dataCac",
    "he = QRCode.createData(this.typeNumber, this.errorCorrectLevel, this.dataList);\n\t\t}\n\t\n\t\tthis.mapData(this.dataCache, maskPattern);\n\t},\n\n\tsetupPositionProbePattern : function(row, c",
    "ol)  {\n\t\t\n\t\tfor (var r = -1; r <= 7; r++) {\n\t\t\t\n\t\t\tif (row + r <= -1 || this.moduleCount <= row + r) continue;\n\t\t\t\n\t\t\tfor (var c = -1; c <= 7; c++) {\n\t\t\t\t\n\t\t\t\tif (col + c <= -1 || ",
    "this.moduleCount <= col + c) continue;\n\t\t\t\t\n\t\t\t\tif ( (0 <= r && r <= 6 && (c === 0 || c === 6) ) || \n                     (0 <= c && c <= 6 && (r === 0 || r === 6) ) || \n          ",
    "           (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {\n\t\t\t\t\tthis.modules[row + r][col + c] = true;\n\t\t\t\t} else {\n\t\t\t\t\tthis.modules[row + r][col + c] = false;\n\t\t\t\t}\n\t\t\t}\t\t\n\t\t}\t\t\n\t},\n\t",
    "\n\tgetBestMaskPattern : function() {\n\t\n\t\tvar minLostPoint = 0;\n\t\tvar pattern = 0;\n\t\n\t\tfor (var i = 0; i < 8; i++) {\n\t\t\t\n\t\t\tthis.makeImpl(true, i);\n\t\n\t\t\tvar lostPoint = QRUtil.getLos",
    "tPoint(this);\n\t\n\t\t\tif (i === 0 || minLostPoint >  lostPoint) {\n\t\t\t\tminLostPoint = lostPoint;\n\t\t\t\tpattern = i;\n\t\t\t}\n\t\t}\n\t\n\t\treturn pattern;\n\t},\n\t\n\tcreateMovieClip : function(target_",
    "mc, instance_name, depth) {\n\t\n\t\tvar qr_mc = target_mc.createEmptyMovieClip(instance_name, depth);\n\t\tvar cs = 1;\n\t\n\t\tthis.make();\n\n\t\tfor (var row = 0; row < this.modules.length; row",
    "++) {\n\t\t\t\n\t\t\tvar y = row * cs;\n\t\t\t\n\t\t\tfor (var col = 0; col < this.modules[row].length; col++) {\n\t\n\t\t\t\tvar x = col * cs;\n\t\t\t\tvar dark = this.modules[row][col];\n\t\t\t\n\t\t\t\tif (dark) {\n",
    "\t\t\t\t\tqr_mc.beginFill(0, 100);\n\t\t\t\t\tqr_mc.moveTo(x, y);\n\t\t\t\t\tqr_mc.lineTo(x + cs, y);\n\t\t\t\t\tqr_mc.lineTo(x + cs, y + cs);\n\t\t\t\t\tqr_mc.lineTo(x, y + cs);\n\t\t\t\t\tqr_mc.endFill();\n\t\t\t\t}\n\t\t",
    "\t}\n\t\t}\n\t\t\n\t\treturn qr_mc;\n\t},\n\n\tsetupTimingPattern : function() {\n\t\t\n\t\tfor (var r = 8; r < this.moduleCount - 8; r++) {\n\t\t\tif (this.modules[r][6] !== null) {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\t",
    "this.modules[r][6] = (r % 2 === 0);\n\t\t}\n\t\n\t\tfor (var c = 8; c < this.moduleCount - 8; c++) {\n\t\t\tif (this.modules[6][c] !== null) {\n\t\t\t\tcontinue;\n\t\t\t}\n\t\t\tthis.modules[6][c] = (c % 2",
    " === 0);\n\t\t}\n\t},\n\t\n\tsetupPositionAdjustPattern : function() {\n\t\n\t\tvar pos = QRUtil.getPatternPosition(this.typeNumber);\n\t\t\n\t\tfor (var i = 0; i < pos.length; i++) {\n\t\t\n\t\t\tfor (var j",
    " = 0; j < pos.length; j++) {\n\t\t\t\n\t\t\t\tvar row = pos[i];\n\t\t\t\tvar col = pos[j];\n\t\t\t\t\n\t\t\t\tif (this.modules[row][col] !== null) {\n\t\t\t\t\tcontinue;\n\t\t\t\t}\n\t\t\t\t\n\t\t\t\tfor (var r = -2; r <= 2; ",
    "r++) {\n\t\t\t\t\n\t\t\t\t\tfor (var c = -2; c <= 2; c++) {\n\t\t\t\t\t\n\t\t\t\t\t\tif (Math.abs(r) === 2 || \n                            Math.abs(c) === 2 ||\n                            (r === 0 && c ==",
    "= 0) ) {\n\t\t\t\t\t\t\tthis.modules[row + r][col + c] = true;\n\t\t\t\t\t\t} else {\n\t\t\t\t\t\t\tthis.modules[row + r][col + c] = false;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t},\n\t\n\tsetupTypeNumber : function",
    "(test) {\n\t\n\t\tvar bits = QRUtil.getBCHTypeNumber(this.typeNumber);\n        var mod;\n\t\n\t\tfor (var i = 0; i < 18; i++) {\n\t\t\tmod = (!test && ( (bits >> i) & 1) === 1);\n\t\t\tthis.modules[",
    "Math.floor(i / 3)][i % 3 + this.moduleCount - 8 - 3] = mod;\n\t\t}\n\t\n\t\tfor (var x = 0; x < 18; x++) {\n\t\t\tmod = (!test && ( (bits >> x) & 1) === 1);\n\t\t\tthis.modules[x % 3 + this.module",
    "Count - 8 - 3][Math.floor(x / 3)] = mod;\n\t\t}\n\t},\n\t\n\tsetupTypeInfo : function(test, maskPattern) {\n\t\n\t\tvar data = (this.errorCorrectLevel << 3) | maskPattern;\n\t\tvar bits = QRUtil.ge",
    "tBCHTypeInfo(data);\n        var mod;\n\t\n\t\t// vertical\t\t\n\t\tfor (var v = 0; v < 15; v++) {\n\t\n\t\t\tmod = (!test && ( (bits >> v) & 1) === 1);\n\t\n\t\t\tif (v < 6) {\n\t\t\t\tthis.modules[v][8] = m",
    "od;\n\t\t\t} else if (v < 8) {\n\t\t\t\tthis.modules[v + 1][8] = mod;\n\t\t\t} else {\n\t\t\t\tthis.modules[this.moduleCount - 15 + v][8] = mod;\n\t\t\t}\n\t\t}\n\t\n\t\t// horizontal\n\t\tfor (var h = 0; h < 15; ",
    "h++) {\n\t\n\t\t\tmod = (!test && ( (bits >> h) & 1) === 1);\n\t\t\t\n\t\t\tif (h < 8) {\n\t\t\t\tthis.modules[8][this.moduleCount - h - 1] = mod;\n\t\t\t} else if (h < 9) {\n\t\t\t\tthis.modules[8][15 - h - ",
    "1 + 1] = mod;\n\t\t\t} else {\n\t\t\t\tthis.modules[8][15 - h - 1] = mod;\n\t\t\t}\n\t\t}\n\t\n\t\t// fixed module\n\t\tthis.modules[this.moduleCount - 8][8] = (!test);\n\t\n\t},\n\t\n\tmapData : function(data, m",
    "askPattern) {\n\t\t\n\t\tvar inc = -1;\n\t\tvar row = this.moduleCount - 1;\n\t\tvar bitIndex = 7;\n\t\tvar byteIndex = 0;\n\t\t\n\t\tfor (var col = this.moduleCount - 1; col > 0; col -= 2) {\n\t\n\t\t\tif (",
    "col === 6) col--;\n\t\n\t\t\twhile (true) {\n\t\n\t\t\t\tfor (var c = 0; c < 2; c++) {\n\t\t\t\t\t\n\t\t\t\t\tif (this.modules[row][col - c] === null) {\n\t\t\t\t\t\t\n\t\t\t\t\t\tvar dark = false;\n\t\n\t\t\t\t\t\tif (byteIndex",
    " < data.length) {\n\t\t\t\t\t\t\tdark = ( ( (data[byteIndex] >>> bitIndex) & 1) === 1);\n\t\t\t\t\t\t}\n\t\n\t\t\t\t\t\tvar mask = QRUtil.getMask(maskPattern, row, col - c);\n\t\n\t\t\t\t\t\tif (mask) {\n\t\t\t\t\t\t\tdar",
    "k = !dark;\n\t\t\t\t\t\t}\n\t\t\t\t\t\t\n\t\t\t\t\t\tthis.modules[row][col - c] = dark;\n\t\t\t\t\t\tbitIndex--;\n\t\n\t\t\t\t\t\tif (bitIndex === -1) {\n\t\t\t\t\t\t\tbyteIndex++;\n\t\t\t\t\t\t\tbitIndex = 7;\n\t\t\t\t\t\t}\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t",
    "\t\t\t\t\t\t\n\t\t\t\trow += inc;\n\t\n\t\t\t\tif (row < 0 || this.moduleCount <= row) {\n\t\t\t\t\trow -= inc;\n\t\t\t\t\tinc = -inc;\n\t\t\t\t\tbreak;\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t\t\n\t}\n\n};\n\nQRCode.PAD0 = 0xEC;\nQRCode.PAD1 = 0x1",
    "1;\n\nQRCode.createData = function(typeNumber, errorCorrectLevel, dataList) {\n\t\n\tvar rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectLevel);\n\t\n\tvar buffer = new QRBitBuffer(",
    ");\n\t\n\tfor (var i = 0; i < dataList.length; i++) {\n\t\tvar data = dataList[i];\n\t\tbuffer.put(data.mode, 4);\n\t\tbuffer.put(data.getLength(), QRUtil.getLengthInBits(data.mode, typeNumber)",
    " );\n\t\tdata.write(buffer);\n\t}\n\n\t// calc num max data.\n\tvar totalDataCount = 0;\n\tfor (var x = 0; x < rsBlocks.length; x++) {\n\t\ttotalDataCount += rsBlocks[x].dataCount;\n\t}\n\n\tif (buffe",
    "r.getLengthInBits() > totalDataCount * 8) {\n\t\tthrow new Error(\"code length overflow. (\" + \n            buffer.getLengthInBits() + \n            \">\" +  \n            totalDataCount * ",
    "8 + \n            \")\");\n\t}\n\n\t// end code\n\tif (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {\n\t\tbuffer.put(0, 4);\n\t}\n\n\t// padding\n\twhile (buffer.getLengthInBits() % 8 !== 0) {",
    "\n\t\tbuffer.putBit(false);\n\t}\n\n\t// padding\n\twhile (true) {\n\t\t\n\t\tif (buffer.getLengthInBits() >= totalDataCount * 8) {\n\t\t\tbreak;\n\t\t}\n\t\tbuffer.put(QRCode.PAD0, 8);\n\t\t\n\t\tif (buffer.getL",
    "engthInBits() >= totalDataCount * 8) {\n\t\t\tbreak;\n\t\t}\n\t\tbuffer.put(QRCode.PAD1, 8);\n\t}\n\n\treturn QRCode.createBytes(buffer, rsBlocks);\n};\n\nQRCode.createBytes = function(buffer, rsBlo",
    "cks) {\n\n\tvar offset = 0;\n\t\n\tvar maxDcCount = 0;\n\tvar maxEcCount = 0;\n\t\n\tvar dcdata = new Array(rsBlocks.length);\n\tvar ecdata = new Array(rsBlocks.length);\n\t\n\tfor (var r = 0; r < rs",
    "Blocks.length; r++) {\n\n\t\tvar dcCount = rsBlocks[r].dataCount;\n\t\tvar ecCount = rsBlocks[r].totalCount - dcCount;\n\n\t\tmaxDcCount = Math.max(maxDcCount, dcCount);\n\t\tmaxEcCount = Math.m",
    "ax(maxEcCount, ecCount);\n\t\t\n\t\tdcdata[r] = new Array(dcCount);\n\t\t\n\t\tfor (var i = 0; i < dcdata[r].length; i++) {\n\t\t\tdcdata[r][i] = 0xff & buffer.buffer[i + offset];\n\t\t}\n\t\toffset += ",
    "dcCount;\n\t\t\n\t\tvar rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);\n\t\tvar rawPoly = new QRPolynomial(dcdata[r], rsPoly.getLength() - 1);\n\n\t\tvar modPoly = rawPoly.mod(rsPoly);\n\t\te",
    "cdata[r] = new Array(rsPoly.getLength() - 1);\n\t\tfor (var x = 0; x < ecdata[r].length; x++) {\n            var modIndex = x + modPoly.getLength() - ecdata[r].length;\n\t\t\tecdata[r][x] ",
    "= (modIndex >= 0)? modPoly.get(modIndex) : 0;\n\t\t}\n\n\t}\n\t\n\tvar totalCodeCount = 0;\n\tfor (var y = 0; y < rsBlocks.length; y++) {\n\t\ttotalCodeCount += rsBlocks[y].totalCount;\n\t}\n\n\tvar d",
    "ata = new Array(totalCodeCount);\n\tvar index = 0;\n\n\tfor (var z = 0; z < maxDcCount; z++) {\n\t\tfor (var s = 0; s < rsBlocks.length; s++) {\n\t\t\tif (z < dcdata[s].length) {\n\t\t\t\tdata[inde",
    "x++] = dcdata[s][z];\n\t\t\t}\n\t\t}\n\t}\n\n\tfor (var xx = 0; xx < maxEcCount; xx++) {\n\t\tfor (var t = 0; t < rsBlocks.length; t++) {\n\t\t\tif (xx < ecdata[t].length) {\n\t\t\t\tdata[index++] = ecdat",
    "a[t][xx];\n\t\t\t}\n\t\t}\n\t}\n\n\treturn data;\n\n};\n\nmodule.exports = QRCode;\n\n};\nvar QRCodeLib=__req('index'),QRLevel=__req('QRErrorCorrectLevel');\nvar cv=document.getElementById(\"qr\"),urlIn",
    "=document.getElementById(\"url\"),errEl=document.getElementById(\"err\");\nfunction defaultUrl(){var h=location.href.split(/[?#]/)[0];return h.replace(/[^\\/]*$/,\"\");}\nfunction draw(){\n ",
    " errEl.textContent=\"\";\n  var u=urlIn.value.trim();\n  if(!u){errEl.textContent=\"Escribe la direcci\u00f3n de la app.\";return;}\n  if(!/^https?:\\/\\//i.test(u)){errEl.textContent=\"La direcc",
    "i\u00f3n debe empezar por https://\";return;}\n  if(/[^\\x00-\\x7F]/.test(u))u=encodeURI(u);\n  try{\n    var q=new QRCodeLib(-1,QRLevel.M);q.addData(u);q.make();\n    var n=q.getModuleCount()",
    ",quiet=4,tot=n+quiet*2,sc=Math.max(4,Math.floor(1000/tot)),size=tot*sc;\n    cv.width=size;cv.height=size;\n    var c=cv.getContext(\"2d\");c.fillStyle=\"#fff\";c.fillRect(0,0,size,size)",
    ";c.fillStyle=\"#111\";\n    for(var r=0;r<n;r++)for(var k=0;k<n;k++)if(q.isDark(r,k))c.fillRect((k+quiet)*sc,(r+quiet)*sc,sc,sc);\n  }catch(e){errEl.textContent=\"No se pudo generar el ",
    "QR (\u00bfdirecci\u00f3n demasiado larga?).\";}\n}\nurlIn.value=defaultUrl();\nif(location.protocol===\"file:\")errEl.textContent=\"Est\u00e1s abriendo el archivo en local: escribe la direcci\u00f3n https://",
    " donde est\u00e1 publicada la app.\";\nurlIn.addEventListener(\"input\",draw);\ndocument.getElementById(\"dl\").onclick=function(){\n  cv.toBlob(function(b){var a=document.createElement(\"a\");a.",
    "href=URL.createObjectURL(b);a.download=\"qr-lista-compra.png\";document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},800);},\"image/png",
    "\");\n};\ndocument.getElementById(\"pr\").onclick=function(){window.print();};\ndraw();\n</script>\n</body>\n</html>\n"
  ].join("") },
  "/import.html": { t: "text/html; charset=utf-8", c: "no-cache", b: [
    "<!DOCTYPE html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n<title>Im",
    "portar datos de Firebase</title>\n<style>\n:root{--bg:#ecf6f1;--card:#fff;--text:#16202a;--muted:#5b6b78;--line:#d7e6df;--accent:#10b981;--accent2:#0d9488}\n@media (prefers-color-sche",
    "me:dark){:root{--bg:#0f1a17;--card:#17251f;--text:#eaf3ef;--muted:#9bb0a7;--line:#27403a}}\n*{box-sizing:border-box}\nbody{margin:0;background:var(--bg);color:var(--text);font-family",
    ":system-ui,-apple-system,\"Segoe UI\",Roboto,sans-serif;padding:20px 16px;display:flex;justify-content:center}\nmain{width:100%;max-width:460px}\nh1{font-size:22px;margin:4px 0 6px}\np{",
    "color:var(--muted);font-size:14px;line-height:1.45;margin:0 0 14px}\n.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:16px;margin-bottom:14px}\nin",
    "put[type=file]{width:100%;font:inherit;font-size:14px}\n.opt{display:flex;gap:10px;align-items:flex-start;padding:10px;border:1px solid var(--line);border-radius:14px;margin-top:8px",
    ";cursor:pointer}\n.opt input{margin-top:3px;accent-color:var(--accent)}\n.opt b{display:block;font-size:13px;word-break:break-all}\n.opt span{font-size:12.5px;color:var(--muted)}\nbutt",
    "on{width:100%;font:inherit;font-weight:900;font-size:15px;padding:14px;border-radius:14px;border:0;background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;cursor",
    ":pointer;margin-top:12px}\nbutton:disabled{opacity:.5}\n#msg{font-weight:700;font-size:14px;margin-top:12px;min-height:1em}\n.err{color:#dc2626}.good{color:var(--accent)}\na{color:var(",
    "--accent);font-weight:800}\n</style>\n</head>\n<body>\n<main>\n  <h1>\ud83d\udce5 Importar datos de Firebase</h1>\n  <p>Sube el archivo que exportaste de Firebase (Realtime Database \u2192 \u22ee \u2192 Exportar ",
    "JSON). Se copiar\u00e1n los art\u00edculos, precios, tickets, papelera y despensa a <b>tu lista</b>. No se borra nada de lo que ya tengas.</p>\n  <div class=\"card\">\n    <input type=\"file\" id=",
    "\"file\" accept=\".json,application/json\">\n    <div id=\"lists\"></div>\n    <button id=\"go\" disabled>Importar a mi lista</button>\n    <div id=\"msg\" role=\"status\"></div>\n  </div>\n  <p><a",
    " href=\"/\">\u2190 Volver a la lista</a></p>\n</main>\n<script>\nvar data = null, msg = document.getElementById(\"msg\"), lists = document.getElementById(\"lists\"), go = document.getElementById",
    "(\"go\");\nfunction say(t, cls) { msg.textContent = t; msg.className = cls || \"\"; }\nfunction count(o) { return o && typeof o === \"object\" ? Object.keys(o).length : 0; }\ndocument.getEl",
    "ementById(\"file\").onchange = function () {\n  var f = this.files[0]; lists.textContent = \"\"; go.disabled = true; data = null; say(\"\");\n  if (!f) return;\n  var rd = new FileReader();",
    "\n  rd.onload = function () {\n    var j; try { j = JSON.parse(rd.result); } catch (e) { say(\"El archivo no es un JSON v\u00e1lido.\", \"err\"); return; }\n    var ls = j && j.listas && typeo",
    "f j.listas === \"object\" ? j.listas : null;\n    if (!ls || !Object.keys(ls).length) { say(\"No he encontrado listas en el archivo. \u00bfEs la exportaci\u00f3n de la ra\u00edz de la base de datos?\"",
    ", \"err\"); return; }\n    data = ls;\n    Object.keys(ls).forEach(function (id, i) {\n      var l = ls[id] || {}, lab = document.createElement(\"label\"); lab.className = \"opt\";\n      va",
    "r r = document.createElement(\"input\"); r.type = \"radio\"; r.name = \"l\"; r.value = id; if (i === 0) r.checked = true;\n      var d = document.createElement(\"div\"), b = document.create",
    "Element(\"b\"), sp = document.createElement(\"span\");\n      b.textContent = \"Lista \" + id.slice(0, 8) + \"\u2026\";\n      sp.textContent = count(l.items) + \" art\u00edculos \u00b7 \" + count(l.prices) ",
    "+ \" precios \u00b7 \" + count(l.tickets) + \" tickets\";\n      d.appendChild(b); d.appendChild(sp); lab.appendChild(r); lab.appendChild(d); lists.appendChild(lab);\n    });\n    go.disabled ",
    "= false;\n  };\n  rd.readAsText(f);\n};\ngo.onclick = async function () {\n  var sel = document.querySelector('input[name=\"l\"]:checked'); if (!sel || !data) return;\n  var l = data[sel.v",
    "alue] || {}, body = {};\n  [\"items\", \"prices\", \"tickets\", \"trash\", \"pantry\"].forEach(function (k) { if (l[k]) body[k] = l[k]; });\n  go.disabled = true; say(\"Importando\u2026\");\n  try {\n ",
    "   var r = await fetch(\"/api/import\", { method: \"POST\", credentials: \"same-origin\", headers: { \"Content-Type\": \"application/json\" }, body: JSON.stringify(body) });\n    var j = awai",
    "t r.json();\n    if (r.status === 401) throw new Error(\"primero entra en la app (abre la p\u00e1gina principal e inicia sesi\u00f3n) y vuelve aqu\u00ed\");\n    if (!r.ok) throw new Error(j.error ||",
    " r.status);\n    var c = j.counts || {};\n    say(\"\u2713 Importado: \" + (c.items || 0) + \" art\u00edculos, \" + (c.prices || 0) + \" precios, \" + (c.tickets || 0) + \" tickets.\", \"good\");\n  } ca",
    "tch (e) { say(\"No se pudo importar: \" + e.message, \"err\"); go.disabled = false; }\n};\n</script>\n</body>\n</html>\n"
  ].join("") },
  "/icon-192.png": { t: "image/png", c: "public, max-age=604800", x: [
    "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",
    "YII="
  ].join("") },
  "/icon-512.png": { t: "image/png", c: "public, max-age=604800", x: [
    "iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAIAAAB7GkOtAABW1klEQVR4nO29eZAk93Xf+d4vM6uPuQczA2CGOAiAF0hABAFREg+RBEVpQ7JDIu312qIoSpYshiTbstdaax17xXrDGzZDa1lhWQ7bqyXBQ6IkSyLXFrWSCJAEMKB4ACQAAhRE",
    "Apj7np7pObq7qjLzt39kVXVl5u/33q+uPqq/LxCYzJfv+FZW1ierurJecvKbP0+6sXOxHuPeyI4lqRfLoa4tVV/IepiY2mItzVOHA2IqDXRFHLAmVuGAGCIiDggc4IGLZQZ7IkKOMzlby1GOP3de9dkLeFDiA3c8myEHkWtLyOPpRAccgQF7",
    "cIAjMCQ08IF7nuQhH7jiGOQIHOAR92coL69hMFjdzGxC1QTEjIf+Q5iWNFTRMZaYDP2HiBngEBzWQg7LCbQYbueMjf5DWBD5JthiqOiQNz8D1BmN/uOz0Pd0o7cY9SU8XvoTUTyAGrz3D9FTdeO9v95K1lNawnv/wF547z/sA98i7/2LBfkT",
    "QKji8dB/CNOSxnAmH6nEZOg/RMwAh+CwFnJYTqDFcDtnbPQfwoLIN8EWQ0WHvPkZoM5o9B+fhb6nG73FqC/hMdK/34QTQOh5b2z0V16AAx+Cnu2DPBPSmzD1XfDE6O94ZsZF/2Hf/rsOQfVNSIgeLXyYBz5O+g/69l/cMe7DLexdcN0d8pDC",
    "H3jISyuwxsj092jRJNbKBB8YSlUVjkMyZ6BtsphSRN8D950AQH/QP0yPwwf6CzVAf02PEgT6C80Hoz95TgCgP+gfpsfhA/2FGqC/pkcJAv2F5gPTn1wnANAf9A/T4/CB/kIN0F/TowSB/kLzYehPtRMA6A/6h+lx+EB/oQbor+lRgkB/ofmQ",
    "9KfyCQD0B/3D9Dh8oL9QA/TX9ChBoL/QfHj6U98JAPQH/cP0OHygv1AD9Nf0KEGgv9B8JPpT9wQA+oP+YXocPtBfqAH6a3qUINBfaD4q/YnIgP6VEqC/V4/DB/oLNUB/TY8SBPoLzcdAf6qOggD9A9qX3aB/UCs5SAsH/b1u0F+TBPpLYuK+",
    "ZW8Q6O9xg/5BreQgLRz097pBf00S6K+YPgsI9Pe4Qf+gVnKQFg76e92gvyYJ9Nf1xPLxB/p73KB/UCs5SAsH/b1u0F+TBPoH6JFnAYH+HjfoH9RKDtLCQX+vG/TXJIH+AXqIiP2zgEB/jxv0D2olB2nhoL/XDfprkkD/AD3dRfcsINDf4wb9",
    "g1rJQVo46O91g/6aJNA/QE/fomMWEOjvcYP+Qa3kIC0c9Pe6QX9NEugfoKe8WJ0FBPp73KB/UCs5SAsH/b1u0F+TBPoH6KmVLM0CAv09btA/qJUcpIWD/l436K9JAv0D9LhKrs4CAv09btA/qJUcpIWD/l436K9JAv0D9HhKGtBfSAX9QX9P",
    "DdBf06MEgf5C8zWiPxWjIEB/jxv0D2olB2nhoL/XDfprkkD/AD3ekkxEBvT3uEH/oFZykBYO+nvdoL8mCfQP0KOVjB0+0B/0D2slB2nhoL/XDfprkkD/AD1SyU6h2g/BQH/QP6yVHKSFg/5eN+ivSQL9A/RIJVc3GI8f9BcyQX8lSAsH/b1u",
    "0F+TBPoH6JFKlg4MU/aHqgH9g8R4HKC/lg36K4JAf38O6B9Kf1o9AYD+oH9YKzlICwf9vW7QX5ME+gfokUo6jmZTTgD9hUzQXwnSwkF/rxv01ySB/gF6pJLuo9mA/qA/6O+pAfprepQg0F9ovv70p77LQEF/IRP0V4K0cNDf6wb9NUmgf4Ae",
    "qaTnaGai/llAQZ1AfzXc5QD9tWzQXxEE+vtzQP/B6d81A/pLIaC/pkcLB/29btBfkwT6B+iRSvqP5q7X9UtgZyzor4a7HKC/lg36K4JAf38O6D8K/Zn8N4Uvx4L+arjLAfpr2aC/Igj09+eA/qPQv2PyCQD0DxDjcYD+WjborwgC/f05oP+I",
    "9O8sCScA0D9AjMcB+mvZoL8iCPT354D+46E/+U8AoH+AGI8D9NeyQX9FEOjvzwH9x0Z/8pwAQP8AMR4H6K9lg/6KINDfnwP6j5P+5DoBgP4BYjwO0F/LBv0VQaC/Pwf0HzP9qXYCAP0DxHgcoL+WDforgkB/fw7oP376U/kEAPoHiPE4QH8t",
    "G/RXBIH+/hzQfyL0p74TAOgfIMbjAP21bNBfEQT6+3NA/0nRn7q/BOaAJx30dztAfy0b9FcEgf7+HNB/gvSnyiwg0F8KdzlAfy0b9FcEgf7+HNB/svQnojicYaIm0F8oAPoLOaC/EgP6+6uC/kJ20BEYNgtIdID+YgHQX8gB/ZUY0N9fFfQX",
    "skN6ETHFQYeFVBb0FwqA/kIO6K/EgP7+qqC/kB3Wi4n0WUCiA/QXC4D+Qg7or8SA/v6qoL+QPQD9WZkFJDpAf7EA6C/kgP5KDOjvrwr6C9mD0Z+kWUCiA/QXC4D+Qg7or8SA/v6qoL+QPTD9yTsLSHSA/mIB0F/IAf2VGNDfXxX0F7KHoT+5",
    "ZwGJDtBfLAD6CzmgvxID+vurgv5C9pD0p757Aoc87KoL9C/Hg/5CDuivxID+/qqgv5A9PP1JugoI9F9dA/2FjaC/Igj09+eA/utJfyKKwx521QX6l+NBfyEH9FdiQH9/VdBfyB6V/uT+BAD6r66B/sJG0F8RBPr7c0D/9ac/EddOAKD/6hro",
    "L2wE/RVBoL8/B/TfEPSn6icA0H91DfQXNoL+iiDQ358D+m8U+lPpBAD6r66B/sJG0F8RBPr7c0D/DUR/Wj0BgP6ra6C/sBH0VwSB/v4c0H9j0Z86JwDQf3UN9Bc2gv6KINDfnwP6bzj6E5EB/fvWQH9hI+ivCAL9/Tmg/0akP/X9EtgdBPqX",
    "40F/IQf0V2JAf39V0F/Ingz9mUieBQT6l+NBfyEH9FdiQH9/VdBfyJ4M/bvmnQUE+pfjQX8hB/RXYkB/f1XQX8ieGP27PvcsINC/HA/6CzmgvxID+vurgv5C9sTpT85ZQKB/OR70F3JAfyUG9PdXBf2F7LWgP9U/AYD+5XjQX8gB/ZUY0N9f",
    "FfQXsteI/lSZBQT6l+NBfyEH9FdiQH9/VdBfyF47+lP/JwDQvxwP+gs5oL8SA/r7q4L+Qvaa0p96JwDQvxwP+gs5oL8SA/r7q4L+QvZa05+KEwDoX44H/YUc0F+JAf39VUF/IXsd6E9EBvQvx4P+Qg7or8SA/v6qoL+QvT70J8coCNBf6wX6",
    "h4jp94H+khhXDdBfKgL6y2K8PsfTX78hDOgvhYL+IWL6faC/JMZVA/SXioD+shivz50dl7eC/lIo6B8ipt8H+ktiXDVAf6kI6C+L8fq8695ZQEoz0D9Ej8MH+gs1QH9NjxIE+gvNQX/HehxK/v5E0D9Ej8MH+gs1QH9NjxIE+gvNQX/3umMW",
    "kNIM9A/R4/CB/kIN0F/TowSB/kJz0N+77p4G6i0M+ofocfhAf6EG6K/pUYJAf6E56C+sc8gJAPQfRI/DB/oLNUB/TY8SBPoLzUF/YZ3Jdz8ARyLoH6LH4QP9hRqgv6ZHCQL9heagv7De8cknANB/ED0OH+gv1AD9NT1KEOgvNAf9hfVVn3AC",
    "AP0H0ePwgf5CDdBf06MEgf5Cc9BfWC/5fCcA0H8QPQ4f6C/UAP01PUoQ6C80B/2F9arPeQIA/QfR4/CB/kIN0F/TowSB/kJz0F9Yd9SpnwBA/0H0OHygv1AD9Nf0KEGgv9Ac9BfW3R1MPbBSAPT36nH4QH+hBuiv6VGCQH+hOegvrHs7uGYB",
    "gf4hehw+0F+oAfprepQg0F9oDvoL65KY2p+AQP8QPQ4f6C/UAP01PUoQ6C80B/2FdUVM7HvYoL9Xj8MH+gs1QH9NjxIE+gvNQX9hXRfT9wkA9A/R4/CB/kIN0F/TowSB/kJz0F9YDxLTPQGA/iF6HD7QX6gB+mt6lCDQX2gO+gvroQ/cVAqA",
    "/l49Dh/oL9QA/TU9ShDoLzQH/YX1AR64Af2D9Dh8oL9QA/TX9ChBoL/QHPQX1gd74HF485ob9A9qJQdp4aC/1w36a5JA/wA9Usmppj8T6bOAvG7QP6iVHKSFg/5eN+ivSQL9A/RIJaea/l2LQ5rX3KB/UCs5SAsH/b1u0F+TBPoH6JFKTjv9",
    "u4v+WUBeN+gf1EoO0sJBf68b9Nckgf4BeqSSW4X+7J0F5M0F/YNayUFaOOjvdYP+miTQP0CPVHIL0Z/cs4C8uaB/UCs5SAsH/b1u0F+TBPoH6JFKbi36k35PYNC/uw76e2qA/poeJQj0F5qD/sL6qPSn6iwgby7oH9RKDtLCQX+vG/TXJIH+",
    "AXqkkluR/iR9AgD9u+ugv6cG6K/pUYJAf6E56C+sj4f+tDoLyJsL+ge1koO0cNDf6wb9NUmgf4AeqeTWpT+5PwGA/t110N9TA/TX9ChBoL/QHPQX1sdJfxJvCAP6B7WSg7Rw0N/rBv01SaB/gB6p5FanP1VPAKB/dx3099QA/TU9ShDoLzQH",
    "/YX18dOfVn8HEHb8gf79reQgLRz097pBf00S6B+gRyoJ+ncseBQE6F9uJQdp4aC/1w36a5JA/wA9UknQf9XiwOMP9O9vJQdp4aC/1w36a5JA/wA9UknQv2RGjaiWB/3FIC0c9Pe6QX9NEugfoEcqCfpX3UaJAP3LreQgLRz097pBf00S6B+g",
    "RyoJ+jvcRooA/cut5CAtHPT3ukF/TRLoH6BHKgn6u90G9Af9PTVAf02PEgT6C81Bf2F9jehPfeOgxfKgvxikhYP+Xjfor0kC/QP0SCVBf5+byTcMDvTvbyUHaeGgv9cN+muSQP8APVJJ0F9xO04AoH9/KzlICwf9vW7QX5ME+gfokUqC/oK7",
    "s1I9AYD+/a3kIC0c9Pe6QX9NEugfoEcqCfoL7tUV44kB/ZUgLRz097pBf00S6B+gRyoJ+gvu0opxuUF/JUgLB/29btBfkwT6B+iRSoL+grsaYxzlQX8xSAsH/b1u0F+TBPoH6JFKgv6C2xETV8uD/mKQFu7d39Z//IH+1WjQ35sD+oP+Y6M/",
    "EcWgf38rOUgL7+nlyDARNbPUdrfFbBIT2b4qvWUmsvU6g9Ofub/UAMSx1ubW2spGbVHV0+8G/TVJoH+AHqkk6C+4vb3i1QjQXwzSwjuNImNW0nSxuUJEN2/bbZgtETNdbi1fWbpObKq0d3RRn4txvPb6dkwSxbNREjFHbDKbk/O4k0qC/uUV",
    "0D+sF+iviKktjpH+hTfuLIP+YpAWzkQUs2nbbHH52u07b/jgPe/Ykcz81F0PNEyUW2uYv3Lh+ONnX56Lk6z7Vlt5fQmnifpmrrjCoGNt8SnkKxdPHD53ZCXPrrSWdzdmyZIl63yCPWIkN+ivSQL9A/RIJUF/wa29qOZ/65dBfzlIC2ciio1Z",
    "WFna1Zj9lXve9aHXfO/embmAyhvILjWXv37p1L9+/vFHzrw4E8WJidM8X90M+ou9QP8QMaUI0F8WU1scL/17G3j+//nlAdS4HKB/bMylles/dOg1//Sed73r5juJqKBnZJiIi7/259bmNmdiW0neABab1auBP3vyhf/u0U8tZ+nuxmxu7cBP",
    "BFUOWdBfKAP6B+iRSoL+glulP1PACQD0F8JX6f/e2+79zw9+gInaeR4bs0HIHmjFOSm3lokM8xfPvvzhbz766Lkjs3GcVb8b7hnoX14B/cN6gf6KmNriZOjfOQLdw+C8VUD/ckDM5nJz6QcOvvr33vUTubWpzZPNRn8iYiImipgNc2rtO258",
    "5R++8/3bk8b1rG3c+xL0L6+A/mG9QH9FTG1xUvTvLgonANBfCO80Sm2+K5n53+/7oYjZko1ZPqFuAouZ23memOiht/7NbVGSUT7oIQj6a5JA/wA9UknQX3CH0b+74gMW6C+Ed7yxMVea13/l3h/4vgO3tvN8CuhfWGJMbu0P3vyqf/r677/c",
    "XI5MwI2jQf8QPQT6h+mRSoL+gnsw+pPnBAD6C+Grepez9Pad+37u1W/OrY3NlNC/sMiY3NqfveuBu3buW8nS7iED+pdXQP+wXqC/Iqa2uDb0J9cJAPQXwle9sTFLreUP3vnAnpm5zNqQ6pvImCi3dk9j7m/dds/VzocA0L+8AvqH9QL9FTG1",
    "xTWjP9VOAKC/EF5rzLyzMRtQeVNa8br9gZvu3NGYS23uCer/F/QXyoD+AXqkkqC/4B6S/lQ+AYD+Qnh1fy9n6c3zuz941/1Uvo5+aswwE9HbD9x+8/zOdpYJHAb9NUmgf4AeqSToL7iHpz/1nQBAfyHc42WejWLnpikwJkrznJl/8pVvvJ62",
    "ospJDvQP0UOgf5geqSToL7hHoj91TwCgvxDuLWK7v/idYouYM5vbPHMedaC/Jgn0D9AjlQT9Bfeo9Cci15d7oL8shoiILFFkeFvcCOiyWa34K9DbDty2Z3Z7O88rzx3or0kC/QP0SCVBf8E9BvqT4yog0F8WQ0RElimJzGJz+fNnXiKi3Dsv",
    "YXMbd78GmInizvfAoH+IHgL9w/RIJUF/wT0W+jMRu/+w27cG+rutwdGV5vWvXjxuyfoH5mx6y63NbP7W/be2spRN/3MI+gtlQP8APVJJ0F9wj4X+HeueABj018SUN2bWJvHMNxZOMXEU1HTzGRPl1s5GydsO3NbM2sXDBP01SaB/gB6pJOgv",
    "uMdF/06E+/pF0F/L5szabcnMHx159vC5IxFzOr0fAogoy3NjDHWOLNBfKAP6B+iRSoL+gnvM9CciU39Fg/5a9uo/zPTPn374etqytXvqTocVV3/+9J1vumXb7pUsCzi4QH85B/QH/TcK/an+CQD017JXYzJrdzXm/+zYc7/xl08kxrSzLEDD",
    "prSGiboTgeTTHOgv54D+oP8Goj9x+QQA+mvZ1Zg0z3bP7/jws5//s1PfbkRRPo2fA3JrExN9/4FXNrO2+GoH/eUc0B/031j0p94nAAb99WyHOEvElpt59jceeeizJ/7SMDNRmueWpuRMwESZtTNRfP/egytpy/91N+gv54D+oP+Goz8Rxd4I",
    "dzroX83JyTZMnFv7ow8/9Dduv+fff+9793TvCJ/aXPmTyYTNEvHIo4oK6N+/9+DumW3Fz8Fqjwn0l3NAf9B/I9KfiOKQ1wroL+fk1jKZ7cnsHxz75pcuHPv513zv33vVm2eieHvcCNpnEzYb9sz5rHipv+PG23c35hZaS0n1vjegv5wD+oP+",
    "G5T+1P0EAPoLG4Ne5JYsMe1MZi6sLP2zJ//k1791eD5KPnjn/Q0TuSuXqFxdH8j6kkuLTJRauz1u/MPXft9wlfttOWvHxuC9f18I6B+gRyoJ+gvutaA/E8Wgv5gd/CJnIqLM2oaJ5ma2XWs3r7Sa/9vX/1RKHfS1N+ghWPxr7et27X/PzXdl",
    "1g73gzUmSvN8RzL7U3fc9788/bn9s9u6I/BAfzkH9Af9NzT9qfwdgC8d9BdyqkefJZtaG7Mh5rm57fU8Lt6ll66pHIY4LlXVZzgx0enri08tnHrPzXflw54AeqWzPLe9kXCgv5ID+oP+G5z+TNIJAPTXc7xHnyUismluu8Cv5rEtr8vGRP6b",
    "TrpfcExkKbe2EcVPLpxsZmlioqH/zNQbC7p3dr6d5x35oL83B/QH/Tc4/TvmuT4E9NdzlKNPyAvBQ3n74PQnIiJr7UyUfPHskXaemVHe/nfGgt42EyWptcSgv5AD+oP+G5/+nX9dJwDQX8/ZBPQvzJKdjeJWPuqvlHNrM2vfsu/WZp5qOAD9",
    "5aqgv5AN+osNxkp/8t8PAPQXcjYR/Wk2ik9cX/zIi18nomzY+5dxZyxo/LYbb2umbfHDBOgvVwX9hWzQX2wwbvpT9QQA+us5m4b+PW+e55EJ2Ye69caCCrpAf39V0F/IBv3FBhOgP5VOAKC/nrPp6E+5tTNx8vi5oytZ2zAP/cPkzljQO950",
    "y7ZdK1nq2zmgv78q6C9kg/5ig8nQn0o3hBHV9FcD/UPE9PvWi/5EbK1tRPHh88ciNqN8D1xY31hQhy7Q318V9BeyQX+xwcToT50TAOiv52xK+hf/xGyaWfrYuSNENMq40u5Y0NtrY0FBf7kq6C9kg/5ig0nSnzo3hBEj+quB/iFi+n3rTn9L",
    "lBhzaeXa4+eO0gj3r+fOWNCoOxbU9G0B/YWqoL+QDfqLDSZMf+r+CQj0F3I2Mf0Ls0RsosgxyWcw644FPbR7Zls7z3r7BfT3VwX9hWzQX2wwafozEZMB/cWcTU9/IsryfFsy85GXvn61veIa6BZqnbGgB27f3ZhNbQ76a1VBfyEb9BcbTJr+",
    "XRNnAXWrgP4hYvp9G4f+HS9TmudzUaIoCbDlrBWbyAZhEvR3eUF/0F9usAb07z5w9VYhoH+QmH7fRqM/McVsFlvLj549QiN8D8zdsaA/fcd919rNyNSvIQ4QU9oO+ktqAkSA/oIP9NcLyCcA0D9ITL9vA9LfEjVMdLm59LWFU0SUjXa3SibK",
    "bP9YUNA/IA/0D9YD+ofq8a4NgEHpV52gf4iYft8GpH/xv9za2bjx5MKpZpZGI/wcrPglwVv3dceCMugfkAf6B+sB/UP1eNcGw6DvBAD6B4np921M+heWWzsTJY+eG9tY0FkTZ9Y5WQj0d3lBf9BfbrAe9CfPCQD0DxLT79uw9O89pLGOBc3f",
    "sv/WFcdYUNDf5QX9QX+5wTrRn1wnANA/SEy/bzPQn2aj+Pj1y2MbC7r/tpXqWFDQ3+UF/UF/ucH60Z9qJwDQP0hMv2/j079neZ73/YJ3JMtsZSwo6O/ygv6gv9xgXelPfScABv0DxfT7NhP9i7Gg58czFvSn7rzv1vneWFDQ3+UF/UF/ucF6",
    "0596JwAOOlxB/5JvE9GfOreHjJ+4MPaxoKC/ywv6g/5ygw1Af6LOKIiBX3seH+gv1FhP+hcWs2lm7cfOHaVxjAV9+4HbVjLt9pCgv6YmQAToL/hAf7mA0slwbxeB/oG9Nif9i7GgCytLj587RqONBc2tnTHRW/fVvweuqwL9JTUBIkB/wQf6",
    "ywXUTkFfCYL+Jd9mpH9hloh5DGNBCyu+B/aWAv01NQEiQH/BB/rLBXT6c+d+AMGvPY8P9BdqbBT6E1GW0/bGzEdffvJquznKWNDie+AP3nnfobkdLeftIUF/TU2ACNBf8IH+coEg+pM6CyjAB/oLNTYQ/YmY2DJTmtuxjAWdjeK5KHH8oAD0",
    "19QEiAD9BR/oLxcIpT+xOAsowAf6CzU2GP2JiChmc7m1/MXRbg/JRGmez0fxB+9441XHWFDQX1ITIAL0F3ygv1xgAPqTMAsowAf6CzU2Hv258z3w5ebSkwsnaQxjQTnL62NBQX9JTYAI0F/wgf5ygcHoT54bwoD+Jd900L+wbHUsaJYYY8Ne",
    "LnXrjAU9cNuembm0GAva12Y0+jMRE9n+9Vp8NcZdh6sxyot8wCNwGPqHPKVKf/UIDHnhDfDAHRsHRT/Jj961peawoL9SYGD6k+sEAPqXfNNEf+r8HKwzFnQmika8PeTbD9y2M5m90FpKTFHKapq6RPbSu4p+V6CKfiJiYluJcr3IA+q4YjrC",
    "uPeIh6xD1UNBfaxKLyZmUj/ZlYt4H6Lt7X//sRjywKn3XAxbhy2R6b7t6Ktb6QP6S3HOwMoJAPQv+aaM/oWNaywoES2n7e1JI2ObUGSD6F/61xtQWQ974ZViPMdBGXtqVa+3Q8dwPf5AaaeEHN2VzeP7y0/AszTAcxES6mrRW+c0z5bz4sfn",
    "oH8laEj6U98JIORhE+gv1tgU9C/Ggi5+5KWn/snr3prleWyGGQ9XFN6RzPzFD/69sfyqwNlijJUHAxBMt5DnJzBGsdTmEfOvvfjUv/rO1w405tLKjShAf62RECjeFB70D9FDm4b+PctzG3GkFdGNibbHjdHrwGCytfL8D09/e0dcuw0R6K81",
    "kgNjvPev+6ac/tbOxMnhC0d/PvvuUb4HLmxCb/9hsMKK4/NKu7mUpZHjpQn6S3FqoOcTAOgfooc2H/2JyFqai5LHzx0d8XvgsjoYbCKW2Txm8+kz3zm5fO3AzPzq339Af61RQKBzFhDoH6KHNiX9qXNppJ2N4uY4vgeGwSZnlsgQr2TZwxeO",
    "z5ho9bou0F9rFEJ/cvwQDPQP0UOblf7U/R746LXFT7z8NI1we0gYbA3MMEfMX710Zi6KOiNsQX+tUSD9qXoCAP1D9NAmpn8nxJJleyVdwV/wYRvZCuL/xaXTy3lqij9XgP5ao3D6U+kEAPqH6KHNT3+izOY7G7Mff/npq+lIY0FhsImaJWuJ",
    "Hr5w7GJzJTbGgv5ao4HoT6snANA/RA9NA/0LBxOleTaWsaAw2CTMEsVslrP0M6e/s7cxk9nAC9ZA/2AxnRMA6B+ih6aH/kQUs7nUXhn99pAw2ERtKUuvq3ceXTXQP1gMEXVuCFMLAv09NaaE/r2xoIfPHaURbg8Jg03Oit98ffr0t0+uXGuY",
    "OOAYBf2DxXTNMQsI9PfUmBL6F2aJ2ERR/6V1MNhGMkOc5vkjF080TBxwlIL+wWL6fKZvDfQXakwV/Ykoy+2OZPahl76+lKX4Hhi20cwSGebFtPXEwqltcax9SAX9g8WUrXQZKOjvqTFt9C/MEC1n7ZUs1TrCYGttxd9/PnXyhYutlZjl36uD",
    "/sFiam6D9/5ajamkP1uiRhSfXL760ItfJ/wcDLbxLLN2MW3l1oZQo38R9He3d7lNUDfQX2qw+ejf+yfP88g5DgQGWz8rLgAlot8//Vc7k6Q6AXTVQP9gMW43G70b6C812Kz0J6Lc2tk4OXzhWDPPDDO+BoBtECu+8n304snTK9cT799/QP9g",
    "MW43E5EB/T01ppz+RGStnY2Sx84dbeeZCb3OGgabuGXWEtHXF89dajVj9ydU0D9YjNvdWRE//oP+UoPNTf/CMBYUtgEtYk7z/BtXzm+L48xx/Q/oHyzG7e7ggqUTAOgvNZgO+tNsFB9dwlhQ2AayYgT0Ytr64sUT81H9FwCgf7AYt7u04jkB",
    "gP5Sg2mgf88sYSwobANZ7wLQBccFoKB/sBi3u1rGeUMY0F9oMFX0744FfRZjQWEbxzwXgIL+wWLcbkeZ+g1hQH+hwVTRvxvBaZ5jLChsI5j/AlDQP1iM2+0uU7khDOgvNJg6+jMRcczmUnv5cYwFhW0A81wACvoHi3G7vWV69wNg0F9sMJ30",
    "744FXT584RhhLChsvc11ASjoHyzG7ZbKDPQrUNB/qujfWzPGGDYYCwpbd6tdAAr6B4txu5UyBu/9tQbTTH8myvJ8RzLzsZe+gbGgsPW18gWgSelQBP1lMW63XibwEwDoP530LwxjQWEbwfouAG2WLgAF/WUxbndImaBBYKD/NNN/dSzoS98g",
    "/BwMtq7muAAU9JfFuN1B9KeATwCg/zTTv7ea5XmEcUCw9bO+C0C/vXoBKOgvi3G7Q+lP2gkA9J9++hNRbu1cnBy+cBxjQWHrZdULQBn018S43QPQn8QTAOi/JehP3bGgj587hrGgsPWy0gWgZpVLoL+7vds9GP3JfwIA/bcK/YstxWA4jAWF",
    "rZetXgCarE4ABf3d7d3ugelPnhMA6L+l6E+WaNbER5cWP3HkGcL3wLA1t+IC0Mtp84sLJ3sTQEF/d3u3exj6k+sEAPpvLfr39FiyV9oYCwpbByu+8v30mRcvtlaKCRCgv7u92z0k/al2AgD9tyT9u2NBP3EEY0Fha23F2/+VLHvkwvGEjaX6",
    "XeBBf8E9PP2JKHaXBP1D9FDliNis9O/pwlhQ2LqYYY6Yv3L57HwU1SYSgv6CeyT6k/M7ANA/SA9VjojNTX8iKsaCPoaxoLC1tWIE4V9cPr2SpVH1p6mgv+Aelf5EZIi4vwLoH6SHKkfEpqd/MRb0EsaCwtbcLFlL9MiF4xdbKzH3//kR9Bfc",
    "Y6A/VT4BgP5BeqhyRGx6+hdmiYwxEeMLANjaWfED4OUs/cyZF/c2Ztx3gOk30D+wX9iIT9MrBPoH6aHKETEl9KfuWNCHXn4a3wPD1tiWs/R6lva91kF/wT02+lPfDWEGUSPKAP2r0ZuB/l03p7nF98CwNbPuBaDfObl8rWGKCaCgv+AeJ/2J",
    "yOC9f6geqhwR00Z/Io7ZXG4vP4rvgWFrYr0LQB++cGIG9NfdY6Y/ERm89w/SQ5UjYvro3/keeKG5/OTCaerOZoHBJmrFBaBfvXxmLoq9lx6A/oH9Br21lzoKwr8R9FcEbS76F9sya+fixlOXTjfzLMJYUNiErXcB6HKWGt+9SUD/wH5D3NiR",
    "xVEQ/nTQXxG0GelPRNbauSh+7NxRjAWFrYF1LwA9cbHVjJ2Xn4H+gf0Gf+9fWNjPLkQZoH81enPSv7tkZ6O4hbGgsAlb+QLQ2b4LQLsG+gf2G4L+3TXjjPCng/6KoM1LfypuD2niY8tXHnr5aepeoQGDTc66F4DWDPQP7DcC/anvBAD6e91b",
    "hP7FCjOlFreHhE3cehNA+y4A7RroH9hvNPpT9wQA+nvdW4r+RJSTnY+SwxeOr2Qpbg8Jm5D1XQB6fMZExQ0AOgb6B/Ybmf7UnQWkpoP+iqDpoD9xcXvI6IkLJ4wxvmuEYbDRrXsB6NnSBaCgf2C/cdCflJvCg/5bjP6FRRytZNnh88eoe6tu",
    "GGy81r0A9Mxylq5ebwb6B/YbD/2ZyHftrV8G6F+Nni76W6KEzYXm0uELxwljQWGTMccEUNA/sN+Y3vsXJv/4AvRXBE0Z/YsVSxQZgx+CwSZk1QtAKQf9Q/uNjf4dr+sEAPpvYfoTUWbzHUmjMxYU06FhkzHPBaCgv95K1lNaEulPjhMA6L+1",
    "6d9bwu0hYROy1QtAV641osh3AVC/gf6ToD9VTwCgP+hPREQxm8vtZmcsKL4Hho3VDHGa549cPNEoXQAK+uutZD2lpQD6U+l+AKA/6E9E3e+BLzaXnrqEsaCwMZslMsyLaevwpVPb4t4FoKC/3krWU1oKoz+ps4BA/2r0tNO/sMzaeYwFhU3A",
    "ir///O6pv1por8Qc2b73nnUD/SdKf+rcDwDv/UH/slmys1H06Llj7TzDz8Fg47XM2sW0lVsrH1ig/6TpT8IsINC/Gr1l6F+YJZqNE4wFhY3RigtAiej3T397Z9wQ/roI+q8B/Yk9s4BA/2r0FqR/lBxbuvLQkWcIY0FhY7LiK99HL5483VxK",
    "OPbhH/RfG/qTcxYQ6F+N3mL074WkNo9CImGwMCve8n/jyvlL7Was34sc9A/qNTT9qf47ANC/Gr1F6c+5tfMxxoLCxmkRc5rn37hyYVuUOP/+A/qvIf2ZKrOAQP9q9FalPxFZa2dN9MRFjAWFjceKEdCLaeuLCyfnTVz/fQnov5bv/QszHn+f",
    "D/T3x0wr/QuL2KzkKcaCwsZipQtATXXECOi/tvTvLBl/BuivxEw3/btjQZefuHCCMBYUNg7zXQAK+q8L/ak4AYD+1egtT/+exWzwBQBsdOu7APQ7O+NG/3VloP960Z+IDOhfjQb9uzmdsaBHnr6GsaCw0azvAtDrCUeuAUCgf1CvMdKfXOOg",
    "QX8lZovQv7eQ5hZjQWEjmvMCUNB/HenPROyeBQT6+2O2FP1pdSwovgeGjWS9C0C3R0lmLYP+5HjpyUXH+96/sP4TAOivxGw1+luihKOLraUnMRYUNoL1XwA6W70AFPQP6jVe+vfWy7OAQH9/zFajf2GZtdvixlOXzrQwFhQ2rPUuAL3UXmmY",
    "8ptO0D+g14ToT9Q/Cwj098dsTfoTsSU7a+JHz2MsKGwky6y9Ur0AFPQP6jU5+tPqLCDQ3x+zZelf/GPJzsYxxoLChjPPBaCgf1CvidKfOp8AQH9/zJanP81G8fHlKx/FWFDYUNa9APTUmeb1hE3nDjCgf0CvCdOfiVj9WA/6C52nnP69tTTP",
    "o6BjFwarWvcC0HOXWs2Yo4L/moH+E3/vX1j9dwBaFugvi3HV2NT0z/NiLOgJjAWFDWGdC0Cvnt8WJVnQlcSg/xrQn4szsXACAP2FzluF/lR8B2CiJy6eiDEWFDagFReAXm43H714ei5OAn5KAvqvCf275jsBgP5C5y1E/8IiNs08fez8ccLP",
    "wWCDWPGl0WfOvbzQXklqE0BrBvqvFf27G5wnANBf6Lzl6F+MBT3fXD58EWNBYQNY8fZ/JcseuXgiMUZ76wD6rzX9yTsLqOYD/SUxrhrTQf/CLHHM0Rh/CIazyBYxwxwxf/Xy2TkTi0866L8O9Cf3LKBaFugviXHVmCb60+pY0GfGNRbU4Jqi",
    "LWAF8f/i8pmVPBWfcdB/fehPjllAtSzQXxLjqjFl9O89tjTPxzIW9Era/MblsxZfJ0y7WbKW6JGLJy62VvzvG0D/daM/VWcB1bJAf0mMq8ZU0p+6Y0HH8j3wfJS8Ydd+rh9fsCmy4gfAy1n6/559aU8y6/kJIei/nvSn0iygWhboL4lx1ZhW",
    "+hffA19sjeF74NzamM1XFk5faC0VlWFTbMtZej1LQ8gK+gfpqWVrOQoGjS8L9JfEuGpMK/0LK97Qxczj+rvNtijxdoZtfive8n/67EunVq41TFQ7aED/9ac/uS8DBf1lMa4a001/IspsvjNpfPzos8tZOsr3wMWXgQ/suem5KxcskcXlQNNo",
    "/ReANkxUe9MA+m8E+jMRx3Un6C+JcdWYevoXZoiWsvZKls6P8FWwJWKiE8tXn1k8d/+em1o2i5R5JLDNZ8WzzERfXaxfAAr6bwT6d6x8AgD9ZTGuGluE/kTUiOJTK9c+duTZf/TqN2c2L2b8DmpMZK195bZd55r7mXjG1N6CwKbFvn713FKW",
    "xmz6vusB/TcI/Tub4/5V0F8S46qxRehfPGImTnMbDcX9fsvIxmS+vHDy909869Dsjtzx9wGrvuKsVV93ep2w7AHq+ENdW4YROGBON7yWNtrO6a/Dlmz1nWNurWH+wsUTK1m6M25ktte0rM2xBvor2VrOAPSn3gmgFg/66zW2FP2JKLd2Pk4O",
    "XzzxoTvvi40Zmh/FKeQnb73nVf/ff7jUXu58oxDyIEqbR50p3+/V9ofciVf/5qEchiGvs5AjdBDoSC9B/0tPhI7tD7Fcjl+1bVGyI250byUN+m84+hNRPCIExWTQPyCmsrJR6U/d20M+fuF4O89c13UMZg1jdiSNRhTFjgkT2nM54AtPLOmp",
    "NegTMU3012LKIV49Odncut4ngP4hemrZWs7A9CeiOPSwKG0H/TU9StDmo3/xjyU7G8XNPNumi5MsJ5uY6Hv3HvzjMy/uSBq1LwmVk0vYL8jKR6C7JBPZgCc+YIgxW7LySzlkErKtrNe2D1PHUcqnp+SW9poaI6lzrIH+SraWMwz9qXY/ANBf",
    "r7GF6U+zJj62dOWTR79JI9wekolyaxsmessNh5aydvkeA/oDH/jtv3gEarskrJdyGOrPTNj6kA/cRX8lNfRlHvB0BayB/kq2ljMk/bnvKqAQ4khhoP90079nluyVtDWWq/cza+PSjHjQX1gH/aU40D9QT89RuIKv6AD9Qf/Oz8FmPnHsuRHH",
    "gna+B77tDQdnt7fyNOwZB/01MbVF0N/d3u3ecvSn7iiIASAolgf9A2IqK5uH/j1vmmdjGQs6G8VzUZL7e5X6gv6ymNoi6O9u73ZvRfpT0CcA0B/077NiLOjjo40FZaLU5nNR/IFb33C13VZ/WwD6K2Jqi6C/u73bvUXpT6T+qAf0B/37rG8s",
    "6Eka+cZeTJxZm9pcfvCgvyKmtgj6u9u73VuX/qR8AgD9Qf+aWaLu7SFHon8xFe6tNxy6oTHX9p8DQH9FTG0R9He3d7u3NP1JOgGA/qC/yzJrdySNjx375ohjQYsD8m37XrE7mUk9V5SC/oqY2iLo727vdm91+pP3BAD6g/4eNURkmJaz9kqW",
    "BsQrtpy1y1eC9nUC/WUxtUXQ393e7Qb9iXz3AwD9QX9fuGVqmPjUyrWPjfxzsNTm2+OZ99/y+ivtZuV7YNBfEVNbnBr6c99/9TjQP1BPzyHTwXE/ANAf9JeLMFGa51HQK0QvujNuNEzUGy4dhv6SHuEIDNgfk6G/dgR6tg/yREg7YHj6l0MG",
    "PBt51waAYDPPeq6IOWGTdWcKgf6BenoOlQ7V+wGA/qC/VISJiHIqxoKe/NAdYxgL+uO33v2/fuvxo8uLCZv6MSuJca31e7X9wUSsjbLhjUt/pt70ofLD8B8p2jPOg71AlQce9Brve+DFfcQOzW4zxMVBtZi2zreub4uS7VHDMGVWGrcE+lcc",
    "Ia+TuBwA+mt6lKDppz8RWTuesaBFvV3JzD+/+23LWRpxCJHJ8cAdGewdnOZ/7Xl6WWKqDyyVirgPQnHKGnPYRVXdVO/BKELHVpf8KgPPxNbnCHm19B2ElogsUYOjHz/4qsSY4o4CX1s896XLZ1+4dvmz548S0e5kpu39kyPoX3KE0IH6bggT",
    "SDXQPyCmsjJd9C/Mkp0bx1hQIorZ/IM77x+5DGwK7Z17D71z7yEi+sLCyd889twfnz96Y2OeiVw3EXIZ6K/lx2oD0B/0r9GfZk18fOnKbx977u/f9cDQt4fsme8yUNgWtP7LAay1OdmIzTv3Hvr+vQf/zZFn/t3Rb7Zs1uCo7xwA+pcc4fQn",
    "ohjv/bVQ0N+9LSdaHNNY0BHPH7BpNWYupoVn1jLTf3/7d71xx76ffObhjK2p/C2smulYAf3rJr3wQH/Q3ycis3ZnMvPJY8+POBYUBguxiNkQt2z+4A2HPnbvu6+nbe+NKAn018T0trP/nRfoD/rLInh8Y0FhsBBrsElt/uANh9574x1XszTS",
    "XyWgv1LEfQIA/UF/UQRTbyzohZHGgsJgA1nEJif763e/9abGXLM+Qgr0D8gnWn3gjhMA6A/6q/Qf71hQGCzQmCi3dtbEP/OK117P2qb/bxigf0A+UemBV08AoD/or9K/MEsUsxl9LCgMNpBFbJjog694zU2N+XaeuQ5w0F+oUYopD2DRFhU1",
    "ZTfor0naxPQnoszmO5LGx489N+JYUBhsCGtwNBdFOREx6K+JWQ2pxqyeAEB/0D+c/oWNcSwoDBZo3L2d3N+++a6rWas8RhD0F2q4XsK1bNA/IKaysiXpP66xoDDYEMZEM1FUm0TR9487DfQvmSlng/4BMZWVLUn/3hM4rrGgMNiglub97zlA",
    "f6GGN8b0vchB/4CYysoWpj8R5dbOx8kTC6daeWbYPzANBpuAzUdJ9wIE0F+oIcX4bggTpqbsBv01SVNFfyKyZGdN8tiFE8tZaoKawmCjWjE1eiXPnrh8Zs7EeXX+qMtAf1d1JjJ4768Fgf5Cc84p35k05qPanYVgsImZYWamr1w+N2vi4kMA",
    "6O+qoceUPwGA/mIv0L+ybokSjs41l568fNZ2btsEg03Wcmst2aevXFzOs+KHYKC/q0YI13pXULFQE/Qvr4D+fesR81LW/vALX2bCL8Jga2FMxMS/duTZa1kay4c86C81YJKngUrNQP8QPTTl9CeizNo9yezD54987tyRmE2GDwGwSVpmLTN/",
    "7uLJzy+c2hM3pOMN9JcadP41eO8vxVRWQH/XurV2Lor/2y9/5ssLpyJm/037YLCRLCcbMTfz7Beff7xhjPSJE/SXGqzGCJ8AQP/yCujviSm+CWjn2b/4yy8ttpsJm9Tm+CAAG69l1hrizNqff/6xq1lrxvinj4D+UgPud/lOAKB/eQX0F3ul",
    "Nt+VzDyxcPKND3/k4XNHYzZMlNq8OBPgZAAb2mznW1+KmK+krZ997ot/ePblbVHs/eMP6C814IqL9/zu/6GrcdQA/YUyW4v+PYuNuZ625+LkH9/1wM/cfu+eZLa3CXf9hQ1h/fcK/bOLJ37pW4cvt1vbY9C/XmMY+pPrBAD6l1dA/4BeTJ0H",
    "bpgzm19qNe/ctvv9t969PW68/5a7Z6N4G24cBhvKLqfNZ68u/Max57546XTCPGsi0L+WMiT9qXYCAP3LK6B/WC/m0j6L2Kzk6WK7aYgPzm2fi+KfuOX1iYkCNLvE2N4jt2EPXAh1bRmg8LA53fBa2jC93Q3Ykq3CY5B8j0BXUGixEXQUYp66",
    "cv5Ll8+2rb2WtnclDbL+i35Af6mBm/7UdwLQHzbor0kC/UtpxZzeZp5Zslfa7dVrNtTH55Ugi+lxh7XD0PHCk2M824d8IkLad9widGx/iJVukx7YOeg1HvzAtaOVvZu7vhkTzZnYMMfMuOLTVWMk+hOR9gt+0D9ED4H+VbPdv/vHbIj4wEz3",
    "T0B+HATsj7DHPjX012LKIYNB0L82DATroQFHq34E5kS5tUwE+rtqjEp/IopDHjbor0kC/b1miYhsWryA2XdJEBPZgCdevZ6o83tk8ZgOKFKOcewYO0wdRymfnpJb2mtqjLdXbW3IOq4AJvnpDm+khoD+QgOF/iT9DgD0D9FDoH+YHqlkyKsy",
    "rJdyGA7zwF3rQz5wF/2VVGWv9RYDnq6AtZCXlI6CgMABHrhYBvQXGgS99DwnANA/RA+B/mF6pJKgv+AG/fVWsp7SEuhfi5XuBwD6a5JA/wA9UknQX3CD/norWU9pCfR3xdZOAKB/iB4C/cP0SCVBf8EN+uutZD2lJdDf08t9PwDQX5ME+gfo",
    "kUqC/oIb9NdbyXpKS6C/v5ep+0F/TRLoH6BHKgn6C27QX28l6yktgf5iL1Pxg/6aJNA/QI9UEvQX3KC/3krWU1oC/bVeca0G6C+UAf0D9Eglx0J/7lXphdYuKQf95bUh6V8pxqTfkDfADfoLNSZIfyKKyw8E9BfKgP4BeqSSI9Gfi1uBExNx",
    "02ZkSz8ci9gkxljb+cmo4ydGoP+w9GciZjbERNTMs567+LVXZDhhY4kym1N1z4P+JcdGoz/1jYII3sWgvzcH9J8I/SPmzNrM2mtZupKlxvArZneYVWGWiBfbK+eXl2JjdsQzTDxjosxa2/s9qiDYuw76r+755SxdydOI+ODstuImglzsd6bF",
    "tHW+dT1msyNOmHjGmMxa336vuUF/ocaE6c9ERMpNlavhoL83B/QfM/2Z2DCnNrvUbu2IkoaJ37X/tjftPpAY84FX3N0wphiFlhMZoq9dPvvEwqmYo0+ceH45S0+vXN8WJQ1jDHNW/TwA+ssFmIkMc2rt5XZze9xomOidNxy8b+f+hM37D746",
    "MZ0vDnNrDfNTixeeuHw6MdEnT/3VSp6dWVmaj+MGR8Y5vg30D8gnmjz9e5v3/t6/0NWA/koO6D9m+hvmVp5dT9MbGrP3777xl+580727DuxJZlRB17N2M8s+euy5jxz75vn28nKW7kpmrKXuLFLQXyjA1N3zS1m6N5l90859f/+2e+7dccPu",
    "oD2fNvPsYydfeOjkX11oLy9n2a6kYfsHOIP+AflEa0L/7kMJOQGA/nIO6D9O+jMRE13L2jfPbv/Z2+75wC1375+Z720tJoxGtREmubU5We67h9S1tPW1y2f/7cvf+MKF4zGb2SjK1G+KtzT9O52uZ+nNM/N/9xWve//BV+9rVO/pVt/z1tqc",
    "LPXv+az95OL53+zewqX4cxzor4hZDVk7+hOxegIA/eUc0H+c9I/ZtPPsetb+sYOv+vV73rU7mSUiS2St5TBZBeRzm/dQ9afnjvziM49cajd3xo3+u9WD/v0bY47aNr+etX/0wCv/r9e9ZXc8Q0PueRt1w//s4vFfev6Jy2lzR5z07XnQX6ix",
    "pvQnUj4BgP5yDug/Zvpfaq/MmOgTD/zIDx24nYhSm0edK38Gtn54LbZb/+DZRz5x4luHZrczcV4fPb3l6X+53Zwx0UfvffA9+26hzp43w+z3yp5PW//4Lw//9unvHJyZZ+LejaFBf1eNtaY/SeOgQX8lB/QfJ/0TNhday+/ad+sffs+P/dCB",
    "23NrLVHMZuibHHLnslHKrN2VND5y3w99+O7vZ6aWzWKuP3dbl/4JRxfbK++84eDv3feD79l3S9+eH9JKez5u/KfXv+P/fNX3MHHL5oa1fQ36Sw3GTH8i7ycA0F/OAf3HTP+zzevvO/jqTz7wI0SU9f0ZYSxmiSxZQ/zw+WM//uRnIzYJm3z1",
    "ItEtTf+zreX33vjKj977bp7knv/8wqkPPPNIxLy65x2SQH+hwfjpT55PAKC/nAP6j5P+MZsLreX3HXz1x+//4ZxsOm4GFf0McSvP3r3/1k898COZzTOyzFud/jFHF9or773xlR+590FLduz0p96et/m79h78xL0P5tZmvlu/gf5Sg4nQn1wn",
    "ANBfzgH9x0z/S+2VB/ff9vH7f7hLpTEzqGcNE6U2f9e+W377/h+5lrYMmy1O/8tp88G9hz5y74OFe+z071mDTWrzd+49+NC977qetk29EegvNZgU/al2AgD95RzQf5z0Z6LU5omJ/ufXfI9htpZM0M4Z3mI2qc3fvf+W9x181cXWSuy7I15J",
    "Y3Vx89OfmTi1ecLmn935JkNrt+cf3Hvox2585cV2s7TnQX+pwQTpT+UTAOgv54D+46R/sX41bf3ed/+1N++5eRJ/f3BaxCa1+X/8rve8e9+tC+0Vsel00r9odi1tf/K73vPArgNrueczm//m3W97cO+hS+1mpynoLzWYLP2p7wQA+ss5oP+Y",
    "6R8xX81af/Pga969/7bics8AMWMwJmLimPl/etWbd8SNzHr+JD2d9CciioivZu333XTHgzccWuM9T8Qxm//xjjduj5PM2kGPQNBfF1Peoj4e04ll0F/IAf3HTH8maubZTTPb/913PZiTrf++dKIWMac2/+49N/4Pd95/sbXi6j6t9Gcmatr8",
    "psbcr9/9tvXa8w/s3P9Pbr93IW0FdAf9J0h/IhrgezDQ318V9BeyHdsNm+tp++duv3c2inPve/AJWsQmt/aDt9z9qu27m3nqfY6ni/5EZNgsZe2fveV1s2Y99/xPHHz1nfM7m3kWhALQP0RMeUvI4yEqvvsJeNigv78q6C9ku4+V1GY3NOZ+",
    "+tY3MPEavwntacjJ7k5m3nfTXZfb/W9Fp5n+TJTafG8y+5OveC27BvusgXX2fNx47/7bF6UPAaD/pOnPRGEfwUB/f1XQX8h2bzfMV9PW/Xtu3B431uVNaGHF6/ed+26ZMVFua7NCp47+RGSYr6WtN+3ctz1K1n3Pv2PvzX17vhbSvwT6B/Ya",
    "gP6dePkEAPrLVUF/Idu7PbN2W9T4lVe9OTHG85PQtbCIOSf7jhsO/ehNd1zNWqb/tTCN9GeizNK2KPnlO95Y3MNrvazY82/fc/Nf33/r1axduwIV9F8D+ncegzILCPT3VwX9hWypV27zuSi5b9cBInL8JmgNrbh31T07919L09WLYaaR/oXl",
    "Np8z8Xft3EcbY8+/Yfve61lavgwJ9F87+pP/BAD6y1VBfyFbfCKZl7P8+/YezLtz5NfRImYmetOuA/sac22bd4dDEE0j/Zl4Jc++Z/cBa2mD7Pn7dt6wL5lp27z+oEB/XUx5yxD0J2EWEOjvrwr6C9lKL0NmKU/fcsPN63X9T78VL4W37z20",
    "O2kU9zTv+muBnnw9ZmPQn4gM81Le/r49N82aaIPs+bfuvmlX3MhqX8CA/rqY8pbh6E++WUCgv78q6C9kB1ElNsZxt9j1s+W8HRtjvft9GuhfWDGPQRWxZracZ3Hn2wjQfx3oT85ZQKC/vyroL2SH4I2bNn3F7PYPvOJuWqfLEMt6KLX59rjx",
    "/kOvvdJuuW6BMiX0Z6Jmnh2c2fYTB19DG2fPR8nfufmuq2m7pwf018WUt4xCf6rPAgL9/VVBfyF7gEMwYp6NooD4NTImmjGRdb7ufQlqzEaif88M8YzZYHueo9JNOkH/wF7joD9VZgGB/v6qoL+QPcAhyESWyHP197qZdQypnzb6FwHr/vVv",
    "xXLu6AH9dTHlLaPTn4jiIiJg/4H+Li/oPyD9N4lNJ/034v4vvgEYFoLOGNC/FC1GuWYBgf6BXtB/KPpvwE8AZT1TS/+NuOeLW7O5DfR3bxkX/YkoDth/oL/LC/oPS/+YeT5OAnLXzuajhqXaNIh+mwr6R4bno1iVtZY2H8W+GwR7c0D/8dCf",
    "qXoVEOgf6AX9h6e/WWitHL54kojsev892nbvFXz40sm5KM59cjY//YkoNnyp3Xzi0hnaSHv+S5fPzjkmAoH+7i3jo3+nkGP+SZCa1e2gv6QmQMRWoX9hCZuLrZUnFk7RxvhzhGFu5/kTl07PmcSNxamgv2VK2Cy0V750+SxtnD1v8y8tnps1",
    "UXnPg/7uLWOlf0d09wQA+gd6Qf8R6E/dDwHRug4jq1gzz2eN5w8RU0H/InAD7vmWzWdNVNYD+ru3TIL+1DkBgP6BXtB/NPoTUWbtzqTxiRPfWs7SeL1hVIx/+NSpF44tXZupkmiq6E9Emc13xI3fOf1XG2fP/+6Zl46vXO/b86C/e8uE6E+d",
    "G8KEq1ndDvpLagJEbEX6F2aIlrO0lWcB1dbCrqYtxx9/pov+hRmi5Sxr2Y2550F/95bJ0Z98s4DkLqC/rCZAxJalP1uixMSnV67/1tFvZtZm6zeapviTyMXWyidPvrA7mSkpmUb6W6LERGda1z964oUNsefbK58681J3GBzo794yQfozUe2G",
    "MKC/ywv6j4n+xT+5zbdF8ceOP5dbu45/i8hsbon+6MyL37m+WPr7zzTSv7Dc5vMm+cSpb+e0/nv+M+eOvrh8Zcb37UthoP/E3vsXVp0FJHcB/WU1ASK2Ov2JyBI1THS6ufTU4llLdr2uSGFiJnr04snSVSjTS3/q7Pn4THPpqSvn1/FHYcWe",
    "f+zymdr1P9W4+pJ7vecD/T0xvj3ouhe2VxPoL6kJEAH6d8wYXsnTX33xa7xO8wkyayPmL18681/OvrQz6Y6kn2r6F9sM00qe/ZuXn+Wwp3bsVuz5r1w599kLx3dEDe9gcNB/8vSn7gkA9Hd5Qf/J0J+IMmt3JzOPnD/+5+ePMvMa3x7AElmy",
    "S1n64RefNG5uTif9iSizdlfc+PzCqc9dPLGOe/5XjzzLwrEM+q8J/ck9C8iRAPpLagJEgP5Vn7U2MeZDT3+umWUR81pyKLN5zOY/Hv3mfz378u5kNrN2i9C/MEs2MeYXn3u8ma/Pnv+/T77wJxeO7449b/9B/7WiP4k3he8lgP6SmgARoL/D",
    "Z4lmTLzYbv/cM59bytLii8E1sOJPEA9fOP5rL339ppltbZttKfpTZ8+bK1nrF55/dO33/OcXTv3bY8/d2JhvOy9DAv3Xjv5MJN8YCPTX1ASIAP29vszanXHy8ePP/4cjz8Rs2pP/ZUBONmJuZvmHnnl4JU/77wLv0OfesLnpX1hm7Y44+eTp",
    "7/ynE9+K2bQn/8uAzp7P81/41hPLecbK1A3QX+w5Bvp3zH8CAP01NQEiQH/Bx0SU2vwVs9v/9YtPfv7C8YaJJnrH2pwsE+XWfujZh6+02/NRnIeNoJky+hfu1OaHZrb9+tFnv7BwqsFrtOd/4VuHr2St+ShyNAP915T+HZfnBAD6a2oCRID+",
    "gq+zbomYuG3zv/21P37kwvGYJ3W/+MxaQ5xb+qlv/PkfnPrOtjjOtjD9qbPnqW3t+5955AsLp9Zgz//M84/90bkj26LY0Qj0Xw/6k/sEAPpragJEgP6Cr7Sek501UcTmx5/87J+eOxox52THC6PU5hHzlbT1M0//+R+c/s6Ns/NbnP6F5UQN",
    "Y2LmDzz7yJ9fPDGZPW+LPf9zzz/26XNHbmzMgf6VLetIfyLiG/7zv6xtBf0lNQEiQH/B5143zFlur2ftv37zHQ+98b9hprbNYzYhsgTLrGUmQ/zIheMfeuaRxXYL7/0rKxFzZu1Slv7I/lt/6w3vKD6QjXHPf/7SqV/81hOLaQvv/etb1pf+",
    "5LohDOgvqQkQAfoLPu96bq1h2tVo/NHpF9/3tf/y2MWTCRsmSm0+xHtSS5Ta3BJFzGTpV1986u8+/bkrKejv6Jdba4h2xslnzh35W9/43OFLZ3p7foifClui1NrOnif6taPP/txzj18B/V1b1p3+RL1PAOXDCvSXioD+shivL2SdYzYL7eVd",
    "8cw/uuNNP33r6/ckM8XG1OaGuNgzThkFXYoZZ3H38rbPXzjxG0ee/q9nX75pZhszbeVvfdV+MZuF9squuPEPb7vng4devTseYs9z3NX4hUun//3x5z974cSNjTmmyp6vtAf9xZ4Toz+VTwCgv6QmQAToL/iC6F8sRmwymy+0V+6a3/2+m+96",
    "+w2HHtx3S39s/ZKVuHxB80J75ZMnX/jywpk/OXeEiHY3Ztp5HngEbk36F1b8OehS2rpzfuePHbj9bbtveufeg/0BqbVURnllz19qN3/nzItfXjz3pxdPEPHuuIHr/etbNgj9iYhv+IN/2R8B+ktFQH9ZjNc3AP17johNM88ut5szJvprN97x",
    "2h173rLn4AO7DzDR9rhR77mYtnJrP3nyL6+l7d85+cKLS4szJtoRN5hoq/3W1+/WyzBzsecX09aMiX543y2v2bb7+3YduH/XfiLaHiX1lCtpKyP7qdMvXsvanzrz4kvLV2dMvCNKmAm/9a1v2Tj0p+4JAPSX1ASIAP0F38D0798SscnJXktb",
    "17NsbzK7M04aUfT+Q69NjCkCciJD/OTi2ScWTs9G8fHla5bszrgxa2Lbu6YF9A/s19cqYpNbey1rL2Xp3mRmR5w0OPo7N9+ZcFRE5NYa5q9fvfCly+dmTXRi5VpOtDNOivtrYsqbc8uGoj8x8Q1/8K+CAvUg0F9oDvoL67oYwyZibud5RtaS",
    "vZK2eu/pmcgSzUbRnEks0YyJqDtx3tUS9Ndb9ZthjojbNs+stWSvpqkth8+YaM5ExXgJIs6s+MUx6L+R6E9EcWigEgT6C81Bf2E9SExubW4tMcXERHygMV9J6023r349APoH9vMcgbm1xfe3MTOR2d9IKuE5WdvZ87b78zJVKegv9lwj+jMV",
    "JwDQXyoC+stivL6x0b9/pf9SH0VP1Q36660EKz5xFefXwQ6M6hbQX+y5RvTvmPxzD9B/yG2ymFIE6C+LqS06XvdaKug/Iv2rx9AgL716tpYD+ksxY6J/559YDQT9B90miylFgP6ymNoi6O9u73aD/kKNrU7/YtE3DRT0H3KbLKYUAfrLYmqL",
    "oL+7vdsN+gs1tjr9e+Y8AYD+Q26TxZQiQH9ZTG0R9He3d7tBf6EG6L8aWj8BgP5DbpPFlCJAf1lMbRH0d7d3u0F/oQboXwo1zkDQf9BtsphSBOgvi6ktgv7u9m436C/UAP2roaYeCPoPuk0WU4oA/WUxtUXQ393e7Qb9hRqgvyPUVAJB/0G3",
    "yWJKEaC/LKa2CPq727vdoL9QA/R3h5rSJtB/wG2ymFIE6C+LqS2C/u72bjfoL9QA/b2hBvQH/RUxXh/oLxcA/YUc0F+KWRv60+oPwUD/AbfJYkoRoL8sprYI+rvbu92gv1AD9FekG60a6C80B/2FddBfigP9A/X0HKC/roeqR4Ta0ID+g26T",
    "xZQiQH9ZTG0R9He3d7tBf6EG6B8UGjALqLIC+of1Av0VMbVF0N/d3u0G/YUaoH9AKBPps4AqK6B/WC/QXxFTWwT93e3dbtBfqAH6B4UWJs4CqqyA/mG9QH9FTG0R9He3d7tBf6EG6B9G/+6//llAlRXQP6wX6K+IqS2C/u72bjfoL9QA/Qej",
    "P3lnAVVWQP+wXqC/Iqa2CPq727vdoL9QA/QfmP7U9yWwXwnoH9YL9FfE1BZBf3d7txv0F2qA/sPQn3xfAoP+IWJKEaC/LKa2CPq727vdoL9QA/Qfkv5EFEvPJegf1gv0V8TUFkF/d3u3G/QXaoD+w9Of6p8AQP8QMaUI0F8WU1sE/d3t3W7Q",
    "X6gB+o9EfyIunQBA/xAxpQjQXxZTWwT93e3dbtBfqAH6j0p/6n0J7H+5gf7+TqC/LKa2CPq727vdoL9QA/QfA/3J8SUw6B/WC/RXxNQWQX93e7cb9BdqgP7joT8Rxf6XG+jv7wT6y2Jqi6C/u73bDfoLNUD/sdGf/PcDAP39nUB/WUxtEfR3",
    "t3e7QX+hBug/TvpzyCwgTx3QP0CPVBL0F9ygv95K1lNaAv0De20x+hNRPAQEQf8gPVJJ0F9wg/56K1lPaQn0D+y19ehP8iwgTx3QP0CPVBL0F9ygv95K1lNaAv0De21J+hP7ZwF56oD+AXqkkqC/4Ab99VayntIS6B/Ya6vSn/w3hHHWAf0D",
    "9EglQX/BDfrrrWQ9pSXQP7DXFqY/OWcBeeqA/gF6pJKgv+AG/fVWsp7SEugf2Gtr059CPwGA/iF6pJKgv+AG/fVWsp7SEugf2GvL058qs4A8dUD/AD1SSdBfcIP+eitZT2kJ9A/sBfoTk/4JAPQP0SOVBP0FN+ivt5L1lJZA/8BeoH93RTwB",
    "gP4heqSSoL/gBv31VrKe0hLoH9gL9O9b8Z8AQP8QPVJJ0F9wg/56K1lPaQn0D+wF+pdXPCcA0D9Ej1QS9BfcoL/eStZTWgL9A3uB/rVk1wkA9A/RI5UE/QU36K+3kvWUlkD/wF6gvyu5fj8A0D9Aj1QS9BfcoL/eStZTWgL9A3uB/p7k8gkA",
    "9A/RI5UE/QU36K+3kvWUlkD/wF6gvz+5bxZQ0Gsa9Af9QX9Pe7cb9BdqgP7rSX9a/QQA+ofokUqC/oIb9NdbyXpKS6B/YC/QX3tIsfNhg/7uOqB/iJ6qG/TXW8l6Skugf2Av0D/gIRnQP0iPVBL0F9ygv95K1lNaAv0De4H+YQ88rjq0ZqB/",
    "PQb097hBf72VrKe0BPoH9gL9g5+I0lVAoL+7DugfoqfqBv31VrKe0hLoH9gL9B/kZW6qDn8z0L8eA/p73KC/3krWU1oC/QN7gf4DPnDjTwL9QX/Q39Pe7Qb9hRqg/4ajPxUnANDfXQf0D9FTdYP+eitZT2kJ9A/sBfoP9cAN6O+uA/qH6Km6",
    "QX+9layntAT6B/YC/Yd94NWrgEB/sSToL7hBf72VrKe0BPoH9gL9h3rgxZqpBullQX8hG/QXG4D+Ab1Af11MeQvor5n3gffNApJaB3hBf9BfbgD6B/QC/XUx5S2gv2bSrAffDWEG9IL+oL/cAPQP6AX662LKW0B/zZRJP3Hwqx70F7JBf7EB",
    "6B/QC/TXxZS3gP6a6XPe6jeE0QWVvKA/6C83AP0DeoH+upjyFtBfs5Apn2zk7YoX9Af95Qagf0Av0F8XU94C+msWRH9a/RJ4wGcC9A/UA/qH6vGugf5KtpYD+ksxW5n+5P0SWGwG+gfqAf1D9XjXQH8lW8sB/aWYLU5/IooHfSZA/0A9oH+o",
    "Hu8a6K9kazmgvxQD+pP/EwDoL2SD/mID0D+gF+iviylvAf01G5j+xO4TAOgvZIP+YgPQP6AX6K+LKW8B/TUbhv7k+gQA+gvZoL/YAPQP6AX662LKW0B/zYakPymzgPq9oD/oLzcA/QN6gf66mPIW0F+z4elP0iyg/g2gP+gvNwD9A3qB/rqY",
    "8hbQX7OR6E/aZaCgf6ge0D9Uj3cN9FeytRzQX4oB/Z2bXbOA+oNBf9BfbgD6B/QC/XUx5S2gv2ZjoD8JnwBA/0A9oH+oHu8a6K9kazmgvxQD+vursvsEAPoH6gH9Q/V410B/JVvLAf2lGNDfX5XJ+QkA9A/UA/qH6vGugf5KtpYD+ksxoL+/",
    "asdbPQGA/oF6QP9QPd410F/J1nJAfykG9PdXXfWaqhv0B/3lBqB/QC/QXxdT3gL6azZ++lPvdwADPN5KFdBfFuP1gf5yAdBfyAH9pRjQ31+16jW1TaC/1gv0D9HjXQP9lWwtB/SXYkB/f1WHNx7g8VaqgP6yGK8P9JcLgP5CDugvxYD+/qpu",
    "r+nbBPprvUD/ED3eNdBfydZyQH8pBvT3V/V6DegP+isNQP+AXqC/Lqa8BfTXbOL0p+6XwKC/1gv0D9HjXQP9lWwtB/SXYkB/f1W/l4mIDOiv9wL9Q/R410B/JVvLAf2lGNDfX1X3xs4IdzzoL4vx+kB/uQDoL+SA/lIM6O+vKnq7B64yDhr0",
    "F0NBf3kN9FeytRzQX4oB/f1VVfp3TD4BgP6gv14U9A/SU8vWckB/KQb091cNoX/nH+EEAPqD/npR0D9ITy1bywH9pRjQ3191APqT/wQA+oP+elHQP0hPLVvLAf2lGNDfX3Uw+pPnBAD6g/56UdA/SE8tW8sB/aUY0N9fdWD6k+sEAPqD/npR",
    "0D9ITy1bywH9pRjQ3191GPpT7QQA+oP+elHQP0hPLVvLAf2lGNDfX3VI+lP5BAD6g/56UdA/SE8tW8sB/aUY0N9fdXj6U98JAPQH/fWioH+Qnlq2lgP6SzGgv7/qSPSn7gkA9Af99aKgf5CeWraWA/pLMaC/v+qo9CeiWH6+QP8AH+gvFwD9",
    "hRzQX4oB/f1Vx0B/kmcBgf4BPtBfLgD6CzmgvxQD+vurjoX+TESx9uIC/QUf6C8XAP2FHNBfigH9/VXHQv+OuX8JDPoH+EB/uQDoL+SA/lIM6O+vOi76d54xxwkA9A/wgf5yAdBfyAH9pRjQ3191zPSn+icA0D/AB/rLBUB/IQf0l2JAf3/V",
    "8dOfKicA0D/AB/rLBUB/IQf0l2JAf3/VidCf+k8AoH+AD/SXC4D+Qg7oL8WA/v6qk6I/9U4AoH+AD/SXC4D+Qg7oL8WA/v6qE6Q/FScA0D/AB/rLBUB/IQf0l2JAf3/VydKfiAzoH+AD/eUCoL+QA/pLMaC/v+rE6U/dXwKD/oIP9JcLgP5C",
    "DugvxYD+/qoTp3/hM6C/6AP95QKgv5AD+ksxoL+/6sTp3zPXLCDQf4B10F+KA/0D9fQcoL+uh6pHBOjvzZBeXkyOURCg/wDroL8UB/oH6uk5QH9dD1WPCNDfmxHw8jLeLWGdQH9FTG0R9He3d7tBf6EG6A/6+zOUl1fnX1PfIqspRYD+spja",
    "Iujvbu92g/5CDdAf9PdnhNGfVk8AoP8A66C/FAf6B+rpOUB/XQ9VjwjQ35sRTH/qnABA/wHWQX8pDvQP1NNzgP66HqoeEaC/N2MQ+hORAf0HWQf9pTjQP1BPzwH663qoekSA/t6MAelPtctAQX9hHfSX4kD/QD09B+iv66HqEQH6ezMGpT8T",
    "la8CAv2FddBfigP9A/X0HKC/roeqRwTo780YlP5d650AQH9hHfSX4kD/QD09B+iv66HqEQH6ezOGoH/XZwI7gf6KmNoi6O9u73aD/kIN0B/092eMQH/yzgKqxIP+spjaIujvbu92g/5CDdAf9PdnjEZ/cs8CqsSD/rKY2iLo727vdoP+Qg3Q",
    "H/T3Z4xKfybHLKBKPOgvi6ktgv7u9m436C/UAP1Bf3/GqPTvmHQCAP0VMbVF0N/d3u0G/YUaoD/o788YA/07694TAOiviKktgv7u9m436C/UAP1Bf3/G+OhPvhMA6K+IqS2C/u72bjfoL9QA/UF/f8ZY6U/OEwDor4ipLYL+7vZuN+gv1AD9",
    "QX9/xrjpT/UTAOiviKktgv7u9m436C/UAP1Bf3/GBOhPlRMA6K+IqS2C/u72bjfoL9QA/UF/f8Zk6E+93wGEob9cBfQP0VN1g/56K1lPaQn0D+wF+oP+LosplP6hD3s86Cf5sbu2aMefZ/sgj116DaoQnAz6aw79RT7I8Tck/Yc4zQ5K/0HR",
    "T94HPjb00+D0F3eM+3AblP6lg1c/3wdE1UQPiv5yjdHQ79cyKP1Dzmgj0n9Q9CsiRkJ/YSb4vX94zXHYoPQfImZQ+ksulf4Ts8F4M1jpIek/RMwQ7/0HtTV5LgZ/NgaMGZT+pc1huyDk6QoqNLl8b63h6T9EzKD0H8Imf9D+/yBrlq6I9m0P",
    "AAAAAElFTkSuQmCC"
  ].join("") }
};
const ICON_CACHE = {};
function serveStatic(request) {
  if (request.method !== "GET" && request.method !== "HEAD") return new Response("M\u00e9todo no permitido", { status: 405 });
  let p = new URL(request.url).pathname;
  if (p === "/") p = "/index.html";
  const f = FILES[p];
  if (!f) return new Response("No encontrado", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } });
  let body = f.b;
  if (f.x) { body = ICON_CACHE[p] || (ICON_CACHE[p] = Uint8Array.from(atob(f.x), (c) => c.charCodeAt(0))); }
  const headers = Object.assign({}, SECURITY_HEADERS, { "Content-Type": f.t, "Cache-Control": f.c });
  return new Response(request.method === "HEAD" ? null : body, { headers });
}
