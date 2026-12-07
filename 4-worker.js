/**
 * Dafter licence server — Cloudflare Worker + D1 (single file, no dependencies).
 *
 * What it does:
 *   - serves the app files (Static Assets binding) exactly as before
 *   - issues activation codes for one device + one duration (admin only)
 *   - activates a code on a device and returns a signed session token
 *   - verifies a token, so a revoked or expired licence stops working
 *   - keeps the shop's server-side data behind a valid token
 *
 * Env vars (set as Worker secrets, never in this file):
 *   ADMIN_TOKEN   long random string, used by the admin page / curl
 *   SIGNING_KEY   long random string, signs session tokens
 *
 * Routes:
 *   GET  /api/health
 *   POST /api/admin/issue    {device, months, shop_name?, note?}   Authorization: Bearer ADMIN_TOKEN
 *   POST /api/admin/revoke   {code? | licence_id?}                 Authorization: Bearer ADMIN_TOKEN
 *   GET  /api/admin/list                                            Authorization: Bearer ADMIN_TOKEN
 *   POST /api/activate       {code, device}
 *   POST /api/verify         {token}
 *   GET  /api/shop/data                                            Authorization: Bearer <token>
 *   PUT  /api/shop/data      {payload}                             Authorization: Bearer <token>
 */

const CODE_ABC = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const DAY = 86400000;

/* ---------------- small helpers ---------------- */
const enc = new TextEncoder();

const ALLOWED_ORIGIN = 'https://moaze752-commits.github.io';
const CORS = {
  'access-control-allow-origin': ALLOWED_ORIGIN,
  'access-control-allow-methods': 'GET, POST, PUT, OPTIONS',
  'access-control-allow-headers': 'authorization, content-type',
  'access-control-max-age': '86400',
  vary: 'Origin'
};

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS, 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
  });
}

function bad(msg, status = 400) {
  return json({ ok: false, error: msg }, status);
}

function b64url(bytes) {
  let s = '';
  const a = new Uint8Array(bytes);
  for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64url(str) {
  const s = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - (s.length % 4)) % 4));
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}

async function hmacHex(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', k, enc.encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(msg) {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(msg));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function randCode() {
  const a = new Uint8Array(12);
  crypto.getRandomValues(a);
  let out = '';
  for (let i = 0; i < 12; i++) out += CODE_ABC[a[i] % CODE_ABC.length];
  return out.slice(0, 4) + '-' + out.slice(4, 8) + '-' + out.slice(8, 12);
}

function normCode(v) {
  return String(v || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function normDevice(v) {
  return String(v || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function addMonths(ts, months) {
  const d = new Date(ts);
  const day = d.getDate();
  d.setMonth(d.getMonth() + months);
  if (d.getDate() < day) d.setDate(0); // 31 Jan + 1 month = last day of Feb
  return d.getTime();
}

function timingSafeEqual(a, b) {
  const x = String(a || ''), y = String(b || '');
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
  return diff === 0;
}

/* ---------------- tokens ---------------- */
async function signToken(env, payload) {
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const sig = b64urlHexToB64(await hmacHex(env.SIGNING_KEY, body));
  return 'v1.' + body + '.' + sig;
}

// hmacHex returns hex; tokens carry raw base64url of the same bytes
function b64urlHexToB64(hex) {
  const a = new Uint8Array(hex.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(hex.substr(i * 2, 2), 16);
  return b64url(a);
}

async function readToken(env, token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const expect = b64urlHexToB64(await hmacHex(env.SIGNING_KEY, parts[1]));
  if (!timingSafeEqual(expect, parts[2])) return null;
  let payload;
  try { payload = JSON.parse(new TextDecoder().decode(unb64url(parts[1]))); } catch (e) { return null; }
  return payload;
}

function bearer(req) {
  const h = req.headers.get('authorization') || '';
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : '';
}

/* ---------------- licence state ---------------- */
async function licenceState(env, licenceId) {
  const row = await env.DB.prepare(
    'SELECT id, shop_id, device, months, expires_at, status FROM licenses WHERE id = ?1'
  ).bind(licenceId).first();
  if (!row) return { status: 'missing' };
  const now = Date.now();
  if (row.status === 'revoked') return { status: 'revoked', row };
  if (row.expires_at && now >= row.expires_at) return { status: 'expired', row };
  return { status: 'active', row };
}

/* ---------------- handlers ---------------- */
async function handleIssue(req, env) {
  if (!timingSafeEqual(bearer(req), env.ADMIN_TOKEN)) return bad('unauthorized', 401);
  let body;
  try { body = await req.json(); } catch (e) { return bad('bad json'); }
  const device = normDevice(body.device);
  const months = Math.round(Number(body.months) || 0);
  if (device.length !== 6) return bad('device must be 6 letters/digits');
  if (months < 1 || months > 36) return bad('months must be 1..36');

  const now = Date.now();
  const licenceId = 'lic_' + b64url(crypto.getRandomValues(new Uint8Array(9)));
  let shopId = body.shop_id ? String(body.shop_id) : '';
  if (!shopId) {
    shopId = 'shop_' + b64url(crypto.getRandomValues(new Uint8Array(9)));
    await env.DB.prepare(
      'INSERT INTO shops (id, name, phone, created_at, status) VALUES (?1, ?2, ?3, ?4, ?5)'
    ).bind(shopId, String(body.shop_name || '').slice(0, 80), String(body.shop_phone || '').slice(0, 30), now, 'active').run();
  }

  await env.DB.prepare(
    'INSERT INTO licenses (id, shop_id, device, months, created_at, expires_at, status, note) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7)'
  ).bind(licenceId, shopId, device, months, now, 'pending', String(body.note || '').slice(0, 200)).run();

  const code = randCode();
  const codeHash = await sha256Hex(normCode(code));
  await env.DB.prepare(
    'INSERT INTO codes (code_hash, licence_id, device, months, created_at) VALUES (?1, ?2, ?3, ?4, ?5)'
  ).bind(codeHash, licenceId, device, months, now).run();

  await env.DB.prepare(
    'INSERT INTO events (ts, kind, shop_id, device, meta) VALUES (?1, ?2, ?3, ?4, ?5)'
  ).bind(now, 'issue', shopId, device, JSON.stringify({ licence_id: licenceId, months })).run();

  return json({ ok: true, code, licence_id: licenceId, shop_id: shopId, device, months });
}

async function handleActivate(req, env) {
  let body;
  try { body = await req.json(); } catch (e) { return bad('bad json'); }
  const code = normCode(body.code);
  const device = normDevice(body.device);
  if (code.length < 8) return bad('code too short');
  if (device.length !== 6) return bad('device must be 6 letters/digits');

  const codeHash = await sha256Hex(code);
  const row = await env.DB.prepare(
    'SELECT licence_id, device, months, used_at, revoked_at FROM codes WHERE code_hash = ?1'
  ).bind(codeHash).first();
  if (!row) return bad('unknown code', 404);
  if (row.revoked_at) return bad('code revoked', 403);
  if (row.used_at) return bad('code already used', 409);
  if (normDevice(row.device) !== device) return bad('code is for another device', 403);

  const now = Date.now();
  const expiresAt = addMonths(now, row.months);
  await env.DB.prepare(
    'UPDATE licenses SET status = ?1, expires_at = ?2 WHERE id = ?3'
  ).bind('active', expiresAt, row.licence_id).run();
  await env.DB.prepare('UPDATE codes SET used_at = ?1 WHERE code_hash = ?2').bind(now, codeHash).run();

  const licence = await env.DB.prepare('SELECT shop_id FROM licenses WHERE id = ?1').bind(row.licence_id).first();
  const token = await signToken(env, { lic: row.licence_id, shop: licence ? licence.shop_id : '', dev: device, iat: now });
  await env.DB.prepare(
    'INSERT INTO events (ts, kind, shop_id, device, meta) VALUES (?1, ?2, ?3, ?4, ?5)'
  ).bind(now, 'activate', licence ? licence.shop_id : '', device, JSON.stringify({ licence_id: row.licence_id })).run();

  return json({ ok: true, token, expires_at: expiresAt, months: row.months });
}

async function handleVerify(req, env) {
  let body;
  try { body = await req.json(); } catch (e) { return bad('bad json'); }
  const payload = await readToken(env, body.token);
  if (!payload) return bad('bad token', 401);
  const st = await licenceState(env, payload.lic);
  return json({
    ok: st.status === 'active',
    status: st.status,
    expires_at: st.row ? st.row.expires_at : null,
    shop_id: payload.shop || ''
  });
}

async function handleRevoke(req, env) {
  if (!timingSafeEqual(bearer(req), env.ADMIN_TOKEN)) return bad('unauthorized', 401);
  let body;
  try { body = await req.json(); } catch (e) { return bad('bad json'); }
  const now = Date.now();
  let licenceId = body.licence_id ? String(body.licence_id) : '';
  let codeHash = null;
  if (!licenceId && body.code) {
    codeHash = await sha256Hex(normCode(body.code));
    const row = await env.DB.prepare('SELECT licence_id FROM codes WHERE code_hash = ?1').bind(codeHash).first();
    if (!row) return bad('unknown code', 404);
    licenceId = row.licence_id;
  }
  if (!licenceId) return bad('licence_id or code required');
  await env.DB.prepare('UPDATE licenses SET status = ?1 WHERE id = ?2').bind('revoked', licenceId).run();
  if (codeHash) await env.DB.prepare('UPDATE codes SET revoked_at = ?1 WHERE code_hash = ?2').bind(now, codeHash).run();
  await env.DB.prepare(
    'INSERT INTO events (ts, kind, shop_id, device, meta) VALUES (?1, ?2, ?3, ?4, ?5)'
  ).bind(now, 'revoke', '', '', JSON.stringify({ licence_id: licenceId })).run();
  return json({ ok: true, revoked: licenceId });
}

async function handleList(req, env) {
  if (!timingSafeEqual(bearer(req), env.ADMIN_TOKEN)) return bad('unauthorized', 401);
  const rows = await env.DB.prepare(
    'SELECT l.id, l.device, l.months, l.status, l.expires_at, l.created_at, s.name AS shop_name ' +
    'FROM licenses l LEFT JOIN shops s ON s.id = l.shop_id ORDER BY l.created_at DESC LIMIT 200'
  ).all();
  return json({ ok: true, licences: (rows && rows.results) || [] });
}

async function handleShopData(req, env) {
  const payload = await readToken(env, bearer(req));
  if (!payload) return bad('bad token', 401);
  const st = await licenceState(env, payload.lic);
  if (st.status !== 'active') return json({ ok: false, status: st.status }, 403);

  if (req.method === 'GET') {
    const row = await env.DB.prepare('SELECT payload, updated_at FROM shop_data WHERE shop_id = ?1').bind(payload.shop).first();
    return json({ ok: true, payload: row ? JSON.parse(row.payload) : null, updated_at: row ? row.updated_at : null });
  }
  let body;
  try { body = await req.json(); } catch (e) { return bad('bad json'); }
  const text = JSON.stringify(body.payload === undefined ? null : body.payload);
  if (text.length > 900000) return bad('payload too large', 413);
  await env.DB.prepare(
    'INSERT INTO shop_data (shop_id, payload, updated_at) VALUES (?1, ?2, ?3) ' +
    'ON CONFLICT(shop_id) DO UPDATE SET payload = ?2, updated_at = ?3'
  ).bind(payload.shop, text, Date.now()).run();
  return json({ ok: true, updated_at: Date.now() });
}

/* ---------------- router ---------------- */
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    try {
      if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });

      // The app itself is served from these static assets (html_handling = "none"),
      // so the root path maps explicitly to index.html.
      if (path === '/' && env.ASSETS) {
        const root = new URL(req.url);
        root.pathname = '/index.html';
        return await env.ASSETS.fetch(new Request(root.toString(), req));
      }

      if (path === '/api/health') return json({ ok: true, service: 'dafter-licence' });
      if (path === '/api/admin/issue' && req.method === 'POST') return await handleIssue(req, env);
      if (path === '/api/admin/revoke' && req.method === 'POST') return await handleRevoke(req, env);
      if (path === '/api/admin/list' && req.method === 'GET') return await handleList(req, env);
      if (path === '/api/activate' && req.method === 'POST') return await handleActivate(req, env);
      if (path === '/api/verify' && req.method === 'POST') return await handleVerify(req, env);
      if (path === '/api/shop/data' && (req.method === 'GET' || req.method === 'PUT')) return await handleShopData(req, env);
      if (path.startsWith('/api/')) return bad('not found', 404);

      // everything else: the app's static files
      if (env.ASSETS) return await env.ASSETS.fetch(req);
      return bad('no assets bound', 404);
    } catch (err) {
      return json({ ok: false, error: 'server error', detail: String(err && err.message || err) }, 500);
    }
  }
};
