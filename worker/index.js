/**
 * PUXXZA ECU — Activation Worker (Cloudflare)
 * ──────────────────────────────────────────────
 * ทำหน้าที่: verify license key (ECDSA) + ผูกเครื่อง (device binding) + เก็บ IP + enforce จำนวนเครื่อง
 *
 * ต้องตั้ง:
 *   - KV binding ชื่อ  ACT   (wrangler.toml)
 *   - Secret/Var:
 *       PXZ_PUBKEY   = public key จาก Key Studio (รูปแบบ "x.y")
 *       ADMIN_TOKEN  = รหัสลับสำหรับ /admin/* (ตั้งเอง)
 *
 * Endpoints:
 *   POST /activate   {key, device, app?}  → ลงทะเบียนเครื่อง / ตรวจสิทธิ์
 *   POST /check      {key, device}        → heartbeat (เช็คว่าถูก revoke/หมดอายุหรือยัง)
 *   POST /admin/revoke  {id, token}       → ยกเลิกคีย์
 *   POST /admin/reset   {id, token}       → ล้างรายการเครื่องของคีย์ (ให้ผูกใหม่)
 *   GET  /admin/key?id=..&token=..        → ดูสถานะคีย์ + เครื่อง + IP
 */

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const url = new URL(req.url);
    try {
      if (url.pathname === '/activate'     && req.method === 'POST') return activate(req, env);
      if (url.pathname === '/check'        && req.method === 'POST') return check(req, env);
      if (url.pathname === '/admin/revoke' && req.method === 'POST') return adminRevoke(req, env);
      if (url.pathname === '/admin/reset'  && req.method === 'POST') return adminReset(req, env);
      if (url.pathname === '/admin/key'    && req.method === 'GET')  return adminKey(req, env);
      if (url.pathname === '/' )            return json({ ok: true, service: 'puxxza-activation', v: 1 });
      return json({ ok: false, reason: 'not found' }, 404);
    } catch (e) {
      return json({ ok: false, reason: 'server error' }, 500);
    }
  },
};

// ───────── helpers ─────────
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status, headers: { 'Content-Type': 'application/json', ...CORS },
  });
}
function b64uToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
function b64uToStr(s) {
  return decodeURIComponent(escape(new TextDecoder().decode(b64uToBytes(s))));
}

let _pubKey = null;
async function pubKey(env) {
  if (_pubKey) return _pubKey;
  const [x, y] = (env.PXZ_PUBKEY || '').split('.');
  _pubKey = await crypto.subtle.importKey(
    'jwk', { kty: 'EC', crv: 'P-256', x, y, ext: true },
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']
  );
  return _pubKey;
}

/** verify คีย์ + คืน payload {v,id,nm,md,iat,exp} หรือ null */
async function verifyKey(key, env) {
  if (typeof key !== 'string') return null;
  const p = key.split('.');
  if (p.length !== 3 || p[0] !== 'PXZ1') return null;
  try {
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, await pubKey(env),
      b64uToBytes(p[2]), new TextEncoder().encode(p[1])
    );
    if (!ok) return null;
    return JSON.parse(b64uToStr(p[1]));
  } catch { return null; }
}

function recKey(id) { return 'k:' + id; }
async function getRec(env, id) {
  const raw = await env.ACT.get(recKey(id));
  return raw ? JSON.parse(raw) : { revoked: false, devices: {} };
}

// ───────── /activate ─────────
async function activate(req, env) {
  const body = await req.json().catch(() => ({}));
  const { key, device, app } = body;
  if (!device) return json({ ok: false, reason: 'missing device' }, 400);

  const pl = await verifyKey(key, env);
  if (!pl) return json({ ok: false, reason: 'คีย์ไม่ถูกต้องหรือถูกแก้ไข' }, 403);

  const now = Math.floor(Date.now() / 1000);
  if (pl.exp && pl.exp < now)
    return json({ ok: false, reason: 'คีย์หมดอายุแล้ว', exp: pl.exp }, 403);

  const rec = await getRec(env, pl.id);
  if (rec.revoked) return json({ ok: false, reason: 'คีย์นี้ถูกยกเลิกแล้ว' }, 403);

  const ip = req.headers.get('CF-Connecting-IP') || '0.0.0.0';
  const existing = rec.devices[device];
  if (!existing) {
    const used = Object.keys(rec.devices).length;
    if (used >= (pl.md || 1))
      return json({ ok: false, reason: `ใช้ครบจำนวนเครื่องแล้ว (${pl.md})`, used, md: pl.md }, 403);
    rec.devices[device] = { first: now, last: now, ip, app: app || '' };
  } else {
    existing.last = now; existing.ip = ip; if (app) existing.app = app;
  }
  rec.md = pl.md || 1;              // เก็บจำนวนเครื่องสูงสุด เพื่อให้แอดมินดูได้
  rec.nm = pl.nm || rec.nm || '';  // เก็บชื่อผู้ใช้
  await env.ACT.put(recKey(pl.id), JSON.stringify(rec));

  return json({
    ok: true, name: pl.nm, id: pl.id, exp: pl.exp || 0, md: pl.md || 1,
    used: Object.keys(rec.devices).length, device, ip,
  });
}

// ───────── /check (heartbeat) ─────────
async function check(req, env) {
  const body = await req.json().catch(() => ({}));
  const { key, device } = body;
  const pl = await verifyKey(key, env);
  if (!pl) return json({ ok: false, reason: 'คีย์ไม่ถูกต้อง' }, 403);
  const now = Math.floor(Date.now() / 1000);
  if (pl.exp && pl.exp < now) return json({ ok: false, reason: 'คีย์หมดอายุ', exp: pl.exp }, 403);
  const rec = await getRec(env, pl.id);
  if (rec.revoked) return json({ ok: false, reason: 'คีย์ถูกยกเลิก' }, 403);
  if (device && rec.devices[device]) {
    rec.devices[device].last = now;
    rec.devices[device].ip = req.headers.get('CF-Connecting-IP') || rec.devices[device].ip;
    await env.ACT.put(recKey(pl.id), JSON.stringify(rec));
  } else if (device) {
    return json({ ok: false, reason: 'เครื่องนี้ยังไม่ได้ลงทะเบียน' }, 403);
  }
  return json({ ok: true, exp: pl.exp || 0, md: pl.md || 1, used: Object.keys(rec.devices).length });
}

// ───────── /admin/* ─────────
function adminAuth(body, env) { return body && body.token && body.token === env.ADMIN_TOKEN; }

async function adminRevoke(req, env) {
  const b = await req.json().catch(() => ({}));
  if (!adminAuth(b, env)) return json({ ok: false, reason: 'unauthorized' }, 401);
  const rec = await getRec(env, b.id); rec.revoked = true;
  await env.ACT.put(recKey(b.id), JSON.stringify(rec));
  return json({ ok: true, id: b.id, revoked: true });
}
async function adminReset(req, env) {
  const b = await req.json().catch(() => ({}));
  if (!adminAuth(b, env)) return json({ ok: false, reason: 'unauthorized' }, 401);
  const rec = await getRec(env, b.id); rec.devices = {};
  await env.ACT.put(recKey(b.id), JSON.stringify(rec));
  return json({ ok: true, id: b.id, devices: 0 });
}
async function adminKey(req, env) {
  const url = new URL(req.url);
  if (url.searchParams.get('token') !== env.ADMIN_TOKEN) return json({ ok: false, reason: 'unauthorized' }, 401);
  const rec = await getRec(env, url.searchParams.get('id'));
  return json({ ok: true, id: url.searchParams.get('id'), ...rec });
}
