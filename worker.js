/* Kassensturz: privater Server auf Cloudflare Workers.
   Login: Cloudflare Access (Code per E-Mail). Daten: D1. Umsätze: Enable Banking, nur lesend.
   Umsätze sieht nur die Person, deren Bank sie geliefert hat, bis sie sie bestätigt. */

const EB = 'https://api.enablebanking.com';
const DAY = 864e5;
const KINDS = ['settings', 'entries', 'closings'];
const DEAD = ['EXPIRED_SESSION', 'REVOKED_SESSION', 'CLOSED_SESSION', 'SESSION_DOES_NOT_EXIST', 'WRONG_SESSION_STATUS'];
const enc = new TextEncoder();

class Fail extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code; }
}
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const day = ms => new Date(ms).toISOString().slice(0, 10);
const isDay = s => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s));
const RSA = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };

/* ---------- Login ---------- */

let certs = { team: '', at: 0, keys: new Map() };

async function certKey(team, kid) {
  const stale = certs.team !== team || Date.now() - certs.at > 6 * 36e5;
  if (stale || (!certs.keys.has(kid) && Date.now() - certs.at > 6e4)) {
    const res = await fetch(team + '/cdn-cgi/access/certs');
    if (!res.ok) throw new Fail(503, 'Login ist gerade nicht erreichbar.');
    const keys = new Map();
    for (const k of (await res.json()).keys || []) keys.set(k.kid, await crypto.subtle.importKey('jwk', { kty: k.kty, n: k.n, e: k.e }, RSA, false, ['verify']));
    certs = { team, at: Date.now(), keys };
  }
  return certs.keys.get(kid);
}

/* Gibt 'a' oder 'b' zurück. Ohne gültiges Access-Token kommt niemand weiter, auch wenn Access falsch eingestellt ist. */
async function person(req, env) {
  const team = (env.TEAM_DOMAIN || '').replace(/\/+$/, '');
  if (!team || !env.POLICY_AUD || !env.EMAIL_A) throw new Fail(503, 'Der Login ist noch nicht eingerichtet.');
  const parts = (req.headers.get('cf-access-jwt-assertion') || '').split('.');
  if (parts.length !== 3) throw new Fail(401, 'Bitte melde dich an.');
  let head, claims, sig;
  try {
    const dec = s => JSON.parse(new TextDecoder().decode(unb64(s)));
    head = dec(parts[0]); claims = dec(parts[1]); sig = unb64(parts[2]);
  } catch { throw new Fail(401, 'Bitte melde dich neu an.'); }
  const key = head.alg === 'RS256' && await certKey(team, head.kid);
  const now = Date.now() / 1000;
  const good = key && await crypto.subtle.verify(RSA.name, key, sig, enc.encode(parts[0] + '.' + parts[1]))
    && claims.iss === team && [].concat(claims.aud).includes(env.POLICY_AUD)
    && claims.exp > now && !(claims.nbf > now + 60);
  if (!good) throw new Fail(401, 'Bitte melde dich neu an.');
  const mail = String(claims.email || '').trim().toLowerCase();
  const is = m => !!m && mail === m.trim().toLowerCase();
  if (is(env.EMAIL_A)) return 'a';
  if (is(env.EMAIL_B)) return 'b';
  throw new Fail(403, 'Dieses Konto hat keinen Zugang.');
}

/* ---------- Datenbank ---------- */

let schema = null;
const TABLES = [
  'CREATE TABLE IF NOT EXISTS docs (kind TEXT NOT NULL, id TEXT NOT NULL, json TEXT NOT NULL, PRIMARY KEY (kind, id))',
  'CREATE TABLE IF NOT EXISTS auths (state TEXT PRIMARY KEY, who TEXT NOT NULL, bank TEXT NOT NULL, country TEXT NOT NULL, since TEXT NOT NULL, valid_until TEXT NOT NULL, created INTEGER NOT NULL)',
  "CREATE TABLE IF NOT EXISTS banks (session TEXT PRIMARY KEY, who TEXT NOT NULL, bank TEXT NOT NULL, country TEXT NOT NULL, since TEXT NOT NULL, valid_until TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ok', tried INTEGER NOT NULL DEFAULT 0, synced INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '')",
  'CREATE TABLE IF NOT EXISTS accounts (uid TEXT PRIMARY KEY, session TEXT NOT NULL, hash TEXT NOT NULL)',
  "CREATE TABLE IF NOT EXISTS tx (id TEXT PRIMARY KEY, who TEXT NOT NULL, bank TEXT NOT NULL, date TEXT NOT NULL, cents INTEGER NOT NULL, currency TEXT NOT NULL, name TEXT NOT NULL, info TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new')",
  'CREATE INDEX IF NOT EXISTS tx_open ON tx (who, status, date)',
];
async function database(env) {
  if (!env.DB) throw new Fail(503, 'Die Datenbank ist noch nicht eingerichtet.');
  schema ??= env.DB.batch(TABLES.map(t => env.DB.prepare(t))).catch(e => { schema = null; throw e; });
  await schema;
  return env.DB;
}

/* ---------- Enable Banking ---------- */

let token = { app: '', until: 0, value: '' };

function pemBytes(pem) {
  const old = pem.includes('BEGIN RSA PRIVATE KEY');
  const der = unb64(pem.replace(/-----[^-]+-----/g, '').replace(/\\n|\s/g, ''));
  if (!old) return der;
  /* PKCS#1 in PKCS#8 einpacken, WebCrypto liest nur PKCS#8 */
  const len = n => n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255];
  const inner = [2, 1, 0, 0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0, 4, ...len(der.length), ...der];
  return new Uint8Array([0x30, ...len(inner.length), ...inner]);
}

async function bearer(env) {
  if (!env.EB_APP_ID || !env.EB_KEY) throw new Fail(503, 'Enable Banking ist noch nicht eingerichtet.');
  const now = Math.floor(Date.now() / 1000);
  if (token.app === env.EB_APP_ID && token.until > now + 60) return token.value;
  let key;
  try { key = await crypto.subtle.importKey('pkcs8', pemBytes(env.EB_KEY), RSA, false, ['sign']); }
  catch { throw new Fail(503, 'Der Schlüssel für Enable Banking ist ungültig.'); }
  const part = o => b64url(enc.encode(JSON.stringify(o)));
  const body = part({ typ: 'JWT', alg: 'RS256', kid: env.EB_APP_ID }) + '.' + part({ iss: 'enablebanking.com', aud: 'api.enablebanking.com', iat: now, exp: now + 3600 });
  token = { app: env.EB_APP_ID, until: now + 3600, value: body + '.' + b64url(await crypto.subtle.sign(RSA.name, key, enc.encode(body))) };
  return token.value;
}

async function eb(env, path, { method = 'GET', body, psu } = {}) {
  const res = await fetch(EB + path, { method, headers: { authorization: 'Bearer ' + await bearer(env), ...(body ? { 'content-type': 'application/json' } : {}), ...psu }, body: body && JSON.stringify(body) });
  const data = await res.json().catch(() => null);
  if (!res.ok || !data) {
    const code = String(data?.error || res.status);
    console.error('Enable Banking', method, path.split('?')[0].replace(/[0-9a-f-]{36}/g, '*'), res.status, code);
    const limit = res.status === 429 || code === 'ASPSP_RATE_LIMIT_EXCEEDED';
    throw new Fail(502, limit ? 'Die Bank lässt heute keine weiteren Abrufe zu.' : 'Die Bank antwortet gerade nicht.', code);
  }
  return data;
}

const lists = new Map();
async function bankList(env, country) {
  if (!/^(DE|AT)$/.test(country)) throw new Fail(400, 'Dieses Land wird nicht unterstützt.');
  const hit = lists.get(country);
  if (hit && Date.now() - hit.at < 36e5) return hit.list;
  const list = (await eb(env, '/aspsps?country=' + country + '&psu_type=personal&service=AIS')).aspsps
    .filter(b => b.psu_types.includes('personal')).map(b => ({ name: b.name, max: b.maximum_consent_validity }));
  lists.set(country, { at: Date.now(), list });
  return list;
}

const party = t => (t.credit_debit_indicator === 'CRDT' ? t.debtor : t.creditor)?.name || '';
async function shortHash(s) {
  return [...new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s)))].slice(0, 16).map(b => b.toString(16).padStart(2, '0')).join('');
}

/* Macht aus gebuchten Umsätzen Zeilen mit stabiler ID, damit ein Umsatz nie doppelt erscheint. */
async function rows(list, hash) {
  const seen = new Map(), out = [];
  for (const t of list) {
    if (t.status !== 'BOOK') continue;
    const date = t.booking_date || t.transaction_date || t.value_date;
    const abs = Math.abs(Math.round(Number(t.transaction_amount.amount) * 100));
    if (!isDay(date) || !(abs > 0)) continue;
    const cents = t.credit_debit_indicator === 'CRDT' ? abs : -abs;
    const info = (t.remittance_information || []).join(' ').replace(/\s+/g, ' ').trim().slice(0, 200);
    const name = party(t).replace(/\s+/g, ' ').trim().slice(0, 80);
    let ref = t.entry_reference ? 'r|' + t.entry_reference : '';
    if (!ref) {
      const same = ['h', date, cents, t.transaction_amount.currency, name, info].join('|');
      const n = (seen.get(same) || 0) + 1; seen.set(same, n);
      ref = same + '|' + n;
    }
    out.push({ id: await shortHash(hash + '|' + ref), date, cents, currency: t.transaction_amount.currency, name, info });
  }
  return out;
}

async function fetchAccount(env, uid, from, psu) {
  const all = []; let next = null, page = 0;
  do {
    const q = new URLSearchParams({ date_from: from }); if (next) q.set('continuation_key', next);
    const d = await eb(env, '/accounts/' + encodeURIComponent(uid) + '/transactions?' + q, { psu });
    all.push(...d.transactions); next = d.continuation_key;
    if (++page >= 15 && next) throw new Fail(502, 'Zu viele Umsätze auf einmal.');
  } while (next);
  return all;
}

async function syncBank(env, db, b, psu) {
  const now = Date.now();
  if (Date.parse(b.valid_until) <= now) {
    await db.prepare("UPDATE banks SET status = 'expired', error = '' WHERE session = ?").bind(b.session).run();
    return 0;
  }
  await db.prepare('UPDATE banks SET tried = ? WHERE session = ?').bind(now, b.session).run();
  /* 14 Tage Überlappung fängt spät gebuchte Umsätze, die ID verhindert Doppelte. Weiter als 89 Tage zurück verlangen viele Banken eine neue Freigabe. */
  const from = [b.since, b.synced ? day(b.synced - 14 * DAY) : '', day(now - 89 * DAY)].sort().pop();
  let added = 0;
  try {
    const { results } = await db.prepare('SELECT uid, hash FROM accounts WHERE session = ?').bind(b.session).all();
    for (const a of results) {
      const list = await rows(await fetchAccount(env, a.uid, from > day(now) ? day(now) : from, psu), a.hash);
      const keep = list.filter(t => t.date >= b.since);
      for (let i = 0; i < keep.length; i += 50) {
        const res = await db.batch(keep.slice(i, i + 50).map(t => db.prepare('INSERT OR IGNORE INTO tx (id, who, bank, date, cents, currency, name, info) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').bind(t.id, b.who, b.bank, t.date, t.cents, t.currency, t.name, t.info)));
        added += res.reduce((n, r) => n + r.meta.changes, 0);
      }
    }
    await db.prepare("UPDATE banks SET synced = ?, error = '' WHERE session = ?").bind(now, b.session).run();
  } catch (e) {
    if (!(e instanceof Fail)) throw e;
    await db.prepare('UPDATE banks SET status = ?, error = ? WHERE session = ?').bind(DEAD.includes(e.code) ? 'expired' : 'ok', e.message, b.session).run();
  }
  return added;
}

const psuHeaders = req => {
  const h = {}, take = (to, from) => { const v = req.headers.get(from); if (v) h[to] = v; };
  take('Psu-Ip-Address', 'cf-connecting-ip'); take('Psu-User-Agent', 'user-agent'); take('Psu-Accept', 'accept'); take('Psu-Accept-Language', 'accept-language'); take('Psu-Accept-Encoding', 'accept-encoding'); take('Psu-Referer', 'referer');
  return h;
};

/* ---------- Abläufe ---------- */

async function connect(req, env, db, me) {
  const { bank, country, since } = await body(req);
  const hit = (await bankList(env, country)).find(b => b.name === bank);
  if (!hit) throw new Fail(400, 'Wähl eine Bank aus der Liste.');
  if (!isDay(since) || since < day(Date.now() - 89 * DAY) || since > day(Date.now() + DAY)) throw new Fail(400, 'Das Startdatum darf höchstens 89 Tage zurückliegen.');
  const state = crypto.randomUUID(), now = Date.now();
  const valid = new Date(now + Math.min(hit.max * 1000, 180 * DAY) - 6e4).toISOString();
  await db.batch([
    db.prepare('DELETE FROM auths WHERE created < ?').bind(now - 36e5),
    db.prepare('INSERT INTO auths (state, who, bank, country, since, valid_until, created) VALUES (?, ?, ?, ?, ?, ?, ?)').bind(state, me, bank, country, since, valid, now),
  ]);
  const { url } = await eb(env, '/auth', { method: 'POST', body: {
    access: { valid_until: valid, balances: false, transactions: true }, aspsp: { name: bank, country }, state,
    redirect_url: new URL(req.url).origin + '/bank/callback', psu_type: 'personal', language: 'de' } });
  if (!String(url).startsWith('https://')) throw new Fail(502, 'Die Bank hat keine gültige Adresse geliefert.');
  return json({ url });
}

async function callback(req, env, db, me) {
  const q = new URL(req.url).searchParams;
  const back = r => new Response(null, { status: 303, headers: { location: '/?bank=' + r + '#standards', 'cache-control': 'no-store' } });
  /* Der Status gilt einmal, eine Stunde lang und nur für die Person, die ihn angefordert hat. */
  const a = await db.prepare('DELETE FROM auths WHERE state = ? AND who = ? AND created > ? RETURNING *').bind(q.get('state') || '', me, Date.now() - 36e5).first();
  if (!a) return back('ungueltig');
  if (q.get('error') || !q.get('code')) return back('abgebrochen');
  let s;
  try { s = await eb(env, '/sessions', { method: 'POST', body: { code: q.get('code') } }); }
  catch (e) { if (e instanceof Fail) return back('fehler'); throw e; }
  const accounts = s.accounts.filter(x => x.uid);
  if (!accounts.length) return back('leer');
  /* Eine erneuerte Freigabe ersetzt die alte für dieselben Konten. */
  const { results } = await db.prepare('SELECT b.session, a.hash FROM banks b LEFT JOIN accounts a ON a.session = b.session WHERE b.who = ? AND b.bank = ? AND b.country = ?').bind(me, a.bank, a.country).all();
  const mine = new Set(accounts.map(x => x.identification_hash)), old = new Map();
  for (const r of results) old.set(r.session, (old.get(r.session) ?? true) && (!r.hash || mine.has(r.hash)));
  const drop = [...old].filter(([, all]) => all).map(([id]) => id);
  await db.batch([
    ...drop.flatMap(id => [db.prepare('DELETE FROM accounts WHERE session = ?').bind(id), db.prepare('DELETE FROM banks WHERE session = ?').bind(id)]),
    db.prepare('INSERT INTO banks (session, who, bank, country, since, valid_until) VALUES (?, ?, ?, ?, ?, ?)').bind(s.session_id, me, a.bank, a.country, a.since, a.valid_until),
    ...accounts.map(x => db.prepare('INSERT OR REPLACE INTO accounts (uid, session, hash) VALUES (?, ?, ?)').bind(x.uid, s.session_id, x.identification_hash)),
  ]);
  for (const id of drop) await eb(env, '/sessions/' + id, { method: 'DELETE' }).catch(() => {});
  await syncBank(env, db, await db.prepare('SELECT * FROM banks WHERE session = ?').bind(s.session_id).first(), psuHeaders(req));
  return back('ok');
}

async function body(req) {
  const text = await req.text();
  if (text.length > 1e5) throw new Fail(413, 'Zu viele Daten.');
  let d; try { d = JSON.parse(text); } catch { d = null; }
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Fail(400, 'Ungültige Daten.');
  return d;
}

function entry(e) {
  const str = (v, n) => typeof v === 'string' && v.length <= n;
  const ok = e && isDay(e.d) && Number.isSafeInteger(e.cents) && e.cents > 0 && ['in', 'out'].includes(e.k) && ['a', 'b'].includes(e.who)
    && str(e.n, 80) && str(e.c, 40) && ['need', 'fun', ''].includes(e.w) && (e.p == null || isDay(e.p)) && (e.src == null || str(e.src, 40));
  if (!ok) throw new Fail(400, 'Ungültige Buchung.');
  const { d, cents, k, who, n, c, w, p, src } = e;
  return { d, cents, k, who, n, c, w, ...(p ? { p } : {}), ...(src ? { src } : {}), t: Date.now() };
}

async function api(req, env, me, url) {
  const m = req.method, [area, one, two] = url.pathname.slice(5).split('/').map(decodeURIComponent);
  /* Eigener Header: fremde Seiten können ihn nicht mitschicken, das verhindert untergeschobene Anfragen. */
  if (m !== 'GET' && req.headers.get('x-kassensturz') !== '1') throw new Fail(403, 'Anfrage abgelehnt.');
  if (area === 'me' && m === 'GET') return json({ who: me });
  const db = await database(env);

  if (area === 'docs' && KINDS.includes(one)) {
    if (m === 'GET' && !two) {
      const since = url.searchParams.get('since');
      const q = isDay(since) ? db.prepare("SELECT id, json FROM docs WHERE kind = ? AND json_extract(json, '$.d') >= ?").bind(one, since) : db.prepare('SELECT id, json FROM docs WHERE kind = ?').bind(one);
      return json((await q.all()).results.map(r => ({ ...JSON.parse(r.json), id: r.id })));
    }
    if (!/^[\w.-]{1,80}$/.test(two || '')) throw new Fail(400, 'Ungültige Kennung.');
    if (m === 'PUT') {
      const { id, ...data } = await body(req);
      await db.prepare('INSERT INTO docs (kind, id, json) VALUES (?, ?, ?) ON CONFLICT (kind, id) DO UPDATE SET json = excluded.json').bind(one, two, JSON.stringify(data)).run();
      return json({ ok: true });
    }
    if (m === 'DELETE') { await db.prepare('DELETE FROM docs WHERE kind = ? AND id = ?').bind(one, two).run(); return json({ ok: true }); }
  }

  if (area === 'tx') {
    if (m === 'GET' && !one) return json((await db.prepare("SELECT id, bank, date, cents, currency, name, info FROM tx WHERE who = ? AND status = 'new' ORDER BY date DESC, id LIMIT 500").bind(me).all()).results);
    if (m === 'POST' && /^[0-9a-f]{32}$/.test(one || '')) {
      const t = await db.prepare('SELECT status FROM tx WHERE id = ? AND who = ?').bind(one, me).first();
      if (!t) throw new Fail(404, 'Diesen Umsatz gibt es nicht.');
      const mark = (to, from) => db.prepare('UPDATE tx SET status = ? WHERE id = ? AND who = ? AND status ' + from).bind(to, one, me);
      if (two === 'undo') { await db.batch([mark('new', "!= 'new'"), db.prepare("DELETE FROM docs WHERE kind = 'entries' AND id = ?").bind('tx-' + one)]); return json({ ok: true }); }
      if (t.status !== 'new') throw new Fail(409, 'Dieser Umsatz ist schon erledigt.');
      if (two === 'skip') { await mark('skip', "= 'new'").run(); return json({ ok: true }); }
      if (two === 'confirm') {
        const e = entry((await body(req)).entry);
        await db.batch([mark('done', "= 'new'"), db.prepare("INSERT OR REPLACE INTO docs (kind, id, json) VALUES ('entries', ?, ?)").bind('tx-' + one, JSON.stringify(e))]);
        return json({ id: 'tx-' + one, ...e });
      }
    }
  }

  if (area === 'bank') {
    if (m === 'GET' && !one) return json({ ready: !!(env.EB_APP_ID && env.EB_KEY), banks: (await db.prepare('SELECT session AS id, bank, valid_until, status, synced, error FROM banks WHERE who = ? ORDER BY bank').bind(me).all()).results });
    if (m === 'GET' && one === 'list') return json((await bankList(env, url.searchParams.get('country') || 'DE')).map(b => b.name));
    if (m === 'POST' && one === 'connect') return connect(req, env, db, me);
    if (m === 'POST' && one === 'sync') {
      const { results } = await db.prepare("SELECT * FROM banks WHERE who = ? AND status = 'ok'").bind(me).all();
      const due = results.filter(b => Date.now() - b.tried > 5 * 6e4);
      if (results.length && !due.length) throw new Fail(429, 'Gerade erst abgerufen. Versuch es in ein paar Minuten wieder.');
      let added = 0; for (const b of due) added += await syncBank(env, db, b, psuHeaders(req));
      return json({ added });
    }
    if (m === 'DELETE' && one) {
      const b = await db.prepare('SELECT session FROM banks WHERE session = ? AND who = ?').bind(one, me).first();
      if (!b) throw new Fail(404, 'Diese Verbindung gibt es nicht.');
      /* Zuerst die Freigabe bei der Bank beenden. Klappt das nicht und lebt sie noch, bleibt sie sichtbar. */
      try { await eb(env, '/sessions/' + encodeURIComponent(one), { method: 'DELETE' }); } catch (e) { if (!DEAD.includes(e.code)) throw e; }
      await db.batch([db.prepare('DELETE FROM accounts WHERE session = ?').bind(one), db.prepare('DELETE FROM banks WHERE session = ?').bind(one)]);
      return json({ ok: true });
    }
  }
  throw new Fail(404, 'Nicht gefunden.');
}

const SAFE = {
  'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store',
};

export default {
  async fetch(req, env) {
    const url = new URL(req.url), isApi = url.pathname.startsWith('/api/');
    try {
      const me = await person(req, env);
      if (isApi) return await api(req, env, me, url);
      if (url.pathname === '/bank/callback' && req.method === 'GET') return await callback(req, env, await database(env), me);
      const res = await env.ASSETS.fetch(req), headers = new Headers(res.headers);
      for (const k in SAFE) headers.set(k, SAFE[k]);
      return new Response(res.body, { status: res.status, headers });
    } catch (e) {
      const known = e instanceof Fail;
      if (!known) console.error(e?.stack || String(e));
      const status = known ? e.status : 500, error = known ? e.message : 'Unerwarteter Fehler.';
      return isApi ? json({ error }, status) : new Response(error, { status, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } });
    }
  },
  async scheduled(event, env) {
    const db = await database(env);
    const { results } = await db.prepare("SELECT * FROM banks WHERE status = 'ok'").all();
    for (const b of results) {
      try { await syncBank(env, db, b); } catch (e) { console.error(e?.stack || String(e)); }
    }
  },
};
