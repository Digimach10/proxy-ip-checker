// Proxy Quality Checker — tests many proxies at once and sorts them into GOOD and BAD.
//
// On your PC:   double-click "Start Proxy Quality Checker.bat"  (or: node multi.js) -> no login needed.
// On a server:  install-on-server.sh runs it with ONLINE=1 -> login page with accounts:
//                 - "admin" (password = the one set by the install script): adds/removes users,
//                   changes the settings and the proxycheck.io key
//                 - users: can run tests and SEE the settings, but cannot change them
//
// For each proxy it:
//   1. makes N separate requests through it (a brand-new connection each time, using curl)
//      -> is it working? how fast? what exit IP(s)? sticky or rotating?
//   2. looks up every exit IP on proxycheck.io (v3 API) -> risk score, VPN/proxy/TOR/hosting flags,
//      connection type (Residential / Wireless / Business / Hosting), country, ISP
//   3. applies the rules and marks the proxy GOOD or BAD, with the reasons.

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFile, exec } = require('child_process');

const PORT = Number(process.env.PORT) || 3000;
const ONLINE = !!process.env.RENDER || process.env.ONLINE === '1';
const HOST = process.env.HOST || (ONLINE ? '0.0.0.0' : '127.0.0.1');
const ADMIN_PASSWORD = process.env.ACCESS_PASSWORD_FILE
  ? fs.readFileSync(process.env.ACCESS_PASSWORD_FILE, 'utf8').replace(/\r?\n$/, '')
  : (process.env.ACCESS_PASSWORD || '');
const AUTH = ONLINE || !!ADMIN_PASSWORD; // login required?
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const CURL = process.platform === 'win32' ? 'curl.exe' : 'curl';
const RUN_PARALLEL = 25;      // proxies tested at the same time per test
const GLOBAL_PARALLEL = 60;   // curl requests at the same time for all users together
const PROXYCHECK_URL = process.env.PROXYCHECK_URL || 'https://proxycheck.io/v3/';
const CACHE_MS = 60 * 60 * 1000; // re-use an IP lookup for 1 hour (saves daily queries)

let curlProblem = '';
execFile(CURL, ['--version'], (err) => { if (err) curlProblem = `The "curl" program was not found on this server (${err.code || err.message}). Proxies cannot be tested.`; });

// ---------- small JSON storage ----------
fs.mkdirSync(DATA_DIR, { recursive: true });
function load(name, def) { try { return JSON.parse(fs.readFileSync(path.join(DATA_DIR, name), 'utf8')); } catch { return def; } }
function save(name, obj) {
  const f = path.join(DATA_DIR, name), tmp = f + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, f);
}

const DEFAULT_SETTINGS = {
  hits: 5, delay: 0, timeout: 15, target: 'https://api.ipify.org',
  reputation: true, key: '',
  maxSpeed: 5, minSuccess: 80, maxRisk: 25, minClean: 80,
  flags: ['vpn', 'tor', 'hosting', 'compromised'], types: ['Residential', 'Wireless'], countries: '',
};
let settings = { ...DEFAULT_SETTINGS, ...load('settings.json', {}) };

let users = load('users.json', {});           // name -> { role, salt, hash, ver, created }
let secret = load('secret.json', null);
if (!secret) { secret = { s: crypto.randomBytes(32).toString('hex') }; save('secret.json', secret); }
let usage = load('usage.json', { day: '', byUser: {} });

function hashPw(pw, salt) { return crypto.scryptSync(String(pw), salt, 32).toString('hex'); }
function setPassword(name, pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  const u = users[name];
  u.salt = salt; u.hash = hashPw(pw, salt); u.ver = (u.ver || 0) + 1;
}
function checkPw(name, pw) {
  const u = users[name];
  if (!u) { hashPw(pw, 'dummy-salt-to-keep-timing-even'); return false; }
  return crypto.timingSafeEqual(Buffer.from(hashPw(pw, u.salt), 'hex'), Buffer.from(u.hash, 'hex'));
}
// The "admin" account always uses the password from the install script (or ACCESS_PASSWORD).
if (ADMIN_PASSWORD) {
  if (!users.admin) users.admin = { role: 'admin', created: new Date().toISOString() };
  users.admin.role = 'admin';
  if (!users.admin.hash || !checkPw('admin', ADMIN_PASSWORD)) setPassword('admin', ADMIN_PASSWORD);
  save('users.json', users);
}

function today() { return new Date().toISOString().slice(0, 10); }
let usageTimer = null;
// usage.days = { 'YYYY-MM-DD': { username: checks } }  (kept for ~13 months)
if (!usage.days) { const d = {}; if (usage.day) d[usage.day] = usage.byUser || {}; usage = { days: d }; }
function countUsage(user, n) {
  const d = today();
  (usage.days[d] = usage.days[d] || {})[user] = (usage.days[d][user] || 0) + n;
  const keys = Object.keys(usage.days).sort(); while (keys.length > 400) delete usage.days[keys.shift()];
  clearTimeout(usageTimer); usageTimer = setTimeout(() => save('usage.json', usage), 2000);
}
function usageToday(user) { return (usage.days[today()] || {})[user] || 0; }
function usageTotal() { return Object.values(usage.days[today()] || {}).reduce((a, b) => a + b, 0); }
function usageHistory(from, to) {
  const days = Object.keys(usage.days).filter(d => (!from || d >= from) && (!to || d <= to)).sort().reverse();
  const totals = {};
  for (const d of days) for (const [u, n] of Object.entries(usage.days[d])) totals[u] = (totals[u] || 0) + n;
  return { days: days.map(d => ({ day: d, byUser: usage.days[d], total: Object.values(usage.days[d]).reduce((a, b) => a + b, 0) })),
    totals: Object.entries(totals).sort((a, b) => b[1] - a[1]).map(([name, checks]) => ({ name, checks })) };
}

const runs = new Map();     // username -> last test run
const ipCache = new Map();  // ip -> { t, info }

// ---------- proxy parsing ----------
// One per line:  host:port | host:port:user:pass | user:pass@host:port | user:pass:host:port | scheme://...
function parseProxy(line, defaultType) {
  const raw = line.trim();
  let s = raw;
  if (!s || s.startsWith('#')) return null;
  let type = defaultType;
  const m = s.match(/^(https?|socks5h?|socks4a?):\/\//i);
  if (m) { type = m[1].toLowerCase(); s = s.slice(m[0].length); }
  let host, port, user = '', pass = '';
  const at = s.lastIndexOf('@');
  if (at > 0 && /^[^:@]+:\d+$/.test(s.slice(at + 1))) {
    const cred = s.slice(0, at), hp = s.slice(at + 1);
    const ci = cred.indexOf(':');
    const dec = v => { try { return decodeURIComponent(v); } catch { return v; } };
    user = dec(ci >= 0 ? cred.slice(0, ci) : cred);
    pass = dec(ci >= 0 ? cred.slice(ci + 1) : '');
    const i = hp.lastIndexOf(':'); host = hp.slice(0, i); port = hp.slice(i + 1);
  } else {
    const parts = s.split(':');
    if (parts.length === 2) [host, port] = parts;
    else if (parts.length >= 4 && /^\d+$/.test(parts[1])) { host = parts[0]; port = parts[1]; user = parts[2]; pass = parts.slice(3).join(':'); }
    else if (parts.length >= 4 && /^\d+$/.test(parts[parts.length - 1])) { port = parts.pop(); host = parts.pop(); user = parts[0]; pass = parts.slice(1).join(':'); }
    else return { bad: true, line: raw };
  }
  if (!host || !/^\d+$/.test(String(port))) return { bad: true, line: raw };
  if (type === 'socks5') type = 'socks5h';
  const auth = user ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@` : '';
  const scheme = type.replace('socks5h', 'socks5');
  return { raw, url: `${type}://${auth}${host}:${port}`, label: `${scheme}://${user ? user + ':****@' : ''}${host}:${port}`, parts: { scheme, host, port, user, pass } };
}

// Write a proxy in the format the person wants to copy it in
function formatProxy(raw, p, fmt) {
  if (!p || !fmt || fmt === 'original') return raw;
  const e = encodeURIComponent, hp = `${p.host}:${p.port}`;
  if (fmt === 'url') return `${p.scheme}://${p.user ? `${e(p.user)}:${e(p.pass)}@` : ''}${hp}`;
  if (fmt === 'hpup') return p.user ? `${hp}:${p.user}:${p.pass}` : hp;
  if (fmt === 'uphp') return p.user ? `${p.user}:${p.pass}@${hp}` : hp;
  return raw;
}

// ---------- proxy generator (Geonode / FloppyData) ----------
// Both providers have ONE gateway; the proxy is "ordered" through options inside the username.
//   Geonode    : <user>-type-residential-country-US-state-x-city-y-zip-z-asn-n-os-ios-session-ID-lifetime-MIN
//                rotating = port 9000 (new IP every request); sticky = port 10000 + session + lifetime (3-1440 min)
//   FloppyData : <user>-type-residential-country-US-state-x|city-y-asn-n-session-ID-rotation-(-1 | 0 | 1..60)
//                one port per protocol: http 10080, https 10443, socks5 10800
const COUNTRIES = [['US','United States'],['GB','United Kingdom'],['CA','Canada'],['AU','Australia'],['DE','Germany'],['FR','France'],['IT','Italy'],['ES','Spain'],['NL','Netherlands'],['BE','Belgium'],['CH','Switzerland'],['AT','Austria'],['SE','Sweden'],['NO','Norway'],['DK','Denmark'],['FI','Finland'],['IE','Ireland'],['PT','Portugal'],['PL','Poland'],['CZ','Czechia'],['RO','Romania'],['HU','Hungary'],['GR','Greece'],['TR','Turkey'],['UA','Ukraine'],['RU','Russia'],['IN','India'],['PK','Pakistan'],['BD','Bangladesh'],['LK','Sri Lanka'],['NP','Nepal'],['AE','United Arab Emirates'],['SA','Saudi Arabia'],['IL','Israel'],['EG','Egypt'],['ZA','South Africa'],['NG','Nigeria'],['KE','Kenya'],['MA','Morocco'],['JP','Japan'],['KR','South Korea'],['CN','China'],['HK','Hong Kong'],['TW','Taiwan'],['SG','Singapore'],['MY','Malaysia'],['TH','Thailand'],['VN','Vietnam'],['ID','Indonesia'],['PH','Philippines'],['NZ','New Zealand'],['BR','Brazil'],['MX','Mexico'],['AR','Argentina'],['CL','Chile'],['CO','Colombia'],['PE','Peru']];
const COUNTRY_CODES = new Set(COUNTRIES.map(c => c[0]));
const DEFAULT_PROVIDERS = {
  geonode: { accounts: [], host: 'proxy.geonode.io', rotPort: 9000, stickyPort: 10000, stickySocksPort: 12000, rotSocksPort: '' },
  floppydata: { accounts: [], host: 'geo.g-w.info', httpPort: 10080, httpsPort: 10443, socksPort: 10800 },
};
// accounts = sub-users: [{ id, name, user, pass }]. "all" in the generator = a random sub-user for every proxy.
const usable = P => (P.accounts || []).filter(a => a.user && a.pass);
const pick = a => a[crypto.randomInt(a.length)];
const listOf = s => String(s || '').split(',').map(x => x.trim()).filter(Boolean);
const sessionId = () => 'pq' + crypto.randomBytes(8).toString('hex').slice(0, 14); // letters+digits only (Geonode: max 25)
const plain = v => String(v).normalize('NFD').replace(/[̀-ͯ]/g, '');
const geoVal = v => plain(v).toLowerCase().replace(/[^a-z0-9]/g, '');                         // "Baden-Württemberg" -> "badenwurttemberg"
const floppyVal = v => plain(v).trim().replace(/\s+/g, '_').replace(/[^A-Za-z0-9_]/g, '');   // "New York" -> "New_York"

function generateProxies(o, providers) {
  const prov = o.provider === 'floppydata' ? 'floppydata' : 'geonode';
  const P = providers[prov];
  const all = P ? usable(P) : [];
  if (!all.length) return { error: `${prov === 'geonode' ? 'Geonode' : 'FloppyData'} is not set up yet. The admin must add a sub-user (username and password) first.` };
  const accs = !o.account || o.account === 'all' ? all : all.filter(a => a.id === o.account);
  if (!accs.length) return { error: 'That sub-user no longer exists. Pick another one.' };
  const count = Math.min(Math.max(parseInt(o.count) || 1, 1), 200);
  const warnings = new Set();
  const mode = ['request', 'minutes', 'sticky'].includes(o.change) ? o.change : 'request';
  const minutes = Math.max(parseInt(o.minutes) || 10, 1);
  const country = String(o.country || 'any').toUpperCase();
  if (country !== 'ANY' && !COUNTRY_CODES.has(country)) return { error: 'Unknown country.' };
  const states = listOf(o.state), cities = listOf(o.city), zips = listOf(o.zip).map(z => z.replace(/[^A-Za-z0-9]/g, '')).filter(Boolean);
  const asns = listOf(o.asn).map(a => a.replace(/^AS/i, '').replace(/\D/g, '')).filter(Boolean);
  const os = ['windows', 'android', 'ios', 'mac'].includes(o.os) ? o.os : '';
  let type = ['residential', 'mobile', 'datacenter'].includes(o.type) ? o.type : 'any';
  let protocols = ['http', 'https', 'socks5'].includes(o.protocol) ? [o.protocol] : ['http', 'https', 'socks5'];
  if (country === 'ANY' && (states.length || cities.length || zips.length || asns.length)) warnings.add('State, city, ZIP and ASN need a country, so they were ignored (country = Any).');

  if (prov === 'geonode') {
    if (type === 'mobile') return { error: 'Geonode does not offer mobile proxies. Choose Residential, Datacenter or Any.' };
    if (protocols.length === 1 && protocols[0] === 'https') { protocols = ['http']; warnings.add('Geonode uses the same HTTP proxy for HTTPS websites, so the proxies are written as http://.'); }
    protocols = protocols.filter(p => p !== 'https');
    if (mode === 'request' && !P.rotSocksPort) {
      if (protocols.length === 1 && protocols[0] === 'socks5') return { error: 'Geonode rotating SOCKS5 port is not saved. The admin can add it under Proxy providers, or choose HTTP / sticky.' };
      protocols = protocols.filter(p => p !== 'socks5');
    }
    if (mode === 'minutes' && minutes < 3) warnings.add('Geonode keeps an IP for at least 3 minutes, so 3 minutes was used.');
    if (zips.length && (states.length || cities.length || asns.length)) warnings.add('Geonode: ZIP overrides state, city and ASN, so those were left out.');
  } else {
    if (zips.length) warnings.add('FloppyData has no ZIP targeting, so ZIP was ignored.');
    if (os) warnings.add('FloppyData has no OS targeting, so OS was ignored.');
    if (states.length && cities.length) warnings.add('FloppyData cannot use state and city together, so only state was used.');
    if (mode === 'minutes' && minutes > 60) warnings.add('FloppyData changes IP at most every 60 minutes, so 60 was used.');
    if (country === 'ANY') warnings.add('FloppyData needs a country, so a random country was picked for each proxy.');
    if (type === 'datacenter' && (states.length || cities.length || asns.length)) warnings.add('FloppyData: state, city and ASN work only with residential and mobile.');
  }

  const e = encodeURIComponent, lines = [];
  for (let i = 0; i < count; i++) {
    const protocol = pick(protocols);
    const A = pick(accs);
    const parts = [A.user];
    let port;
    if (prov === 'geonode') {
      const t = type === 'any' ? '' : type;
      if (t) parts.push('type', t);
      if (country !== 'ANY') {
        parts.push('country', country.toLowerCase()); // Geonode dashboard writes it lowercase: -country-us
        if (zips.length) parts.push('zip', pick(zips));
        else {
          if (states.length) parts.push('state', geoVal(pick(states)));
          if (cities.length) parts.push('city', geoVal(pick(cities)));
          if (asns.length) parts.push('asn', pick(asns));
        }
      }
      if (os) parts.push('os', os);
      if (mode === 'request') port = protocol === 'socks5' ? P.rotSocksPort : P.rotPort;
      else {
        const life = mode === 'sticky' ? 1440 : Math.min(Math.max(minutes, 3), 1440);
        parts.push('lifetime', life, 'session', sessionId()); // same order as the Geonode dashboard: -lifetime-15-session-abc
        port = protocol === 'socks5' ? P.stickySocksPort : P.stickyPort;
      }
    } else {
      const t = type === 'any' ? pick(['residential', 'mobile', 'datacenter']) : type;
      const c = country === 'ANY' ? pick(COUNTRIES)[0] : country;
      parts.push('type', t, 'country', c);
      if (country !== 'ANY' && t !== 'datacenter') {
        if (states.length) parts.push('state', floppyVal(pick(states)));
        else if (cities.length) parts.push('city', floppyVal(pick(cities)));
        if (asns.length) parts.push('asn', pick(asns));
      }
      if (mode === 'request') parts.push('rotation', '-1');
      else parts.push('session', sessionId(), 'rotation', mode === 'sticky' ? 0 : Math.min(minutes, 60));
      port = protocol === 'socks5' ? P.socksPort : protocol === 'https' ? P.httpsPort : P.httpPort;
    }
    lines.push(`${protocol}://${e(parts.join('-'))}:${e(A.pass)}@${P.host}:${port}`);
  }
  if (mode === 'request' && count > 1) warnings.add('"Every request" proxies already give a new IP on each visit, so one line is usually enough.');
  return { lines, warnings: [...warnings] };
}
// People often paste the whole username from an example proxy ("user-abc-type-residential-country-us-...").
// Keep only the account part; the generator adds the options itself.
function baseUser(u) {
  return String(u || '').trim().replace(/-(type|country|session|lifetime|rotation|state|city|zip|asn|os|udp)-.*$/i, '').slice(0, 200);
}
// FloppyData: get the proxy username + password automatically with an API key
async function floppyFromApiKey(apiKey) {
  const r = await fetch('https://api.floppydata.net/v2/proxy/rotating/connections', {
    method: 'POST',
    headers: { 'X-Api-Key': apiKey, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ type: 'residential', country: 'US', protocol: 'http', rotation: -1 }),
    signal: AbortSignal.timeout(20000),
  });
  let j = {}; try { j = await r.json(); } catch {}
  const c = j && j.connection;
  if (!r.ok || !c || !c.username || !c.password) {
    const msg = (j && (j.message || j.error || (j.errors && JSON.stringify(j.errors)))) || `HTTP ${r.status}`;
    throw new Error(`FloppyData API did not return proxy details (${String(msg).slice(0, 200)}). Check the API key.`);
  }
  return { user: baseUser(c.username), pass: String(c.password), host: c.host || 'geo.g-w.info' };
}
function cleanProviders(b, old) {
  const out = JSON.parse(JSON.stringify(old));
  const port = (v, d) => { if (v === '' || v === null) return ''; const n = parseInt(v); return n > 0 && n < 65536 ? n : d; };
  const host = (v, d) => /^[A-Za-z0-9.-]{3,253}$/.test(String(v || '').trim()) ? String(v).trim() : d;
  for (const k of ['geonode', 'floppydata']) {
    const x = b && b[k]; if (!x) continue;
    out[k].host = host(x.host, out[k].host);
    for (const p of Object.keys(DEFAULT_PROVIDERS[k]).filter(n => /Port$/.test(n))) if (p in x) out[k][p] = port(x[p], out[k][p]);
  }
  return out;
}
// Generator options only the admin chooses; users always get these values
const LOCK_KEYS = ['change', 'minutes', 'protocol', 'state', 'city', 'zip', 'asn', 'os'];
const GENLOCK_DEFAULT = { v: 2, change: 'minutes', minutes: 15, protocol: 'http', state: '', city: '', zip: '', asn: '', os: '' };
let genLock = (() => { const s = load('genlock.json', {});
  // v2: the owner asked for "every 15 minutes, HTTP" for users - apply once over older saved choices
  return s.v === 2 ? { ...GENLOCK_DEFAULT, ...s } : { ...s, ...GENLOCK_DEFAULT }; })();
function cleanGenLock(b) {
  const o = { ...genLock, v: 2 };
  if (['request', 'minutes', 'sticky'].includes(b.change)) o.change = b.change;
  if (b.minutes !== undefined) o.minutes = Math.min(Math.max(parseInt(b.minutes) || 10, 1), 1440);
  if (['any', 'http', 'https', 'socks5'].includes(b.protocol)) o.protocol = b.protocol;
  for (const k of ['state', 'city', 'zip', 'asn']) if (typeof b[k] === 'string') o[k] = b[k].trim().slice(0, 300);
  if (['', 'windows', 'android', 'ios', 'mac'].includes(b.os)) o.os = b.os;
  return o;
}
const newAccId = () => 'a' + crypto.randomBytes(5).toString('hex');
let providers = (() => { const saved = load('providers.json', {}); const p = {};
  for (const k of ['geonode', 'floppydata']) {
    const s = saved[k] || {};
    const { user, pass, ...rest } = s;
    p[k] = { ...DEFAULT_PROVIDERS[k], ...rest };
    let accs = Array.isArray(s.accounts) ? s.accounts : [];
    if (!accs.length && user) accs = [{ id: newAccId(), name: baseUser(user), user, pass: pass || '' }]; // older single-login version
    p[k].accounts = accs.map(a => ({ id: a.id || newAccId(), name: a.name || baseUser(a.user), user: baseUser(a.user), pass: a.pass || '' }));
  }
  return p; })();
function publicProviders(isAdmin) {
  const out = {};
  for (const [k, v] of Object.entries(providers)) {
    const { accounts, ...rest } = v;
    out[k] = { configured: usable(v).length > 0, accounts: usable(v).map(a => ({ id: a.id, name: a.name })) };
    if (isAdmin) Object.assign(out[k], rest, { accounts: accounts.map(a => ({ id: a.id, name: a.name, user: a.user, passSet: !!a.pass })) });
  }
  return out;
}
// add a new sub-user (no id) or change one (id); empty password = keep the saved one
function saveAccount(k, b) {
  const P = providers[k]; if (!P) return 'Unknown provider.';
  const user = baseUser(b.user), pass = String(b.pass || '').slice(0, 200);
  if (!user) return 'Type the sub-user\'s proxy username.';
  if (/@/.test(user)) return 'That looks like your login email. Use the PROXY username shown inside an example proxy on the provider\'s Proxies page (for Geonode it starts with geonode_), not your account email.';
  const name = String(b.name || '').trim().slice(0, 40) || user;
  if (b.id) {
    const a = P.accounts.find(x => x.id === b.id); if (!a) return 'That sub-user no longer exists.';
    Object.assign(a, { name, user }); if (pass) a.pass = pass;
  } else {
    if (!pass) return 'Type the sub-user\'s proxy password.';
    const same = P.accounts.find(x => x.user === user);
    if (same) Object.assign(same, { name, pass });
    else P.accounts.push({ id: newAccId(), name, user, pass });
  }
  save('providers.json', providers);
  return null;
}

// ---------- one request through a proxy ----------
let active = 0; const waiting = [];
function acquire() { return new Promise(r => { if (active < GLOBAL_PARALLEL) { active++; r(); } else waiting.push(r); }); }
function release() { const n = waiting.shift(); if (n) n(); else active--; }

async function fetchIp(proxyUrl, target, timeoutSec) {
  await acquire();
  try {
    return await new Promise(resolve => {
      const args = ['-s', '-S', '--max-time', String(timeoutSec), '-x', proxyUrl,
        '-H', 'Cache-Control: no-cache', '-H', 'Connection: close', '-A', 'Mozilla/5.0 ProxyChecker',
        '-w', '\n__TIME__%{time_total}', target];
      execFile(CURL, args, { windowsHide: true, timeout: (timeoutSec + 5) * 1000 }, (err, stdout, stderr) => {
        let body = String(stdout || '');
        let time = null;
        const tm = body.match(/\n__TIME__([\d.]+)\s*$/);
        if (tm) { time = parseFloat(tm[1]); body = body.slice(0, tm.index); }
        const ip = (body.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/) || body.match(/\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b/i) || [])[0];
        if (ip && !err) return resolve({ ip, time });
        let msg = String(stderr || (err && err.message) || 'No IP in response').trim().split('\n').pop();
        msg = msg.replace(/^curl: \(\d+\)\s*/, '');
        resolve({ err: msg.slice(0, 160) || 'Failed' });
      });
    });
  } finally { release(); }
}

// ---------- proxycheck.io lookups ----------
async function lookupIps(ips, key, r) {
  const now = Date.now();
  const need = [...new Set(ips)].filter(ip => !(ipCache.has(ip) && now - ipCache.get(ip).t < CACHE_MS));
  if (need.length && !r.pcBlocked) {
    try {
      const url = PROXYCHECK_URL + (key ? `?key=${encodeURIComponent(key)}` : '');
      const resp = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'ips=' + encodeURIComponent(need.join(',')) + '&tag=0',
        signal: AbortSignal.timeout(30000),
      });
      const j = await resp.json();
      if (j.status === 'denied' || j.status === 'error') {
        r.pcMessage = `proxycheck.io: ${j.message || j.status}`;
        if (j.status === 'denied') r.pcBlocked = true;
      } else {
        if (j.status === 'warning' && j.message) r.pcMessage = `proxycheck.io: ${j.message}`;
        let n = 0;
        for (const ip of need) if (j[ip]) { ipCache.set(ip, { t: now, info: slim(j[ip]) }); n++; }
        r.pcQueries += n; countUsage(r.user, n);
      }
    } catch (e) {
      r.pcMessage = `proxycheck.io could not be reached: ${e.message}`;
    }
  }
  const out = {};
  for (const ip of ips) if (ipCache.has(ip)) out[ip] = ipCache.get(ip).info;
  return out;
}
function slim(x) {
  const d = x.detections || {}, n = x.network || {}, l = x.location || {};
  return {
    risk: typeof x.risk === 'number' ? x.risk : null,
    type: n.type || null, provider: n.provider || n.organisation || null, asn: n.asn || null,
    country: l.country || l.country_name || null, iso: l.isocode || l.country_code || null, city: l.city || l.city_name || null,
    region: l.region || l.region_name || l.state || null,
    flags: ['proxy', 'vpn', 'tor', 'hosting', 'scraper', 'compromised', 'anonymous'].filter(f => d[f] === true),
    operator: x.operator && x.operator.name ? x.operator.name : null,
  };
}

// ---------- rules ----------
function ipProblems(info, rules) {
  if (!info) return null; // not checked
  const p = [];
  for (const f of rules.flags) if (info.flags.includes(f)) p.push(f.toUpperCase());
  if (info.risk !== null && info.risk > rules.maxRisk) p.push(`risk ${info.risk}`);
  if (info.type && rules.types.length && !rules.types.includes(info.type) && !(info.type === 'Hosting' && p.includes('HOSTING'))) p.push(`${info.type} type`);
  if (rules.countries.length && !(info.iso && rules.countries.includes(info.iso.toUpperCase()))) p.push(`country ${info.iso || '?'}`);
  return p;
}

function rotation(ips) {
  const n = ips.length;
  const unique = [...new Set(ips)];
  let changes = 0;
  for (let i = 1; i < n; i++) if (ips[i] !== ips[i - 1]) changes++;
  const rl = [];
  for (const ip of ips) { if (rl.length && rl[rl.length - 1].ip === ip) rl[rl.length - 1].len++; else rl.push({ ip, len: 1 }); }
  if (n < 2) return { kind: '—', unique: unique.length };
  if (unique.length === 1) return { kind: 'Sticky', unique: 1 };
  if (changes === n - 1) return { kind: 'Rotates every hit', unique: unique.length };
  const full = rl.slice(0, -1).map(r => r.len);
  if (full.length && full.every(l => l === full[0]) && rl[rl.length - 1].len <= full[0]) return { kind: `Rotates every ${full[0]} hits`, unique: unique.length };
  return { kind: 'Random rotation', unique: unique.length };
}

function judge(it, rules, repOn) {
  const ok = it.hits.filter(h => h.ip);
  const ips = ok.map(h => h.ip);
  const times = ok.map(h => h.time).filter(t => t != null);
  const avg = times.length ? times.reduce((a, b) => a + b, 0) / times.length : null;
  const success = it.hits.length ? Math.round((ok.length / it.hits.length) * 100) : 0;
  const reasons = [];
  if (!ok.length) {
    const e = it.hits.find(h => h.err);
    return { verdict: 'BAD', reasons: [`Not working${e ? ': ' + e.err : ''}`], avg: null, success: 0, rot: { kind: '—', unique: 0 }, ipRows: [] };
  }
  if (success < rules.minSuccess) reasons.push(`Only ${success}% of hits worked`);
  if (avg !== null && avg > rules.maxSpeed) reasons.push(`Slow (${avg.toFixed(1)}s)`);
  const uniq = [...new Set(ips)];
  const ipRows = uniq.map(ip => {
    const info = it.rep ? it.rep[ip] : undefined;
    return { ip, count: ips.filter(x => x === ip).length, info: info || null, problems: repOn ? ipProblems(info, rules) : null };
  });
  if (repOn) {
    const checked = ipRows.filter(r => r.problems !== null);
    if (!checked.length) reasons.push('IP quality not checked');
    else {
      const bad = checked.filter(r => r.problems.length);
      const cleanPct = Math.round(((checked.length - bad.length) / checked.length) * 100);
      if (cleanPct < rules.minClean) {
        const tally = {};
        for (const r of bad) for (const p of r.problems) { const k = p.startsWith('risk') ? 'high risk' : p; tally[k] = (tally[k] || 0) + 1; }
        const top = Object.entries(tally).sort((a, b) => b[1] - a[1]).map(([k]) => k).slice(0, 3).join(', ');
        reasons.push(checked.length === 1 ? `IP flagged: ${top}` : `${bad.length} of ${checked.length} IPs flagged (${top})`);
      }
    }
  }
  return { verdict: reasons.length ? 'BAD' : 'GOOD', reasons, avg, success, rot: rotation(ips), ipRows };
}

// ---------- settings (only the admin can change them) ----------
function cleanSettings(cfg, old) {
  const num = (v, d, lo, hi) => { const x = parseFloat(v); return Number.isFinite(x) ? Math.min(Math.max(x, lo), hi) : d; };
  const FLAGS = ['proxy', 'vpn', 'tor', 'hosting', 'compromised', 'scraper'];
  const TYPES = ['Residential', 'Wireless', 'Business', 'Hosting'];
  return {
    hits: Math.round(num(cfg.hits, old.hits, 1, 50)),
    delay: num(cfg.delay, old.delay, 0, 600),
    timeout: Math.round(num(cfg.timeout, old.timeout, 3, 120)),
    target: /^https?:\/\/\S+$/.test(String(cfg.target || '').trim()) ? String(cfg.target).trim() : old.target,
    reputation: typeof cfg.reputation === 'boolean' ? cfg.reputation : old.reputation,
    key: typeof cfg.key === 'string' && cfg.key.trim() ? cfg.key.trim().slice(0, 100) : (cfg.removeKey ? '' : old.key),
    maxSpeed: num(cfg.maxSpeed, old.maxSpeed, 0.1, 120),
    minSuccess: num(cfg.minSuccess, old.minSuccess, 0, 100),
    maxRisk: num(cfg.maxRisk, old.maxRisk, 0, 100),
    minClean: num(cfg.minClean, old.minClean, 0, 100),
    flags: Array.isArray(cfg.flags) ? cfg.flags.filter(f => FLAGS.includes(f)) : old.flags,
    types: Array.isArray(cfg.types) ? cfg.types.filter(t => TYPES.includes(t)) : old.types,
    countries: typeof cfg.countries === 'string' ? cfg.countries.toUpperCase().replace(/[^A-Z,; ]/g, '').slice(0, 200) : old.countries,
  };
}
function rulesFrom(s) {
  return { maxRisk: s.maxRisk, maxSpeed: s.maxSpeed, minSuccess: s.minSuccess, minClean: s.minClean, flags: s.flags, types: s.types,
    countries: String(s.countries || '').split(/[\s,;]+/).filter(Boolean) };
}
function publicSettings(isAdmin) {
  const { key, ...rest } = settings;
  return { ...rest, keySet: !!key, keyHint: isAdmin && key ? '••••' + key.slice(-4) : '' };
}

// ---------- running a test ----------
async function startRun(user, proxiesText, type) {
  const s = { ...settings };
  const parsed = String(proxiesText || '').split(/\r?\n/).map(l => parseProxy(l, type === 'socks5' ? 'socks5' : 'http')).filter(Boolean);
  const list = parsed.filter(p => !p.bad);
  const r = {
    user, id: Date.now(), stopped: false, done: false, started: Date.now(), hits: s.hits, repOn: s.reputation,
    bad: parsed.filter(p => p.bad).map(p => p.line), rules: rulesFrom(s),
    pcMessage: '', pcBlocked: false, pcQueries: 0, keyGiven: !!s.key,
    items: list.map((p, i) => ({ n: i + 1, raw: p.raw, parts: p.parts, label: p.label, url: p.url, hits: [], status: 'waiting', rep: null, result: null })),
  };
  runs.set(user, r);
  let next = 0;
  async function worker() {
    while (!r.stopped && next < r.items.length) {
      const it = r.items[next++];
      it.status = 'running';
      for (let h = 0; h < s.hits && !r.stopped; h++) {
        if (h > 0 && s.delay > 0) await sleepUnlessStopped(s.delay * 1000, r);
        if (r.stopped) break;
        it.hits.push({ ...(await fetchIp(it.url, s.target, s.timeout)), t: Date.now() });
        if (h === 1 && it.hits.every(x => x.err)) break; // 2 failures at the start = dead, move on
      }
      const ips = it.hits.filter(x => x.ip).map(x => x.ip);
      if (s.reputation && ips.length) { it.status = 'checking IPs'; it.rep = await lookupIps(ips, s.key, r); }
      it.result = judge(it, r.rules, s.reputation);
      it.status = r.stopped ? 'stopped' : 'done';
    }
  }
  await Promise.all(Array.from({ length: Math.min(RUN_PARALLEL, r.items.length) }, worker));
  r.done = true;
}
async function sleepUnlessStopped(ms, r) {
  const end = Date.now() + ms;
  while (Date.now() < end && !r.stopped) await new Promise(res => setTimeout(res, Math.min(250, end - Date.now())));
}
// Re-sort the user's last test with the CURRENT saved rules (no re-testing, no extra proxycheck queries)
function rejudge(user) {
  const r = runs.get(user);
  if (!r || !r.done) return;
  r.rules = rulesFrom(settings);
  for (const it of r.items) if (it.status === 'done' || it.status === 'stopped') it.result = judge(it, r.rules, r.repOn);
}

function runState(user) {
  const r = runs.get(user);
  if (!r) return { run: null, curlProblem };
  return {
    curlProblem,
    run: {
      id: r.id, done: r.done, stopped: r.stopped, hits: r.hits, bad: r.bad, repOn: r.repOn,
      pcMessage: r.pcMessage, pcQueries: r.pcQueries, keyGiven: r.keyGiven,
      elapsed: Math.round((Date.now() - r.started) / 1000),
      // parts (incl. password) go only to the person who ran this test - they pasted / generated these proxies themselves
      items: r.items.map(it => ({ n: it.n, label: it.label, raw: it.raw, parts: it.parts, status: it.status, done: it.hits.length, result: it.result, seq: it.hits.map(h => h.ip || null) })),
    },
  };
}
function goodList(user, fmt) { const r = runs.get(user); return r ? r.items.filter(it => it.result && it.result.verdict === 'GOOD').map(it => formatProxy(it.raw, it.parts, fmt)).join('\r\n') : ''; }
function csv(user) {
  const r = runs.get(user);
  if (!r) return '';
  const q = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const head = ['#', 'Proxy', 'Verdict', 'Reasons', 'Speed (s)', 'Success %', 'Rotation', 'Unique IPs', 'Exit IPs (country / type / risk / flags)'];
  const rows = r.items.map(it => {
    const res = it.result;
    if (!res) return [it.n, it.raw, it.status, '', '', '', '', '', ''];
    const ipText = res.ipRows.map(x => `${x.ip}${x.info ? ` (${x.info.iso || '?'} / ${x.info.type || '?'} / risk ${x.info.risk ?? '?'}${x.info.flags.length ? ' / ' + x.info.flags.join('+') : ''})` : ''}`).join('; ');
    return [it.n, it.raw, res.verdict, res.reasons.join('; '), res.avg != null ? res.avg.toFixed(2) : '', res.success, res.rot.kind, res.rot.unique, ipText];
  });
  return [head, ...rows].map(row => row.map(q).join(',')).join('\r\n');
}

// ---------- login sessions ----------
const SESSION_COOKIE = 'pqc_session';
const SESSION_DAYS = 7;
const failedLogins = new Map(); // ip -> { count, first }
const b64u = s => Buffer.from(s).toString('base64url');
function sign(data) { return crypto.createHmac('sha256', secret.s).update(data).digest('hex'); }
function makeToken(name) {
  const data = `${b64u(name)}.${users[name].ver}.${Date.now() + SESSION_DAYS * 86400000}`;
  return data + '.' + sign(data);
}
function userFromToken(t) {
  const m = /^([A-Za-z0-9_-]+)\.(\d+)\.(\d{10,16})\.([0-9a-f]{64})$/.exec(t || '');
  if (!m || Number(m[3]) < Date.now()) return null;
  const data = `${m[1]}.${m[2]}.${m[3]}`;
  if (!crypto.timingSafeEqual(Buffer.from(sign(data), 'hex'), Buffer.from(m[4], 'hex'))) return null;
  const name = Buffer.from(m[1], 'base64url').toString();
  const u = users[name];
  if (!u || String(u.ver) !== m[2]) return null; // deleted, or password changed -> logged out
  return { name, role: u.role };
}
function getCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}
function clientIp(req) {
  const fwd = req.headers['x-real-ip'] || String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return (ONLINE && fwd) ? fwd : (req.socket.remoteAddress || '');
}
function tooManyAttempts(ip) {
  const f = failedLogins.get(ip);
  if (f && Date.now() - f.first > 15 * 60000) { failedLogins.delete(ip); return false; }
  return !!f && f.count >= 10;
}
function noteFailedAttempt(ip) {
  const f = failedLogins.get(ip) || { count: 0, first: Date.now() };
  f.count++; failedLogins.set(ip, f);
  if (failedLogins.size > 10000) failedLogins.clear();
}
const escHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function loginPage(error, username) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · Proxy Quality Checker</title><style>
:root{--bg:#f5f6f8;--card:#fff;--fg:#15171a;--mut:#6b7280;--bd:#e2e4e8;--acc:#2563eb;--bad:#b91c1c;--badbg:#fee2e2}
@media(prefers-color-scheme:dark){:root{--bg:#0f1113;--card:#181a1d;--fg:#e8e9eb;--mut:#9aa0a6;--bd:#2a2d31;--acc:#60a5fa;--bad:#f87171;--badbg:#3a1616}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Arial,sans-serif;padding:16px}
.card{width:100%;max-width:380px;background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:28px}
h1{font-size:21px;margin:0 0 4px}.m{color:var(--mut);font-size:13.5px;margin-bottom:20px}
label{font-size:13px;color:var(--mut);display:block;margin:12px 0 6px}
input{width:100%;padding:10px 12px;border:1px solid var(--bd);border-radius:9px;background:var(--bg);color:var(--fg);font:inherit}
input:focus{outline:2px solid var(--acc);outline-offset:1px}
button{width:100%;margin-top:18px;padding:11px;border:0;border-radius:9px;background:var(--acc);color:#fff;font:600 15px system-ui;cursor:pointer}
.err{background:var(--badbg);color:var(--bad);padding:9px 12px;border-radius:9px;font-size:13.5px;margin-bottom:6px}
</style></head><body><form class="card" method="post" action="/login">
<h1>Proxy Quality Checker</h1><div class="m">Sign in to continue</div>
${error ? `<div class="err">${escHtml(error)}</div>` : ''}
<label for="u">Username</label><input id="u" name="username" autocomplete="username" value="${escHtml(username || '')}" ${username ? '' : 'autofocus'} required>
<label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" ${username ? 'autofocus' : ''} required>
<button type="submit">Sign in</button></form></body></html>`;
}

// ---------- web page ----------
const PAGE = String.raw`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Proxy Quality Checker</title><style>
:root{--bg:#f5f6f8;--card:#fff;--fg:#15171a;--mut:#6b7280;--bd:#e2e4e8;--acc:#2563eb;--ok:#15803d;--okbg:#dcfce7;--bad:#b91c1c;--badbg:#fee2e2;--warn:#b45309;--warnbg:#fef3c7}
@media(prefers-color-scheme:dark){:root{--bg:#0f1113;--card:#181a1d;--fg:#e8e9eb;--mut:#9aa0a6;--bd:#2a2d31;--acc:#60a5fa;--ok:#4ade80;--okbg:#14321f;--bad:#f87171;--badbg:#3a1616;--warn:#fbbf24;--warnbg:#3a2e10}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif}
.w{max-width:1280px;margin:0 auto;padding:20px 16px}.c{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px;margin-bottom:14px}
h1{font-size:20px;margin:0}h2{font-size:15px;margin:0 0 8px}.m{color:var(--mut);font-size:12.5px}
.top{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}.who{font-size:13px;color:var(--mut)}.who b{color:var(--fg)}
textarea{width:100%;height:140px;font:13px ui-monospace,Consolas,monospace;padding:8px;border:1px solid var(--bd);border-radius:8px;background:var(--bg);color:var(--fg)}
.row{display:flex;flex-wrap:wrap;gap:14px;align-items:end;margin-top:10px}label.t{font-size:12.5px;color:var(--mut);display:block}
input,select{padding:6px 8px;border:1px solid var(--bd);border-radius:7px;background:var(--bg);color:var(--fg);font:inherit}
input:disabled,select:disabled{opacity:.75;cursor:not-allowed}
input[type=number]{width:80px}#target{width:220px}#key{width:300px}#countries{width:140px}
.chk{display:inline-flex;align-items:center;gap:4px;margin-right:12px;font-size:13.5px}
button{padding:8px 16px;border-radius:8px;border:0;background:var(--acc);color:#fff;font:600 14px system-ui;cursor:pointer}
button.sec{background:transparent;color:var(--fg);border:1px solid var(--bd)}button.del{background:transparent;color:var(--bad);border:1px solid var(--bd);padding:4px 10px;font-size:12.5px}
button.small{padding:4px 10px;font-size:12.5px}button:disabled{opacity:.5;cursor:default}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:800px){.grid{grid-template-columns:1fr}}
.sum{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.pill{padding:6px 12px;border-radius:999px;border:1px solid var(--bd);font-weight:600;cursor:pointer;background:transparent;color:var(--fg);font-size:13.5px}
.pill.on{outline:2px solid var(--acc)}.good{color:var(--ok)}.badc{color:var(--bad)}
.ov{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--bd);vertical-align:top}
th{font-size:12px;color:var(--mut);font-weight:600}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.tag{display:inline-block;padding:2px 9px;border-radius:6px;font-weight:700;font-size:12.5px}.tag.G{background:var(--okbg);color:var(--ok)}.tag.B{background:var(--badbg);color:var(--bad)}
.tag.A{background:var(--warnbg);color:var(--warn)}.tag.U{border:1px solid var(--bd);color:var(--mut)}
.b{display:inline-block;width:14px;height:14px;border-radius:3px;margin:1px;vertical-align:middle}
.b.e{background:repeating-linear-gradient(45deg,var(--bad),var(--bad) 2px,transparent 2px,transparent 4px);border:1px solid var(--bad)}
.ipl{font-size:12px;line-height:1.6}.x{color:var(--bad)}.y{color:var(--ok)}
.note{padding:8px 12px;border-radius:8px;background:var(--badbg);color:var(--bad);margin-top:8px}
.lock{padding:8px 12px;border-radius:8px;background:var(--warnbg);color:var(--warn);font-size:13px;margin-bottom:12px}
.saved{font-size:12.5px;color:var(--ok);margin-left:8px}.keyok{padding:8px 12px;border-radius:8px;background:var(--okbg);color:var(--ok);font-size:13px;display:inline-block}
.hide{display:none!important}
.gen input:not([type]){width:150px}#gCountry{max-width:220px}
table.res td{vertical-align:middle;white-space:nowrap}table.res td.rs{white-space:normal;min-width:260px}
.cv{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}td.u .cv{display:inline-block;max-width:260px;overflow:hidden;text-overflow:ellipsis;vertical-align:middle}
button.cp{background:transparent;color:var(--mut);border:0;padding:2px 6px;font-size:14px;margin-left:2px}button.cp:hover{color:var(--acc)}
button.cpall{background:transparent;color:var(--acc);border:0;padding:2px 6px;font-size:13px}button.done{color:var(--ok)!important}
.seg{display:inline-flex;border:1px solid var(--bd);border-radius:8px;overflow:hidden}.seg button{background:transparent;color:var(--mut);border:0;border-radius:0;padding:5px 12px;font-size:12.5px}.seg button.on{background:var(--acc);color:#fff}
.hb{max-width:120px;white-space:normal;line-height:1}table.acc{margin:4px 0 0}table.acc td,table.acc th{padding:5px 6px;vertical-align:middle}
</style></head><body><div class="w">
<div class="c top"><div><h1>Proxy Quality Checker</h1><div class="m">Tests many proxies at once, checks each exit IP on proxycheck.io, and sorts them into GOOD and BAD.</div></div>
<div class="who" id="who"></div></div>

<div class="lock hide" id="lockNote">Settings are managed by the admin. You can see them, but only the admin can change them.</div>

<div class="c gen" id="genCard"><h2>Generate proxies <span class="m">from Geonode or FloppyData</span> <span class="saved" id="gSaved"></span></h2>
<div class="lock hide" id="gLockNote">IP changes, rotating interval, protocol, state, city, ZIP, ASN and OS are set by the admin. You can choose the provider, sub-user, country, proxy type and how many.</div>
<div class="row" style="margin-top:0">
<div><label class="t">Provider</label><select id="gProvider"><option value="geonode">Geonode</option><option value="floppydata">FloppyData</option></select></div>
<div><label class="t">Sub-user</label><select id="gAccount"></select></div>
<div><label class="t">Country</label><select id="gCountry"></select></div>
<div><label class="t">Proxy type</label><select id="gType"><option value="any">Any</option><option value="residential">Residential</option><option value="mobile">Mobile</option><option value="datacenter">Datacenter</option></select></div>
<div><label class="t">IP changes</label><select id="gChange"><option value="request">Every request (rotating)</option><option value="minutes">Every … minutes (rotating interval)</option><option value="sticky">Keep same IP (sticky)</option></select></div>
<div id="gMinWrap"><label class="t">Rotating interval (minutes)</label><input id="gMinutes" type="number" value="10" min="1" max="1440"></div>
<div><label class="t">Protocol</label><select id="gProtocol"><option value="any">Any</option><option value="http">HTTP</option><option value="https">HTTPS</option><option value="socks5">SOCKS5</option></select></div>
<div><label class="t">How many</label><input id="gCount" type="number" value="10" min="1" max="200"></div>
</div>
<div class="row">
<div><label class="t">State</label><input id="gState" placeholder="Any"></div>
<div><label class="t">City</label><input id="gCity" placeholder="Any"></div>
<div><label class="t">ZIP</label><input id="gZip" placeholder="Any"></div>
<div><label class="t">ASN / ISP number</label><input id="gAsn" placeholder="Any"></div>
<div><label class="t">OS</label><select id="gOs"><option value="">Any</option><option value="windows">Windows</option><option value="android">Android</option><option value="ios">iOS</option><option value="mac">macOS</option></select></div>
</div>
<div class="m" style="margin-top:8px">Empty / Any = the provider picks a random one for every proxy. To spread proxies, type several values separated by commas (e.g. <span class="mono">California, Texas, Florida</span>): each proxy gets a random one. <span id="gNote"></span></div>
<div class="row"><button id="gGo">Generate &amp; test</button><button id="gOnly" class="sec">Generate only</button><button id="gAdd" class="sec" title="Keep the proxies already in the list and add these below them">Add to list</button><span id="gMsg" class="m"></span></div>
<div id="gWarn"></div>
</div>

<div class="c"><h2>1. Your proxies</h2>
<label class="t">One per line: <span class="mono">host:port</span> · <span class="mono">host:port:user:pass</span> · <span class="mono">user:pass@host:port</span> · <span class="mono">socks5://user:pass@host:port</span></label>
<textarea id="proxies" placeholder="1.2.3.4:8080&#10;proxy.geonode.io:9000:myuser:mypass&#10;socks5://user:pass@5.6.7.8:1080"></textarea>
<div class="row">
<div><label class="t">Proxy type (if not written)</label><select id="type"><option value="http">HTTP / HTTPS</option><option value="socks5">SOCKS5</option></select></div>
<div><label class="t">Hits per proxy</label><input class="S" id="hits" type="number" min="1" max="50"></div>
<div><label class="t">Wait between hits (sec)</label><input class="S" id="delay" type="number" min="0" max="600"></div>
<div><label class="t">Give up after (sec)</label><input class="S" id="timeout" type="number" min="3" max="120"></div>
<div><label class="t">IP-check address</label><input class="S" id="target"></div>
</div></div>

<div class="grid">
<div class="c"><h2>2. proxycheck.io <span class="saved" id="saved2"></span></h2>
<label class="chk"><input class="S" type="checkbox" id="reputation"> Check IP quality on proxycheck.io</label>
<div class="row" id="keyAdmin"><div><label class="t">API key (from your proxycheck.io dashboard)</label><input id="key" type="password" autocomplete="off"></div>
<button class="sec small" id="saveKey">Save key</button><button class="del hide" id="removeKey">Remove key</button></div>
<div class="row hide" id="keyUser"><span id="keyUserText"></span></div>
<div class="m" style="margin-top:8px">Free key = 1,000 IP checks per day (shared by all users). Without a key = 100 per day. Each unique exit IP uses 1 check (repeats within 1 hour are free). <span id="usageText"></span></div></div>

<div class="c"><h2>3. What counts as a GOOD proxy <span class="saved" id="saved3"></span></h2>
<div class="row" style="margin-top:0">
<div><label class="t">Max speed (sec)</label><input class="S" id="maxSpeed" type="number" step="0.5" min="0.1"></div>
<div><label class="t">Min hits that work (%)</label><input class="S" id="minSuccess" type="number" min="0" max="100"></div>
<div><label class="t">Max risk score (0–100)</label><input class="S" id="maxRisk" type="number" min="0" max="100"></div>
<div><label class="t">Min clean IPs (%)</label><input class="S" id="minClean" type="number" min="0" max="100"></div>
</div>
<div style="margin-top:10px"><label class="t">Reject IPs flagged as</label>
<label class="chk"><input class="S" type="checkbox" name="flag" value="proxy"> Proxy</label><label class="chk"><input class="S" type="checkbox" name="flag" value="vpn"> VPN</label><label class="chk"><input class="S" type="checkbox" name="flag" value="tor"> TOR</label><label class="chk"><input class="S" type="checkbox" name="flag" value="hosting"> Hosting/datacenter</label><label class="chk"><input class="S" type="checkbox" name="flag" value="compromised"> Compromised</label><label class="chk"><input class="S" type="checkbox" name="flag" value="scraper"> Scraper</label></div>
<div style="margin-top:8px"><label class="t">Allowed connection types</label>
<label class="chk"><input class="S" type="checkbox" name="ctype" value="Residential"> Residential</label><label class="chk"><input class="S" type="checkbox" name="ctype" value="Wireless"> Mobile (Wireless)</label><label class="chk"><input class="S" type="checkbox" name="ctype" value="Business"> Business</label><label class="chk"><input class="S" type="checkbox" name="ctype" value="Hosting"> Hosting</label></div>
<div class="row"><div><label class="t">Only these countries (optional)</label><input class="S" id="countries" placeholder="e.g. US, GB"></div>
<button id="apply" class="sec" disabled title="Re-sort your last test with the current rules, no re-testing">Apply rules to last test</button></div>
</div></div>

<div class="c hide" id="provCard"><h2>Proxy providers (admin only)</h2>
<div class="m">Copy the <b>username</b> and <b>password</b> from your provider dashboard. For the username, use the part that comes before <span class="mono">-type-</span> or <span class="mono">-country-</span> in an example proxy from the dashboard. Users never see these here, but every generated proxy contains them (a proxy cannot work without them), so a separate sub-user for this tool is a good idea.</div>
<div class="grid" style="margin-top:12px" id="provGrid"></div></div>

<div class="c hide" id="usersCard"><h2>Users <span class="m" id="usersMsg"></span></h2>
<div class="ov"><table id="usersTable"></table></div>
<div class="row"><div><label class="t">New username</label><input id="newUser" autocomplete="off" style="width:180px"></div>
<div><label class="t">Password (min 8)</label><input id="newPass" type="text" autocomplete="off" style="width:200px"></div>
<button id="addUser">Add user</button></div>
<div class="m" style="margin-top:8px">Users can run tests and see the settings, but cannot change them. The admin password can only be changed with the server install script.</div></div>

<div class="c hide" id="histCard"><h2>Usage history <span class="m">proxycheck.io checks per user, per day</span></h2>
<div class="row" style="margin-top:0"><span class="seg" id="histQuick"><button data-q="0">Today</button><button data-q="1">Yesterday</button><button data-q="7" class="on">Last 7 days</button><button data-q="30">Last 30 days</button><button data-q="m">This month</button><button data-q="all">All</button></span>
<div><label class="t">From</label><input type="date" id="hFrom"></div><div><label class="t">To</label><input type="date" id="hTo"></div><button class="sec small" id="hGo">Show</button></div>
<div id="histOut" style="margin-top:12px"></div>
<div class="m" style="margin-top:8px">Dates are in UTC (India time minus 5:30). History is kept for about 13 months.</div></div>

<div class="c"><div class="row" style="margin-top:0"><button id="go">Start test</button><button id="stop" class="sec" disabled>Stop</button>
<select id="fmt" title="Format for copying / downloading GOOD proxies"><option value="original">Copy format: as in the list</option><option value="url">protocol://user:pass@host:port</option><option value="hpup">host:port:user:pass</option><option value="uphp">user:pass@host:port</option></select>
<button id="copy" class="sec" disabled>Copy GOOD proxies</button><button id="dlgood" class="sec" disabled>Download GOOD list (.txt)</button><button id="dl" class="sec" disabled>Download full report (Excel)</button></div></div>
<div id="out"></div>
</div><script>
const $=id=>document.getElementById(id);
const PAL=['#2563eb','#dc2626','#16a34a','#d97706','#7c3aed','#0891b2','#db2777','#65a30d','#9333ea','#ea580c','#0d9488','#be123c'];
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const st={get(k){try{return localStorage.getItem('pqc_'+k)}catch(e){return null}},set(k,v){try{localStorage.setItem('pqc_'+k,v)}catch(e){}}};
const NUM=['hits','delay','timeout','maxSpeed','minSuccess','maxRisk','minClean'];
let ME={name:'',role:'admin',auth:false},timer=null,filter='all',last=null,curlProblem='';
async function api(u,b){const r=await fetch(u,b===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)});
 if(r.status===401){location.href='/login';throw new Error('login')}return r.json()}
const isAdmin=()=>ME.role==='admin';
function fillSettings(s){for(const k of NUM)$(k).value=s[k];$('target').value=s.target;$('countries').value=s.countries||'';$('reputation').checked=!!s.reputation;
 document.querySelectorAll('input[name=flag]').forEach(c=>c.checked=s.flags.includes(c.value));
 document.querySelectorAll('input[name=ctype]').forEach(c=>c.checked=s.types.includes(c.value));
 if(isAdmin()){$('key').value='';$('key').placeholder=s.keySet?'Saved ('+s.keyHint+') - type a new key to replace':'xxxxxx-xxxxxx-xxxxxx-xxxxxx';$('removeKey').classList.toggle('hide',!s.keySet)}
 else{$('keyUserText').innerHTML=s.keySet?'<span class="keyok">✔ API key saved by admin</span>':'<span class="m">No API key saved by admin (limited to 100 checks per day)</span>'}
 $('usageText').textContent=s.usageToday!=null?'Used today: '+s.usageToday+' checks.':''}
function collect(){const o={};for(const k of NUM)o[k]=$(k).value;o.target=$('target').value;o.countries=$('countries').value;o.reputation=$('reputation').checked;
 o.flags=[...document.querySelectorAll('input[name=flag]:checked')].map(c=>c.value);o.types=[...document.querySelectorAll('input[name=ctype]:checked')].map(c=>c.value);return o}
let saveT=null;
function flash(){for(const id of ['saved2','saved3']){$(id).textContent='✔ Saved';setTimeout(()=>$(id).textContent='',1500)}}
function queueSave(){if(!isAdmin())return;clearTimeout(saveT);saveT=setTimeout(async()=>{const s=await api('/api/settings',collect());fillKeepTyping(s);flash()},500)}
function fillKeepTyping(s){const a=document.activeElement;if(a&&a.classList.contains('S'))return; fillSettings(s)}
document.querySelectorAll('.S').forEach(el=>{el.addEventListener('input',queueSave);el.addEventListener('change',queueSave)});
$('saveKey').onclick=async()=>{const k=$('key').value.trim();if(!k){alert('Type or paste the API key first.');return}fillSettings(await api('/api/settings',{key:k}));flash()};
$('removeKey').onclick=async()=>{if(!confirm('Remove the saved proxycheck.io key?'))return;fillSettings(await api('/api/settings',{removeKey:true}));flash()};
async function loadUsers(){if(!isAdmin()||!ME.auth)return;const j=await api('/api/users');
 $('usersTable').innerHTML='<tr><th>Username</th><th>Role</th><th>Created</th><th>proxycheck checks today</th><th></th></tr>'+j.users.map(u=>'<tr><td><b>'+esc(u.name)+'</b></td><td><span class="tag '+(u.role==='admin'?'A':'U')+'">'+u.role+'</span></td><td class="m">'+esc((u.created||'').slice(0,10))+'</td><td>'+u.today+'</td><td>'+
 (u.role==='admin'?'':'<button class="sec small" data-pw="'+esc(u.name)+'">New password</button> <button class="del" data-del="'+esc(u.name)+'">Delete</button>')+'</td></tr>').join('');
 document.querySelectorAll('[data-del]').forEach(b=>b.onclick=async()=>{if(!confirm('Delete user "'+b.dataset.del+'"? They will be logged out.'))return;const r=await api('/api/users/delete',{username:b.dataset.del});if(r.error)alert(r.error);loadUsers()});
 document.querySelectorAll('[data-pw]').forEach(b=>b.onclick=async()=>{const p=prompt('New password for "'+b.dataset.pw+'" (min 8 characters):');if(!p)return;const r=await api('/api/users/password',{username:b.dataset.pw,password:p});alert(r.error||'Password changed. Tell the user their new password.');loadUsers()})}
const dstr=d=>d.toISOString().slice(0,10);
function histRange(q){const t=new Date();let f=new Date(t),to=new Date(t);
 if(q==='all')return['',''];if(q==='m')f=new Date(Date.UTC(t.getUTCFullYear(),t.getUTCMonth(),1));
 else if(q==='1'){f.setUTCDate(f.getUTCDate()-1);to=new Date(f)}else if(q!=='0')f.setUTCDate(f.getUTCDate()-(+q-1));return[dstr(f),dstr(to)]}
async function loadHist(){const j=await api('/api/users/usage?from='+$('hFrom').value+'&to='+$('hTo').value);
 const max=Math.max(1,...j.totals.map(x=>x.checks)),sum=j.totals.reduce((a,x)=>a+x.checks,0);
 if(!j.days.length){$('histOut').innerHTML='<div class="m">No checks in this period.</div>';return}
 const names=j.totals.map(x=>x.name);
 $('histOut').innerHTML='<div class="grid"><div><label class="t">Who used it most ('+sum+' checks in total)</label><table><tr><th>#</th><th>User</th><th>Checks</th><th style="width:45%"></th></tr>'+
  j.totals.map((x,i)=>'<tr><td class="m">'+(i+1)+'</td><td><b>'+esc(x.name)+'</b></td><td>'+x.checks+'</td><td><div style="background:var(--acc);height:10px;border-radius:5px;width:'+Math.max(2,Math.round(x.checks/max*100))+'%"></div></td></tr>').join('')+'</table></div>'+
  '<div class="ov"><label class="t">Day by day</label><table><tr><th>Date</th><th>Total</th>'+names.map(n=>'<th>'+esc(n)+'</th>').join('')+'</tr>'+
  j.days.map(d=>'<tr><td>'+d.day+'</td><td><b>'+d.total+'</b></td>'+names.map(n=>'<td>'+(d.byUser[n]||'<span class="m">0</span>')+'</td>').join('')+'</tr>').join('')+'</table></div></div>'}
document.querySelectorAll('#histQuick [data-q]').forEach(b=>b.onclick=()=>{document.querySelectorAll('#histQuick button').forEach(x=>x.classList.toggle('on',x===b));[$('hFrom').value,$('hTo').value]=histRange(b.dataset.q);loadHist()});
$('hGo').onclick=()=>{document.querySelectorAll('#histQuick button').forEach(x=>x.classList.remove('on'));loadHist()};
$('addUser').onclick=async()=>{const r=await api('/api/users',{username:$('newUser').value.trim(),password:$('newPass').value});if(r.error){alert(r.error);return}
 $('usersMsg').textContent='User "'+$('newUser').value.trim()+'" added.';setTimeout(()=>$('usersMsg').textContent='',4000);$('newUser').value='';$('newPass').value='';loadUsers()};
$('go').onclick=async()=>{st.set('type',$('type').value);const j=await api('/api/start',{proxies:$('proxies').value,type:$('type').value});if(j.error){alert(j.error);return}filter='all';poll()};
$('stop').onclick=()=>api('/api/stop',{});
$('apply').onclick=async()=>{await api('/api/rejudge',{});poll()};
$('dl').onclick=()=>{location.href='/api/csv'};
$('dlgood').onclick=()=>{location.href='/api/good?fmt='+$('fmt').value};
$('fmt').onchange=()=>st.set('fmt',$('fmt').value);
$('copy').onclick=async()=>{const t=await (await fetch('/api/good?view=1&fmt='+$('fmt').value)).text();if(!t){alert('No GOOD proxies yet.');return}
 try{await navigator.clipboard.writeText(t);$('copy').textContent='Copied '+t.split('\n').length+'!';setTimeout(()=>$('copy').textContent='Copy GOOD proxies',2000)}catch(e){prompt('Copy these:',t)}};
// ----- proxy generator
let PV={};
const GF=['gProvider','gCountry','gType','gChange','gMinutes','gProtocol','gCount','gState','gCity','gZip','gAsn','gOs'];
function genUi(){const fl=$('gProvider').value==='floppydata',c=PV[$('gProvider').value]||{};
 $('gZip').disabled=fl;$('gOs').disabled=fl;$('gZip').title=$('gOs').title=fl?'Not offered by FloppyData':'';
 $('gType').querySelector('option[value=mobile]').disabled=!fl;if(!fl&&$('gType').value==='mobile')$('gType').value='any';
 const noCountry=$('gCountry').value==='any';for(const id of ['gState','gCity','gZip','gAsn'])if(!(fl&&id==='gZip'))$(id).disabled=noCountry;
 $('gMinWrap').style.display=$('gChange').value==='minutes'?'':'none';
 $('gMinutes').max=fl?60:1440;$('gMinutes').min=fl?1:3;
 $('gNote').textContent=fl?'FloppyData: no ZIP or OS targeting; state OR city (not both); interval 1-60 minutes.':'Geonode: no mobile proxies; ZIP overrides state/city/ASN; interval 3-1440 minutes.';
 const ok=!!c.configured;$('gGo').disabled=$('gOnly').disabled=$('gAdd').disabled=$('gAccount').disabled=!ok;
 if(!isAdmin())for(const id of Object.values(LK))$(id).disabled=true;
 $('gMsg').innerHTML=ok?'':'<span class="x">'+($('gProvider').value==='geonode'?'Geonode':'FloppyData')+' is not set up yet'+(isAdmin()?' - add it under Proxy providers below.':' - ask the admin.')+'</span>'}
const LK={change:'gChange',minutes:'gMinutes',protocol:'gProtocol',state:'gState',city:'gCity',zip:'gZip',asn:'gAsn',os:'gOs'};
let GL={};
function applyLock(){for(const [k,id] of Object.entries(LK))if(GL[k]!==undefined)$(id).value=GL[k];
 if(!isAdmin()){for(const id of Object.values(LK))$(id).disabled=true;$('gLockNote').classList.remove('hide')}}
async function saveLock(){const o={};for(const [k,id] of Object.entries(LK))o[k]=$(id).value;const j=await api('/api/genlock',o);if(j.genLock){GL=j.genLock;$('gSaved').textContent='✔ Saved for all users';setTimeout(()=>$('gSaved').textContent='',1500)}}
GF.forEach(id=>$(id).addEventListener('change',()=>{st.set(id,$(id).value);if(id==='gProvider')fillAccounts();if(isAdmin()&&Object.values(LK).includes(id))saveLock();genUi()}));
$('gAccount').onchange=()=>st.set('gAccount_'+$('gProvider').value,$('gAccount').value);
async function generate(andTest,append){const b={};for(const id of GF)b[id.slice(1).toLowerCase()]=$(id).value;b.account=$('gAccount').value;
 const j=await api('/api/generate',b);
 if(j.error){$('gWarn').innerHTML='<div class="note">'+esc(j.error)+'</div>';return}
 $('gWarn').innerHTML=(j.warnings||[]).map(w=>'<div class="lock" style="margin:8px 0 0">'+esc(w)+'</div>').join('');
 const keep=append?$('proxies').value.split('\n').map(x=>x.trim()).filter(x=>x&&!x.startsWith('#')&&!/^(1\.2\.3\.4|proxy\.geonode\.io:9000:myuser|socks5:\/\/user:pass@5\.6\.7\.8)/.test(x)):[];
 $('proxies').value=keep.concat(j.lines).join('\n');st.set('proxies',$('proxies').value);$('fmt').value='original';
 $('gMsg').textContent=append?j.lines.length+' proxies added. The list now has '+(keep.length+j.lines.length)+'. Change the options and add more, then click Start test.':j.lines.length+' proxies generated and put in the list below.';
 if(andTest)$('go').click()}
$('gGo').onclick=()=>generate(true,false);$('gOnly').onclick=()=>generate(false,false);$('gAdd').onclick=()=>generate(false,true);
const PF={geonode:[['host','Host','text'],['rotPort','Rotating port (HTTP)','number'],['stickyPort','Sticky port (HTTP)','number'],['stickySocksPort','Sticky port (SOCKS5)','number'],['rotSocksPort','Rotating port (SOCKS5, optional)','number']],
 floppydata:[['host','Host','text'],['httpPort','HTTP port','number'],['httpsPort','HTTPS port','number'],['socksPort','SOCKS5 port','number']]};
const PN={geonode:'Geonode',floppydata:'FloppyData'};
function provChanged(j,k,msg){PV=j.providers;fillProviders();fillAccounts();genUi();if(msg)$('pmsg_'+k).innerHTML=msg}
function fillProviders(){if(!isAdmin())return;
 $('provGrid').innerHTML=Object.keys(PF).map(k=>{const P=PV[k],acc=P.accounts||[];
  return '<div><h2>'+PN[k]+' '+(P.configured?'<span class="tag G">'+acc.length+' sub-user'+(acc.length===1?'':'s')+'</span>':'<span class="tag U">not set up</span>')+'</h2>'+
  '<label class="t">Sub-users (each has its own proxy username and password)</label>'+
  (acc.length?'<table class="acc"><tr><th>Name</th><th>Proxy username</th><th>Password</th><th></th></tr>'+acc.map(a=>'<tr><td><b>'+esc(a.name)+'</b></td><td class="mono">'+esc(a.user)+'</td><td class="m">'+(a.passSet?'•••••• saved':'<span class="x">missing</span>')+'</td><td style="white-space:nowrap">'+
   '<button class="sec small" data-atest="'+k+'|'+a.id+'">Test</button> <button class="sec small" data-aedit="'+k+'|'+a.id+'">Edit</button> <button class="del" data-adel="'+k+'|'+a.id+'">Delete</button></td></tr>').join('')+'</table>':'<div class="m">No sub-users yet - add one below.</div>')+
  '<div class="row"><input type="hidden" id="an_'+k+'_id"><div><label class="t">Name (optional)</label><input id="an_'+k+'_name" autocomplete="off" style="width:120px" placeholder="e.g. Team A"></div>'+
  '<div><label class="t">Proxy username</label><input id="an_'+k+'_user" autocomplete="off" style="width:190px" placeholder="'+(k==='geonode'?'geonode_xxxx':'user-xxxx')+'"></div>'+
  '<div><label class="t">Proxy password</label><input id="an_'+k+'_pass" type="password" autocomplete="new-password" style="width:170px"></div>'+
  '<button class="small" data-aadd="'+k+'" id="an_'+k+'_btn">Add sub-user</button><button class="sec small hide" id="an_'+k+'_cancel">Cancel</button></div>'+
  '<div style="margin-top:6px"><span class="m" id="pmsg_'+k+'"></span></div>'+
  (k==='floppydata'?'<div class="row"><div><label class="t">Or add one automatically with your FloppyData API key (app.floppydata.com/api-keys)</label><input id="fdApiKey" type="password" autocomplete="off" style="width:260px" placeholder="API key"></div><button class="sec small" id="fdApiBtn">Add from API key</button></div>':'')+
  '<details style="margin-top:10px"><summary class="m">Address and ports (normally no need to change)</summary><div class="row" style="margin-top:4px">'+
  PF[k].map(([f,l,t])=>'<div><label class="t">'+l+'</label><input id="pv_'+k+'_'+f+'" type="'+t+'" autocomplete="off" style="width:'+(t==='number'?'110px':'200px')+'" value="'+esc(P[f])+'"></div>').join('')+
  '<button class="sec small" data-psave="'+k+'">Save</button></div></details></div>'}).join('');
 if($('fdApiBtn'))$('fdApiBtn').onclick=async()=>{$('pmsg_floppydata').textContent='Asking FloppyData…';const j=await api('/api/providers/floppy-api',{apiKey:$('fdApiKey').value});
  if(j.error){$('pmsg_floppydata').innerHTML='<span class="x">'+esc(j.error)+'</span>';return}provChanged(j,'floppydata','<span class="y">✔ Sub-user added from the API. Click Test next to it.</span>')};
 const resetForm=k=>{for(const f of ['id','name','user','pass'])$('an_'+k+'_'+f).value='';$('an_'+k+'_btn').textContent='Add sub-user';$('an_'+k+'_cancel').classList.add('hide');$('an_'+k+'_pass').placeholder=''};
 document.querySelectorAll('[data-aadd]').forEach(b=>{const k=b.dataset.aadd;$('an_'+k+'_cancel').onclick=()=>resetForm(k);
  b.onclick=async()=>{const o={provider:k};for(const f of ['id','name','user','pass'])o[f]=$('an_'+k+'_'+f).value;
   const j=await api('/api/providers/account',o);if(j.error){$('pmsg_'+k).innerHTML='<span class="x">'+esc(j.error)+'</span>';return}
   provChanged(j,k,'<span class="y">✔ Saved. Click Test next to the sub-user to check it.</span>')}});
 document.querySelectorAll('[data-aedit]').forEach(b=>b.onclick=()=>{const [k,id]=b.dataset.aedit.split('|'),a=PV[k].accounts.find(x=>x.id===id);
  $('an_'+k+'_id').value=id;$('an_'+k+'_name').value=a.name;$('an_'+k+'_user').value=a.user;$('an_'+k+'_pass').value='';$('an_'+k+'_pass').placeholder='Saved - type to replace';
  $('an_'+k+'_btn').textContent='Update sub-user';$('an_'+k+'_cancel').classList.remove('hide');$('an_'+k+'_name').focus()});
 document.querySelectorAll('[data-adel]').forEach(b=>b.onclick=async()=>{const [k,id]=b.dataset.adel.split('|'),a=PV[k].accounts.find(x=>x.id===id);
  if(!confirm('Remove sub-user "'+a.name+'" from this tool? (It stays in your '+PN[k]+' account.)'))return;provChanged(await api('/api/providers/account/delete',{provider:k,id}),k,'<span class="y">✔ Removed</span>')});
 document.querySelectorAll('[data-atest]').forEach(b=>b.onclick=async()=>{const [k,id]=b.dataset.atest.split('|'),a=PV[k].accounts.find(x=>x.id===id);
  $('pmsg_'+k).textContent='Testing "'+a.name+'"…';const j=await api('/api/providers/test',{provider:k,account:id});
  $('pmsg_'+k).innerHTML=j.ok?'<span class="y">✔ "'+esc(a.name)+'" works! Exit IP '+esc(j.ip)+'</span>':'<span class="x">"'+esc(a.name)+'": '+esc(j.error)+'</span>'});
 document.querySelectorAll('[data-psave]').forEach(b=>b.onclick=async()=>{const k=b.dataset.psave,o={};for(const [f] of PF[k])o[f]=$('pv_'+k+'_'+f).value;
  const j=await api('/api/providers',{[k]:o});if(j.error){$('pmsg_'+k).innerHTML='<span class="x">'+esc(j.error)+'</span>';return}
  provChanged(j,k,'<span class="y">✔ Address and ports saved</span>')})}
function fillAccounts(){const k=$('gProvider').value,acc=(PV[k]&&PV[k].accounts)||[],cur=st.get('gAccount_'+k)||'all';
 $('gAccount').innerHTML=(acc.length>1?'<option value="all">All sub-users (random per proxy)</option>':'')+acc.map(a=>'<option value="'+esc(a.id)+'">'+esc(a.name)+'</option>').join('')||'<option value="all">-</option>';
 $('gAccount').value=acc.some(a=>a.id===cur)?cur:$('gAccount').options[0].value}
async function loadProviders(){const j=await api('/api/providers');PV=j.providers;
 if(!$('gCountry').options.length)$('gCountry').innerHTML='<option value="any">Any</option>'+j.countries.map(c=>'<option value="'+c[0]+'">'+esc(c[1])+' ('+c[0]+')</option>').join('');
 for(const id of GF){const v=st.get(id);if(v!==null)$(id).value=v}
 GL=j.genLock||{};applyLock();fillAccounts();genUi();fillProviders()}

async function poll(){clearTimeout(timer);const j=await api('/api/status');last=j.run;curlProblem=j.curlProblem||'';render();if(j.run&&!j.run.done)timer=setTimeout(poll,1000)}
function ipLine(x,col){const i=x.info;const mark=x.problems===null?'':(x.problems.length?'<span class="x">✘ '+esc(x.problems.join(', '))+'</span>':'<span class="y">✔ clean</span>');
 const det=i?[i.iso&&(i.iso+(i.city?' '+i.city:'')),i.type,i.risk!=null&&'risk '+i.risk,i.flags.length&&i.flags.join('+'),i.provider].filter(Boolean).map(esc).join(' · '):'<span class="m">not checked</span>';
 return '<div><span class="b" style="background:'+col+';width:10px;height:10px"></span><span class="mono">'+esc(x.ip)+'</span>'+(x.count>1?' ×'+x.count:'')+' — '+det+' '+mark+'</div>'}
function render(){const r=last;const warn=curlProblem?'<div class="c"><div class="note">'+esc(curlProblem)+'</div></div>':'';if(!r){$('out').innerHTML=warn;return}
 $('go').disabled=!r.done;$('stop').disabled=r.done;$('apply').disabled=!r.done;for(const b of ['copy','dlgood','dl'])$(b).disabled=false;
 const fin=r.items.filter(i=>i.result);const good=fin.filter(i=>i.result.verdict==='GOOD').length,bad=fin.length-good;
 let h='<div class="c"><div class="sum"><span class="m">'+(r.done?(r.stopped?'Stopped':'Finished'):'Testing…')+' · '+fin.length+' / '+r.items.length+' proxies · '+r.elapsed+'s'+(r.repOn?' · proxycheck checks used: '+r.pcQueries:'')+'</span>'+
 '<button class="pill '+(filter==='all'?'on':'')+'" data-f="all">All: '+r.items.length+'</button><button class="pill good '+(filter==='GOOD'?'on':'')+'" data-f="GOOD">GOOD: '+good+'</button><button class="pill badc '+(filter==='BAD'?'on':'')+'" data-f="BAD">BAD: '+bad+'</button>'+
 '<span style="flex:1"></span><span class="seg"><button class="'+(view==='table'?'on':'')+'" data-v="table">As table</button><button class="'+(view==='list'?'on':'')+'" data-v="list">As list</button></span>'+
 '<button class="sec small" id="copyShown">⧉ Copy all</button><button class="sec small" id="dlShown">⤓ Download</button></div>'+
 (r.pcMessage?'<div class="note">'+esc(r.pcMessage)+'</div>':'')+
 (r.repOn&&!r.keyGiven?'<div class="m" style="margin-top:6px">No proxycheck.io key saved: limited to 100 IP checks per day.</div>':'')+
 (r.bad.length?'<div class="note">Could not read these lines: '+r.bad.map(esc).join(', ')+'</div>':'')+'</div>';
 SHOWN=r.items.filter(it=>filter==='all'||(it.result&&it.result.verdict===filter));
 if(view==='list'){h+='<div class="c"><textarea readonly id="listBox" style="height:320px">'+esc(SHOWN.map(fmtItem).join('\n'))+'</textarea></div>';$('out').innerHTML=warn+h;wireRes();return}
 h+='<div class="c ov"><table class="res"><tr><th>#</th><th>Hostname</th><th>Port</th><th>Username</th><th>Password</th><th>Hits</th><th>Result</th><th></th></tr>';
 SHOWN.forEach((it,i)=>{const p=it.parts||{},res=it.result;
  const col={};let ci=0;for(const ip of it.seq)if(ip&&!(ip in col))col[ip]=PAL[ci++%PAL.length];
  const boxes=it.seq.map((ip,n)=>ip?'<span class="b" style="background:'+col[ip]+'" title="Hit '+(n+1)+': '+esc(ip)+'"></span>':'<span class="b e" title="Hit '+(n+1)+': failed"></span>').join('');
  const hitsCell='<td><div class="hb">'+boxes+'</div><div class="m">'+it.done+'/'+r.hits+' hits'+(res?' · '+res.success+'% worked':'')+'</div></td>';
  const cell=(f,v,cls)=>v?'<td class="'+(cls||'')+'"><span class="cv"'+(f==='user'?' title="'+esc(v)+'"':'')+'>'+esc(v)+'</span><button class="cp" data-i="'+i+'" data-k="'+f+'" title="Copy">⧉</button></td>':'<td class="m">—</td>';
  let out;
  if(!res)out='<span class="m">'+(it.status==='running'?'Testing '+it.done+'/'+r.hits+'…':'Waiting…')+'</span>';
  else{const ip0=res.ipRows[0],inf=ip0&&ip0.info,loc=[inf&&inf.iso,inf&&inf.region,inf&&inf.city,ip0&&ip0.ip].filter(Boolean).map(esc).join(', ')+(res.ipRows.length>1?' <span class="m">+'+(res.ipRows.length-1)+' more IPs</span>':'');
   const sub=[inf&&inf.type,res.avg!=null&&res.avg.toFixed(1)+'s',res.rot&&res.rot.kind,inf&&inf.provider].filter(Boolean).map(esc).join(' · ');
   out=res.verdict==='GOOD'?'<span class="y">✔ '+(loc||'Works')+'</span>':'<span class="tag B">BAD</span> <span class="x">'+res.reasons.map(esc).join(', ')+'</span>'+(loc?'<div class="m">'+loc+'</div>':'');
   if(sub)out+='<div class="m">'+sub+'</div>'}
  h+='<tr><td class="m">'+it.n+'</td>'+cell('host',p.host)+cell('port',p.port)+cell('user',p.user,'u')+cell('pass',p.pass)+hitsCell+'<td class="rs">'+out+'</td><td><button class="cpall" data-i="'+i+'" data-k="all">⧉ Copy</button></td></tr>'});
 $('out').innerHTML=warn+h+'</table></div>';wireRes()}
let SHOWN=[],view=st.get('view')||'table';
function fmtProxy(it,fmt){const p=it.parts;if(!p||!fmt||fmt==='original')return it.raw;const e=encodeURIComponent,hp=p.host+':'+p.port;
 if(fmt==='url')return p.scheme+'://'+(p.user?e(p.user)+':'+e(p.pass)+'@':'')+hp;if(fmt==='hpup')return p.user?hp+':'+p.user+':'+p.pass:hp;if(fmt==='uphp')return p.user?p.user+':'+p.pass+'@'+hp:hp;return it.raw}
const fmtItem=it=>fmtProxy(it,$('fmt').value);
async function toClip(t,btn,okText){try{await navigator.clipboard.writeText(t)}catch(e){const a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();document.execCommand('copy');a.remove()}
 if(btn){const o=btn.innerHTML;btn.innerHTML=okText||'✓';btn.classList.add('done');setTimeout(()=>{btn.innerHTML=o;btn.classList.remove('done')},1200)}}
function wireRes(){document.querySelectorAll('.pill[data-f]').forEach(b=>b.onclick=()=>{filter=b.dataset.f;render()});
 document.querySelectorAll('.seg [data-v]').forEach(b=>b.onclick=()=>{view=b.dataset.v;st.set('view',view);render()});
 $('copyShown').onclick=()=>{if(!SHOWN.length){alert('Nothing to copy.');return}toClip(SHOWN.map(fmtItem).join('\n'),$('copyShown'),'✓ Copied '+SHOWN.length)};
 $('dlShown').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([SHOWN.map(fmtItem).join('\r\n')],{type:'text/plain'}));a.download=(filter==='all'?'all':filter.toLowerCase())+'-proxies.txt';a.click()};
 document.querySelectorAll('#out [data-k]').forEach(b=>b.onclick=()=>{const it=SHOWN[+b.dataset.i],k=b.dataset.k;toClip(k==='all'?fmtItem(it):String(it.parts[k]),b,k==='all'?'✓ Copied':'✓')})}
(async()=>{ME=await api('/api/me');
 if(ME.auth)$('who').innerHTML='Signed in as <b>'+esc(ME.name)+'</b> <span class="tag '+(isAdmin()?'A':'U')+'">'+ME.role+'</span> · <a href="/logout">Log out</a>';
 if(!isAdmin()){document.querySelectorAll('.S').forEach(el=>el.disabled=true);$('lockNote').classList.remove('hide');$('keyAdmin').classList.add('hide');$('keyUser').classList.remove('hide')}
 if(isAdmin()&&ME.auth){$('usersCard').classList.remove('hide');loadUsers();$('histCard').classList.remove('hide');[$('hFrom').value,$('hTo').value]=histRange('7');loadHist()}
 if(isAdmin())$('provCard').classList.remove('hide');
 fillSettings(await api('/api/settings'));
 {const f=st.get('fmt');if(f)$('fmt').value=f}
 await loadProviders();
 const p=st.get('proxies');if(p!==null)$('proxies').value=p;const t=st.get('type');if(t)$('type').value=t;
 $('proxies').addEventListener('input',()=>st.set('proxies',$('proxies').value));
 poll();
 setInterval(async()=>{if(!isAdmin()){fillSettings(await api('/api/settings'))}},30000);
})();
</script></body></html>`;

function readBody(req) {
  return new Promise(res => { let d = ''; req.on('data', c => { d += c; if (d.length > 5e6) req.destroy(); }); req.on('end', () => res(d)); });
}
async function readJson(req) { try { return JSON.parse(await readBody(req) || '{}'); } catch { return {}; } }

const server = http.createServer(async (req, res) => {
  const send = (code, body, type = 'application/json', extra = {}) => { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', ...extra }); res.end(body); };
  const json = (obj, code = 200) => send(code, JSON.stringify(obj));
  const u = new URL(req.url, 'http://x');
  try {
    // ----- who is this?
    let me = { name: 'local', role: 'admin' };
    if (AUTH) {
      if (!ADMIN_PASSWORD && !Object.keys(users).length) {
        return send(503, 'This tool is locked: no admin password is set. Run the install script on the server (or set ACCESS_PASSWORD).\n', 'text/plain; charset=utf-8');
      }
      const https = req.headers['x-forwarded-proto'] === 'https';
      const cookieBase = `HttpOnly; Path=/; SameSite=Lax${https ? '; Secure' : ''}`;
      if (u.pathname === '/login') {
        if (req.method === 'POST') {
          const ip = clientIp(req);
          const f = new URLSearchParams(await readBody(req));
          const name = (f.get('username') || '').trim(), pw = f.get('password') || '';
          if (tooManyAttempts(ip)) return send(429, loginPage('Too many wrong attempts. Please wait 15 minutes and try again.', name), 'text/html; charset=utf-8');
          if (checkPw(name, pw)) {
            failedLogins.delete(ip);
            return send(302, '', 'text/plain', { Location: '/', 'Set-Cookie': `${SESSION_COOKIE}=${makeToken(name)}; Max-Age=${SESSION_DAYS * 86400}; ${cookieBase}` });
          }
          noteFailedAttempt(ip);
          return send(401, loginPage('Wrong username or password.', name), 'text/html; charset=utf-8');
        }
        if (userFromToken(getCookie(req, SESSION_COOKIE))) return send(302, '', 'text/plain', { Location: '/' });
        return send(200, loginPage(''), 'text/html; charset=utf-8');
      }
      if (u.pathname === '/logout') return send(302, '', 'text/plain', { Location: '/login', 'Set-Cookie': `${SESSION_COOKIE}=; Max-Age=0; ${cookieBase}` });
      me = userFromToken(getCookie(req, SESSION_COOKIE));
      if (!me) {
        if (u.pathname.startsWith('/api/')) return json({ error: 'login' }, 401);
        return send(302, '', 'text/plain', { Location: '/login' });
      }
    }
    const admin = me.role === 'admin';
    const POST = req.method === 'POST';

    if (u.pathname === '/' && req.method === 'GET') return send(200, PAGE, 'text/html; charset=utf-8');
    if (u.pathname === '/api/me') return json({ name: me.name, role: me.role, auth: AUTH });
    if (u.pathname === '/api/settings') {
      if (POST) {
        if (!admin) return json({ error: 'Only the admin can change settings.' }, 403);
        settings = cleanSettings(await readJson(req), settings);
        save('settings.json', settings);
      }
      return json({ ...publicSettings(admin), usageToday: admin ? usageTotal() : null });
    }
    if (u.pathname === '/api/status') return json(runState(me.name));
    if (POST && u.pathname === '/api/start') {
      const cur = runs.get(me.name);
      if (cur && !cur.done) return json({ error: 'Your test is still running. Press Stop first.' });
      const body = await readJson(req);
      if (!String(body.proxies || '').split(/\r?\n/).some(l => l.trim() && !l.trim().startsWith('#'))) return json({ error: 'Please paste at least one proxy.' });
      startRun(me.name, body.proxies, body.type).catch(e => { const r = runs.get(me.name); if (r) { r.done = true; r.pcMessage = 'Error: ' + e.message; } });
      return json({ ok: true });
    }
    if (POST && u.pathname === '/api/stop') { const r = runs.get(me.name); if (r) r.stopped = true; return json({ ok: true }); }
    if (POST && u.pathname === '/api/rejudge') { rejudge(me.name); return json({ ok: true }); }
    const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (u.pathname === '/api/good') {
      const fmt = u.searchParams.get('fmt') || 'original';
      if (u.searchParams.get('view')) return send(200, goodList(me.name, fmt), 'text/plain; charset=utf-8');
      return send(200, goodList(me.name, fmt), 'text/plain; charset=utf-8', { 'Content-Disposition': `attachment; filename="good-proxies-${stamp}.txt"` });
    }

    // ----- proxy generator
    if (u.pathname === '/api/providers') {
      if (POST) {
        if (!admin) return json({ error: 'Only the admin can change provider settings.' }, 403);
        providers = cleanProviders(await readJson(req), providers);
        save('providers.json', providers);
      }
      return json({ providers: publicProviders(admin), countries: COUNTRIES, genLock });
    }
    if (POST && u.pathname === '/api/genlock') {
      if (!admin) return json({ error: 'Only the admin can change these options.' }, 403);
      genLock = cleanGenLock(await readJson(req)); save('genlock.json', genLock);
      return json({ genLock });
    }
    if (POST && u.pathname === '/api/providers/account') {
      if (!admin) return json({ error: 'Only the admin can change provider settings.' }, 403);
      const b = await readJson(req);
      const err = saveAccount(b.provider, b);
      return json(err ? { error: err } : { ok: true, providers: publicProviders(true) });
    }
    if (POST && u.pathname === '/api/providers/account/delete') {
      if (!admin) return json({ error: 'Only the admin can change provider settings.' }, 403);
      const b = await readJson(req), P = providers[b.provider];
      if (P) { P.accounts = P.accounts.filter(a => a.id !== b.id); save('providers.json', providers); }
      return json({ ok: true, providers: publicProviders(true) });
    }
    if (POST && u.pathname === '/api/providers/floppy-api') {
      if (!admin) return json({ error: 'Only the admin can change provider settings.' }, 403);
      const key = String((await readJson(req)).apiKey || '').trim();
      if (!key) return json({ error: 'Paste your FloppyData API key first.' });
      try {
        const got = await floppyFromApiKey(key);
        if (got.host) providers.floppydata.host = got.host;
        const err = saveAccount('floppydata', { user: got.user, pass: got.pass, name: got.user });
        if (err) return json({ error: err });
        return json({ ok: true, providers: publicProviders(true) });
      } catch (e) { return json({ error: e.message }); }
    }
    if (POST && u.pathname === '/api/providers/test') {
      if (!admin) return json({ error: 'Only the admin can test providers.' }, 403);
      const b = await readJson(req);
      const g = generateProxies({ provider: b.provider, account: b.account, country: 'any', type: b.provider === 'floppydata' ? 'residential' : 'any', change: 'request', protocol: 'http', count: 1 }, providers);
      if (g.error) return json({ error: g.error });
      const p = parseProxy(g.lines[0], 'http');
      const r = await fetchIp(p.url, 'https://api.ipify.org', 20);
      return json(r.ip ? { ok: true, ip: r.ip, sample: p.label } : { error: `Could not connect (${r.err}). Check the username, password and host. Sample used: ${p.label}` });
    }
    if (POST && u.pathname === '/api/generate') {
      const o = await readJson(req);
      if (!admin) for (const k of LOCK_KEYS) o[k] = genLock[k]; // users cannot change the admin's choices
      return json(generateProxies(o, providers));
    }
    if (u.pathname === '/api/csv') return send(200, '﻿' + csv(me.name), 'text/csv; charset=utf-8', { 'Content-Disposition': `attachment; filename="proxy-report-${stamp}.csv"` });

    // ----- user management (admin only)
    if (u.pathname.startsWith('/api/users')) {
      if (!admin || !AUTH) return json({ error: 'Only the admin can manage users.' }, 403);
      if (u.pathname === '/api/users/usage' && !POST) {
        const ok = v => /^\d{4}-\d{2}-\d{2}$/.test(v || '') ? v : '';
        return json(usageHistory(ok(u.searchParams.get('from')), ok(u.searchParams.get('to'))));
      }
      if (u.pathname === '/api/users' && !POST) {
        return json({ users: Object.entries(users).map(([name, x]) => ({ name, role: x.role, created: x.created, today: usageToday(name) }))
          .sort((a, b) => (a.role === 'admin' ? -1 : b.role === 'admin' ? 1 : a.name.localeCompare(b.name))) });
      }
      const b = await readJson(req);
      const name = String(b.username || '').trim();
      if (POST && u.pathname === '/api/users') {
        if (!/^[A-Za-z0-9._-]{3,32}$/.test(name)) return json({ error: 'Username: 3-32 characters, only letters, numbers, dot, dash or underscore.' });
        if (Object.keys(users).some(n => n.toLowerCase() === name.toLowerCase())) return json({ error: `User "${name}" already exists.` });
        if (String(b.password || '').length < 8) return json({ error: 'Password must be at least 8 characters.' });
        users[name] = { role: 'user', created: new Date().toISOString() };
        setPassword(name, b.password); save('users.json', users);
        return json({ ok: true });
      }
      if (!users[name]) return json({ error: 'No such user.' });
      if (users[name].role === 'admin') return json({ error: 'The admin account cannot be changed here.' });
      if (POST && u.pathname === '/api/users/delete') { delete users[name]; runs.delete(name); save('users.json', users); return json({ ok: true }); }
      if (POST && u.pathname === '/api/users/password') {
        if (String(b.password || '').length < 8) return json({ error: 'Password must be at least 8 characters.' });
        setPassword(name, b.password); save('users.json', users); return json({ ok: true });
      }
    }
    send(404, 'Not found', 'text/plain');
  } catch (e) { send(500, JSON.stringify({ error: e.message })); }
});

server.listen(PORT, HOST, () => {
  const url = `http://localhost:${PORT}`;
  console.log(`\n  Proxy Quality Checker is running${AUTH ? ' (login required, admin password ' + (ADMIN_PASSWORD ? 'set' : 'NOT set') + ')' : ''}.\n  Open: ${url}\n  Keep this window open while testing. Close it to stop.\n`);
  if (!ONLINE && !process.env.NO_OPEN && process.platform === 'win32') exec(`start "" "${url}"`);
});
server.on('error', e => {
  if (e.code === 'EADDRINUSE') console.log(`\n  Already running — open http://localhost:${PORT} in your browser.\n`);
  else console.log(e);
});
