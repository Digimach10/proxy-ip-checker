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
function countUsage(user, n) {
  if (usage.day !== today()) usage = { day: today(), byUser: {} };
  usage.byUser[user] = (usage.byUser[user] || 0) + n;
  clearTimeout(usageTimer); usageTimer = setTimeout(() => save('usage.json', usage), 2000);
}
function usageToday(user) { return usage.day === today() ? (usage.byUser[user] || 0) : 0; }
function usageTotal() { return usage.day === today() ? Object.values(usage.byUser).reduce((a, b) => a + b, 0) : 0; }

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
    user = ci >= 0 ? cred.slice(0, ci) : cred;
    pass = ci >= 0 ? cred.slice(ci + 1) : '';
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
  return { raw, url: `${type}://${auth}${host}:${port}`, label: `${type.replace('socks5h', 'socks5')}://${user ? user + ':****@' : ''}${host}:${port}` };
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
    country: l.country || null, iso: l.isocode || null, city: l.city || null,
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
    items: list.map((p, i) => ({ n: i + 1, raw: p.raw, label: p.label, url: p.url, hits: [], status: 'waiting', rep: null, result: null })),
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
      items: r.items.map(it => ({ n: it.n, label: it.label, status: it.status, done: it.hits.length, result: it.result, seq: it.hits.map(h => h.ip || null) })),
    },
  };
}
function goodList(user) { const r = runs.get(user); return r ? r.items.filter(it => it.result && it.result.verdict === 'GOOD').map(it => it.raw).join('\r\n') : ''; }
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
</style></head><body><div class="w">
<div class="c top"><div><h1>Proxy Quality Checker</h1><div class="m">Tests many proxies at once, checks each exit IP on proxycheck.io, and sorts them into GOOD and BAD.</div></div>
<div class="who" id="who"></div></div>

<div class="lock hide" id="lockNote">Settings are managed by the admin. You can see them, but only the admin can change them.</div>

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

<div class="c hide" id="usersCard"><h2>Users <span class="m" id="usersMsg"></span></h2>
<div class="ov"><table id="usersTable"></table></div>
<div class="row"><div><label class="t">New username</label><input id="newUser" autocomplete="off" style="width:180px"></div>
<div><label class="t">Password (min 8)</label><input id="newPass" type="text" autocomplete="off" style="width:200px"></div>
<button id="addUser">Add user</button></div>
<div class="m" style="margin-top:8px">Users can run tests and see the settings, but cannot change them. The admin password can only be changed with the server install script.</div></div>

<div class="c"><div class="row" style="margin-top:0"><button id="go">Start test</button><button id="stop" class="sec" disabled>Stop</button>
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
$('addUser').onclick=async()=>{const r=await api('/api/users',{username:$('newUser').value.trim(),password:$('newPass').value});if(r.error){alert(r.error);return}
 $('usersMsg').textContent='User "'+$('newUser').value.trim()+'" added.';setTimeout(()=>$('usersMsg').textContent='',4000);$('newUser').value='';$('newPass').value='';loadUsers()};
$('go').onclick=async()=>{st.set('type',$('type').value);const j=await api('/api/start',{proxies:$('proxies').value,type:$('type').value});if(j.error){alert(j.error);return}filter='all';poll()};
$('stop').onclick=()=>api('/api/stop',{});
$('apply').onclick=async()=>{await api('/api/rejudge',{});poll()};
$('dl').onclick=()=>{location.href='/api/csv'};
$('dlgood').onclick=()=>{location.href='/api/good'};
$('copy').onclick=async()=>{const t=await (await fetch('/api/good?view=1')).text();if(!t){alert('No GOOD proxies yet.');return}
 try{await navigator.clipboard.writeText(t);$('copy').textContent='Copied '+t.split('\n').length+'!';setTimeout(()=>$('copy').textContent='Copy GOOD proxies',2000)}catch(e){prompt('Copy these:',t)}};
async function poll(){clearTimeout(timer);const j=await api('/api/status');last=j.run;curlProblem=j.curlProblem||'';render();if(j.run&&!j.run.done)timer=setTimeout(poll,1000)}
function ipLine(x,col){const i=x.info;const mark=x.problems===null?'':(x.problems.length?'<span class="x">✘ '+esc(x.problems.join(', '))+'</span>':'<span class="y">✔ clean</span>');
 const det=i?[i.iso&&(i.iso+(i.city?' '+i.city:'')),i.type,i.risk!=null&&'risk '+i.risk,i.flags.length&&i.flags.join('+'),i.provider].filter(Boolean).map(esc).join(' · '):'<span class="m">not checked</span>';
 return '<div><span class="b" style="background:'+col+';width:10px;height:10px"></span><span class="mono">'+esc(x.ip)+'</span>'+(x.count>1?' ×'+x.count:'')+' — '+det+' '+mark+'</div>'}
function render(){const r=last;const warn=curlProblem?'<div class="c"><div class="note">'+esc(curlProblem)+'</div></div>':'';if(!r){$('out').innerHTML=warn;return}
 $('go').disabled=!r.done;$('stop').disabled=r.done;$('apply').disabled=!r.done;for(const b of ['copy','dlgood','dl'])$(b).disabled=false;
 const fin=r.items.filter(i=>i.result);const good=fin.filter(i=>i.result.verdict==='GOOD').length,bad=fin.length-good;
 let h='<div class="c"><div class="sum"><span class="m">'+(r.done?(r.stopped?'Stopped':'Finished'):'Testing…')+' · '+fin.length+' / '+r.items.length+' proxies · '+r.elapsed+'s'+(r.repOn?' · proxycheck checks used: '+r.pcQueries:'')+'</span>'+
 '<button class="pill '+(filter==='all'?'on':'')+'" data-f="all">All: '+r.items.length+'</button><button class="pill good '+(filter==='GOOD'?'on':'')+'" data-f="GOOD">GOOD: '+good+'</button><button class="pill badc '+(filter==='BAD'?'on':'')+'" data-f="BAD">BAD: '+bad+'</button></div>'+
 (r.pcMessage?'<div class="note">'+esc(r.pcMessage)+'</div>':'')+
 (r.repOn&&!r.keyGiven?'<div class="m" style="margin-top:6px">No proxycheck.io key saved: limited to 100 IP checks per day.</div>':'')+
 (r.bad.length?'<div class="note">Could not read these lines: '+r.bad.map(esc).join(', ')+'</div>':'')+'</div>';
 h+='<div class="c ov"><table><tr><th>#</th><th>Proxy</th><th>Verdict</th><th>Speed</th><th>Works</th><th>Rotation</th><th>Exit IPs &amp; quality</th></tr>';
 for(const it of r.items){const res=it.result;if(filter!=='all'&&(!res||res.verdict!==filter))continue;
  const col={};let ci=0;for(const ip of it.seq)if(ip&&!(ip in col))col[ip]=PAL[ci++%PAL.length];
  const boxes=it.seq.map(ip=>ip?'<span class="b" style="background:'+col[ip]+'" title="'+esc(ip)+'"></span>':'<span class="b e" title="failed"></span>').join('');
  if(!res){h+='<tr><td>'+it.n+'</td><td class="mono">'+esc(it.label)+'</td><td class="m">'+esc(it.status)+(it.status==='running'?' '+it.done+'/'+r.hits:'')+'</td><td></td><td></td><td>'+boxes+'</td><td></td></tr>';continue}
  h+='<tr><td>'+it.n+'</td><td class="mono">'+esc(it.label)+'</td><td><span class="tag '+res.verdict[0]+'">'+res.verdict+'</span>'+(res.reasons.length?'<div class="m">'+res.reasons.map(esc).join('<br>')+'</div>':'')+'</td>'+
   '<td>'+(res.avg!=null?res.avg.toFixed(1)+'s':'—')+'</td><td>'+res.success+'%</td><td>'+esc(res.rot.kind)+'<div>'+boxes+'</div></td><td class="ipl">'+res.ipRows.map(x=>ipLine(x,col[x.ip])).join('')+'</td></tr>'}
 $('out').innerHTML=warn+h+'</table></div>';
 document.querySelectorAll('.pill[data-f]').forEach(b=>b.onclick=()=>{filter=b.dataset.f;render()});}
(async()=>{ME=await api('/api/me');
 if(ME.auth)$('who').innerHTML='Signed in as <b>'+esc(ME.name)+'</b> <span class="tag '+(isAdmin()?'A':'U')+'">'+ME.role+'</span> · <a href="/logout">Log out</a>';
 if(!isAdmin()){document.querySelectorAll('.S').forEach(el=>el.disabled=true);$('lockNote').classList.remove('hide');$('keyAdmin').classList.add('hide');$('keyUser').classList.remove('hide')}
 if(isAdmin()&&ME.auth){$('usersCard').classList.remove('hide');loadUsers()}
 fillSettings(await api('/api/settings'));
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
      if (u.searchParams.get('view')) return send(200, goodList(me.name), 'text/plain; charset=utf-8');
      return send(200, goodList(me.name), 'text/plain; charset=utf-8', { 'Content-Disposition': `attachment; filename="good-proxies-${stamp}.txt"` });
    }
    if (u.pathname === '/api/csv') return send(200, '﻿' + csv(me.name), 'text/csv; charset=utf-8', { 'Content-Disposition': `attachment; filename="proxy-report-${stamp}.csv"` });

    // ----- user management (admin only)
    if (u.pathname.startsWith('/api/users')) {
      if (!admin || !AUTH) return json({ error: 'Only the admin can manage users.' }, 403);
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
