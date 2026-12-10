// Proxy Quality Checker — tests many proxies at once, on YOUR computer, and sorts them into GOOD and BAD.
// Start:  double-click "Start Proxy Quality Checker.bat"   (or: node multi.js)
// Opens http://localhost:3000 in your browser. Proxy passwords and your proxycheck.io key stay on this PC
// (the key is only sent to proxycheck.io itself).
//
// For each proxy it:
//   1. makes N separate requests through it (a brand-new connection each time, using Windows' curl.exe)
//      -> is it working? how fast? what exit IP(s)? sticky or rotating?
//   2. looks up every exit IP on proxycheck.io (v3 API) -> risk score, VPN/proxy/TOR/hosting flags,
//      connection type (Residential / Wireless / Business / Hosting), country, ISP
//   3. applies your rules and marks the proxy GOOD or BAD, with the reasons.

const http = require('http');
const crypto = require('crypto');
const { execFile, exec } = require('child_process');

const PORT = Number(process.env.PORT) || 3000;
const ONLINE = !!process.env.RENDER || process.env.ONLINE === '1';
const HOST = process.env.HOST || (ONLINE ? '0.0.0.0' : '127.0.0.1');
// Online, the page is locked with a password (set ACCESS_PASSWORD on Render). On your PC no password is needed.
// (On your own server the install script stores it in a file instead: ACCESS_PASSWORD_FILE.)
const ACCESS_PASSWORD = process.env.ACCESS_PASSWORD_FILE
  ? require('fs').readFileSync(process.env.ACCESS_PASSWORD_FILE, 'utf8').replace(/\r?\n$/, '')
  : (process.env.ACCESS_PASSWORD || '');
const CURL = process.platform === 'win32' ? 'curl.exe' : 'curl';
let curlProblem = '';
execFile(CURL, ['--version'], (err) => { if (err) curlProblem = `The "curl" program was not found on this server (${err.code || err.message}). Proxies cannot be tested.`; });
const MAX_PARALLEL = 25;
const PROXYCHECK_URL = process.env.PROXYCHECK_URL || 'https://proxycheck.io/v3/';
const CACHE_MS = 60 * 60 * 1000; // re-use an IP lookup for 1 hour (saves your daily queries)

let run = null;                 // current / last test run
const ipCache = new Map();      // ip -> { t, info }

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
function fetchIp(proxyUrl, target, timeoutSec) {
  return new Promise(resolve => {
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
}

// ---------- proxycheck.io lookups ----------
async function lookupIps(ips, key, runState) {
  const now = Date.now();
  const need = [...new Set(ips)].filter(ip => !(ipCache.has(ip) && now - ipCache.get(ip).t < CACHE_MS));
  if (need.length && !runState.pcBlocked) {
    try {
      const url = PROXYCHECK_URL + (key ? `?key=${encodeURIComponent(key)}` : '');
      const r = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'ips=' + encodeURIComponent(need.join(',')) + '&tag=0',
        signal: AbortSignal.timeout(30000),
      });
      const j = await r.json();
      if (j.status === 'denied' || j.status === 'error') {
        runState.pcMessage = `proxycheck.io: ${j.message || j.status}`;
        if (j.status === 'denied') runState.pcBlocked = true;
      } else {
        if (j.status === 'warning' && j.message) runState.pcMessage = `proxycheck.io: ${j.message}`;
        for (const ip of need) if (j[ip]) { ipCache.set(ip, { t: now, info: slim(j[ip]) }); runState.pcQueries++; }
      }
    } catch (e) {
      runState.pcMessage = `proxycheck.io could not be reached: ${e.message}`;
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
  const runs = [];
  for (const ip of ips) { if (runs.length && runs[runs.length - 1].ip === ip) runs[runs.length - 1].len++; else runs.push({ ip, len: 1 }); }
  if (n < 2) return { kind: '—', unique: unique.length };
  if (unique.length === 1) return { kind: 'Sticky', unique: 1 };
  if (changes === n - 1) return { kind: 'Rotates every hit', unique: unique.length };
  const full = runs.slice(0, -1).map(r => r.len);
  if (full.length && full.every(l => l === full[0]) && runs[runs.length - 1].len <= full[0]) return { kind: `Rotates every ${full[0]} hits`, unique: unique.length };
  return { kind: 'Random rotation', unique: unique.length };
}

function judge(it, rules, expected, repOn) {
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
    const problems = repOn ? ipProblems(info, rules) : null;
    return { ip, count: ips.filter(x => x === ip).length, info: info || null, problems };
  });
  if (repOn) {
    const checked = ipRows.filter(r => r.problems !== null);
    if (!checked.length) reasons.push('IP quality not checked');
    else {
      const bad = checked.filter(r => r.problems.length);
      const cleanPct = Math.round(((checked.length - bad.length) / checked.length) * 100);
      if (cleanPct < rules.minClean) {
        const tally = {};
        for (const r of bad) for (const p of r.problems) tally[p.startsWith('risk') ? 'high risk' : p] = (tally[p.startsWith('risk') ? 'high risk' : p] || 0) + 1;
        const top = Object.entries(tally).sort((a, b) => b[1] - a[1]).map(([k]) => k).slice(0, 3).join(', ');
        reasons.push(checked.length === 1 ? `IP flagged: ${top}` : `${bad.length} of ${checked.length} IPs flagged (${top})`);
      }
    }
  }
  return { verdict: reasons.length ? 'BAD' : 'GOOD', reasons, avg, success, rot: rotation(ips), ipRows };
}

// ---------- running a test ----------
function readRules(cfg) {
  const num = (v, d, lo, hi) => { const x = parseFloat(v); return Number.isFinite(x) ? Math.min(Math.max(x, lo), hi) : d; };
  return {
    maxRisk: num(cfg.maxRisk, 33, 0, 100),
    maxSpeed: num(cfg.maxSpeed, 5, 0.1, 120),
    minSuccess: num(cfg.minSuccess, 80, 0, 100),
    minClean: num(cfg.minClean, 100, 0, 100),
    flags: Array.isArray(cfg.flags) ? cfg.flags : ['vpn', 'tor', 'compromised', 'hosting'],
    types: Array.isArray(cfg.types) ? cfg.types : ['Residential', 'Wireless'],
    countries: String(cfg.countries || '').toUpperCase().split(/[\s,;]+/).filter(Boolean),
  };
}

async function startRun(cfg) {
  const parsed = String(cfg.proxies || '').split(/\r?\n/).map(l => parseProxy(l, cfg.type || 'http')).filter(Boolean);
  const bad = parsed.filter(p => p.bad).map(p => p.line);
  const list = parsed.filter(p => !p.bad);
  const hits = Math.round(Math.min(Math.max(parseInt(cfg.hits) || 5, 1), 50));
  const delay = Math.min(Math.max(parseFloat(cfg.delay) || 0, 0), 600);
  const timeout = Math.min(Math.max(parseInt(cfg.timeout) || 15, 3), 120);
  const target = /^https?:\/\//.test(cfg.target || '') ? cfg.target.trim() : 'https://api.ipify.org';
  const repOn = cfg.reputation !== false;
  const key = String(cfg.key || '').trim();

  const r = run = {
    id: Date.now(), stopped: false, done: false, started: Date.now(), hits, delay, target, bad, repOn,
    rules: readRules(cfg), pcMessage: '', pcBlocked: false, pcQueries: 0, keyGiven: !!key,
    items: list.map((p, i) => ({ n: i + 1, raw: p.raw, label: p.label, url: p.url, hits: [], status: 'waiting', rep: null, result: null })),
  };

  let next = 0;
  async function worker() {
    while (!r.stopped && next < r.items.length) {
      const it = r.items[next++];
      it.status = 'running';
      for (let h = 0; h < hits && !r.stopped; h++) {
        if (h > 0 && delay > 0) await sleepUnlessStopped(delay * 1000, r);
        if (r.stopped) break;
        it.hits.push({ ...(await fetchIp(it.url, target, timeout)), t: Date.now() });
        if (h === 1 && it.hits.every(x => x.err)) break; // 2 failures at the start = dead, move on
      }
      const ips = it.hits.filter(x => x.ip).map(x => x.ip);
      if (repOn && ips.length) { it.status = 'checking IPs'; it.rep = await lookupIps(ips, key, r); }
      it.result = judge(it, r.rules, hits, repOn);
      it.status = r.stopped ? 'stopped' : 'done';
    }
  }
  await Promise.all(Array.from({ length: Math.min(MAX_PARALLEL, r.items.length) }, worker));
  r.done = true;
}
async function sleepUnlessStopped(ms, r) {
  const end = Date.now() + ms;
  while (Date.now() < end && !r.stopped) await new Promise(res => setTimeout(res, Math.min(250, end - Date.now())));
}

// Re-apply new rules to the last run without re-testing (no extra proxycheck queries)
function rejudge(cfg) {
  if (!run || !run.done) return;
  run.rules = readRules(cfg);
  for (const it of run.items) if (it.status === 'done' || it.status === 'stopped') it.result = judge(it, run.rules, run.hits, run.repOn);
}

function publicState() {
  if (!run) return { run: null, curlProblem };
  return {
    curlProblem,
    run: {
      id: run.id, done: run.done, stopped: run.stopped, hits: run.hits, bad: run.bad, repOn: run.repOn,
      pcMessage: run.pcMessage, pcQueries: run.pcQueries, keyGiven: run.keyGiven,
      elapsed: Math.round((Date.now() - run.started) / 1000),
      items: run.items.map(it => ({ n: it.n, label: it.label, status: it.status, done: it.hits.length, result: it.result, seq: it.hits.map(h => h.ip || null) })),
    },
  };
}

function goodList() { return run ? run.items.filter(it => it.result && it.result.verdict === 'GOOD').map(it => it.raw).join('\r\n') : ''; }

function csv() {
  if (!run) return '';
  const q = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const head = ['#', 'Proxy', 'Verdict', 'Reasons', 'Speed (s)', 'Success %', 'Rotation', 'Unique IPs', 'Exit IPs (country / type / risk / flags)'];
  const rows = run.items.map(it => {
    const res = it.result;
    if (!res) return [it.n, it.raw, it.status, '', '', '', '', '', ''];
    const ipText = res.ipRows.map(x => `${x.ip}${x.info ? ` (${x.info.iso || '?'} / ${x.info.type || '?'} / risk ${x.info.risk ?? '?'}${x.info.flags.length ? ' / ' + x.info.flags.join('+') : ''})` : ''}`).join('; ');
    return [it.n, it.raw, res.verdict, res.reasons.join('; '), res.avg != null ? res.avg.toFixed(2) : '', res.success, res.rot.kind, res.rot.unique, ipText];
  });
  return [head, ...rows].map(r => r.map(q).join(',')).join('\r\n');
}

// ---------- web page ----------
const PAGE = String.raw`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Proxy Quality Checker</title><style>
:root{--bg:#f5f6f8;--card:#fff;--fg:#15171a;--mut:#6b7280;--bd:#e2e4e8;--acc:#2563eb;--ok:#15803d;--okbg:#dcfce7;--bad:#b91c1c;--badbg:#fee2e2;--warn:#b45309}
@media(prefers-color-scheme:dark){:root{--bg:#0f1113;--card:#181a1d;--fg:#e8e9eb;--mut:#9aa0a6;--bd:#2a2d31;--acc:#60a5fa;--ok:#4ade80;--okbg:#14321f;--bad:#f87171;--badbg:#3a1616;--warn:#fbbf24}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,Arial,sans-serif}
.w{max-width:1280px;margin:0 auto;padding:20px 16px}.c{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px;margin-bottom:14px}
h1{font-size:20px;margin:0}h2{font-size:15px;margin:0 0 8px}.m{color:var(--mut);font-size:12.5px}
textarea{width:100%;height:140px;font:13px ui-monospace,Consolas,monospace;padding:8px;border:1px solid var(--bd);border-radius:8px;background:var(--bg);color:var(--fg)}
.row{display:flex;flex-wrap:wrap;gap:14px;align-items:end;margin-top:10px}label.t{font-size:12.5px;color:var(--mut);display:block}
input,select{padding:6px 8px;border:1px solid var(--bd);border-radius:7px;background:var(--bg);color:var(--fg);font:inherit}
input[type=number]{width:80px}#target{width:220px}#key{width:300px}#countries{width:140px}
.chk{display:inline-flex;align-items:center;gap:4px;margin-right:12px;font-size:13.5px}
button{padding:8px 16px;border-radius:8px;border:0;background:var(--acc);color:#fff;font:600 14px system-ui;cursor:pointer}
button.sec{background:transparent;color:var(--fg);border:1px solid var(--bd)}button:disabled{opacity:.5;cursor:default}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:800px){.grid{grid-template-columns:1fr}}
.sum{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.pill{padding:6px 12px;border-radius:999px;border:1px solid var(--bd);font-weight:600;cursor:pointer;background:transparent;color:var(--fg);font-size:13.5px}
.pill.on{outline:2px solid var(--acc)}.good{color:var(--ok)}.badc{color:var(--bad)}
.ov{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--bd);vertical-align:top}
th{font-size:12px;color:var(--mut);font-weight:600}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px}
.tag{display:inline-block;padding:2px 9px;border-radius:6px;font-weight:700;font-size:12.5px}.tag.G{background:var(--okbg);color:var(--ok)}.tag.B{background:var(--badbg);color:var(--bad)}
.b{display:inline-block;width:14px;height:14px;border-radius:3px;margin:1px;vertical-align:middle}
.b.e{background:repeating-linear-gradient(45deg,var(--bad),var(--bad) 2px,transparent 2px,transparent 4px);border:1px solid var(--bad)}
.ipl{font-size:12px;line-height:1.6}.x{color:var(--bad)}.y{color:var(--ok)}
.logout{position:absolute;top:16px;right:16px;font-size:13px;color:var(--mut)}
.note{padding:8px 12px;border-radius:8px;background:var(--badbg);color:var(--bad);margin-top:8px}
</style></head><body><div class="w">
<div class="c" style="position:relative"><!--LOGOUT--><h1>Proxy Quality Checker</h1><div class="m">Tests many proxies at once, checks each exit IP on proxycheck.io, and sorts them into GOOD and BAD.</div></div>

<div class="c"><h2>1. Your proxies</h2>
<label class="t">One per line: <span class="mono">host:port</span> · <span class="mono">host:port:user:pass</span> · <span class="mono">user:pass@host:port</span> · <span class="mono">socks5://user:pass@host:port</span></label>
<textarea id="proxies" placeholder="1.2.3.4:8080&#10;proxy.geonode.io:9000:myuser:mypass&#10;socks5://user:pass@5.6.7.8:1080"></textarea>
<div class="row">
<div><label class="t">Proxy type (if not written)</label><select id="type"><option value="http">HTTP / HTTPS</option><option value="socks5">SOCKS5</option></select></div>
<div><label class="t">Hits per proxy</label><input id="hits" type="number" value="5" min="1" max="50"></div>
<div><label class="t">Wait between hits (sec)</label><input id="delay" type="number" value="0" min="0" max="600"></div>
<div><label class="t">Give up after (sec)</label><input id="timeout" type="number" value="15" min="3" max="120"></div>
<div><label class="t">IP-check address</label><input id="target" value="https://api.ipify.org"></div>
</div></div>

<div class="grid">
<div class="c"><h2>2. proxycheck.io</h2>
<label class="chk"><input type="checkbox" id="reputation" checked> Check IP quality on proxycheck.io</label>
<div class="row"><div><label class="t">API key (from your proxycheck.io dashboard)</label><input id="key" type="password" placeholder="xxxxxx-xxxxxx-xxxxxx-xxxxxx" autocomplete="off"></div></div>
<div class="m" style="margin-top:6px">Free key = 1,000 IP checks per day. Without a key = 100 per day. Each unique exit IP uses 1 check (repeats within 1 hour are free).</div></div>

<div class="c"><h2>3. What counts as a GOOD proxy</h2>
<div class="row" style="margin-top:0">
<div><label class="t">Max speed (sec)</label><input id="maxSpeed" type="number" value="5" step="0.5" min="0.1"></div>
<div><label class="t">Min hits that work (%)</label><input id="minSuccess" type="number" value="80" min="0" max="100"></div>
<div><label class="t">Max risk score (0–100)</label><input id="maxRisk" type="number" value="33" min="0" max="100"></div>
<div><label class="t">Min clean IPs (%)</label><input id="minClean" type="number" value="100" min="0" max="100"></div>
</div>
<div style="margin-top:10px"><label class="t">Reject IPs flagged as</label>
<label class="chk"><input type="checkbox" name="flag" value="proxy"> Proxy</label><label class="chk"><input type="checkbox" name="flag" value="vpn" checked> VPN</label><label class="chk"><input type="checkbox" name="flag" value="tor" checked> TOR</label><label class="chk"><input type="checkbox" name="flag" value="hosting" checked> Hosting/datacenter</label><label class="chk"><input type="checkbox" name="flag" value="compromised" checked> Compromised</label><label class="chk"><input type="checkbox" name="flag" value="scraper"> Scraper</label></div>
<div style="margin-top:8px"><label class="t">Allowed connection types</label>
<label class="chk"><input type="checkbox" name="ctype" value="Residential" checked> Residential</label><label class="chk"><input type="checkbox" name="ctype" value="Wireless" checked> Mobile (Wireless)</label><label class="chk"><input type="checkbox" name="ctype" value="Business"> Business</label><label class="chk"><input type="checkbox" name="ctype" value="Hosting"> Hosting</label></div>
<div class="row"><div><label class="t">Only these countries (optional)</label><input id="countries" placeholder="e.g. US, GB"></div>
<button id="apply" class="sec" disabled title="Re-sort the last test with these rules, no re-testing">Apply rules to last test</button></div>
</div></div>

<div class="c"><div class="row" style="margin-top:0"><button id="go">Start test</button><button id="stop" class="sec" disabled>Stop</button>
<button id="copy" class="sec" disabled>Copy GOOD proxies</button><button id="dlgood" class="sec" disabled>Download GOOD list (.txt)</button><button id="dl" class="sec" disabled>Download full report (Excel)</button></div></div>
<div id="out"></div>
</div><script>
const $=id=>document.getElementById(id);
const PAL=['#2563eb','#dc2626','#16a34a','#d97706','#7c3aed','#0891b2','#db2777','#65a30d','#9333ea','#ea580c','#0d9488','#be123c'];
const FIELDS=['proxies','type','hits','delay','timeout','target','key','maxSpeed','minSuccess','maxRisk','minClean','countries'];
const st={get(k){try{return localStorage.getItem('pqc_'+k)}catch(e){return null}},set(k,v){try{localStorage.setItem('pqc_'+k,v)}catch(e){}}};
for(const k of FIELDS){const v=st.get(k);if(v!==null)$(k).value=v}
for(const n of ['flag','ctype']){const v=st.get(n);if(v!==null){const a=JSON.parse(v);document.querySelectorAll('input[name='+n+']').forEach(c=>c.checked=a.includes(c.value))}}
{const v=st.get('reputation');if(v!==null)$('reputation').checked=v==='1'}
const vals=n=>[...document.querySelectorAll('input[name='+n+']:checked')].map(c=>c.value);
function cfg(){const o={};for(const k of FIELDS){o[k]=$(k).value;st.set(k,$(k).value)}o.flags=vals('flag');o.types=vals('ctype');o.reputation=$('reputation').checked;
 st.set('flag',JSON.stringify(o.flags));st.set('ctype',JSON.stringify(o.types));st.set('reputation',o.reputation?'1':'0');return o}
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let timer=null,filter='all',last=null;
async function post(u,b){const r=await fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});if(r.status===401){location.href='/login';return {}}return r.json()}
$('go').onclick=async()=>{const j=await post('/api/start',cfg());if(j.error){alert(j.error);return}filter='all';poll()};
$('stop').onclick=()=>post('/api/stop');
$('apply').onclick=async()=>{await post('/api/rejudge',cfg());poll()};
$('dl').onclick=()=>{location.href='/api/csv'};
$('dlgood').onclick=()=>{location.href='/api/good'};
$('copy').onclick=async()=>{const t=await (await fetch('/api/good?view=1')).text();if(!t){alert('No GOOD proxies yet.');return}
 try{await navigator.clipboard.writeText(t);$('copy').textContent='Copied '+t.split('\n').length+'!';setTimeout(()=>$('copy').textContent='Copy GOOD proxies',2000)}catch(e){prompt('Copy these:',t)}};
let curlProblem='';
async function poll(){clearTimeout(timer);const resp=await fetch('/api/status');if(resp.status===401){location.href='/login';return}const j=await resp.json();last=j.run;curlProblem=j.curlProblem||'';render();if(j.run&&!j.run.done)timer=setTimeout(poll,1000)}
function ipLine(x,col){const i=x.info;const mark=x.problems===null?'':(x.problems.length?'<span class="x">✘ '+esc(x.problems.join(', '))+'</span>':'<span class="y">✔ clean</span>');
 const det=i?[i.iso&&(i.iso+(i.city?' '+i.city:'')),i.type,i.risk!=null&&'risk '+i.risk,i.flags.length&&i.flags.join('+'),i.provider].filter(Boolean).map(esc).join(' · '):'<span class="m">not checked</span>';
 return '<div><span class="b" style="background:'+col+';width:10px;height:10px"></span><span class="mono">'+esc(x.ip)+'</span>'+(x.count>1?' ×'+x.count:'')+' — '+det+' '+mark+'</div>'}
function render(){const r=last;const warn=curlProblem?'<div class="c"><div class="note">'+esc(curlProblem)+'</div></div>':'';if(!r){$('out').innerHTML=warn;return}
 $('go').disabled=!r.done;$('stop').disabled=r.done;$('apply').disabled=!r.done;for(const b of ['copy','dlgood','dl'])$(b).disabled=false;
 const fin=r.items.filter(i=>i.result);const good=fin.filter(i=>i.result.verdict==='GOOD').length,bad=fin.length-good;
 let h='<div class="c"><div class="sum"><span class="m">'+(r.done?(r.stopped?'Stopped':'Finished'):'Testing…')+' · '+fin.length+' / '+r.items.length+' proxies · '+r.elapsed+'s'+(r.repOn?' · proxycheck checks used: '+r.pcQueries:'')+'</span>'+
 '<button class="pill '+(filter==='all'?'on':'')+'" data-f="all">All: '+r.items.length+'</button><button class="pill good '+(filter==='GOOD'?'on':'')+'" data-f="GOOD">GOOD: '+good+'</button><button class="pill badc '+(filter==='BAD'?'on':'')+'" data-f="BAD">BAD: '+bad+'</button></div>'+
 (r.pcMessage?'<div class="note">'+esc(r.pcMessage)+'</div>':'')+
 (r.repOn&&!r.keyGiven?'<div class="m" style="margin-top:6px">No proxycheck.io key entered: limited to 100 IP checks per day.</div>':'')+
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
$('proxies').addEventListener('input',()=>st.set('proxies',$('proxies').value));
poll();
</script></body></html>`;

// ---------- login (only when a password is set: online) ----------
const SESSION_COOKIE = 'pqc_session';
const SESSION_DAYS = 7;
const failedLogins = new Map(); // ip -> { count, first }
function sessionKey() { return crypto.createHash('sha256').update('pqc-session:' + ACCESS_PASSWORD).digest(); }
function makeToken() {
  const exp = String(Date.now() + SESSION_DAYS * 86400000);
  return exp + '.' + crypto.createHmac('sha256', sessionKey()).update(exp).digest('hex');
}
function validToken(t) {
  const m = /^(\d{10,16})\.([0-9a-f]{64})$/.exec(t || '');
  if (!m || Number(m[1]) < Date.now()) return false;
  const good = crypto.createHmac('sha256', sessionKey()).update(m[1]).digest();
  return crypto.timingSafeEqual(good, Buffer.from(m[2], 'hex'));
}
function safeEqual(a, b) {
  const x = crypto.createHash('sha256').update(String(a)).digest(), y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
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
function loginPage(error) {
  const e = String(error).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · Proxy Quality Checker</title><style>
:root{--bg:#f5f6f8;--card:#fff;--fg:#15171a;--mut:#6b7280;--bd:#e2e4e8;--acc:#2563eb;--bad:#b91c1c;--badbg:#fee2e2}
@media(prefers-color-scheme:dark){:root{--bg:#0f1113;--card:#181a1d;--fg:#e8e9eb;--mut:#9aa0a6;--bd:#2a2d31;--acc:#60a5fa;--bad:#f87171;--badbg:#3a1616}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Arial,sans-serif;padding:16px}
.card{width:100%;max-width:380px;background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:28px}
h1{font-size:21px;margin:0 0 4px}.m{color:var(--mut);font-size:13.5px;margin-bottom:20px}
label{font-size:13px;color:var(--mut);display:block;margin-bottom:6px}
input{width:100%;padding:10px 12px;border:1px solid var(--bd);border-radius:9px;background:var(--bg);color:var(--fg);font:inherit}
input:focus{outline:2px solid var(--acc);outline-offset:1px}
button{width:100%;margin-top:16px;padding:11px;border:0;border-radius:9px;background:var(--acc);color:#fff;font:600 15px system-ui;cursor:pointer}
.err{background:var(--badbg);color:var(--bad);padding:9px 12px;border-radius:9px;font-size:13.5px;margin-bottom:14px}
</style></head><body><form class="card" method="post" action="/login">
<h1>Proxy Quality Checker</h1><div class="m">Sign in to continue</div>
${e ? `<div class="err">${e}</div>` : ''}
<label for="pw">Password</label><input id="pw" name="password" type="password" autocomplete="current-password" autofocus required>
<button type="submit">Sign in</button></form></body></html>`;
}

function readBody(req) {
  return new Promise(res => { let d = ''; req.on('data', c => { d += c; if (d.length > 5e6) req.destroy(); }); req.on('end', () => res(d)); });
}

const server = http.createServer(async (req, res) => {
  const send = (code, body, type = 'application/json', extra = {}) => { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', ...extra }); res.end(body); };
  const u = new URL(req.url, 'http://x');
  if (ONLINE && !ACCESS_PASSWORD) {
    return send(503, 'This tool is locked: set ACCESS_PASSWORD in Render (Environment tab), then it will start working.\n', 'text/plain; charset=utf-8');
  }
  if (ACCESS_PASSWORD) {
    const https = req.headers['x-forwarded-proto'] === 'https';
    const cookieBase = `HttpOnly; Path=/; SameSite=Lax${https ? '; Secure' : ''}`;
    if (u.pathname === '/login') {
      if (req.method === 'POST') {
        const ip = clientIp(req);
        if (tooManyAttempts(ip)) return send(429, loginPage('Too many wrong passwords. Please wait 15 minutes and try again.'), 'text/html; charset=utf-8');
        const given = new URLSearchParams(await readBody(req)).get('password') || '';
        if (safeEqual(given, ACCESS_PASSWORD)) {
          failedLogins.delete(ip);
          return send(302, '', 'text/plain', { Location: '/', 'Set-Cookie': `${SESSION_COOKIE}=${makeToken()}; Max-Age=${SESSION_DAYS * 86400}; ${cookieBase}` });
        }
        noteFailedAttempt(ip);
        return send(401, loginPage('Wrong password. Please try again.'), 'text/html; charset=utf-8');
      }
      if (validToken(getCookie(req, SESSION_COOKIE))) return send(302, '', 'text/plain', { Location: '/' });
      return send(200, loginPage(''), 'text/html; charset=utf-8');
    }
    if (u.pathname === '/logout') {
      return send(302, '', 'text/plain', { Location: '/login', 'Set-Cookie': `${SESSION_COOKIE}=; Max-Age=0; ${cookieBase}` });
    }
    if (!validToken(getCookie(req, SESSION_COOKIE))) {
      if (u.pathname.startsWith('/api/')) return send(401, '{"error":"login"}');
      return send(302, '', 'text/plain', { Location: '/login' });
    }
  }
  try {
    if (u.pathname === '/' && req.method === 'GET') return send(200, ACCESS_PASSWORD ? PAGE.replace('<!--LOGOUT-->', '<a class="logout" href="/logout">Log out</a>') : PAGE, 'text/html; charset=utf-8');
    if (u.pathname === '/api/status') return send(200, JSON.stringify(publicState()));
    if (req.method === 'POST' && u.pathname === '/api/start') {
      if (run && !run.done) return send(200, JSON.stringify({ error: 'A test is already running. Press Stop first.' }));
      const cfg = JSON.parse(await readBody(req) || '{}');
      if (!String(cfg.proxies || '').split(/\r?\n/).some(l => l.trim() && !l.trim().startsWith('#'))) return send(200, JSON.stringify({ error: 'Please paste at least one proxy.' }));
      startRun(cfg).catch(e => { if (run) { run.done = true; run.pcMessage = 'Error: ' + e.message; } });
      return send(200, '{"ok":true}');
    }
    if (req.method === 'POST' && u.pathname === '/api/stop') { if (run) run.stopped = true; return send(200, '{"ok":true}'); }
    if (req.method === 'POST' && u.pathname === '/api/rejudge') { rejudge(JSON.parse(await readBody(req) || '{}')); return send(200, '{"ok":true}'); }
    const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (u.pathname === '/api/good') {
      if (u.searchParams.get('view')) return send(200, goodList(), 'text/plain; charset=utf-8');
      return send(200, goodList(), 'text/plain; charset=utf-8', { 'Content-Disposition': `attachment; filename="good-proxies-${stamp}.txt"` });
    }
    if (u.pathname === '/api/csv') return send(200, '﻿' + csv(), 'text/csv; charset=utf-8', { 'Content-Disposition': `attachment; filename="proxy-report-${stamp}.csv"` });
    send(404, 'Not found', 'text/plain');
  } catch (e) { send(500, JSON.stringify({ error: e.message })); }
});

server.listen(PORT, HOST, () => {
  const url = `http://localhost:${PORT}`;
  console.log(`\n  Proxy Quality Checker is running${ONLINE ? ' (online mode, password ' + (ACCESS_PASSWORD ? 'set' : 'NOT set') + ')' : ''}.\n  Open: ${url}\n  Keep this window open while testing. Close it to stop.\n`);
  if (!ONLINE && !process.env.NO_OPEN && process.platform === 'win32') exec(`start "" "${url}"`);
});
server.on('error', e => {
  if (e.code === 'EADDRINUSE') console.log(`\n  Already running — open http://localhost:${PORT} in your browser.\n`);
  else console.log(e);
});
