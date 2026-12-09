// Proxy IP Checker — sticky vs rotating detector
// Zero dependencies. Run:  node server.js   (PORT env optional, default 8080)
//
// Flow:  GET /check?n=10&delay=0
//          -> 302 /h/<sid>/1 -> 302 /h/<sid>/2 ... -> /h/<sid>/10 -> 302 /r/<sid>
//        Every hop records the IP that hit the server.
//        Every response sends "Connection: close", so the client (browser/curl)
//        must open a NEW connection through the proxy for every hop. That is what
//        lets a per-request / per-connection rotating proxy actually rotate.
//
// Endpoints
//   /check?n=10&delay=0   start a test (n = 2..50 hits, delay = 0..60 sec between hits)
//   /h/<sid>/<i>          one recorded hit (internal, followed via redirect)
//   /hit/<sid>            manual extra hit on an existing session (for slow / long sticky tests)
//   /r/<sid>              result page (add ?format=json for JSON)
//   /ip                   just prints your IP (plain text)
//
// Env
//   PORT=8080
//   TRUST_PROXY=1   use X-Forwarded-For / CF-Connecting-IP (set this when deployed
//                   behind Render/Railway/Cloudflare/nginx; leave unset on a bare VPS)

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = Number(process.env.PORT) || 8080;
// Render (and similar hosts) put a load balancer in front, so the real visitor IP is in X-Forwarded-For.
// Render sets RENDER=true automatically, so no manual setting is needed there.
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || !!process.env.RENDER;
const SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2h
const MAX_SESSIONS = 5000;

const sessions = new Map(); // sid -> { created, n, delay, hits: [] }

setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) if (now - s.created > SESSION_TTL_MS) sessions.delete(sid);
}, 10 * 60 * 1000).unref();

function clientIp(req) {
  if (TRUST_PROXY) {
    const cf = req.headers['cf-connecting-ip'];
    if (cf) return String(cf).trim();
    const xff = req.headers['x-forwarded-for'];
    if (xff) return String(xff).split(',')[0].trim();
    const xr = req.headers['x-real-ip'];
    if (xr) return String(xr).trim();
  }
  return (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
}

// Headers a proxy may add that leak the real IP / reveal a proxy
const LEAK_HEADERS = ['x-forwarded-for', 'via', 'forwarded', 'x-real-ip', 'client-ip', 'x-client-ip', 'x-proxy-id', 'proxy-connection'];

function recordHit(s, req) {
  const leaks = {};
  for (const h of LEAK_HEADERS) if (req.headers[h]) leaks[h] = String(req.headers[h]);
  s.hits.push({
    i: s.hits.length + 1,
    ip: clientIp(req),
    t: Date.now(),
    port: req.socket.remotePort,
    ua: String(req.headers['user-agent'] || ''),
    leaks,
  });
}

function analyze(s) {
  const hits = s.hits;
  const ips = hits.map(h => h.ip);
  const n = ips.length;
  const unique = [...new Set(ips)];
  let changes = 0;
  for (let i = 1; i < n; i++) if (ips[i] !== ips[i - 1]) changes++;

  // runs of consecutive identical IPs
  const runs = [];
  for (const ip of ips) {
    if (runs.length && runs[runs.length - 1].ip === ip) runs[runs.length - 1].len++;
    else runs.push({ ip, len: 1 });
  }
  // IPs that came back after a different IP (small pool / reuse)
  const seen = new Set();
  const returned = new Set();
  for (const r of runs) { if (seen.has(r.ip)) returned.add(r.ip); seen.add(r.ip); }

  let verdict, type, detail;
  if (n < 2) {
    type = 'incomplete'; verdict = 'Not enough hits yet';
    detail = 'Need at least 2 hits to decide.';
  } else if (unique.length === 1) {
    type = 'sticky'; verdict = `STICKY — same IP on all ${n} hits`;
    detail = 'IP never changed. Run again with a delay (e.g. delay=30) to see how long the sticky session lasts.';
  } else if (changes === n - 1) {
    type = 'rotating-every'; verdict = 'ROTATING — IP changed on EVERY hit';
    detail = `${unique.length} unique IPs in ${n} hits (per-request rotation).`;
  } else {
    const full = runs.slice(0, -1).map(r => r.len); // last run may be cut off
    const allEqual = full.length > 0 && full.every(l => l === full[0]);
    const avg = (n / runs.length).toFixed(1);
    if (allEqual && runs[runs.length - 1].len <= full[0]) {
      type = 'rotating-fixed'; verdict = `ROTATING — IP changes every ${full[0]} hits`;
      detail = `Regular pattern: ${runs.map(r => r.len).join(' / ')} hits per IP.`;
    } else {
      type = 'rotating-random'; verdict = 'ROTATING — RANDOM / irregular';
      detail = `IP changed ${changes} of ${n - 1} times. Hits per IP: ${runs.map(r => r.len).join(' / ')} (avg ${avg}).`;
    }
  }
  if (returned.size) detail += ` Repeated IPs came back later (${[...returned].join(', ')}) → small pool or sticky slots.`;

  const durMs = n > 1 ? hits[n - 1].t - hits[0].t : 0;
  return { type, verdict, detail, totalHits: n, uniqueIps: unique.length, changes, runs, durationSec: +(durMs / 1000).toFixed(2), ips: unique };
}

function esc(x) {
  return String(x).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function send(res, code, body, type = 'text/html; charset=utf-8', extra = {}) {
  res.writeHead(code, {
    'Content-Type': type,
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'Pragma': 'no-cache',
    'Connection': 'close', // force a fresh connection (and fresh proxy tunnel) every hop
    ...extra,
  });
  res.end(body);
}

function redirect(res, loc) { send(res, 302, `Redirecting to ${loc}\n`, 'text/plain', { Location: loc }); }

const sleep = ms => new Promise(r => setTimeout(r, ms));
const wantsHtml = req => /text\/html/.test(String(req.headers.accept || ''));

const COLORS = ['#2563eb', '#dc2626', '#16a34a', '#d97706', '#7c3aed', '#0891b2', '#db2777', '#4d7c0f', '#9333ea', '#ea580c'];

function page(title, inner, refresh) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
${refresh ? `<meta http-equiv="refresh" content="${refresh.sec};url=${esc(refresh.url)}">` : ''}
<title>${esc(title)}</title><style>
:root{--bg:#f7f7f8;--card:#fff;--fg:#111;--mut:#666;--bd:#e3e3e6}
@media(prefers-color-scheme:dark){:root{--bg:#111214;--card:#1a1b1e;--fg:#eee;--mut:#999;--bd:#2c2d31}}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Arial,sans-serif}
.w{max-width:900px;margin:0 auto;padding:24px 16px}.c{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:16px}
h1{font-size:22px;margin:0 0 4px}.m{color:var(--mut);font-size:13px}.v{font-size:20px;font-weight:700;margin:4px 0}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--bd)}
code,.mono{font-family:ui-monospace,Consolas,monospace}.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px}
.chg{color:#dc2626;font-weight:600}.s{color:#16a34a}.r{color:#d97706}a{color:#2563eb}input{padding:6px;width:70px}
button{padding:7px 14px;border-radius:8px;border:1px solid var(--bd);background:#2563eb;color:#fff;cursor:pointer}
.ov{overflow-x:auto}</style></head><body><div class="w">${inner}</div></body></html>`;
}

function homePage(host, proto) {
  return page('Proxy IP Checker', `
<div class="c"><h1>Proxy IP Checker</h1><div class="m">Sticky vs rotating — records every hit through a redirect chain</div></div>
<div class="c"><form action="/check" method="get">
Hits: <input name="n" type="number" value="10" min="2" max="50">
&nbsp; Delay between hits (sec): <input name="delay" type="number" value="0" min="0" max="60">
&nbsp; <button>Start test</button></form>
<p class="m">Open this through the proxy you want to test. Each hop forces a new connection (<code>Connection: close</code>).</p></div>
<div class="c"><b>curl (recommended — exact proxy test)</b>
<pre class="mono ov">curl -sL -x http://USER:PASS@PROXY:PORT "${proto}://${esc(host)}/check?n=10"
curl -sL -x http://USER:PASS@PROXY:PORT "${proto}://${esc(host)}/check?n=10&format=json"</pre></div>`);
}

function resultPage(sid, s) {
  const a = analyze(s);
  const color = {};
  a.ips.forEach((ip, i) => (color[ip] = COLORS[i % COLORS.length]));
  const cls = a.type === 'sticky' ? 's' : a.type.startsWith('rotating') ? 'r' : '';
  const rows = s.hits.map((h, k) => {
    const prev = s.hits[k - 1];
    const changed = prev && prev.ip !== h.ip;
    const dt = prev ? ((h.t - prev.t) / 1000).toFixed(2) + 's' : '—';
    const leaks = Object.keys(h.leaks).length ? Object.entries(h.leaks).map(([k2, v]) => `${esc(k2)}: ${esc(v)}`).join('<br>') : '<span class="m">none</span>';
    return `<tr><td>${h.i}</td><td class="mono"><span class="dot" style="background:${color[h.ip]}"></span>${esc(h.ip)}</td>
<td>${changed ? '<span class="chg">CHANGED</span>' : k === 0 ? '<span class="m">first</span>' : 'same'}</td>
<td class="mono">${new Date(h.t).toISOString().slice(11, 23)}</td><td>${dt}</td><td class="mono m">${leaks}</td></tr>`;
  }).join('');
  const strip = s.hits.map(h => `<span title="${esc(h.ip)}" style="display:inline-block;width:22px;height:22px;border-radius:4px;margin:1px;background:${color[h.ip]}"></span>`).join('');
  return page('Result — Proxy IP Checker', `
<div class="c"><h1>Result</h1><div class="m">Session <code>${esc(sid)}</code> · ${a.totalHits} hits · ${a.durationSec}s</div>
<div class="v ${cls}">${esc(a.verdict)}</div><div>${esc(a.detail)}</div>
<div style="margin-top:10px">${strip}</div></div>
<div class="c"><table><tr><td>Unique IPs</td><td><b>${a.uniqueIps}</b></td></tr>
<tr><td>IP changes</td><td><b>${a.changes}</b> of ${Math.max(a.totalHits - 1, 0)} transitions</td></tr>
<tr><td>Hits per IP (in order)</td><td class="mono">${a.runs.map(r => r.len).join(' / ')}</td></tr></table></div>
<div class="c ov"><table><tr><th>#</th><th>IP</th><th>Change</th><th>Time (UTC)</th><th>Δ</th><th>Proxy headers seen</th></tr>${rows}</table></div>
<div class="c">Add more hits later (to test how long a sticky IP lasts): open <a href="/hit/${esc(sid)}">/hit/${esc(sid)}</a> any time, then refresh this page.
<br><a href="/check?n=${s.n}&delay=${s.delay}">Run again</a> · <a href="/r/${esc(sid)}?format=json">JSON</a> · <a href="/">Home</a></div>`);
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://x');
    const p = u.pathname.split('/').filter(Boolean);

    if (u.pathname === '/') {
      const proto = TRUST_PROXY && req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
      return send(res, 200, homePage(req.headers.host || `localhost:${PORT}`, proto));
    }
    if (u.pathname === '/ip') return send(res, 200, clientIp(req) + '\n', 'text/plain');
    if (u.pathname === '/favicon.ico') return send(res, 204, '');

    if (u.pathname === '/check') {
      const n = Math.min(Math.max(parseInt(u.searchParams.get('n')) || 10, 2), 50);
      const delay = Math.min(Math.max(parseFloat(u.searchParams.get('delay')) || 0, 0), 60);
      const json = u.searchParams.get('format') === 'json';
      if (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
      const sid = crypto.randomBytes(5).toString('hex');
      sessions.set(sid, { created: Date.now(), n, delay, json, hits: [] });
      return redirect(res, `/h/${sid}/1`);
    }

    if (p[0] === 'h' && p.length === 3) {
      const s = sessions.get(p[1]);
      if (!s) return send(res, 404, 'Session expired. Start again at /check\n', 'text/plain');
      const i = parseInt(p[2]);
      if (i !== s.hits.length + 1) return redirect(res, `/r/${p[1]}`); // ignore reloads/duplicates
      recordHit(s, req);
      const next = i >= s.n ? `/r/${p[1]}${s.json ? '?format=json' : ''}` : `/h/${p[1]}/${i + 1}`;
      if (s.delay > 0 && i < s.n) {
        if (wantsHtml(req)) {
          return send(res, 200, page(`Hit ${i}/${s.n}`, `<div class="c"><h1>Hit ${i} / ${s.n} recorded</h1>
<div class="mono v">${esc(clientIp(req))}</div><div class="m">Next hit in ${s.delay}s…</div></div>`, { sec: s.delay, url: next }));
        }
        await sleep(s.delay * 1000); // curl: wait server-side, then redirect
      }
      return redirect(res, next);
    }

    if (p[0] === 'hit' && p.length === 2) {
      const s = sessions.get(p[1]);
      if (!s) return send(res, 404, 'Session expired.\n', 'text/plain');
      recordHit(s, req);
      return redirect(res, `/r/${p[1]}`);
    }

    if (p[0] === 'r' && p.length === 2) {
      const s = sessions.get(p[1]);
      if (!s) return send(res, 404, 'Session expired. Start again at /check\n', 'text/plain');
      if (u.searchParams.get('format') === 'json' || (!wantsHtml(req) && /curl|wget|python|powershell/i.test(String(req.headers['user-agent'])))) {
        const a = analyze(s);
        return send(res, 200, JSON.stringify({ session: p[1], ...a, hits: s.hits.map(h => ({ i: h.i, ip: h.ip, time: new Date(h.t).toISOString(), leaks: h.leaks })) }, null, 2) + '\n', 'application/json');
      }
      return send(res, 200, resultPage(p[1], s));
    }

    send(res, 404, 'Not found\n', 'text/plain');
  } catch (e) {
    send(res, 500, 'Error: ' + e.message + '\n', 'text/plain');
  }
});

server.keepAliveTimeout = 0;
server.listen(PORT, () => console.log(`Proxy IP Checker on http://localhost:${PORT}  (TRUST_PROXY=${TRUST_PROXY})`));
