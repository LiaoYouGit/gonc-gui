package main

const pageHTML = `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>gonc VPN 隧道 Web 测试台</title>
<style>
  :root { --bg:#101418; --panel:#1a2027; --ink:#e6edf3; --dim:#8b98a5; --ok:#3fb950; --bad:#f85149; --accent:#4493f8; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--ink); font:14px/1.6 "Segoe UI",system-ui,sans-serif; }
  .wrap { max-width: 980px; margin: 0 auto; padding: 24px 16px 48px; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  .sub { color: var(--dim); margin-bottom: 18px; }
  .panel { background: var(--panel); border: 1px solid #2b3440; border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; }
  .row { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  input[type=text] { flex:1; min-width:260px; background:#0d1117; color:var(--ink); border:1px solid #2b3440; border-radius:6px; padding:8px 10px; font-family:Consolas,monospace; }
  button { background:var(--accent); color:#fff; border:0; border-radius:6px; padding:8px 16px; cursor:pointer; font-size:14px; }
  button.ghost { background:#21262d; }
  button:disabled { opacity:.45; cursor:not-allowed; }
  .state { font-weight:600; }
  .state.idle,.state.starting { color:var(--dim); } .state.ready { color:var(--ok); } .state.lost { color:var(--bad); }
  .ep { font-family:Consolas,monospace; color:var(--accent); }
  #log { background:#0d1117; border:1px solid #2b3440; border-radius:8px; padding:10px; height:340px; overflow-y:auto; font:12px/1.55 Consolas,monospace; white-space:pre-wrap; word-break:break-all; }
  .lv-error { color:var(--bad); } .lv-warn { color:#e3b341; } .lv-info { color:var(--ink); }
  table { width:100%; border-collapse:collapse; margin-top:8px; }
  td,th { padding:6px 8px; border-bottom:1px solid #2b3440; text-align:left; }
  .ok { color:var(--ok); font-weight:600; } .fail { color:var(--bad); font-weight:600; }
</style>
</head>
<body>
<div class="wrap">
  <h1>gonc VPN 隧道 Web 测试台</h1>
  <div class="sub">与桌面 GUI 完全相同的后端（goncrunner / goncembed），TunnelOnly 模式：只建 P2P 隧道与本地 SOCKS5，不安装系统 VPN 路由、不需要管理员。</div>

  <div class="panel">
    <div class="row">
      <input id="password" type="text" placeholder="服务端口令（留空用命令行 -password）">
      <button id="btnStart" onclick="start()">启动隧道</button>
      <button id="btnStop" class="ghost" onclick="stop()">停止</button>
      <button id="btnTest" class="ghost" onclick="test()">连通性测试</button>
    </div>
    <div class="row" style="margin-top:10px">
      <span>状态：<span id="state" class="state idle">idle</span></span>
      <span>SOCKS5：<span id="socks" class="ep">—</span></span>
    </div>
  </div>

  <div class="panel" id="results" style="display:none">
    <table id="resultTable"><thead><tr><th>探测项</th><th>结果</th><th>耗时</th><th>详情</th></tr></thead><tbody></tbody></table>
  </div>

  <div class="panel" style="padding:0">
    <div id="log"></div>
  </div>
</div>
<script>
let polling = null;
const $ = id => document.getElementById(id);
function setState(s, ep) {
  const el = $('state'); el.textContent = s; el.className = 'state ' + s;
  $('socks').textContent = ep || '—';
}
async function start() {
  $('btnStart').disabled = true;
  const body = new URLSearchParams();
  if ($('password').value) body.set('password', $('password').value);
  const r = await fetch('/api/start', {method:'POST', body});
  if (!r.ok) { alert(await r.text()); $('btnStart').disabled = false; return; }
  if (!polling) polling = setInterval(poll, 1000);
}
async function stop() {
  await fetch('/api/stop', {method:'POST'});
}
async function test() {
  $('btnTest').disabled = true;
  try {
    const r = await fetch('/api/test');
    const d = await r.json();
    if (d.error) { alert(d.error); return; }
    const tb = $('resultTable').querySelector('tbody');
    tb.innerHTML = '';
    for (const x of d.results) {
      tb.insertAdjacentHTML('beforeend',
        '<tr><td>' + x.name + '</td><td class="' + (x.ok?'ok':'fail') + '">' + (x.ok?'通过':'失败') +
        '</td><td>' + (x.millis||0) + 'ms</td><td>' + (x.detail||'') + '</td></tr>');
    }
    $('results').style.display = '';
  } finally { $('btnTest').disabled = false; }
}
async function poll() {
  try {
    const d = await (await fetch('/api/state')).json();
    setState(d.state, d.socks5);
    $('btnStart').disabled = d.running;
    const log = $('log');
    const html = d.events.map(e => {
      const cls = e.level === 'error' ? 'lv-error' : e.level === 'warn' ? 'lv-warn' : 'lv-info';
      return '<div class="' + cls + '">[' + (e.time||'') + '] ' + (e.level||'').toUpperCase() + ' ' + escapeHtml(e.message||'') + '</div>';
    }).join('');
    if (log.dataset.sig !== String(d.events.length)) {
      log.innerHTML = html || '<div style="color:#8b98a5">（暂无日志）</div>';
      log.dataset.sig = String(d.events.length);
      log.scrollTop = log.scrollHeight;
    }
  } catch (e) { /* server restarting */ }
}
function escapeHtml(s) { return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
poll(); polling = setInterval(poll, 1000);
</script>
</body>
</html>`
