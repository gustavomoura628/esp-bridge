"""Compact, zero-CDN, strict-CSP browser console served at GET /.

Security properties:
- Uses per-request CSP nonce (no 'unsafe-inline' scripts or styles, zero inline event handlers).
- Keeps Bearer token strictly in memory (no sessionStorage/localStorage).
- Acquires a single-use 15-second WS ticket via POST /ws-ticket instead of putting the
  long-lived Bearer token in the WebSocket URL query string.
"""

WEB_UI_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>esp-bridge Console</title>
<style nonce="__CSP_NONCE__">
  :root { color-scheme: dark; }
  body { margin:0; font:14px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
         background:#0b1020; color:#e2e8f0; display:flex; flex-direction:column; height:100vh; }
  header { padding:10px 14px; background:#111827; border-bottom:1px solid #1f2937;
           display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  input, select, button { background:#1f2937; color:#e2e8f0; border:1px solid #374151;
                          border-radius:6px; padding:6px 10px; font:inherit; }
  button { cursor:pointer; }
  button.primary { background:#0284c7; border-color:#0369a1; }
  button.warn { background:#b45309; border-color:#92400e; }
  button.danger { background:#991b1b; border-color:#7f1d1d; }
  button:disabled { opacity:.45; cursor:default; }
  #term { flex:1; overflow:auto; padding:12px 14px; white-space:pre-wrap; word-break:break-word;
          background:#060913; font-size:13px; }
  .sys { color:#38bdf8; }
  .err { color:#f87171; }
  footer { padding:8px 14px; background:#111827; border-top:1px solid #1f2937;
           display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  #tx { flex:1; min-width:200px; }
  #tok { width:220px; }
  #off { width:82px; }
  #bin { width:170px; }
  .flbl { display:inline-flex; align-items:center; gap:4px; }
  #pill { font-size:12px; padding:3px 8px; border-radius:999px; background:#374151; }
  #pill.ok { background:#14532d; color:#86efac; }
</style>
</head>
<body>
<header>
  <strong>esp-bridge</strong>
  <span id="pill">disconnected</span>
  <input id="tok" type="password" autocomplete="off" spellcheck="false" placeholder="Bearer token">
  <button id="btn-connect" class="primary">Connect</button>
  <button id="btn-reset">Reset</button>
  <button id="btn-boot" class="warn">Bootloader</button>
  <button id="btn-info">Chip Info</button>
  <select id="baud">
    <option>115200</option><option>230400</option><option>460800</option><option>921600</option>
  </select>
  <label class="flbl">Flash@<input id="off" value="0x10000"><input id="bin" type="file" accept=".bin"></label>
  <button id="btn-flash" class="danger">Flash</button>
  <button id="btn-clear">Clear</button>
</header>
<div id="term"></div>
<footer>
  <input id="tx" autocomplete="off" placeholder="Send line to ESP32 serial (Enter to send)...">
  <select id="eol"><option value="\\n">LF</option><option value="\\r\\n">CRLF</option><option value="">Raw</option></select>
  <button id="btn-send" class="primary">Send</button>
  <label><input id="hex" type="checkbox"> Hex</label>
</footer>
<script nonce="__CSP_NONCE__">
let ws = null;
const term = document.getElementById('term');
const pill = document.getElementById('pill');
const tokEl = document.getElementById('tok');

function append(text, cls) {
  const s = document.createElement('span');
  if (cls) s.className = cls;
  s.textContent = text;
  term.appendChild(s);
  if (term.childNodes.length > 2000) term.removeChild(term.firstChild);
  term.scrollTop = term.scrollHeight;
}
function hdrs(extra) {
  return Object.assign({ 'Authorization': 'Bearer ' + tokEl.value.trim() }, extra || {});
}
async function connectWs() {
  if (ws) { try { ws.close(); } catch(e){} }
  const r = await fetch('/ws-ticket', { method: 'POST', headers: hdrs() });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ticket) {
    append('[ws auth failed: ' + (j.error || r.status) + ']\\n', 'err');
    return;
  }
  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  ws = new WebSocket(proto + location.host + '/serial?ticket=' + encodeURIComponent(j.ticket));
  ws.binaryType = 'arraybuffer';
  ws.onopen = () => { pill.textContent = 'connected'; pill.className = 'ok'; append('[ws connected]\\n', 'sys'); };
  ws.onclose = (e) => { pill.textContent = 'disconnected (' + e.code + ')'; pill.className = ''; append('[ws closed]\\n', 'err'); };
  ws.onmessage = (ev) => {
    if (typeof ev.data === 'string') {
      append('[event] ' + ev.data + '\\n', 'sys');
    } else {
      const u8 = new Uint8Array(ev.data);
      if (document.getElementById('hex').checked) {
        append(Array.from(u8).map(b => b.toString(16).padStart(2,'0')).join(' ') + ' ');
      } else {
        append(new TextDecoder('utf-8', {fatal:false}).decode(u8));
      }
    }
  };
}
function sendLine() {
  const el = document.getElementById('tx');
  if (!ws || ws.readyState !== 1) return append('[not connected]\\n', 'err');
  const eol = document.getElementById('eol').value.replace('\\\\r','\\r').replace('\\\\n','\\n');
  ws.send(el.value + eol);
  el.value = '';
}
async function doReset(mode) {
  append('[reset ' + mode + '...]\\n', 'sys');
  const r = await fetch('/reset?mode=' + encodeURIComponent(mode), { method:'POST', headers:hdrs() });
  append(await r.text() + '\\n', r.ok ? 'sys' : 'err');
}
async function doInfo() {
  append('[reading chip info...]\\n', 'sys');
  const r = await fetch('/chip-info', { headers:hdrs() });
  const j = await r.json().catch(() => ({}));
  append((j.output || JSON.stringify(j)) + '\\n', r.ok ? 'sys' : 'err');
}
async function doBaud() {
  const b = document.getElementById('baud').value;
  const r = await fetch('/baud', { method:'POST', headers:hdrs({'Content-Type':'application/json'}), body:JSON.stringify({baud:Number(b)}) });
  append('[baud] ' + await r.text() + '\\n', r.ok ? 'sys' : 'err');
}
async function doFlash() {
  const f = document.getElementById('bin').files[0];
  if (!f) return append('[choose a .bin file first]\\n', 'err');
  const off = document.getElementById('off').value.trim() || '0x10000';
  append('[flashing ' + f.name + ' (' + f.size + ' B) @ ' + off + '...]\\n', 'sys');
  const r = await fetch('/flash?offset=' + encodeURIComponent(off), {
    method:'POST', headers:hdrs({'Content-Type':'application/octet-stream'}), body:f
  });
  const j = await r.json().catch(() => ({}));
  append((j.output || JSON.stringify(j)) + '\\n', (r.ok && j.ok) ? 'sys' : 'err');
}

document.getElementById('btn-connect').addEventListener('click', connectWs);
document.getElementById('btn-reset').addEventListener('click', () => doReset('hard'));
document.getElementById('btn-boot').addEventListener('click', () => doReset('bootloader'));
document.getElementById('btn-info').addEventListener('click', doInfo);
document.getElementById('baud').addEventListener('change', doBaud);
document.getElementById('btn-flash').addEventListener('click', doFlash);
document.getElementById('btn-clear').addEventListener('click', () => { term.textContent = ''; });
document.getElementById('btn-send').addEventListener('click', sendLine);
document.getElementById('tx').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendLine(); });
</script>
</body>
</html>
"""


def render_web_ui(nonce: str) -> bytes:
    return WEB_UI_TEMPLATE.replace("__CSP_NONCE__", nonce).encode("utf-8")
