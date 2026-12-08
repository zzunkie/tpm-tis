"""Build docs/replay.html: the six boots of host/demo.sh, replayed in a browser
from the recorded logs. Every console and verifier line on the page is copied
from the run directory; nothing is typed in by hand.

Usage: python3 -I tools/make-replay.py <run dir> [out.html]
       (run dir as written by host/demo.sh, e.g. results/2026-12-02-release-boots)
"""
import html
import json
import os
import re
import sys

run = sys.argv[1]
out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), '..', 'docs', 'replay.html')

SERIAL_KEEP = re.compile(r'^(AT-RESTART|AT-ONCE|AT-IRQ|AT-SECPOL (rogue_t|attestd_t cannot|type ))')


def serial_lines(n):
    p = os.path.join(run, str(n), 'serial.log')
    if not os.path.exists(p):
        return []
    keep = []
    for raw in open(p, encoding='utf-8', errors='replace'):
        line = raw.replace('\r', '').rstrip()
        if SERIAL_KEEP.match(line):
            keep.append(re.sub(r'\s{2,}', '  ', line))
    return keep


boots = []
cur = None
for raw in open(os.path.join(run, 'demo-output.txt'), encoding='utf-8'):
    line = raw.rstrip('\n')
    m = re.match(r'== (\d)/6\s+(.*)', line)
    if m:
        cur = {'n': int(m.group(1)), 'title': m.group(2), 'console': [], 'verifier': [], 'ssh': []}
        boots.append(cur)
        continue
    if cur is None or not line.strip():
        continue
    if line.startswith('  qnx | '):
        cur['console'].append(line[len('  qnx | '):].rstrip())
    elif line.startswith('ssh   | '):
        cur['ssh'].append(line[len('ssh   | '):])
    else:
        cur['verifier'].append(line.rstrip())

floor = None
cred = 'nothing sealed'
for b in boots:
    text = '\n'.join(b['console'] + b['verifier'])
    b['tests'] = serial_lines(b['n'])
    m = re.findall(r'AT-QTD floor now (\d+)', text) or re.findall(r'rollback floor from TPM: (\d+)', text)
    if m:
        floor = m[-1]
    m = re.search(r'mounted system image: version: (\d+)', text)
    mount = f'version {m.group(1)} mounted' if m else ('refused: below the floor' if 'system image refused' in text else 'not mounted')
    m = re.search(r"AT-CRED released by release (\d+)'s signed policy", text)
    if m:
        cred_now = f"released by the TPM: release {m.group(1)}'s signed policy"
    elif 'AT-CRED released' in text:
        cred_now = 'released by the TPM'
    elif 'nothing sealed' in text:
        cred_now = 'nothing sealed yet'
    elif re.search(r"AT-CRED refused: release (\d+)'s signed policy does not match", text):
        r = re.search(r"AT-CRED refused: release (\d+)'s signed policy does not match", text).group(1)
        cred_now = f"refused by the TPM: release {r}'s signed policy does not match this boot"
    elif 'unseal refused' in text or 'AT-CRED refused' in text:
        cred_now = 'refused by the TPM'
    elif 'has no release policy' in text:
        cred_now = 'refused: no release policy'
    else:
        cred_now = 'not used on this boot'
    if 'PROVISIONED' in text:
        cred_now += ('; then sealed to the release key' if 'release key' in text
                     else '; then sealed to PCR 4 and 9')
    m = re.search(r'VERDICT: (.*)', text)
    b['state'] = {'floor': floor or 'none', 'mount': mount, 'cred': cred_now,
                  'verdict': m.group(1) if m else 'not run on this boot'}

arm = []
p = os.path.join(run, 'aarch64-demo-serial.log')
if os.path.exists(p):
    on = False
    for raw in open(p, encoding='utf-8', errors='replace'):
        line = raw.replace('\r', '').rstrip()
        if 'AT-DEMO begin' in line:
            on = True
        counted = any(x.startswith('once') for x in arm)
        if on and (re.match(r'^(pids|irq|tpm|kill|once) +\|', line) or
                   (not counted and line.startswith(('tpm-tis:', 'tcti-tis:')))):
            arm.append(re.sub(r'\s{2,}', '  ', line))
        if 'AT-DEMO end' in line:
            break

# The counted fault runs: one line per case per boot, from the same logs.
ONCE = re.compile(r'(driver killed between commands|driver dies after taking a command, before the TPM sees it|'
                  r'driver dies right after handing a command to the TPM): (\d+) sent, (\d+) ok, (\d+) error; '
                  r'TPM counter (\d+) -> (\d+) \(\+(\d+)\)')
CASES = ['driver killed between commands', 'driver dies after taking a command, before the TPM sees it',
         'driver dies right after handing a command to the TPM']
once = {c: [] for c in CASES}
for where, lines in [(f'x86_64, boot {b["n"]}', b['tests']) for b in boots] + [('aarch64', arm)]:
    for t in lines:
        m = ONCE.search(t)
        if m:
            once[m.group(1)].append({'where': where, 'sent': int(m.group(2)), 'ok': int(m.group(3)),
                                     'err': int(m.group(4)), 'from': int(m.group(5)), 'to': int(m.group(6)),
                                     'delta': int(m.group(7))})
assert all(once[c] for c in CASES), 'no counted fault runs in the logs'

data = {'run': os.path.basename(os.path.normpath(run)), 'boots': boots, 'arm': arm,
        'once': [once[c] for c in CASES]}

PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>tpm-tis replay</title>
<style>
:root{--bg:#f7f8fa;--panel:#fff;--ink:#16191d;--ink2:#4b535c;--line:#d5d9de;--ours:#1d4ed8;--ok:#0f7b3d;--bad:#b42318;--hl:#fff1b8;--hlb:#c99a00;--mono:"SF Mono",Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#101215;--panel:#181b20;--ink:#e8eaed;--ink2:#a3abb5;--line:#2c3138;--ours:#7aa2ff;--ok:#4cc38a;--bad:#ff7b72;--hl:#3a3212;--hlb:#c9a227}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,"Helvetica Neue",Arial,sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 16px 48px}
h1{font-size:26px;margin:0 0 4px}
.sub{color:var(--ink2);margin:0 0 18px;max-width:900px}
nav{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}
nav button{font:inherit;font-size:15px;padding:7px 12px;border-radius:7px;border:1.5px solid var(--line);background:var(--panel);color:var(--ink);cursor:pointer}
nav button[aria-pressed=true]{border-color:var(--ours);color:var(--ours);font-weight:600}
nav .play{margin-left:auto}
.state{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:0 0 14px}
.state div{background:var(--panel);border:1.5px solid var(--line);border-radius:8px;padding:9px 12px}
.state b{display:block;font-size:13px;color:var(--ink2);font-weight:600}
.state span{font-size:17px;font-weight:600}
.state .bad{color:var(--bad)}.state .ok{color:var(--ok)}
h2{font-size:19px;margin:6px 0 10px}
.cols{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:14px}
section{background:var(--panel);border:1.5px solid var(--line);border-radius:8px;overflow:hidden;margin-bottom:14px}
section h3{margin:0;font-size:14px;padding:7px 12px;border-bottom:1px solid var(--line);color:var(--ink2)}
pre{margin:0;padding:10px 12px;font:13.5px/1.5 var(--mono);white-space:pre-wrap;word-break:break-word}
pre .l{display:block}
pre .hid{visibility:hidden}
mark{background:var(--hl);color:inherit;outline:1px solid var(--hlb);border-radius:3px}
.pass{color:var(--ok)}.fail{color:var(--bad)}
footer{color:var(--ink2);font-size:14px;margin-top:8px}
.cols.one{grid-template-columns:1fr}
.ex{padding:0 0 4px;margin-bottom:26px}
.ex h3{font-size:15px;color:var(--ink)}
.ex .pick{display:flex;flex-wrap:wrap;gap:8px;padding:12px 12px 4px}
.ex .pick button{font:inherit;font-size:15px;text-align:left;padding:8px 12px;border-radius:7px;border:1.5px solid var(--line);background:var(--panel);color:var(--ink);cursor:pointer;flex:1 1 220px}
.ex .pick button b{display:block;font-size:13px;color:var(--ink2)}
.ex .pick button[aria-pressed=true]{border-color:var(--ours);box-shadow:inset 0 0 0 1px var(--ours)}
.ex svg{display:block;width:100%;height:auto;max-width:900px;margin:6px auto 0;color:var(--ink)}
.ex .lane{fill:none;stroke:var(--line);stroke-width:1.5}
.ex .lbl{font:600 14px -apple-system,"Helvetica Neue",Arial,sans-serif;fill:currentColor}
.ex .msg{font:13px var(--mono);fill:currentColor}
.ex .why{font:13px -apple-system,"Helvetica Neue",Arial,sans-serif;fill:var(--ink2)}
.ex .arr{stroke:currentColor;stroke-width:1.8;fill:none}.ex .arr.back{stroke-dasharray:5 4}
.ex .bad{stroke:var(--bad);fill:var(--bad)}.ex .okc{fill:var(--ok)}
.ex .note{padding:4px 14px 0;margin:0;color:var(--ink2);font-size:15px}
.ex table{border-collapse:collapse;margin:10px 12px 12px;font-size:14px;width:calc(100% - 24px)}
.ex th,.ex td{border-bottom:1px solid var(--line);padding:5px 8px;text-align:right}
.ex th:first-child,.ex td:first-child{text-align:left}
.ex th{color:var(--ink2);font-weight:600}
.ex .sum{font-weight:600}
.ex .flowwrap{overflow-x:auto;padding:0 12px}
.ex td,.ex th{white-space:nowrap}.ex .short{display:none}
@media (max-width:820px){.ex svg{min-width:640px}.ex .long{display:none}.ex .short{display:inline}.ex table{font-size:13px}.ex th,.ex td{padding:5px 4px}.cols{grid-template-columns:1fr}.state{grid-template-columns:repeat(2,minmax(0,1fr))}nav .play{margin-left:0}}
</style></head><body><main>
<h1>tpm-tis: one device, six boots, replayed from the logs</h1>
<p class="sub">QNX 8.0 x86_64 with the system security policy enforced, under QEMU with swtpm as the TPM. One disk image per boot, one TPM for all six, so the TPM's state carries over. Every line below is copied from <code id="run"></code> in the repository.</p>
<section class="ex" id="ex" aria-labelledby="exh"><h3 id="exh">Kill the driver during a TPM command: pick the moment</h3>
<div class="pick" id="pick" role="group" aria-label="When the driver dies"></div>
<div class="flowwrap"><svg id="flow" viewBox="0 0 900 250" role="img" aria-labelledby="flowdesc"><desc id="flowdesc"></desc></svg></div>
<p class="note" id="exnote"></p>
<table><thead><tr><th>Run</th><th>Sent</th><th>Worked</th><th>Error<span class="long"> to the caller</span></th><th><span class="long">TPM counter</span><span class="short">Counter</span></th></tr></thead><tbody id="exrows"></tbody></table>
</section>
<div id="boots"><nav id="nav" aria-label="Boots"></nav>
<div class="state" id="state" aria-live="polite"></div>
<h2 id="title"></h2>
<div class="cols" id="cols">
<div><section><h3>device console (serial)</h3><pre id="console"></pre></section>
<section id="testsec"><h3>driver tests on this boot (serial)</h3><pre id="tests"></pre></section></div>
<div id="right"><section id="versec"><h3>verifier off the device (host)</h3><pre id="verifier"></pre></section>
<section id="sshsec"><h3>root logs in over ssh (host)</h3><pre id="ssh"></pre></section></div>
</div>
</div>
<footer>Generated by <code>tools/make-replay.py</code>. The table under the diagram counts the <code>AT-ONCE</code> lines of boots 1-3 and the <code>once</code> lines of the aarch64 log. The aarch64 view is <code>aarch64-demo-serial.log</code>: a TPM client runs while the driver is killed twice, then the three counted fault points.</footer>
</main>
<script type="application/json" id="data">__DATA__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
const $ = id => document.getElementById(id);
$('run').textContent = 'results/' + D.run + '/';
const MARK = [/irq=\d+/, /AT-QTD floor read again: \d+/, /rollback floor from TPM: \d+/, /system image refused[^)]*/,
  /updater got an error/, /VERDICT: .*/, /changed: \S+/, /AT-CRED \w+/, /Operation not permitted/, /\(\+\d+\)/, /tabrm \d+/];
function render(el, lines, reveal) {
  el.textContent = '';
  lines.forEach((t, i) => {
    const s = document.createElement('span'); s.className = 'l';
    let h = t.replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
    for (const re of MARK) { h = h.replace(re, m => '<mark>' + m + '</mark>'); }
    if (/^PASS/.test(t)) h = '<span class="pass">' + h + '</span>';
    if (/^FAIL/.test(t)) h = '<span class="fail">' + h + '</span>';
    s.innerHTML = h || ' ';
    if (reveal && i >= reveal) s.classList.add('hid');
    el.appendChild(s);
  });
}
const views = D.boots.map(b => ({key: String(b.n), label: 'Boot ' + b.n, b}));
if (D.arm.length) views.push({key: 'arm', label: 'aarch64: kills under a client', arm: D.arm});
let idx = 0, timer = null;
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
function stateBox(name, value, cls) { return '<div><b>' + name + '</b><span class="' + (cls||'') + '">' + value + '</span></div>'; }
function show(i, animate) {
  idx = i; const v = views[i];
  if (location.hash !== '#' + v.key) history.replaceState(null, '', '#' + v.key);
  [...$('nav').querySelectorAll('button[data-i]')].forEach(btn => btn.setAttribute('aria-pressed', btn.dataset.i == i));
  if (v.arm) {
    $('title').textContent = 'aarch64 on QEMU virt: the driver is killed while a TPM client keeps working';
    $('state').innerHTML = stateBox('board', 'QEMU virt, GIC interrupt 144') + stateBox('broker', 'tabrm, same process ID throughout');
    render($('console'), v.arm, 0); $('testsec').hidden = true; $('right').hidden = true; $('cols').classList.add('one'); return;
  }
  const b = v.b, s = b.state;
  $('title').textContent = 'Boot ' + b.n + ': ' + b.title;
  $('state').innerHTML = stateBox('rollback floor in the TPM', s.floor) + stateBox('system image', s.mount, /refused/.test(s.mount) ? 'bad' : 'ok') +
    stateBox('device credential', s.cred, /refused/.test(s.cred) ? 'bad' : (/released/.test(s.cred) ? 'ok' : '')) +
    stateBox('verifier', s.verdict, s.verdict === 'TRUSTED' ? 'ok' : (/NOT/.test(s.verdict) ? 'bad' : ''));
  const lines = b.console;
  render($('console'), lines, animate && !reduce ? 1 : 0);
  $('testsec').hidden = !b.tests.length; render($('tests'), b.tests, 0);
  $('versec').hidden = !b.verifier.length; render($('verifier'), b.verifier, 0);
  $('sshsec').hidden = !b.ssh.length; render($('ssh'), b.ssh, 0);
  const empty = !b.verifier.length && !b.ssh.length;
  $('right').hidden = empty; $('cols').classList.toggle('one', empty);
  if (animate && !reduce) {
    let k = 1; const spans = $('console').children;
    const step = setInterval(() => { if (k >= spans.length) { clearInterval(step); return; } spans[k++].classList.remove('hid'); }, 180);
  }
}
views.forEach((v, i) => {
  const btn = document.createElement('button'); btn.textContent = v.label; btn.dataset.i = i;
  btn.onclick = () => { stop(); show(i, true); }; $('nav').appendChild(btn);
});
const play = document.createElement('button'); play.className = 'play'; play.textContent = 'Play all';
function stop() { if (timer) { clearInterval(timer); timer = null; play.textContent = 'Play all'; } }
play.onclick = () => {
  if (timer) { stop(); return; }
  play.textContent = 'Stop'; show(0, true);
  timer = setInterval(() => { if (idx + 1 >= views.length) { stop(); return; } show(idx + 1, true); }, 4500);
};
$('nav').appendChild(play);
// The explainer: one command's path for each fault point, and the counted runs.
const X = {client: 80, tcti: 300, drv: 540, tpm: 790};
const CASE = [
  {name: 'Between two commands', how: 'SIGKILL while no command is inside the driver',
   steps: [['client', 'tcti', "a client's command"], ['tcti', 'drv', 'write() to the dead driver', 'x'],
           ['drv', 'tcti', 'EBADF: the TPM never saw it', 'back'], ['tcti', 'drv', 'reopen, write() again'],
           ['drv', 'tpm', 'run it', 'run'], ['tcti', 'client', 'response', 'back']],
   note: 'tpm-sup has already started a new driver. EBADF means the connection belonged to a driver that died before this command, so the module reopens /dev/tpm0 and sends it again. Every command works, once.'},
  {name: 'After taking a command, before the TPM sees it', how: 'tpm-tis -k 5: every 5th command',
   steps: [['client', 'tcti', "a client's command"], ['tcti', 'drv', 'write()'], ['drv', 'drv', 'driver dies', 'x'],
           ['drv', 'tcti', 'ESRCH: died during the command', 'back'], ['tcti', 'client', 'error, not resent', 'back']],
   note: 'The module cannot tell whether the TPM ran a command the driver had taken, so it returns an error and reconnects for the next one. Here the TPM never ran it: the counter rises only for the commands that worked.'},
  {name: 'Right after telling the TPM to run it', how: 'tpm-tis -K 5: every 5th command',
   steps: [['client', 'tcti', "a client's command"], ['tcti', 'drv', 'write()'], ['drv', 'tpm', 'command, then tpmGo', 'run'],
           ['drv', 'drv', 'driver dies', 'x'], ['drv', 'tcti', 'ESRCH: died during the command', 'back'],
           ['tcti', 'client', 'error, not resent', 'back']],
   note: 'The TPM ran the command, and the caller got an error. Sending it again would run it twice; the counter shows it ran once.'}];
function svgEl(name, attrs, text) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', name);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (text) e.textContent = text;
  return e;
}
function drawCase(k) {
  const c = CASE[k], svg = $('flow');
  [...svg.querySelectorAll(':scope > :not(desc)')].forEach(e => e.remove());
  $('flowdesc').textContent = c.name + ': ' + c.steps.map(s => s[2]).join(', then ') + '.';
  const defs = svgEl('defs', {});
  const mk = svgEl('marker', {id: 'ah', viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse'});
  mk.appendChild(svgEl('path', {d: 'M0,0 L10,5 L0,10 z', fill: 'currentColor'}));
  defs.appendChild(mk); svg.appendChild(defs);
  [['client', 'tabrm'], ['tcti', 'libtcti_tis.so.1'], ['drv', 'tpm-tis at /dev/tpm0'], ['tpm', 'TPM']].forEach(([key, label]) => {
    svg.appendChild(svgEl('text', {x: X[key], y: 22, 'text-anchor': 'middle', class: 'lbl'}, label));
    svg.appendChild(svgEl('line', {x1: X[key], x2: X[key], y1: 32, y2: 240, class: 'lane'}));
  });
  c.steps.forEach((s, i) => {
    const y = 58 + i * 34, a = X[s[0]], b = X[s[1]];
    if (s[3] === 'x') {
      const cx = b; svg.appendChild(svgEl('path', {d: `M${cx-9},${y-9} L${cx+9},${y+9} M${cx+9},${y-9} L${cx-9},${y+9}`, class: 'bad', 'stroke-width': 3}));
      if (a !== b) svg.appendChild(svgEl('line', {x1: a, x2: b - 14, y1: y, y2: y, class: 'arr', 'marker-end': 'url(#ah)'}));
      svg.appendChild(svgEl('text', {x: a !== b ? (a + b) / 2 : cx + 16, y: y - 7, 'text-anchor': a !== b ? 'middle' : 'start', class: 'msg'}, s[2]));
      return;
    }
    svg.appendChild(svgEl('line', {x1: a, x2: b + (b > a ? -3 : 3), y1: y, y2: y, class: 'arr' + (s[3] === 'back' ? ' back' : ''), 'marker-end': 'url(#ah)'}));
    svg.appendChild(svgEl('text', {x: (a + b) / 2, y: y - 7, 'text-anchor': 'middle', class: 'msg'}, s[2]));
    if (s[3] === 'run') svg.appendChild(svgEl('text', {x: X.tpm + 12, y: y + 18, class: 'why'}, 'counter +1'));
  });
  const runs = D.once[k];
  const sum = runs.reduce((t, r) => ({sent: t.sent + r.sent, ok: t.ok + r.ok, err: t.err + r.err, delta: t.delta + r.delta}), {sent: 0, ok: 0, err: 0, delta: 0});
  $('exnote').textContent = c.how + '. ' + c.note;
  $('exrows').innerHTML = runs.map(r => `<tr><td>${r.where}</td><td>${r.sent}</td><td>${r.ok}</td><td>${r.err}</td><td><span class="long">${r.from} → ${r.to} </span>(+${r.delta})</td></tr>`).join('') +
    `<tr class="sum"><td>All runs</td><td>${sum.sent}</td><td>${sum.ok}</td><td>${sum.err}</td><td>+${sum.delta}</td></tr>`;
  [...$('pick').children].forEach((btn, j) => btn.setAttribute('aria-pressed', j === k));
}
CASE.forEach((c, k) => {
  const btn = document.createElement('button'); btn.innerHTML = '<b>' + c.how + '</b>' + c.name;
  btn.onclick = () => drawCase(k); $('pick').appendChild(btn);
});
drawCase(2);
// ?view=explain or ?view=boots shows one part alone (used for the gallery images).
const only = new URLSearchParams(location.search).get('view');
if (only === 'explain') $('boots').hidden = true;
if (only === 'boots') $('ex').hidden = true;
function fromHash() { return Math.max(0, views.findIndex(v => '#' + v.key === location.hash)); }
addEventListener('hashchange', () => { stop(); show(fromHash(), false); });
show(fromHash(), false);
</script></body></html>
'''

os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
with open(out, 'w', encoding='utf-8') as f:
    f.write(PAGE.replace('__DATA__', json.dumps(data).replace('</', '<\\/')))
print(out, len(boots), 'boots,', len(arm), 'aarch64 lines')
