#!/usr/bin/env python3
"""live: kill the TPM driver of a running QNX 8.0 guest from a browser page.

Boots the aarch64 live image (tools/build-rt-image.sh with LIVE_SSH_KEY) on
QEMU's virt machine with a software TPM, or uses a guest that is already
running, and serves a page on 127.0.0.1. Each button runs
qnx/image-rt/at-live.sh in the guest over ssh: kill the driver, or send 10
TPM2_NV_Increment commands through tabrm while the driver dies at one of
three points. The page shows tabrm's pid, the driver's pid as the supervisor
restarts it, each command's result, and the TPM counter before and after.

  python3 host/live.py <image dir> --key <ssh private key> [--http 8765]
  python3 host/live.py --ssh-port 2222 --key <ssh private key>   (guest running)
  python3 host/live.py --record runs.json --key ...   (also save each run's lines)
  python3 host/live.py --page runs.json -o live.html  (the page replaying saved runs)

Env: QEMU (default qemu-system-aarch64), ACCEL (default tcg; kvm where the host
and QEMU support it), IRQCHIP (kernel-irqchip, as for
host/run-qnx-arm.sh), SMP (default 4), MEM (default 2G).
"""
import argparse
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

CASES = ("kill", "between", "before", "after")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Guest:
    def __init__(self, port, key):
        self.port, self.key = port, key
        self.procs, self.work = [], None

    def ssh_cmd(self, cmd):
        return ["ssh", "-p", str(self.port), "-i", self.key, "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                "root@127.0.0.1", cmd]

    def run(self, cmd, timeout=60):
        try:
            return subprocess.run(self.ssh_cmd(cmd), capture_output=True, text=True, timeout=timeout).stdout
        except subprocess.TimeoutExpired:
            return ""

    def lines(self, cmd):
        p = subprocess.Popen(self.ssh_cmd(cmd), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        try:
            for line in p.stdout:
                yield line.rstrip("\n")
        finally:
            if p.poll() is None:   # the page went away: end the run in the guest too
                p.kill()
                self.run("slay -f at-live.sh restart-probe; : > /dev/shmem/at/tpm-tis.args", timeout=20)
            p.wait()

    def boot(self, img, wrap=None):
        """wrap(sock, work), if given, returns the socket QEMU uses in place of
        swtpm's (host/run-slow-tpm.py puts host/slow_tpm.py there)."""
        self.work = tempfile.mkdtemp(prefix="at-live.")
        sock = os.path.join(self.work, "swtpm.sock")
        os.makedirs(os.path.join(self.work, "state"))
        self.procs.append(subprocess.Popen(["swtpm", "socket", "--tpm2", "--tpmstate", "dir=" + os.path.join(self.work, "state"),
                                            "--ctrl", "type=unixio,path=" + sock, "--log", "level=0"]))
        for _ in range(50):
            if os.path.exists(sock):
                break
            time.sleep(0.1)
        if wrap:
            sock = wrap(sock, self.work)
        accel = os.environ.get("ACCEL", "tcg")
        irqchip = os.environ.get("IRQCHIP")
        qemu = [os.environ.get("QEMU", "qemu-system-aarch64"), "-M", "virt,gic-version=3",
                "-accel", accel + (f",kernel-irqchip={irqchip}" if irqchip else ""),
                "-cpu", "max" if accel == "tcg" else "host", "-smp", os.environ.get("SMP", "4"), "-m", os.environ.get("MEM", "2G"),
                "-display", "none", "-monitor", "none", "-no-reboot", "-kernel", os.path.join(img, "output/ifs.bin"),
                "-drive", f"file={os.path.join(img, 'output/disk-qemu')},format=raw,if=none,id=drv0",
                "-device", "virtio-blk-device,drive=drv0",
                "-chardev", f"socket,id=chrtpm,path={sock}", "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
                "-device", "tpm-tis-device,tpmdev=tpm0,ppi=off",
                "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.port}-:22", "-device", "virtio-net-device,netdev=net0",
                "-object", "rng-random,filename=/dev/urandom,id=rng0", "-device", "virtio-rng-device,rng=rng0",
                "-serial", "file:" + os.path.join(self.work, "serial.log")]
        self.procs.append(subprocess.Popen(qemu))
        print(f"live: booting {img} (ACCEL={accel}); console log {self.work}/serial.log", flush=True)

    def wait(self, limit=600):
        t0 = time.time()
        while time.time() - t0 < limit:
            if any(p.poll() is not None for p in self.procs):
                sys.exit("live: QEMU or swtpm stopped; see the console log")
            if "tpm-tis" in self.run("at-live.sh state", timeout=20):
                return
            time.sleep(2)
        sys.exit("live: no ssh login to the guest; was the image built with LIVE_SSH_KEY?")

    def stop(self):
        for p in reversed(self.procs):
            p.terminate()
        if self.work:
            shutil.rmtree(self.work, ignore_errors=True)


def save(path, key, value):
    rec = json.load(open(path)) if os.path.exists(path) else {"state": {}, "runs": []}
    if key == "state":
        rec["state"] = value
    else:
        rec["runs"].append(value)
    with open(path, "w") as f:
        json.dump(rec, f, indent=1)


def handler(guest, lock, record=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, ctype, body):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path == "/":
                return self.send(200, "text/html; charset=utf-8", PAGE.encode())
            if u.path == "/state":
                if not lock.acquire(blocking=False):
                    return self.send(409, "application/json", b'{"busy": true}')
                try:
                    st = dict(line.split(" ", 1) for line in guest.run("at-live.sh state").splitlines() if " " in line)
                finally:
                    lock.release()
                if record and not os.path.exists(record):
                    save(record, "state", st)
                return self.send(200, "application/json", json.dumps(st).encode())
            if u.path == "/run":
                case = parse_qs(u.query).get("case", [""])[0]
                if case not in CASES:
                    return self.send(400, "text/plain", b"unknown case")
                if not lock.acquire(blocking=False):
                    return self.send(409, "text/plain", b"a run is in progress")
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    gen, seen = guest.lines(f"at-live.sh {case}"), []
                    try:
                        for line in gen:
                            seen.append(line)
                            self.wfile.write(f"data: {line}\n\n".encode())
                            self.wfile.flush()
                    finally:
                        gen.close()
                    if record:
                        save(record, "run", {"case": case, "lines": seen})
                    self.wfile.write(b"event: end\ndata: \n\n")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    lock.release()
                return
            self.send(404, "text/plain", b"not found")
    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("image", nargs="?", help="mkqnximage directory of the live image")
    ap.add_argument("--key", help="ssh private key root may log in with")
    ap.add_argument("--record", help="append the state and each run's lines to this JSON file")
    ap.add_argument("--page", help="write the page replaying the runs saved in this JSON file (-o), and exit")
    ap.add_argument("-o", "--out", default="live.html")
    ap.add_argument("--ssh-port", type=int, help="use a guest already answering ssh on this port")
    ap.add_argument("--http", type=int, default=8765)
    a = ap.parse_args()
    if a.page:
        rec = json.load(open(a.page))
        with open(a.out, "w") as f:
            f.write(PAGE.replace("<script>", "<script>window.RECORDED = " + json.dumps(rec) + ";\n", 1))
        return
    if not a.key:
        ap.error("--key is needed to log in to the guest")
    if not a.image and not a.ssh_port:
        ap.error("give the image directory, or --ssh-port of a running guest")
    guest = Guest(a.ssh_port or free_port(), a.key)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))   # stop QEMU and swtpm too
    try:
        if not a.ssh_port:
            guest.boot(a.image)
        guest.wait()
        srv = ThreadingHTTPServer(("127.0.0.1", a.http), handler(guest, threading.Lock(), a.record))
        print(f"live: open http://127.0.0.1:{a.http}/  (Ctrl-C stops it)", flush=True)
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        guest.stop()


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>tpm-tis live</title>
<style>
:root{--bg:#f7f8fa;--panel:#fff;--ink:#16191d;--ink2:#4b535c;--line:#d5d9de;--ours:#1d4ed8;--ok:#0f7b3d;--okbg:#e7f4ec;--bad:#b42318;--ran:#9a5b00;--ranbg:#fdf0d5;--hl:#fff1b8;--hlb:#c99a00;--mono:"SF Mono",Menlo,Consolas,monospace}
@media (prefers-color-scheme:dark){:root{--bg:#101215;--panel:#181b20;--ink:#e8eaed;--ink2:#a3abb5;--line:#2c3138;--ours:#7aa2ff;--ok:#4cc38a;--okbg:#14261c;--bad:#ff7b72;--ran:#f0b44c;--ranbg:#2e2412;--hl:#3a3212;--hlb:#c9a227}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,"Helvetica Neue",Arial,sans-serif}
main{max-width:1120px;margin:0 auto;padding:18px 16px 24px}
h1{font-size:24px;margin:0 0 4px}
.sub{color:var(--ink2);margin:0 0 12px}
.path{display:flex;align-items:stretch;margin-bottom:10px;flex-wrap:wrap}
.box{flex:1 1 180px;background:var(--panel);border:1.5px solid var(--line);border-radius:8px;padding:9px 12px;min-width:160px;transition:border-color .2s,background .2s}
.box b{display:block;font-size:13px;color:var(--ink2);font-weight:600}
.box .v{font:600 20px/1.3 var(--mono)}
.box .v small{font:400 13px var(--mono);color:var(--ink2)}
.box .s{font-size:13px;color:var(--ink2)}
.box.ours{border-color:var(--ours)}
.box.dead{border-color:var(--bad);background:color-mix(in srgb,var(--bad) 10%,var(--panel))}
.arrow{align-self:center;padding:0 6px;color:var(--ink2);font:18px var(--mono)}
.acts{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}
.acts button{font:inherit;font-size:15px;text-align:left;padding:8px 12px;border-radius:7px;border:1.5px solid var(--line);background:var(--panel);color:var(--ink);cursor:pointer;flex:1 1 230px}
.acts button b{display:block;font-size:13px;color:var(--ink2)}
.acts button[aria-pressed=true]{border-color:var(--ours);box-shadow:inset 0 0 0 1px var(--ours)}
.acts button:disabled{cursor:wait;opacity:.6}
section{background:var(--panel);border:1.5px solid var(--line);border-radius:8px;overflow:hidden;margin-bottom:10px}
section h2{margin:0;font-size:14px;padding:7px 12px;border-bottom:1px solid var(--line);color:var(--ink2)}
.sum{padding:8px 12px 0;margin:0}
.sum mark{background:var(--hl);color:inherit;outline:1px solid var(--hlb);border-radius:3px;padding:0 2px}
.tl{display:grid;grid-template-columns:repeat(10,minmax(0,1fr));gap:4px 5px;padding:10px 12px 4px}
.cell{border:1.5px solid var(--line);border-radius:7px;padding:5px 2px 6px;text-align:center;font-size:13px;line-height:1.25}
.cell b{display:block;font:600 17px/1.3 var(--mono)}
.cell.ok{border-color:var(--ok);background:var(--okbg);color:var(--ok)}
.cell.ran{border-color:var(--ran);background:var(--ranbg);color:var(--ran)}
.cell.lost{border-style:dashed;border-color:var(--bad);color:var(--bad)}
.cell small{display:block;font-size:12px;color:var(--ink2)}
.seg{border-top:2.5px solid var(--ours);text-align:center;font:12.5px/1.6 var(--mono);color:var(--ink2);margin-top:2px}
.seg span{color:var(--ink)}
.note{padding:4px 12px 10px;margin:0;color:var(--ink2);font-size:15px}
table{border-collapse:collapse;width:100%;font:13.5px/1.3 var(--mono)}
th,td{border-bottom:1px solid var(--line);padding:4px 12px;text-align:left}
th{color:var(--ink2);font-weight:600;font-family:-apple-system,"Helvetica Neue",Arial,sans-serif}
.ok{color:var(--ok)}.bad{color:var(--bad)}
footer{color:var(--ink2);font-size:14px}
@media (max-width:640px){.arrow{display:none}.path{gap:8px}.tl{grid-template-columns:repeat(5,minmax(0,1fr))}.seg{display:none}}
</style></head><body><main>
<h1>tpm-tis live: kill the TPM driver of a running QNX 8.0 guest</h1>
<p class="sub">Each button runs <code>at-live.sh</code> in the guest over ssh; <code>tpm-sup</code> starts a new <code>tpm-tis</code> whenever the driver dies.</p>
<div class="path" aria-label="the TPM stack in the guest">
 <div class="box"><b>client</b><div class="v">restart-probe</div><div class="s">TPM2_NV_Increment, one at a time</div></div><div class="arrow">&rarr;</div>
 <div class="box"><b>tabrm (QNX SDP, unmodified)</b><div class="v"><small>pid</small> <span id="tabrm">&ndash;</span></div><div class="s">loads libtcti_tis.so.1 (ours)</div></div><div class="arrow">&rarr;</div>
 <div class="box ours" id="drvbox"><b>tpm-tis (ours)</b><div class="v"><small>pid</small> <span id="drv">&ndash;</span></div><div class="s" id="drvs">restarted 0 times on this page</div></div><div class="arrow">&rarr;</div>
 <div class="box"><b>TPM test counter 0x01800200</b><div class="v" id="ctr">&ndash;</div><div class="s">increments the TPM has run</div></div>
</div>
<div class="acts" role="group" aria-label="runs">
 <button data-case="kill"><b>Kill the driver now</b>SIGKILL tpm-tis</button>
 <button data-case="between"><b>10 commands</b>driver killed before #5 and #10</button>
 <button data-case="before"><b>10 commands</b>driver dies after taking #5 and #10, before the TPM sees them</button>
 <button data-case="after"><b>10 commands</b>driver dies right after handing #5 and #10 to the TPM (tpmGo)</button>
</div>
<section><h2 id="runh">This run</h2><p class="sum" id="sum">Pick a run above.</p>
<div class="tl" id="tl" aria-label="the commands of this run, in order"></div><p class="note" id="note"></p></section>
<section><h2>Runs on this page</h2><table><thead><tr><th>run</th><th>sent</th><th>ok</th><th>error</th><th>TPM counter</th><th>ran twice</th></tr></thead><tbody id="hist"></tbody></table></section>
<footer>Served by host/live.py; each run is qnx/image-rt/at-live.sh in the guest. The counter is a TPM NV counter, and it moves only when the TPM runs an increment.</footer>
</main>
<script>
const $ = id => document.getElementById(id);
const label = {kill: 'kill now', between: 'killed between commands', before: 'dies after taking a command', after: 'dies right after handing it to the TPM'};
const note = {
  between: 'Before #5 and #10 the driver was killed while idle. Those commands found the old connection gone (EBADF), and the TCTI in tabrm sent them again to the new driver.',
  before: 'At #5 and #10 the driver died after taking the command, before the TPM saw it. The caller got an error, and the command was not sent again. at-live.sh restarts the driver before and after the run to switch this fault on and off.',
  after: 'At #5 and #10 the driver died right after handing the command to the TPM. The caller got an error; the TPM had run it, and it was not sent again. at-live.sh restarts the driver before and after the run to switch this fault on and off.',
};
let restarts = 0, lastDrv = null;
function setDrv(p) {
  if (!p) return;
  if (lastDrv && p !== lastDrv) { restarts++; $('drvs').textContent = `restarted ${restarts} time${restarts === 1 ? '' : 's'} on this page`; }
  lastDrv = p; $('drv').textContent = p; $('drvbox').classList.remove('dead');
}
function state(s) { $('tabrm').textContent = s.tabrm || '–'; setDrv(s['tpm-tis']); $('ctr').textContent = s.counter ?? '–'; }
// One run: feed it the lines at-live.sh prints, then call end().
function startRun(c) {
  document.querySelectorAll('.acts button').forEach(b => b.setAttribute('aria-pressed', b.dataset.case === c));
  $('tl').textContent = ''; $('note').textContent = ''; $('runh').textContent = 'This run: ' + label[c];
  $('sum').textContent = 'running in the guest…';
  const r = {c, before: null, after: null, cmds: [], killed: false, drv: lastDrv, tabrm: []};
  r.line = data => {
    const [tag, ...rest] = data.split(' '); const v = rest.join(' ');
    if (tag === 'counter') { if (r.before === null) r.before = +v; else r.after = +v; $('ctr').textContent = v; }
    else if (tag === 'tabrm') { r.tabrm.push(v); $('tabrm').textContent = v; }
    else if (tag === 'tpm-tis') { r.drv = v; setDrv(v); }
    else if (tag === 'kill') { r.killed = true; $('drvbox').classList.add('dead'); if (c === 'kill') $('sum').textContent = `killed ${v}; waiting for the supervisor's next driver`; }
    else if (tag === 'increment') {
      const good = rest[1] === 'ok';
      r.cmds.push({n: parseInt(rest[0]), good, drv: r.drv, afterKill: r.killed}); r.killed = false;
      if (!good) $('drvbox').classList.add('dead');
      draw(r, false);
    }
  };
  r.end = () => {
    const t0 = r.tabrm[0], t1 = r.tabrm[r.tabrm.length - 1];
    const tabrm = t0 && t0 === t1 ? `tabrm kept pid ${t0}` : `tabrm was pid ${t0 || '?'} before and ${t1 || '?'} after`;
    if (c === 'kill') { $('sum').textContent = `The supervisor started driver ${lastDrv}; ${tabrm}.`; return; }
    const sent = r.cmds.length, ok = r.cmds.filter(x => x.good).length, err = sent - ok, ran = r.after - r.before, twice = ran > sent;
    $('sum').innerHTML = `${sent} sent, ${ok} ok, ${err} error${err === 1 ? '' : 's'}. TPM counter ${r.before} &rarr; ${r.after}: <mark>the TPM ran ${ran} of the ${sent} commands; ${twice ? 'some ran twice' : 'none ran twice'}</mark>. ${tabrm}.`;
    r.ranErr = ran - ok; draw(r, true); $('note').textContent = note[c] || '';
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${label[c]}</td><td>${sent}</td><td>${ok}</td><td>${err}</td><td>${r.before} &rarr; ${r.after} (+${ran})</td><td class="${twice ? 'bad' : 'ok'}">${twice ? 'yes' : 'none'}</td>`;
    $('hist').prepend(tr);
  };
  return r;
}
// The commands as cells, and under them the driver that served each stretch.
function draw(r, done) {
  const tl = $('tl'); tl.textContent = '';
  const errs = r.cmds.filter(x => !x.good).length;
  r.cmds.forEach((x, i) => {
    const d = document.createElement('div');
    let cls = 'ok', what = 'ok', why = x.afterKill ? 'sent again' : '';
    if (!x.good) {
      cls = 'lost'; what = 'error';
      if (done && r.ranErr === errs) { cls = 'ran'; why = 'the TPM ran it'; }
      else if (done && r.ranErr === 0) why = 'never ran';
    }
    d.className = 'cell ' + cls; d.style.gridRow = 1; d.style.gridColumn = i + 1;
    d.innerHTML = `<b>${x.n}</b>${what}<small>${why || '&nbsp;'}</small>`;
    tl.appendChild(d);
  });
  for (let i = 0; i < r.cmds.length;) {
    let j = i; while (j + 1 < r.cmds.length && r.cmds[j + 1].drv === r.cmds[i].drv) j++;
    const s = document.createElement('div');
    s.className = 'seg'; s.style.gridRow = 2; s.style.gridColumn = `${i + 1} / ${j + 2}`;
    s.innerHTML = `${j > i ? 'driver ' : ''}<span>${r.cmds[i].drv || ''}</span>`;
    tl.appendChild(s); i = j + 1;
  }
}
function run(c) {
  document.querySelectorAll('.acts button').forEach(b => b.disabled = true);
  const r = startRun(c), es = new EventSource('/run?case=' + c);
  const done = () => document.querySelectorAll('.acts button').forEach(b => b.disabled = false);
  es.onmessage = e => r.line(e.data);
  es.addEventListener('end', () => { es.close(); r.end(); done(); });
  es.onerror = () => { es.close(); done(); $('sum').textContent = 'the run stopped; is the guest still up?'; };
}
if (window.RECORDED) {
  // A saved page: replay runs recorded from at-live.sh instead of a live guest.
  state(RECORDED.state); RECORDED.runs.forEach(x => { const r = startRun(x.case); x.lines.forEach(r.line); r.end(); });
} else {
  document.querySelectorAll('.acts button').forEach(b => b.onclick = () => run(b.dataset.case));
  fetch('/state').then(r => r.ok ? r.json() : {}).then(state);
}
</script></body></html>
"""

if __name__ == "__main__":
    main()
