#!/usr/bin/env python3
"""slow_tpm: make swtpm take its time, drop a command it is told to stop, or stop answering.

QEMU's TPM emulator backend talks to swtpm over a control socket and, once
at startup, hands swtpm the file descriptor of its data channel over that
socket (CMD_SET_DATAFD). slow_tpm listens where QEMU expects swtpm's control
socket, passes control messages through, and gives swtpm a socket of its own
in place of QEMU's data channel. Every TPM command and response then goes
through slow_tpm, which holds commands as the plan says. Neither QEMU nor
swtpm is changed.

While slow_tpm holds a command, QEMU's TIS device stays in its Execution
state, as a discrete TPM does while it runs one. If a driver writes
commandReady in that state, QEMU asks the backend to cancel
(CMD_CANCEL_TPM_CMD); slow_tpm logs when that arrives.

Plan (a dict, or a JSON file re-read when it changes):
  hold_ms    how long each matching command takes (default 0)
  cc         command codes the plan applies to, e.g. [308] (default: all)
  mode       "finish": the TPM runs the command at once and answers after
             hold_ms, even if told to cancel (default);
             "drop": the TPM runs the command only when hold_ms has passed,
             and drops it if a cancel comes first (it answers
             TPM_RC_CANCELED and never runs it)
  stall_nth  the nth matching command after the plan was set (1 = first)
  stall_ms   is held this long instead of hold_ms

Log: one JSON line per command: n, cc, hold_ms, mode, ran (whether swtpm
got it), cancel_ms (when the cancel came, from the command's arrival),
answer_ms (when the answer went back), rc (the response code).

  python3 host/slow_tpm.py --swtpm <swtpm ctrl socket> --listen <path> \
      [--plan plan.json] [--log slow.jsonl]
then start QEMU with -chardev socket,id=chrtpm,path=<path>.
"""
import argparse
import json
import os
import socket
import struct
import sys
import threading
import time

CMD_CANCEL_TPM_CMD = 0x09
TPM_RC_CANCELED = 0x909


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def read_frame(sock):
    """One TPM command or response: 10-byte header, size at offset 2."""
    head = recv_exact(sock, 10)
    size = struct.unpack(">I", head[2:6])[0]
    if size < 10 or size > 65536:
        raise ValueError(f"bad TPM frame size {size}")
    return head + recv_exact(sock, size - 10)


class SlowTpm:
    def __init__(self, swtpm_ctrl, listen, log=None):
        self.swtpm_ctrl, self.listen = swtpm_ctrl, listen
        self.log = log
        self.lock = threading.Lock()
        self.plan, self.matched = {}, 0
        self.cancel = threading.Event()
        self.t_cmd = None          # arrival time of the command in flight
        self.cancel_ms = None
        self.n = 0
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if os.path.exists(listen):
            os.unlink(listen)
        self.srv.bind(listen)
        self.srv.listen(1)

    def set_plan(self, plan, note=None):
        with self.lock:
            self.plan, self.matched = dict(plan), 0
        self.write({"plan": self.plan, **({"note": note} if note else {})})

    def write(self, obj):
        if self.log:
            with self.lock:
                self.log.write(json.dumps(obj) + "\n")
                self.log.flush()

    def start(self):
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        qemu, _ = self.srv.accept()
        tpm = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        tpm.connect(self.swtpm_ctrl)
        threading.Thread(target=self.ctrl_down, args=(tpm, qemu), daemon=True).start()
        self.ctrl_up(qemu, tpm)

    def ctrl_down(self, tpm, qemu):
        try:
            while True:
                data = tpm.recv(65536)
                if not data:
                    break
                qemu.sendall(data)
        except OSError:
            pass

    def ctrl_up(self, qemu, tpm):
        """QEMU -> swtpm control messages. QEMU waits for each answer before it
        sends the next, so each recv holds one message."""
        try:
            while True:
                data, fds, _, _ = socket.recv_fds(qemu, 65536, 4)
                if not data and not fds:
                    break
                if len(data) >= 4 and struct.unpack(">I", data[:4])[0] == CMD_CANCEL_TPM_CMD:
                    self.on_cancel()
                if fds:
                    theirs = []
                    for fd in fds:
                        mine, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                        threading.Thread(target=self.data, args=(socket.socket(fileno=fd), mine),
                                         daemon=True).start()
                        theirs.append(other)
                    socket.send_fds(tpm, [data], [s.fileno() for s in theirs])
                    for s in theirs:
                        s.close()
                else:
                    tpm.sendall(data)
        except OSError:
            pass

    def on_cancel(self):
        with self.lock:
            if self.t_cmd is not None and self.cancel_ms is None:
                self.cancel_ms = round((time.monotonic() - self.t_cmd) * 1000)
        self.cancel.set()

    def hold_for(self, cc):
        with self.lock:
            p = self.plan
            if p.get("cc") and cc not in p["cc"]:
                return 0, p.get("mode", "finish")
            self.matched += 1
            if p.get("stall_nth") and self.matched == p["stall_nth"]:
                return p.get("stall_ms", 0), p.get("mode", "finish")
            return p.get("hold_ms", 0), p.get("mode", "finish")

    def data(self, qemu, tpm):
        """The TPM data channel: one command at a time, as QEMU sends them."""
        try:
            while True:
                cmd = read_frame(qemu)
                cc = struct.unpack(">I", cmd[6:10])[0]
                hold, mode = self.hold_for(cc)
                with self.lock:
                    self.n += 1
                    n = self.n
                    self.t_cmd, self.cancel_ms = time.monotonic(), None
                    self.cancel.clear()
                t0 = self.t_cmd
                ran = False
                if mode == "drop" and hold:
                    if self.cancel.wait(hold / 1000):
                        rsp = struct.pack(">HII", 0x8001, 10, TPM_RC_CANCELED)
                    else:
                        tpm.sendall(cmd)
                        rsp, ran = read_frame(tpm), True
                else:
                    tpm.sendall(cmd)
                    rsp, ran = read_frame(tpm), True
                    left = t0 + hold / 1000 - time.monotonic()
                    if left > 0:
                        time.sleep(left)
                with self.lock:
                    cancel_ms, self.t_cmd = self.cancel_ms, None
                qemu.sendall(rsp)
                if hold or cancel_ms is not None:
                    self.write({"n": n, "cc": cc, "hold_ms": hold, "mode": mode, "ran": ran,
                                "cancel_ms": cancel_ms, "answer_ms": round((time.monotonic() - t0) * 1000),
                                "rc": struct.unpack(">I", rsp[6:10])[0]})
        except (EOFError, OSError, ValueError):
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--swtpm", required=True, help="swtpm's control socket (--ctrl type=unixio,path=...)")
    ap.add_argument("--listen", required=True, help="socket path to give QEMU's -chardev")
    ap.add_argument("--plan", help="JSON plan file, re-read when it changes")
    ap.add_argument("--log", help="append one JSON line per held or cancelled command")
    a = ap.parse_args()
    log = open(a.log, "a") if a.log else sys.stdout
    s = SlowTpm(a.swtpm, a.listen, log)
    s.start()
    mtime = None
    while True:
        if a.plan and os.path.exists(a.plan) and os.path.getmtime(a.plan) != mtime:
            mtime = os.path.getmtime(a.plan)
            with open(a.plan) as f:
                s.set_plan(json.load(f))
        time.sleep(0.2)


if __name__ == "__main__":
    main()
