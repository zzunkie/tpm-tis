#!/usr/bin/env python3
"""run-slow-tpm: the driver-death cases against a TPM that is slow, drops work, or stops answering.

Boots the aarch64 live image (tools/build-rt-image.sh with LIVE_SSH_KEY) the
way host/live.py does, with host/slow_tpm.py between QEMU and swtpm, and runs
qnx/image-rt/at-live.sh in the guest over ssh:

  finish-*  every TPM2_NV_Increment takes HOLD ms; the TPM runs it at once and
            answers when HOLD has passed, even if the driver cancels it
  drop-*    every TPM2_NV_Increment takes HOLD ms; the TPM runs it only then,
            and drops it if the driver cancels it first
            (* = between, before, after: where the driver dies, as on the
            live page, at every 5th of COUNT increments)
  stall     the driver's command timeout is 3 s (tpm-tis -t 3000); the TPM
            runs the 3rd increment at once and answers only after STALL ms
  after     the driver dies right after tpmGo at every 5th of COUNT
            increments, with the TPM answering at once (at-live.sh after)
  naive     the same with tabrm on a test build of the TCTI module that
            resends after any lost connection (at-live.sh naive)
  update-1  one client sends 200 increments, each taking 300 ms, through
            tabrm while the driver is updated between two builds, with 2 s
            between updates (at-live.sh update)

  python3 host/run-slow-tpm.py <image dir> --key <ssh private key> --out <dir>
          [--hold 1500] [--stall 10000] [--count 50] [--cases finish-after,stall]

Writes <out>/runs.json (each case's lines with the seconds since the case
started, and the guest console's tpm-tis, tpm-sup and tcti-tis lines during
it), <out>/slow.jsonl (host/slow_tpm.py's log), <out>/summary.txt and
<out>/console-tpm.txt (those console lines for the whole boot).
Env as for host/live.py.
"""
import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import live       # noqa: E402
import slow_tpm   # noqa: E402

NV_INCREMENT = 0x134
CASES = ["finish-between", "finish-before", "finish-after",
         "drop-between", "drop-before", "drop-after", "stall"]
UPDATE = {"update-1": ("at-live.sh update 200 2 1", {"cc": [NV_INCREMENT], "mode": "finish", "hold_ms": 300})}


def plan_for(case, hold, stall):
    if case in ("after", "naive"):
        return {}
    if case in UPDATE:
        return UPDATE[case][1]
    if case == "stall":
        return {"cc": [NV_INCREMENT], "mode": "finish", "stall_nth": 3, "stall_ms": stall}
    return {"cc": [NV_INCREMENT], "mode": case.split("-")[0], "hold_ms": hold}


TPM_LINE = re.compile(r"tpm-tis|tpm-sup|tcti-tis")


def console_from(work, off):
    """The guest console's TPM lines after byte offset off, and the new offset."""
    try:
        with open(os.path.join(work, "serial.log"), "rb") as f:
            f.seek(off)
            data = f.read()
    except OSError:
        return [], off
    text = data.decode(errors="replace").splitlines()
    return [l.strip() for l in text if TPM_LINE.search(l)], off + len(data)


def summarize(case, lines, events, console=()):
    text = [l for _, l in lines]
    ok = sum(1 for l in text if re.match(r"increment \d+: ok$", l))
    err = sum(1 for l in text if re.match(r"increment \d+: error$", l))
    for l in text:
        m = re.match(r"increments ok (\d+) error (\d+)$", l)
        if m:
            ok, err = int(m.group(1)), int(m.group(2))
    if case in UPDATE:
        clients = [l for l in text if l.startswith("client ")]
        return {"case": case, "sent": ok + err, "ok": ok, "error": err,
                "updates": sum(1 for l in text if l.startswith("update ")),
                "clients": clients, "tabrm_pids": sorted({l.split()[1] for l in text if l.startswith("tabrm ")}),
                "held": sum(1 for e in events if e.get("hold_ms")),
                "cancelled_while_running": sum(1 for e in events if e.get("cancel_ms") is not None),
                "sent_back": sum(int(m.group(1)) for m in (re.search(r"(\d+) sent back", l) for l in console) if m),
                "resent": sum(1 for l in console if "resent" in l),
                "stops": sum(1 for l in console if "stopped after" in l),
                "term_in_cmd": sum(1 for l in console if "SIGTERM came while" in l),
                "error_to_caller": sum(1 for l in console if "error to the caller" in l)}
    counters = [int(l.split()[1]) for l in text if l.startswith("counter ")]
    tabrm = sorted({l.split()[1] for l in text if l.startswith("tabrm ")})
    cancels = [e for e in events if e.get("cancel_ms") is not None]
    return {"case": case, "sent": ok + err, "ok": ok, "error": err,
            "counter": f"{counters[0]} -> {counters[-1]} (+{counters[-1] - counters[0]})" if len(counters) >= 2 else None,
            "tabrm_pids": tabrm,
            "held": sum(1 for e in events if e.get("hold_ms")),
            "cancelled_while_running": len(cancels),
            "dropped": sum(1 for e in events if not e.get("ran", True)),
            "cancel_ms": [e["cancel_ms"] for e in cancels]}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("image")
    ap.add_argument("--key", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--hold", type=int, default=1500)
    ap.add_argument("--stall", type=int, default=10000)
    ap.add_argument("--count", type=int, default=50)
    ap.add_argument("--cases", default=",".join(CASES))
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    log = open(os.path.join(a.out, "slow.jsonl"), "w")
    proxy = {}

    def wrap(sock, work):
        proxy["p"] = slow_tpm.SlowTpm(sock, os.path.join(work, "slow.sock"), log)
        proxy["p"].start()
        return proxy["p"].listen

    g = live.Guest(live.free_port(), a.key)
    runs = []
    try:
        g.boot(a.image, wrap)
        g.wait()
        p = proxy["p"]
        p.set_plan({}, note="boot")
        runs.append({"case": "state", "lines": [[0, l] for l in g.run("at-live.sh state").splitlines()]})
        for case in a.cases.split(","):
            p.set_plan(plan_for(case, a.hold, a.stall), note=case)
            cmd = (UPDATE[case][0] if case in UPDATE else "at-live.sh stall 8 3000" if case == "stall"
                   else f"at-live.sh {case} {a.count}" if case in ("after", "naive")
                   else f"at-live.sh {case.split('-')[1]} {a.count}")
            t0 = time.monotonic()
            lines = []
            _, off = console_from(g.work, 0)
            for l in g.lines(cmd):
                lines.append([round(time.monotonic() - t0, 2), l])
                print(f"{case:15} {lines[-1][0]:7.2f} {l}", flush=True)
            p.set_plan({}, note="after " + case)
            time.sleep(0.5)
            console, _ = console_from(g.work, off)
            runs.append({"case": case, "cmd": cmd, "plan": plan_for(case, a.hold, a.stall), "lines": lines,
                         "console": console})
    finally:
        try:
            with open(os.path.join(g.work, "serial.log"), errors="replace") as f, \
                    open(os.path.join(a.out, "console-tpm.txt"), "w") as o:
                o.writelines(l for l in f if TPM_LINE.search(l))
        except (OSError, TypeError):
            pass
        g.stop()
        log.close()

    events, cur = {}, None
    for line in open(os.path.join(a.out, "slow.jsonl")):
        e = json.loads(line)
        if "plan" in e:
            cur = e.get("note")
            continue
        events.setdefault(cur, []).append(e)
    summary = [summarize(r["case"], r["lines"], events.get(r["case"], []), r.get("console", ()))
               for r in runs if r["case"] != "state"]
    with open(os.path.join(a.out, "runs.json"), "w") as f:
        json.dump({"hold_ms": a.hold, "stall_ms": a.stall, "count": a.count, "runs": runs, "summary": summary}, f, indent=1)
    with open(os.path.join(a.out, "summary.txt"), "w") as f:
        for s in summary:
            f.write(json.dumps(s) + "\n")
    for s in summary:
        print(json.dumps(s))


if __name__ == "__main__":
    main()
