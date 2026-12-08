"""at-verify: command-line front end of the off-device verifier.

  at-verify golden -o golden.json [--images loader.efi IFS.EFI] [--pcr 9 --files f1:where1 ...]
  at-verify attest --host H [--port 7300] --ak ak.json --golden golden.json [--json out.json]
  at-verify check  --evidence evidence.json --nonce HEX --ak ak.json --golden golden.json

The verdict is built only from what the TPM signed: the quote signature and
nonce, the PCR digest, the firmware log replayed against PCR0-7, PCR4
predicted from the shipped boot images, and the OS log replayed against the
OS PCRs and compared with the golden manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys

import at_verify as v
import golden as g
import ifs as ifsmod
import tcg_log

EBS_EVENTS = [b"Exit Boot Services Invocation", b"Exit Boot Services Returned with Success"]


def build_golden(args) -> dict:
    out: dict = {"pcr4": None, "pcr4_events": [], "os": []}
    if args.images:
        imgs = [open(p, "rb").read() for p in args.images]
        out["pcr4"] = g.predict_pcr4(imgs).hex()
        names = ["boot action", "separator"] + [os.path.basename(p) for p in args.images]
        out["pcr4_events"] = [{"what": n, "digest": d.hex()}
                              for n, (_, d) in zip(names, g.pcr4_events(imgs))]
    if getattr(args, "ifs", None):
        where = ifsmod.buildfile_lines(open(args.buildfile).read()) if args.buildfile else {}
        out["ifs_files"] = [{"path": f.path, "digest": f.sha256.hex(),
                             "line": ifsmod.line_of(where, f.path)}
                            for f in ifsmod.files(open(args.ifs, "rb").read())]
        out["buildfile"] = os.path.basename(args.buildfile) if args.buildfile else None
        pcr9 = bytes(32)  # qnx-loader.efi extends PCR9 once per file, in directory order
        for f in out["ifs_files"]:
            pcr9 = hashlib.sha256(pcr9 + bytes.fromhex(f["digest"])).digest()
        out["pcr9"] = pcr9.hex()
        if out["pcr4"]:
            # PolicyPCR digest for PCR4+PCR9: H(PCR4 || PCR9)
            out["seal_pcrs"] = "4,9"
            out["seal_digest"] = hashlib.sha256(bytes.fromhex(out["pcr4"]) + pcr9).hexdigest()
    for spec in args.files or []:
        path, _, where = spec.partition(":")
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        out["os"].append({"pcr": args.pcr, "what": f"file:{os.path.basename(path)}",
                          "digest": digest, "where": where})
    return out


def fetch(host: str, port: int, nonce: bytes) -> dict:
    with socket.create_connection((host, port), timeout=30) as s:
        s.sendall(b"nonce " + nonce.hex().encode() + b"\n")
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


def provision_release(host: str, port: int) -> dict:
    with socket.create_connection((host, port), timeout=60) as s:
        s.sendall(b"provision-release\n")
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


def provision(host: str, port: int, golden: dict) -> dict:
    with socket.create_connection((host, port), timeout=30) as s:
        s.sendall(f"provision {golden['seal_pcrs']} {golden['seal_digest']}\n".encode())
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    return json.loads(data)


def judge(evidence: dict, ak_pem: bytes, nonce: bytes, golden: dict) -> tuple[bool, list[str]]:
    lines: list[str] = []
    ok = True

    def line(passed: bool, text: str):
        nonlocal ok
        ok = ok and passed
        lines.append(("PASS " if passed else "FAIL ") + text)

    gold_os = [v.Event(e["pcr"], bytes.fromhex(e["digest"]),
                       e["what"].replace("file:", "file:", 1), e.get("where", ""))
               for e in golden.get("os", [])]
    # The device logs absolute paths; compare by file name.
    if "oslog" in evidence:
        for e in evidence["oslog"]:
            if e["what"].startswith("file:"):
                e["what"] = "file:" + os.path.basename(e["what"][5:])

    res = v.verify_evidence(evidence, ak_pem, nonce, gold_os or None)
    if res.quote is None:
        line(False, f"quote: {res.reason}")
        return False, lines
    line(True, "quote signed by the enrolled attestation key, carries our nonce, PCR digest matches")
    q = res.quote
    lines.append(f"     TPM boot counters: reset {q.reset_count}, restart {q.restart_count}")

    events = tcg_log.parse_log(bytes.fromhex(evidence["fwlog"])) if "fwlog" in evidence else None
    if events is not None:
        fw_pcrs = [p for p in list(range(8)) + [9] if p in res.pcr_values]
        replayed = tcg_log.replay(events, pcrs=fw_pcrs)
        # The OS loader calls ExitBootServices after the log was copied; the
        # firmware then extends PCR5 with two fixed EV_EFI_ACTION strings.
        if 5 in res.pcr_values and replayed[5] != res.pcr_values[5]:
            p5 = replayed[5]
            for msg in EBS_EVENTS:
                p5 = hashlib.sha256(p5 + hashlib.sha256(msg).digest()).digest()
            if p5 == res.pcr_values[5]:
                replayed[5] = p5
                lines.append("     PCR5 includes the two ExitBootServices events logged after the copy")
        bad = [p for p in fw_pcrs if replayed[p] != res.pcr_values[p]]
        line(not bad, "firmware event log reproduces PCR" + ",".join(map(str, fw_pcrs))
             + ("" if not bad else f" (mismatch on PCR{bad})"))
        booted_files = {e.data.decode(errors="replace")[4:]: e.digests.get(0x000B, b"")
                        for e in events if e.pcr == 9 and e.type == 0x0D
                        and e.data.startswith(b"ifs:")}
        if golden.get("ifs_files") and booted_files and not bad:
            gfiles = [ifsmod.IfsFile(f["path"], 0, 0, 0, bytes.fromhex(f["digest"]))
                      for f in golden["ifs_files"]]
            meta = {"proc/boot/build.date", "proc/boot/build/ifs.build", "proc/boot/build/data.build",
                    "proc/boot/build/options", "proc/boot/build/options.inc"}
            diffs = ifsmod.diff(gfiles, booted_files)
            real = [d for d in diffs if d[1] not in meta]
            line(not real, f"{len(booted_files)} IFS files measured at boot match the build"
                 + ("" if not real else f" ({len(real)} differ)"))
            lines_of = {f["path"]: f.get("line") for f in golden["ifs_files"]}
            bf = golden.get("buildfile") or "buildfile"
            for kind, path in real:
                ln = lines_of.get(path)
                lines.append(f"     {kind}: /{path}" + (f"  ({bf}:{ln})" if ln else ""))
            for kind, path in diffs:
                if path in meta:
                    lines.append(f"     not compared: /{path}  (mkifs writes the build time and options into it on every build)")
    if golden.get("pcr4") and 4 in res.pcr_values:
        good = res.pcr_values[4].hex() == golden["pcr4"]
        line(good, "PCR4 equals the value predicted from the shipped boot images")
        if not good and events is None:
            lines.append("     the booted boot image differs from the build (no event log to name it)")
        elif not good:
            booted = [e for e in events if e.pcr == 4]
            for want, got in zip(golden["pcr4_events"], booted):
                if want["digest"] != got.digests[0x000B].hex():
                    lines.append(f"     changed: {want['what']} (booted image digest "
                                 f"{got.digests[0x000B].hex()[:16]}..., build "
                                 f"{want['digest'][:16]}...)")
            if len(booted) != len(golden["pcr4_events"]):
                lines.append(f"     boot chain length {len(booted)} != expected "
                             f"{len(golden['pcr4_events'])}")

    if "oslog" in evidence:
        mism = [f for f in res.findings if f.kind == "log-mismatch"]
        line(not mism, "OS measurement log reproduces the OS PCRs")
        diffs = [f for f in res.findings if f.kind != "log-mismatch"]
        if gold_os:
            line(not diffs, "OS measurements match the golden manifest")
            for f in diffs:
                where = f" ({f.where})" if f.where else ""
                lines.append(f"     {f.kind}: PCR{f.pcr} {f.what}{where}")
    return ok, lines


_COLOR = (sys.stdout.isatty() or os.environ.get("AT_COLOR") == "1") and os.environ.get("NO_COLOR") is None


def paint(line):
    """Colour PASS/FAIL/verdict lines on a terminal; plain text otherwise."""
    if not _COLOR:
        return line
    if line.startswith("PASS") or line.startswith("VERDICT: TRUSTED") or line.startswith("PROVISIONED"):
        return "\033[32m" + line + "\033[0m"
    if line.startswith("FAIL") or line.startswith("VERDICT: NOT TRUSTED"):
        return "\033[31m" + line + "\033[0m"
    if line.lstrip().startswith("changed:"):
        return "\033[33m" + line + "\033[0m"
    return line


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="at-verify")
    sub = ap.add_subparsers(dest="cmd", required=True)
    gp = sub.add_parser("golden")
    gp.add_argument("-o", required=True)
    gp.add_argument("--images", nargs="*")
    gp.add_argument("--ifs", help="the IFS that was shipped, for per-file golden digests")
    gp.add_argument("--buildfile", help="its buildfile, to name the line that added a file")
    gp.add_argument("--pcr", type=int, default=9)
    gp.add_argument("--files", nargs="*", help="path[:where], e.g. secpol.bin:x86_64.build:57")
    for name in ("attest", "check"):
        p = sub.add_parser(name)
        p.add_argument("--ak", required=True)
        p.add_argument("--golden", required=True)
        p.add_argument("--json")
        if name == "attest":
            p.add_argument("--host", required=True)
            p.add_argument("--port", type=int, default=7300)
            p.add_argument("--provision", action="store_true",
                           help="if TRUSTED, have the device seal a fresh credential to the release "
                                "key (each signed release policy then unseals it)")
            p.add_argument("--provision-pcrs", action="store_true",
                           help="if TRUSTED, seal it to the golden PCRs instead")
        else:
            p.add_argument("--evidence", required=True)
            p.add_argument("--nonce", required=True)
    a = ap.parse_args(argv)

    if a.cmd == "golden":
        with open(a.o, "w") as f:
            json.dump(build_golden(a), f, indent=1)
        return 0

    ak_pem = v.ak_pem_from_json(open(a.ak).read())
    golden = json.load(open(a.golden))
    if a.cmd == "attest":
        nonce = os.urandom(20)
        evidence = fetch(a.host, a.port, nonce)
    else:
        nonce = bytes.fromhex(a.nonce)
        evidence = json.load(open(a.evidence))
    ok, lines = judge(evidence, ak_pem, nonce, golden)
    print("\n".join(paint(l) for l in lines))
    print(paint("VERDICT: " + ("TRUSTED" if ok else "NOT TRUSTED")))
    result = {"trusted": ok, "lines": lines}
    if a.cmd == "attest" and a.provision and ok:
        r = provision_release(a.host, a.port)
        result["provision"] = r
        print(paint("PROVISIONED device credential sealed to the release key: each signed release policy unseals it")
              if r.get("sealed") else f"provision failed: {r}")
    if a.cmd == "attest" and a.provision_pcrs and ok:
        if not golden.get("seal_digest"):
            print("provision: golden has no seal digest (needs --images and --ifs)")
        else:
            r = provision(a.host, a.port, golden)
            result["provision"] = r
            print(paint(f"PROVISIONED device credential sealed to golden PCR{golden['seal_pcrs']}")
                  if r.get("sealed") else f"provision failed: {r}")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(result, f, indent=1)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
