#!/bin/sh
# Build the TIS driver core for the host, start swtpm and QEMU (qtest mode,
# no guest OS) with an emulated tpm-tis device, run the self-test, and check
# that PCR16 moved exactly as SHA256(old || digest) predicts.
# The self-test runs twice: polling the status register, then sleeping on the
# TPM's interrupt (ISA IRQ 5, intercepted at QEMU's IOAPIC).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
# UNIX socket paths must stay under 104 bytes, so keep the work dir short.
work=$(mktemp -d /tmp/tisq.XXXXXX)
qpid= spid=
stop() {
	[ -n "$qpid" ] && kill "$qpid" 2>/dev/null || true
	[ -n "$spid" ] && kill "$spid" 2>/dev/null || true
	wait 2>/dev/null || true
	qpid= spid=
}
cleanup() {
	stop
	rm -rf "${work:?}"
}
trap cleanup EXIT INT TERM

cc -std=c99 -Wall -Wextra -O2 -o "$work/tis_selftest" \
	"$here/tis_selftest.c" "$here/qtest_ops.c" "$here/../src/tis.c" "$here/../src/tpm_cmd.c"

# run_mode <label> <TIS_IRQ value, empty to poll>
run_mode() {
	rm -rf "${work:?}/state" "$work/swtpm.sock" "$work/qtest.sock"
	mkdir "$work/state"
	swtpm socket --tpm2 --tpmstate dir="$work/state" \
		--ctrl type=unixio,path="$work/swtpm.sock" --log level=0 &
	spid=$!
	i=0; while [ ! -S "$work/swtpm.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done

	qemu-system-x86_64 -M q35 -accel qtest -display none -nodefaults -no-user-config \
		-qtest "unix:$work/qtest.sock,server=on,wait=off" -qtest-log /dev/null \
		-chardev socket,id=chrtpm,path="$work/swtpm.sock" \
		-tpmdev emulator,id=tpm0,chardev=chrtpm \
		-device tpm-tis,tpmdev=tpm0 2>/dev/null &
	qpid=$!
	i=0; while [ ! -S "$work/qtest.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done

	echo "== $1"
	digest=$(printf 'qnx-measured-boot-selftest' | shasum -a 256 | cut -d' ' -f1)
	start=$(python3 -c 'import time; print(time.time())')
	rc=0
	if [ -n "$2" ]; then
		TIS_IRQ=$2 "$work/tis_selftest" "$work/qtest.sock" "$digest" > "$work/out.txt" || rc=$?
	else
		"$work/tis_selftest" "$work/qtest.sock" "$digest" > "$work/out.txt" || rc=$?
	fi
	end=$(python3 -c 'import time; print(time.time())')
	cat "$work/out.txt"
	stop
	if [ $rc -ne 0 ]; then
		echo "SELFTEST FAILED after $(python3 -c "print(round($end - $start, 2))")s"
		exit 1
	fi

	python3 -I - "$work/out.txt" "$start" "$end" "$2" <<'EOF'
import hashlib, sys
kv = {}
for line in open(sys.argv[1]):
    for part in line.split():
        if "=" in part:
            k, v = part.split("=", 1)
            kv[k] = v
before = bytes.fromhex(kv["pcr16_before"])
digest = bytes.fromhex(kv["extend_digest"])
after = bytes.fromhex(kv["pcr16_after"])
expected = hashlib.sha256(before + digest).digest()
assert after == expected, f"PCR16 mismatch: got {after.hex()} expected {expected.hex()}"
assert len(bytes.fromhex(kv["random"])) == 32
if sys.argv[4]:
    # every wait ended on the interrupt, none on the re-check timer
    assert int(kv["irq_waits"]) > 0 and kv["irq_waits"] == kv["irq_wakeups"], "interrupt waits timed out"
print(f"CHECK pcr16 extend matches SHA256(old||digest); elapsed {float(sys.argv[3]) - float(sys.argv[2]):.2f}s")
EOF
}

run_mode "polling" ""
run_mode "interrupt (ISA IRQ 5)" 5
