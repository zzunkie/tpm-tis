#!/bin/sh
# Boot a QNX 8.0 UEFI disk image (mkqnximage --boot-mode=uefi) under OVMF with
# an emulated TPM 2.0 (QEMU tpm-tis + swtpm), log the serial console, and stop
# once the guest prints the end marker or the timeout passes.
#
# Usage: run-qnx-uefi.sh <disk-image(raw)> <out-dir> [marker] [timeout-s]
# Env:   ACCEL=tcg|kvm (default tcg), SMP (default 2), KEEP_TPM=dir to reuse
#        a TPM state directory across boots (so NV indexes and keys survive),
#        OVMF_BIOS=<combined OVMF.fd> to boot with -bios instead of the pflash
#        pair from OVMF_DIR (QNX's own runimage uses Ubuntu's OVMF.fd),
#        HOSTFWD=<qemu hostfwd rules> e.g. tcp:127.0.0.1:17300-:7300,
#        READY=<marker> and HOOK=<command>: once the guest prints READY, run
#        HOOK on the host (it can reach the guest through HOSTFWD), then stop
#        (or, with WAIT_AFTER_HOOK=1, keep going until the marker).
set -eu

disk=$1
out=$2
marker=${3:-AT-CHECK end}
limit=${4:-600}
fw=${OVMF_DIR:-/opt/homebrew/share/qemu}
work=$(mktemp -d /tmp/qnxu.XXXXXX)
cleanup() {
	[ -n "${qpid:-}" ] && kill "$qpid" 2>/dev/null || true
	[ -n "${spid:-}" ] && kill "$spid" 2>/dev/null || true
	rm -rf "${work:?}"
}
trap cleanup EXIT INT TERM

mkdir -p "$out"
state=${KEEP_TPM:-$work/state}
mkdir -p "$state"
cp "$fw/edk2-i386-vars.fd" "$work/vars.fd"

swtpm socket --tpm2 --tpmstate dir="$state" \
	--ctrl type=unixio,path="$work/swtpm.sock" --log level=0 &
spid=$!
i=0; while [ ! -S "$work/swtpm.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done

: > "$out/serial.log"
if [ -n "${OVMF_BIOS:-}" ]; then
	fwargs="-bios $OVMF_BIOS"
else
	fwargs="-drive if=pflash,format=raw,readonly=on,file=$fw/edk2-x86_64-code.fd -drive if=pflash,format=raw,file=$work/vars.fd"
fi
start=$(date +%s)
qemu-system-x86_64 -M pc -accel "${ACCEL:-tcg}" -cpu max -smp "${SMP:-2}" -m 1G \
	-display none -monitor none -no-reboot \
	$fwargs \
	-drive file="$disk",format=raw,if=ide,id=drv0 \
	-chardev socket,id=chrtpm,path="$work/swtpm.sock" \
	-tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
	-netdev user,id=net0${HOSTFWD:+,hostfwd=$HOSTFWD} -device virtio-net-pci,netdev=net0 \
	-object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
	-serial file:"$out/serial.log" &
qpid=$!

hook_rc=
while kill -0 "$qpid" 2>/dev/null; do
	if [ -n "${READY:-}" ] && [ -z "$hook_rc" ] && grep -q "$READY" "$out/serial.log" 2>/dev/null; then
		sh -c "$HOOK" && hook_rc=0 || hook_rc=$?
		[ -n "${WAIT_AFTER_HOOK:-}" ] || break
	fi
	if grep -q "$marker" "$out/serial.log" 2>/dev/null; then
		sleep 1
		break
	fi
	if [ $(( $(date +%s) - start )) -ge "$limit" ]; then
		echo "timeout after ${limit}s"
		break
	fi
	sleep 1
done
echo "elapsed $(( $(date +%s) - start ))s"
[ -z "$hook_rc" ] || exit "$hook_rc"
