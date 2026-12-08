#!/bin/sh
# Boot a QNX 8.0 aarch64 QEMU image (mkqnximage --type=qemu --arch=aarch64le)
# on the QEMU "virt" machine with an emulated TPM 2.0 (tpm-tis-device + swtpm),
# log the serial console, and stop once the guest prints the end marker or the
# timeout passes. On an ARM Linux host, ACCEL=kvm runs the guest on the
# hardware virtualisation of the host CPU instead of software emulation.
#
# Usage: run-qnx-arm.sh <mkqnximage dir> <out-dir> [marker] [timeout-s]
# Env:   ACCEL=kvm|tcg (default kvm if /dev/kvm is there, else tcg),
#        SMP (default 4), MEM (default 2G),
#        KEEP_TPM=dir to reuse a TPM state directory across boots.
# The TPM's FIFO window is the first device on the virt platform bus, at
# 0x0c000000; the image passes that to tpm-tis through /proc/boot/tpm-tis.conf.
set -eu

img=$1
out=$2
marker=${3:-AT-RT end}
limit=${4:-900}
accel=${ACCEL:-}
[ -n "$accel" ] || { [ -e /dev/kvm ] && accel=kvm || accel=tcg; }
cpu=host; [ "$accel" = tcg ] && cpu=max
work=$(mktemp -d /tmp/qnxa.XXXXXX)
cleanup() {
	[ -n "${qpid:-}" ] && kill "$qpid" 2>/dev/null || true
	[ -n "${spid:-}" ] && kill "$spid" 2>/dev/null || true
	rm -rf "${work:?}"
}
trap cleanup EXIT INT TERM

mkdir -p "$out"
state=${KEEP_TPM:-$work/state}
mkdir -p "$state"
swtpm socket --tpm2 --tpmstate dir="$state" \
	--ctrl type=unixio,path="$work/swtpm.sock" --log level=0 &
spid=$!
i=0; while [ ! -S "$work/swtpm.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done

: > "$out/serial.log"
start=$(date +%s)
"${QEMU:-qemu-system-aarch64}" -M virt,gic-version=3 -accel "$accel"${IRQCHIP:+,kernel-irqchip=$IRQCHIP} -cpu "$cpu" -smp "${SMP:-4}" -m "${MEM:-2G}" \
	-display none -monitor none -no-reboot \
	-kernel "$img/output/ifs.bin" \
	-drive file="$img/output/disk-qemu",format=raw,if=none,id=drv0 -device virtio-blk-device,drive=drv0 \
	-chardev socket,id=chrtpm,path="$work/swtpm.sock" \
	-tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis-device,tpmdev=tpm0,ppi=off \
	-netdev user,id=net0 -device virtio-net-device,netdev=net0 \
	-object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-device,rng=rng0 \
	-serial file:"$out/serial.log" &
qpid=$!

while kill -0 "$qpid" 2>/dev/null; do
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
