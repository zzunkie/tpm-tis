#!/bin/sh
# Boot an EFI application with OVMF (UEFI firmware) on QEMU x86_64 with an
# emulated TPM (tpm-tis + swtpm), and capture what it writes to the debug
# console port. Usage: run-ovmf.sh <app.efi> <out-dir> [extra files for the ESP...]
set -eu

app=$1
out=$2
shift 2
fw=/opt/homebrew/share/qemu
# UNIX socket paths must stay under 104 bytes, so keep the work dir short.
work=$(mktemp -d /tmp/ovmf.XXXXXX)
cleanup() {
	[ -n "${spid:-}" ] && kill "$spid" 2>/dev/null || true
	rm -rf "${work:?}"
}
trap cleanup EXIT INT TERM

mkdir -p "$out" "$work/esp/EFI/BOOT" "$work/state"
cp "$app" "$work/esp/EFI/BOOT/BOOTX64.EFI"
for f in "$@"; do cp "$f" "$work/esp/"; done
# PAYLOAD: image that qnx-loader.efi chain-loads from \EFI\QNX\IFS.EFI
if [ -n "${PAYLOAD:-}" ]; then mkdir -p "$work/esp/EFI/QNX"; cp "$PAYLOAD" "$work/esp/EFI/QNX/IFS.EFI"; fi
cp "$fw/edk2-i386-vars.fd" "$work/vars.fd"

swtpm socket --tpm2 --tpmstate dir="$work/state" \
	--ctrl type=unixio,path="$work/swtpm.sock" --log level=0 &
spid=$!
i=0; while [ ! -S "$work/swtpm.sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done

start=$(date +%s)
qemu-system-x86_64 -M q35 -m 512 -accel tcg -nodefaults -no-user-config -display none -no-reboot \
	-drive if=pflash,format=raw,readonly=on,file="$fw/edk2-x86_64-code.fd" \
	-drive if=pflash,format=raw,file="$work/vars.fd" \
	-drive if=ide,format=raw,file=fat:rw:"$work/esp" \
	-chardev socket,id=chrtpm,path="$work/swtpm.sock" \
	-tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
	-chardev file,id=dbg,path="$out/debugcon.bin" -device isa-debugcon,iobase=0xe9,chardev=dbg \
	-serial file:"$out/serial.log" &
qpid=$!
( sleep 300; kill "$qpid" 2>/dev/null ) &
wpid=$!
wait "$qpid" || true
kill "$wpid" 2>/dev/null || true
echo "boot took $(( $(date +%s) - start ))s"
ls -la "$out"
