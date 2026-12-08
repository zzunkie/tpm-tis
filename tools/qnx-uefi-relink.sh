#!/bin/bash
# Rebuild the IFS of a mkqnximage --boot-mode=uefi image at another load
# address and write it back into the disk's EFI system partition.
#
# Why: the QEMU image type links the UEFI IFS at a fixed 20 MiB with no
# relocations ([image=20m]). Recent OVMF builds already use that range during
# boot services, so AllocatePages(AllocateAddress) fails and the firmware
# reports the boot option as "Not Found".
#
# Run inside the QNX host-tools container with qnxsdp-env.sh sourced, from the
# mkqnximage working directory (the one holding output/ and local/).
# Usage: qnx-uefi-relink.sh [load-address, default 64m]
# Env:   LOADER=<qnx-loader.efi> puts the measured-boot loader at
#        EFI/BOOT/BOOTX64.EFI and the IFS at EFI/QNX/IFS.EFI.
set -euo pipefail

addr=${1:-64m}
build=output/build
[ -f "$build/ifs.build" ] && [ -f "$build/boot_part.build" ] && [ -f output/disk-qemu ] || {
	echo "run mkqnximage --boot-mode=uefi --build first" >&2; exit 1; }

sed -E "s/^\[image=[^]]*\]/[image=${addr}]/" "$build/ifs.build" > "$build/ifs-relinked.build"
grep -n '^\[image=' "$build/ifs-relinked.build"
mkifs -o output "$build/ifs-relinked.build" output/ifs.bin
part_build="$build/boot_part.build"
if [ -n "${LOADER:-}" ]; then
	cp "$LOADER" output/qnx-loader.efi
	sed -E 's#^EFI/BOOT/BOOTx64.EFI=output/ifs.bin#EFI/BOOT/BOOTx64.EFI=output/qnx-loader.efi\nEFI/QNX/IFS.EFI=output/ifs.bin#' \
		"$build/boot_part.build" > "$build/boot_part-loader.build"
	part_build="$build/boot_part-loader.build"
	grep -n '^EFI/' "$part_build"
fi
mkfatfsimg "$part_build" output/boot.part

# The ESP is the first GPT partition; check that the new FAT image fits it.
read -r first last < <(python3 - <<'EOF'
import struct
f = open('output/disk-qemu', 'rb'); f.seek(1024); e = f.read(128)
print(*struct.unpack('<QQ', e[32:48]))
EOF
)
size=$(( $(stat -c %s output/boot.part) / 512 ))
if [ "$size" -gt $(( last - first + 1 )) ]; then
	echo "boot.part ($size sectors) does not fit the ESP ($((last-first+1)))" >&2; exit 1
fi
dd if=output/boot.part of=output/disk-qemu bs=512 seek="$first" conv=notrunc status=none
echo "ifs relinked at $addr and written to ESP at LBA $first ($size sectors)"
