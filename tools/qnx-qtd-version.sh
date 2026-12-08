#!/bin/bash
# Give the QTD-protected system partition of a mkqnximage --qtd=yes image an
# anti-rollback version, and make the boot script take the rollback floor from
# the TPM NV counter instead of a number written in the script.
#
# Run inside the QNX host-tools container (qnxsdp-env.sh sourced) from the
# mkqnximage working directory, after "mkqnximage ... --qtd=yes --build" and
# before qnx-uefi-relink.sh (which rebuilds the IFS with the patched script).
# With a release policy (verifier/release.py sign), run it again after the
# relink: the policy names the relinked IFS's PCR values, and it goes into the
# system image as /etc/at-release, where at-check.sh reads it.
# Usage: qnx-qtd-version.sh <version> [release policy file]
set -euo pipefail
ver=$1; release=${2:-}
key=local/misc_files/qtd_private_key.pem
[ -f output/build/system.build ] && [ -f "$key" ] && grep -q 'mount -t qtd' output/build/mount_fs.sh || {
	echo "build the image with --qtd=yes first" >&2; exit 1; }

# The release policy is one more 4 KiB block; mkqnximage sized the partition
# to the image exactly. The file system is read-only, so 8 of the 80 free
# sectors mkqnximage leaves in it make room for that block.
# The line stays where it is once present: system.build is also copied into
# the IFS, so its text must not change after the IFS is built.
line="[perms=444] /etc/at-release = $release"
if [ -n "$release" ]; then
	sed -i -e 's/^\[num_sectors=\*80\]$/[num_sectors=*72]/' output/build/system.build
	grep -qxF "$line" output/build/system.build || {
		sed -i -e '\#^\[perms=444\] /etc/at-release = #d' output/build/system.build
		echo "$line" >> output/build/system.build; }
else
	sed -i -e '\#^\[perms=444\] /etc/at-release = #d' output/build/system.build
fi
mkqnx6fsimg output/build/system.build output/system-plain.part
mkqfs qtd -B 4096 -H sha512-256 -K "$key" -S eddsa-448 -R "$ver" \
	-o output/system-qtd-v.part output/system-plain.part

# System partition = second GPT entry.
read -r first last < <(python3 - <<'PY'
import struct
f = open('output/disk-qemu', 'rb'); f.seek(1024 + 128); e = f.read(128)
print(*struct.unpack('<QQ', e[32:48]))
PY
)
size=$(( ($(stat -c %s output/system-qtd-v.part) + 511) / 512 ))
[ "$size" -le $(( last - first + 1 )) ] || { echo "QTD image ($size) larger than the partition" >&2; exit 1; }
dd if=output/system-qtd-v.part of=output/disk-qemu bs=512 seek="$first" conv=notrunc status=none

# rollback=<floor read from the TPM by at-tpm-start.sh>; 0 when no counter is provisioned yet.
# $(<file) needs no pipe; pipes are not available this early in the boot.
# mkqnximage may keep an already generated mount_fs.sh, so first undo any
# earlier version of this patch, then apply it.
sed -i -E -e 's#rollback=\$\([^)]*\),##' -e 's# \|\| echo "AT-QTD[^"]*"$##' output/build/mount_fs.sh
sed -i -E 's#mount -t qtd -o key=([^ ]+) (.*) (/dev/[^ ]+) (/dev/[^ ]+-fs)$#mount -t qtd -o rollback=$(</dev/shmem/at/qtd_floor),key=\1 \2 \3 \4 || echo "AT-QTD system image refused: its version is below the TPM rollback floor"#' \
	output/build/mount_fs.sh
grep -n 'mount -t qtd' output/build/mount_fs.sh
echo "system partition: QTD version $ver written at LBA $first ($size sectors)"
