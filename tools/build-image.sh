#!/bin/sh
# Build the AT QNX 8.0 image on this host (any OS with Docker; the QNX host
# tools run in an x86_64 container):
#   mkqnximage (UEFI, QTD system partition, AT files from code/qnx/image/)
#   -> QTD anti-rollback version for the system partition
#   -> IFS relinked at 64 MiB, measured-boot loader on the ESP
#   -> the release policy for this IFS and version, signed with the release
#      key (verifier/release.py), in the system partition as /etc/at-release.
# The release key's private part stays in <dir>/local/misc_files next to the
# QTD key; its public part goes into the IFS as /proc/boot/at-release.pub.
# Usage: build-image.sh <mkqnximage dir> <system-version>
# Env:   SECPOL=secure (default): the system security policy at-policy.txt is
#        compiled into the IFS and pushed before any service starts;
#        SECPOL=open: no policy yet, secpolgenerate runs and records the rules
#        the boot needs (at-check.sh prints them at the end);
#        SSH_IDENT=<public key file>: root may log in over ssh with that key
#        (default: no ssh login).
# Needs: Docker volume qnx800-sdp with SDP 8.0 + security.tcg, ~/.qnx license,
#        image qnx-at-host (tools/Dockerfile.qnxhost), and code/qnx/build/ and
#        code/efi/qnx-loader.efi built.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
img=$(cd "$1" && pwd); ver=$2
secpol=${SECPOL:-secure}
case $secpol in
	secure) policy=local/at/at-policy.txt ;;
	open) policy=none ;;
	*) echo "SECPOL must be secure or open" >&2; exit 2 ;;
esac
mkdir -p "$img/local/at" "$img/local/snippets"
ident=none
if [ -n "${SSH_IDENT:-}" ]; then cp "$SSH_IDENT" "$img/local/at/ssh_ident.pub"; ident=local/at/ssh_ident.pub; fi
cp "$here"/qnx/image/at-check.sh "$here"/qnx/image/at-tpm-start.sh "$here"/qnx/image/tpm-once-check.sh "$here"/qnx/image/tabrm.cfg \
   "$here"/qnx/image/tpm-tis.conf "$here"/qnx/image/at-policy.txt "$img/local/at/"
cp "$here"/qnx/image/*.custom "$img/local/snippets/"
py=$here/verifier/.venv/bin/python
mkdir -p "$img/local/misc_files"
$py "$here/verifier/release.py" key "$img/local/misc_files/release_private_key.pem" "$img/local/at/at-release.pub"
cp "$here"/qnx/build/x86_64/tpm-tis "$here"/qnx/build/x86_64/tpm-sup "$here"/qnx/build/x86_64/libtcti_tis.so.1 \
   "$here"/qnx/build/x86_64/attestd "$here"/qnx/build/x86_64/ctrl-loop "$here"/qnx/build/x86_64/restart-probe "$here"/efi/qnx-loader.efi "$img/local/at/"
docker run --rm --platform linux/amd64 -v qnx800-sdp:/root/qnx800 -v "$HOME/.qnx:/root/.qnx" \
	-v "$img:/img" -v "$here/tools:/tools" qnx-at-host bash -c "
	source /root/qnx800/qnxsdp-env.sh >/dev/null && cd /img &&
	mkqnximage --type=qemu --arch=x86_64 --boot-mode=uefi --qtd=yes --noprompt \
		--secpol=$secpol --policy=$policy \
		--ssh-ident=$ident --ip=dhcp --build >output-build.log 2>&1 &&
	: > output/build/at-release && /tools/qnx-qtd-version.sh $ver output/build/at-release &&
	LOADER=local/at/qnx-loader.efi /tools/qnx-uefi-relink.sh 64m"
"$here/tools/sign-release.sh" "$img" "$ver"
