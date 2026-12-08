#!/bin/sh
# The whole story in six boots of one device (one TPM state kept across them):
#   1. image as built      verifier says TRUSTED; the device seals its
#                          credential to the release key
#   2. same image again    TPM releases the credential (release 2's policy)
#   3. startup script changed (<img>-tamper)  NOT TRUSTED, names file and line;
#                          TPM refuses the credential
#   4. older signed system image (<img>-v1)   QTD refuses to mount it
#   5. update to release 3 (<img>-v3: new IFS, system image version 3)  the
#                          driver dies right after the TPM starts the floor
#                          increment; the floor ends at 3, and release 3's
#                          signed policy releases the credential, not re-sealed
#   6. release 3 again     the floor read from the TPM is 3, so it mounts
# QNX console lines that matter are shown as they arrive, prefixed "qnx |".
# Usage: demo.sh <image dir> <out dir>    (images from build-image.sh and
#        tools/make-demo-images.sh; LOADER defaults to <img>/local/at/qnx-loader.efi)
# Env:   SSH_KEY=<private key> when the image was built with SSH_IDENT: boot 1
#        also logs in as root over ssh and tries the TPM (host/ssh-root-check.sh).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
img=$(cd "$1" && pwd)
out=$2
mkdir -p "$out/tpm"
export KEEP_TPM="$out/tpm" LOADER="${LOADER:-$img/local/at/qnx-loader.efi}"
[ -t 1 ] && export AT_COLOR=1   # keep the verifier's colors through the pipes below
gold_ifs=$img/output/ifs.bin
gold_build=$img/output/build/ifs-relinked.build

follow() { # show the interesting console lines of a boot while it runs
	: > "$1"
	# (the driver's start line once: at-check.sh restarts the driver many times)
	tail -n +1 -F "$1" 2>/dev/null | grep -a --line-buffered -E \
		'^(qnx-loader: IFS files|tpm-tis: did_vid|tabrm: loading tcti|AT-QTD|AT-SECPOL system|AT-CRED|AT-READY)' |
		awk '{ sub(/\r$/, "") } /^tpm-tis: did_vid/ { if (seen++) next } { print "  qnx | " $0; fflush() }' &
	fpid=$!
}
stop_follow() { kill "$fpid" 2>/dev/null || true; pkill -f "tail -n .1 -F $1" 2>/dev/null || true; wait "$fpid" 2>/dev/null || true; }
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1/6  image as built: attest, then seal the device credential to the release key"
mkdir -p "$out/1"; follow "$out/1/serial.log"
if [ -n "${SSH_KEY:-}" ]; then
	export HOSTFWD="tcp:127.0.0.1:17300-:7300,hostfwd=tcp:127.0.0.1:12222-:22"
	export EXTRA_HOOK="'$here/ssh-root-check.sh' '$SSH_KEY' 12222"
fi
PROVISION=1 "$here/attest-qnx.sh" "$img" "$out/1" 2>&1 | grep --line-buffered -v -E '^(elapsed|qemu-system)' || true
stop_follow "$out/1/serial.log"
unset HOSTFWD EXTRA_HOOK

step "2/6  same image, next boot: the TPM releases the credential under release 2's signed policy"
mkdir -p "$out/2"; follow "$out/2/serial.log"
"$here/attest-qnx.sh" "$img" "$out/2" 2>&1 | grep --line-buffered -v -E '^(elapsed|qemu-system)' || true
stop_follow "$out/2/serial.log"

step "3/6  one line added to the IFS startup script"
mkdir -p "$out/3"; follow "$out/3/serial.log"
"$here/attest-qnx.sh" "$img-tamper" "$out/3" "$gold_ifs" "$gold_build" 2>&1 | grep --line-buffered -v -E '^(elapsed|qemu-system)' || true
stop_follow "$out/3/serial.log"

step "4/6  older system image (QTD version 1), signed with the same key"
mkdir -p "$out/4"; follow "$out/4/serial.log"
"$here/run-qnx-uefi.sh" "$img-v1/output/disk-qemu" "$out/4" "AT-QTD system image refused" 600 2>&1 | grep --line-buffered -v -E '^(elapsed|qemu-system)' || true
stop_follow "$out/4/serial.log"

step "5/6  update to release 3 (new IFS, system image version 3); the driver dies right after the TPM starts the floor increment"
mkdir -p "$out/5"; follow "$out/5/serial.log"
"$here/run-qnx-uefi.sh" "$img-v3/output/disk-qemu" "$out/5" "AT-CRED" 600 2>&1 | grep --line-buffered -v -E '^(elapsed|qemu-system)' || true
stop_follow "$out/5/serial.log"

step "6/6  release 3 again: the floor in the TPM is exactly 3"
mkdir -p "$out/6"; follow "$out/6/serial.log"
"$here/run-qnx-uefi.sh" "$img-v3/output/disk-qemu" "$out/6" "AT-CRED" 600 2>&1 | grep --line-buffered -v -E '^(elapsed|qemu-system)' || true
stop_follow "$out/6/serial.log"
