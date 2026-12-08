#!/bin/sh
# From a checkout to the six boots of host/demo.sh in one command: the two
# container images (if missing), the verifier's Python environment, the QNX
# programs (x86_64), the UEFI loader, the image as release 2 and its demo
# variants, then the six boots.
# Usage: tools/demo-all.sh <work dir> [ssh public key]
#        With a key, root may log in over ssh with it, and boot 1 also shows
#        that root over ssh cannot reach the TPM (the private key is the same
#        path without .pub).
# Needs: Docker with QNX SDP 8.0 (and com.qnx.qnx800.target.security.tcg) in
#        the volume qnx800-sdp, the QNX license in ~/.qnx, qemu-system-x86_64
#        with OVMF (OVMF_DIR, see host/run-qnx-uefi.sh), swtpm and python3.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
[ $# -ge 1 ] || { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
mkdir -p "$1"; work=$(cd "$1" && pwd)
key=${2:-}
step() { printf '\n== demo-all: %s\n' "$*"; }
need() { command -v "$1" >/dev/null || { echo "demo-all: $1 not found" >&2; exit 1; }; }
need docker; need qemu-system-x86_64; need swtpm; need python3
docker volume inspect qnx800-sdp >/dev/null 2>&1 ||
	{ echo "demo-all: no Docker volume qnx800-sdp with QNX SDP 8.0 (README, Build and run)" >&2; exit 1; }
[ -d "$HOME/.qnx" ] || { echo "demo-all: no QNX license in ~/.qnx" >&2; exit 1; }
[ -z "$key" ] || [ -f "$key" ] || { echo "demo-all: no such key $key" >&2; exit 1; }

step "container images"
docker image inspect qnx-at-host >/dev/null 2>&1 ||
	docker build --platform linux/amd64 -t qnx-at-host -f "$here/tools/Dockerfile.qnxhost" "$here/tools"
docker image inspect qnx-at-tpmtools >/dev/null 2>&1 ||
	docker build -t qnx-at-tpmtools -f "$here/tools/Dockerfile.tpmtools" "$here/tools"

step "verifier environment (verifier/.venv)"
[ -x "$here/verifier/.venv/bin/python" ] ||
	{ python3 -m venv "$here/verifier/.venv" && "$here/verifier/.venv/bin/pip" -q install cryptography; }

step "QNX programs, x86_64 (qnx/build/x86_64)"
docker run --rm --platform linux/amd64 -v qnx800-sdp:/root/qnx800 -v "$HOME/.qnx:/root/.qnx" -v "$here:/code" \
	qnx-at-host bash -c 'source /root/qnx800/qnxsdp-env.sh >/dev/null && make -C /code/qnx'

step "UEFI loader (efi/qnx-loader.efi, built only when missing)"
[ -f "$here/efi/qnx-loader.efi" ] || docker run --rm -v "$here:/code" qnx-at-tpmtools make -C /code/efi qnx-loader.efi

step "image $work/x86_64-at, release 2"
mkdir -p "$work/x86_64-at"
SSH_IDENT=$key "$here/tools/build-image.sh" "$work/x86_64-at" 2

step "demo images (-tamper, -v1, -v3)"
"$here/tools/make-demo-images.sh" "$work/x86_64-at"

step "six boots ($work/demo)"
SSH_KEY=${key%.pub} "$here/host/demo.sh" "$work/x86_64-at" "$work/demo"
