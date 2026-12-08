#!/bin/sh
# Build the real-time check image: QNX 8.0 aarch64 for the QEMU "virt"
# machine with the same TPM stack as the measured-boot image, plus the 1 kHz
# control loop and the driver-restart probe (code/qnx/image-rt/rt-check.sh
# runs at the end of boot). Boot it with host/run-qnx-arm.sh.
# With LIVE_SSH_KEY=<public key>, it builds the image for host/live.py instead:
# root may log in with that key, and nothing runs at the end of boot.
# Usage: build-rt-image.sh <mkqnximage dir (empty or an earlier one)>
# Needs: Docker volume qnx800-sdp with SDP 8.0 + security.tcg + qemuvirt +
#        driver.virtio, ~/.qnx license, image qnx-at-host, and
#        code/qnx/build/aarch64le/ built (make ARCH=aarch64le).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
img=$(cd "$1" && pwd)
b=$here/qnx/build/aarch64le
mkdir -p "$img/local/at" "$img/local/snippets"
cp "$here"/qnx/image/at-tpm-start.sh "$here"/qnx/image/tpm-once-check.sh "$here"/qnx/image/tabrm.cfg \
   "$here"/qnx/image-rt/rt-check.sh "$here"/qnx/image-rt/rt-demo.sh "$here"/qnx/image-rt/at-live.sh \
   "$here"/qnx/image-rt/tpm-tis.conf "$img/local/at/"
cp "$here"/qnx/image-rt/*.custom "$img/local/snippets/"
ssh=none
if [ -n "${LIVE_SSH_KEY:-}" ]; then
	cp "$LIVE_SSH_KEY" "$img/local/at/live.pub"; ssh=/img/local/at/live.pub
	echo "# local/snippets/post_start.custom (live image: host/live.py drives it over ssh)" > "$img/local/snippets/post_start.custom"
fi
cp "$b/tpm-tis" "$b/tpm-sup" "$b/libtcti_tis.so.1" "$b/attestd" "$b/ctrl-loop" "$b/restart-probe" "$img/local/at/"
mkdir -p "$img/local/at/v2" && cp "$b/v2/tpm-tis" "$img/local/at/v2/"   # the second build for at-live.sh update
mkdir -p "$img/local/at/naive" && cp "$b/naive/libtcti_tis.so.1" "$img/local/at/naive/"   # the baseline for at-live.sh naive
sed 's#/proc/boot/libtcti_tis.so.1#/system/at/naive/libtcti_tis.so.1#' "$here"/qnx/image/tabrm.cfg > "$img/local/at/naive/tabrm.cfg"
docker run --rm --platform linux/amd64 -v qnx800-sdp:/root/qnx800 -v "$HOME/.qnx:/root/.qnx" \
	-v "$img:/img" qnx-at-host bash -c "
	source /root/qnx800/qnxsdp-env.sh >/dev/null && cd /img &&
	mkqnximage --type=qemu --arch=aarch64le --noprompt --ssh-ident=$ssh --ip=dhcp \
		--build >/tmp/build.log 2>&1 || { tail -20 /tmp/build.log; exit 1; }
	grep -n 'tpm-tis\|rt-check' output/build/*.build | head"
