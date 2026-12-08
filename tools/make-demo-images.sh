#!/bin/sh
# Make the images the demo boots next to the image as built (release 2):
#   <img>-tamper  one line added to the IFS startup script (the kind of change
#                 someone with access to the boot partition could make), IFS
#                 rebuilt and written back with the measured-boot loader; its
#                 system image still carries release 2's policy, which names
#                 the IFS as built;
#   <img>-v1      the same IFS, system partition rebuilt as QTD version 1 with
#                 release 1's policy, signed with the same keys: an older,
#                 correctly signed release;
#   <img>-v3      an update: an IFS that names its release (at-release-name),
#                 and the system partition as QTD version 3 with release 3's
#                 policy for that IFS and the test switch
#                 /system/etc/at-test-floor-fault, which makes the driver die
#                 right after the TPM starts the floor increment.
# Usage: make-demo-images.sh <image dir built by build-image.sh with version 2>
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
img=$(cd "$1" && pwd)
for v in tamper v1 v3; do
	rm -rf "${img:?}-$v"
	cp -cR "$img" "$img-$v" 2>/dev/null || cp -R "$img" "$img-$v"
done
# The added line goes right after "startup-script = {" (ifs.build line 25).
sed -i '' -e '/^\[+script\] startup-script = {$/a\
    display_msg "debug shell enabled"
' "$img-tamper/output/build/ifs.build"
grep -n -A1 'startup-script = {' "$img-tamper/output/build/ifs.build"
printf '[perms=0444] at-release-name = {\nAT demo release 3\n}\n' >> "$img-v3/output/build/ifs.build"
: > "$img-v3/output/build/at-test-floor-fault"   # empty: the partition has room for the release policy's block only
echo "[perms=444] /etc/at-test-floor-fault = output/build/at-test-floor-fault" >> "$img-v3/output/build/system.build"
docker run --rm --platform linux/amd64 -v qnx800-sdp:/root/qnx800 -v "$HOME/.qnx:/root/.qnx" \
	-v "$img-tamper:/img" -v "$img-v1:/img1" -v "$img-v3:/img3" -v "$here/tools:/tools" qnx-at-host bash -c "
	source /root/qnx800/qnxsdp-env.sh >/dev/null &&
	cd /img && LOADER=local/at/qnx-loader.efi /tools/qnx-uefi-relink.sh 64m &&
	cd /img3 && LOADER=local/at/qnx-loader.efi /tools/qnx-uefi-relink.sh 64m"
"$here/tools/sign-release.sh" "$img-v1" 1
"$here/tools/sign-release.sh" "$img-v3" 3
