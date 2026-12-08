#!/bin/sh
# Sign the release policy for an image directory's IFS and put it into its
# system partition: golden PCR4 and PCR9 from the loader and the relinked IFS
# (verifier/at_cli.py golden), the policy "those PCR values, and the rollback
# floor at most <version>" signed with the release key (verifier/release.py),
# then the QTD system image rebuilt at <version> with it as /etc/at-release.
# Usage: sign-release.sh <image dir> <version>
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
img=$(cd "$1" && pwd); ver=$2
py=$here/verifier/.venv/bin/python
$py "$here/verifier/at_cli.py" golden -o "$img/output/golden-release.json" --images "$img/local/at/qnx-loader.efi" \
	"$img/output/ifs.bin" --ifs "$img/output/ifs.bin" --buildfile "$img/output/build/ifs-relinked.build" >/dev/null
$py "$here/verifier/release.py" sign --key "$img/local/misc_files/release_private_key.pem" \
	--golden "$img/output/golden-release.json" --version "$ver" -o "$img/output/build/at-release"
docker run --rm --platform linux/amd64 -v qnx800-sdp:/root/qnx800 -v "$HOME/.qnx:/root/.qnx" \
	-v "$img:/img" -v "$here/tools:/tools" qnx-at-host bash -c "
	source /root/qnx800/qnxsdp-env.sh >/dev/null && cd /img && /tools/qnx-qtd-version.sh $ver output/build/at-release"
