#!/bin/sh
# End-to-end remote attestation of a QNX 8.0 guest:
#   1. golden values from the build output alone (the IFS that was shipped),
#   2. boot the image under OVMF + swtpm with the guest's attestd on port 7300,
#   3. enrol the attestation key the guest prints, send a fresh nonce,
#      verify the quote and compare PCR4 with the golden value.
# Usage: attest-qnx.sh <mkqnximage dir> <out-dir> [golden-ifs [golden-buildfile]]
#   golden-ifs: the IFS the verifier trusts (default: the one in the image dir),
#   golden-buildfile: the buildfile that made it (default: the image dir's).
# Env: LOADER=<qnx-loader.efi> when the image boots through the measured-boot
#   loader (its hash is part of the expected PCR4); PROVISION=1 to have a
#   TRUSTED device seal its credential to the golden PCRs; KEEP_TPM=<dir> to
#   keep the TPM state (keys, sealed credential) across runs; MARKER=<line>
#   to wait for another end line (with WAIT_AFTER_HOOK=1, see run-qnx-uefi.sh);
#   EXTRA_HOOK=<command> to run on the host after the attestation;
#   HOSTFWD to forward more ports (default: the verifier's 17300 only).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
img=$1; out=$2; gold_ifs=${3:-$img/output/ifs.bin}
gold_build=${4:-$img/output/build/ifs-relinked.build}
py="$here/../verifier/.venv/bin/python"
mkdir -p "$out"
$py "$here/../verifier/at_cli.py" golden -o "$out/golden.json" \
	--images ${LOADER:+"$LOADER"} "$gold_ifs" --ifs "$gold_ifs" --buildfile "$gold_build"
HOSTFWD=${HOSTFWD:-tcp:127.0.0.1:17300-:7300} READY="AT-READY attestd" \
HOOK="tr -d '\r' < '$out/serial.log' | sed -n 's/^AT-EVIDENCE ak.json //p' | base64 -d > '$out/ak.json' && \
      $py '$here/../verifier/at_cli.py' attest --host 127.0.0.1 --port 17300 \
          --ak '$out/ak.json' --golden '$out/golden.json' --json '$out/verdict.json' \
          ${PROVISION:+--provision}${EXTRA_HOOK:+ && $EXTRA_HOOK}" \
	"$here/run-qnx-uefi.sh" "$img/output/disk-qemu" "$out" "${MARKER:-AT-CHECK end}" "${TIMEOUT:-900}"
