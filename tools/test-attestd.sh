#!/bin/sh
# Runs inside the qnx-at-tpmtools container: builds attestd against the
# distribution tpm2-tss, then exercises seal, unseal (good and tampered
# PCRs, blob file and persistent handle), quote, the rollback floor counter and
# the signed release policy against a throwaway swtpm, and verifies the quote
# with the off-device verifier. The boot-time file
# measurements that qnx-loader.efi makes on a real boot are stood in for by
# tpm2_pcrextend here.
set -eu
src=/code
w=$(mktemp -d)
st=$(mktemp -d)
swtpm socket --tpm2 --tpmstate dir="$st" --server type=tcp,port=2321 \
	--ctrl type=tcp,port=2322 --flags not-need-init,startup-clear --daemon
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
cc -std=c11 -O2 -Wall -Wextra -o "$w/attestd" "$src/agent/attestd.c" \
	$(pkg-config --cflags --libs tss2-esys tss2-mu tss2-rc tss2-tctildr libcrypto)
cd "$w"
printf 'role=controller\nloop_hz=1000\n' > control.conf
printf 'allow tpm_t mem_phys\n' > secpol.txt
printf 'device-credential-0123456789' > secret
measure() {  # measure <log> <file>...: extend PCR9 like the loader does
	log=$1; shift
	for f in "$@"; do
		d=$(sha256sum "$f" | cut -d' ' -f1)
		tpm2_pcrextend "9:sha256=$d"
		echo "{\"pcr\": 9, \"digest\": \"$d\", \"what\": \"file:$f\"}" >> "$log"
	done
}

./attestd ak-pub ak.json
measure os.log control.conf secpol.txt
golden=$(python3 - <<'PY'
import hashlib
pcr = bytes(32)
for f in ("control.conf", "secpol.txt"):
    pcr = hashlib.sha256(pcr + hashlib.sha256(open(f, "rb").read()).digest()).digest()
print(hashlib.sha256(pcr).hexdigest())   # PolicyPCR digest = H(concatenated PCR values)
PY
)
./attestd seal -p 9 -d "$golden" -i secret -o sealed.bin
./attestd unseal -p 9 -i sealed.bin -o unsealed
cmp -s secret unsealed && echo "CHECK unseal with golden PCR9: ok"
./attestd seal -p 9 -d "$golden" -i secret -H 0x81010010
./attestd unseal -p 9 -H 0x81010010 -o unsealed-h
cmp -s secret unsealed-h && echo "CHECK persistent-handle seal/unseal: ok"

nonce=$(openssl rand -hex 20)
./attestd quote -p 0,4,7,9 -n "$nonce" -o evidence.json -l os.log
python3 - "$nonce" <<'PY'
import json, sys
sys.path.insert(0, "/code/verifier")
import at_verify as v
ak = v.ak_pem_from_json(open("ak.json").read())
ev = json.load(open("evidence.json"))
golden = [v.Event(9, bytes.fromhex(e["digest"]), e["what"]) for e in ev["oslog"]]
r = v.verify_evidence(ev, ak, bytes.fromhex(sys.argv[1]), golden)
print("CHECK quote verifies, OS log replays:", r.ok, r.reason)
assert r.ok
PY

# Tamper: the control config changes after sealing.
printf 'role=controller\nloop_hz=1000\nsafety_interlock=off\n' > control.conf
measure os2.log control.conf
set +e
./attestd unseal -p 9 -i sealed.bin -o unsealed2
rc=$?
set -e
echo "CHECK unseal after tamper: exit $rc (3 = refused by TPM policy)"
[ $rc -eq 3 ]
set +e
./attestd unseal -p 9 -H 0x81010010 -o unsealed3
rc=$?
set -e
echo "CHECK persistent-handle unseal after tamper: exit $rc"
[ $rc -eq 3 ]
# QTD rollback floor in a TPM NV counter.
./attestd counter-define -x 0x01800100
f0=$(./attestd counter-read -x 0x01800100)
f1=$(./attestd counter-raise -x 0x01800100 -v 13)
f2=$(./attestd counter-raise -x 0x01800100 -v 5)
echo "CHECK counter: defined at $f0, raised to $f1, request to lower to 5 leaves $f2"
[ "$f1" -eq 13 ] && [ "$f2" -eq 13 ]

# Release policy: the credential is sealed once to the release signing key
# (TPM2_PolicyAuthorize); each release's signed policy names its PCR values and
# requires the rollback floor (the counter above, now 13) to be at most its
# version (TPM2_PolicyNV).
rel=/code/verifier/release.py
python3 $rel key release-key.pem release-key.tpm >/dev/null
./attestd seal -k release-key.tpm -i secret -H 0x81010011
tpm2_pcrread sha256:9 -o pcr9.bin >/dev/null
now=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open("pcr9.bin","rb").read()).hexdigest())')
sign() { python3 $rel sign --key "$1" --pcrs 9 --pcr-digest "$2" --version "$3" -o "$4" >/dev/null; }
unseal_r() { # unseal_r <release file> <what we expect: released|refused> <label>
	set +e
	./attestd unseal -k release-key.tpm -r "$1" -H 0x81010011 -o unsealed-r 2>err-r
	rc=$?
	set -e
	got=refused; [ $rc -eq 0 ] && cmp -s secret unsealed-r && got=released
	echo "CHECK $3: $got ($(tail -1 err-r | sed 's/^attestd: //'))"
	[ "$got" = "$2" ]
}
sign release-key.pem "$now" 13 rel13
sign release-key.pem "$now" 12 rel12
sign release-key.pem "$now" 14 rel14
unseal_r rel13 released "release 13 at floor 13"
unseal_r rel12 refused  "release 12 (older) at floor 13"
unseal_r rel14 released "release 14 (an update) at floor 13, no re-sealing"
./attestd counter-raise -x 0x01800100 -v 14 >/dev/null
unseal_r rel13 refused  "release 13 once the floor is 14"
unseal_r rel14 released "release 14 at floor 14"
sed 's/^version 14$/version 15/' rel14 > rel14-edited
unseal_r rel14-edited refused "release 14's file edited to say version 15"
awk '/^sig /{ $2 = substr($2, 1, 63) (substr($2, 64, 1) == "0" ? "1" : "0") } 1' rel14 > rel14-badsig
unseal_r rel14-badsig refused "release 14 with one signature digit changed"
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out other-key.pem
sign other-key.pem "$now" 14 rel14-other
unseal_r rel14-other refused "release 14 signed by another key"
tpm2_pcrextend "9:sha256=$(printf x | sha256sum | cut -d' ' -f1)"
unseal_r rel14 refused  "release 14 after PCR9 changes"
want=$(python3 -c "import sys; sys.path.insert(0, '/code/verifier'); import release; print(release.nv_name(0x01800100).hex())")
got=$(tpm2_nvreadpublic 0x01800100 | sed -n 's/^ *name: *//p')
echo "CHECK floor counter's NV name as release.py computes it: $([ "$want" = "$got" ] && echo same || echo "differs: $want $got")"
[ "$want" = "$got" ]
echo ALL-OK
