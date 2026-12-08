#!/bin/sh
# Runs inside the qnx-at-tpmtools container. Starts a throwaway swtpm, creates
# an attestation key, extends PCR16 with a known digest, and writes a nonce
# quote plus everything the verifier needs into /out.
set -eu
out=/out
st=$(mktemp -d)
swtpm socket --tpm2 --tpmstate dir="$st" --server type=tcp,port=2321 \
	--ctrl type=tcp,port=2322 --flags not-need-init,startup-clear --daemon
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
cd "$st"
# No resource manager on this TCTI: flush transient objects between tools.
flush() { tpm2_flushcontext -t; tpm2_flushcontext -s; }
tpm2_createek -c ek.ctx -G ecc -u ek.pub >/dev/null
flush
tpm2_createak -C ek.ctx -c ak.ctx -G ecc -g sha256 -s ecdsa -u ak.pub -n ak.name -f pem >/dev/null
flush
cp ak.pub "$out/ak.pem"
tpm2_evictcontrol -C o -c ak.ctx 0x81010002 >/dev/null
flush
printf 'qnx-ifs:/proc/boot/procnto-smp-instr' | sha256sum | cut -d' ' -f1 > "$out/pcr16-event.hex"
tpm2_pcrextend 16:sha256=$(cat "$out/pcr16-event.hex")
nonce=$(openssl rand -hex 20)
echo "$nonce" > "$out/nonce.hex"
tpm2_quote -c 0x81010002 -l sha256:0,4,7,16 -q "$nonce" -m "$out/quote.msg" -s "$out/quote.sig" \
	-o "$out/quote.pcrs" -F values -g sha256 >/dev/null
tpm2_pcrread sha256:0,4,7,16 > "$out/pcrread.txt"
echo done
