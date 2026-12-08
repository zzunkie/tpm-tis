#!/bin/sh
# Boot-time check: our driver + QNX's unmodified tabrm + QNX's tpm2-tools.
echo "AT-CHECK begin"
# Supervisor: restart the driver whenever it exits.
( while :; do /system/bin/tpm-tis; sleep 0.2; done ) &
waitfor /dev/tpm0 5 || echo "AT-CHECK no /dev/tpm0"
/system/sbin/tabrm -C /system/etc/tabrm.cfg
waitfor /dev/tpmrm0 5 || echo "AT-CHECK no /dev/tpmrm0"
ls -l /dev/tpm0 /dev/tpmrm0
export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
echo "AT-CHECK getrandom"; tpm2_getrandom --hex 16; echo
echo "AT-CHECK pcrread"; tpm2_pcrread sha256:0,1,2,3,4,5,6,7

W=/dev/shmem/at; mkdir -p $W
NONCE=$(tpm2_getrandom --hex 20)
tpm2_createek -c $W/ek.ctx -G ecc -u $W/ek.pub >/dev/null && echo "AT-CHECK ek ok"
tpm2_createak -C $W/ek.ctx -c $W/ak.ctx -G ecc -g sha256 -s ecdsa -u $W/ak.pem -f pem -n $W/ak.name >/dev/null && echo "AT-CHECK ak ok"
tpm2_quote -c $W/ak.ctx -l sha256:0,1,2,3,4,5,6,7 -q $NONCE -m $W/quote.msg -s $W/quote.sig \
	-o $W/quote.pcrs -F values -g sha256 >/dev/null && echo "AT-CHECK quote ok"
echo "AT-EVIDENCE nonce $NONCE"
for f in ak.pem quote.msg quote.sig quote.pcrs; do
	echo "AT-EVIDENCE $f $(base64 -w0 $W/$f)"
done

# Kill the driver between commands; the supervisor restarts it, the TCTI
# reconnects, and tabrm keeps serving its clients.
n=20; ok=0; i=0
while [ $i -lt $n ]; do
	slay -s KILL -Q tpm-tis
	sleep 1
	if tpm2_getrandom --hex 8 >/dev/null 2>&1; then ok=$((ok+1)); fi
	i=$((i+1))
done
echo "AT-RESTART between-commands ok=$ok/$n"
tpm2_pcrread sha256:4 && echo "AT-CHECK after-restart pcrread ok"
echo "AT-CHECK slog"; slog2info 2>/dev/null | grep -i -E "tabrm|tcti" | grep -v "config:" | tail -15
echo "AT-CHECK end"
