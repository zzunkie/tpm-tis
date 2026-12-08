#!/bin/sh
# Boot-time check: our driver + QNX's unmodified tabrm + QNX's tpm2-tools.
echo "AT-CHECK begin"
# The system security policy has been in force since the IFS started (pushed
# before any service). Only attestd_t may reach tabrm, so every TPM client in
# this script runs as attestd_t ($T).
T="on -T attestd_t"
if [ -d /dev/secpolgenerate ]; then
	echo "AT-SECPOL learning mode: secpolgenerate records the rules this boot needs"
elif [ -e /proc/boot/secpol.bin ]; then
	echo "AT-SECPOL system policy in force since the IFS started"
else
	echo "AT-SECPOL no security policy in this image"; T=
fi
# The driver and tabrm were started from the IFS (at-tpm-start.sh).
export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
echo "AT-CHECK getrandom"; $T tpm2_getrandom --hex 16; echo
echo "AT-CHECK pcrread"; $T tpm2_pcrread sha256:0,1,2,3,4,5,6,7

W=/dev/shmem/at; mkdir -p $W
NONCE=$($T tpm2_getrandom --hex 20)
$T tpm2_createek -c $W/ek.ctx -G ecc -u $W/ek.pub >/dev/null && echo "AT-CHECK ek ok"
$T tpm2_createak -C $W/ek.ctx -c $W/ak.ctx -G ecc -g sha256 -s ecdsa -u $W/ak.pem -f pem -n $W/ak.name >/dev/null && echo "AT-CHECK ak ok"
$T tpm2_quote -c $W/ak.ctx -l sha256:0,1,2,3,4,5,6,7 -q $NONCE -m $W/quote.msg -s $W/quote.sig \
	-o $W/quote.pcrs -F values -g sha256 >/dev/null && echo "AT-CHECK quote ok"
echo "AT-EVIDENCE nonce $NONCE"
for f in ak.pem quote.msg quote.sig quote.pcrs; do
	echo "AT-EVIDENCE $f $(base64 -w0 $W/$f)"
done

# QTD: commit the floor to the version that just mounted (never lowers it).
if [ -e /dev/hd0.qtd.1 ]; then
	echo "AT-QTD mounted system image: $(qtdctl -r /system 2>&1 | tr '\n' ' ')"
	V=$(qtdctl -r /system 2>/dev/null | sed -n 's/[^0-9]*\([0-9][0-9]*\).*/\1/p' | head -1)
	on -T attestd_t attestd -T libtcti_tabrm.so.1 counter-read -x 0x01800100 >/dev/null 2>&1 || \
		on -T attestd_t attestd -T libtcti_tabrm.so.1 counter-define -x 0x01800100
	F="on -T attestd_t attestd -T libtcti_tabrm.so.1"
	# Test switch, present only in the update demo image (make-demo-images.sh):
	# the driver dies right after the TPM runs the floor increment
	# (TPM2_NV_Increment, command code 0x134). The updater gets an error, reads
	# the counter again and finds the increment already done.
	if [ -e /system/etc/at-test-floor-fault ] && [ -n "$V" ] && [ "$($F counter-read -x 0x01800100)" -lt "$V" ]; then
		echo "-K 1 -c 0x134" > /dev/shmem/at/tpm-tis.args; slay -s KILL -Q tpm-tis; sleep 1
		$F counter-raise -x 0x01800100 -v $V >/dev/null 2>&1 &&
			echo "AT-QTD raising the floor to $V: done" ||
			echo "AT-QTD raising the floor to $V: the updater got an error (the driver was made to die right after starting the increment in the TPM)"
		: > /dev/shmem/at/tpm-tis.args; slay -s KILL -Q tpm-tis; sleep 1
		echo "AT-QTD floor read again: $($F counter-read -x 0x01800100)"
	fi
	[ -n "$V" ] && [ "$V" -gt 0 ] && echo "AT-QTD floor now $($F counter-raise -x 0x01800100 -v $V)"
fi

# The device credential is sealed to the release key (TPM2_PolicyAuthorize).
# This system image carries its release's policy, signed with that key: the
# PCR4+PCR9 values of the release's loader and IFS, and the rollback floor at
# most the release's version. The TPM checks the signature and the policy
# and releases the credential only when both hold.
if [ ! -e /system/etc/at-release ]; then
	echo "AT-CRED refused: this system image has no release policy; staying in safe mode"
elif on -T attestd_t attestd -T libtcti_tabrm.so.1 unseal -k /proc/boot/at-release.pub -r /system/etc/at-release \
	-H 0x81010010 -o $W/credential 2>$W/unseal.err; then
	echo "AT-CRED released by $(tail -1 $W/unseal.err | sed 's/^attestd: unsealed by //'): control service may start"
else
	echo "AT-CRED refused: $(tail -1 $W/unseal.err | sed 's/^attestd: //; s/^unseal refused: //'); staying in safe mode"
fi

# Kill the driver between commands; the supervisor restarts it, the TCTI
# reconnects, and tabrm keeps serving its clients.
n=20; ok=0; i=0
while [ $i -lt $n ]; do
	slay -s KILL -Q tpm-tis
	sleep 1
	if $T tpm2_getrandom --hex 8 >/dev/null 2>&1; then ok=$((ok+1)); fi
	i=$((i+1))
done
echo "AT-RESTART between-commands ok=$ok/$n"
$T tpm2_pcrread sha256:4 >/dev/null && echo "AT-CHECK after-restart pcrread ok"

# Kill the driver while clients keep sending commands, so some kills land in
# the middle of a command. tabrm must stay up and every command after the
# driver is back must work.
touch $W/run; : > $W/ok; : > $W/fail
( while [ -e $W/run ]; do
	if $T tpm2_getrandom --hex 8 >/dev/null 2>&1; then echo >> $W/ok; else echo >> $W/fail; fi
done ) &
spid=$!
n=20; i=0
while [ $i -lt $n ]; do
	sleep 0.$((RANDOM % 9 + 1))
	slay -s KILL -Q tpm-tis
	i=$((i+1))
done
sleep 2; rm -f $W/run; wait $spid
okn=$(wc -l < $W/ok); failn=$(wc -l < $W/fail)
next_ok=0; for k in 1 2 3 4 5; do $T tpm2_getrandom --hex 8 >/dev/null 2>&1 && next_ok=$((next_ok+1)); done
echo "AT-RESTART under load: $n driver kills, commands ok $okn, failed $failn; afterwards $next_ok/5 ok"
# Does any command run twice when the driver dies mid-way? A TPM counter
# answers (tpm-once-check.sh); its lines are tagged AT-ONCE.
tpm-once-check.sh ${T:+attestd_t} | sed 's/^once  | /AT-ONCE /'
after=0; for k in 1 2 3 4 5; do $T tpm2_getrandom --hex 8 >/dev/null 2>&1 && after=$((after+1)); done
echo "AT-RESTART after the fault tests: $after/5 ok"
pidin -p tabrm >/dev/null 2>&1 && echo "AT-RESTART tabrm still running (pid $(pidin -p tabrm -f a | tail -1))"
# secpol: only attestd_t may reach the TPM through tabrm, and only tabrm_t may
# reach the driver. rogue_t stands in for a compromised application. (Skipped
# while secpolgenerate is learning: it would record these attempts as needed.)
# Boot scripts like this one run as root without a type and exit; everything
# they leave running has a type (listed below). A root login over ssh gets
# user_root_t from PAM: host/ssh-root-check.sh tries the TPM from there.
if [ -n "$T" ] && [ ! -d /dev/secpolgenerate ]; then
	on -T rogue_t tpm2_getrandom --hex 8 >/dev/null 2>&1 && echo "AT-SECPOL rogue_t reached the TPM (unexpected)" \
		|| echo "AT-SECPOL rogue_t denied: no rule lets it connect to tabrm_t"
	if r=$(on -T attestd_t ls /dev/tpm0 2>&1); then echo "AT-SECPOL attestd_t reached the driver directly (unexpected)"
	else echo "AT-SECPOL attestd_t cannot open the driver directly: $r"; fi
fi
$T tpm2_getrandom --hex 8 >/dev/null 2>&1 && echo "AT-SECPOL attestd_t allowed" \
	|| echo "AT-SECPOL attestd_t denied (unexpected)"
pidin -f a_n 2>/dev/null | grep -E "tpm-tis|tpm-sup|tabrm|attestd" | sort -u | sed 's/^/AT-SECPOL type /'
pidin -f a_n 2>/dev/null | grep -E "io-sock" | head -1 | sed 's/^/AT-SECPOL type /'
# The driver's interrupt (from tpm-tis.conf): the kernel's list for its process.
pidin -p tpm-tis irqs 2>/dev/null | sed 's/^/AT-IRQ /'
# Processes still running without a type (expected: this script's own shell
# and the commands in this pipeline).
pidin -f a_n 2>/dev/null | awk 'NR > 1 && $2 !~ /_t/' | sed 's/^/AT-SECPOL untyped /'

# Remote attestation service for the verifier on the host (port 7300).
on -T attestd_t attestd -T libtcti_tabrm.so.1 ak-pub $W/ak.json && echo "AT-EVIDENCE ak.json $(base64 -w0 $W/ak.json)"
$T attestd -T libtcti_tabrm.so.1 serve -P 7300 -p 0,1,2,3,4,5,6,7,9 -f phys:0x10000000 -H 0x81010010 \
	-k /proc/boot/at-release.pub &
sleep 1
echo "AT-READY attestd"
echo "AT-CHECK slog"; slog2info 2>/dev/null | grep -i -E "tabrm|tcti" | grep -v "config:" | tail -15
echo "AT-CHECK end"
# Learning mode: give the host time to attest (it connects after AT-READY),
# then print the rules secpolgenerate recorded for this boot.
if [ -d /dev/secpolgenerate ]; then
	sleep ${AT_LEARN_WAIT:-90}
	echo "AT-POLICY begin"; cat /dev/secpolgenerate/policy; echo "AT-POLICY end"
	echo "AT-POLICY errors"; cat /dev/secpolgenerate/errors
	echo "AT-POLICY done"
fi
