#!/bin/sh
# Does any TPM command run twice when the driver dies? Each command below is a
# TPM2_NV_Increment of a test counter, sent through QNX's tabrm, so the
# counter shows how many times the TPM really ran them. The driver dies at
# three different points, every 5th command, 50 commands per case:
#   between: killed between commands; the next command finds the old
#            connection gone (EBADF) and the TCTI sends it again
#   before:  dies after taking a command, before the TPM sees it (tpm-tis -k)
#   after:   dies right after handing a command to the TPM (tpm-tis -K)
# Usage: tpm-once-check.sh [type to run the TPM client as, e.g. attestd_t]
T=${1:+on -T $1}
A="$T attestd -T libtcti_tabrm.so.1"; X=0x01800200
args=/dev/shmem/at/tpm-tis.args
$A counter-read -x $X >/dev/null 2>&1 || $A counter-define -x $X >/dev/null
restart() { slay -s KILL -Q tpm-tis; sleep 1; }
report() { # case, ok, failed, counter before, after
	echo "once  | $1: 50 sent, $2 ok, $3 error; TPM counter $4 -> $5 (+$(($5 - $4)))"
}

c0=$($A counter-read -x $X); ok=0; i=1
while [ $i -le 50 ]; do
	[ $((i % 5)) -eq 0 ] && { slay -s KILL -Q tpm-tis; sleep 0.3; }
	$T restart-probe -i $X -c 1 | grep -q '"ok": 1' && ok=$((ok + 1))
	i=$((i + 1))
done
report "driver killed between commands" $ok $((50 - ok)) $c0 $($A counter-read -x $X)

for f in k K; do
	c0=$($A counter-read -x $X)
	echo "-$f 5" > $args; restart
	r=$($T restart-probe -i $X -c 50)
	: > $args; restart
	ok=$(echo "$r" | sed 's/.*"ok": \([0-9]*\).*/\1/')
	case $f in
		k) what="driver dies after taking a command, before the TPM sees it" ;;
		K) what="driver dies right after handing a command to the TPM" ;;
	esac
	report "$what" $ok $((50 - ok)) $c0 $($A counter-read -x $X)
done
