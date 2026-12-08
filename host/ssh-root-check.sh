#!/bin/sh
# Log in to the QNX guest as root over ssh and try to reach the TPM. PAM gives
# the login shell the secpol type user_root_t, which has no rule for tabrm_t or
# tpm_t, so root is refused at the channel even though it is root.
# Usage: ssh-root-check.sh <private key> <host port> [learn]
#   learn: only ordinary admin commands, for an image where secpolgenerate is
#   recording the rules an ssh login needs.
set -u
key=$1; port=$2; mode=${3:-check}
if [ "$mode" = learn ]; then
	cmds='pidin -p $$ -f a_n; uname -a; ls /proc/boot >/dev/null; ls -l /system/bin >/dev/null
	pidin | tail -3 >/dev/null; x=$(uname -sr); echo "$x" | tr a-z A-Z; id -un; pidin -p $$ -f a | tail -1 | tr -d " "
	cat /etc/passwd | wc -l; echo done'
else
	cmds='echo "ssh   | logged in as $(id -un), secpol type $(pidin -p $$ -f _ | tail -1 | tr -d " ")"
	if out=$(TPM2TOOLS_TCTI=libtcti_tabrm.so.1 tpm2_getrandom --hex 8 2>&1); then echo "ssh   | tpm2_getrandom via tabrm: allowed (unexpected) $out"
	else echo "ssh   | tpm2_getrandom via tabrm: refused: $(echo "$out" | tail -1)"; fi
	for d in /dev/tpmrm0 /dev/tpm0; do
		if out=$(ls $d 2>&1); then echo "ssh   | open $d: allowed (unexpected)"; else echo "ssh   | open $d: refused: $out"; fi
	done
	echo "ssh   | ordinary commands still work: $(uname -sr)"'
fi
ssh -q -i "$key" -p "$port" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
	-o ConnectTimeout=20 root@127.0.0.1 "$cmds"
