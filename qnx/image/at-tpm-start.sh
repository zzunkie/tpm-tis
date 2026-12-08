#!/bin/sh
# Start the TPM stack from the IFS, before the system partition is mounted:
# our tpm-tis driver (kept running by tpm-sup) and QNX's tabrm on
# top.
# Extra driver arguments for fault-injection runs come from a file, re-read on
# every restart ($(<file) needs no pipe this early in the boot).
# When the image is built with a system security policy (mkqnximage --secpol),
# the policy is already in force here: the driver, tabrm and the attestation
# agent start under their own types (tpm_t, tabrm_t, attestd_t). Even the
# waits for /dev/tpm0 and /dev/tpmrm0 run under the type that may open them, so
# the boot script's own type never needs to reach the TPM.
# Board-specific driver options (the TPM's address and interrupt) come from
# /proc/boot/tpm-tis.conf when the image has one; without it the driver uses
# the PC address 0xfed40000 and polls.
: > /dev/shmem/at/tpm-tis.args; : > /dev/shmem/at/tpm-tis.type
: > /dev/shmem/at/tpm-tis.board
[ -e /proc/boot/tpm-tis.conf ] && echo $(</proc/boot/tpm-tis.conf) > /dev/shmem/at/tpm-tis.board
typed=; [ -e /proc/boot/secpollaunch ] && typed=1
[ -n "$typed" ] && echo tpm_t > /dev/shmem/at/tpm-tis.type
${typed:+on -T tpmsup_t} /proc/boot/tpm-sup &
${typed:+on -T tabrm_t} waitfor /dev/tpm0 5 || echo "AT: no /dev/tpm0"
${typed:+on -T tabrm_t} /proc/boot/tabrm -C /proc/boot/tabrm.cfg
${typed:+on -T attestd_t} waitfor /dev/tpmrm0 5 || echo "AT: no /dev/tpmrm0"
# QTD rollback floor from the TPM NV counter (monotonic: it can only go up).
if ${typed:+on -T attestd_t} /proc/boot/attestd -T libtcti_tabrm.so.1 counter-read -x 0x01800100 > /dev/shmem/at/qtd_floor 2>/dev/null; then
	echo "AT-QTD rollback floor from TPM: $(</dev/shmem/at/qtd_floor)"
else
	echo 0 > /dev/shmem/at/qtd_floor
	echo "AT-QTD no rollback floor provisioned yet"
fi
