#!/bin/sh
# Scenes for the demo video. First, a TPM client runs while the TPM driver is
# killed twice: only the driver's pid changes; tabrm and the client keep
# running, and the client's next request succeeds. Then the driver dies in
# the middle of commands, and a TPM counter shows that no command ran twice.
export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
W=/dev/shmem/at; mkdir -p $W
pids() {
	echo "pids  | tpm-tis $(slay -p tpm-tis 2>/dev/null | tr '\n' ' ') tabrm $(slay -p tabrm 2>/dev/null | tr '\n' ' ')"
}
echo "AT-DEMO begin"
pids
pidin -p tpm-tis irqs 2>/dev/null | sed 's/^/irq   | /'
touch $W/demo-run
( n=0; while [ -e $W/demo-run ]; do
	n=$((n+1))
	if r=$(tpm2_getrandom --hex 8 2>/dev/null); then echo "tpm   | request $n ok: $r"; else echo "tpm   | request $n failed (driver was killed during it)"; fi
	sleep 0.3
done ) &
cp=$!
sleep 4
echo "kill  | SIGKILL tpm-tis"; slay -s KILL -Q tpm-tis
sleep 4
pids
echo "kill  | SIGKILL tpm-tis"; slay -s KILL -Q tpm-tis
sleep 4
pids
rm -f $W/demo-run; wait $cp
# Second part: the driver dies at three points in the middle of commands; a
# TPM counter shows how many times each command ran.
tpm-once-check.sh
pids
echo "AT-DEMO end"
