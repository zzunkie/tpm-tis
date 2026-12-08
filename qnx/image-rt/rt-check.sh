#!/bin/sh
# Real-time check: does the TPM stack ever disturb a real-time control task?
# A 1 kHz SCHED_FIFO control loop (priority 60) runs for AT_RT_SECS seconds
# (default 60) in each case of AT_RT_CASES (default: the four below, in order;
# repeat names to interleave rounds):
#   idle          nothing else running
#   tpm           TPM clients send commands through tabrm the whole time
#   restart       the same, and the TPM driver is killed once a second; the
#                 supervisor restarts it while tabrm and the clients stay up
#   restart+load  the same, plus a busy loop on every CPU at normal priority
# Then restart-probe measures how long the TPM stack takes to answer again
# after the driver is killed.
echo "AT-RT begin"
export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
W=/dev/shmem/at; mkdir -p $W
SECS=${AT_RT_SECS:-60}
NCPU=$(pidin info | grep -c '^Processor')
echo "AT-RT cpus=$NCPU seconds_per_case=$SECS"
ls -l /dev/tpm0 /dev/tpmrm0
echo "AT-RT getrandom $(tpm2_getrandom --hex 8)"

client() {
	while [ -e $W/run ]; do
		if tpm2_getrandom --hex 16 >/dev/null 2>&1 &&
		   tpm2_pcrextend 16:sha256=0000000000000000000000000000000000000000000000000000000000000001 >/dev/null 2>&1; then
			echo >> $W/ok
		else
			echo >> $W/fail
		fi
	done
}
killer() {
	while [ -e $W/run ]; do
		sleep 1
		# slay's exit status is the number of processes it killed
		slay -s KILL -Q tpm-tis; [ $? -gt 0 ] && echo >> $W/kills
	done
}
hog() {
	while [ -e $W/run ]; do :; done
}

# run_case <name> <clients 0|1> <kills 0|1> <hogs 0|1>
run_case() {
	touch $W/run; : > $W/ok; : > $W/fail; : > $W/kills
	pids=
	if [ $2 = 1 ]; then client & pids="$pids $!"; fi
	if [ $3 = 1 ]; then killer & pids="$pids $!"; fi
	if [ $4 = 1 ]; then
		i=0; while [ $i -lt $NCPU ]; do hog & pids="$pids $!"; i=$((i+1)); done
	fi
	ctrl-loop -r 1000 -p 60 -s $SECS -o $W/rt.json 2>/dev/null
	rm -f $W/run
	for p in $pids; do wait $p 2>/dev/null; done
	waitfor /dev/tpm0 5 >/dev/null 2>&1
	echo "AT-RT case $1 $(cat $W/rt.json) tpm_ok=$(wc -l < $W/ok | tr -d ' ') tpm_failed=$(wc -l < $W/fail | tr -d ' ') driver_kills=$(wc -l < $W/kills | tr -d ' ')"
}

for c in ${AT_RT_CASES:-idle tpm restart restart+load}; do
	case $c in
		idle) run_case idle 0 0 0 ;;
		tpm) run_case tpm 1 0 0 ;;
		restart) run_case restart 1 1 0 ;;
		restart+load) run_case restart+load 1 1 1 ;;
	esac
done

if restart-probe -n 30 -g 500 -o $W/probe.json; then
	echo "AT-RT probe $(cat $W/probe.json)"
else
	echo "AT-RT probe failed: $(cat $W/probe.json 2>/dev/null)"
fi
pidin -p tabrm >/dev/null 2>&1 && echo "AT-RT tabrm still running"
echo "AT-RT getrandom after $(tpm2_getrandom --hex 8)"
echo "AT-RT end"
