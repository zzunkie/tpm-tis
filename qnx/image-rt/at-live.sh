#!/bin/sh
# What host/live.py runs in the guest over ssh. Each line is "<tag> <value>".
#   at-live.sh state     tabrm and tpm-tis pids, the test counter
#   at-live.sh kill      SIGKILL the driver; the supervisor starts a new one
#   at-live.sh between   10 TPM2_NV_Increment commands through tabrm; the
#                        driver is killed before the 5th and the 10th
#   at-live.sh before    the same; the driver dies after taking every 5th
#                        command, before the TPM sees it (tpm-tis -k 5)
#   at-live.sh after     the same; the driver dies right after handing every
#                        5th command to the TPM (tpm-tis -K 5)
#   at-live.sh clients   four clients at once, 50 increments each, with -K 5
#                        and then -k 5 (see below; not on the page)
#   at-live.sh stall     increments one at a time with the driver's command
#                        timeout at 3 s (tpm-tis -t 3000), for a TPM that
#                        host/run-slow-tpm.py makes stop answering
#   at-live.sh naive     "after" again with tabrm on a test build of the TCTI
#                        module that resends after any lost connection, the
#                        baseline for the rule; tabrm goes back afterwards
#   at-live.sh update    clients sending increments through tabrm while the
#                        driver is updated again and again between the
#                        build in the IFS and a second build (version=2)
# between, before, after and naive take a count (default 10) and stall takes a count
# (default 8) and a timeout in ms (default 3000); update takes a count per
# client (default 100), the seconds between updates (default 1; 0 runs the
# clients with no update) and the number of clients (1 to 4, default 1).
# The counter shows how many of the commands the TPM ran.
export TPM2TOOLS_TCTI=libtcti_tabrm.so.1
A="attestd -T libtcti_tabrm.so.1"; X=0x01800200
args=/dev/shmem/at/tpm-tis.args
dpath=/dev/shmem/at/tpm-tis.path
mkdir -p /dev/shmem/at
# The helpers use their own variable names (w, d): sh has no local variables.
pid() { slay -p "$1" 2>/dev/null | head -1; }
counter() { $A counter-read -x $X 2>/dev/null || { $A counter-define -x $X >/dev/null 2>&1; $A counter-read -x $X; }; }
driver() { # the running driver's pid, waiting while the supervisor restarts it
	w=0; while [ $w -lt 50 ]; do d=$(pid tpm-tis); [ -n "$d" ] && { echo "$d"; return; }; sleep 0.1; w=$((w + 1)); done
}
new_driver() { # the supervisor's next driver after $1 died, once $2 reads in a row (0.1 s apart) agree
	w=0; same=0; last=
	while [ $w -lt 80 ]; do
		d=$(pid tpm-tis)
		if [ -n "$d" ] && [ "$d" != "$1" ] && [ "$d" = "$last" ]; then same=$((same + 1)); else same=0; fi
		[ -n "$d" ] && [ "$d" != "$1" ] && [ $((same + 1)) -ge "${2:-3}" ] && { echo "tpm-tis $d"; return; }
		last=$d; sleep 0.1; w=$((w + 1))
	done
}
case ${1:-state} in
state)
	echo "tabrm $(pid tabrm)"; echo "tpm-tis $(driver)"; echo "counter $(counter)" ;;
kill)
	echo "tabrm $(pid tabrm)"
	p=$(driver); echo "kill $p"; slay -s KILL -Q tpm-tis; new_driver "$p"
	echo "tabrm $(pid tabrm)" ;;
between)
	: > $args
	echo "tabrm $(pid tabrm)"; echo "counter $(counter)"
	i=1; while [ $i -le ${2:-10} ]; do
		if [ $((i % 5)) -eq 0 ]; then p=$(driver); echo "kill $p"; slay -s KILL -Q tpm-tis; new_driver "$p"; fi
		restart-probe -i $X -c 1 -v | sed -n "s/^increment 1:/increment $i:/p"
		i=$((i + 1))
	done
	echo "counter $(counter)"; echo "tabrm $(pid tabrm)" ;;
before|after)
	# One command per restart-probe run, so each line is read before the next
	# command goes out; the TCTI that resends or reports lives in tabrm, which
	# keeps its connection to the driver across these runs.
	f=k; [ "$1" = after ] && f=K
	echo "tabrm $(pid tabrm)"; echo "counter $(counter)"
	p=$(driver); echo "-$f 5" > $args; slay -s KILL -Q tpm-tis; nd=$(new_driver "$p"); echo "$nd"
	cur=${nd#tpm-tis }
	i=1; while [ $i -le ${2:-10} ]; do
		r=$(restart-probe -i $X -c 1 -v | sed -n "s/^increment 1:/increment $i:/p")
		echo "$r"
		case $r in *error) nd=$(new_driver "$cur" 1); echo "$nd"; cur=${nd#tpm-tis } ;; esac
		i=$((i + 1))
	done
	p=$(driver); : > $args; slay -s KILL -Q tpm-tis; new_driver "$p"
	echo "counter $(counter)"; echo "tabrm $(pid tabrm)" ;;
clients)
	# Four clients at once through tabrm, each with its own counter: each
	# sends 50 increments, each followed by a TPM2_GetRandom of a size only
	# that client asks for (9 to 12 bytes), so a response that reached the
	# wrong client would have the wrong size. The driver dies at every 5th
	# increment it takes, first right after handing it to the TPM (-K), then
	# before the TPM sees it (-k). All four append to one log per case
	# (/dev/shmem/at/clientsK.log, clientsk.log), one line per increment as it
	# completes; "order" is the client of each of the first 24.
	echo "tabrm $(pid tabrm)"
	for f in K k; do
		: > /dev/shmem/at/clients$f.log
		for c in 1 2 3 4; do
			$A counter-read -x 0x0180020$c >/dev/null 2>&1 || $A counter-define -x 0x0180020$c >/dev/null
			eval c0_$c=$($A counter-read -x 0x0180020$c)
		done
		p=$(driver); echo "-$f 5 -c 0x134" > $args; slay -s KILL -Q tpm-tis; new_driver "$p" >/dev/null
		for c in 1 2 3 4; do
			restart-probe -i 0x0180020$c -c 50 -R $((8 + c)) -v >> /dev/shmem/at/clients$f.log &
		done
		wait
		p=$(driver); : > $args; slay -s KILL -Q tpm-tis; new_driver "$p" >/dev/null
		echo "order -$f $(sed -n 's/^0x0180020\([1-4]\) increment.*/\1/p' /dev/shmem/at/clients$f.log | head -24 | tr '\n' ' ')"
		for c in 1 2 3 4; do
			eval c0=\$c0_$c
			echo "client $c -$f $(sed -n "s/^0x0180020$c {/{/p" /dev/shmem/at/clients$f.log) counter $c0 -> $($A counter-read -x 0x0180020$c)"
		done
	done
	echo "tabrm $(pid tabrm)" ;;
stall)
	echo "tabrm $(pid tabrm)"; echo "counter $(counter)"
	p=$(driver); echo "-t ${3:-3000}" > $args; slay -s KILL -Q tpm-tis; new_driver "$p"
	i=1; while [ $i -le ${2:-8} ]; do
		restart-probe -i $X -c 1 -v | sed -n "s/^increment 1:/increment $i:/p"
		i=$((i + 1))
	done
	p=$(driver); echo "tpm-tis $p"; : > $args; slay -s KILL -Q tpm-tis; new_driver "$p" >/dev/null
	echo "counter $(counter)"; echo "tabrm $(pid tabrm)" ;;
naive)
	# tabrm is stopped and started again on /system/at/naive/tabrm.cfg, which
	# loads the resend-always build of libtcti_tis.so.1 (qnx/Makefile, naive/),
	# then the "after" case runs as usual, then tabrm is restarted on its own
	# configuration. Under a system policy tabrm starts as tabrm_t, as at boot;
	# its output goes to /dev/ser1, where the boot scripts write.
	typed=; [ -e /proc/boot/secpollaunch ] && typed=1
	tabrm_on() {
		slay -s TERM -Q tabrm
		w=0; while [ -n "$(pid tabrm)" ] && [ $w -lt 50 ]; do sleep 0.1; w=$((w + 1)); done
		${typed:+on -T tabrm_t} /proc/boot/tabrm -C "$1" </dev/null >/dev/ser1 2>&1
		w=0; while [ ! -e /dev/tpmrm0 ] && [ $w -lt 50 ]; do sleep 0.1; w=$((w + 1)); done
		echo "tabrm $(pid tabrm) $1"
	}
	tabrm_on /system/at/naive/tabrm.cfg
	sh "$0" after "${2:-10}"
	tabrm_on /proc/boot/tabrm.cfg ;;
update)
	# An update installs a build, names it in tpm-tis.path and sends the running
	# driver SIGTERM. The driver finishes the command it is running, leaves
	# /dev/tpm0 and sends the next command back unrun (EBADF); tpm-sup starts the
	# build named in tpm-tis.path (the IFS one when the file is empty), and the
	# TCTI module in tabrm resends the command to it. The clients are those of
	# "clients", without fault injection; each line of upd.log is one increment.
	n=${2:-100}; gap=${3:-1}; k=${4:-1}; log=/dev/shmem/at/upd.log; done=/dev/shmem/at/upd.done
	cl=; c=1; while [ $c -le $k ]; do cl="$cl $c"; c=$((c + 1)); done
	echo "tabrm $(pid tabrm)"
	: > $log; : > $done; : > $args; : > $dpath
	for c in $cl; do
		$A counter-read -x 0x0180020$c >/dev/null 2>&1 || $A counter-define -x 0x0180020$c >/dev/null
		eval c0_$c=$($A counter-read -x 0x0180020$c)
	done
	p=$(driver); echo "tpm-tis $p $(cat /proc/$p/exefile)"
	for c in $cl; do
		{ restart-probe -i 0x0180020$c -c $n -R $((8 + c)) -v >> $log; echo $c >> $done; } &
	done
	u=0
	[ "$gap" = 0 ] && wait
	while [ $(wc -l < $done) -lt $k ]; do
		sleep $gap
		[ $(wc -l < $done) -lt $k ] || break
		p=$(driver)
		if [ $((u % 2)) -eq 0 ]; then echo /system/at/v2/tpm-tis > $dpath; else : > $dpath; fi
		slay -s TERM -Q tpm-tis
		nd=$(new_driver "$p" 1); nd=${nd#tpm-tis }
		u=$((u + 1))
		echo "update $u: tpm-tis $p -> $nd $(cat /proc/$nd/exefile 2>/dev/null)"
	done
	wait
	if [ -s $dpath ]; then p=$(driver); : > $dpath; slay -s TERM -Q tpm-tis; new_driver "$p" >/dev/null; fi
	echo "increments ok $(grep -c 'increment [0-9]*: ok$' $log) error $(grep -c 'increment [0-9]*: error$' $log)"
	for c in $cl; do
		eval c0=\$c0_$c
		echo "client $c $(sed -n "s/^0x0180020$c {/{/p" $log) counter $c0 -> $($A counter-read -x 0x0180020$c)"
	done
	echo "tabrm $(pid tabrm)" ;;
*)
	echo "usage: at-live.sh state|kill|between|before|after|clients|stall|update" >&2; exit 2 ;;
esac
