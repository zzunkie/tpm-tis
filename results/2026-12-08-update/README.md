# Updating the driver while a client runs (2026-12-08)

`host/run-slow-tpm.py --cases update-1` booted the QNX 8.0 aarch64 live image (`LIVE_SSH_KEY=... tools/build-rt-image.sh`) once on QEMU `virt`, with `host/slow_tpm.py` between QEMU and `swtpm` 0.10.2 making every `TPM2_NV_Increment` take 300 ms. Over ssh it ran `qnx/image-rt/at-live.sh update 200 2 1`:

- One client, `restart-probe`, sent 200 increments of its own counter through `tabrm`, each followed by a `TPM2_GetRandom` of 9 bytes.
- With 2 s between updates, the script wrote `/system/at/v2/tpm-tis` to `/dev/shmem/at/tpm-tis.path`, or emptied it so that `tpm-sup` uses its default `/proc/boot/tpm-tis`, and sent the running driver SIGTERM. The two builds are the one in the IFS (`/proc/boot/tpm-tis`, `version=1`), which sleeps on the TPM's interrupt, and `/system/at/v2/tpm-tis` (`version=2`), built from the same source with `-DTPM_TIS_POLL`, which polls the status register instead. Each prints its version, and `irq=144` or `polling`, when it starts, and its version when it stops.

| | |
|---|---|
| Updates | 28 in 64 s (one every 2.2 s), 14 to each build |
| `TPM2_NV_Increment` | 200 sent, 200 worked, 0 errors; the counter went from 1 to 201 |
| `TPM2_GetRandom` | 200 sent, 200 worked, each 9 bytes |
| `tabrm` | process ID 28676 before and after |
| Driver stops | 28, each `1 sent back; SIGTERM came while the TPM ran the last one` |
| `libtcti_tis.so.1` in `tabrm` | 28 times `driver had restarted before this command; resent`, never `error to the caller` |

Each SIGTERM arrived while the TPM was running a command; the driver records whether the signal came during one. The driver finished that command in `write()`, took `/dev/tpm0` out of the namespace, returned the response on the following `read()`, and answered the next `write()` with `EBADF` before touching the TPM. The TCTI module then closed its connection, which let the old driver exit and `tpm-sup` start the other build, reopened `/dev/tpm0` and sent the command to the new driver.

- `runs.json`: the lines `at-live.sh` printed, with the seconds since the case started, and under `console` the guest console's `tpm-tis`, `tpm-sup` and `tcti-tis` lines during the case; `summary` has the counts above.
- `slow.jsonl`: `slow_tpm.py`'s log, with `plan` lines around the case and one line for each of the 201 held increments (the one that set up the counter, then the 200 of the client; `answer_ms` 300 to 310).
- `summary.txt`: the counts.
- `console-tpm.txt`: the console's `tpm-tis`, `tpm-sup` and `tcti-tis` lines for the whole boot.
