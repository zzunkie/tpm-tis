# The driver-death cases against a slow TPM (2026-12-08)

`host/run-slow-tpm.py` booted the QNX 8.0 aarch64 live image (`LIVE_SSH_KEY=... tools/build-rt-image.sh`) once on QEMU `virt`, with `host/slow_tpm.py` between QEMU and `swtpm` 0.10.2. QEMU's TIS device stays in its Execution state while `slow_tpm.py` holds a command. The runner then ran `qnx/image-rt/at-live.sh` over ssh, 50 `TPM2_NV_Increment` commands per case, with the driver dying at every 5th as on the live page:

- `finish`: every increment takes 1.5 s. `slow_tpm.py` passes the command to `swtpm` at once and holds the response for 1.5 s, even if a cancel arrives first.
- `drop`: every increment takes 1.5 s. `slow_tpm.py` passes the command to `swtpm` only once the 1.5 s have passed; if a cancel arrives first, it answers `TPM_RC_CANCELED` and the command never runs.

| Mode | Where the driver dies | Sent | Worked | Error to the caller | TPM counter | Cancels while the increment was running |
|---|---|---|---|---|---|---|
| `finish` | between two commands | 50 | 50 | 0 | 1 → 51 (+50) | 0 |
| `finish` | after taking the command, before the TPM sees it (`-k 5`) | 50 | 40 | 10 | 51 → 91 (+40) | 0 |
| `finish` | right after `tpmGo` (`-K 5`) | 50 | 40 | 10 | 91 → 141 (+50) | 10, 16 to 236 ms into the 1.5 s |
| `drop` | between two commands | 50 | 50 | 0 | 141 → 191 (+50) | 0 |
| `drop` | after taking the command, before the TPM sees it | 50 | 40 | 10 | 191 → 231 (+40) | 0 |
| `drop` | right after `tpmGo` | 50 | 40 | 10 | 231 → 271 (+40) | 10, 16 to 241 ms into the 1.5 s, all 10 dropped |

A cancel is QEMU's `CMD_CANCEL_TPM_CMD` to the TPM, which QEMU sends when a driver writes commandReady while its TIS device is in the Execution state. The dead driver could not write it, so each cancel came from a restarted driver while the increment the dead one had started was still pending (after the 10th death of a case, from the driver started when the script cleared the fault switch). In the `finish` row right after `tpmGo`, the TPM ran all 10 increments whose callers got an error; in the matching `drop` row it ran none of them. No increment ran twice in either mode, and `tabrm` kept process ID 28677 through the 60 deaths of the six cases and the 8 restarts that set and cleared the fault switches.

Stall: the driver's command timeout was 3 s (`tpm-tis -t 3000`), and the TPM ran the 3rd of 8 increments at once but answered only after 10 s.

| Seconds after the case started | Line |
|---|---|
| 0.27, 0.28 | `increment 1: ok`, `increment 2: ok` |
| 5.29 | `increment 3: error`: the driver waited 3 s for dataAvail, then wrote commandReady and waited 2 s for it |
| 9.29 | `increment 4: error`: the TPM was still busy; the driver waited 2 s for commandReady before sending the command, and 2 s more after writing it again |
| 10.28 to 10.29 | `increment 5: ok` through `increment 8: ok`, once the TPM had answered |

The counter rose by 7 (271 → 278): six increments that worked and the held one, which the TPM ran once and nobody sent again. The driver kept process ID 11223064 and `tabrm` 28677.

- `runs.json`: each case's command, plan and lines as `at-live.sh` printed them, with the seconds since the case started; `summary` has the counts above.
- `slow.jsonl`: `slow_tpm.py`'s log, one line per held command (`n`, command code `cc`, `hold_ms`, `mode`, `ran`, `cancel_ms` from the command's arrival to the cancel, `answer_ms`, response code `rc`), with `plan` lines before and after each case.
- `summary.txt`: the counts per case.
