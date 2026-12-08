# The resend rule against a module that always resends (2026-12-08)

`host/run-slow-tpm.py --count 50 --cases after,naive` booted the QNX 8.0 aarch64 live image once on QEMU `virt` with `swtpm` 0.10.2, the TPM answering at once, and ran over ssh:

- `at-live.sh after 50`: 50 `TPM2_NV_Increment` commands through `tabrm`, the driver dying right after `tpmGo` at every 5th command it takes (`tpm-tis -K 5`), as in the third row of the fault table in the top-level `README.md`.
- `at-live.sh naive 50`: `tabrm` stopped and started again on `/system/at/naive/tabrm.cfg`, which loads a test build of `libtcti_tis.so.1` that resends a command after any lost connection (`qnx/Makefile`, `naive/`, `-DTCTI_TIS_RESEND_ALWAYS`); then the same 50 increments with the same `-K 5` fault; then `tabrm` back on its own configuration.

| TCTI module in `tabrm` | Sent | Success to the caller | Error to the caller | Driver deaths right after `tpmGo` | TPM counter |
|---|---|---|---|---|---|
| `libtcti_tis.so.1` | 50 | 40 | 10 | 10 | 1 → 51 (+50) |
| the resend-always test build | 50 | 50 | 0 | 12 | 51 → 113 (+62) |

With the resend-always build every caller was told its increment had succeeded, and the TPM ran 12 of them twice: each driver death came after the TPM had started the increment, and the module sent it again to the next driver. Each driver process counts its commands from zero, so a resent increment became the next driver's first command and moved the following deaths earlier: 12 in the second case. In the console lines, our module prints `driver died during this command; error to the caller` 10 times in the first case, and the test build prints `test build resends after any lost connection; resent` 12 times in the second. The driver was started 12 times in the first case and 14 in the second; two starts per case set and cleared the fault switch, and the command after each of those two was resent on `EBADF` (`driver had restarted before this command; resent`), as the rule allows.

- `runs.json`: each case's lines as `at-live.sh` printed them, with the seconds since the case started, and under `console` the guest console's `tpm-tis`, `tpm-sup` and `tcti-tis` lines during the case. `tabrm` writes to the serial console (`/dev/ser1`) both when the boot script starts it and when `at-live.sh naive` restarts it.
- `summary.txt`: the counts.
- `console-tpm.txt`: those console lines for the whole boot.
