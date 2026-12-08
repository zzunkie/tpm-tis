# Live page runs (2026-12-02)

`host/live.py ~/qnx/vm/aarch64-live --record runs.json` against the aarch64 live image (`LIVE_SSH_KEY=... tools/build-rt-image.sh`), QNX 8.0 on QEMU `virt` with `swtpm`, one fresh boot; then the three cases from the page, in this order.

- `runs.json`: the state when the page opened (`tabrm` 28676, driver 24581, counter 1) and each run's lines as `qnx/image-rt/at-live.sh` printed them.
- `python3 host/live.py --page runs.json -o live.html` replays them in the same page (`submission/img/live.png` and `docs/live.png` are that page).

| Run | Sent | ok | Error | TPM counter |
|---|---|---|---|---|
| driver killed before #5 and #10 | 10 | 10 | 0 | 1 → 11 (+10) |
| driver dies after taking #5 and #10, before the TPM sees them (`tpm-tis -k 5`) | 10 | 8 | 2 | 11 → 19 (+8) |
| driver dies right after handing #5 and #10 to the TPM (`tpm-tis -K 5`) | 10 | 8 | 2 | 19 → 29 (+10) |

`at-live.sh` read `tabrm`'s process ID before and after every run (the `tabrm` lines): 28676 each time, while the driver was replaced ten times.
