# Four clients at once (2026-12-02)

We ran `at-live.sh clients` over ssh on one fresh boot of the aarch64 live image (`LIVE_SSH_KEY=... tools/build-rt-image.sh`), which `host/live.py` started: QNX 8.0 on QEMU `virt` with `swtpm`.

Four `restart-probe` clients run at once through `tabrm`, each with its own NV counter (0x01800201 to 0x01800204). Each sends 50 `TPM2_NV_Increment` commands and, after every one, even one that returned an error, a `TPM2_GetRandom` of 9, 10, 11 or 12 bytes, a size no other client asks for: a response that reached the wrong client would come back with the wrong size. `tabrm` serves the four clients in turn. The driver dies at every 5th increment it takes (`-c 0x134` counts only `TPM2_NV_Increment`), first right after starting it in the TPM (`tpm-tis -K 5 -c 0x134`), then after taking it, before the TPM sees it (`-k 5 -c 0x134`).

| Where the driver dies | Increments sent | Worked | Error to the caller | Each client's counter | GetRandom responses of the right size |
|---|---|---|---|---|---|
| right after starting the increment in the TPM | 4 × 50 | 160 | 40 | +50 (40 worked, 10 ran but returned an error) | 200 of 200 |
| after taking the increment, before the TPM sees it | 4 × 50 | 160 | 40 | +40 | 200 of 200 |

`tabrm` kept process ID 28676 through the 80 driver deaths.

- `at-live-clients.txt`: what `at-live.sh clients` printed. `order` lists the client of each of the first 24 increments to complete: `tabrm` served the four clients in turn.
- `clients-after.log`, `clients-before.log`: the clients' lines for each case, one per increment as it completed, and each client's summary.
