# 30 driver kills on aarch64 (2026-12-01)

`qnx/image-rt/rt-check.sh` on the aarch64 image (`tools/build-rt-image.sh`), with the driver on the TPM's interrupt (`-i 144` in `qnx/image-rt/tpm-tis.conf`) under `tpm-sup`, killed the driver 30 times and after each kill sent commands through `tabrm` until one worked.

`probe.txt` holds the probe's lines of that run's output, with the probe's counts: 30 kills, 30 recoveries (33 commands tried after the kills), `tabrm` still running, and a `tpm2_getrandom` before and after.
