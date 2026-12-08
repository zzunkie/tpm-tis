# Six boots of one device with the system security policy enforced (2026-12-01)

x86_64 QNX 8.0 image built with `SECPOL=secure` (policy `code/qnx/image/at-policy.txt`,
made from `learning-boot-serial.log` by `code/tools/policy-from-learning.sh`) and the
variants from `tools/make-demo-images.sh`, booted six times under QEMU/OVMF with one
swtpm state: `SSH_KEY=... host/demo.sh`.

| Boot | Image | What the run shows |
|---|---|---|
| 1 | as built | verifier TRUSTED; credential sealed to PCRs 4 and 9; root over ssh refused the TPM |
| 2 | as built | TRUSTED; the TPM releases the credential |
| 3 | one line added to the IFS startup script | NOT TRUSTED, the changed file named; the TPM refuses the credential |
| 4 | system image QTD version 1, same key | QTD refuses to mount it (floor 2) |
| 5 | system image QTD version 3 (update) | mounts; the driver dies right after starting the floor increment in the TPM; the counter reads 3 |
| 6 | version 3 again | floor 3 read from the TPM; mounts |

- `demo-output.txt`: what the demo prints (host verifier verdicts, key guest lines, ssh check).
- `<n>/serial.log`: full guest console of boot n; `verdict.json`, `golden.json`, `ak.json`: verifier files.
- The driver waits on the TPM's interrupt (`tpm-tis.conf`: ISA interrupt 5 on x86_64,
  GIC 144 on aarch64); `AT-IRQ` lines are `pidin irqs` for the driver's process.
- Boots 1-3 also run the driver restart tests (`AT-RESTART` lines), the three fault points
  counted by a TPM counter (`AT-ONCE` lines, `qnx/image/tpm-once-check.sh`) and the policy
  checks (`AT-SECPOL` lines).
- `learning-boot-serial.log`: the `SECPOL=open` boot (2026-12-01) whose `secpolgenerate`
  record became the policy.
- `aarch64-demo-serial.log`: the aarch64 image (`tools/build-rt-image.sh`) on QEMU `virt`:
  `rt-demo.sh` kills the driver twice under a TPM client, then runs the same three fault points.
