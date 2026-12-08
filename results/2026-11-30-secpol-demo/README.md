# System security policy enforced, four boots of one device (2026-11-30 15:37 KST run)

x86_64 QNX 8.0 image built with `SECPOL=secure` (policy `code/qnx/image/at-policy.txt`,
made from `learning-boot-serial.log` by `code/tools/policy-from-learning.sh`), booted
four times under QEMU/OVMF with one swtpm state: `SSH_KEY=... host/demo.sh`.

- `demo-output.txt`: what the demo prints (host verifier verdicts, key guest lines, ssh check).
- `<n>/serial.log`: full guest console of boot n; `verdict.json`, `golden.json`, `ak.json`: verifier files.
- Boots 1-3 also run the driver restart tests (`AT-RESTART` lines), the three fault points
  counted by a TPM counter (`AT-ONCE` lines, `qnx/image/tpm-once-check.sh`) and the policy
  checks (`AT-SECPOL` lines).
- `learning-boot-serial.log`: the `SECPOL=open` boot whose `secpolgenerate` record became the policy.
- `aarch64-demo-serial.log`: the aarch64 image (`tools/build-rt-image.sh`) on QEMU `virt`:
  `rt-demo.sh` kills the driver twice under a TPM client, then runs the same three fault points.
  The control loop's lines show its cycle count only.
