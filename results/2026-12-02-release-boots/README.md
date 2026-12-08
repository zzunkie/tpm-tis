# Six boots with the signed release policy (2026-12-02)

The x86_64 QNX 8.0 image as in `../2026-12-01-six-boots/` (security policy enforced), built again with the release key: `tools/build-image.sh` (release 2) and `tools/make-demo-images.sh`, then `SSH_KEY=... host/demo.sh` under QEMU/OVMF with one swtpm state.

The device credential is sealed once, to the release key (`TPM2_PolicyAuthorize`), when the verifier first reports TRUSTED. Each system image carries its release's policy, signed with that key: the release's PCR 4 and 9 values and the QTD rollback floor at most the release's version (`TPM2_PolicyNV`).

| Boot | Image | What the run shows |
|---|---|---|
| 1 | release 2 as built | nothing sealed yet; verifier TRUSTED; the credential is sealed to the release key; root over ssh refused the TPM |
| 2 | release 2 | TRUSTED; release 2's signed policy releases the credential |
| 3 | one line added to the IFS startup script | NOT TRUSTED, the changed file named; release 2's policy does not match the booted PCRs, so the TPM refuses the credential |
| 4 | system image QTD version 1 (release 1), same keys | QTD refuses to mount it (floor 2) |
| 5 | release 3: a new IFS and system image version 3 | mounts; the driver dies right after starting the floor increment in the TPM; the counter reads 3; release 3's signed policy releases the credential, which was not sealed again |
| 6 | release 3 again | floor 3 read from the TPM; mounts; the credential is released |

- `demo-output.txt`: what the demo prints (host verifier verdicts, key guest lines, ssh check).
- `<n>/serial.log`: full guest console of boot n; `verdict.json`, `golden.json`, `ak.json`: verifier files (boots 1-3).
- `release-policies/`: the three signed release policies the images carry (`at-release-1`, `-2`, `-3`) and the release key's public part (`at-release.pub`, a TPM2B_PUBLIC). The private key is not here.
- Boots 1-3 also run the driver restart tests (`AT-RESTART`), the three fault points counted by a TPM counter (`AT-ONCE`) and the policy checks (`AT-SECPOL`). Under load, 20 kills per boot: 359, 391 and 475 commands worked, none failed, and 5 of 5 worked after each run. Fault points, 50 commands per case per boot: killed between commands 50 sent, 50 ok, counter +50; after taking a command 50 sent, 40 ok, 10 error, +40; right after `tpmGo` 50 sent, 40 ok, 10 error, +50.
- `test-attestd.txt`: `tools/test-attestd.sh` against swtpm on 2026-12-02, with the release-policy cases.
- `aarch64-demo-serial.log`: the aarch64 run from `../2026-12-01-six-boots/` (that image was not rebuilt), kept here so `tools/make-replay.py` finds everything in one folder.
- The release-policy cases a boot sequence does not reach (an older release below the floor, an edited policy file, a changed signature, another key) are in `test-attestd.txt`.
