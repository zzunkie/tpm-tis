# tpm-tis: a restartable TPM 2.0 driver for the TPM stack in QNX SDP 8.0

`tpm-tis` drives a TPM 2.0 through its standard FIFO (TIS) interface and plugs into the TPM stack of QNX SDP 8.0. The SDP's TPM access broker, `tabrm`, loads our TCTI module `libtcti_tis.so.1` through the `tcti_module_name` option in `tabrm.cfg` and runs on it unmodified, with the SDP's TSS libraries and `tpm2-tools` above it.

The driver is a QNX resource manager at `/dev/tpm0`, a user-space process that can die in the middle of a command and be restarted while the system runs; an update can also replace it with a new build. Our supervisor `tpm-sup` starts it again when it dies or stops for an update, the TCTI module reconnects, and `tabrm` and its clients keep running with the same process IDs. A command that was inside the driver when it died returns an error to its caller and is not sent to the TPM a second time, because the TPM may already have run it. Many TPM commands change state that a second copy would change again. The QTD rollback floor below is a TPM counter raised with `TPM2_NV_Increment`; a resent increment would leave it one step too high, and the device would refuse the system image it had just installed. A resent `TPM2_PCR_Extend` or policy command does similar harm: the PCR keeps a value no verifier expects until the next reboot, and the policy session ends with a digest no policy matches.

![tpm-tis stack](docs/stack.png)

Built on that stack:

- QNX Trusted Disk (QTD) refuses system images older than the rollback floor given to `mount -t qtd -o rollback=`. A boot script in the IFS reads that floor from a TPM NV counter, which only counts up, and raises it to the image's version after a successful mount.
- A system-wide security policy, generated with `secpolgenerate`, is loaded by the IFS startup script before the TPM stack starts. The driver's type is the only one that may map the TPM registers. Only `tabrm`'s type may connect to the driver, and only the attestation agent's type may connect to `tabrm`. Root logged in over ssh can open neither `/dev/tpmrm0` nor `/dev/tpm0`.
- A UEFI loader measures each file inside the IFS into PCR 9, including the security policy, the QTD key and the release key. A verifier off the device checks a TPM quote against values it computes from the build output.
- The device credential is sealed once, to the release key (`TPM2_PolicyAuthorize`). Each release's system image carries a policy signed with that key (`verifier/release.py`, `tools/sign-release.sh`): the PCR 4 and 9 values of its loader and IFS, and the QTD rollback floor at most its version (`TPM2_PolicyNV` on the counter QTD's mount reads). The TPM checks the signature and the policy before it releases the credential, so an update needs no re-sealing, and a release the floor has passed no longer gets the credential.

The same driver and TCTI source runs on x86_64 (PC TIS window at `0xfed40000`, ISA interrupt 5) and aarch64 (QEMU `virt` platform bus at `0x0c000000`, GIC interrupt 144). Every QNX run below was built with QNX SDP 8.0 and run on QNX 8.0 under QEMU with `swtpm` 0.10.2 as the TPM, whose libtpms 0.10.2 embeds the reference C implementation from the TCG TPM 2.0 Library specification (revision 1.83). QEMU's TIS device in front of it implements the FIFO register interface that the TCG PC Client Platform TPM Profile (PTP) specification defines for TPM 2.0, and the driver uses only those registers.

Without QNX, `docs/replay.html` replays the recorded runs in a browser, and the register model runs its 12 cases (a healthy TPM, six register faults, five slow cases) in under a second: `cc -o tis_faults host/tis_faults.c src/tis.c && ./tis_faults`.

## Results

`docs/replay.html` opens on the three moments in the fault table below: pick one, and it draws the command's path through `tabrm`, `libtcti_tis.so.1` and the driver, with every recorded run of that case. Below that it steps through the six boots in a browser, with the device console, the verifier and the TPM's state after each boot; `tools/make-replay.py` builds it from the logs. Logs and verdicts are in `results/`: the six boots are `results/2026-12-02-release-boots/`, and the 30 kills on aarch64 are in `results/2026-12-01-rt-check/`.

QNX's TPM stack on our driver (x86_64, security policy enforced):

| Check | Result |
|---|---|
| `tabrm` loads our module | `tabrm: loading tcti module /proc/boot/libtcti_tis.so.1` |
| QNX's `tpm2_getrandom`, `tpm2_pcrread`, `tpm2_createek`, `tpm2_createak`, `tpm2_quote` through `tabrm` | all work |

The driver dies at three points, at every 5th command, while `restart-probe -i` sends `TPM2_NV_Increment` commands for a test counter through `tabrm`; the TPM's counter shows how many of them the TPM ran (`qnx/image/tpm-once-check.sh`; x86_64, policy enforced, boots 1-3 of the demo below, 50 commands per case per boot):

| Where the driver dies | Sent | Worked | Error to the caller | TPM counter |
|---|---|---|---|---|
| between two commands (killed with SIGKILL) | 150 | 150 | 0 | +150 |
| after taking a command, before the TPM sees it (`tpm-tis -k 5`) | 150 | 120 | 30 | +120 |
| right after telling the TPM to run it (`tpm-tis -K 5`) | 150 | 120 | 30 | +150 |

The aarch64 build gives the same counts on one boot (`aarch64-demo-serial.log`: +50, +40, +50 of 50 each). A test build of the module that resends after any lost connection (`qnx/Makefile`, `naive/`) shows what the rule prevents: with `tabrm` on it, all 50 increments in the third case on aarch64 returned success to the caller, while the counter rose by 62 because the TPM ran 12 of them twice (`results/2026-12-08-baseline/`, against +50 with our module in the same boot).

Four clients ran at once through `tabrm` (`at-live.sh clients` in the aarch64 live image below, `results/2026-12-02-clients/`): each sent 50 increments to its own counter and followed every attempt with a `TPM2_GetRandom` of a size no other client asked for (9 to 12 bytes). `tabrm` served them in turn. With the driver dying at every 5th increment it took, as in the second and third rows (40 deaths per case), each client's counter rose by 50 when the driver died right after starting the increment and by 40 when it died before the TPM saw it, and across both cases all 400 random responses came back to the client that asked, at the size it asked for.

`swtpm` answers at once, so to make a restarted driver meet a command that is still running, `host/slow_tpm.py` relays the TPM control and data channels between QEMU and `swtpm`, changing neither, and makes each `TPM2_NV_Increment` take 1.5 s, longer than a driver restart, during which QEMU's TIS device stays in its Execution state. A driver that writes commandReady then makes QEMU send a cancel, and `slow_tpm.py` has two modes for it: in `finish`, `swtpm` runs the increment at once and `slow_tpm.py` holds the response for 1.5 s; in `drop`, `slow_tpm.py` holds the increment for 1.5 s before forwarding it and, if the cancel comes first, discards it before `swtpm` sees it and returns `TPM_RC_CANCELED` to QEMU. `host/run-slow-tpm.py` ran the three death cases of the live image in both modes, 50 increments each (`results/2026-12-08-slow-tpm/`):

| `slow_tpm.py` mode (1.5 s per increment) | Where the driver dies | Sent | Worked | Error to the caller | TPM counter |
|---|---|---|---|---|---|
| `finish` | between two commands | 50 | 50 | 0 | +50 |
| `finish` | after taking a command, before the TPM sees it | 50 | 40 | 10 | +40 |
| `finish` | right after `tpmGo` | 50 | 40 | 10 | +50 |
| `drop` | between two commands | 50 | 50 | 0 | +50 |
| `drop` | after taking a command, before the TPM sees it | 50 | 40 | 10 | +40 |
| `drop` | right after `tpmGo` | 50 | 40 | 10 | +40 |

In all 20 deaths right after `tpmGo` (10 per mode), a restarted driver wrote commandReady 16 to 241 ms into the 1.5 s; QEMU forwards that write to the TPM as a cancel (`CMD_CANCEL_TPM_CMD`), which `slow_tpm.py` logs. In `finish` mode the TPM ran all 10 increments whose callers got an error; in `drop` mode it ran none of them. No increment ran twice in either mode, and `tabrm` kept process ID 28677 through the 60 deaths of the six cases and the 8 restarts that set and cleared the fault switches.

In a separate run of 8 increments with the driver's command timeout at 3 s (`tpm-tis -t 3000`), the TPM ran the 3rd at once but answered only after 10 s. That caller got an error after 5 s (3 s waiting for dataAvail, then 2 s for commandReady), and the 4th failed 4 s later while the TPM was still busy. Increments 5 to 8 worked as soon as the TPM answered, and the counter rose by 7: the six that worked and the held 3rd, which nobody sent again. The driver and `tabrm` kept their process IDs through this run.

![the driver-death cases against a slow TPM](docs/slow.png)

The same restart path updates the driver while `tabrm` and its clients run (see "How the restart works"). On the aarch64 image, with each increment taking 300 ms, one client sent 200 increments and 200 `TPM2_GetRandom` commands through `tabrm` while the driver was replaced 28 times in 64 s, alternating between the build in the IFS, which sleeps on the TPM's interrupt, and a second build that polls the status register instead (`version=2`). Every SIGTERM arrived while the TPM was running a command: each driver finished it, sent the next command back unrun, and `libtcti_tis.so.1` resent that command to the next build (`tpm-tis: version=2 stopped after 14 commands, 1 sent back; SIGTERM came while the TPM ran the last one`). All 400 commands worked, the counter rose by exactly 200, and `tabrm` kept its process ID (`results/2026-12-08-update/`).

![the driver updated 28 times while a client runs](docs/update.png)

`host/live.py` runs the same three cases against a running guest from a browser page. It boots the aarch64 image built for it with QEMU and `swtpm` (or uses a guest already running) and serves a page on 127.0.0.1. Each button runs `qnx/image-rt/at-live.sh` in the guest over ssh: kill the driver, or send 10 increments while the driver dies at one of the three points at the 5th and the 10th. The page shows the process IDs of `tabrm` and of each driver `tpm-sup` starts, the TPM counter before and after the run, and each command in order with the driver that served it. When the 5th and the 10th return an error, the other eight increments succeed, so the counter's rise (+8 or +10) shows whether the TPM ran those two. `--record` saves each run's lines, and `--page` turns them into a page that replays them (`results/2026-12-02-live/`, the image below).

![the live page after the three cases](docs/live.png)

![driver killed under load](docs/restart.png)

Other restart checks on the same boots:

| Test | Result |
|---|---|
| a kill between each pair of commands, 20 per boot | the next command worked 60 of 60 times |
| kills at random moments while a client sends commands nonstop, 20 per boot | 1,225 commands, all worked; 5 of 5 worked right after each run |
| `tabrm` | same process ID through each boot |
| the stack answers again after a kill (aarch64 under QEMU, 30 kills, `restart-probe`) | 30 of 30 recovered |

QTD rollback floor in a TPM NV counter (the counter can only go up; boots of the demo below):

| Boot | Floor read from the TPM | Result |
|---|---|---|
| 1, system image version 2 | none | mounted, floor raised to 2 |
| 4, version 1, signed with the same key | 2 | mount refused |
| 5, release 3 (an update: new IFS, system image version 3) | 2 | mounted; while the floor is raised to 3, the driver dies right after starting the increment in the TPM (`tpm-tis -K 1 -c 0x134`). The boot script gets an error, reads the counter again and finds 3. Release 3's signed policy then releases the credential sealed at boot 1 |
| 6, release 3 again | 3 | mounted; the credential is released |

![the update with the driver dying in the middle](docs/qtd.png)

Security policy, loaded by the IFS startup script before the TPM stack starts (`qnx/image/at-policy.txt`):

| Who | Result |
|---|---|
| `tpm_t` (driver) | the only type that may map the TIS registers; its interrupt right covers interrupt 5 only |
| `attestd_t` (attestation agent) | TPM commands through `tabrm` work; opening `/dev/tpm0` directly: `Operation not permitted` |
| `rogue_t` (stands in for a compromised app) | cannot connect to `tabrm` |
| root over ssh (PAM sets `user_root_t`) | `/dev/tpmrm0` and `/dev/tpm0`: `Operation not permitted`; ordinary commands work |
| driver supervisor (`tpmsup_t`) | may start the driver as `tpm_t`; it cannot connect to the driver or to `tabrm` |

The device credential, sealed once to the release key (boots 1-3 of the demo; one device, one TPM):

| Boot | Device | Verifier |
|---|---|---|
| 1, image as built (release 2) | nothing sealed yet: safe mode; after the verifier reports TRUSTED, the credential is sealed to the release key | TRUSTED: quote signed by the enrolled key with our nonce, event log reproduces PCR 0-7 and 9, 87 IFS files match the build |
| 2, same image | release 2's signed policy matches: the TPM releases the credential | TRUSTED |
| 3, one line added to the IFS startup script | release 2's signed policy does not match the booted PCRs: the TPM refuses the credential, safe mode | NOT TRUSTED: `changed: /proc/boot/startup-script (ifs-relinked.build:25)` |

## Where QNX is used

| File | QNX 8.0 feature | Look for |
|---|---|---|
| `qnx/tpm-tis/main.c` | resource manager (`resmgr_attach`, `iofunc_*`, `dispatch_*`; `resmgr_detach` with `_RESMGR_DETACH_PATHNAME` for an update), `mmap_device_memory`, `InterruptAttachThread` and `InterruptWait`, `procmgr_ability` | `tpm-tis: did_vid=... irq=5` boot line, `AT-IRQ` lines (`pidin irqs`), `/dev/tpm0`, `tpm-tis: version=2 stopped after 14 commands, 1 sent back` |
| `qnx/tcti-tis/tcti_tis.c`, `qnx/image/tabrm.cfg` | QNX TCG stack: `tabrm` loads the module (`tcti_module_name`) | `tabrm: loading tcti module /proc/boot/libtcti_tis.so.1` |
| `qnx/tpm-sup/main.c`, `qnx/image/at-tpm-start.sh`, `ifs_files.custom`, `ifs_start.custom` | IFS boot customization: the TPM stack starts from the IFS, under its secpol types, before `/system` mounts; `tpm-sup` starts the driver with `posix_spawn` and `secpol_posix_spawnattr_settypeid` | `AT-QTD rollback floor from TPM` |
| `tools/qnx-qtd-version.sh` | QTD (`mkqfs qtd -R`, `mount -t qtd -o rollback=`) | `AT-QTD mounted system image: version: 2 (0x2)` |
| `qnx/image/at-policy.txt`, `tools/policy-from-learning.sh` | security policy (`mkqnximage --secpol`, `secpolgenerate`, `on -T`, PAM `pam_secpol`) | `AT-SECPOL system policy in force since the IFS started` |
| `efi/qnx_loader.c`, `verifier/ifs.py` | QNX IFS format, UEFI boot of the IFS | `PASS 87 IFS files measured at boot match the build` |
| `demo/restart_probe.c` | QNX's `libtss2-tctildr` through `tabrm`, `/proc` | `TPM counter 1 -> 51 (+50)` |
| `agent/attestd.c`, `qnx/image/at-check.sh` | QNX's tpm2-tss build (`-ltss2-esys`), `mmap_device_memory` for the event log; the release policy's `TPM2_PolicyNV` on the QTD floor counter | `attestd: serving evidence on port 7300`, `AT-CRED released by release 3's signed policy (PCR4,9, floor <= 3)` |

## How the restart works

- `tpm-tis` runs one command inside each `write()` and hands back the response on `read()`. Its single thread attaches the TPM's interrupt with `InterruptAttachThread` (the number comes from `tpm-tis.conf`) and sleeps in `InterruptWait` while the TPM runs a command. The kernel masks the interrupt each time it fires, and the next wait unmasks it after the driver has cleared the TPM's interrupt status. Each wait is bounded with `TimerTimeout`, so a lost interrupt delays a command by at most 100 ms and never stalls the driver. Without `-i` the driver polls the status register instead.
- A new driver process starts clean: it requests locality 0, clears any interrupt status the dead driver left, enables the TPM's dataAvail, stsValid, localityChange and commandReady interrupts when started with `-i`, and writes commandReady before each command, which discards anything a killed driver left in the FIFO. After mapping the registers and attaching the interrupt it gives up the rights to do either again (`procmgr_ability`). Its supervisor `tpm-sup` (`qnx/tpm-sup/main.c`, type `tpmsup_t`) waits for it with `waitpid` and starts it again under `tpm_t` at once when a signal ends it or it exits with status 0 after an update, if it ran for at least 10 ms; a driver that exits with an error, or ends within 10 ms of starting, is restarted after a back-off of 100 ms doubling to 2 s.
- `libtcti_tis.so.1` keeps a file descriptor on `/dev/tpm0`. When a call fails because the driver is gone, it tells two cases apart. `EBADF` on the `write()` means the connection belonged to a driver that had already died before this command, so the TPM never saw it: the module reopens `/dev/tpm0` and sends the command again. Any other lost connection (`ESRCH` on the `write()`, or a lost connection on the `read()`) means the driver died while the call was in flight, so the TPM may already have run the command: the module reopens for the next call and returns an error for this one.
- `tabrm` sees a failed transmit for that one command and keeps running.
- An update reuses the `EBADF` case: it installs a new build, writes its path to `/dev/shmem/at/tpm-tis.path` and sends the driver SIGTERM. The driver finishes any command it is running, takes `/dev/tpm0` out of the namespace (`resmgr_detach` with `_RESMGR_DETACH_PATHNAME`, which leaves open connections working, so a response not yet read can still be read) and answers the next command with `EBADF` before it touches the TPM. On that `EBADF` the TCTI module closes its connection, which lets the old driver exit, retries the open until `tpm-sup` has started the build named in `tpm-tis.path`, and sends the command to it. If no command comes within 1 s of the detach and no response is waiting, the old driver exits on its own.
- The register-level core (`src/tis.c`) was tested before any QNX boot against QEMU's TIS device model through qtest, polling and on the TPM's interrupt (ISA interrupt 5, intercepted at QEMU's IOAPIC; `host/run-qtest.sh`). A standalone register model (`host/tis_faults.c`) runs 12 cases: a healthy TPM; six register faults, each of which must end in the right error within its timeout; and five slow cases just inside the PTP timeouts and a 2 s command timeout, in which the command must work: a locality after 700 ms, commandReady after 1.9 s, stsValid 190 ms after each FIFO access, one byte per burst 25 ms apart, and a 1.9 s command. By default the driver waits up to 750 ms for a locality, 2 s for commandReady, 750 ms for stsValid and burstCount, and 120 s for a command (`-t`).

## Build and run

Requirements: QNX SDP 8.0 with a QNX Everywhere license and the package `com.qnx.qnx800.target.security.tcg` (tabrm, TSS libraries, tpm2-tools); for aarch64 also `com.qnx.qnx800.target.qemuvirt` and `com.qnx.qnx800.target.driver.virtio`. QEMU 9 or newer, swtpm, Python 3 with `cryptography`, Docker.

All of the x86_64 steps below, from a checkout to the six boots, in one command (it builds the two containers when they are missing; with a key, boot 1 also runs the ssh check):

```sh
tools/demo-all.sh ~/qnx/demo [~/.ssh/id_ed25519.pub]
```

Step by step: the image scripts run the SDP host tools in an x86_64 Linux container with the SDP in the Docker volume `qnx800-sdp`; the UEFI loader and the host-side TSS tools build in a second container:

```sh
docker build --platform linux/amd64 -t qnx-at-host -f tools/Dockerfile.qnxhost tools
docker build -t qnx-at-tpmtools -f tools/Dockerfile.tpmtools tools
python3 -m venv .venv && .venv/bin/pip install cryptography   # verifier
```

x86_64 image with the system policy, then boot it and attest it:

```sh
source ~/qnx800/qnxsdp-env.sh
make -C qnx                          # tpm-tis, tpm-sup, libtcti_tis.so.1, attestd, ctrl-loop, restart-probe
make -C efi qnx-loader.efi           # clang + lld (tools/Dockerfile.tpmtools)
tools/build-image.sh ~/qnx/vm/x86_64-at 2       # mkqnximage --secpol=secure, QTD version 2, loader, release 2's signed policy
LOADER=~/qnx/vm/x86_64-at/local/at/qnx-loader.efi PROVISION=1 \
  host/attest-qnx.sh ~/qnx/vm/x86_64-at out/    # golden values, boot, attest, verdict
```

The six boots in the tables above, plus the ssh check when the image was built with `SSH_IDENT=<public key>`:

```sh
tools/make-demo-images.sh ~/qnx/vm/x86_64-at    # <img>-tamper, <img>-v1 and <img>-v3 (a new IFS), each with its release's policy
SSH_KEY=<private key> host/demo.sh ~/qnx/vm/x86_64-at out-demo/
```

Regenerating the security policy after a change to the image: build with `SECPOL=open`, boot once with `host/attest-qnx.sh` (`WAIT_AFTER_HOOK=1 MARKER="AT-POLICY done"`), then `tools/policy-from-learning.sh <serial.log> > qnx/image/at-policy.txt` and build again with the default `SECPOL=secure`.

aarch64 (QEMU `virt`; `ACCEL=kvm` on an ARM Linux host, `ACCEL=tcg` anywhere):

```sh
make -C qnx ARCH=aarch64le
tools/build-rt-image.sh ~/qnx/vm/aarch64-rt
ACCEL=kvm host/run-qnx-arm.sh ~/qnx/vm/aarch64-rt out-rt/   # prints AT-RT lines
```

The live page uses its own aarch64 image, built with `LIVE_SSH_KEY`: root logs in over ssh with that key and runs `at-live.sh`, which kills the driver and sends TPM commands (`at-live.sh clients` runs the four clients). Its boot starts the TPM stack and runs no tests:

```sh
LIVE_SSH_KEY=~/.ssh/id_ed25519.pub tools/build-rt-image.sh ~/qnx/vm/aarch64-live
ACCEL=kvm python3 host/live.py ~/qnx/vm/aarch64-live --key ~/.ssh/id_ed25519   # then open http://127.0.0.1:8765/
```

The same image runs the cases against a slow TPM (`host/slow_tpm.py` between QEMU and `swtpm`; about 10 minutes):

```sh
ACCEL=kvm python3 host/run-slow-tpm.py ~/qnx/vm/aarch64-live --key ~/.ssh/id_ed25519 --out slow-tpm
ACCEL=kvm python3 host/run-slow-tpm.py ~/qnx/vm/aarch64-live --key ~/.ssh/id_ed25519 --out update --cases update-1   # the driver updates
ACCEL=kvm python3 host/run-slow-tpm.py ~/qnx/vm/aarch64-live --key ~/.ssh/id_ed25519 --out baseline --count 50 --cases after,naive   # against a module that always resends
```

Host-only tests, no QNX needed: `host/run-qtest.sh` runs the driver core against QEMU's TIS model through qtest, once polling and once waiting on the interrupt; `host/tis_faults.c` runs a healthy TPM, six register faults and five slow cases inside the PTP timeouts and a 2 s command timeout; `python3 -m unittest verifier/test_verify.py` checks the verifier against recorded quotes; `tools/test-attestd.sh` (in the `qnx-at-tpmtools` container) runs attestd against swtpm, including nine release-policy cases: the current release, an older one below the floor, an update without re-sealing, a release the floor has passed, an edited file, a changed signature, another key, changed PCRs, and the floor counter's name as `release.py` computes it.

## Use it in your own image

`tools/build-image.sh` does these steps for the QEMU image; for another mkqnximage build:

1. Build `tpm-tis`, `tpm-sup`, `libtcti_tis.so.1` and `attestd` with `make -C qnx ARCH=<x86_64|aarch64le>`.
2. Copy them with `qnx/image/at-tpm-start.sh` and `tabrm.cfg` to `local/at/`, and the `*.custom` snippets to `local/snippets/`. `tpm-tis.conf` holds the board's driver options: `-i <interrupt>`, and `-b <address>` when the TPM is not at the PC address (`qnx/image/` and `qnx/image-rt/` have one each).
3. Build once with `--secpol=open`, run your workload, and turn what `secpolgenerate` recorded into your policy (`tools/policy-from-learning.sh` shows the steps), then build with `--secpol=secure --policy=<policy file>`.
4. For QTD and UEFI: `tools/qnx-qtd-version.sh <version>` and `tools/qnx-uefi-relink.sh` with `LOADER=` set.
5. For the release policy: `verifier/release.py key` once (the private key stays with you, the public part goes into the IFS as `at-release.pub`), then `tools/sign-release.sh <image dir> <version>` for each release.
6. On the verifier host, `verifier/at_cli.py golden` takes the IFS and buildfile you shipped; `at_cli.py attest --provision` checks a device and has it seal its credential to the release key.

## Layout

```
qnx/        QNX code: tpm-tis driver, tpm-sup supervisor, TCTI module, image snippets and policy (x86_64, aarch64), Makefile
src/        portable TIS core shared by the QNX driver and the host tests
efi/        measured-boot UEFI loader
agent/      attestd (quote, seal/unseal with PCRs or a signed release policy, NV counter)
verifier/   off-device verifier; release.py signs release policies
demo/       control loop and restart probe
host/       QEMU runners, qtest harness, tis_faults.c (register fault model), ssh check, live.py (the live page), slow_tpm.py and run-slow-tpm.py (the slow-TPM proxy and its runner, also for the driver updates)
tools/      image builders, policy generation, QTD versioning, Dockerfiles
tutorial/   codelab
docs/       the diagram, the result images above, replay.html
results/    logs and verdicts from the runs above (QNX's own build paths in log lines are shortened to <qnx-build>)
```

## License

Apache-2.0, see `LICENSE`.
