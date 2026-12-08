id: test-qnx-driver-registers-with-qemu-qtest
title: Test a QNX driver's register logic against a QEMU device model, before you boot QNX
summary: Split a QNX resource-manager driver into a portable register core and a thin QNX shell, then test the core in under a second against QEMU's own device model through qtest. The example is a TPM 2.0 driver.
categories: Drivers, Security
tags: intermediate
platforms: QEMU
published: 2026-12-09
featured: false
status: published
authors: zzunkie
feedback_link: https://github.com/qnx/codelabs/issues

<!-- 2026-12-01. The host steps were run with QEMU 11.1.3 and swtpm 0.10.2;
     the QNX step on QNX 8.0 x86_64 under QEMU with OVMF. -->

# Test a QNX driver's register logic against a QEMU device model, before you boot QNX

## Overview
Duration: 2:00

Most of the bugs in a new device driver sit in the register protocol: a status bit you forgot to wait for, a FIFO you fed too fast, a timeout that is too short. On QNX the usual loop to find them is build, make an image, boot the target, start the driver, read the log. That is minutes per try.

QEMU ships a test mode called **qtest**. With `-accel qtest`, QEMU runs its device models without any guest CPU, and an outside program reads and writes guest physical memory over a socket. If your driver's register logic only touches hardware through a few small functions, you can point those functions at the qtest socket and test the real driver code against the same device model your QNX image will use later. One run takes well under a second.

In this codelab you will do that for a TPM 2.0 driver (the TIS/FIFO interface at physical address `0xFED40000`), using QEMU's `tpm-tis` device backed by the `swtpm` software TPM.

### What you'll learn

- How to split a QNX driver into a portable register core and a QNX resource-manager shell
- How to start QEMU with no guest and drive a device model through qtest
- How to check results against an independent computation so a passing test means something
- How to move the same core into a QNX 8.0 resource manager

### What you'll need

- QEMU 8 or newer and swtpm (on Ubuntu: `sudo apt install qemu-system-x86 swtpm`)
- A C compiler on your host
- For the last step: QNX SDP 8.0 with a QNX Everywhere license

## Split the driver
Duration: 5:00

Give the register core a small table of functions for every hardware access and for time:

```c
struct tis_ops {
	uint8_t  (*read8)(void *ctx, uint32_t addr);
	uint32_t (*read32)(void *ctx, uint32_t addr);
	void     (*write8)(void *ctx, uint32_t addr, uint8_t v);
	uint64_t (*now_us)(void *ctx);
	void     (*sleep_us)(void *ctx, uint32_t us);
	int      (*wait_irq)(void *ctx, uint32_t timeout_ms);  /* optional */
};
```

The core (`tis.c`) implements the TCG FIFO protocol with only these calls: request a locality, set `commandReady`, write the command paced by `burstCount` while checking `Expect`, set `tpmGo`, wait for `dataAvail`, read the response. It includes no QNX header and no host header.

The QNX shell (`tpm-tis/main.c`) does four things only: it maps the registers with `mmap_device_memory()`, it fills `tis_ops` with plain volatile loads and stores into that mapping, it waits for the TPM's interrupt in `wait_irq`, and it registers `/dev/tpm0` with the resource-manager framework. Without `wait_irq` the core polls the status register.

## Start QEMU with no guest
Duration: 5:00

Start the software TPM, then QEMU in qtest mode with the TPM device on a q35 machine:

```bash
mkdir -p /tmp/tpmq/state
swtpm socket --tpm2 --tpmstate dir=/tmp/tpmq/state \
  --ctrl type=unixio,path=/tmp/tpmq/swtpm.sock &

qemu-system-x86_64 -M q35 -accel qtest -display none -nodefaults \
  -qtest unix:/tmp/tpmq/qtest.sock,server=on,wait=off -qtest-log /dev/null \
  -chardev socket,id=chrtpm,path=/tmp/tpmq/swtpm.sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0 &
```

Keep socket paths short. A UNIX socket path may hold only 104 to 108 bytes, depending on the OS.

The qtest protocol is line based. You can try it by hand:

```bash
(printf 'readl 0xfed40f00\n'; sleep 0.5) | nc -U /tmp/tpmq/qtest.sock
# OK 0x0000000000011014   <- DID/VID of QEMU's TPM
```

## Point the core at qtest
Duration: 10:00

The host backend turns each register access into one qtest command:

```c
static uint8_t op_read8(void *ctx, uint32_t a)  { return (uint8_t)qt_read("readb", a); }
static uint32_t op_read32(void *ctx, uint32_t a) { return (uint32_t)qt_read("readl", a); }
static void op_write8(void *ctx, uint32_t a, uint8_t v) { qt_write("writeb", a, v); }
```

`qt_read` sends `readb 0xfed40018\n` and parses `OK 0x...`. `qt_write` sends `writeb 0xfed40024 0x80\n` and expects `OK`. Skip any line that starts with `IRQ`; QEMU sends those asynchronously if interrupt interception is on.

Time comes from the host clock. The TPM model completes commands in a QEMU main-loop callback, which runs whether or not a guest clock advances, so you do not need `clock_step`.

## Test against an independent result
Duration: 10:00

A self-test that only checks "no error" can pass while the driver is wrong. Pick an operation whose result you can compute yourself. For a TPM, extending a PCR is ideal:

```
new PCR = SHA-256(old PCR || digest)
```

The self-test sends `TPM2_Startup`, `TPM2_SelfTest`, `TPM2_GetRandom`, reads PCR16, extends it with a known digest, and reads it again. The script then recomputes the expected value with Python's `hashlib` and compares:

```bash
./host/run-qtest.sh
# == polling
# did_vid=0x00011014 rid=0x01 intf_caps=0x30000697 interface_id=0x00002100
# startup_rc=0x000
# random=9b00876a...
# pcr16_before=0000...0000
# pcr16_after=35422e1f...
# commands=6 errors=0 mmio_ops=471
# CHECK pcr16 extend matches SHA256(old||digest); elapsed 0.15s
```

Six TPM commands and about 470 register accesses, in a fraction of a second.

## Wait on the device's interrupt
Duration: 5:00

The same harness tests the interrupt path. qtest's `irq_intercept_in` sends the inputs of a QEMU device to your program as `IRQ raise <n>` and `IRQ lower <n>` lines. On a q35 machine the TPM's ISA interrupt 5 is input 5 of the IOAPIC:

```c
qt_send("irq_intercept_in ioapic\n");   /* QEMU answers OK */
```

Give the core a `wait_irq` that reads the socket until `IRQ raise 5` arrives or the timeout passes, then turn on the TPM's interrupts with `tis_enable_irq()`. After each wake-up the core clears the TPM's interrupt status, and QEMU answers with `IRQ lower 5`. `run-qtest.sh` runs the self-test a second time this way:

```bash
# == interrupt (ISA IRQ 5)
# commands=6 errors=0 mmio_ops=469
# irq_waits=8 irq_wakeups=8
# CHECK pcr16 extend matches SHA256(old||digest); elapsed 0.04s
```

Every wait ended on the interrupt. A wait that ran into its timeout would show fewer wake-ups than waits, and the script fails in that case.

## Break it on purpose
Duration: 5:00

Remove the step that puts the TPM into `commandReady` before writing the command, and run again:

```bash
./host/run-qtest.sh
# FAIL startup transport=timed out waiting for TPM
# SELFTEST FAILED after 0.82s
```

The device model refuses FIFO data while it is idle, exactly as a real TPM would, and the test tells you in under a second. This is the loop you want while writing the protocol code, and it is also a good loop to hand to an AI coding agent: the device model is the referee, and every change gets a verdict immediately.

## Run the same core on QNX
Duration: 15:00

The QNX driver (`qnx/tpm-tis/main.c`) wraps the same `tis.c`. Its `wait_irq` is `InterruptWait()` on the interrupt that its one thread attached with `InterruptAttachThread()`, with `TimerTimeout()` for the timeout. Build it with the SDP:

```bash
source ~/qnx800/qnxsdp-env.sh
make -C qnx                 # build/x86_64/tpm-tis
```

Put it in the IFS (a line in `ifs_files.custom` for `mkqnximage`) and start it from the IFS startup script, with the interrupt QEMU's PC TPM uses:

```
tpm-tis=local/at/tpm-tis
```

```sh
/proc/boot/tpm-tis -i 5 &
waitfor /dev/tpm0 5
```

Boot the image with the same TPM device the host test used:

```bash
-chardev socket,id=chrtpm,path=<swtpm socket> \
-tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0
```

The console shows the DID/VID the host test printed, and the kernel lists the driver's interrupt:

```
tpm-tis: did_vid=0x00011014 rid=0x01 interface_id=0x00002100 locality=0 irq=5
# pidin -p tpm-tis irqs
     pid tid name
 6656023   1 proc/boot/tpm-tis
		1            0x5    1 ----- =NONE
```

QNX's TPM broker `tabrm` and `tpm2-tools` reach the driver through the TCTI module in `qnx/tcti-tis/`; the README shows the `tabrm.cfg` line.

## What you learned
Duration: 1:00

- Keep hardware access behind a few functions and the register logic becomes testable anywhere.
- QEMU's qtest mode lets you test that logic against the same device model your QNX image will use, without booting anything.
- Check against a result you compute independently, so a green test means the driver is right.
