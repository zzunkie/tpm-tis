/*
 * tpm-tis: TPM 2.0 FIFO (TIS) resource manager for QNX SDP 8.0.
 *
 * Registers /dev/tpm0 with the same semantics as the Linux character device,
 * so a TCTI written for that device works unchanged:
 *   - write() submits one complete TPM command; the driver runs it to
 *     completion before replying, at the client's priority (QNX message
 *     passing priority inheritance).
 *   - read() returns the response of the last command, in one or several
 *     partial reads.
 *   - poll()/select() report readable once a response is pending.
 *   - one opener at a time (EBUSY otherwise), like Linux /dev/tpm0.
 *
 * With -i, the thread that serves the requests attaches the TPM's interrupt
 * (InterruptAttachThread) and sleeps in InterruptWait() while the TPM runs a
 * command; without it, the driver polls the status register.
 * The register protocol lives in src/tis.c, which is also tested on the host
 * against QEMU's TIS device model (host/run-qtest.sh).
 *
 * SIGTERM stops the driver without failing a command. The driver finishes the
 * command it is running, takes /dev/tpm0 out of the namespace and answers any
 * later command with EBADF before touching the TPM. The TCTI module in tabrm
 * reads EBADF as "the TPM never saw this command", opens /dev/tpm0 again and
 * resends (see tcti-tis/tcti_tis.c). The driver exits once tabrm has closed its
 * old connection, or after STOP_IDLE_MS without a command, and tpm-sup starts
 * the next driver, from a new path if an update named one.
 */
#include <devctl.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>

#include "../../src/tis.h"
#include "tpm_devctl.h"

#define TPM_BUFSIZE 4096u
#define STOP_IDLE_MS 1000u

#ifndef TPM_TIS_VERSION
#define TPM_TIS_VERSION "1"
#endif

/* Set by SIGTERM; the main loop then starts the stop described above. */
static volatile sig_atomic_t stop_requested;
static void on_sigterm(int sig) { (void)sig; stop_requested = 1; }

static struct {
	struct tis tis;
	volatile uint8_t *mmio;
	uint32_t phys_base;
	int open_count;
	uint8_t cmd[TPM_BUFSIZE];
	uint8_t rsp[TPM_BUFSIZE];
	size_t rsp_len;
	size_t rsp_off;
	int rsp_pending;
	uint32_t cmd_timeout_ms;
	uint64_t last_cmd_us;
	uint64_t max_cmd_us;
	unsigned kill_every;   /* fault injection (-K): die after the TPM got every n-th command */
	unsigned kill_before;  /* fault injection (-k): die before the TPM gets every n-th command */
	uint32_t fault_cc;     /* fault injection (-c): count only commands with this command code */
	unsigned fault_count;  /* commands counted for -k/-K */
	int fault_after;       /* -K applies to the command being run */
	unsigned cmd_count;
	int stopping;          /* /dev/tpm0 is out of the namespace; commands go back */
	unsigned sent_back;    /* commands answered with EBADF while stopping */
	int term_in_cmd;       /* SIGTERM came while the TPM was running a command */
	int irq;               /* -i: the TPM's interrupt; -1 polls */
	int irq_masked;        /* it fired, so the kernel masked it until the next wait */
	iofunc_notify_t notify[3];
} dev;

/* ---- tis_ops over mapped device memory ---- */

static uint8_t mm_read8(void *ctx, uint32_t a)
{
	(void)ctx;
	return dev.mmio[a - dev.phys_base];
}

static uint32_t mm_read32(void *ctx, uint32_t a)
{
	(void)ctx;
	return *(volatile uint32_t *)(dev.mmio + (a - dev.phys_base));
}

static void mm_write8(void *ctx, uint32_t a, uint8_t v)
{
	(void)ctx;
	dev.mmio[a - dev.phys_base] = v;
	/* Fault injection (-K): the TPM has just been told to execute the
	 * command; die before the response is read. */
	if (dev.fault_after && a - dev.phys_base == TIS_REG_STS && (v & TIS_STS_GO))
		raise(SIGKILL);
}

static uint64_t mono_us(void *ctx)
{
	struct timespec ts;
	(void)ctx;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static void sleep_us(void *ctx, uint32_t us)
{
	struct timespec ts = { .tv_sec = us / 1000000u, .tv_nsec = (long)(us % 1000000u) * 1000L };
	(void)ctx;
	nanosleep(&ts, NULL);
}

/*
 * Sleep until the TPM's interrupt fires or timeout_ms passes. The kernel masks
 * the interrupt each time it fires; the next wait unmasks it before blocking.
 */
static int irq_wait(void *ctx, uint32_t timeout_ms)
{
	uint64_t ns = (uint64_t)timeout_ms * 1000000u;
	(void)ctx;
	TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_INTR, NULL, &ns, NULL);
	if (InterruptWait(dev.irq_masked ? _NTO_INTR_WAIT_FLAGS_UNMASK : 0, NULL) == -1) {
		dev.irq_masked = 0;
		return TIS_ETIMEDOUT;
	}
	dev.irq_masked = 1;
	return TIS_OK;
}

static const struct tis_ops mmio_ops = {
	.read8 = mm_read8,
	.read32 = mm_read32,
	.write8 = mm_write8,
	.now_us = mono_us,
	.sleep_us = sleep_us,
	.wait_irq = irq_wait,
};

/* ---- resource manager handlers ---- */

#define IO_ACCESS (_IO_FLAG_RD | _IO_FLAG_WR)

/* Only one opener may do I/O at a time; opens for stat() and the like pass. */
static int tpm_open(resmgr_context_t *ctp, io_open_t *msg, RESMGR_HANDLE_T *handle, void *extra)
{
	int status;
	int io = (msg->connect.ioflag & IO_ACCESS) != 0;
	if (io && dev.stopping)
		return ENOENT; /* resolved before the detach; the TCTI retries the open */
	if (io && dev.open_count > 0)
		return EBUSY;
	status = iofunc_open_default(ctp, msg, handle, extra);
	if (status == EOK && io)
		dev.open_count++;
	return status;
}

static int tpm_close_ocb(resmgr_context_t *ctp, void *reserved, RESMGR_OCB_T *ocb)
{
	const iofunc_ocb_t *o = ocb;
	if (o->ioflag & IO_ACCESS) {
		dev.open_count--;
		dev.rsp_pending = 0;
		dev.rsp_len = dev.rsp_off = 0;
		iofunc_notify_remove(ctp, dev.notify);
	}
	return iofunc_close_ocb_default(ctp, reserved, ocb);
}

static int tpm_write(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb)
{
	int status, term_before;
	size_t nbytes, rsp_len = 0;
	uint64_t t0;

	if ((status = iofunc_write_verify(ctp, msg, ocb, NULL)) != EOK)
		return status;
	if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
		return ENOSYS;
	if (dev.stopping) {
		dev.sent_back++;
		return EBADF; /* the TPM has not seen it; the next driver runs it */
	}

	nbytes = _IO_WRITE_GET_NBYTES(msg);
	if (nbytes < TPM_HEADER_SIZE || nbytes > TPM_BUFSIZE)
		return EINVAL;
	if (resmgr_msgget(ctp, dev.cmd, nbytes, sizeof(msg->i)) != (ssize_t)nbytes)
		return EFAULT;

	dev.rsp_pending = 0;
	dev.cmd_count++;
	if (!dev.fault_cc || ((uint32_t)dev.cmd[6] << 24 | (uint32_t)dev.cmd[7] << 16 |
	                      (uint32_t)dev.cmd[8] << 8 | dev.cmd[9]) == dev.fault_cc) {
		dev.fault_count++;
		/* Fault injection (-k): the command has reached this driver, which
		 * dies before it touches the TPM. */
		if (dev.kill_before && dev.fault_count % dev.kill_before == 0)
			raise(SIGKILL);
		dev.fault_after = dev.kill_every && dev.fault_count % dev.kill_every == 0;
	} else {
		dev.fault_after = 0;
	}
	t0 = mono_us(NULL);
	term_before = stop_requested;
	status = tis_transmit(&dev.tis, dev.cmd, nbytes, dev.rsp, sizeof dev.rsp, &rsp_len,
	                      dev.cmd_timeout_ms);
	dev.last_cmd_us = mono_us(NULL) - t0;
	if (!term_before && stop_requested)
		dev.term_in_cmd = 1;
	if (dev.last_cmd_us > dev.max_cmd_us)
		dev.max_cmd_us = dev.last_cmd_us;
	if (status != TIS_OK) {
		fprintf(stderr, "tpm-tis: %s\n", tis_strerror(status));
		return status == TIS_ETIMEDOUT ? ETIMEDOUT : EIO;
	}

	dev.rsp_len = rsp_len;
	dev.rsp_off = 0;
	dev.rsp_pending = 1;
	iofunc_notify_trigger(dev.notify, 1, IOFUNC_NOTIFY_INPUT);

	_IO_SET_WRITE_NBYTES(ctp, nbytes);
	return EOK;
}

static int tpm_read(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb)
{
	int status;
	size_t want, left;

	if ((status = iofunc_read_verify(ctp, msg, ocb, NULL)) != EOK)
		return status;
	if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
		return ENOSYS;
	if (!dev.rsp_pending)
		return EAGAIN;

	want = _IO_READ_GET_NBYTES(msg);
	left = dev.rsp_len - dev.rsp_off;
	if (want > left)
		want = left;

	SETIOV(ctp->iov, dev.rsp + dev.rsp_off, want);
	_IO_SET_READ_NBYTES(ctp, want);
	dev.rsp_off += want;
	if (dev.rsp_off >= dev.rsp_len)
		dev.rsp_pending = 0;
	return _RESMGR_NPARTS(1);
}

static int tpm_notify(resmgr_context_t *ctp, io_notify_t *msg, RESMGR_OCB_T *ocb)
{
	int trig = _NOTIFY_COND_OUTPUT;
	(void)ocb;
	if (dev.rsp_pending)
		trig |= _NOTIFY_COND_INPUT;
	return iofunc_notify(ctp, msg, dev.notify, trig, NULL, NULL);
}

static int tpm_devctl(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb)
{
	int status;
	void *data = _DEVCTL_DATA(msg->i);

	if ((status = iofunc_devctl_default(ctp, msg, ocb)) != _RESMGR_DEFAULT)
		return status;

	switch (msg->i.dcmd) {
	case DCMD_TPM_GET_INFO: {
		struct tpm_info *info = data;
		memset(info, 0, sizeof *info);
		info->did_vid = dev.tis.did_vid;
		info->rid = dev.tis.rid;
		info->interface_id = dev.tis.interface_id;
		info->locality = (uint32_t)dev.tis.locality;
		info->n_commands = dev.tis.n_commands;
		info->n_errors = dev.tis.n_errors;
		info->last_cmd_us = dev.last_cmd_us;
		info->max_cmd_us = dev.max_cmd_us;
		memset(&msg->o, 0, sizeof msg->o);
		msg->o.nbytes = sizeof *info;
		return _RESMGR_PTR(ctp, &msg->o, sizeof msg->o + sizeof *info);
	}
	case DCMD_TPM_CANCEL:
		status = tis_cancel(&dev.tis);
		dev.rsp_pending = 0;
		return status == TIS_OK ? EOK : EIO;
	default:
		return ENOTTY;
	}
}

static void usage(const char *prog)
{
	fprintf(stderr,
	        "usage: %s [-b base] [-l locality] [-t cmd_timeout_ms] [-n path] [-k n | -K n] [-c cc]\n"
	        "  -b  physical base of the TIS window (default 0x%08x)\n"
	        "  -l  locality 0-4 (default 0)\n"
	        "  -t  command timeout in ms (default 120000)\n"
	        "  -n  device path (default /dev/tpm0)\n"
	        "  -k  fault injection: die after receiving every n-th command, before the TPM sees it\n"
	        "  -K  fault injection: die right after telling the TPM to run every n-th command\n"
	        "  -c  count only commands with this TPM command code for -k/-K (e.g. 0x134)\n",
	        prog, TIS_BASE_DEFAULT);
}

int main(int argc, char **argv)
{
	static resmgr_connect_funcs_t connect_funcs;
	static resmgr_io_funcs_t io_funcs;
	static iofunc_attr_t attr;
	resmgr_attr_t rattr;
	dispatch_t *dpp;
	dispatch_context_t *ctp;
	const char *path = "/dev/tpm0";
	int locality = 0, opt, rc, attach_id;
	uint64_t stop_us = 0;

	dev.phys_base = TIS_BASE_DEFAULT;
	dev.cmd_timeout_ms = 120000;
	dev.irq = -1;
	while ((opt = getopt(argc, argv, "b:i:l:t:n:K:k:c:h")) != -1) {
		switch (opt) {
		case 'b': dev.phys_base = (uint32_t)strtoul(optarg, NULL, 0); break;
		case 'i': dev.irq = (int)strtol(optarg, NULL, 0); break;
		case 'l': locality = atoi(optarg); break;
		case 't': dev.cmd_timeout_ms = (uint32_t)strtoul(optarg, NULL, 0); break;
		case 'n': path = optarg; break;
		case 'K': dev.kill_every = (unsigned)strtoul(optarg, NULL, 0); break;
		case 'k': dev.kill_before = (unsigned)strtoul(optarg, NULL, 0); break;
		case 'c': dev.fault_cc = (uint32_t)strtoul(optarg, NULL, 0); break;
		default: usage(argv[0]); return EXIT_FAILURE;
		}
	}
#ifdef TPM_TIS_POLL
	/* The second build for update tests (Makefile, v2/tpm-tis) polls the
	 * status register even when -i is given, so an update between the two
	 * builds also changes how the driver waits for the TPM. */
	dev.irq = -1;
#endif

	dev.mmio = mmap_device_memory(NULL, TIS_MMIO_SIZE, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0,
	                              dev.phys_base);
	if (dev.mmio == MAP_FAILED) {
		perror("tpm-tis: mmap_device_memory");
		return EXIT_FAILURE;
	}

	rc = tis_init(&dev.tis, &mmio_ops, NULL, dev.phys_base, locality);
	if (rc != TIS_OK) {
		fprintf(stderr, "tpm-tis: no TPM at 0x%08x: %s\n", dev.phys_base, tis_strerror(rc));
		return EXIT_FAILURE;
	}
	/* The thread that attaches the interrupt is the one that waits for it:
	 * this single-threaded resource manager's only thread. */
	if (dev.irq >= 0) {
		if (InterruptAttachThread(dev.irq, 0) == -1) {
			perror("tpm-tis: InterruptAttachThread");
			return EXIT_FAILURE;
		}
		if ((rc = tis_enable_irq(&dev.tis)) != TIS_OK) {
			fprintf(stderr, "tpm-tis: TPM interrupts: %s\n", tis_strerror(rc));
			return EXIT_FAILURE;
		}
	}
	fprintf(stderr, "tpm-tis: did_vid=0x%08x rid=0x%02x interface_id=0x%08x locality=%d",
	        dev.tis.did_vid, dev.tis.rid, dev.tis.interface_id, locality);
	if (dev.irq >= 0)
		fprintf(stderr, " irq=%d", dev.irq);
	else
		fprintf(stderr, " polling");
	fprintf(stderr, " version=%s\n", TPM_TIS_VERSION);

	dpp = dispatch_create();
	if (!dpp) {
		perror("tpm-tis: dispatch_create");
		return EXIT_FAILURE;
	}
	memset(&rattr, 0, sizeof rattr);
	rattr.nparts_max = 1;
	rattr.msg_max_size = TPM_BUFSIZE + 256;

	iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
	connect_funcs.open = tpm_open;
	io_funcs.close_ocb = tpm_close_ocb;
	io_funcs.read = tpm_read;
	io_funcs.write = tpm_write;
	io_funcs.notify = tpm_notify;
	io_funcs.devctl = tpm_devctl;

	iofunc_attr_init(&attr, S_IFCHR | 0600, NULL, NULL);
	IOFUNC_NOTIFY_INIT(dev.notify);

	if ((attach_id = resmgr_attach(dpp, &rattr, path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr)) == -1) {
		perror("tpm-tis: resmgr_attach");
		return EXIT_FAILURE;
	}

	/* Physical memory access and interrupt attachment are only needed for
	 * the mapping and the attach made above. */
	procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_MEM_PHYS,
	                PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_INTERRUPT,
	                PROCMGR_AID_EOL);

	{
		struct sigaction sa;
		memset(&sa, 0, sizeof sa);
		sa.sa_handler = on_sigterm;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGTERM, &sa, NULL);
	}

	ctp = dispatch_context_alloc(dpp);
	for (;;) {
		if (stop_requested && !dev.stopping) {
			/* Between handlers: the command being run, if any, has finished
			 * and its response waits to be read. New opens now reach the
			 * next driver only. */
			if (resmgr_detach(dpp, attach_id, _RESMGR_DETACH_PATHNAME) == -1)
				perror("tpm-tis: resmgr_detach");
			dev.stopping = 1;
			stop_us = mono_us(NULL);
		}
		if (dev.stopping) {
			uint64_t waited = mono_us(NULL) - stop_us;
			struct timespec left;
			if (dev.open_count == 0 || (!dev.rsp_pending && waited >= STOP_IDLE_MS * 1000u)) {
				fprintf(stderr, "tpm-tis: version=%s stopped after %u commands, %u sent back%s\n",
				        TPM_TIS_VERSION, dev.cmd_count, dev.sent_back,
				        dev.term_in_cmd ? "; SIGTERM came while the TPM ran the last one" : "");
				return EXIT_SUCCESS;
			}
			waited = waited < STOP_IDLE_MS * 1000u ? STOP_IDLE_MS * 1000u - waited : 1000u;
			left.tv_sec = (time_t)(waited / 1000000u);
			left.tv_nsec = (long)(waited % 1000000u) * 1000;
			dispatch_timeout(dpp, &left);
		}
		if ((ctp = dispatch_block(ctp)) == NULL) {
			if (errno == EINTR || dev.stopping)
				continue;
			perror("tpm-tis: dispatch_block");
			return EXIT_FAILURE;
		}
		dispatch_handler(ctp);
	}
}
