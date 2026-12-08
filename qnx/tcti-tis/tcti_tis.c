/*
 * libtcti_tis: a standard TSS2 TCTI module that reaches the tpm-tis resource
 * manager (/dev/tpm0). QNX's TPM Access Broker and Resource Manager (tabrm)
 * loads it unmodified through its documented "-t <file>" option or the
 * "tcti_module_name" key of tabrm.cfg, and tpm2-tools can load it directly
 * through tctildr ("-T /path/libtcti_tis.so.1:/dev/tpm0").
 *
 * The driver runs each command to completion inside write(), so receive()
 * only has to read the response that is already waiting.
 *
 * Config string: NULL or "" -> /dev/tpm0; a path; or a JSON object with a
 * "device" key (tabrm passes the "tcti_mod_config" object as text).
 */
#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <tss2/tss2_tcti.h>

#include "../tpm-tis/tpm_devctl.h"

#define TCTI_TIS_MAGIC 0x5449535450514e58ULL /* "XNQPTSIT" */
#define RSP_MAX 4096u
#define PATH_MAX_LEN 128u

enum st { ST_IDLE, ST_SENT, ST_HAVE_RSP };

struct tcti_tis {
	TSS2_TCTI_CONTEXT_COMMON_V2 common;
	int fd;
	enum st state;
	size_t rsp_len;
	unsigned reconnects;
	uint8_t rsp[RSP_MAX];
	char path[PATH_MAX_LEN];
};

static struct tcti_tis *ctx_of(TSS2_TCTI_CONTEXT *c)
{
	struct tcti_tis *t = (struct tcti_tis *)c;
	if (t == NULL || TSS2_TCTI_MAGIC(c) != TCTI_TIS_MAGIC)
		return NULL;
	return t;
}

/* The driver process went away (killed, crashed, restarted): our connection to
 * it is dead for good, so open the path again. A restarted driver takes a
 * moment to register, hence the short retry loop. */
static int reconnect(struct tcti_tis *t)
{
	if (t->fd >= 0)
		close(t->fd);
	for (int i = 0; i < 500; i++) { /* up to 5 s */
		t->fd = open(t->path, O_RDWR | O_CLOEXEC);
		if (t->fd >= 0) {
			t->reconnects++;
			fprintf(stderr, "tcti-tis: reconnected to %s (%u)\n", t->path, t->reconnects);
			return 0;
		}
		usleep(10000);
	}
	return -1;
}

static int conn_lost(int err)
{
	return err == EBADF || err == ENOTCONN || err == ESRCH || err == ECONNRESET;
}

static TSS2_RC tis_transmit(TSS2_TCTI_CONTEXT *c, size_t size, const uint8_t *cmd)
{
	struct tcti_tis *t = ctx_of(c);
	ssize_t n;
	if (t == NULL)
		return TSS2_TCTI_RC_BAD_CONTEXT;
	if (cmd == NULL)
		return TSS2_TCTI_RC_BAD_REFERENCE;
	if (t->state != ST_IDLE)
		return TSS2_TCTI_RC_BAD_SEQUENCE;
	n = write(t->fd, cmd, size);
	if (n < 0 && conn_lost(errno)) {
		/* EBADF: the driver was gone before we sent, or it was stopping for an
		 * update and sent the command back (tpm-tis/main.c), so the TPM never
		 * saw this command and resending is safe. ESRCH and the rest: it died
		 * while running the command, so reconnect but let the caller decide. */
		int before = errno == EBADF;
		const char *why = "driver had restarted before this command";
#ifdef TCTI_TIS_RESEND_ALWAYS
		/* Test build only (Makefile, naive/): resend after any lost
		 * connection, the rule this module exists to avoid, as the
		 * baseline for at-live.sh naive. */
		if (!before)
			why = "test build resends after any lost connection";
		before = 1;
#endif
		if (reconnect(t) == 0 && before) {
			fprintf(stderr, "tcti-tis: %s; resent\n", why);
			n = write(t->fd, cmd, size);
			if (n < 0)
				fprintf(stderr, "tcti-tis: resend failed (%s); error to the caller\n", strerror(errno));
		} else {
			fprintf(stderr, "tcti-tis: driver died during this command; error to the caller\n");
			errno = EIO;
		}
	}
	if (n < 0 || (size_t)n != size)
		return errno == ETIMEDOUT ? TSS2_TCTI_RC_TRY_AGAIN : TSS2_TCTI_RC_IO_ERROR;
	t->state = ST_SENT;
	return TSS2_RC_SUCCESS;
}

static TSS2_RC tis_receive(TSS2_TCTI_CONTEXT *c, size_t *size, uint8_t *rsp, int32_t timeout)
{
	struct tcti_tis *t = ctx_of(c);
	(void)timeout; /* the response is complete by the time write() returns */
	if (t == NULL)
		return TSS2_TCTI_RC_BAD_CONTEXT;
	if (size == NULL)
		return TSS2_TCTI_RC_BAD_REFERENCE;
	if (t->state == ST_IDLE)
		return TSS2_TCTI_RC_BAD_SEQUENCE;
	if (t->state == ST_SENT) {
		size_t got = 0;
		while (got < RSP_MAX) {
			ssize_t n = read(t->fd, t->rsp + got, RSP_MAX - got);
			if (n < 0) {
				if (errno == EAGAIN && got > 0)
					break; /* driver has handed over the whole response */
				if (conn_lost(errno)) {
					fprintf(stderr, "tcti-tis: driver died before the response; error to the caller\n");
					reconnect(t); /* the response is lost; the next command works */
				}
				t->state = ST_IDLE;
				return TSS2_TCTI_RC_IO_ERROR;
			}
			if (n == 0)
				break;
			got += (size_t)n;
			if (got >= 10) {
				uint32_t want = (uint32_t)t->rsp[2] << 24 | (uint32_t)t->rsp[3] << 16 |
				                (uint32_t)t->rsp[4] << 8 | t->rsp[5];
				if (got >= want)
					break;
			}
		}
		t->rsp_len = got;
		t->state = ST_HAVE_RSP;
	}
	if (rsp == NULL) {
		*size = t->rsp_len;
		return TSS2_RC_SUCCESS;
	}
	if (*size < t->rsp_len) {
		*size = t->rsp_len;
		return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
	}
	memcpy(rsp, t->rsp, t->rsp_len);
	*size = t->rsp_len;
	t->state = ST_IDLE;
	return TSS2_RC_SUCCESS;
}

static void tis_finalize(TSS2_TCTI_CONTEXT *c)
{
	struct tcti_tis *t = ctx_of(c);
	if (t == NULL)
		return;
	if (t->fd >= 0)
		close(t->fd);
	t->fd = -1;
	t->state = ST_IDLE;
}

static TSS2_RC tis_cancel(TSS2_TCTI_CONTEXT *c)
{
	struct tcti_tis *t = ctx_of(c);
	if (t == NULL)
		return TSS2_TCTI_RC_BAD_CONTEXT;
	if (devctl(t->fd, DCMD_TPM_CANCEL, NULL, 0, NULL) != EOK)
		return TSS2_TCTI_RC_IO_ERROR;
	t->state = ST_IDLE;
	return TSS2_RC_SUCCESS;
}

static TSS2_RC tis_get_poll_handles(TSS2_TCTI_CONTEXT *c, TSS2_TCTI_POLL_HANDLE *h, size_t *n)
{
	struct tcti_tis *t = ctx_of(c);
	if (t == NULL)
		return TSS2_TCTI_RC_BAD_CONTEXT;
	if (n == NULL)
		return TSS2_TCTI_RC_BAD_REFERENCE;
	if (h != NULL) {
		if (*n < 1)
			return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;
		h[0].fd = t->fd;
		h[0].events = POLLIN | POLLOUT;
		h[0].revents = 0;
	}
	*n = 1;
	return TSS2_RC_SUCCESS;
}

static TSS2_RC tis_set_locality(TSS2_TCTI_CONTEXT *c, uint8_t locality)
{
	(void)c;
	(void)locality;
	return TSS2_TCTI_RC_NOT_IMPLEMENTED; /* the driver is started on one locality */
}

static TSS2_RC tis_make_sticky(TSS2_TCTI_CONTEXT *c, TPM2_HANDLE *h, uint8_t sticky)
{
	(void)c;
	(void)h;
	(void)sticky;
	return TSS2_TCTI_RC_NOT_IMPLEMENTED; /* resource management is tabrm's job */
}

/* Pick the device path out of the config string. */
static int parse_config(const char *conf, char *path, size_t len)
{
	const char *p, *q;
	if (conf == NULL || *conf == '\0') {
		snprintf(path, len, "/dev/tpm0");
		return 0;
	}
	if (conf[0] != '{') {
		if (strlen(conf) >= len)
			return -1;
		snprintf(path, len, "%s", conf);
		return 0;
	}
	p = strstr(conf, "\"device\"");
	if (p == NULL) {
		snprintf(path, len, "/dev/tpm0");
		return 0;
	}
	p = strchr(p + 8, ':');
	if (p == NULL || (p = strchr(p, '"')) == NULL || (q = strchr(++p, '"')) == NULL ||
	    (size_t)(q - p) >= len)
		return -1;
	memcpy(path, p, (size_t)(q - p));
	path[q - p] = '\0';
	return 0;
}

static TSS2_RC tis_init(TSS2_TCTI_CONTEXT *c, size_t *size, const char *conf)
{
	struct tcti_tis *t = (struct tcti_tis *)c;
	if (size == NULL)
		return TSS2_TCTI_RC_BAD_REFERENCE;
	if (c == NULL) {
		*size = sizeof *t;
		return TSS2_RC_SUCCESS;
	}
	if (*size < sizeof *t)
		return TSS2_TCTI_RC_INSUFFICIENT_BUFFER;

	memset(t, 0, sizeof *t);
	if (parse_config(conf, t->path, sizeof t->path) != 0)
		return TSS2_TCTI_RC_BAD_VALUE;
	t->fd = open(t->path, O_RDWR | O_CLOEXEC);
	if (t->fd < 0) {
		fprintf(stderr, "tcti-tis: open %s: %s\n", t->path, strerror(errno));
		return TSS2_TCTI_RC_IO_ERROR;
	}
	TSS2_TCTI_MAGIC(c) = TCTI_TIS_MAGIC;
	TSS2_TCTI_VERSION(c) = 2;
	TSS2_TCTI_TRANSMIT(c) = tis_transmit;
	TSS2_TCTI_RECEIVE(c) = tis_receive;
	TSS2_TCTI_FINALIZE(c) = tis_finalize;
	TSS2_TCTI_CANCEL(c) = tis_cancel;
	TSS2_TCTI_GET_POLL_HANDLES(c) = tis_get_poll_handles;
	TSS2_TCTI_SET_LOCALITY(c) = tis_set_locality;
	TSS2_TCTI_MAKE_STICKY(c) = tis_make_sticky;
	t->state = ST_IDLE;
	return TSS2_RC_SUCCESS;
}

static const TSS2_TCTI_INFO info = {
	.version = 2,
	.name = "tcti-tis",
	.description = "TCTI for the tpm-tis resource manager (TPM 2.0 FIFO/TIS interface)",
	.config_help = "Device path of the tpm-tis resource manager, default /dev/tpm0",
	.init = tis_init,
};

const TSS2_TCTI_INFO *Tss2_Tcti_Info(void)
{
	return &info;
}
