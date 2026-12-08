/*
 * tis_ops backend that drives QEMU's emulated TPM (tpm-tis) through the
 * qtest protocol. Lets the driver core be tested on any host without a guest
 * OS: QEMU runs with -accel qtest and this program issues MMIO reads and
 * writes directly.
 */
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "qtest_ops.h"

static int qt_fd = -1;
static char rx[4096];
static size_t rx_len;

/* The intercepted interrupt line (qtest_intercept_irq): its level and the
 * raises seen since the last wait. */
static int qt_irq = -1;
static int irq_level;
static unsigned irq_raises;
uint64_t qtest_irq_waits, qtest_irq_wakeups;

static void note_irq(const char *line, size_t len)
{
	char buf[64];
	int n;
	size_t c = len < sizeof buf - 1 ? len : sizeof buf - 1;
	memcpy(buf, line, c);
	buf[c] = 0;
	if (sscanf(buf, "IRQ raise %d", &n) == 1 && n == qt_irq) {
		irq_level = 1;
		irq_raises++;
	} else if (sscanf(buf, "IRQ lower %d", &n) == 1 && n == qt_irq) {
		irq_level = 0;
	}
}

static void die(const char *msg)
{
	fprintf(stderr, "qtest: %s (%s)\n", msg, strerror(errno));
	exit(2);
}

static void qt_send(const char *line)
{
	size_t n = strlen(line);
	while (n) {
		ssize_t w = write(qt_fd, line, n);
		if (w <= 0)
			die("write");
		line += w;
		n -= (size_t)w;
	}
}

/* Read one response line, skipping asynchronous IRQ notifications. */
static void qt_recv(char *out, size_t max)
{
	for (;;) {
		char *nl = memchr(rx, '\n', rx_len);
		if (nl) {
			size_t len = (size_t)(nl - rx);
			int is_irq = len >= 3 && memcmp(rx, "IRQ", 3) == 0;
			if (is_irq)
				note_irq(rx, len);
			if (!is_irq) {
				size_t c = len < max - 1 ? len : max - 1;
				memcpy(out, rx, c);
				out[c] = 0;
			}
			memmove(rx, nl + 1, rx_len - len - 1);
			rx_len -= len + 1;
			if (!is_irq)
				return;
			continue;
		}
		ssize_t r = read(qt_fd, rx + rx_len, sizeof rx - rx_len);
		if (r <= 0)
			die("read");
		rx_len += (size_t)r;
	}
}

static uint64_t qt_read(const char *op, uint32_t addr)
{
	char line[128];
	snprintf(line, sizeof line, "%s 0x%x\n", op, addr);
	qt_send(line);
	qt_recv(line, sizeof line);
	if (strncmp(line, "OK ", 3) != 0) {
		fprintf(stderr, "qtest: unexpected reply '%s'\n", line);
		exit(2);
	}
	return strtoull(line + 3, NULL, 0);
}

static void qt_write(const char *op, uint32_t addr, uint64_t v)
{
	char line[128];
	snprintf(line, sizeof line, "%s 0x%x 0x%llx\n", op, addr, (unsigned long long)v);
	qt_send(line);
	qt_recv(line, sizeof line);
	if (strncmp(line, "OK", 2) != 0) {
		fprintf(stderr, "qtest: unexpected reply '%s'\n", line);
		exit(2);
	}
}

uint64_t qtest_mmio_ops_count;

static uint8_t op_read8(void *ctx, uint32_t a)  { (void)ctx; qtest_mmio_ops_count++; return (uint8_t)qt_read("readb", a); }
static uint32_t op_read32(void *ctx, uint32_t a) { (void)ctx; qtest_mmio_ops_count++; return (uint32_t)qt_read("readl", a); }
static void op_write8(void *ctx, uint32_t a, uint8_t v) { (void)ctx; qtest_mmio_ops_count++; qt_write("writeb", a, v); }

static uint64_t op_now_us(void *ctx)
{
	struct timespec ts;
	(void)ctx;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static void op_sleep_us(void *ctx, uint32_t us)
{
	(void)ctx;
	usleep(us);
}

/* Handle the IRQ notifications already received, without blocking. */
static void drain_irq_lines(void)
{
	char *nl;
	while ((nl = memchr(rx, '\n', rx_len)) && rx_len >= 3 && memcmp(rx, "IRQ", 3) == 0) {
		size_t len = (size_t)(nl - rx);
		note_irq(rx, len);
		memmove(rx, nl + 1, rx_len - len - 1);
		rx_len -= len + 1;
	}
}

/* Wait until the intercepted line is raised (or still high) or the timeout passes. */
static int op_wait_irq(void *ctx, uint32_t timeout_ms)
{
	uint64_t deadline = op_now_us(ctx) + (uint64_t)timeout_ms * 1000u;
	qtest_irq_waits++;
	for (;;) {
		struct pollfd pfd = { .fd = qt_fd, .events = POLLIN };
		uint64_t now;
		ssize_t r;

		drain_irq_lines();
		if (irq_raises || irq_level) {
			irq_raises = 0;
			qtest_irq_wakeups++;
			return TIS_OK;
		}
		now = op_now_us(ctx);
		if (now >= deadline || poll(&pfd, 1, (int)((deadline - now + 999) / 1000)) <= 0)
			return TIS_ETIMEDOUT;
		r = read(qt_fd, rx + rx_len, sizeof rx - rx_len);
		if (r <= 0)
			die("read");
		rx_len += (size_t)r;
	}
}

const struct tis_ops qtest_tis_ops = {
	.read8 = op_read8,
	.read32 = op_read32,
	.write8 = op_write8,
	.now_us = op_now_us,
	.sleep_us = op_sleep_us,
	.wait_irq = op_wait_irq,
};

/* Route the given input line of a QOM device (e.g. ioapic) to this program. */
void qtest_intercept_irq(const char *qom_path, int line)
{
	char buf[160];
	snprintf(buf, sizeof buf, "irq_intercept_in %s\n", qom_path);
	qt_send(buf);
	qt_recv(buf, sizeof buf);
	if (strncmp(buf, "OK", 2) != 0) {
		fprintf(stderr, "qtest: irq_intercept_in: '%s'\n", buf);
		exit(2);
	}
	qt_irq = line;
}

void qtest_connect(const char *path)
{
	struct sockaddr_un sa;
	int tries;

	memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
	for (tries = 0; tries < 100; tries++) {
		qt_fd = socket(AF_UNIX, SOCK_STREAM, 0);
		if (qt_fd < 0)
			die("socket");
		if (connect(qt_fd, (struct sockaddr *)&sa, sizeof sa) == 0)
			return;
		close(qt_fd);
		usleep(50000);
	}
	die("connect");
}
