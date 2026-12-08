/*
 * Fault-injection tests for the TIS driver core.
 *
 * A small software model of the TPM FIFO interface stands in for the TPM and
 * misbehaves on purpose: it never finishes, reports a response larger than
 * the buffer, keeps dataAvail set, stops accepting bytes early, offers no
 * burst count, or never grants the locality. For each fault the driver must
 * return the right error within its timeout and the next normal command must
 * succeed.
 *
 * The model answers at once, as QEMU's TIS device does. A discrete TPM may
 * take up to the TCG PC Client Platform TPM Profile timeouts (TIMEOUT_A
 * 750 ms for a locality, TIMEOUT_B 2000 ms for commandReady, TIMEOUT_C 200 ms
 * for stsValid, TIMEOUT_D 30 ms for burstCount) and as long as a command
 * needs. Five more cases make the model that slow, just inside those limits,
 * and offer one byte per burst; there the command must work.
 * Time is virtual, so these cases run instantly.
 */
#include <stdio.h>
#include <string.h>

#include "../src/tis.h"

enum fault {
	F_NONE,
	F_NEVER_COMPLETE,
	F_RSP_OVERSIZE,
	F_DATAAVAIL_STUCK,
	F_EXPECT_EARLY,
	F_BURST_ZERO,
	F_NO_LOCALITY,
	F_SLOW_LOCALITY,   /* locality granted 700 ms after the request */
	F_SLOW_READY,      /* commandReady 1900 ms after it was asked for */
	F_SLOW_VALID,      /* stsValid clear for 190 ms after each FIFO access */
	F_BURST_ONE,       /* burstCount 0 for 25 ms after each FIFO access, then 1 */
	F_SLOW_EXEC,       /* the command takes 1900 ms */
};

#define MS 1000u

enum state { IDLE, READY, RECEPTION, EXECUTION, COMPLETION };

static struct model {
	enum fault fault;
	enum state st;
	int active;
	uint8_t cmd[256];
	size_t cmd_len, cmd_expected;
	uint8_t rsp[64];
	size_t rsp_len, rsp_off;
	uint64_t now;
	uint64_t active_at, ready_at, valid_at, burst_at, done_at;
	int fault_armed;  /* fault applies to the next command only */
} m;

static int slow(enum fault f) { return m.fault_armed && m.fault == f; }

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static void complete(void)
{
	size_t n = 10 + 4;
	memset(m.rsp, 0, sizeof m.rsp);
	m.rsp[0] = 0x80; m.rsp[1] = 0x01;
	if (m.fault_armed && m.fault == F_RSP_OVERSIZE)
		n = 60000;  /* lies about its size */
	m.rsp[2] = (uint8_t)(n >> 24); m.rsp[3] = (uint8_t)(n >> 16);
	m.rsp[4] = (uint8_t)(n >> 8);  m.rsp[5] = (uint8_t)n;
	m.rsp_len = 14;
	m.rsp_off = 0;
	m.st = COMPLETION;
}

static void fifo_touched(void)
{
	m.valid_at = m.now + 190 * MS;
	m.burst_at = m.now + 25 * MS;
}

static uint8_t sts_byte(void)
{
	uint8_t s = TIS_STS_VALID;
	if (m.st == EXECUTION && slow(F_SLOW_EXEC) && m.now >= m.done_at)
		complete();
	if (slow(F_SLOW_VALID) && m.now < m.valid_at)
		return 0;  /* nothing else in the register is valid yet */
	switch (m.st) {
	case READY:
		if (!(slow(F_SLOW_READY) && m.now < m.ready_at))
			s |= TIS_STS_COMMAND_READY;
		break;
	case RECEPTION:
		if (m.cmd_len < m.cmd_expected || m.cmd_len < 6)
			s |= TIS_STS_EXPECT;
		if (m.fault_armed && m.fault == F_EXPECT_EARLY && m.cmd_len >= 4)
			s &= (uint8_t)~TIS_STS_EXPECT;
		break;
	case COMPLETION:
		if (m.rsp_off < m.rsp_len || (m.fault_armed && m.fault == F_DATAAVAIL_STUCK))
			s |= TIS_STS_DATA_AVAIL;
		break;
	default: break;
	}
	return s;
}

static uint32_t burst(void)
{
	if (m.fault_armed && m.fault == F_BURST_ZERO)
		return 0;
	if (slow(F_BURST_ONE))
		return m.now < m.burst_at ? 0 : 1;
	if (slow(F_SLOW_VALID) && m.now < m.valid_at)
		return 0;
	return 8;
}

static uint8_t rd8(void *c, uint32_t a)
{
	uint32_t r = a - TIS_BASE_DEFAULT;
	(void)c;
	switch (r) {
	case TIS_REG_ACCESS:
		return TIS_ACCESS_VALID |
		       (m.active && !(slow(F_SLOW_LOCALITY) && m.now < m.active_at) ? TIS_ACCESS_ACTIVE : 0);
	case TIS_REG_STS:
		return sts_byte();
	case TIS_REG_DATA_FIFO:
		fifo_touched();
		if (m.st == COMPLETION && m.rsp_off < m.rsp_len)
			return m.rsp[m.rsp_off++];
		return 0xFF;
	case TIS_REG_RID:
		return 0x01;
	}
	return 0;
}

static uint32_t rd32(void *c, uint32_t a)
{
	uint32_t r = a - TIS_BASE_DEFAULT;
	if (r == TIS_REG_STS)
		return sts_byte() | burst() << 8;
	if (r == TIS_REG_DID_VID)
		return 0x0001AB1Eu;
	return rd8(c, a);
}

static void wr8(void *c, uint32_t a, uint8_t v)
{
	uint32_t r = a - TIS_BASE_DEFAULT;
	(void)c;
	if (r == TIS_REG_ACCESS) {
		if (v & TIS_ACCESS_REQUEST_USE && !(m.fault_armed && m.fault == F_NO_LOCALITY)) {
			if (!m.active)
				m.active_at = m.now + 700 * MS;
			m.active = 1;
		}
		if (v & TIS_ACCESS_ACTIVE)
			m.active = 0;
	} else if (r == TIS_REG_STS) {
		if (v & TIS_STS_COMMAND_READY) {
			/* commandReady aborts whatever is going on and ends the faulty command */
			if (m.st != IDLE && m.st != READY)
				m.fault_armed = 0;
			if (m.st != READY)
				m.ready_at = m.now + 1900 * MS;
			m.st = READY;
			m.cmd_len = m.rsp_len = m.rsp_off = 0;
			m.cmd_expected = 0;
		}
		if (v & TIS_STS_GO && m.st == RECEPTION) {
			m.st = EXECUTION;
			m.done_at = m.now + 1900 * MS;
			if (!(m.fault_armed && m.fault == F_NEVER_COMPLETE) && !slow(F_SLOW_EXEC))
				complete();
		}
	} else if (r == TIS_REG_DATA_FIFO) {
		fifo_touched();
		if (m.st == READY)
			m.st = RECEPTION;
		if (m.st == RECEPTION && m.cmd_len < sizeof m.cmd) {
			m.cmd[m.cmd_len++] = v;
			if (m.cmd_len == 6)
				m.cmd_expected = be32(m.cmd + 2);
		}
	}
}

static uint64_t now_us(void *c) { (void)c; return m.now; }
static void sleep_us(void *c, uint32_t us) { (void)c; m.now += us; }

static const struct tis_ops ops = { rd8, rd32, wr8, now_us, sleep_us, NULL }; /* polls */

static const uint8_t get_random[12] = { 0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x7B, 0, 8 };

static int run(struct tis *t, uint64_t *elapsed_ms)
{
	uint8_t rsp[256];
	size_t n;
	uint64_t t0 = m.now;
	int rc = tis_transmit(t, get_random, sizeof get_random, rsp, sizeof rsp, &n, 2000);
	*elapsed_ms = (m.now - t0) / 1000;
	return rc;
}

int main(void)
{
	static const struct { enum fault f; const char *name; int want; } cases[] = {
		{ F_NONE, "healthy TPM", TIS_OK },
		{ F_NEVER_COMPLETE, "TPM never finishes the command", TIS_ETIMEDOUT },
		{ F_RSP_OVERSIZE, "response size field larger than buffer", TIS_ENOSPC },
		{ F_DATAAVAIL_STUCK, "dataAvail still set after full response", TIS_EPROTO },
		{ F_EXPECT_EARLY, "TPM stops expecting bytes too early", TIS_EPROTO },
		{ F_BURST_ZERO, "burstCount stays zero", TIS_ETIMEDOUT },
		{ F_NO_LOCALITY, "locality never granted", TIS_ETIMEDOUT },
		{ F_SLOW_LOCALITY, "locality granted after 700 ms", TIS_OK },
		{ F_SLOW_READY, "commandReady after 1900 ms", TIS_OK },
		{ F_SLOW_VALID, "stsValid 190 ms after each FIFO access", TIS_OK },
		{ F_BURST_ONE, "one byte per burst, 25 ms apart", TIS_OK },
		{ F_SLOW_EXEC, "command takes 1900 ms", TIS_OK },
	};
	int failures = 0;

	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct tis t;
		uint64_t ms, ms2;
		int rc, rc2;
		memset(&m, 0, sizeof m);
		m.fault = cases[i].f;
		/* locality faults apply after init */
		m.fault_armed = cases[i].f == F_NO_LOCALITY || cases[i].f == F_SLOW_LOCALITY ? 0 : 1;
		if (tis_init(&t, &ops, NULL, TIS_BASE_DEFAULT, 0) != TIS_OK) {
			printf("FAIL %-42s init failed\n", cases[i].name);
			failures++;
			continue;
		}
		if (cases[i].f == F_NO_LOCALITY || cases[i].f == F_SLOW_LOCALITY) {
			tis_release_locality(&t);
			m.fault_armed = 1;
		}
		rc = run(&t, &ms);
		m.fault_armed = 0;  /* the next command must work again */
		rc2 = run(&t, &ms2);
		int ok = rc == cases[i].want && rc2 == TIS_OK;
		printf("%s %-42s -> %-28s after %5llu ms; next command: %s\n", ok ? "PASS" : "FAIL",
		       cases[i].name, tis_strerror(rc), (unsigned long long)ms,
		       rc2 == TIS_OK ? "ok" : tis_strerror(rc2));
		failures += !ok;
	}
	printf(failures ? "FAILED %d\n" : "ALL PASS\n", failures);
	return failures != 0;
}
