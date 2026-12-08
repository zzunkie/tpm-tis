/*
 * Portable TPM 2.0 FIFO (TIS) register-level driver core.
 * See tis.h. Follows the FIFO protocol of the TCG PC Client Platform TPM
 * Profile specification: commandReady, burst-count paced FIFO writes with
 * Expect checks, tpmGo, the wait for dataAvail and burst-count paced reads.
 * Waits sleep on the TPM's interrupt when the platform provides one
 * (tis_enable_irq) and poll the status register otherwise.
 */
#include "tis.h"

#define REG(t, r) ((t)->base + (uint32_t)(t)->locality * TIS_LOCALITY_SIZE + (r))

static const struct tis_timeouts default_timeouts = {
	.a_ms = 750, .b_ms = 2000, .c_ms = 750, .d_ms = 750,
};

static uint8_t rd8(struct tis *t, uint32_t r)  { return t->ops->read8(t->ctx, REG(t, r)); }
static uint32_t rd32(struct tis *t, uint32_t r) { return t->ops->read32(t->ctx, REG(t, r)); }
static void wr8(struct tis *t, uint32_t r, uint8_t v) { t->ops->write8(t->ctx, REG(t, r), v); }

static uint64_t now_ms(struct tis *t) { return t->ops->now_us(t->ctx) / 1000u; }

/*
 * Between two reads of a register: sleep on the interrupt and clear what fired,
 * or, without interrupts, sleep 10 us doubling up to 1 ms.
 */
static void pause_until(struct tis *t, uint64_t deadline, uint32_t *delay)
{
	if (t->irq) {
		uint64_t now = now_ms(t);
		uint64_t left = deadline > now ? deadline - now : 0;
		(void)t->ops->wait_irq(t->ctx, left < TIS_IRQ_RECHECK_MS ? (uint32_t)left : TIS_IRQ_RECHECK_MS);
		wr8(t, TIS_REG_INT_STATUS, TIS_INT_ALL);
		return;
	}
	t->ops->sleep_us(t->ctx, *delay);
	if (*delay < 1000)
		*delay *= 2;
}

/* Read a register until (value & mask) == want or the timeout expires. */
static int wait_reg(struct tis *t, uint32_t reg, uint8_t mask, uint8_t want, uint32_t timeout_ms)
{
	uint64_t deadline = now_ms(t) + timeout_ms;
	uint32_t delay = 10;
	for (;;) {
		uint8_t v = rd8(t, reg);
		if ((v & mask) == want)
			return TIS_OK;
		if (now_ms(t) >= deadline)
			return TIS_ETIMEDOUT;
		pause_until(t, deadline, &delay);
	}
}

static int wait_access(struct tis *t, uint8_t mask, uint8_t want, uint32_t timeout_ms)
{
	return wait_reg(t, TIS_REG_ACCESS, mask, want, timeout_ms);
}

static int wait_sts(struct tis *t, uint8_t mask, uint8_t want, uint32_t timeout_ms)
{
	return wait_reg(t, TIS_REG_STS, mask, want, timeout_ms);
}

static int burst_count(struct tis *t, uint32_t *out)
{
	uint64_t deadline = now_ms(t) + t->to.d_ms;
	for (;;) {
		uint32_t sts = rd32(t, TIS_REG_STS);
		uint32_t burst = (sts >> 8) & 0xFFFFu;
		if (burst) {
			*out = burst;
			return TIS_OK;
		}
		if (now_ms(t) >= deadline)
			return TIS_ETIMEDOUT;
		t->ops->sleep_us(t->ctx, 50);
	}
}

const char *tis_strerror(int err)
{
	switch (err) {
	case TIS_OK:        return "ok";
	case TIS_ETIMEDOUT: return "timed out waiting for TPM";
	case TIS_EPROTO:    return "TPM FIFO protocol violation";
	case TIS_ENOSPC:    return "response larger than buffer";
	case TIS_ENODEV:    return "no TPM at this address";
	case TIS_EINVAL:    return "invalid argument";
	default:            return "unknown error";
	}
}

int tis_request_locality(struct tis *t)
{
	uint8_t v = rd8(t, TIS_REG_ACCESS);
	if ((v & (TIS_ACCESS_ACTIVE | TIS_ACCESS_VALID)) ==
	    (TIS_ACCESS_ACTIVE | TIS_ACCESS_VALID))
		return TIS_OK;
	wr8(t, TIS_REG_ACCESS, TIS_ACCESS_REQUEST_USE);
	return wait_access(t, TIS_ACCESS_ACTIVE | TIS_ACCESS_VALID,
	                   TIS_ACCESS_ACTIVE | TIS_ACCESS_VALID, t->to.a_ms);
}

void tis_release_locality(struct tis *t)
{
	/* Writing activeLocality relinquishes the locality. */
	wr8(t, TIS_REG_ACCESS, TIS_ACCESS_ACTIVE);
}

int tis_init(struct tis *t, const struct tis_ops *ops, void *ctx,
             uint32_t base, int locality)
{
	if (!t || !ops || locality < 0 || locality > 4)
		return TIS_EINVAL;
	t->ops = ops;
	t->ctx = ctx;
	t->base = base;
	t->locality = locality;
	t->to = default_timeouts;
	t->irq = 0;
	t->n_commands = 0;
	t->n_errors = 0;

	t->did_vid = rd32(t, TIS_REG_DID_VID);
	if (t->did_vid == 0xFFFFFFFFu || t->did_vid == 0)
		return TIS_ENODEV;
	t->rid = rd8(t, TIS_REG_RID);
	t->intf_caps = rd32(t, TIS_REG_INTF_CAPS);
	t->interface_id = rd32(t, TIS_REG_INTERFACE_ID);

	/* Interrupts stay off until tis_enable_irq(). */
	t->ops->write8(t->ctx, REG(t, TIS_REG_INT_ENABLE + 3), 0);

	return tis_request_locality(t);
}

int tis_enable_irq(struct tis *t)
{
	uint8_t want = (uint8_t)(t->intf_caps & TIS_INT_ALL);

	if (!t->ops->wait_irq || !want)
		return TIS_EINVAL;
	/* Clear anything left from an earlier driver before the line is used,
	 * keep the polarity the platform set, then enable. The TPM accepts these
	 * writes only from the active locality, which tis_init() requested. */
	wr8(t, TIS_REG_INT_STATUS, TIS_INT_ALL);
	wr8(t, TIS_REG_INT_ENABLE, (uint8_t)((rd8(t, TIS_REG_INT_ENABLE) & TIS_INT_POLARITY_MASK) | want));
	wr8(t, TIS_REG_INT_ENABLE + 3, TIS_INT_GLOBAL_ENABLE);
	t->irq = 1;
	return TIS_OK;
}

static int go_ready(struct tis *t)
{
	if (rd8(t, TIS_REG_STS) & TIS_STS_COMMAND_READY)
		return TIS_OK;
	wr8(t, TIS_REG_STS, TIS_STS_COMMAND_READY);
	return wait_sts(t, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY, t->to.b_ms);
}

int tis_cancel(struct tis *t)
{
	/* Writing commandReady while a command executes aborts it. */
	wr8(t, TIS_REG_STS, TIS_STS_COMMAND_READY);
	return wait_sts(t, TIS_STS_COMMAND_READY, TIS_STS_COMMAND_READY, t->to.b_ms);
}

static int write_fifo(struct tis *t, const uint8_t *cmd, size_t len)
{
	size_t sent = 0;
	int rc;

	/* All bytes except the last, paced by burstCount. */
	while (sent < len - 1) {
		uint32_t burst;
		if ((rc = burst_count(t, &burst)) != TIS_OK)
			return rc;
		while (burst-- && sent < len - 1)
			wr8(t, TIS_REG_DATA_FIFO, cmd[sent++]);
		if ((rc = wait_sts(t, TIS_STS_VALID, TIS_STS_VALID, t->to.c_ms)) != TIS_OK)
			return rc;
		if (!(rd8(t, TIS_REG_STS) & TIS_STS_EXPECT))
			return TIS_EPROTO; /* TPM thinks the command is complete too early */
	}

	wr8(t, TIS_REG_DATA_FIFO, cmd[sent]);
	if ((rc = wait_sts(t, TIS_STS_VALID, TIS_STS_VALID, t->to.c_ms)) != TIS_OK)
		return rc;
	if (rd8(t, TIS_REG_STS) & TIS_STS_EXPECT)
		return TIS_EPROTO; /* TPM still expects bytes: size field mismatch */
	return TIS_OK;
}

static int read_fifo(struct tis *t, uint8_t *buf, size_t want)
{
	size_t got = 0;
	int rc;
	while (got < want) {
		uint32_t burst;
		if ((rc = wait_sts(t, TIS_STS_VALID | TIS_STS_DATA_AVAIL,
		                   TIS_STS_VALID | TIS_STS_DATA_AVAIL, t->to.c_ms)) != TIS_OK)
			return rc;
		if ((rc = burst_count(t, &burst)) != TIS_OK)
			return rc;
		while (burst-- && got < want)
			buf[got++] = rd8(t, TIS_REG_DATA_FIFO);
	}
	return TIS_OK;
}

static uint32_t be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

int tis_transmit(struct tis *t, const uint8_t *cmd, size_t cmd_len,
                 uint8_t *rsp, size_t rsp_max, size_t *rsp_len,
                 uint32_t cmd_timeout_ms)
{
	int rc;
	uint32_t size;

	if (!cmd || cmd_len < TPM_HEADER_SIZE || !rsp || rsp_max < TPM_HEADER_SIZE ||
	    be32(cmd + 2) != cmd_len)
		return TIS_EINVAL;

	t->n_commands++;
	if ((rc = tis_request_locality(t)) != TIS_OK)
		goto fail;
	if ((rc = go_ready(t)) != TIS_OK)
		goto fail;
	if ((rc = write_fifo(t, cmd, cmd_len)) != TIS_OK)
		goto fail;

	wr8(t, TIS_REG_STS, TIS_STS_GO);

	if ((rc = wait_sts(t, TIS_STS_VALID | TIS_STS_DATA_AVAIL,
	                   TIS_STS_VALID | TIS_STS_DATA_AVAIL, cmd_timeout_ms)) != TIS_OK)
		goto fail;

	if ((rc = read_fifo(t, rsp, TPM_HEADER_SIZE)) != TIS_OK)
		goto fail;
	size = be32(rsp + 2);
	if (size < TPM_HEADER_SIZE) {
		rc = TIS_EPROTO;
		goto fail;
	}
	if (size > rsp_max) {
		rc = TIS_ENOSPC;
		goto fail;
	}
	if ((rc = read_fifo(t, rsp + TPM_HEADER_SIZE, size - TPM_HEADER_SIZE)) != TIS_OK)
		goto fail;

	/* The TPM must report no more data once the full response is read. */
	if ((rc = wait_sts(t, TIS_STS_VALID, TIS_STS_VALID, t->to.c_ms)) != TIS_OK)
		goto fail;
	if (rd8(t, TIS_REG_STS) & TIS_STS_DATA_AVAIL) {
		rc = TIS_EPROTO;
		goto fail;
	}

	wr8(t, TIS_REG_STS, TIS_STS_COMMAND_READY);
	*rsp_len = size;
	return TIS_OK;

fail:
	t->n_errors++;
	(void)tis_cancel(t);
	return rc;
}
