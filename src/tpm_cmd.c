#include <string.h>
#include "tpm_cmd.h"

#define TPM_ST_NO_SESSIONS 0x8001u
#define TPM_ST_SESSIONS    0x8002u
#define TPM_RS_PW          0x40000009u

#define TPM_CC_STARTUP     0x00000144u
#define TPM_CC_SELF_TEST   0x00000143u
#define TPM_CC_GET_RANDOM  0x0000017Bu
#define TPM_CC_PCR_READ    0x0000017Eu
#define TPM_CC_PCR_EXTEND  0x00000182u

#define CMD_TIMEOUT_MS 120000u

struct buf {
	uint8_t d[512];
	size_t n;
};

static void put8(struct buf *b, uint8_t v)  { b->d[b->n++] = v; }
static void put16(struct buf *b, uint16_t v) { put8(b, (uint8_t)(v >> 8)); put8(b, (uint8_t)v); }
static void put32(struct buf *b, uint32_t v) { put16(b, (uint16_t)(v >> 16)); put16(b, (uint16_t)v); }
static void putn(struct buf *b, const uint8_t *p, size_t n) { memcpy(b->d + b->n, p, n); b->n += n; }

static uint16_t get16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t get32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void begin(struct buf *b, uint16_t tag, uint32_t cc)
{
	b->n = 0;
	put16(b, tag);
	put32(b, 0); /* size, patched in finish() */
	put32(b, cc);
}

static void finish(struct buf *b)
{
	uint32_t n = (uint32_t)b->n;
	b->d[2] = (uint8_t)(n >> 24);
	b->d[3] = (uint8_t)(n >> 16);
	b->d[4] = (uint8_t)(n >> 8);
	b->d[5] = (uint8_t)n;
}

static int run(struct tis *t, struct buf *cmd, uint8_t *rsp, size_t rsp_max, size_t *rsp_len,
               uint32_t *trc)
{
	int rc;
	finish(cmd);
	rc = tis_transmit(t, cmd->d, cmd->n, rsp, rsp_max, rsp_len, CMD_TIMEOUT_MS);
	if (rc != TIS_OK)
		return rc;
	*trc = get32(rsp + 6);
	return TIS_OK;
}

int tpm_startup(struct tis *t, uint16_t type, uint32_t *trc)
{
	struct buf c;
	uint8_t r[64];
	size_t rn;
	begin(&c, TPM_ST_NO_SESSIONS, TPM_CC_STARTUP);
	put16(&c, type);
	return run(t, &c, r, sizeof r, &rn, trc);
}

int tpm_self_test(struct tis *t, int full, uint32_t *trc)
{
	struct buf c;
	uint8_t r[64];
	size_t rn;
	begin(&c, TPM_ST_NO_SESSIONS, TPM_CC_SELF_TEST);
	put8(&c, full ? 1 : 0);
	return run(t, &c, r, sizeof r, &rn, trc);
}

int tpm_get_random(struct tis *t, uint8_t *out, uint16_t n, uint16_t *got, uint32_t *trc)
{
	struct buf c;
	uint8_t r[128];
	size_t rn;
	int rc;
	uint16_t sz;

	if (n > 64)
		n = 64;
	begin(&c, TPM_ST_NO_SESSIONS, TPM_CC_GET_RANDOM);
	put16(&c, n);
	if ((rc = run(t, &c, r, sizeof r, &rn, trc)) != TIS_OK || *trc != TPM_RC_SUCCESS)
		return rc;
	if (rn < 12)
		return TIS_EPROTO;
	sz = get16(r + 10);
	if (sz > n || 12u + sz > rn)
		return TIS_EPROTO;
	memcpy(out, r + 12, sz);
	*got = sz;
	return TIS_OK;
}

int tpm_pcr_read_sha256(struct tis *t, uint32_t pcr, uint8_t out[32], uint32_t *update_counter,
                        uint32_t *trc)
{
	struct buf c;
	uint8_t r[128];
	size_t rn;
	int rc;
	uint8_t sel[3] = {0, 0, 0};

	if (pcr > 23)
		return TIS_EINVAL;
	sel[pcr / 8] = (uint8_t)(1u << (pcr % 8));
	begin(&c, TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ);
	put32(&c, 1);              /* TPML_PCR_SELECTION.count */
	put16(&c, TPM_ALG_SHA256); /* hash */
	put8(&c, 3);               /* sizeofSelect */
	putn(&c, sel, 3);
	if ((rc = run(t, &c, r, sizeof r, &rn, trc)) != TIS_OK || *trc != TPM_RC_SUCCESS)
		return rc;
	/* header(10) counter(4) selection(4+2+1+3) digests.count(4) size(2) digest(32) */
	if (rn < 62 || get32(r + 24) != 1 || get16(r + 28) != 32)
		return TIS_EPROTO;
	if (update_counter)
		*update_counter = get32(r + 10);
	memcpy(out, r + 30, 32);
	return TIS_OK;
}

int tpm_pcr_extend_sha256(struct tis *t, uint32_t pcr, const uint8_t digest[32], uint32_t *trc)
{
	struct buf c;
	uint8_t r[64];
	size_t rn;

	begin(&c, TPM_ST_SESSIONS, TPM_CC_PCR_EXTEND);
	put32(&c, pcr);       /* pcrHandle */
	put32(&c, 9);         /* authorizationSize */
	put32(&c, TPM_RS_PW); /* password session, empty auth */
	put16(&c, 0);         /* nonce */
	put8(&c, 0);          /* sessionAttributes */
	put16(&c, 0);         /* hmac */
	put32(&c, 1);         /* TPML_DIGEST_VALUES.count */
	put16(&c, TPM_ALG_SHA256);
	putn(&c, digest, 32);
	return run(t, &c, r, sizeof r, &rn, trc);
}
