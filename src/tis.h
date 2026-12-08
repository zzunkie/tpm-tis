/*
 * Portable TPM 2.0 FIFO (TIS) register-level driver core.
 *
 * Implements the FIFO interface of the TCG PC Client Platform TPM Profile
 * (PTP) specification. All register access goes through tis_ops, so the same
 * code runs inside the QNX resource manager (mmap_device_memory), in a host
 * test harness (QEMU qtest socket), or over an SPI transport later.
 */
#ifndef TPM_TIS_H
#define TPM_TIS_H

#include <stddef.h>
#include <stdint.h>

#define TIS_BASE_DEFAULT   0xFED40000u
#define TIS_LOCALITY_SIZE  0x1000u
#define TIS_MMIO_SIZE      0x5000u

/* Register offsets inside one locality window */
#define TIS_REG_ACCESS       0x000u
#define TIS_REG_INT_ENABLE   0x008u
#define TIS_REG_INT_VECTOR   0x00Cu
#define TIS_REG_INT_STATUS   0x010u
#define TIS_REG_INTF_CAPS    0x014u
#define TIS_REG_STS          0x018u
#define TIS_REG_DATA_FIFO    0x024u
#define TIS_REG_INTERFACE_ID 0x030u
#define TIS_REG_DID_VID      0xF00u
#define TIS_REG_RID          0xF04u

/* TPM_ACCESS bits */
#define TIS_ACCESS_ESTABLISHMENT 0x01u
#define TIS_ACCESS_REQUEST_USE   0x02u
#define TIS_ACCESS_PENDING_REQ   0x04u
#define TIS_ACCESS_SEIZE         0x08u
#define TIS_ACCESS_BEEN_SEIZED   0x10u
#define TIS_ACCESS_ACTIVE        0x20u
#define TIS_ACCESS_VALID         0x80u

/* TPM_STS low byte bits */
#define TIS_STS_RESPONSE_RETRY   0x02u
#define TIS_STS_SELFTEST_DONE    0x04u
#define TIS_STS_EXPECT           0x08u
#define TIS_STS_DATA_AVAIL       0x10u
#define TIS_STS_GO               0x20u
#define TIS_STS_COMMAND_READY    0x40u
#define TIS_STS_VALID            0x80u

/* TPM_INT_ENABLE and TPM_INT_STATUS bits (TPM_INTF_CAPABILITY uses the same
 * positions to say which interrupts the TPM supports) */
#define TIS_INT_DATA_AVAIL       0x01u
#define TIS_INT_STS_VALID        0x02u
#define TIS_INT_LOCALITY_CHANGE  0x04u
#define TIS_INT_POLARITY_MASK    0x18u
#define TIS_INT_COMMAND_READY    0x80u
#define TIS_INT_ALL              0x87u
#define TIS_INT_GLOBAL_ENABLE    0x80u /* bit 31, in the top byte of TPM_INT_ENABLE */

/* With interrupts on, a wait still reads the status register at least this
 * often, in case an edge was lost while the interrupt was masked. */
#define TIS_IRQ_RECHECK_MS       100u

#define TPM_HEADER_SIZE 10u

struct tis_ops {
	uint8_t  (*read8)(void *ctx, uint32_t addr);
	uint32_t (*read32)(void *ctx, uint32_t addr);
	void     (*write8)(void *ctx, uint32_t addr, uint8_t v);
	uint64_t (*now_us)(void *ctx);
	void     (*sleep_us)(void *ctx, uint32_t us);
	/* Optional: block until the TPM's interrupt fires or timeout_ms passes
	 * (TIS_OK or TIS_ETIMEDOUT). Used once tis_enable_irq() has succeeded. */
	int      (*wait_irq)(void *ctx, uint32_t timeout_ms);
};

struct tis_timeouts {
	uint32_t a_ms;  /* locality and register handshakes */
	uint32_t b_ms;  /* commandReady */
	uint32_t c_ms;  /* stsValid after FIFO access */
	uint32_t d_ms;  /* burstCount becoming non-zero */
};

struct tis {
	const struct tis_ops *ops;
	void *ctx;
	uint32_t base;        /* address of locality 0 as seen by ops */
	int locality;
	uint32_t did_vid;
	uint8_t rid;
	uint32_t intf_caps;
	uint32_t interface_id;
	struct tis_timeouts to;
	int irq;              /* waits sleep on the TPM's interrupt */
	/* counters for diagnostics */
	uint32_t n_commands;
	uint32_t n_errors;
};

enum {
	TIS_OK        = 0,
	TIS_ETIMEDOUT = -1,
	TIS_EPROTO    = -2,
	TIS_ENOSPC    = -3,
	TIS_ENODEV    = -4,
	TIS_EINVAL    = -5,
};

int  tis_init(struct tis *t, const struct tis_ops *ops, void *ctx,
              uint32_t base, int locality);
int  tis_request_locality(struct tis *t);

/*
 * Turn on the TPM interrupts it supports among dataAvail, stsValid,
 * localityChange and commandReady. From then on every wait sleeps in
 * ops->wait_irq() instead of polling. Call after tis_init().
 */
int  tis_enable_irq(struct tis *t);
void tis_release_locality(struct tis *t);

/*
 * Send one complete TPM command and read the complete response.
 * cmd_timeout_ms bounds the wait between tpmGo and dataAvail.
 */
int  tis_transmit(struct tis *t, const uint8_t *cmd, size_t cmd_len,
                  uint8_t *rsp, size_t rsp_max, size_t *rsp_len,
                  uint32_t cmd_timeout_ms);

/* Abort whatever the TPM is doing and return it to the idle state. */
int  tis_cancel(struct tis *t);

const char *tis_strerror(int err);

#endif
