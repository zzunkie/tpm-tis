/*
 * Minimal hand-marshalled TPM 2.0 commands used by the driver self-test and
 * the boot-time measurement agent. Everything else goes through tpm2-tss.
 */
#ifndef TPM_CMD_H
#define TPM_CMD_H

#include <stdint.h>
#include "tis.h"

#define TPM_SU_CLEAR       0x0000u
#define TPM_SU_STATE       0x0001u
#define TPM_ALG_SHA256     0x000Bu
#define TPM_RC_SUCCESS     0x000u
#define TPM_RC_INITIALIZE  0x100u

/*
 * Each function returns a transport status (TIS_OK or a TIS_E* value) and
 * stores the TPM response code in *trc.
 */
int tpm_startup(struct tis *t, uint16_t type, uint32_t *trc);
int tpm_self_test(struct tis *t, int full, uint32_t *trc);
int tpm_get_random(struct tis *t, uint8_t *out, uint16_t n, uint16_t *got, uint32_t *trc);
int tpm_pcr_read_sha256(struct tis *t, uint32_t pcr, uint8_t out[32], uint32_t *update_counter,
                        uint32_t *trc);
int tpm_pcr_extend_sha256(struct tis *t, uint32_t pcr, const uint8_t digest[32], uint32_t *trc);

#endif
