#ifndef TPM_DEVCTL_H
#define TPM_DEVCTL_H

#include <devctl.h>
#include <stdint.h>

struct tpm_info {
	uint32_t did_vid;
	uint32_t interface_id;
	uint32_t locality;
	uint32_t n_commands;
	uint32_t n_errors;
	uint8_t  rid;
	uint8_t  reserved[3];
	uint64_t last_cmd_us;
	uint64_t max_cmd_us;
};

#define DCMD_TPM_GET_INFO __DIOF(_DCMD_MISC, 0x701, struct tpm_info)
#define DCMD_TPM_CANCEL   __DION(_DCMD_MISC, 0x702)

#endif
