/*
 * Host self-test for the TIS driver core against QEMU tpm-tis + swtpm.
 * Prints one key=value line per result so run-qtest.sh can check them.
 * With TIS_IRQ=<n> in the environment, the core waits on ISA IRQ n (QEMU's
 * IOAPIC input, intercepted through qtest) instead of polling.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/tis.h"
#include "../src/tpm_cmd.h"
#include "qtest_ops.h"

static void hex(const char *key, const uint8_t *p, size_t n)
{
	printf("%s=", key);
	for (size_t i = 0; i < n; i++)
		printf("%02x", p[i]);
	printf("\n");
}

static void check(const char *what, int rc, uint32_t trc, int allow_init)
{
	if (rc != TIS_OK) {
		printf("FAIL %s transport=%s\n", what, tis_strerror(rc));
		exit(1);
	}
	if (trc != TPM_RC_SUCCESS && !(allow_init && trc == TPM_RC_INITIALIZE)) {
		printf("FAIL %s tpm_rc=0x%03x\n", what, trc);
		exit(1);
	}
}

int main(int argc, char **argv)
{
	struct tis t;
	uint32_t trc = 0, ctr = 0;
	uint8_t rnd[64], before[32], after[32], digest[32];
	uint16_t got = 0;
	int rc;
	unsigned pcr = 16;

	if (argc < 2) {
		fprintf(stderr, "usage: %s <qtest-socket> [digest-hex]\n", argv[0]);
		return 2;
	}
	qtest_connect(argv[1]);
	if (getenv("TIS_IRQ"))
		qtest_intercept_irq("ioapic", atoi(getenv("TIS_IRQ")));

	rc = tis_init(&t, &qtest_tis_ops, NULL, TIS_BASE_DEFAULT, 0);
	if (rc != TIS_OK) {
		printf("FAIL init %s\n", tis_strerror(rc));
		return 1;
	}
	if (getenv("TIS_IRQ") && (rc = tis_enable_irq(&t)) != TIS_OK) {
		printf("FAIL enable_irq %s\n", tis_strerror(rc));
		return 1;
	}
	printf("did_vid=0x%08x rid=0x%02x intf_caps=0x%08x interface_id=0x%08x\n",
	       t.did_vid, t.rid, t.intf_caps, t.interface_id);

	rc = tpm_startup(&t, TPM_SU_CLEAR, &trc);
	check("startup", rc, trc, 1);
	printf("startup_rc=0x%03x\n", trc);

	rc = tpm_self_test(&t, 1, &trc);
	check("self_test", rc, trc, 0);

	rc = tpm_get_random(&t, rnd, 32, &got, &trc);
	check("get_random", rc, trc, 0);
	hex("random", rnd, got);

	rc = tpm_pcr_read_sha256(&t, pcr, before, &ctr, &trc);
	check("pcr_read", rc, trc, 0);
	hex("pcr16_before", before, 32);

	memset(digest, 0xA5, sizeof digest);
	if (argc >= 3 && strlen(argv[2]) == 64) {
		for (int i = 0; i < 32; i++) {
			unsigned v;
			sscanf(argv[2] + 2 * i, "%2x", &v);
			digest[i] = (uint8_t)v;
		}
	}
	hex("extend_digest", digest, 32);
	rc = tpm_pcr_extend_sha256(&t, pcr, digest, &trc);
	check("pcr_extend", rc, trc, 0);

	rc = tpm_pcr_read_sha256(&t, pcr, after, &ctr, &trc);
	check("pcr_read_after", rc, trc, 0);
	hex("pcr16_after", after, 32);

	printf("commands=%u errors=%u mmio_ops=%llu\n", t.n_commands, t.n_errors,
	       (unsigned long long)qtest_mmio_ops_count);
	if (t.irq)
		printf("irq_waits=%llu irq_wakeups=%llu\n", (unsigned long long)qtest_irq_waits,
		       (unsigned long long)qtest_irq_wakeups);
	printf("OK\n");
	return 0;
}
