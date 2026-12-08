/*
 * restart-probe: how long the TPM stack takes to serve commands again after
 * the TPM driver dies.
 *
 * Each round finds the tpm-tis driver process, kills it with SIGKILL, then
 * sends TPM2_GetRandom through the resource manager (tabrm) until one
 * succeeds, and records the time from the kill to that first good response.
 * The supervisor in at-tpm-start.sh restarts the driver; tabrm and this
 * client stay up the whole time. Before the kill rounds it measures the
 * normal command latency for comparison.
 *
 * With -i, it kills nothing and instead sends <count> TPM2_NV_Increment
 * commands to the NV counter <nv-index>, one at a time, and reports how many
 * succeeded. Run it while the driver is set to die after handing commands to
 * the TPM (tpm-tis -K): the counter then shows how many times the TPM really
 * ran them, so a command cut off and then sent again would show up as an
 * extra increment.
 *
 *   restart-probe [-n rounds] [-g gap_ms] [-T tcti] [-o report.json]
 *   restart-probe -i <nv-index> [-c count] [-v] [-T tcti]
 *
 * -v prints one line per increment as it completes (host/live.py shows them).
 * -R <bytes> follows each increment with a TPM2_GetRandom of that many bytes.
 * Several clients at once, each with its own size, show whether a response
 * ever reaches the wrong client: an increment's response is 19 bytes, and a
 * GetRandom's is 12 bytes plus the size asked for. With -R, -v lines start
 * with the counter's index, so the lines of several clients appended to one
 * file show the order in which their increments completed.
 *
 *   restart-probe -i <nv-index> -c <count> -R <bytes> [-v]
 */
#define _QNX_SOURCE
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <tss2/tss2_tcti.h>
#include <tss2/tss2_tctildr.h>

#define MAX_ROUNDS 200

static uint64_t now_ns(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* The driver's pid, from /proc/<pid>/exefile (the path it was started from). */
static pid_t driver_pid(void)
{
	DIR *d = opendir("/proc");
	struct dirent *e;
	pid_t found = -1;
	if (d == NULL)
		return -1;
	while (found < 0 && (e = readdir(d)) != NULL) {
		char path[64], exe[256];
		FILE *f;
		size_t n;
		if (e->d_name[0] < '1' || e->d_name[0] > '9')
			continue;
		snprintf(path, sizeof path, "/proc/%s/exefile", e->d_name);
		if ((f = fopen(path, "r")) == NULL)
			continue;
		n = fread(exe, 1, sizeof exe - 1, f);
		fclose(f);
		exe[n] = '\0';
		exe[strcspn(exe, "\n")] = '\0';
		n = strlen(exe);
		if (n >= 8 && strcmp(exe + n - 8, "/tpm-tis") == 0)
			found = (pid_t)atoi(e->d_name);
	}
	closedir(d);
	return found;
}

/* One command through the TCTI. Returns -1 if the TCTI or the TPM failed it,
 * 1 if the TPM answered TPM_RC_SUCCESS with a response of another size than
 * <want>, and 0 otherwise. */
static int transact(TSS2_TCTI_CONTEXT **ctx, const char *conf, const uint8_t *cmd, size_t n, size_t want)
{
	uint8_t rsp[64];
	size_t len = sizeof rsp;
	if (*ctx == NULL && Tss2_TctiLdr_Initialize(conf, ctx) != TSS2_RC_SUCCESS) {
		*ctx = NULL;
		return -1;
	}
	if (Tss2_Tcti_Transmit(*ctx, n, cmd) != TSS2_RC_SUCCESS ||
	    Tss2_Tcti_Receive(*ctx, &len, rsp, TSS2_TCTI_TIMEOUT_BLOCK) != TSS2_RC_SUCCESS) {
		Tss2_TctiLdr_Finalize(ctx); /* start the next try from a fresh connection */
		*ctx = NULL;
		return -1;
	}
	if (len < 10 || rsp[6] != 0 || rsp[7] != 0 || rsp[8] != 0 || rsp[9] != 0)
		return -1;
	return len == want ? 0 : 1;
}

/* One TPM2_GetRandom of <bytes> bytes (at most 32). */
static int get_random_n(TSS2_TCTI_CONTEXT **ctx, const char *conf, unsigned bytes)
{
	uint8_t cmd[] = {0x80, 0x01, 0, 0, 0, 0x0c, 0, 0, 0x01, 0x7b, 0, (uint8_t)bytes};
	return transact(ctx, conf, cmd, sizeof cmd, 12 + bytes);
}

static int get_random(TSS2_TCTI_CONTEXT **ctx, const char *conf)
{
	return get_random_n(ctx, conf, 8) == 0 ? 0 : -1;
}

/* One TPM2_NV_Increment of an NV counter whose auth value is empty (as
 * "attestd counter-define" makes it), authorised by the index itself with a
 * password session. Returns as transact() does; the response is 19 bytes. */
static int nv_increment(TSS2_TCTI_CONTEXT **ctx, const char *conf, uint32_t idx)
{
	uint8_t cmd[31] = {
		0x80, 0x02, 0, 0, 0, 31, 0, 0, 0x01, 0x34, /* TPM_ST_SESSIONS, size, TPM_CC_NV_Increment */
		0, 0, 0, 0, 0, 0, 0, 0,                     /* authHandle, nvIndex */
		0, 0, 0, 9,                                 /* authorization size */
		0x40, 0, 0, 0x09, 0, 0, 0x01, 0, 0,         /* TPM_RS_PW, no nonce, continueSession, empty hmac */
	};
	for (int k = 0; k < 2; k++) {
		cmd[10 + 4 * k] = (uint8_t)(idx >> 24);
		cmd[11 + 4 * k] = (uint8_t)(idx >> 16);
		cmd[12 + 4 * k] = (uint8_t)(idx >> 8);
		cmd[13 + 4 * k] = (uint8_t)idx;
	}
	return transact(ctx, conf, cmd, sizeof cmd, 19);
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return x < y ? -1 : x > y;
}

int main(int argc, char **argv)
{
	const char *conf = "libtcti_tabrm.so.1", *report = NULL;
	int rounds = 20, gap_ms = 500, count = 50, verbose = 0, rnd = 0, opt;
	long nv_index = -1;
	uint64_t rec[MAX_ROUNDS], lat[100];
	unsigned tries_total = 0, failed_rounds = 0;
	TSS2_TCTI_CONTEXT *ctx = NULL;
	FILE *out;

	while ((opt = getopt(argc, argv, "n:g:T:o:i:c:vR:")) != -1) {
		switch (opt) {
		case 'i': nv_index = strtol(optarg, NULL, 0); break;
		case 'c': count = atoi(optarg); break;
		case 'v': verbose = 1; break;
		case 'R': rnd = atoi(optarg); break;
		case 'n': rounds = atoi(optarg); break;
		case 'g': gap_ms = atoi(optarg); break;
		case 'T': conf = optarg; break;
		case 'o': report = optarg; break;
		default:
			fprintf(stderr, "usage: %s [-n rounds] [-g gap_ms] [-T tcti] [-o report] | -i nv-index [-c count] [-v] [-R bytes]\n", argv[0]);
			return 2;
		}
	}
	if (rounds < 1 || rounds > MAX_ROUNDS)
		rounds = 20;

	if (rnd < 0 || rnd > 32)
		rnd = 0;
	if (nv_index >= 0) {
		int ok = 0, wrong = 0, rok = 0, rwrong = 0;
		for (int i = 0; i < count; i++) {
			int r = nv_increment(&ctx, conf, (uint32_t)nv_index);
			ok += r == 0;
			wrong += r == 1;
			if (verbose) {
				if (rnd)
					printf("0x%08lx ", (unsigned long)nv_index);
				printf("increment %d: %s\n", i + 1, r == 0 ? "ok" : r == 1 ? "wrong response" : "error");
				fflush(stdout);
			}
			if (rnd) {
				r = get_random_n(&ctx, conf, (unsigned)rnd);
				rok += r == 0;
				rwrong += r == 1;
			}
		}
		if (ctx != NULL)
			Tss2_TctiLdr_Finalize(&ctx);
		if (rnd)
			printf("0x%08lx ", (unsigned long)nv_index);
		printf("{\"nv_increments_sent\": %d, \"ok\": %d, \"failed\": %d", count, ok, count - ok - wrong);
		if (wrong)
			printf(", \"wrong_response\": %d", wrong);
		if (rnd)
			printf(", \"getrandom_sent\": %d, \"getrandom_ok\": %d, \"getrandom_failed\": %d, "
			       "\"getrandom_wrong_response\": %d", count, rok, count - rok - rwrong, rwrong);
		printf("}\n");
		return 0;
	}

	/* Normal latency: 100 commands with the driver left alone. */
	for (int i = 0; i < 100; i++) {
		uint64_t t0 = now_ns();
		if (get_random(&ctx, conf) != 0) {
			fprintf(stderr, "restart-probe: the TPM stack is not answering\n");
			return 1;
		}
		lat[i] = now_ns() - t0;
	}

	for (int r = 0; r < rounds; r++) {
		pid_t pid = driver_pid();
		uint64_t t0, deadline;
		unsigned tries = 0;
		if (pid < 0) {
			fprintf(stderr, "restart-probe: no tpm-tis process\n");
			return 1;
		}
		t0 = now_ns();
		kill(pid, SIGKILL);
		deadline = t0 + 10000000000ull;
		for (;;) {
			tries++;
			if (get_random(&ctx, conf) == 0)
				break;
			if (now_ns() > deadline) {
				failed_rounds++;
				break;
			}
			usleep(1000);
		}
		rec[r] = now_ns() - t0;
		tries_total += tries;
		usleep((useconds_t)gap_ms * 1000u);
	}
	if (ctx != NULL)
		Tss2_TctiLdr_Finalize(&ctx);

	qsort(lat, 100, sizeof lat[0], cmp_u64);
	qsort(rec, (size_t)rounds, sizeof rec[0], cmp_u64);
	out = report ? fopen(report, "w") : stdout;
	if (out == NULL)
		out = stdout;
	fprintf(out,
	        "{\"command_latency_ms\": {\"p50\": %.2f, \"p99\": %.2f, \"max\": %.2f}, "
	        "\"kills\": %d, \"recovered\": %d, \"recovery_ms\": {\"min\": %.1f, \"p50\": %.1f, "
	        "\"max\": %.1f}, \"commands_tried_after_kills\": %u}\n",
	        lat[49] / 1e6, lat[98] / 1e6, lat[99] / 1e6, rounds, rounds - (int)failed_rounds,
	        rec[0] / 1e6, rec[rounds / 2] / 1e6, rec[rounds - 1] / 1e6, tries_total);
	if (out != stdout)
		fclose(out);
	return failed_rounds ? 1 : 0;
}
