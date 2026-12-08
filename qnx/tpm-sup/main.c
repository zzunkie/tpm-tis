/*
 * tpm-sup: keep the tpm-tis driver running.
 *
 * Starts the driver, waits for it to exit and starts it again at once when a
 * signal ended it or it stopped cleanly (exit status 0, after SIGTERM). If it
 * exits with an error (it could not start) or dies within 10 ms of starting,
 * the next start waits (100 ms, doubling up to 2 s), so a driver that cannot
 * start does not spin.
 *
 * An update installs a new build of the driver, writes its path to
 *   /dev/shmem/at/tpm-tis.path    (empty: the path given on the command line)
 * and sends the running driver SIGTERM; the next start uses that path.
 *
 * The driver's arguments are read again before every start from
 *   /dev/shmem/at/tpm-tis.board   board options, e.g. -b 0x0c000000
 *   /dev/shmem/at/tpm-tis.args    fault-injection options for test runs
 * and, when a system security policy is in force, the driver is started with
 * the type named in /dev/shmem/at/tpm-tis.type (tpm_t), through
 * secpol_posix_spawnattr_settypeid(). Under the policy this program runs as
 * tpmsup_t, whose rules allow it to spawn and to give a child the type tpm_t.
 *
 * Usage: tpm-sup [driver path, default /proc/boot/tpm-tis]
 */
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <secpol/secpol.h>

#define DIR "/dev/shmem/at/"
#define MAX_ARGS 32

extern char **environ;

static size_t read_words(const char *path, char *buf, size_t len, char **argv, size_t max)
{
	FILE *f = fopen(path, "r");
	size_t n = 0, got;
	char *p, *save;

	buf[0] = '\0';
	if (f) {
		got = fread(buf, 1, len - 1, f);
		buf[got] = '\0';
		fclose(f);
	}
	for (p = strtok_r(buf, " \t\n", &save); p && n < max; p = strtok_r(NULL, " \t\n", &save))
		argv[n++] = p;
	return n;
}

static double now_s(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
	const char *driver = argc > 1 ? argv[1] : "/proc/boot/tpm-tis";
	char board[256], args[256], type[64], path[256];
	char *dargv[MAX_ARGS + 2];
	unsigned backoff_ms = 0;

	for (;;) {
		posix_spawnattr_t attr;
		size_t n = 0;
		char *tv[1];
		double started;
		pid_t pid;
		int rc, status;

		const char *drv = driver;
		char *pv[1];

		if (read_words(DIR "tpm-tis.path", path, sizeof path, pv, 1) == 1)
			drv = pv[0];
		dargv[n++] = (char *)drv;
		n += read_words(DIR "tpm-tis.board", board, sizeof board, dargv + n, MAX_ARGS / 2);
		n += read_words(DIR "tpm-tis.args", args, sizeof args, dargv + n, MAX_ARGS / 2);
		dargv[n] = NULL;

		posix_spawnattr_init(&attr);
		if (read_words(DIR "tpm-tis.type", type, sizeof type, tv, 1) == 1 &&
		    secpol_posix_spawnattr_settypeid(NULL, &attr, tv[0], SECPOL_TYPE_NAME) == -1)
			fprintf(stderr, "tpm-sup: cannot start the driver as %s\n", tv[0]);
		started = now_s();
		rc = posix_spawn(&pid, drv, NULL, &attr, dargv, environ);
		posix_spawnattr_destroy(&attr);
		if (rc != 0) {
			fprintf(stderr, "tpm-sup: %s: %s\n", drv, strerror(rc));
		} else {
			while (waitpid(pid, &status, 0) == -1 && errno == EINTR)
				;
			if (WIFSIGNALED(status))
				fprintf(stderr, "tpm-sup: tpm-tis %d ended by signal %d\n", (int)pid, WTERMSIG(status));
			else if (WIFEXITED(status) && WEXITSTATUS(status) != 0)
				fprintf(stderr, "tpm-sup: tpm-tis %d exited with status %d\n", (int)pid, WEXITSTATUS(status));
		}

		if (rc == 0 && (WIFSIGNALED(status) || (WIFEXITED(status) && WEXITSTATUS(status) == 0)) &&
		    now_s() - started >= 0.01) {
			backoff_ms = 0;
		} else {
			backoff_ms = backoff_ms ? (backoff_ms * 2 > 2000 ? 2000 : backoff_ms * 2) : 100;
			usleep(backoff_ms * 1000);
		}
	}
}
