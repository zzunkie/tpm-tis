/*
 * ctrl-loop: stand-in for the device's real-time control task.
 *
 * Runs a periodic loop (default 1 kHz, SCHED_FIFO) and records how late each
 * cycle wakes up. Measurement, hashing and TPM traffic run in other processes
 * at lower priority; this program shows whether they ever disturb the loop.
 *
 *   ctrl-loop [-r hz] [-p prio] [-s seconds] [-m normal|safe] [-o report.json] [-v]
 *
 * -v prints one status line a second on stderr. The report gives exact
 * percentiles of the wake-up lateness over the whole run.
 *
 * In "safe" mode (quarantine boot) the loop still runs on time but only ever
 * commands the actuator to its safe state.
 *
 * On QNX each cycle arms a high-resolution timer (tolerance below the clock
 * tick, as in "High-resolution timers" in the QNX Programmer's Guide) for the
 * absolute start of the next period; it delivers a pulse to the loop's
 * channel at the loop's priority. Other systems use clock_nanosleep(), which
 * on QNX would wake on the 1 ms tick.
 */
#define _POSIX_C_SOURCE 200809L
#ifdef __QNXNTO__
#define _QNX_SOURCE /* pulses and timer tolerance are QNX extensions */
#endif
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __QNXNTO__
#include <sys/neutrino.h>
#include <sys/siginfo.h>
#endif

#define NBUCKETS 64  /* log2 histogram of lateness in microseconds */

static volatile sig_atomic_t stop;

static void on_signal(int s) { (void)s; stop = 1; }

static uint64_t ns(const struct timespec *t) { return (uint64_t)t->tv_sec * 1000000000ull + (uint64_t)t->tv_nsec; }

static void add_ns(struct timespec *t, uint64_t d)
{
	uint64_t v = ns(t) + d;
	t->tv_sec = (time_t)(v / 1000000000ull);
	t->tv_nsec = (long)(v % 1000000000ull);
}

static int bucket(uint64_t late_us)
{
	int b = 0;
	while (late_us > 1 && b < NBUCKETS - 1) {
		late_us >>= 1;
		b++;
	}
	return b;
}

/* The control law is a placeholder: a PI loop on a simulated first-order plant. */
struct plant {
	double y, integ;
};

static double step(struct plant *p, double setpoint, int safe, double dt)
{
	double u;
	if (safe) {
		u = 0.0;  /* actuator to safe state */
	} else {
		double e = setpoint - p->y;
		p->integ += e * dt;
		u = 2.0 * e + 5.0 * p->integ;
	}
	p->y += (u - p->y) * dt * 10.0;
	return u;
}

#ifdef __QNXNTO__
static int chid = -1;
static timer_t tid;

/* A high-resolution timer that delivers a pulse to our channel. */
static int start_timer(int prio)
{
	struct sigevent ev;
	struct itimerspec tol;
	int coid;
	if ((chid = ChannelCreate(_NTO_CHF_PRIVATE)) == -1 ||
	    (coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0)) == -1)
		return -1;
	SIGEV_PULSE_INIT(&ev, coid, prio, _PULSE_CODE_MINAVAIL, 0);
	if (timer_create(CLOCK_MONOTONIC, &ev, &tid) == -1)
		return -1;
	memset(&tol, 0, sizeof tol);
	tol.it_value.tv_nsec = 1;
	return timer_settime(tid, TIMER_TOLERANCE, &tol, NULL);
}

/* Arm the timer for the absolute time *next and wait for its pulse. */
static void wait_next(const struct timespec *next)
{
	struct itimerspec its;
	struct _pulse p;
	memset(&its, 0, sizeof its);
	its.it_value = *next;
	if (timer_settime(tid, TIMER_ABSTIME, &its, NULL) == -1)
		return;
	while (MsgReceivePulse(chid, &p, sizeof p, NULL) == -1 && errno == EINTR && !stop)
		;
}
#else
static int start_timer(int prio)
{
	(void)prio;
	return 0;
}

static void wait_next(const struct timespec *next)
{
	while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, next, NULL) == EINTR && !stop)
		;
}
#endif

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	return x < y ? -1 : x > y;
}

int main(int argc, char **argv)
{
	int hz = 1000, prio = 60, seconds = 10, safe = 0, verbose = 0, opt;
	const char *report = NULL;
	struct sched_param sp;
	struct timespec next, now;
	uint64_t period, cycles = 0, misses = 0, max_late = 0, sum_late = 0, over100 = 0, over500 = 0;
	uint64_t sec_cycles = 0, sec_missed = 0, sec_max = 0;
	uint32_t *lat = NULL; /* lateness of every cycle in ns (capped), for exact percentiles */
	size_t nlat = 0;
	uint64_t hist[NBUCKETS] = {0};
	struct plant plant = {0, 0};
	double u = 0;

	while ((opt = getopt(argc, argv, "r:p:s:m:o:v")) != -1) {
		switch (opt) {
		case 'r': hz = atoi(optarg); break;
		case 'p': prio = atoi(optarg); break;
		case 's': seconds = atoi(optarg); break;
		case 'm': safe = strcmp(optarg, "safe") == 0; break;
		case 'o': report = optarg; break;
		case 'v': verbose = 1; break;
		default:
			fprintf(stderr, "usage: %s [-r hz] [-p prio] [-s seconds] [-m normal|safe] [-o report] [-v]\n", argv[0]);
			return 2;
		}
	}
	period = 1000000000ull / (uint64_t)hz;
	if (seconds > 0)
		lat = malloc((size_t)seconds * (size_t)hz * sizeof *lat);

	memset(&sp, 0, sizeof sp);
	sp.sched_priority = prio;
	if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != 0)
		fprintf(stderr, "ctrl-loop: cannot set SCHED_FIFO %d (%s); running unprioritised\n", prio,
		        strerror(errno));
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	fprintf(stderr, "ctrl-loop: %d Hz, priority %d, mode %s\n", hz, prio, safe ? "SAFE" : "normal");
	if (start_timer(prio) != 0) {
		fprintf(stderr, "ctrl-loop: cannot create the timer: %s\n", strerror(errno));
		return 1;
	}
	clock_gettime(CLOCK_MONOTONIC, &next);
	add_ns(&next, period);
	while (!stop && (seconds <= 0 || cycles < (uint64_t)seconds * (uint64_t)hz)) {
		uint64_t late;
		wait_next(&next);
		clock_gettime(CLOCK_MONOTONIC, &now);
		late = ns(&now) > ns(&next) ? ns(&now) - ns(&next) : 0;
		cycles++;
		sum_late += late;
		if (late > max_late)
			max_late = late;
		if (late > period)
			misses++, sec_missed++;
		if (late > 100000)
			over100++;
		if (late > 500000)
			over500++;
		hist[bucket(late / 1000)]++;
		if (lat != NULL)
			lat[nlat++] = late > UINT32_MAX ? UINT32_MAX : (uint32_t)late;
		if (late > sec_max)
			sec_max = late;
		if (verbose && ++sec_cycles == (uint64_t)hz) {
			fprintf(stderr, "ctrl-loop: t=%llus cycles=%llu missed=%llu max_us=%.1f\n",
			        (unsigned long long)(cycles / (uint64_t)hz), (unsigned long long)sec_cycles,
			        (unsigned long long)sec_missed, sec_max / 1000.0);
			sec_cycles = sec_missed = sec_max = 0;
		}
		u = step(&plant, 1.0, safe, 1.0 / hz);
		add_ns(&next, period);
		/* If we fell behind by more than a period, resynchronise instead of bursting. */
		if (ns(&now) > ns(&next))
			next = now, add_ns(&next, period);
	}

	{
		double p50 = 0, p99 = 0, p999 = 0;
		FILE *f;
		if (lat != NULL && nlat > 0) {
			qsort(lat, nlat, sizeof *lat, cmp_u32);
			p50 = lat[(nlat - 1) * 50 / 100] / 1000.0;
			p99 = lat[(nlat - 1) * 99 / 100] / 1000.0;
			p999 = lat[(nlat - 1) * 999 / 1000] / 1000.0;
		} else { /* open-ended run: upper bounds from the log2 histogram */
			uint64_t acc = 0;
			for (int b = 0; b < NBUCKETS; b++) {
				acc += hist[b];
				if (!p50 && acc * 2 >= cycles)
					p50 = (double)(1ull << b);
				if (!p99 && acc * 100 >= cycles * 99)
					p99 = (double)(1ull << b);
				if (!p999 && acc * 1000 >= cycles * 999)
					p999 = (double)(1ull << b);
			}
		}
		f = report ? fopen(report, "w") : stdout;
		if (!f)
			f = stdout;
		fprintf(f, "{\"hz\": %d, \"priority\": %d, \"mode\": \"%s\", \"cycles\": %llu, "
		           "\"missed\": %llu, \"late_over_100us\": %llu, \"late_over_500us\": %llu, "
		           "\"late_us_avg\": %.1f, \"late_us_p50\": %.1f, \"late_us_p99\": %.1f, "
		           "\"late_us_p999\": %.1f, \"late_us_max\": %.1f, \"last_output\": %.3f, \"timer\": \"%s\"}\n",
		        hz, prio, safe ? "safe" : "normal", (unsigned long long)cycles,
		        (unsigned long long)misses, (unsigned long long)over100, (unsigned long long)over500,
		        cycles ? sum_late / 1000.0 / cycles : 0.0, p50, p99, p999, max_late / 1000.0, u,
#ifdef __QNXNTO__
		        "qnx-hr-pulse"
#else
		        "clock_nanosleep"
#endif
		        );
		if (f != stdout)
			fclose(f);
	}
	free(lat);
	return 0;
}
