#ifndef QTEST_OPS_H
#define QTEST_OPS_H

#include <stdint.h>
#include "../src/tis.h"

extern const struct tis_ops qtest_tis_ops;
extern uint64_t qtest_mmio_ops_count;
extern uint64_t qtest_irq_waits, qtest_irq_wakeups;
void qtest_connect(const char *path);
void qtest_intercept_irq(const char *qom_path, int line);

#endif
