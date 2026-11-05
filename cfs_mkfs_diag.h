/* cfs_mkfs_diag.h — one voice for formatter refusals.
 *
 * Every formatter refuses a request for the same handful of reasons: the
 * device is too small, too large for a field the format has, or a parameter
 * is outside what the format can encode.  A bare "init failed" makes the
 * user guess which threshold was hit, and the four formatters used to answer
 * in four different ways (silence, a generic message, or a partial one).
 * These helpers give every refusal the same shape:
 *
 *     cfs: mkfs <type>: <constraint>: need <X> <unit>, have <Y> <unit>
 *
 * with errno set by the caller to the matching class (ENOSPC, EFBIG,
 * EINVAL, ENOMEM).  Keep the type string lowercase and the units plural. */
#ifndef CFS_MKFS_DIAG_H
#define CFS_MKFS_DIAG_H

#include <stdio.h>

static inline void cfs_mkfs_need_have(const char *type, const char *what,
                                      unsigned long long need, const char *need_unit,
                                      unsigned long long have, const char *have_unit) {
    fprintf(stderr, "cfs: mkfs %s: %s: need %llu %s, have %llu %s\n",
            type, what, need, need_unit, have, have_unit);
}

/* For refusals that are not a need/have comparison (an unsupported
 * parameter, an out-of-memory, a failed write). */
#define CFS_MKFS_MSG(type, ...) \
    fprintf(stderr, "cfs: mkfs " type ": " __VA_ARGS__)

#endif /* CFS_MKFS_DIAG_H */
