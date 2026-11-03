/* test/scratch.h — where a test puts its temporary files.
 *
 * Every suite uses this instead of a hard-coded "/tmp": the CI sandboxes have
 * a 2 GiB tmpfs at /tmp and the suites run back to back, so a few 64 MiB
 * disks are enough to make cfs_create() fail with ENOSPC and turn a clean
 * tree into a page of bogus failures.  Set TMPDIR to a big directory (the
 * sandbox's /data/home/tmp) and the whole suite follows. */
#ifndef CFS_TEST_SCRATCH_H
#define CFS_TEST_SCRATCH_H

#include <stdio.h>
#include <stdlib.h>

static inline const char *scratch_dir(void) {
    const char *t = getenv("TMPDIR");
    return (t && *t) ? t : "/tmp";
}

/* Path of `name` inside the scratch directory.  A small ring of static
 * buffers so a call can hold a few paths at once (the tests do). */
static inline const char *scratch_path(const char *name) {
    static char buf[8][600];
    static unsigned i;
    char *b = buf[i = (i + 1) % 8];
    snprintf(b, sizeof buf[0], "%s/%s", scratch_dir(), name);
    return b;
}

#endif
