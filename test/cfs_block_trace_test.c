/* cfs_block_trace_test.c — CFS_BLOCK_TRACE coverage.
 *
 * Guests fail to mount root over this block layer, and the trace exists to
 * say what they read and how it was served.  This test:
 *   1. builds a small RAW container with data at guest-like offsets;
 *   2. runs a fixed read schedule with the trace off, and hashes every
 *      return value and byte;
 *   3. re-runs the same schedule in a child process with CFS_BLOCK_TRACE
 *      set, and requires the hash to match;
 *   4. requires the same match when the trace file cannot be opened, which
 *      is the "never change behaviour or fail the caller" promise;
 *   5. checks the line grammar: one line per read in order, the failed read
 *      recorded, slice/decode/zero mechanisms all visible, a device write
 *      recorded;
 *   6. checks CFS_BLOCK_TRACE_MAX stops the log at N with a truncated line.
 *
 * The child is a re-exec of this binary (--child), so each phase starts with
 * a fresh check of the environment — the trace is initialised once per
 * process by design.
 */
#include "../cfs.h"
#include "scratch.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/wait.h>

#define DISK_SZ (8ULL << 20)
#define FIRST_BLK 65536u

static int failed = 0;
#define CHK(c,m) do{if(!(c)){failed++;fprintf(stderr,"  FAIL: %s\n",m);}  \
                   else fprintf(stderr,"  OK %s\n",m);}while(0)

struct rd { long long off; size_t len; };
static const struct rd READS[] = {
    {          0,   512 },     /* MBR / filesystem superblock            */
    { 16 * 2048,  2048 },      /* ISO 9660 primary volume descriptor     */
    {  64 * 1024, 1024 },      /* directory extent                       */
    { 128 * 1024, 4096 },      /* file data                              */
    {          0, FIRST_BLK }, /* exactly the first block: decode path   */
    {          0,   8192 },    /* partial verbatim block: slice path     */
    { DISK_SZ - 256, 4096 },   /* past the written data: zero fill       */
    {       -512,   512 },     /* invalid offset: failed read            */
};
#define NREADS (sizeof READS / sizeof READS[0])

static uint32_t xr = 0x12345678u;
static uint8_t xb(void) {
    xr ^= xr << 13; xr ^= xr >> 17; xr ^= xr << 5;
    return (uint8_t)xr;
}

static unsigned long long fnv(unsigned long long h, const void *p, size_t n) {
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 1099511628211ULL; }
    return h;
}

static int make_container(const char *path) {
    unlink(path);
    CFS *c = cfs_create(path);
    if (!c) return -1;
    int ok = cfs_set_raw(c) == 0 && cfs_block_resize(c, DISK_SZ) == 0;
    uint8_t *b = malloc(FIRST_BLK);
    if (!ok || !b) { free(b); cfs_close(c); return -1; }
    for (size_t i = 0; i < FIRST_BLK; i++) b[i] = xb();
    ok = cfs_block_write(c, b, FIRST_BLK, 0) == 0;
    for (int i = 0; i < 2048; i++) b[i] = (uint8_t)(0x40 + (i & 0x3f));
    ok = ok && cfs_block_write(c, b, 2048, 16 * 2048) == 0;
    for (int i = 0; i < 4096; i++) b[i] = (uint8_t)(i * 3 + 1);
    ok = ok && cfs_block_write(c, b, 4096, 128 * 1024) == 0;
    free(b);
    cfs_close(c);
    return ok ? 0 : -1;
}

/* Hash of every (return value, returned bytes) the schedule produces. */
static unsigned long long digest_run(const char *path) {
    CFS *c = cfs_open(path, CFS_RDONLY);
    if (!c) return 0;
    unsigned long long h = 1469598103934665603ULL;
    for (size_t k = 0; k < NREADS; k++) {
        uint8_t *buf = malloc(READS[k].len ? READS[k].len : 1);
        if (!buf) { cfs_close(c); return 0; }
        ssize_t r = cfs_block_read(c, buf, READS[k].len, (off_t)READS[k].off);
        h = fnv(h, &r, sizeof r);
        if (r > 0) h = fnv(h, buf, (size_t)r);
        free(buf);
    }
    cfs_close(c);
    return h;
}

static int child_run(const char *cont, const char *digfile, const char *extra) {
    unsigned long long h = digest_run(cont);
    FILE *f = fopen(digfile, "w");
    if (!f) return 2;
    fprintf(f, "%016llx\n", h);
    fclose(f);
    if (extra && !strcmp(extra, "write")) {
        CFS *c = cfs_open(cont, CFS_RDWR);
        if (!c) return 3;
        uint8_t b[512];
        memset(b, 0xA5, sizeof b);
        if (cfs_block_write(c, b, sizeof b, 8192) != 0) { cfs_close(c); return 4; }
        cfs_close(c);
    }
    return 0;
}

static unsigned long long read_digest(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned long long h = 0;
    if (fscanf(f, "%llx", &h) != 1) h = 0;
    fclose(f);
    return h;
}

/* --child <container> <digest> [write] */
static int spawn_child(const char *self, const char *cont, const char *dig,
                       const char *trace, const char *max, const char *extra) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (trace) setenv("CFS_BLOCK_TRACE", trace, 1);
        else unsetenv("CFS_BLOCK_TRACE");
        if (max) setenv("CFS_BLOCK_TRACE_MAX", max, 1);
        else unsetenv("CFS_BLOCK_TRACE_MAX");
        char *args[7];
        int n = 0;
        args[n++] = (char *)self;
        args[n++] = (char *)"--child";
        args[n++] = (char *)cont;
        args[n++] = (char *)dig;
        if (extra) args[n++] = (char *)extra;
        args[n] = NULL;
        execv(self, args);
        execvp(self, args);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* Value of `key=` (key includes the '=') in a trace line, or NULL. */
static const char *tfield(const char *line, const char *key, char *buf, size_t n) {
    size_t kl = strlen(key);
    const char *p = line;
    while ((p = strstr(p, key)) != NULL) {
        if (p == line || p[-1] == ' ') {
            p += kl;
            size_t i = 0;
            while (p[i] && p[i] != ' ' && p[i] != '\n' && i + 1 < n) {
                buf[i] = p[i]; i++;
            }
            buf[i] = 0;
            return buf;
        }
        p += kl;
    }
    return NULL;
}

/* Walk a trace file, checking the read schedule and (when want_write) the
 * device write line.  Returns the number of read entries seen, or -1 when a
 * check failed. */
static int check_trace(const char *path, int expect_reads, int want_write) {
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "  no trace file %s\n", path); return -1; }
    char line[512], v[64];
    int idx = 0, bad = 0, writes = 0, saw_slice = 0, saw_decode = 0, saw_zero = 0;
    while (fgets(line, sizeof line, f)) {
        const char *op = tfield(line, "op=", v, sizeof v);
        if (!op) continue;
        if (!strcmp(op, "read")) {
            if (idx >= (int)NREADS) { bad = 1; break; }
            char so[64], sl[64], sr[64], sp[64];
            const char *voff = tfield(line, "off=", so, sizeof so);
            const char *vlen = tfield(line, "len=", sl, sizeof sl);
            const char *vret = tfield(line, "ret=", sr, sizeof sr);
            const char *vpath = tfield(line, "path=", sp, sizeof sp);
            if (!voff || !vlen || !vret || !vpath) { bad = 1; break; }
            long long eoff = READS[idx].off;
            size_t elen = READS[idx].len;
            long long eret = (idx == (int)NREADS - 1) ? -1 : (long long)elen;
            if (atoll(voff) != eoff || (size_t)atoll(vlen) != elen ||
                atoll(vret) != eret) {
                fprintf(stderr, "  read %d mismatch: off=%s len=%s ret=%s\n",
                        idx, voff, vlen, vret);
                bad = 1; break;
            }
            if (!strcmp(vpath, "slice")) saw_slice = 1;
            else if (!strcmp(vpath, "decode")) saw_decode = 1;
            else if (!strcmp(vpath, "zeros")) saw_zero = 1;
            else if (strcmp(vpath, "none") && strcmp(vpath, "mixed") &&
                     strcmp(vpath, "dedup") && strcmp(vpath, "empty")) {
                fprintf(stderr, "  read %d unknown path=%s\n", idx, vpath);
                bad = 1; break;
            }
            idx++;
        } else if (!strcmp(op, "write")) {
            char so[64], sl[64], sr[64];
            const char *voff = tfield(line, "off=", so, sizeof so);
            const char *vlen = tfield(line, "len=", sl, sizeof sl);
            const char *vret = tfield(line, "ret=", sr, sizeof sr);
            if (voff && vlen && vret && atoll(voff) == 8192 &&
                atoll(vlen) == 512 && atoll(vret) == 512)
                writes++;
        }
    }
    fclose(f);
    if (bad) return -1;
    if (idx != expect_reads) {
        fprintf(stderr, "  expected %d read lines, saw %d\n", expect_reads, idx);
        return -1;
    }
    if (expect_reads == (int)NREADS) {
        if (!saw_slice)  { fprintf(stderr, "  no slice-served read\n"); return -1; }
        if (!saw_decode) { fprintf(stderr, "  no decode-served read\n"); return -1; }
        if (!saw_zero)   { fprintf(stderr, "  no zero-filled read\n"); return -1; }
        if (want_write && !writes) { fprintf(stderr, "  device write not traced\n"); return -1; }
        if (!want_write && writes) { fprintf(stderr, "  unexpected write line\n"); return -1; }
    }
    return idx;
}

static int count_op(const char *path, const char *want) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512], v[64];
    int n = 0;
    while (fgets(line, sizeof line, f)) {
        const char *op = tfield(line, "op=", v, sizeof v);
        if (op && !strcmp(op, want)) n++;
    }
    fclose(f);
    return n;
}

int main(int argc, char **argv) {
    if (argc >= 4 && !strcmp(argv[1], "--child"))
        return child_run(argv[2], argv[3], argc >= 5 ? argv[4] : NULL);

    char dir[600];
    snprintf(dir, sizeof dir, "%s/%s", scratch_dir(), "cfs_block_trace.XXXXXX");
    if (!mkdtemp(dir)) { fprintf(stderr, "mkdtemp: %s\n", strerror(errno)); return 1; }
    char cont[1024], dig[1024], tr[1024], tr2[1024];
    snprintf(cont, sizeof cont, "%s/disk.cfs", dir);
    snprintf(dig,  sizeof dig,  "%s/digest",   dir);
    snprintf(tr,   sizeof tr,   "%s/trace.log", dir);
    snprintf(tr2,  sizeof tr2,  "%s/trace-cap.log", dir);
    const char *self = argv[0];

    printf("[setup] container %s\n", cont);
    CHK(make_container(cont) == 0, "create RAW container with guest-like data");

    printf("[t1] results identical with trace off and on\n");
    unsigned long long off_dig = digest_run(cont);
    CHK(off_dig != 0, "baseline read schedule runs");
    /* Fresh file: the trace is append-only, so do not leave a stale one. */
    unlink(tr);
    int rc = spawn_child(self, cont, dig, tr, NULL, NULL);
    CHK(rc == 0, "traced child exits 0");
    unsigned long long on_dig = read_digest(dig);
    CHK(on_dig == off_dig, "digest with trace on equals digest with trace off");
    CHK(access(tr, R_OK) == 0, "trace file was created");

    printf("[t2] trace line grammar\n");
    int nr = check_trace(tr, (int)NREADS, 0);
    CHK(nr == (int)NREADS, "one line per read, in order, with expected results");
    CHK(count_op(tr, "truncated") == 0, "no truncation under the default cap");
    /* The failed read must be visible as a failure, not as a served read. */
    {
        FILE *f = fopen(tr, "r"); char line[512], v[64]; int found = 0;
        if (f) {
            while (fgets(line, sizeof line, f)) {
                const char *op = tfield(line, "op=", v, sizeof v);
                if (!op || strcmp(op, "read")) continue;
                char sr[64], sp[64];
                const char *ret = tfield(line, "ret=", sr, sizeof sr);
                const char *path = tfield(line, "path=", sp, sizeof sp);
                if (ret && path && atoll(ret) == -1 && !strcmp(path, "none")) found = 1;
            }
            fclose(f);
        }
        CHK(found, "failed read recorded with ret=-1 and path=none");
    }

    printf("[t3] unopenable trace file changes nothing\n");
    rc = spawn_child(self, cont, dig, "/nonexistent-dir-cfs/trace.log", NULL, NULL);
    CHK(rc == 0, "child with unopenable trace exits 0");
    CHK(read_digest(dig) == off_dig, "digest unchanged when trace file cannot be opened");

    printf("[t4] CFS_BLOCK_TRACE_MAX bounds the log\n");
    unlink(tr2);
    rc = spawn_child(self, cont, dig, tr2, "3", NULL);
    CHK(rc == 0, "capped child exits 0");
    CHK(read_digest(dig) == off_dig, "digest unchanged under the cap");
    CHK(count_op(tr2, "read") == 3, "exactly 3 entries written");
    CHK(count_op(tr2, "truncated") == 1, "truncated line written once");

    printf("[t5] trace stays off for a second process without the env\n");
    unlink(dig);
    rc = spawn_child(self, cont, dig, NULL, NULL, NULL);
    CHK(rc == 0, "untraced child exits 0");
    CHK(read_digest(dig) == off_dig, "untraced child digest matches");

    /* Last: this child writes to the device, so anything after it would see
     * different bytes.  Its digest is computed before the write. */
    printf("[t6] the log is append-only across processes\n");
    rc = spawn_child(self, cont, dig, tr, NULL, NULL);
    CHK(rc == 0, "second traced child exits 0");
    CHK(read_digest(dig) == off_dig, "second traced digest matches");
    CHK(count_op(tr, "read") == 2 * (int)NREADS, "second run appended, not truncated");

    printf("[t7] device writes are traced too\n");
    unlink(tr2);
    rc = spawn_child(self, cont, dig, tr2, NULL, "write");
    CHK(rc == 0, "write-probe child exits 0");
    CHK(read_digest(dig) == off_dig, "read digest unchanged by the write probe");
    CHK(check_trace(tr2, (int)NREADS, 1) == (int)NREADS,
        "write line off=8192 len=512 ret=512 recorded");

    unlink(cont); unlink(dig); unlink(tr); unlink(tr2);
    rmdir(dir);
    fprintf(stderr, "\n=== %d failures ===\n", failed);
    return failed ? 1 : 0;
}
