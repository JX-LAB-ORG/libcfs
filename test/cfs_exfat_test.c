/* test/cfs_exfat_test.c — exFAT read/write regressions.
 *
 * Builds volumes with cfs_mkfs_exfat_at (one at a non-zero base offset),
 * drives them through cfs_exfat_fs.h, damages copies of the metadata on
 * purpose and checks that open/read fail cleanly, then (when the tools are
 * installed) hands the exported image to fsck.exfat and reads a mkfs.exfat
 * volume back with the driver.
 */
#include "../cfs.h"
#include "scratch.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failed = 0;
#define CHK(cond, msg) do { \
    if (!(cond)) { failed++; fprintf(stderr, "  FAIL: %s\n", (msg)); } \
    else fprintf(stderr, "  OK %s\n", (msg)); \
} while (0)
#define CHKFAIL(call, err, msg) do { \
    errno = 0; int _r = (call); \
    if (_r != -1 || errno != (err)) { \
        failed++; fprintf(stderr, "  FAIL: %s (rc=%d errno=%d want %d)\n", \
                         (msg), _r, errno, (int)(err)); \
    } else fprintf(stderr, "  OK %s\n", (msg)); \
} while (0)

/* 68 MiB: the formatter's cluster-count floor plus a 1 KiB cluster, which is
 * the smallest cluster a 255-unit entry set (19 slots) fits in. */
#define VOL_SZ   (68ULL * 1024 * 1024)
#define BASE     (1ULL * 1024 * 1024)      /* deliberately not offset 0 */
#define SMALL_SZ (40ULL * 1024 * 1024)     /* corruption volumes, 512B clusters */

static const char *P_CFS;
static const char *P_IMG;
static const char *P_LOG;
static const char *P_REV;
static const char *P_REV_CFS;
static const char *P_REV_OUT;
static const char *P_REV2;
static const char *P_REV2_CFS;
static const char *P_REV2_OUT;
static const char *P_REG;
static const char *P_REG2;

static const char *own_scratch(const char *name) {
    const char *p = scratch_path(name);
    char *d = strdup(p);
    if (!d) { perror("strdup"); exit(2); }
    return d;
}

static void on_alarm(int sig) {
    (void)sig;
    fprintf(stderr, "  FAIL: alarm — a corrupt volume did not fail cleanly\n");
    _exit(2);
}

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t le64(const uint8_t *p) {
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

static void pattern(uint8_t *p, size_t n, uint32_t seed) {
    uint32_t x = seed * 2654435761u + 0x9E3779B9u;
    for (size_t i = 0; i < n; i++) {
        x = x * 1664525u + 1013904223u;
        p[i] = (uint8_t)(x >> 24);
    }
}

static int run_cmd(const char *fmt, ...) {
    char cmd[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cmd, sizeof cmd, fmt, ap);
    va_end(ap);
    fprintf(stderr, "  $ %s\n", cmd);
    int st = system(cmd);
    if (st == -1) return -1;
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return -1;
}

static int have_cmd(const char *name) {
    char cmd[256];
    snprintf(cmd, sizeof cmd, "command -v %s >/dev/null 2>&1", name);
    return system(cmd) == 0;
}

static const char *find_tool(const char *name) {
    static char buf[4][128];
    static int i;
    char *b = buf[i = (i + 1) % 4];
    snprintf(b, sizeof buf[0], "command -v %s 2>/dev/null", name);
    FILE *fp = popen(b, "r");
    if (fp) {
        if (fgets(b, sizeof buf[0], fp)) {
            size_t l = strlen(b);
            while (l && (b[l - 1] == '\n' || b[l - 1] == '\r')) b[--l] = 0;
            pclose(fp);
            return b;
        }
        pclose(fp);
    }
    snprintf(b, sizeof buf[0], "/usr/sbin/%s", name);
    if (access(b, X_OK) == 0) return b;
    return NULL;
}

static void show_log(const char *path) {
    FILE *fp = fopen(path, "r");
    char line[512];
    if (!fp) { fprintf(stderr, "  (no log %s)\n", path); return; }
    while (fgets(line, sizeof line, fp)) fputs(line, stderr);
    fclose(fp);
}

/* ── containers and images ──────────────────────────────────── */
static CFS *mk_container_spc(const char *path, uint64_t base, uint64_t size,
                             uint32_t spc) {
    unlink(path);
    CFS *c = cfs_create(path);
    if (!c) return NULL;
    if (cfs_set_raw(c) != 0) { cfs_close(c); return NULL; }
    if (cfs_block_resize(c, base + size) != 0) { cfs_close(c); return NULL; }
    if (cfs_mkfs_exfat_at_spc(c, base, size, spc) != 0) { cfs_close(c); return NULL; }
    return c;
}
static CFS *mk_container(const char *path, uint64_t base, uint64_t size) {
    return mk_container_spc(path, base, size, 0);
}

static CFS *mk_raw(const char *path, uint64_t total) {
    unlink(path);
    CFS *c = cfs_create(path);
    if (!c) return NULL;
    if (cfs_set_raw(c) != 0) { cfs_close(c); return NULL; }
    if (cfs_block_resize(c, total) != 0) { cfs_close(c); return NULL; }
    return c;
}

static int export_range(CFS *c, uint64_t base, uint64_t size, const char *path) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    uint8_t *buf = malloc(1 << 20);
    if (!buf) { fclose(fp); return -1; }
    int rc = 0;
    for (uint64_t off = 0; off < size && rc == 0; ) {
        size_t n = (size - off) > (1 << 20) ? (1 << 20) : (size_t)(size - off);
        if (cfs_block_read(c, buf, n, (off_t)(base + off)) != (ssize_t)n ||
            fwrite(buf, 1, n, fp) != n)
            rc = -1;
        off += n;
    }
    free(buf);
    fclose(fp);
    return rc;
}

static int import_image(CFS *c, uint64_t base, const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    uint8_t *buf = malloc(1 << 20);
    if (!buf) { fclose(fp); return -1; }
    int rc = 0;
    uint64_t off = 0;
    size_t n;
    while ((n = fread(buf, 1, 1 << 20, fp)) > 0) {
        if (cfs_block_write(c, buf, n, (off_t)(base + off)) != 0) { rc = -1; break; }
        off += n;
    }
    free(buf);
    fclose(fp);
    return rc;
}

/* ── boot-sector view for the corruption fixtures ───────────── */
typedef struct {
    uint32_t bps, spc, cluster_size;
    uint32_t fat_off, fat_len, heap_off, cluster_count, root_cluster;
    uint64_t heap_byte;
    uint32_t bmp_first;
    uint64_t bmp_len;
} XBpb;

static int read_bpb(CFS *c, uint64_t base, XBpb *b) {
    uint8_t bs[512];
    if (cfs_block_read(c, bs, sizeof bs, (off_t)base) != (ssize_t)sizeof bs)
        return -1;
    if (memcmp(bs + 3, "EXFAT   ", 8) != 0) return -1;
    b->bps = 1u << bs[108];
    b->spc = 1u << bs[109];
    b->cluster_size = b->bps * b->spc;
    b->fat_off = le32(bs + 80);
    b->fat_len = le32(bs + 84);
    b->heap_off = le32(bs + 88);
    b->cluster_count = le32(bs + 92);
    b->root_cluster = le32(bs + 96);
    b->heap_byte = (uint64_t)b->heap_off * b->bps;
    b->bmp_first = 0;
    b->bmp_len = 0;
    return 0;
}

static uint64_t clu_abs(const XBpb *b, uint64_t base, uint32_t cluster) {
    return base + b->heap_byte +
           (uint64_t)(cluster - 2) * b->cluster_size;
}

static int read_fat(CFS *c, uint64_t base, const XBpb *b, uint32_t cluster,
                    uint32_t *out) {
    uint8_t v[4];
    uint64_t off = base + (uint64_t)b->fat_off * b->bps +
                   (uint64_t)cluster * 4;
    if (cfs_block_read(c, v, 4, (off_t)off) != 4) return -1;
    *out = le32(v);
    return 0;
}

static int write_fat(CFS *c, uint64_t base, const XBpb *b, uint32_t cluster,
                     uint32_t val) {
    uint8_t v[4] = { (uint8_t)val, (uint8_t)(val >> 8),
                     (uint8_t)(val >> 16), (uint8_t)(val >> 24) };
    uint64_t off = base + (uint64_t)b->fat_off * b->bps +
                   (uint64_t)cluster * 4;
    return cfs_block_write(c, v, 4, (off_t)off) == 0 ? 0 : -1;
}

/* Decode the name of the entry set whose primary slot is `p`. */
static int set_name_eq(const uint8_t *p, const char *name) {
    if (p[0] != 0x85) return 0;
    uint32_t sec = p[1];
    if (sec < 2) return 0;
    const uint8_t *stream = p + 32;
    if (stream[0] != 0xC0) return 0;
    uint32_t nl = stream[3];
    size_t want = strlen(name);
    if (nl != want) return 0;
    for (uint32_t i = 0; i < nl; i++) {
        uint16_t u = le16(p + (2 + i / 15) * 32 + 2 + 2 * (i % 15));
        if (u != (uint8_t)name[i]) return 0;
    }
    return 1;
}

/* Find a file's primary entry in the root directory, and remember the
 * allocation bitmap entry on the way. */
static int find_root_entry(CFS *c, uint64_t base, XBpb *b, const char *name,
                           uint64_t *primary_abs) {
    uint32_t cluster = b->root_cluster;
    uint8_t *buf = malloc(b->cluster_size);
    if (!buf) return -1;
    int rc = -1;
    for (uint32_t guard = 0; guard <= b->cluster_count; guard++) {
        if (cfs_block_read(c, buf, b->cluster_size,
                           (off_t)clu_abs(b, base, cluster)) !=
            (ssize_t)b->cluster_size)
            break;
        uint32_t eps = b->cluster_size / 32;
        for (uint32_t s = 0; s < eps; s++) {
            uint8_t *p = buf + (size_t)s * 32;
            if (p[0] == 0x00) { rc = 0; goto out; }
            if (!(p[0] & 0x80)) continue;
            if (p[0] == 0x81) {
                if (!b->bmp_first) {
                    b->bmp_first = le32(p + 20);
                    b->bmp_len = le64(p + 24);
                }
                continue;
            }
            if (p[0] != 0x85) continue;
            uint32_t sec = p[1];
            if (sec + 1 < 3 || sec + 1 > eps - s) { s = eps; break; }
            if (set_name_eq(p, name)) {
                *primary_abs = clu_abs(b, base, cluster) + (uint64_t)s * 32;
                rc = 0;
                goto out;
            }
            s += sec;
        }
        uint32_t next;
        if (read_fat(c, base, b, cluster, &next) != 0 ||
            next >= 0xFFFFFFF8u)
            break;
        cluster = next;
    }
out:
    free(buf);
    return rc;
}

/* Read/write the whole allocation bitmap through its own cluster chain. */
static int bitmap_io(CFS *c, uint64_t base, const XBpb *b, uint8_t *buf,
                     uint64_t len, int write) {
    uint32_t cluster = b->bmp_first;
    uint64_t off = 0;
    while (off < len) {
        size_t n = (len - off) > b->cluster_size ? b->cluster_size
                                                 : (size_t)(len - off);
        uint64_t abs = clu_abs(b, base, cluster) + off % b->cluster_size;
        if (write) {
            if (cfs_block_write(c, buf + off, n, (off_t)abs) != 0) return -1;
        } else {
            if (cfs_block_read(c, buf + off, n, (off_t)abs) != (ssize_t)n)
                return -1;
        }
        off += n;
        if (off < len) {
            uint32_t next;
            if (read_fat(c, base, b, cluster, &next) != 0 ||
                next >= 0xFFFFFFF8u)
                return -1;
            cluster = next;
        }
    }
    return 0;
}

static void patch_u16(CFS *c, uint64_t abs, uint16_t v) {
    uint8_t b[2] = { (uint8_t)v, (uint8_t)(v >> 8) };
    CHK(cfs_block_write(c, b, 2, (off_t)abs) == 0, "patch u16");
}
static void patch_u32(CFS *c, uint64_t abs, uint32_t v) {
    uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8),
                     (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
    CHK(cfs_block_write(c, b, 4, (off_t)abs) == 0, "patch u32");
}
static void patch_u64(CFS *c, uint64_t abs, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (8 * i));
    CHK(cfs_block_write(c, b, 8, (off_t)abs) == 0, "patch u64");
}
static uint32_t get_u32(CFS *c, uint64_t abs) {
    uint8_t b[4];
    if (cfs_block_read(c, b, 4, (off_t)abs) != 4) return 0;
    return le32(b);
}

/* Recompute the 16-bit entry-set checksum after a deliberate field edit, so
 * the set stays otherwise valid and the chain check is what gets tested. */
static void resum_set(CFS *c, uint64_t prim) {
    uint8_t head[2];
    if (cfs_block_read(c, head, 2, (off_t)prim) != 2) return;
    uint32_t n = (uint32_t)head[1] + 1;
    uint8_t *set = malloc((size_t)n * 32);
    if (!set) return;
    if (cfs_block_read(c, set, (size_t)n * 32, (off_t)prim) ==
        (ssize_t)(n * 32)) {
        uint16_t sum = 0;
        for (uint32_t i = 0; i < n * 32; i++) {
            if (i == 2 || i == 3) continue;
            sum = (uint16_t)(((sum & 1u) ? 0x8000u : 0u) + (sum >> 1) + set[i]);
        }
        set[2] = (uint8_t)sum;
        set[3] = (uint8_t)(sum >> 8);
        CHK(cfs_block_write(c, set, (size_t)n * 32, (off_t)prim) == 0,
            "recompute the entry-set checksum");
    }
    free(set);
}

/* ── functional test ────────────────────────────────────────── */
typedef struct { const char *name; size_t size; uint32_t seed; } Spec;

static int check_file(CfsExfat *f, const char *path, const uint8_t *want,
                      size_t size) {
    uint8_t *got = malloc(size ? size : 1);
    size_t n = 0;
    if (!got) return 0;
    int ok = cfs_exfat_read_file(f, path, got, size, &n) == 0 &&
             n == size && (size == 0 || memcmp(got, want, size) == 0);
    free(got);
    return ok;
}

static void test_functional(void) {
    printf("[f1] fresh 68MB volume at a 1MB base offset\n");
    CFS *c = mk_container(P_CFS, BASE, VOL_SZ);
    CHK(c != NULL, "create/raw/resize/mkfs exfat");
    if (!c) return;

    XBpb b;
    CHK(read_bpb(c, BASE, &b) == 0, "boot sector parses");
    printf("  geometry: %u B/sector, %u B/cluster, %u clusters\n",
           b.bps, b.cluster_size, b.cluster_count);
    CHK(b.cluster_size >= 1024,
        "cluster size holds a 255-unit entry set (>= 1 KiB)");

    CfsExfat *f = cfs_exfat_open(c, BASE, VOL_SZ, 1);
    CHK(f != NULL, "driver opens the fresh volume");
    if (!f) { cfs_close(c); unlink(P_CFS); return; }

    uint64_t total = 0, freeb = 0;
    CHK(cfs_exfat_statfs(f, &total, &freeb) == 0, "statfs");
    CHK(total == (uint64_t)b.cluster_count * b.cluster_size,
        "statfs total matches the cluster heap");
    CHK(freeb > total / 2, "a fresh volume is mostly free");

    CHK(cfs_exfat_mkdir(f, "/dir1") == 0, "mkdir /dir1");
    CHK(cfs_exfat_mkdir(f, "/dir1/sub") == 0, "mkdir /dir1/sub");
    CHKFAIL(cfs_exfat_mkdir(f, "/dir1"), EEXIST, "mkdir duplicate is EEXIST");
    CHKFAIL(cfs_exfat_mkdir(f, "/missing/x"), ENOENT, "mkdir under missing parent");

    CfsExfatEntry ls[16];
    int n = cfs_exfat_ls(f, "/", ls, 16);
    CHK(n == 1 && !strcmp(ls[0].name, "dir1") && ls[0].is_dir,
        "ls / shows dir1 only");

    /* Sizes around the cluster boundary, plus several megabytes. */
    size_t cs = b.cluster_size;
    Spec specs[] = {
        { "/empty.bin",        0,          100 },
        { "/one.bin",          1,          101 },
        { "/cb_minus.bin",     cs - 1,     102 },
        { "/cb.bin",           cs,         103 },
        { "/cb_plus.bin",      cs + 1,     104 },
        { "/dir1/sub/big.bin", (size_t)3 * 1024 * 1024 + 123, 105 },
        { "/dir1/sub/two_cl.bin", 2 * cs + 7, 106 },
    };
    int nspec = (int)(sizeof specs / sizeof specs[0]);
    uint8_t *data[8];
    for (int i = 0; i < nspec; i++) {
        data[i] = malloc(specs[i].size ? specs[i].size : 1);
        if (!data[i]) { failed++; fprintf(stderr, "  FAIL: malloc\n"); continue; }
        pattern(data[i], specs[i].size, specs[i].seed);
        CHK(cfs_exfat_write_file(f, specs[i].name, data[i], specs[i].size) == 0,
            specs[i].name);
    }

    /* 255-unit name (the maximum) and the 256-unit rejection. */
    char longname[300];
    for (int i = 0; i < 255; i++) longname[i] = (char)('a' + (i % 26));
    longname[0] = 'L';
    longname[255] = 0;
    char longpath[340];
    snprintf(longpath, sizeof longpath, "/dir1/%s", longname);
    uint8_t lv[3] = { 0xA1, 0xB2, 0xC3 };
    CHK(cfs_exfat_write_file(f, longpath, lv, sizeof lv) == 0,
        "write a 255-unit file name");
    CfsExfatEntry le;
    CHK(cfs_exfat_stat(f, longpath, &le) == 0 &&
        !strcmp(le.name, longname) && le.size == sizeof lv,
        "stat returns the full 255-unit name");

    char tooname[300];
    memset(tooname, 'x', 256);
    tooname[256] = 0;
    char toopath[340];
    snprintf(toopath, sizeof toopath, "/dir1/%s", tooname);
    CHKFAIL(cfs_exfat_write_file(f, toopath, lv, sizeof lv), ENAMETOOLONG,
            "256-unit name is ENAMETOOLONG");
    CHKFAIL(cfs_exfat_write_file(f, "/dir1/caf\xC3\xA9.txt", lv, sizeof lv),
            EINVAL, "non-ASCII name is EINVAL (up-case table not applied)");

    /* Read every file back byte-for-byte. */
    for (int i = 0; i < nspec; i++)
        CHK(check_file(f, specs[i].name, data[i], specs[i].size),
            "read-back matches for the written file");
    CHK(check_file(f, longpath, lv, sizeof lv),
        "read-back matches for the 255-unit name");

    /* Stat sizes and directory semantics. */
    CfsExfatEntry st;
    CHK(cfs_exfat_stat(f, "/dir1/sub/big.bin", &st) == 0 &&
        st.size == specs[5].size && !st.is_dir, "stat big.bin size");
    CHK(cfs_exfat_stat(f, "/dir1/sub", &st) == 0 && st.is_dir,
        "stat a directory");
    CHK(cfs_exfat_stat(f, "/dir1/sub/../sub", &st) == 0 && st.is_dir,
        "resolve .. through a nested path");
    CHK(cfs_exfat_ls(f, "/dir1/sub", ls, 16) == 2, "ls /dir1/sub has 2 files");
    CHKFAIL(cfs_exfat_stat(f, "/dir1/sub/big.bin/nope", &st), ENOTDIR,
            "path through a file is ENOTDIR");

    /* Delete and reuse the slot. */
    CHK(cfs_exfat_unlink(f, "/one.bin") == 0, "unlink /one.bin");
    CHKFAIL(cfs_exfat_stat(f, "/one.bin", &st), ENOENT,
            "deleted file is gone");
    uint8_t *reuse = malloc(5000);
    pattern(reuse, 5000, 999);
    CHK(cfs_exfat_write_file(f, "/one_reused.bin", reuse, 5000) == 0,
        "write into the freed slot");
    CHK(check_file(f, "/one_reused.bin", reuse, 5000),
        "reused-slot file reads back");

    /* Force directory growth: 70 entries need several clusters. */
    CHK(cfs_exfat_mkdir(f, "/many") == 0, "mkdir /many");
    int made = 0;
    for (int i = 0; i < 70; i++) {
        char p[64], v[8];
        snprintf(p, sizeof p, "/many/f%03d.txt", i);
        snprintf(v, sizeof v, "v%d", i);
        if (cfs_exfat_write_file(f, p, v, strlen(v)) == 0) made++;
    }
    CHK(made == 70, "70 files in /many (directory grew)");
    CfsExfatEntry *many = calloc(100, sizeof *many);
    int nm = cfs_exfat_ls(f, "/many", many, 100);
    CHK(nm == 70, "ls /many returns 70 entries");
    free(many);
    for (int i = 0; i < 70; i += 2) {
        char p[64];
        snprintf(p, sizeof p, "/many/f%03d.txt", i);
        cfs_exfat_unlink(f, p);
    }
    made = 0;
    uint64_t many_prim = 0, dl_before = 0, dl_after = 0;
    CHK(find_root_entry(c, BASE, &b, "many", &many_prim) == 0 &&
        many_prim != 0, "locate /many's entry");
    uint8_t dlb[8];
    if (many_prim &&
        cfs_block_read(c, dlb, 8, (off_t)(many_prim + 32 + 24)) == 8)
        dl_before = le64(dlb);
    for (int i = 0; i < 35; i++) {
        char p[64], v[8];
        snprintf(p, sizeof p, "/many/g%03d.txt", i);
        snprintf(v, sizeof v, "g%d", i);
        if (cfs_exfat_write_file(f, p, v, strlen(v)) == 0) made++;
    }
    CHK(made == 35, "35 replacements reuse the deleted slots");
    /* The directory's DataLength must not change: the replacement sets went
     * into freed slots, they did not append new clusters. */
    if (many_prim &&
        cfs_block_read(c, dlb, 8, (off_t)(many_prim + 32 + 24)) == 8)
        dl_after = le64(dlb);
    CHK(dl_before != 0 && dl_after == dl_before,
        "the replacements did not grow the directory");

    /* Fill most of the volume, then prove allocation refuses cleanly. */
    uint64_t t2 = 0, f2 = 0;
    cfs_exfat_statfs(f, &t2, &f2);
    uint64_t fill = f2 - f2 % cs;      /* all of it, rounded down */
    uint8_t *big = fill ? malloc((size_t)fill) : NULL;
    if (fill && big) {
        pattern(big, (size_t)fill, 777);
        CHK(cfs_exfat_write_file(f, "/fill.bin", big, (size_t)fill) == 0,
            "write a file that fills every free cluster");
        uint8_t *pre = malloc(4u * 1024 * 1024);
        size_t want = fill < 4u * 1024 * 1024 ? (size_t)fill : 4u * 1024 * 1024;
        size_t got = 0;
        CHK(pre && cfs_exfat_read_file(f, "/fill.bin", pre, want, &got) == 0 &&
            got == want && !memcmp(pre, big, want),
            "fill.bin prefix reads back");
        free(pre);
        uint8_t pad[1024];
        memset(pad, 0x5A, sizeof pad);
        errno = 0;
        int r = cfs_exfat_write_file(f, "/no_room.bin", pad, sizeof pad);
        CHK(r != 0 && errno == ENOSPC, "a full volume returns ENOSPC");
        free(big);
    } else {
        printf("  SKIP fill (no memory)\n");
    }
    uint64_t f3 = 0;
    cfs_exfat_statfs(f, NULL, &f3);
    CHK(f3 < 2 * 1024 * 1024, "statfs shows the volume nearly full");
    CHK(cfs_exfat_unlink(f, "/fill.bin") == 0, "unlink the fill file");
    uint64_t f4 = 0;
    cfs_exfat_statfs(f, NULL, &f4);
    CHK(f4 > f2 / 2, "unlink returns the clusters to the free pool");

    CHK(cfs_exfat_close(f) == 0, "close commits FAT/bitmap/boot");

    /* Reopen read-only: metadata and bytes survived. */
    CfsExfat *ro = cfs_exfat_open(c, BASE, VOL_SZ, 0);
    CHK(ro != NULL, "reopen read-only");
    if (ro) {
        CHK(check_file(ro, "/dir1/sub/big.bin", data[5], specs[5].size),
            "big.bin still reads byte-for-byte");
        CHK(cfs_exfat_ls(ro, "/many", ls, 16) == 16,
            "reopened directory lists entries");
        CHKFAIL(cfs_exfat_write_file(ro, "/nope", "x", 1), EROFS,
                "write on a read-only handle is EROFS");
        CHK(cfs_exfat_close(ro) == 0, "close read-only");
    }

    for (int i = 0; i < nspec; i++) free(data[i]);
    free(reuse);

    /* Forward interop: fsck.exfat judges the volume we just wrote. */
    printf("[f2] external judge: fsck.exfat on the exported image\n");
    const char *fsck = find_tool("fsck.exfat");
    if (!fsck) {
        printf("  SKIP fsck.exfat (not installed)\n");
    } else {
        CHK(export_range(c, BASE, VOL_SZ, P_IMG) == 0, "export the volume");
        int rc = run_cmd("'%s' -n '%s' >'%s' 2>&1", fsck, P_IMG, P_LOG);
        show_log(P_LOG);
        CHK(rc == 0, "fsck.exfat -n exit 0 on our volume");
    }
    cfs_close(c);
    unlink(P_CFS);
    unlink(P_IMG);
}

/* ── corruption test ────────────────────────────────────────── */
/* Build a small volume with one 2-cluster file, patch one field, then check
 * that the driver rejects it cleanly. */
static CFS *corrupt_fixture(XBpb *b, uint64_t *primary, uint64_t *stream) {
    CFS *c = mk_container(P_CFS, BASE, SMALL_SZ);
    if (!c) return NULL;
    CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
    if (!f) { cfs_close(c); return NULL; }
    size_t sz = 2 * b->cluster_size + 17;   /* set b by reading BPB first */
    uint8_t *buf = malloc(sz);
    if (!buf) { cfs_exfat_close(f); cfs_close(c); return NULL; }
    pattern(buf, sz, 4242);
    int ok = cfs_exfat_write_file(f, "/victim.bin", buf, sz) == 0;
    free(buf);
    ok = cfs_exfat_close(f) == 0 && ok;
    if (!ok || read_bpb(c, BASE, b) != 0 ||
        find_root_entry(c, BASE, b, "victim.bin", primary) != 0) {
        cfs_close(c);
        return NULL;
    }
    *stream = *primary + 32;
    return c;
}

static void test_corruption(void) {
    printf("[c1] corrupt metadata must fail cleanly, never hang\n");
    XBpb b;
    uint64_t prim = 0, stream = 0;

    /* Read the BPB first so corrupt_fixture knows the cluster size. */
    {
        CFS *tmp = mk_container(P_CFS, BASE, SMALL_SZ);
        if (!tmp) { CHK(0, "corruption fixture container"); return; }
        read_bpb(tmp, BASE, &b);
        cfs_close(tmp);
        unlink(P_CFS);
    }

    /* (a) bad entry-set checksum: the set must be skipped, not decoded. */
    {
        CFS *c = corrupt_fixture(&b, &prim, &stream);
        CHK(c != NULL, "fixture for a bad set checksum");
        if (c) {
            uint16_t cs = 0;
            uint8_t v[2];
            cfs_block_read(c, v, 2, (off_t)(prim + 2));
            cs = le16(v);
            patch_u16(c, prim + 2, (uint16_t)(cs ^ 0x0001u));
            CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
            CHK(f != NULL, "volume still opens with a bad set checksum");
            if (f) {
                CfsExfatEntry e;
                CHKFAIL(cfs_exfat_stat(f, "/victim.bin", &e), ENOENT,
                        "bad-checksum set is invisible to stat");
                CfsExfatEntry list[8];
                CHK(cfs_exfat_ls(f, "/", list, 8) == 0,
                        "bad-checksum set is not listed");
                CfsExfatFile *fh = NULL;
                CHKFAIL(cfs_exfat_file_open(f, "/victim.bin", 0, &fh), ENOENT,
                        "bad-checksum set cannot be opened");
                cfs_exfat_close(f);
            }
            cfs_close(c);
            unlink(P_CFS);
        }
    }

    /* (b) bad name hash. */
    {
        CFS *c = corrupt_fixture(&b, &prim, &stream);
        CHK(c != NULL, "fixture for a bad name hash");
        if (c) {
            uint16_t h = 0;
            uint8_t v[2];
            cfs_block_read(c, v, 2, (off_t)(stream + 4));
            h = le16(v);
            patch_u16(c, stream + 4, (uint16_t)(h ^ 0x00FFu));
            CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
            CHK(f != NULL, "volume still opens with a bad name hash");
            if (f) {
                CfsExfatEntry e;
                CHKFAIL(cfs_exfat_stat(f, "/victim.bin", &e), ENOENT,
                        "bad-name-hash set is invisible");
                cfs_exfat_close(f);
            }
            cfs_close(c);
            unlink(P_CFS);
        }
    }

    /* (c) a cluster that points at itself. */
    {
        CFS *c = corrupt_fixture(&b, &prim, &stream);
        CHK(c != NULL, "fixture for a cluster loop");
        if (c) {
            uint32_t first = get_u32(c, stream + 20);
            write_fat(c, BASE, &b, first, first);   /* self-loop */
            CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
            CHK(f != NULL, "volume still opens with a looped chain");
            if (f) {
                CfsExfatFile *fh = NULL;
                alarm(20);
                CHKFAIL(cfs_exfat_file_open(f, "/victim.bin", 0, &fh), EIO,
                        "a self-looping chain is EIO at open");
                size_t got = 0;
                uint8_t tmp[64];
                CHKFAIL(cfs_exfat_read_file(f, "/victim.bin", tmp, sizeof tmp,
                                            &got), EIO,
                        "a self-looping chain is EIO on read");
                alarm(0);
                cfs_exfat_close(f);
            }
            cfs_close(c);
            unlink(P_CFS);
        }
    }

    /* (d) first cluster outside the heap. */
    {
        CFS *c = corrupt_fixture(&b, &prim, &stream);
        CHK(c != NULL, "fixture for an out-of-range first cluster");
        if (c) {
            patch_u32(c, stream + 20, b.cluster_count + 2);
            resum_set(c, prim);
            CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
            CHK(f != NULL, "volume still opens with an out-of-range cluster");
            if (f) {
                alarm(20);
                CfsExfatFile *fh = NULL;
                CHKFAIL(cfs_exfat_file_open(f, "/victim.bin", 0, &fh), EIO,
                        "out-of-range first cluster is EIO at open");
                size_t got = 0;
                uint8_t tmp[64];
                CHKFAIL(cfs_exfat_read_file(f, "/victim.bin", tmp, sizeof tmp,
                                            &got), EIO,
                        "out-of-range first cluster is EIO on read");
                alarm(0);
                cfs_exfat_close(f);
            }
            cfs_close(c);
            unlink(P_CFS);
        }
    }

    /* (e) bitmap says a live chain's cluster is free. */
    {
        CFS *c = corrupt_fixture(&b, &prim, &stream);
        CHK(c != NULL, "fixture for a bitmap/chain disagreement");
        if (c) {
            uint32_t first = get_u32(c, stream + 20);
            CHK(b.bmp_first != 0 && b.bmp_len != 0, "found the bitmap entry");
            uint8_t *bm = malloc((size_t)b.bmp_len);
            CHK(bm != NULL, "bitmap buffer");
            if (bm && bitmap_io(c, BASE, &b, bm, b.bmp_len, 0) == 0) {
                uint32_t idx = first - 2;
                bm[idx >> 3] &= (uint8_t)~(1u << (idx & 7));
                CHK(bitmap_io(c, BASE, &b, bm, b.bmp_len, 1) == 0,
                    "cleared the bitmap bit of an allocated cluster");
                CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
                CHK(f != NULL, "volume still opens with a bad bitmap");
                if (f) {
                    alarm(20);
                    CfsExfatFile *fh = NULL;
                    CHKFAIL(cfs_exfat_file_open(f, "/victim.bin", 0, &fh), EIO,
                            "bitmap-inconsistent chain is EIO at open");
                    alarm(0);
                    cfs_exfat_close(f);
                }
            }
            free(bm);
            cfs_close(c);
            unlink(P_CFS);
        }
    }

    /* (f) bitmap says every cluster is busy: allocation is ENOSPC, not a
     * hang, and no live cluster is handed out. */
    {
        CFS *c = corrupt_fixture(&b, &prim, &stream);
        CHK(c != NULL, "fixture for a fully busy bitmap");
        if (c) {
            uint8_t *bm = malloc((size_t)b.bmp_len);
            CHK(bm != NULL, "bitmap buffer");
            if (bm && bitmap_io(c, BASE, &b, bm, b.bmp_len, 0) == 0) {
                memset(bm, 0xFF, (size_t)b.bmp_len);
                CHK(bitmap_io(c, BASE, &b, bm, b.bmp_len, 1) == 0,
                    "marked every cluster busy");
                CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
                CHK(f != NULL, "volume opens with a fully busy bitmap");
                if (f) {
                    uint64_t t = 0, fb = 0;
                    cfs_exfat_statfs(f, &t, &fb);
                    CHK(fb == 0, "free count comes from the bitmap (0)");
                    alarm(20);
                    uint8_t pad[4096];
                    memset(pad, 1, sizeof pad);
                    errno = 0;
                    int r = cfs_exfat_write_file(f, "/busy.bin", pad,
                                                 sizeof pad);
                    CHK(r != 0 && errno == ENOSPC,
                        "allocation on a full bitmap is ENOSPC");
                    alarm(0);
                    cfs_exfat_close(f);
                }
            }
            free(bm);
            cfs_close(c);
            unlink(P_CFS);
        }
    }
}

/* ── reverse direction: a volume made by mkfs.exfat, read by us ── */
static void test_reverse(void) {
    printf("[r1] mkfs.exfat volume read by the driver\n");
    const char *mkfs = find_tool("mkfs.exfat");
    if (!mkfs) {
        printf("  SKIP reverse interop (mkfs.exfat not installed)\n");
        return;
    }
    uint64_t sz = SMALL_SZ;
    unlink(P_REV);
    int fd = open(P_REV, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0 || ftruncate(fd, (off_t)sz) != 0) {
        if (fd >= 0) close(fd);
        printf("  SKIP reverse interop (cannot create the image)\n");
        return;
    }
    close(fd);
    int rc = run_cmd("'%s' '%s' >'%s' 2>&1", mkfs, P_REV, P_LOG);
    show_log(P_LOG);
    CHK(rc == 0, "mkfs.exfat formatted the image");

    /* Populate it when the kernel and privileges allow; otherwise the empty
     * volume is still a useful foreign layout to parse. */
    int populated = 0;
    if (geteuid() == 0 && have_cmd("mount")) {
        FILE *fp = fopen("/proc/filesystems", "r");
        int has_exfat = 0;
        char line[256];
        while (fp && fgets(line, sizeof line, fp))
            if (strstr(line, "exfat")) has_exfat = 1;
        if (fp) fclose(fp);
        const char *mnt = own_scratch("exfat_mnt");
        mkdir(mnt, 0777);
        if (has_exfat &&
            run_cmd("mount -o loop '%s' '%s' >'%s' 2>&1", P_REV, mnt, P_LOG) == 0) {
            char p[600];
            snprintf(p, sizeof p, "%s/foreign.txt", mnt);
            FILE *w = fopen(p, "wb");
            if (w) {
                const char *msg = "written by the host, read by libcfs\n";
                fwrite(msg, 1, strlen(msg), w);
                fclose(w);
                populated = 1;
            }
            run_cmd("umount '%s' >'%s' 2>&1", mnt, P_LOG);
        } else {
            printf("  SKIP populate (kernel has no exFAT mount)\n");
        }
        rmdir(mnt);
    } else {
        printf("  SKIP populate (not root)\n");
    }

    CFS *c = mk_raw(P_REV_CFS, BASE + sz);
    CHK(c != NULL, "container for the mkfs.exfat image");
    if (!c) return;
    CHK(import_image(c, BASE, P_REV) == 0, "import the foreign image at 1MB");
    CfsExfat *f = cfs_exfat_open(c, BASE, sz, 0);
    CHK(f != NULL, "driver opens the mkfs.exfat volume");
    if (f) {
        uint64_t total = 0, freeb = 0;
        CHK(cfs_exfat_statfs(f, &total, &freeb) == 0 && total > 0 && freeb > 0,
            "statfs on the foreign volume");
        CfsExfatEntry ls[8];
        int n = cfs_exfat_ls(f, "/", ls, 8);
        CHK(n >= 0, "ls on the foreign root");
        printf("  foreign root has %d entries\n", n);
        if (populated) {
            uint8_t buf[128];
            size_t got = 0;
            CHK(cfs_exfat_read_file(f, "/foreign.txt", buf, sizeof buf, &got) == 0 &&
                got == strlen("written by the host, read by libcfs\n") &&
                memcmp(buf, "written by the host, read by libcfs\n", got) == 0,
                "read the host-written file byte-for-byte");
        } else {
            printf("  (populate skipped; parser exercised on the empty volume)\n");
        }
        cfs_exfat_close(f);
    }

    /* Write through the foreign volume too: mkfs.exfat supplied every
     * on-disk structure (boot, FAT, bitmap, up-case table, root), and the
     * driver has to use them without reformatting.  fsck then judges the
     * result, and the bytes are read back through a fresh handle. */
    fprintf(stderr, "  -- write-through on the mkfs.exfat volume --\n");
    CfsExfat *w = cfs_exfat_open(c, BASE, sz, 1);
    CHK(w != NULL, "reopen the foreign volume for writing");
    if (w) {
        uint8_t *rev = malloc(12345);
        if (rev) pattern(rev, 12345, 5150);
        CHK(cfs_exfat_mkdir(w, "/EXTDIR") == 0, "mkdir on the foreign volume");
        CHK(rev && cfs_exfat_write_file(w, "/EXTDIR/REV.BIN", rev, 12345) == 0,
            "write REV.BIN on the foreign volume");
        CHK(cfs_exfat_write_file(w, "/TOP.TXT", "top-level\n", 10) == 0,
            "write TOP.TXT on the foreign volume");
        CHK(cfs_exfat_close(w) == 0, "commit the foreign-volume writes");
        CfsExfat *r = cfs_exfat_open(c, BASE, sz, 0);
        CHK(r != NULL, "reopen the foreign volume read-only");
        if (r) {
            uint8_t *back = malloc(12345);
            size_t got = 0;
            if (back) memset(back, 0, 12345);
            CHK(back && rev &&
                cfs_exfat_read_file(r, "/EXTDIR/REV.BIN", back, 12345, &got) == 0 &&
                got == 12345 && !memcmp(back, rev, 12345),
                "REV.BIN reads back byte-for-byte");
            free(back);
            CfsExfatEntry re;
            CHK(cfs_exfat_stat(r, "/TOP.TXT", &re) == 0 && re.size == 10,
                "TOP.TXT stat on the foreign volume");
            cfs_exfat_close(r);
        }
        free(rev);
    }
    const char *fsck2 = find_tool("fsck.exfat");
    if (fsck2) {
        CHK(export_range(c, BASE, sz, P_REV_OUT) == 0,
            "export the written-through foreign volume");
        int rc2 = run_cmd("'%s' -n '%s' >'%s' 2>&1", fsck2, P_REV_OUT, P_LOG);
        show_log(P_LOG);
        CHK(rc2 == 0, "fsck.exfat -n accepts the written-through foreign volume");
    }
    cfs_close(c);
    unlink(P_REV_CFS);
    unlink(P_REV_OUT);
}

/* ── 4096-byte sectors: the BPB, not the formatter, sets the geometry ── */
static void test_reverse_4k(void) {
    printf("[r2] mkfs.exfat volume with 4096-byte sectors\n");
    const char *mkfs = find_tool("mkfs.exfat");
    const char *fsck = find_tool("fsck.exfat");
    if (!mkfs) {
        printf("  SKIP 4K reverse (mkfs.exfat not installed)\n");
        return;
    }
    uint64_t sz = SMALL_SZ;
    unlink(P_REV2);
    int fd = open(P_REV2, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (fd < 0 || ftruncate(fd, (off_t)sz) != 0) {
        if (fd >= 0) close(fd);
        printf("  SKIP 4K reverse (cannot create the image)\n");
        return;
    }
    close(fd);
    int rc = run_cmd("'%s' -s 4096 '%s' >'%s' 2>&1", mkfs, P_REV2, P_LOG);
    show_log(P_LOG);
    CHK(rc == 0, "mkfs.exfat -s 4096 formatted the image");
    if (rc != 0) return;

    CFS *c = mk_raw(P_REV2_CFS, BASE + sz);
    CHK(c != NULL, "container for the 4K-sector image");
    if (!c) return;
    CHK(import_image(c, BASE, P_REV2) == 0, "import the 4K-sector image");
    uint8_t bs[512];
    CHK(cfs_block_read(c, bs, 512, (off_t)BASE) == 512 &&
        bs[3] == 'E' && (1u << bs[108]) == 4096,
        "boot sector declares 4096-byte sectors");

    CfsExfat *f = cfs_exfat_open(c, BASE, sz, 1);
    CHK(f != NULL, "driver opens the 4K-sector volume");
    if (f) {
        uint64_t total = 0, freeb = 0;
        CHK(cfs_exfat_statfs(f, &total, &freeb) == 0 && total > 0 && freeb > 0,
            "statfs on the 4K-sector volume");
        uint8_t *data = malloc(5000);
        if (data) pattern(data, 5000, 4096);
        CHK(data && cfs_exfat_write_file(f, "/S4K.BIN", data, 5000) == 0,
            "write a file on the 4K-sector volume");
        CHK(cfs_exfat_close(f) == 0, "close the 4K-sector volume");
        if (data) {
            CfsExfat *r = cfs_exfat_open(c, BASE, sz, 0);
            uint8_t *back = malloc(5000);
            size_t got = 0;
            CHK(r && back &&
                cfs_exfat_read_file(r, "/S4K.BIN", back, 5000, &got) == 0 &&
                got == 5000 && !memcmp(back, data, 5000),
                "4K-sector file reads back byte-for-byte");
            free(back);
            if (r) cfs_exfat_close(r);
            free(data);
        }
    }
    if (fsck) {
        CHK(export_range(c, BASE, sz, P_REV2_OUT) == 0,
            "export the edited 4K-sector volume");
        int rc2 = run_cmd("'%s' -n '%s' >'%s' 2>&1", fsck, P_REV2_OUT, P_LOG);
        show_log(P_LOG);
        CHK(rc2 == 0, "fsck.exfat accepts the edited 4K-sector volume");
    }
    cfs_close(c);
    unlink(P_REV2_CFS);
    unlink(P_REV2_OUT);
}


/* ── boot-geometry fixtures ─────────────────────────────────── */
static uint32_t boot_sum(const uint8_t *p, size_t n) {
    uint32_t cs = 0;
    for (size_t i = 0; i < n; i++) {
        if (i == 106 || i == 107 || i == 112) continue;
        cs = ((cs & 1u) ? 0x80000000u : 0u) + (cs >> 1) + p[i];
    }
    return cs;
}

/* Edit a boot-sector field, optionally repair the region checksum, and write
 * the region to the main and/or backup location. */
static void boot_edit(CFS *c, uint64_t base, uint32_t bps, uint8_t *region,
                      uint32_t off, const uint8_t *val, size_t n,
                      int recount, int backup) {
    if (region == NULL) return;
    memcpy(region + off, val, n);
    if (recount) {
        uint32_t sum = boot_sum(region, 11u * bps);
        for (uint32_t i = 0; i < bps; i += 4)
            region[11u * bps + i] = (uint8_t)sum,
            region[11u * bps + i + 1] = (uint8_t)(sum >> 8),
            region[11u * bps + i + 2] = (uint8_t)(sum >> 16),
            region[11u * bps + i + 3] = (uint8_t)(sum >> 24);
    }
    if (backup)
        cfs_block_write(c, region, 12u * bps, (off_t)(base + 12u * bps));
    cfs_block_write(c, region, 12u * bps, (off_t)base);
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void test_geometry(void) {
    printf("[g1] inconsistent boot geometry is rejected\n");
    CFS *c = mk_container(P_CFS, BASE, SMALL_SZ);
    CHK(c != NULL, "geometry fixture");
    if (!c) return;
    XBpb b;
    if (read_bpb(c, BASE, &b) != 0) { CHK(0, "read BPB"); cfs_close(c); return; }

    uint8_t *orig = malloc(12u * (size_t)b.bps);
    uint8_t *work = malloc(12u * (size_t)b.bps);
    CHK(orig && work &&
        cfs_block_read(c, orig, 12u * b.bps, (off_t)BASE) ==
            (ssize_t)(12u * b.bps), "snapshot the boot regions");
    if (!orig || !work) { free(orig); free(work); cfs_close(c); return; }

#define TRY_GEOM(label, off, value, size) do { \
        memcpy(work, orig, 12u * (size_t)b.bps); \
        put32(work + (off), (value)); \
        boot_edit(c, BASE, b.bps, work, (off), work + (off), (size), 1, 1); \
        errno = 0; \
        CfsExfat *g = cfs_exfat_open(c, BASE, SMALL_SZ, 1); \
        CHK(g == NULL && errno == EINVAL, label); \
        if (g) cfs_exfat_close(g); \
    } while (0)

    TRY_GEOM("FAT offset 0 is EINVAL", 80, 0, 4);
    TRY_GEOM("FAT length 0 is EINVAL", 84, 0, 4);
    TRY_GEOM("ClusterCount 0 is EINVAL", 92, 0, 4);
    TRY_GEOM("root cluster past the heap is EINVAL", 96,
             b.cluster_count + 2, 4);
    TRY_GEOM("heap overlapping the FAT is EINVAL", 88, b.fat_off, 4);
    TRY_GEOM("NumberOfFats 0 is EINVAL", 110, 0, 1);
    TRY_GEOM("FAT offset inside the boot region is EINVAL", 80, 4, 4);
#undef TRY_GEOM

    /* VolumeLength = 0 (u64 at 72). */
    memcpy(work, orig, 12u * (size_t)b.bps);
    memset(work + 72, 0, 8);
    boot_edit(c, BASE, b.bps, work, 72, work + 72, 8, 1, 1);
    errno = 0;
    CfsExfat *g = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
    CHK(g == NULL && errno == EINVAL, "VolumeLength 0 is EINVAL");
    if (g) cfs_exfat_close(g);

    /* Main region destroyed, backup intact: the backup is the fallback.
     * The previous cases patched both regions, so restore the backup first. */
    cfs_block_write(c, orig, 12u * b.bps, (off_t)(BASE + 12u * b.bps));
    memcpy(work, orig, 12u * (size_t)b.bps);
    uint32_t zero = 0;
    boot_edit(c, BASE, b.bps, work, 80, (uint8_t *)&zero, 4, 0, 0);
    CfsExfat *fb = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
    CHK(fb != NULL, "a damaged main boot region falls back to the backup");
    if (fb) cfs_exfat_close(fb);

    /* Restore both regions for the rest of the suite. */
    cfs_block_write(c, orig, 12u * b.bps, (off_t)BASE);
    cfs_block_write(c, orig, 12u * b.bps, (off_t)(BASE + 12u * b.bps));
    free(orig);
    free(work);
    cfs_close(c);
    unlink(P_CFS);
}

/* ── NoFatChain: a contiguous stream ignores the FAT ────────── */
static void test_nofat(void) {
    printf("[n1] NoFatChain (contiguous) stream read by the driver\n");
    CFS *c = mk_container_spc(P_CFS, BASE, SMALL_SZ, 1);
    CHK(c != NULL, "NoFatChain fixture");
    if (!c) return;
    CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
    uint8_t *data = malloc(3000);
    if (data) pattern(data, 3000, 6161);
    CHK(f && data && cfs_exfat_write_file(f, "/contig.bin", data, 3000) == 0,
        "write a contiguous file");
    if (f) CHK(cfs_exfat_close(f) == 0, "close the NoFatChain fixture");
    XBpb b;
    uint64_t prim = 0;
    CHK(read_bpb(c, BASE, &b) == 0 &&
        find_root_entry(c, BASE, &b, "contig.bin", &prim) == 0,
        "locate the entry set");
    uint64_t stream = prim + 32;
    uint32_t first = get_u32(c, stream + 20);
    /* Confirm the allocator made one contiguous run, then clear the FAT
     * entries and set NoFatChain: a correct reader must not consult them. */
    int contiguous = 1;
    uint32_t need = (uint32_t)((3000 + b.cluster_size - 1) / b.cluster_size);
    for (uint32_t i = 0; i < need; i++) {
        uint32_t next = 0;
        if (read_fat(c, BASE, &b, first + i, &next) != 0) contiguous = 0;
        if (i + 1 < need && next != first + i + 1) contiguous = 0;
        write_fat(c, BASE, &b, first + i, 0);
    }
    CHK(contiguous, "the written file occupies one contiguous run");
    uint8_t fv = 0x03;                    /* NoFatChain, AllocationPossible */
    CHK(cfs_block_write(c, &fv, 1, (off_t)(stream + 1)) == 0,
        "set NoFatChain in the stream extension");
    resum_set(c, prim);
    CfsExfat *r = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
    CHK(r != NULL, "open the NoFatChain volume");
    if (r) {
        uint8_t *back = malloc(3000);
        size_t got = 0;
        CHK(back && data &&
            cfs_exfat_read_file(r, "/contig.bin", back, 3000, &got) == 0 &&
            got == 3000 && !memcmp(back, data, 3000),
            "NoFatChain file reads back without the FAT");
        free(back);
        cfs_exfat_close(r);
    }

    /* Append past the contiguous run: the driver has to turn the stream into
     * a FAT chain, keep every old byte and persist the new clusters.  A
     * foreign/Windows volume can leave a directory or file contiguous, so
     * this is the write half of NoFatChain support. */
    uint8_t *extra = malloc(1000);
    if (extra) pattern(extra, 1000, 6162);
    CfsExfat *w = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
    CHK(w != NULL, "reopen the NoFatChain volume for writing");
    if (w) {
        CfsExfatFile *fh = NULL;
        CHK(cfs_exfat_file_open(w, "/contig.bin", 0, &fh) == 0,
            "open the NoFatChain file");
        if (fh) {
            CHK(cfs_exfat_file_write(fh, extra, 1000, 3000) == 1000,
                "append past the contiguous run");
            CHK(cfs_exfat_file_close(fh) == 0, "commit the conversion");
        }
        cfs_exfat_close(w);
    }
    uint8_t flag_now = 0;
    if (extra)
        CHK(cfs_block_read(c, &flag_now, 1, (off_t)(stream + 1)) == 1 &&
            !(flag_now & 0x02), "the stream is a FAT chain after the append");
    CfsExfat *r2 = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
    CHK(r2 != NULL, "reopen after the conversion");
    if (r2 && data && extra) {
        uint8_t *all = malloc(4000);
        size_t got = 0;
        CHK(all && cfs_exfat_read_file(r2, "/contig.bin", all, 4000, &got) == 0 &&
            got == 4000 && !memcmp(all, data, 3000) &&
            !memcmp(all + 3000, extra, 1000),
            "the converted file keeps the old bytes and adds the new");
        free(all);
        cfs_exfat_close(r2);
    } else if (r2) {
        cfs_exfat_close(r2);
    }
    free(extra);

    /* The same conversion on a directory: a contiguous directory that has to
     * grow while a long-name entry is created in it.  The create extends it
     * (and converts the chain); the file's close must still find the set. */
    {
        CfsExfat *dd = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
        if (dd) {
            CHK(cfs_exfat_mkdir(dd, "/d") == 0, "mkdir /d (contiguous case)");
            cfs_exfat_close(dd);
        }
        uint64_t dprim = 0;
        CHK(find_root_entry(c, BASE, &b, "d", &dprim) == 0 && dprim != 0,
            "locate /d's entry set");
        if (dprim) {
            uint8_t dfv = 0x03;
            CHK(cfs_block_write(c, &dfv, 1, (off_t)(dprim + 32 + 1)) == 0,
                "make /d NoFatChain");
            resum_set(c, dprim);
        }
        char lpath[300];
        lpath[0] = '/';
        lpath[1] = 'd';
        lpath[2] = '/';
        memset(lpath + 3, 'q', 255);
        lpath[258] = 0;
        dd = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
        if (dd && dprim) {
            CfsExfatFile *lf = NULL;
            CHK(cfs_exfat_file_open(dd, lpath, CFS_EXFAT_CREATE, &lf) == 0,
                "create a 255-unit name in the contiguous directory");
            if (lf) {
                CHK(cfs_exfat_file_write(lf, "Z", 1, 0) == 1,
                    "write through the converted directory");
                CHK(cfs_exfat_file_close(lf) == 0,
                    "close finds the set in the grown directory");
            }
            CfsExfatEntry le;
            CHK(cfs_exfat_stat(dd, lpath, &le) == 0 && le.size == 1,
                "the long-name file has its byte after the conversion");
            cfs_exfat_close(dd);
        } else if (dd) {
            cfs_exfat_close(dd);
        }
    }
    free(data);
    cfs_close(c);
    unlink(P_CFS);
}

/* ── regressions found by an independent review ─────────────── */
static int all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

static void test_regressions(void) {
    printf("[r3] review regressions: parent type, '.', spanning sets, VDL\n");
    CFS *c = mk_container_spc(P_REG, BASE, SMALL_SZ, 1);
    CHK(c != NULL, "40MB fixture for the 512-byte-cluster cases");
    if (!c) return;
    XBpb b;
    if (read_bpb(c, BASE, &b) != 0) {
        CHK(0, "read BPB");
        cfs_close(c);
        unlink(P_REG);
        return;
    }
    printf("  geometry: %u B/sector, %u B/cluster\n", b.bps, b.cluster_size);
    CHK(b.cluster_size == 512, "the fixture has 512-byte clusters (16 slots)");

    CfsExfat *f = cfs_exfat_open(c, BASE, SMALL_SZ, 1);
    CHK(f != NULL, "open the fixture");
    if (!f) { cfs_close(c); unlink(P_REG); return; }

    /* (a) mkdir under a file must not open the file's data as a directory. */
    size_t cs = b.cluster_size;
    uint8_t *pat = malloc(cs);
    if (pat) {
        pattern(pat, cs, 77);
        CHK(cfs_exfat_write_file(f, "/plain.bin", pat, cs) == 0,
            "write a file that is exactly one cluster");
        uint64_t t0 = 0, f0 = 0, t1 = 0, f1 = 0;
        CHK(cfs_exfat_statfs(f, &t0, &f0) == 0, "statfs before the refused mkdir");
        CHKFAIL(cfs_exfat_mkdir(f, "/plain.bin/child"), ENOTDIR,
                "mkdir under a file is ENOTDIR");
        CHK(check_file(f, "/plain.bin", pat, cs),
            "the file's data survives the refused mkdir");
        CHK(cfs_exfat_statfs(f, &t1, &f1) == 0 && f0 == f1,
            "the refused mkdir did not leak a cluster");
        free(pat);
    }

    /* (b) "." and ".." are not deletable. */
    CHK(cfs_exfat_mkdir(f, "/d") == 0, "mkdir /d");
    CHKFAIL(cfs_exfat_unlink(f, "/d/."), EINVAL, "unlink /d/. is EINVAL");
    CHKFAIL(cfs_exfat_unlink(f, "/d/.."), EINVAL, "unlink /d/.. is EINVAL");
    CfsExfatEntry e;
    CHK(cfs_exfat_stat(f, "/d", &e) == 0 && e.is_dir,
        "/d still exists after the refusals");

    /* (c) A 255-unit name needs 19 slots; a 512-byte cluster holds 16, so
     * the set has to cross a cluster boundary both to disk and back. */
    char name[257], path[300];
    memset(name, 'q', 255);
    name[255] = 0;
    snprintf(path, sizeof path, "/%s", name);
    uint8_t payload[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    CHK(cfs_exfat_write_file(f, path, payload, sizeof payload) == 0,
        "write a 255-unit name on 512-byte clusters");
    CHK(cfs_exfat_stat(f, path, &e) == 0 && e.size == sizeof payload &&
        !e.is_dir, "stat finds the spanning entry set");
    CHK(check_file(f, path, payload, sizeof payload),
        "the spanning set's data reads back");
    cfs_exfat_close(f);

    CfsExfat *g = cfs_exfat_open(c, BASE, SMALL_SZ, 0);
    CHK(g != NULL, "reopen read-only for a fresh directory scan");
    if (g) {
        CHK(cfs_exfat_stat(g, path, &e) == 0 && e.size == sizeof payload,
            "the spanning entry set survives a reopen");
        CfsExfatEntry ls[16];
        int n = cfs_exfat_ls(g, "/", ls, 16);
        CHK(n == 3, "root lists all three entries after the reopen");
        cfs_exfat_close(g);
    }
    cfs_close(c);
    unlink(P_REG);

    /* (d) ValueDataLength: [VDL, DataLength) reads as zero, and a write past
     * the VDL zeroes the span it jumps over -- inside the readable range and
     * on an append at EOF.  A foreign writer (Windows preallocation) can
     * leave VDL < DataLength, so patch the entries to look like one. */
    CFS *c2 = mk_container_spc(P_REG2, BASE, SMALL_SZ, 1);
    CHK(c2 != NULL, "VDL fixture");
    if (!c2) return;
    XBpb b2;
    if (read_bpb(c2, BASE, &b2) != 0) {
        CHK(0, "read BPB");
        cfs_close(c2);
        unlink(P_REG2);
        return;
    }
    CfsExfat *v = cfs_exfat_open(c2, BASE, SMALL_SZ, 1);
    CHK(v != NULL, "open the VDL fixture");
    if (!v) { cfs_close(c2); unlink(P_REG2); return; }

    enum { VSZ = 3000 };
    uint8_t *want1 = malloc(VSZ), *want2 = malloc(VSZ);
    if (want1 && want2) {
        pattern(want1, VSZ, 11);
        pattern(want2, VSZ, 12);
        CHK(cfs_exfat_write_file(v, "/v1.bin", want1, VSZ) == 0,
            "write /v1.bin");
        CHK(cfs_exfat_write_file(v, "/v2.bin", want2, VSZ) == 0,
            "write /v2.bin");
        uint64_t p1 = 0, p2 = 0;
        CHK(find_root_entry(c2, BASE, &b2, "v1.bin", &p1) == 0 && p1 != 0,
            "locate /v1.bin's entry");
        CHK(find_root_entry(c2, BASE, &b2, "v2.bin", &p2) == 0 && p2 != 0,
            "locate /v2.bin's entry");
        if (p1 && p2) {
            patch_u64(c2, p1 + 32 + 8, 10);       /* stream ValidDataLength */
            resum_set(c2, p1);
            patch_u64(c2, p2 + 32 + 8, 10);
            resum_set(c2, p2);
        }
        cfs_exfat_close(v);
        v = cfs_exfat_open(c2, BASE, SMALL_SZ, 1);
        CHK(v != NULL, "reopen after the VDL patch");
        if (v && p1 && p2) {
            uint8_t got[VSZ + 8];
            CfsExfatFile *fh = NULL;
            CHK(cfs_exfat_file_open(v, "/v1.bin", 0, &fh) == 0,
                "open the patched /v1.bin");
            if (fh) {
                CHK(cfs_exfat_file_size(fh) == VSZ, "size is unchanged");
                CHK(cfs_exfat_file_read(fh, got, VSZ - 10, 10) == VSZ - 10 &&
                    all_zero(got, VSZ - 10), "[VDL,size) reads as zero");
                CHK(cfs_exfat_file_write(fh, "ABCDEFGH", 8, 1000) == 8,
                    "write inside the readable span");
                CHK(cfs_exfat_file_read(fh, got, VSZ, 0) == VSZ,
                    "read the whole file back");
                CHK(memcmp(got, want1, 10) == 0, "[0,VDL) is intact");
                CHK(all_zero(got + 10, 990),
                    "the write zeroed [VDL,offset) instead of exposing stale bytes");
                CHK(memcmp(got + 1000, "ABCDEFGH", 8) == 0,
                    "the write landed at its offset");
                CHK(all_zero(got + 1008, VSZ - 1008),
                    "past the advanced VDL reads as zero");
                cfs_exfat_file_close(fh);
            }
            fh = NULL;
            CHK(cfs_exfat_file_open(v, "/v1.bin", 0, &fh) == 0,
                "reopen /v1.bin");
            if (fh) {
                memset(got, 0xAA, sizeof got);
                CHK(cfs_exfat_file_read(fh, got, VSZ, 0) == VSZ &&
                    memcmp(got + 1000, "ABCDEFGH", 8) == 0 &&
                    all_zero(got + 10, 990),
                    "the committed VDL survives a reopen");
                cfs_exfat_file_close(fh);
            }
            fh = NULL;
            CHK(cfs_exfat_file_open(v, "/v2.bin", 0, &fh) == 0,
                "open the patched /v2.bin");
            if (fh) {
                CHK(cfs_exfat_file_write(fh, "IJKLMNOP", 8, VSZ) == 8,
                    "append past EOF");
                CHK(cfs_exfat_file_size(fh) == VSZ + 8, "size grows by the append");
                memset(got, 0xAA, sizeof got);
                CHK(cfs_exfat_file_read(fh, got, VSZ + 8, 0) == VSZ + 8,
                    "read the appended file");
                CHK(memcmp(got, want2, 10) == 0 &&
                    all_zero(got + 10, VSZ - 10) &&
                    memcmp(got + VSZ, "IJKLMNOP", 8) == 0,
                    "the append exposed no stale bytes below EOF");
                cfs_exfat_file_close(fh);
            }
        }
        free(want1);
        free(want2);
    }

    /* (e) AllocationPossible is 1 even for an empty file. */
    CfsExfatFile *zf = NULL;
    if (cfs_exfat_file_open(v, "/z.bin", CFS_EXFAT_CREATE, &zf) == 0) {
        cfs_exfat_file_close(zf);
        uint64_t zp = 0;
        CHK(find_root_entry(c2, BASE, &b2, "z.bin", &zp) == 0 && zp != 0,
            "locate /z.bin's entry");
        uint8_t flag = 0;
        CHK(zp && cfs_block_read(c2, &flag, 1, (off_t)(zp + 32 + 1)) == 1 &&
            flag == 0x01, "an empty file's stream says AllocationPossible");
    }

    /* (e2) One handle per entry: a stale handle must not outlive unlink and
     * write through a reused slot, and a second handle would overwrite the
     * first one's size/chain at close. */
    if (v) {
        uint8_t fb[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        CHK(cfs_exfat_write_file(v, "/h.bin", fb, sizeof fb) == 0,
            "write /h.bin");
        CfsExfatFile *h1 = NULL, *h2 = NULL;
        CHK(cfs_exfat_file_open(v, "/h.bin", 0, &h1) == 0, "open /h.bin");
        CHKFAIL(cfs_exfat_file_open(v, "/h.bin", 0, &h2), EBUSY,
                "a second handle on the same file is EBUSY");
        CHKFAIL(cfs_exfat_unlink(v, "/h.bin"), EBUSY,
                "unlink while a handle is open is EBUSY");
        if (h1) CHK(cfs_exfat_file_close(h1) == 0, "close the handle");
        CHK(cfs_exfat_unlink(v, "/h.bin") == 0, "unlink after close");
    }

    /* (f) a preallocated tail on a FAT chain -- more clusters than
     * DataLength needs -- must still read; some writers allocate ahead. */
    uint8_t *pbuf = malloc(1024);
    if (v && pbuf) {
        pattern(pbuf, 1024, 21);
        CHK(cfs_exfat_write_file(v, "/pre.bin", pbuf, 1024) == 0,
            "write a two-cluster file");
        uint8_t one[512];
        pattern(one, sizeof one, 22);
        CHK(cfs_exfat_write_file(v, "/pad.bin", one, sizeof one) == 0,
            "write a one-cluster file to borrow its cluster");
        uint64_t ppre = 0, ppad = 0;
        CHK(find_root_entry(c2, BASE, &b2, "pre.bin", &ppre) == 0 && ppre != 0,
            "locate /pre.bin's entry");
        CHK(find_root_entry(c2, BASE, &b2, "pad.bin", &ppad) == 0 && ppad != 0,
            "locate /pad.bin's entry");
        if (ppre && ppad) {
            uint32_t pre_first = get_u32(c2, ppre + 32 + 20);
            uint32_t pad_first = get_u32(c2, ppad + 32 + 20);
            uint32_t second = 0;
            if (read_fat(c2, BASE, &b2, pre_first, &second) == 0 &&
                second < 0xFFFFFFF8u)
                write_fat(c2, BASE, &b2, second, pad_first);
            cfs_exfat_close(v);
            v = cfs_exfat_open(c2, BASE, SMALL_SZ, 0);
            CHK(v != NULL, "reopen after extending the chain");
            if (v) {
                CHK(check_file(v, "/pre.bin", pbuf, 1024),
                    "the file reads with a preallocated tail");
                cfs_exfat_close(v);
            }
            v = NULL;
        }
    }
    free(pbuf);
    if (v) cfs_exfat_close(v);
    cfs_close(c2);
    unlink(P_REG2);
}

int main(void) {
    signal(SIGALRM, on_alarm);
    alarm(600);
    setvbuf(stdout, NULL, _IOLBF, 0);

    P_CFS = own_scratch("test_exfat.cfs");
    P_IMG = own_scratch("test_exfat.img");
    P_LOG = own_scratch("test_exfat.log");
    P_REV = own_scratch("test_exfat_rev.img");
    P_REV_CFS = own_scratch("test_exfat_rev.cfs");
    P_REV_OUT = own_scratch("test_exfat_rev_out.img");
    P_REV2 = own_scratch("test_exfat_rev4k.img");
    P_REV2_CFS = own_scratch("test_exfat_rev4k.cfs");
    P_REV2_OUT = own_scratch("test_exfat_rev4k_out.img");
    P_REG = own_scratch("test_exfat_reg.cfs");
    P_REG2 = own_scratch("test_exfat_reg2.cfs");
    fprintf(stderr, "scratch: %s\n", scratch_dir());

    test_functional();
    test_corruption();
    test_geometry();
    test_nofat();
    test_regressions();
    test_reverse();
    test_reverse_4k();

    alarm(0);
    fprintf(stderr, "\n=== %s ===\n", failed ? "FAILURES" : "0 failures");
    return failed ? 1 : 0;
}
