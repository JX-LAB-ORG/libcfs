/* test/cfs_fat_test.c — FAT32 read/write regressions.
 *
 * Builds volumes with cfs_mkfs_fat32_at (one at a non-zero base offset),
 * drives them through cfs_fat.h, then hands the exported image to
 * fsck.fat/mtools and reads a mtools-built image back with the driver.
 * The external half is skipped when those tools are not installed.
 */
#include "../cfs.h"
#include "scratch.h"
#include <errno.h>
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

#define VOL_SZ  (34ULL * 1024 * 1024)   /* FAT32 minimum the formatter accepts */
#define BASE    (1ULL * 1024 * 1024)    /* deliberately not offset 0 */
#define REV_SZ  (16ULL * 1024 * 1024)   /* mtools allows a smaller FAT32 */
#define CHUNK   (256ULL * 1024)

static const char *P_CFS;
static const char *P_IMG;
static const char *P_LOG;
static const char *P_REV;
static const char *P_REV_CFS;
static const char *P_REV_OUT;

/* scratch_path() hands out a small ring of static buffers; paths that live
 * longer than the next few calls have to own their storage. */
static const char *own_scratch(const char *name) {
    const char *p = scratch_path(name);
    char *d = strdup(p);
    if (!d) { perror("strdup"); exit(2); }
    return d;
}

static void on_alarm(int sig) {
    (void)sig;
    fprintf(stderr, "  FAIL: alarm — a corrupt chain did not fail cleanly\n");
    _exit(2);
}

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void pattern(uint8_t *p, size_t n, uint32_t seed) {
    uint32_t x = seed * 2654435761u + 0x9E3779B9u;
    for (size_t i = 0; i < n; i++) {
        x = x * 1664525u + 1013904223u;
        p[i] = (uint8_t)(x >> 24);
    }
}

static int ci_eq(const char *a, const char *b) {
    while (*a && *b) {
        unsigned int ca = (unsigned char)*a++, cb = (unsigned char)*b++;
        if (ca >= 'a' && ca <= 'z') ca -= 32;
        if (cb >= 'a' && cb <= 'z') cb -= 32;
        if (ca != cb) return 0;
    }
    return !*a && !*b;
}

typedef struct {
    uint32_t bps, spc, reserved, nfats, fatsz, root_cluster;
    uint32_t cluster_count, max_cluster, data_start;
} Bpb;

static int read_bpb(CFS *c, uint64_t base, Bpb *b) {
    uint8_t bs[512];
    if (cfs_block_read(c, bs, sizeof bs, (off_t)base) != (ssize_t)sizeof bs) return -1;
    if (bs[510] != 0x55 || bs[511] != 0xAA) return -1;
    b->bps = le16(bs + 0x0B);
    b->spc = bs[0x0D];
    b->reserved = le16(bs + 0x0E);
    b->nfats = bs[0x10];
    b->fatsz = le32(bs + 0x24);
    b->root_cluster = le32(bs + 0x2C);
    uint64_t total = le32(bs + 0x20) ? le32(bs + 0x20) : le16(bs + 0x13);
    b->data_start = b->reserved + b->nfats * b->fatsz;
    uint64_t clusters = (total - b->data_start) / b->spc;
    b->cluster_count = (uint32_t)clusters;
    b->max_cluster = (uint32_t)clusters + 1;
    return 0;
}

static CFS *mk_container(const char *path, uint64_t base, uint64_t size) {
    unlink(path);
    CFS *c = cfs_create(path);
    if (!c) return NULL;
    if (cfs_set_raw(c) != 0) { cfs_close(c); return NULL; }
    if (cfs_block_resize(c, base + size) != 0) { cfs_close(c); return NULL; }
    if (cfs_mkfs_fat32_at(c, base, size) != 0) { cfs_close(c); return NULL; }
    return c;
}

/* A raw device range with no filesystem; the reverse test imports an image
 * another tool built into it. */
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
        size_t n = (size - off) > (1 << 20) ? (size_t)(1 << 20) : (size_t)(size - off);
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

static int write_host(const char *path, const void *buf, size_t n) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    /* fwrite(NULL, 1, 0, fp) is undefined even though no byte is read;
     * empty host files are part of the reverse-direction tests. */
    size_t w = n ? fwrite(buf, 1, n, fp) : 0;
    fclose(fp);
    return w == n ? 0 : -1;
}

static long host_size(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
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

static void show_log(const char *path) {
    FILE *fp = fopen(path, "r");
    char line[512];
    if (!fp) { fprintf(stderr, "  (no log %s)\n", path); return; }
    while (fgets(line, sizeof line, fp)) fputs(line, stdout);
    fclose(fp);
}

static int log_has(const char *path, const char *needle) {
    FILE *fp = fopen(path, "r");
    char line[1024];
    int found = 0;
    if (!fp) return 0;
    while (!found && fgets(line, sizeof line, fp))
        if (strstr(line, needle)) found = 1;
    fclose(fp);
    return found;
}

static int ls_find(CfsFat *f, const char *dir, const char *name,
                   CfsFatEntry *out) {
    CfsFatEntry e[128];
    int n = cfs_fat_ls(f, dir, e, 128);
    if (n < 0) return -1;
    for (int i = 0; i < n; i++) {
        if (ci_eq(e[i].name, name) || ci_eq(e[i].short_name, name)) {
            if (out) *out = e[i];
            return 1;
        }
    }
    return 0;
}

static void roundtrip(CfsFat *f, const char *path, const uint8_t *data,
                      size_t n, const char *label) {
    char msg[256];
    snprintf(msg, sizeof msg, "%s: write %zu bytes", label, n);
    CHK(cfs_fat_write_file(f, path, data, n) == 0, msg);

    CfsFatEntry e;
    snprintf(msg, sizeof msg, "%s: stat", label);
    CHK(cfs_fat_stat(f, path, &e) == 0 && !e.is_dir && e.size == n, msg);

    uint8_t *back = malloc(n ? n : 1);
    size_t got = (size_t)-1;
    snprintf(msg, sizeof msg, "%s: read back", label);
    CHK(cfs_fat_read_file(f, path, back, n, &got) == 0 && got == n &&
        (n == 0 || memcmp(back, data, n) == 0), msg);
    free(back);
}

/* ── synthetic FAT12/FAT16 images ────────────────────────────
 * Small hand-built volumes: a fixed root region, 12-bit packed or 16-bit
 * entries, and one chain that crosses a cluster boundary.  They make the
 * FAT12/16 reader testable without any external tool. */
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void fat12_put(uint8_t *fat, uint32_t n, uint16_t v) {
    uint32_t off = n + (n >> 1);
    if (n & 1) {
        fat[off] = (uint8_t)((fat[off] & 0x0F) | ((v & 0x0F) << 4));
        fat[off + 1] = (uint8_t)(v >> 4);
    } else {
        fat[off] = (uint8_t)(v & 0xFF);
        fat[off + 1] = (uint8_t)((fat[off + 1] & 0xF0) | ((v >> 8) & 0x0F));
    }
}
static void fat16_put(uint8_t *fat, uint32_t n, uint16_t v) {
    put16(fat + (size_t)n * 2, v);
}

static void synth_dirent(uint8_t *e, const uint8_t name11[11], uint8_t attr,
                         uint32_t cluster, uint32_t size) {
    memset(e, 0, 32);
    memcpy(e, name11, 11);
    e[11] = attr;
    uint16_t date = (uint16_t)(((2024 - 1980) << 9) | (1 << 5) | 2);
    uint16_t tm = (uint16_t)((3 << 11) | (4 << 5) | (6 / 2));
    put16(e + 14, tm); put16(e + 16, date); put16(e + 18, date);
    put16(e + 20, (uint16_t)(cluster >> 16));
    put16(e + 22, tm); put16(e + 24, date);
    put16(e + 26, (uint16_t)cluster);
    put32(e + 28, size);
}

static uint8_t *build_synth_fat(int bits, size_t *out_len,
                                const uint8_t pattern700[700]) {
    uint32_t bps = 512, spc = 1, reserved = 1, nfats = 1;
    uint32_t root_ents = bits == 12 ? 16 : 128;
    uint32_t fat_sz = bits == 12 ? 1 : 18;
    uint32_t total = bits == 12 ? 64 : 4608;
    uint32_t root_start = reserved + nfats * fat_sz;
    uint32_t root_sectors = (root_ents * 32 + bps - 1) / bps;
    uint32_t data_start = root_start + root_sectors;
    uint32_t clusters = (total - data_start) / spc;
    if (bits == 12) {
        if (clusters == 0 || clusters >= 4085) return NULL;
    } else {
        if (clusters < 4085 || clusters >= 65525) return NULL;
    }
    uint8_t *img = calloc(1, (size_t)total * bps);
    if (!img) return NULL;

    uint8_t *bs = img;
    bs[0] = 0xEB; bs[1] = 0x3C; bs[2] = 0x90;
    memcpy(bs + 3, "CFS-TEST", 8);
    put16(bs + 0x0B, (uint16_t)bps);
    bs[0x0D] = (uint8_t)spc;
    put16(bs + 0x0E, (uint16_t)reserved);
    bs[0x10] = (uint8_t)nfats;
    put16(bs + 0x11, (uint16_t)root_ents);
    put16(bs + 0x13, (uint16_t)total);
    bs[0x15] = 0xF8;
    put16(bs + 0x16, (uint16_t)fat_sz);
    put16(bs + 0x18, 18);
    put16(bs + 0x1A, 2);
    put32(bs + 0x1C, 0);
    put32(bs + 0x20, 0);
    /* FAT12/16 extended BPB lives at 0x24 (not the FAT32 offsets): drive,
     * boot signature, volume id, label, filesystem type.  fsck.fat checks
     * the label against the root-directory record. */
    static const uint8_t label[11] = {'C','F','S','-','S','Y','N','T','H',' ',' '};
    bs[0x24] = 0x80;
    bs[0x25] = 0;
    bs[0x26] = 0x29;
    put32(bs + 0x27, 0x12345678u);
    memcpy(bs + 0x2B, label, 11);
    memcpy(bs + 0x36, bits == 12 ? "FAT12   " : "FAT16   ", 8);
    bs[510] = 0x55; bs[511] = 0xAA;

    uint8_t *fat = img + (size_t)reserved * bps;
    if (bits == 12) {
        fat12_put(fat, 0, 0x0FF8); fat12_put(fat, 1, 0x0FFF);
        fat12_put(fat, 2, 3);      fat12_put(fat, 3, 0x0FFF);
        fat12_put(fat, 4, 0x0FFF); fat12_put(fat, 5, 0x0FFF);
    } else {
        fat16_put(fat, 0, 0xFFF8); fat16_put(fat, 1, 0xFFFF);
        fat16_put(fat, 2, 3);      fat16_put(fat, 3, 0xFFFF);
        fat16_put(fat, 4, 0xFFFF); fat16_put(fat, 5, 0xFFFF);
    }

    static const uint8_t n_boot[11]   = {'B','O','O','T','X','6','4',' ','E','F','I'};
    static const uint8_t n_dir[11]    = {'S','U','B','D','I','R',' ',' ',' ',' ',' '};
    static const uint8_t n_empty[11]  = {'E','M','P','T','Y',' ',' ',' ','B','I','N'};
    static const uint8_t n_hello[11]  = {'H','E','L','L','O',' ',' ',' ','T','X','T'};
    static const uint8_t n_dot[11]    = {'.',' ',' ',' ',' ',' ',' ',' ',' ',' ',' '};
    static const uint8_t n_dotdot[11] = {'.','.',' ',' ',' ',' ',' ',' ',' ',' ',' '};
    uint8_t *root = img + (size_t)root_start * bps;
    synth_dirent(root,       label,   0x08, 0, 0);
    synth_dirent(root + 32,  n_boot,  0x20, 2, 700);
    synth_dirent(root + 64,  n_dir,   0x10, 4, 0);
    synth_dirent(root + 96,  n_empty, 0x20, 0, 0);

    uint8_t *data = img + (size_t)data_start * bps;
    memcpy(data, pattern700, 512);
    memcpy(data + 512, pattern700 + 512, 188);
    uint8_t *sub = data + 2 * 512;
    synth_dirent(sub,       n_dot,    0x10, 4, 0);
    synth_dirent(sub + 32,  n_dotdot, 0x10, 0, 0);
    synth_dirent(sub + 64,  n_hello,  0x20, 5, 1);
    data[3 * 512] = 'Z';

    *out_len = (size_t)total * bps;
    return img;
}

static void test_fat1216_synthetic(void) {
    for (int bits = 12; bits <= 16; bits += 4) {
        printf("[s%d] synthetic FAT%d: fixed root, packed entries, read-only\n", bits, bits);
        uint8_t pat[700];
        pattern(pat, sizeof pat, (uint32_t)(700 + bits));
        size_t len = 0;
        uint8_t *img = build_synth_fat(bits, &len, pat);
        CHK(img != NULL && len > 0, "build synthetic image");
        if (!img) continue;

        const char *imgpath = own_scratch(bits == 12 ? "synth12.img" : "synth16.img");
        const char *cfsp = own_scratch(bits == 12 ? "synth12.cfs" : "synth16.cfs");
        CHK(write_host(imgpath, img, len) == 0, "write synthetic image to host");

        CFS *c = mk_raw(cfsp, BASE + len);
        CHK(c != NULL, "raw container for the synthetic image");
        if (c) {
            CHK(cfs_block_write(c, img, len, (off_t)BASE) == 0, "load synthetic image");
            CfsFat *f = cfs_fat_open(c, BASE, len, 0);
            CHK(f != NULL, "open synthetic volume read-only");
            if (f) {
                uint8_t back[700];
                size_t got = 0;
                CHK(cfs_fat_read_file(f, "/BOOTX64.EFI", back, sizeof back, &got) == 0 &&
                    got == 700 && memcmp(back, pat, 700) == 0,
                    "read a chain crossing a cluster boundary");
                got = 0;
                CHK(cfs_fat_read_file(f, "/SUBDIR/HELLO.TXT", back, sizeof back, &got) == 0 &&
                    got == 1 && back[0] == 'Z', "read a file in a subdirectory");
                CfsFatEntry e;
                CHK(cfs_fat_stat(f, "/EMPTY.BIN", &e) == 0 && e.size == 0,
                    "empty file has size 0");
                CHK(cfs_fat_stat(f, "/subdir/hello.txt", &e) == 0 && e.size == 1,
                    "case-insensitive lookup");
                CHK(ls_find(f, "/", "SUBDIR", &e) == 1 && e.is_dir,
                    "fixed root lists a directory");
                CHK(ls_find(f, "/SUBDIR", "HELLO.TXT", &e) == 1,
                    "subdirectory lists a file");
                CHK(cfs_fat_stat(f, "/", &e) == 0 && e.is_dir, "stat root");
                uint64_t total2 = 0, freeb = 0;
                CHK(cfs_fat_statfs(f, &total2, &freeb) == 0 && freeb > 0 &&
                    freeb < total2, "statfs on FAT12/16");

                errno = 0;
                CfsFat *rw = cfs_fat_open(c, BASE, len, 1);
                CHK(rw == NULL && errno == EROFS,
                    "writable open refused with EROFS");
                if (rw) cfs_fat_close(rw);
                CHKFAIL(cfs_fat_mkdir(f, "/X"), EROFS, "mkdir on a read-only FAT12/16 volume");
                CHK(cfs_fat_close(f) == 0, "close synthetic volume");
            }
            cfs_close(c);
        }

        if (have_cmd("fsck.fat")) {
            int rc = run_cmd("fsck.fat -n '%s' >'%s' 2>&1", imgpath, P_LOG);
            printf("  fsck.fat on the fixture:\n");
            show_log(P_LOG);
            CHK(rc == 0, "synthetic fixture is fsck-clean");
        }
        if (have_cmd("mcopy")) {
            const char *out = own_scratch(bits == 12 ? "synth12_extract.bin"
                                                     : "synth16_extract.bin");
            unlink(out);
            int rc = run_cmd("mcopy -i '%s' -n '::/BOOTX64.EFI' '%s' >'%s' 2>&1",
                             imgpath, out, P_LOG);
            FILE *fp = fopen(out, "rb");
            uint8_t ref[700];
            size_t n = fp ? fread(ref, 1, sizeof ref, fp) : 0;
            if (fp) fclose(fp);
            CHK(rc == 0 && n == 700 && memcmp(ref, pat, 700) == 0,
                "mtools agrees on the synthetic file bytes");
        }
        free(img);
    }
}

/* ── optional: the real El Torito EFI image from an Alpine ISO ──
 * Set CFS_FAT_REAL_IMAGE to the 1.44MB efi.img (ISO bytes 77*2048..
 * +1474560).  The ordinary test suite skips this; the synthetic volumes
 * above cover FAT12/FAT16 without external inputs. */
static void test_real_efi(void) {
    const char *path = getenv("CFS_FAT_REAL_IMAGE");
    if (!path || !*path) {
        printf("[x1] SKIP real EFI image (CFS_FAT_REAL_IMAGE unset)\n");
        return;
    }
    printf("[x1] real El Torito EFI image: %s\n", path);
    long sz = host_size(path);
    CHK(sz > 0, "real image exists");
    if (sz <= 0) return;
    FILE *fp = fopen(path, "rb");
    uint8_t *img = malloc((size_t)sz);
    size_t n = fp ? fread(img, 1, (size_t)sz, fp) : 0;
    if (fp) fclose(fp);
    CHK(n == (size_t)sz, "read the real image");

    const char *cfsp = own_scratch("real_efi.cfs");
    CFS *c = mk_raw(cfsp, BASE + (uint64_t)sz);
    CHK(c != NULL, "container for the real image");
    if (!c) { free(img); return; }
    CHK(cfs_block_write(c, img, (size_t)sz, (off_t)BASE) == 0, "load the real image");

    uint8_t bs[512];
    CHK(cfs_block_read(c, bs, sizeof bs, (off_t)BASE) == (ssize_t)sizeof bs, "read boot sector");
    uint16_t root_ents = le16(bs + 0x11);
    uint16_t fat16 = le16(bs + 0x16);
    CHK(root_ents == 224 && fat16 == 9,
        "BPB is the 1.44MB floppy shape (224 root entries, 9-sector FAT)");

    CfsFat *f = cfs_fat_open(c, BASE, (uint64_t)sz, 0);
    CHK(f != NULL, "open the real image (FAT12)");
    if (f) {
        CfsFatEntry e;
        memset(&e, 0, sizeof e);
        int ok = cfs_fat_stat(f, "/EFI/BOOT/BOOTX64.EFI", &e) == 0 && !e.is_dir &&
                 e.size == 724992;
        CHK(ok, "stat /EFI/BOOT/BOOTX64.EFI (724992 bytes)");
        if (ok) {
            uint8_t *back = malloc((size_t)e.size);
            size_t got = 0;
            int rok = back && cfs_fat_read_file(f, "/EFI/BOOT/BOOTX64.EFI", back,
                                                (size_t)e.size, &got) == 0 &&
                      got == (size_t)e.size;
            CHK(rok, "read the whole EFI binary");
            uint64_t h = 1469598103934665603ULL;
            for (size_t i = 0; i < got; i++) { h ^= back[i]; h *= 1099511628211ULL; }
            printf("  driver: %zu bytes, fnv1a64=%016llx\n", got,
                   (unsigned long long)h);
            if (rok && have_cmd("mcopy")) {
                const char *out = own_scratch("real_efi_bootx64.bin");
                unlink(out);
                int rc = run_cmd("mcopy -i '%s' -n '::/EFI/BOOT/BOOTX64.EFI' '%s' >'%s' 2>&1",
                                 path, out, P_LOG);
                FILE *op = fopen(out, "rb");
                uint8_t *mb = malloc((size_t)e.size);
                size_t mn = op && mb ? fread(mb, 1, (size_t)e.size, op) : 0;
                if (op) fclose(op);
                uint64_t mh = 1469598103934665603ULL;
                for (size_t i = 0; i < mn; i++) { mh ^= mb[i]; mh *= 1099511628211ULL; }
                printf("  mcopy : %zu bytes, fnv1a64=%016llx\n", mn,
                       (unsigned long long)mh);
                CHK(rc == 0 && mn == got && memcmp(mb, back, got) == 0 && mh == h,
                    "driver bytes match mcopy byte-for-byte");
                free(mb);
            }
            free(back);
        }
        if (have_cmd("fsck.fat")) {
            int rc = run_cmd("fsck.fat -n '%s' >'%s' 2>&1", path, P_LOG);
            show_log(P_LOG);
            CHK(rc == 0, "real image is fsck-clean");
        }
        CHK(cfs_fat_close(f) == 0, "close the real image");
    }
    cfs_close(c);
    free(img);
}

/* ── functional volume ──────────────────────────────────────── */
static void test_functional(void) {
    printf("[f1] format + open at a non-zero base\n");
    CFS *c = mk_container(P_CFS, BASE, VOL_SZ);
    CHK(c != NULL, "create/raw/resize/mkfs");
    if (!c) return;
    CfsFat *f = cfs_fat_open(c, BASE, VOL_SZ, 1);
    CHK(f != NULL, "cfs_fat_open");
    if (!f) { cfs_close(c); return; }

    Bpb b;
    CHK(read_bpb(c, BASE, &b) == 0 && b.bps == 512, "BPB: 512-byte sectors");
    uint32_t cs = b.bps * b.spc;
    fprintf(stderr, "  (cluster size %u, %u clusters, base %llu)\n", cs,
            b.cluster_count, (unsigned long long)BASE);
    CHK(cs >= 512 && cs <= 65536, "cluster size sane");

    uint64_t total = 0, free0 = 0;
    CHK(cfs_fat_statfs(f, &total, &free0) == 0, "statfs");
    CHK(total > 32ULL * 1024 * 1024 && free0 > 0 && free0 <= total,
        "statfs: total/free plausible");

    printf("[f2] directories\n");
    CHK(cfs_fat_mkdir(f, "/EFI") == 0, "mkdir /EFI");
    CHK(cfs_fat_mkdir(f, "/EFI/BOOT") == 0, "mkdir /EFI/BOOT");
    CHK(cfs_fat_mkdir(f, "/DIR2/SUB") < 0, "mkdir under missing parent fails");
    CHK(cfs_fat_mkdir(f, "/DIR2") == 0, "mkdir /DIR2");
    CHK(cfs_fat_mkdir(f, "/DIR2/SUB") == 0, "mkdir /DIR2/SUB");
    CHKFAIL(cfs_fat_mkdir(f, "/EFI"), EEXIST, "mkdir existing -> EEXIST");

    CfsFatEntry e;
    CHK(ls_find(f, "/", "EFI", &e) == 1 && e.is_dir, "ls / finds EFI (dir)");
    CHK(ls_find(f, "/", "DIR2", &e) == 1 && e.is_dir, "ls / finds DIR2 (dir)");
    CHK(ls_find(f, "/EFI", "BOOT", &e) == 1 && e.is_dir, "ls /EFI finds BOOT");
    CHK(ls_find(f, "/EFI", "BOOT", NULL) == 1, "ls /EFI again");
    CHK(cfs_fat_stat(f, "/EFI/BOOT", &e) == 0 && e.is_dir, "stat dir");
    CHK(cfs_fat_ls(f, "/EFI/BOOT", &e, 1) == 0, "ls empty dir");
    CHKFAIL(cfs_fat_stat(f, "/nope", &e), ENOENT, "stat missing -> ENOENT");
    CHKFAIL(cfs_fat_ls(f, "/EFI/BOOT/nope", &e, 1), ENOENT, "ls missing -> ENOENT");
    {
        CfsFatEntry up, efidir;
        CHK(cfs_fat_stat(f, "/EFI/BOOT/..", &up) == 0 &&
            cfs_fat_stat(f, "/EFI", &efidir) == 0 &&
            up.first_cluster == efidir.first_cluster,
            ".. resolves to the parent cluster");
    }

    printf("[f3] files: 0, 1, cluster boundaries, several MB\n");
    const char *f83 = "/EFI/BOOT/BOOTX64.EFI";
    /* FAT is case-insensitive: "bootx64.efi" would name the same file as
     * BOOTX64.EFI if it lived in the same directory, so the LFN spelling
     * gets its own directory. */
    const char *flower = "/DIR2/SUB/bootx64.efi";
    const char *flong = "/a file with a long name.txt";
    const char *f13 = "/ABCDEFGHIJKLM";
    const char *f26 = "/abcdefghijklmnopqrstuvwxyz";
    size_t sizes[] = { 0, 1, cs - 1, cs, cs + 1, 3 * 1024 * 1024 + 7 };
    const char *paths[] = { "/empty.bin", "/one.bin", "/edge1.bin",
                            "/edge2.bin", "/edge3.bin", "/EFI/big.dat" };
    for (int i = 0; i < 6; i++) {
        uint8_t *p = malloc(sizes[i] ? sizes[i] : 1);
        pattern(p, sizes[i], (uint32_t)(100 + i));
        roundtrip(f, paths[i], p, sizes[i], paths[i]);
        free(p);
    }
    {
        uint8_t *p = malloc(700);
        pattern(p, 700, 7);
        roundtrip(f, f83, p, 700, "BOOTX64.EFI (8.3)");
        pattern(p, 700, 8);
        roundtrip(f, flower, p, 700, "bootx64.efi (LFN)");
        pattern(p, 700, 9);
        roundtrip(f, flong, p, 700, "long name with spaces");
        pattern(p, 700, 10);
        roundtrip(f, f13, p, 700, "13-char LFN (full chunk)");
        pattern(p, 700, 11);
        roundtrip(f, f26, p, 700, "26-char LFN (two full chunks)");
        free(p);
    }

    printf("[f3b] directory growth into a reused cluster + max-length LFN\n");
    {
        size_t poison_len = 4 * cs;
        uint8_t *poison = malloc(poison_len);
        memset(poison, 0xAA, poison_len);
        CHK(cfs_fat_write_file(f, "/DIR2/POISON.BIN", poison, poison_len) == 0,
            "write non-zero data in /DIR2");
        CHK(cfs_fat_unlink(f, "/DIR2/POISON.BIN") == 0,
            "free it, leaving dirty clusters behind");
        free(poison);
        char name[256];
        memset(name, 'x', 251);
        memcpy(name + 251, ".txt", 4);   /* 255 units: 20 LFN records */
        name[255] = 0;
        char path[300];
        snprintf(path, sizeof path, "/DIR2/%s", name);
        uint8_t tiny = 0x5A, back = 0;
        size_t got = 0;
        CHK(cfs_fat_write_file(f, path, &tiny, 1) == 0,
            "255-unit LFN grows /DIR2 into a reused cluster");
        CHK(cfs_fat_read_file(f, path, &back, 1, &got) == 0 &&
            got == 1 && back == tiny, "max-LFN file reads back");
        CHK(ls_find(f, "/DIR2", name, NULL) == 1, "max-LFN name lists");
    }

    printf("[f4] handle I/O: chunks, append, gap, overwrite\n");
    {
        uint8_t src[5000], back[5000];
        pattern(src, sizeof src, 42);
        CfsFatFile *fh = NULL;
        CHK(cfs_fat_file_open(f, "/chunked.bin", CFS_FAT_CREATE | CFS_FAT_TRUNC, &fh) == 0,
            "open create chunked.bin");
        int ok = 1;
        for (size_t off = 0; fh && off < sizeof src; off += 100) {
            size_t n = sizeof src - off > 100 ? 100 : sizeof src - off;
            if (cfs_fat_file_write(fh, src + off, n, off) != (ssize_t)n) ok = 0;
        }
        CHK(ok, "write 100-byte chunks");
        CHK(fh && cfs_fat_file_size(fh) == sizeof src, "handle size");
        CHK(fh && cfs_fat_file_close(fh) == 0, "close chunked.bin");
        size_t got = 0;
        CHK(cfs_fat_read_file(f, "/chunked.bin", back, sizeof back, &got) == 0 &&
            got == sizeof src && memcmp(src, back, sizeof src) == 0,
            "read chunked.bin back");
        fh = NULL;
        CHK(cfs_fat_file_open(f, "/chunked.bin", 0, &fh) == 0, "reopen chunked.bin");
        memset(back, 0xAA, sizeof back);
        CHK(fh && cfs_fat_file_read(fh, back, 1000, 1500) == 1000 &&
            memcmp(back, src + 1500, 1000) == 0, "random-offset read");
        CHK(fh && cfs_fat_file_close(fh) == 0, "close reopened");

        uint8_t hello[32] = { 0 };
        memcpy(hello, "hello", 5);
        roundtrip(f, "/append.bin", hello, 5, "append base");
        fh = NULL;
        CHK(cfs_fat_file_open(f, "/append.bin", 0, &fh) == 0, "open append.bin");
        CHK(fh && cfs_fat_file_write(fh, " world", 6, 5) == 6, "append at EOF");
        CHK(fh && cfs_fat_file_write(fh, "X", 1, 20) == 1, "write past EOF (gap)");
        CHK(fh && cfs_fat_file_size(fh) == 21, "extended size");
        CHK(fh && cfs_fat_file_close(fh) == 0, "close append.bin");
        uint8_t exp[21] = { 0 };
        memcpy(exp, "hello world", 11);
        exp[20] = 'X';
        memset(back, 0xAA, sizeof back);
        got = 0;
        CHK(cfs_fat_read_file(f, "/append.bin", back, sizeof back, &got) == 0 &&
            got == 21 && memcmp(back, exp, 21) == 0,
            "append + zero-filled gap");
        fh = NULL;
        CHK(cfs_fat_file_open(f, "/append.bin", 0, &fh) == 0, "reopen append.bin");
        CHK(fh && cfs_fat_file_write(fh, "HELLO", 5, 0) == 5, "overwrite in place");
        CHK(fh && cfs_fat_file_close(fh) == 0, "close overwrite");
        memcpy(exp, "HELLO world", 11);
        got = 0;
        CHK(cfs_fat_read_file(f, "/append.bin", back, sizeof back, &got) == 0 &&
            got == 21 && memcmp(back, exp, 21) == 0, "overwrite verified");
    }

    printf("[f5] case-insensitive lookup and listing\n");
    CHK(cfs_fat_stat(f, "/efi/boot/BootX64.EFI", &e) == 0 && e.size == 700,
        "case-insensitive stat");
    {
        CfsFatEntry list[16];
        int n = cfs_fat_ls(f, "/EFI/BOOT", list, 16);
        CHK(n == 1 && !strcmp(list[0].name, "BOOTX64.EFI"),
            "ls sees the plain 8.3 file");
        n = cfs_fat_ls(f, "/DIR2/SUB", list, 16);
        CHK(n == 1 && !strcmp(list[0].name, "bootx64.efi"),
            "ls sees the LFN spelling (lower case preserved)");
    }

    printf("[f6] delete and re-create\n");
    CHK(cfs_fat_unlink(f, "/one.bin") == 0, "unlink one.bin");
    CHKFAIL(cfs_fat_stat(f, "/one.bin", &e), ENOENT, "deleted is gone");
    {
        uint8_t p[77];
        pattern(p, sizeof p, 77);
        roundtrip(f, "/one.bin", p, sizeof p, "recreate one.bin");
    }
    CHK(cfs_fat_unlink(f, "/DIR2/SUB/bootx64.efi") == 0, "unlink LFN file");
    CHKFAIL(cfs_fat_stat(f, "/DIR2/SUB/bootx64.efi", &e), ENOENT, "LFN file gone");
    {
        uint8_t p[700];
        pattern(p, 700, 8);
        roundtrip(f, "/DIR2/SUB/bootx64.efi", p, 700, "recreate LFN file");
    }
    CHK(cfs_fat_mkdir(f, "/DIR2/EMPTYDIR") == 0, "mkdir EMPTYDIR");
    CHK(cfs_fat_unlink(f, "/DIR2/EMPTYDIR") == 0, "rmdir empty");
    CHKFAIL(cfs_fat_stat(f, "/DIR2/EMPTYDIR", &e), ENOENT, "removed dir gone");
    CHK(cfs_fat_mkdir(f, "/DIR2/EMPTYDIR") == 0, "re-create EMPTYDIR");
    CHKFAIL(cfs_fat_unlink(f, "/EFI"), ENOTEMPTY, "rmdir non-empty -> ENOTEMPTY");
    CHKFAIL(cfs_fat_unlink(f, "/nope"), ENOENT, "unlink missing -> ENOENT");
    CHKFAIL(cfs_fat_unlink(f, "/EFI/BOOT/."), EINVAL, "refuse to unlink .");

    printf("[f7] fragmentation: holes then a non-contiguous file\n");
    CHK(cfs_fat_mkdir(f, "/FRAG") == 0, "mkdir /FRAG");
    {
        uint8_t *p = malloc(1024 * 1024);
        for (int i = 0; i < 8; i++) {
            char path[64];
            snprintf(path, sizeof path, "/FRAG/f%d.bin", i);
            pattern(p, 1024 * 1024, 200 + (uint32_t)i);
            roundtrip(f, path, p, 1024 * 1024, path);
        }
        for (int i = 1; i < 8; i += 2) {
            char path[64];
            snprintf(path, sizeof path, "/FRAG/f%d.bin", i);
            CHK(cfs_fat_unlink(f, path) == 0, "free alternating file");
        }
        size_t n = 2500 * 1024;
        uint8_t *big = malloc(n);
        pattern(big, n, 555);
        roundtrip(f, "/FRAG/big.bin", big, n, "2.5MB into holes");
        free(big);
        for (int i = 0; i < 8; i += 2) {
            char path[64];
            snprintf(path, sizeof path, "/FRAG/f%d.bin", i);
            pattern(p, 1024 * 1024, 200 + (uint32_t)i);
            uint8_t *back = malloc(1024 * 1024);
            size_t got = 0;
            CHK(cfs_fat_read_file(f, path, back, 1024 * 1024, &got) == 0 &&
                got == 1024 * 1024 && memcmp(back, p, got) == 0,
                "survivor still intact");
            free(back);
        }
        free(p);
    }

    printf("[f8] fill most of the volume, then release it\n");
    {
        uint64_t total2 = 0, free_before = 0;
        CHK(cfs_fat_statfs(f, &total2, &free_before) == 0, "statfs before fill");
        uint8_t *z = calloc(1, CHUNK);
        CfsFatFile *fh = NULL;
        CHK(cfs_fat_file_open(f, "/FILL.BIN", CFS_FAT_CREATE | CFS_FAT_TRUNC, &fh) == 0,
            "open FILL.BIN");
        uint64_t pos = 0;
        int stop = 0;
        errno = 0;
        while (fh && !stop) {
            ssize_t w = cfs_fat_file_write(fh, z, CHUNK, pos);
            if (w < 0) { stop = 1; break; }
            pos += (uint64_t)w;
        }
        CHK(stop && errno == ENOSPC, "write fails with ENOSPC, not a hang");
        CHK(pos + 2 * CHUNK > free_before, "filled nearly all free space");
        fprintf(stderr, "  (filled %llu of %llu bytes)\n",
                (unsigned long long)pos, (unsigned long long)free_before);
        CHK(fh && cfs_fat_file_close(fh) == 0, "close FILL.BIN");
        free(z);
        uint64_t free_mid = 0;
        cfs_fat_statfs(f, NULL, &free_mid);
        CHK(free_mid < 2 * CHUNK, "volume is effectively full");
        CHK(cfs_fat_unlink(f, "/FILL.BIN") == 0, "delete FILL.BIN");
        uint64_t free_after = 0;
        cfs_fat_statfs(f, NULL, &free_after);
        CHK(free_after + 4 * cs >= free_before && free_after <= free_before,
            "free space returns after delete");
        uint8_t p[1234];
        pattern(p, sizeof p, 99);
        roundtrip(f, "/after-full.bin", p, sizeof p, "allocation works after free");
    }

    printf("[f9] close, reopen read-only, verify persistence\n");
    CHK(cfs_fat_close(f) == 0, "close volume");
    f = cfs_fat_open(c, BASE, VOL_SZ, 0);
    CHK(f != NULL, "reopen read-only");
    if (f) {
        uint8_t *p = malloc(3 * 1024 * 1024 + 7);
        pattern(p, 3 * 1024 * 1024 + 7, 105);
        uint8_t *back = malloc(3 * 1024 * 1024 + 7);
        size_t got = 0;
        CHK(cfs_fat_read_file(f, "/EFI/big.dat", back, 3 * 1024 * 1024 + 7, &got) == 0 &&
            got == 3 * 1024 * 1024 + 7 && memcmp(p, back, got) == 0,
            "3MB file survives close/reopen");
        free(p); free(back);
        CHKFAIL(cfs_fat_mkdir(f, "/NOPE"), EROFS, "mkdir on read-only -> EROFS");
        CHK(cfs_fat_close(f) == 0, "close read-only volume");
    }

    printf("[f10] external tools: fsck.fat + mtools on the exported image\n");
    CHK(export_range(c, BASE, VOL_SZ, P_IMG) == 0, "export device range");
    if (have_cmd("fsck.fat")) {
        int rc = run_cmd("fsck.fat -n '%s' >'%s' 2>&1", P_IMG, P_LOG);
        printf("  fsck.fat output:\n");
        show_log(P_LOG);
        CHK(rc == 0, "fsck.fat -n exit 0");
        CHK(!log_has(P_LOG, "ERROR") && !log_has(P_LOG, "damaged"),
            "fsck.fat reports no errors");
    } else {
        printf("  SKIP fsck.fat (not installed)\n");
    }
    if (have_cmd("mdir") && have_cmd("mcopy")) {
        int rc = run_cmd("mdir -i '%s' '::/EFI/BOOT' >'%s' 2>&1", P_IMG, P_LOG);
        printf("  mdir ::/EFI/BOOT:\n");
        show_log(P_LOG);
        CHK(rc == 0, "mdir subdirectory exit 0");
        CHK(log_has(P_LOG, "BOOTX64"), "mdir shows the 8.3 spelling");
        CHK(!log_has(P_LOG, "bootx64.efi"), "8.3 file has no long-name column");

        rc = run_cmd("mdir -i '%s' '::/DIR2/SUB' >'%s' 2>&1", P_IMG, P_LOG);
        printf("  mdir ::/DIR2/SUB:\n");
        show_log(P_LOG);
        CHK(rc == 0 && log_has(P_LOG, "bootx64.efi"),
            "mdir shows the LFN spelling in its own directory");

        rc = run_cmd("mdir -i '%s' '::' >'%s' 2>&1", P_IMG, P_LOG);
        printf("  mdir ::/\n");
        show_log(P_LOG);
        CHK(rc == 0 && log_has(P_LOG, "a file with a long name.txt"),
            "mdir lists the long name");

        const char *out1 = own_scratch("fat_extract1.bin");
        unlink(out1);
        rc = run_cmd("mcopy -i '%s' -n '::/EFI/BOOT/BOOTX64.EFI' '%s' >'%s' 2>&1",
                     P_IMG, out1, P_LOG);
        show_log(P_LOG);
        uint8_t want[700];
        pattern(want, 700, 7);
        FILE *fp = fopen(out1, "rb");
        uint8_t got[700];
        size_t n = fp ? fread(got, 1, sizeof got, fp) : 0;
        if (fp) fclose(fp);
        CHK(rc == 0 && n == 700 && memcmp(got, want, 700) == 0,
            "mcopy extracts BOOTX64.EFI byte-for-byte");

        const char *out2 = own_scratch("fat_extract2.bin");
        unlink(out2);
        rc = run_cmd("mcopy -i '%s' -n '::/a file with a long name.txt' '%s' >'%s' 2>&1",
                     P_IMG, out2, P_LOG);
        show_log(P_LOG);
        pattern(want, 700, 9);
        fp = fopen(out2, "rb");
        n = fp ? fread(got, 1, sizeof got, fp) : 0;
        if (fp) fclose(fp);
        CHK(rc == 0 && n == 700 && memcmp(got, want, 700) == 0,
            "mcopy extracts the LFN file byte-for-byte");
    } else {
        printf("  SKIP mtools (not installed)\n");
    }
    cfs_close(c);
    unlink(P_CFS);
}

/* ── reverse direction: build with mkfs.fat/mtools, read with the driver ── */
static void test_reverse(void) {
    printf("[r1] mtools-built 16MB volume read by the driver\n");
    if (!have_cmd("mkfs.fat") || !have_cmd("mcopy") || !have_cmd("mmd") ||
        !have_cmd("mdir") || !have_cmd("fsck.fat")) {
        printf("  SKIP reverse interop (tools missing)\n");
        return;
    }
    unlink(P_REV);
    int rc = run_cmd("mkfs.fat -F 32 -s 1 -C '%s' 16384 >'%s' 2>&1", P_REV, P_LOG);
    show_log(P_LOG);
    CHK(rc == 0 && host_size(P_REV) == (long)REV_SZ, "mkfs.fat made a 16MB image");

    const char *s1 = own_scratch("rev_src1.bin");
    const char *s2 = own_scratch("rev_src2.bin");
    const char *s3 = own_scratch("rev_src3.bin");
    const char *s4 = own_scratch("rev_src4.bin");
    uint8_t *b1 = malloc(3000), *b2 = malloc(700);
    pattern(b1, 3000, 301);
    pattern(b2, 700, 302);
    uint8_t b3 = 'Z';
    CHK(write_host(s1, b1, 3000) == 0, "host src1");
    CHK(write_host(s2, b2, 700) == 0, "host src2");
    CHK(write_host(s3, &b3, 1) == 0, "host src3");
    CHK(write_host(s4, NULL, 0) == 0, "host src4 (empty)");

    CHK(run_cmd("mmd -i '%s' '::/SUBDIR' >'%s' 2>&1", P_REV, P_LOG) == 0,
        "mmd ::/SUBDIR");
    CHK(run_cmd("mcopy -i '%s' '%s' '::/REV1.BIN' >'%s' 2>&1",
                P_REV, s1, P_LOG) == 0, "mcopy REV1.BIN");
    CHK(run_cmd("mcopy -i '%s' '%s' '::/reverse lower.txt' >'%s' 2>&1",
                P_REV, s2, P_LOG) == 0, "mcopy lowercase LFN file");
    CHK(run_cmd("mcopy -i '%s' '%s' '::/SUBDIR/HELLO.TXT' >'%s' 2>&1",
                P_REV, s3, P_LOG) == 0, "mcopy SUBDIR/HELLO.TXT");
    CHK(run_cmd("mcopy -i '%s' '%s' '::/EMPTY.BIN' >'%s' 2>&1",
                P_REV, s4, P_LOG) == 0, "mcopy empty file");
    rc = run_cmd("fsck.fat -n '%s' >'%s' 2>&1", P_REV, P_LOG);
    show_log(P_LOG);
    CHK(rc == 0, "source image is fsck-clean");

    CFS *c = mk_raw(P_REV_CFS, BASE + REV_SZ);
    CHK(c != NULL, "container for the mtools image");
    if (!c) return;
    CHK(import_image(c, BASE, P_REV) == 0, "import mtools image at non-zero base");

    CfsFat *f = cfs_fat_open(c, BASE, REV_SZ, 1);
    CHK(f != NULL, "driver opens the mtools volume");
    if (f) {
        uint8_t back[4096];
        size_t got = 0;
        CHK(cfs_fat_read_file(f, "/REV1.BIN", back, sizeof back, &got) == 0 &&
            got == 3000 && memcmp(back, b1, 3000) == 0, "read REV1.BIN");
        got = 0;
        CHK(cfs_fat_read_file(f, "/reverse lower.txt", back, sizeof back, &got) == 0 &&
            got == 700 && memcmp(back, b2, 700) == 0, "read lowercase LFN file");
        got = 99;
        CHK(cfs_fat_read_file(f, "/SUBDIR/HELLO.TXT", back, sizeof back, &got) == 0 &&
            got == 1 && back[0] == 'Z', "read SUBDIR/HELLO.TXT");
        CfsFatEntry e;
        CHK(cfs_fat_stat(f, "/EMPTY.BIN", &e) == 0 && e.size == 0,
            "empty file has size 0");
        CHK(cfs_fat_stat(f, "/subdir/hello.txt", &e) == 0 && e.size == 1,
            "case-insensitive lookup on mtools volume");
        CHK(ls_find(f, "/", "reverse lower.txt", &e) == 1,
            "ls shows the mtools LFN name");
        CHK(ls_find(f, "/", "SUBDIR", &e) == 1 && e.is_dir,
            "ls shows the mtools directory");

        /* Write with our driver into the mtools volume, then let mtools
         * read it back: both directions in one volume. */
        uint8_t ours[600];
        pattern(ours, sizeof ours, 303);
        CHK(cfs_fat_write_file(f, "/OURS.TXT", "ours\n", 5) == 0,
            "write OURS.TXT with our driver");
        CHK(cfs_fat_mkdir(f, "/OURDIR") == 0, "mkdir OURDIR");
        CHK(cfs_fat_write_file(f, "/OURDIR/OURS2.BIN", ours, sizeof ours) == 0,
            "write OURDIR/OURS2.BIN");
        CHK(cfs_fat_close(f) == 0, "close mtools-derived volume");
    } else {
        cfs_close(c);
        return;
    }

    CHK(export_range(c, BASE, REV_SZ, P_REV_OUT) == 0, "export the mixed volume");
    rc = run_cmd("fsck.fat -n '%s' >'%s' 2>&1", P_REV_OUT, P_LOG);
    show_log(P_LOG);
    CHK(rc == 0, "mixed volume is fsck-clean");

    rc = run_cmd("mdir -i '%s' '::/OURDIR' >'%s' 2>&1", P_REV_OUT, P_LOG);
    show_log(P_LOG);
    CHK(rc == 0 && log_has(P_LOG, "OURS2"), "mdir sees our directory and file");

    const char *out = own_scratch("rev_extract.bin");
    unlink(out);
    rc = run_cmd("mcopy -i '%s' -n '::/OURDIR/OURS2.BIN' '%s' >'%s' 2>&1",
                 P_REV_OUT, out, P_LOG);
    show_log(P_LOG);
    uint8_t ours[600], gotbuf[600];
    pattern(ours, sizeof ours, 303);
    FILE *fp = fopen(out, "rb");
    size_t n = fp ? fread(gotbuf, 1, sizeof gotbuf, fp) : 0;
    if (fp) fclose(fp);
    CHK(rc == 0 && n == sizeof ours && memcmp(gotbuf, ours, sizeof ours) == 0,
        "mtools extracts our 600-byte file byte-for-byte");

    cfs_close(c);
    free(b1);
    free(b2);
    unlink(P_CFS);
}

/* ── 4096-byte sectors: prove nothing assumes 512 ──────────── */
static void test_reverse_4k(void) {
    printf("[r2] mtools volume with 4096-byte sectors\n");
    if (!have_cmd("mkfs.fat") || !have_cmd("mcopy") || !have_cmd("mdir") ||
        !have_cmd("fsck.fat")) {
        printf("  SKIP 4K-sector interop (tools missing)\n");
        return;
    }
    const char *img = own_scratch("test_fat_rev4k.img");
    const char *cfsp = own_scratch("test_fat_rev4k.cfs");
    const char *out = own_scratch("test_fat_rev4k_out.img");
    const char *src = own_scratch("rev4k_src.bin");
    const char *log = own_scratch("test_fat_rev4k.log");

    unlink(img);
    int rc = run_cmd("mkfs.fat -F 32 -S 4096 -s 1 -C '%s' 16384 >'%s' 2>&1",
                     img, log);
    show_log(log);
    CHK(rc == 0 && host_size(img) == (long)REV_SZ, "mkfs.fat -S 4096 image");

    uint8_t data[5000], data2[5000];
    pattern(data, sizeof data, 401);
    pattern(data2, sizeof data2, 402);
    CHK(write_host(src, data, sizeof data) == 0, "host 4K source");
    CHK(run_cmd("mcopy -i '%s' '%s' '::/BIG4K.BIN' >'%s' 2>&1", img, src, log) == 0,
        "mcopy into the 4K volume");

    CFS *c = mk_raw(cfsp, BASE + REV_SZ);
    CHK(c != NULL, "raw container for the 4K image");
    if (!c) return;
    CHK(import_image(c, BASE, img) == 0, "import 4K image at a non-zero base");

    uint8_t bs[512];
    CHK(cfs_block_read(c, bs, sizeof bs, (off_t)BASE) == (ssize_t)sizeof bs &&
        le16(bs + 0x0B) == 4096, "volume declares 4096-byte sectors");

    CfsFat *f = cfs_fat_open(c, BASE, REV_SZ, 1);
    CHK(f != NULL, "driver opens a 4096-byte-sector volume");
    if (f) {
        uint8_t back[5000];
        size_t got = 0;
        CHK(cfs_fat_read_file(f, "/BIG4K.BIN", back, sizeof back, &got) == 0 &&
            got == sizeof data && memcmp(back, data, sizeof data) == 0,
            "read a 2-cluster file from the 4K volume");
        CHK(cfs_fat_write_file(f, "/OUR4K.BIN", data2, sizeof data2) == 0,
            "write 2 clusters with 4K sectors");
        CHK(cfs_fat_close(f) == 0, "close the 4K volume");
    } else {
        cfs_close(c);
        return;
    }

    CHK(export_range(c, BASE, REV_SZ, out) == 0, "export the mixed 4K volume");
    rc = run_cmd("fsck.fat -n '%s' >'%s' 2>&1", out, log);
    show_log(log);
    CHK(rc == 0, "4K mixed volume is fsck-clean");

    const char *ext = own_scratch("rev4k_extract.bin");
    unlink(ext);
    rc = run_cmd("mcopy -i '%s' -n '::/OUR4K.BIN' '%s' >'%s' 2>&1", out, ext, log);
    show_log(log);
    FILE *fp = fopen(ext, "rb");
    uint8_t gotbuf[5000];
    size_t n = fp ? fread(gotbuf, 1, sizeof gotbuf, fp) : 0;
    if (fp) fclose(fp);
    CHK(rc == 0 && n == sizeof data2 && memcmp(gotbuf, data2, sizeof data2) == 0,
        "mtools extracts our 4K write byte-for-byte");

    cfs_close(c);
    unlink(cfsp);
}

/* ── corruption: loops, range, stripped copy ────────────────── */
static uint32_t fat_peek(CFS *c, uint64_t base, const Bpb *b, uint32_t cluster) {
    uint8_t v[4];
    uint64_t off = (uint64_t)b->reserved * b->bps + (uint64_t)cluster * 4;
    if (cfs_block_read(c, v, 4, (off_t)(base + off)) != 4) return 0xFFFFFFFFu;
    return le32(v) & 0x0FFFFFFFu;
}

static int fat_poke(CFS *c, uint64_t base, const Bpb *b, uint32_t cluster,
                    uint32_t value, int only_copy) {
    uint8_t v[4];
    v[0] = (uint8_t)value; v[1] = (uint8_t)(value >> 8);
    v[2] = (uint8_t)(value >> 16); v[3] = (uint8_t)(value >> 24);
    for (uint32_t copy = 0; copy < b->nfats; copy++) {
        if (only_copy >= 0 && (int)copy != only_copy) continue;
        uint64_t off = (uint64_t)(b->reserved + copy * b->fatsz) * b->bps +
                       (uint64_t)cluster * 4;
        if (cfs_block_write(c, v, 4, (off_t)(base + off)) != 0) return -1;
    }
    return 0;
}

static void test_corruption(void) {
    printf("[c1] corrupt chains fail cleanly\n");
    const char *cfs_path = own_scratch("test_fat_corrupt.cfs");
    CFS *c = mk_container(cfs_path, 0, VOL_SZ);
    CHK(c != NULL, "corruption container");
    if (!c) return;
    CfsFat *f = cfs_fat_open(c, 0, VOL_SZ, 1);
    CHK(f != NULL, "open for setup");
    if (!f) { cfs_close(c); return; }
    uint8_t p[700];
    pattern(p, sizeof p, 601);
    CHK(cfs_fat_write_file(f, "/loop.bin", p, sizeof p) == 0, "create loop.bin");
    pattern(p, sizeof p, 602);
    CHK(cfs_fat_write_file(f, "/oor.bin", p, sizeof p) == 0, "create oor.bin");
    pattern(p, sizeof p, 603);
    CHK(cfs_fat_write_file(f, "/good.bin", p, sizeof p) == 0, "create good.bin");
    CfsFatEntry lo, oor;
    CHK(cfs_fat_stat(f, "/loop.bin", &lo) == 0, "stat loop.bin");
    CHK(cfs_fat_stat(f, "/oor.bin", &oor) == 0, "stat oor.bin");
    CHK(cfs_fat_close(f) == 0, "close setup volume");

    Bpb b;
    CHK(read_bpb(c, 0, &b) == 0, "read BPB for corruption");

    uint32_t orig_loop = fat_peek(c, 0, &b, lo.first_cluster);
    uint32_t orig_oor = fat_peek(c, 0, &b, oor.first_cluster);
    uint32_t orig_root = fat_peek(c, 0, &b, b.root_cluster);

    /* self-loop in both FAT copies, so the mirror check passes and the
     * chain walker is the part that has to notice. */
    CHK(fat_poke(c, 0, &b, lo.first_cluster, lo.first_cluster, -1) == 0,
        "poke a cluster loop into both FAT copies");
    f = cfs_fat_open(c, 0, VOL_SZ, 0);
    CHK(f != NULL, "volume still opens (root chain is intact)");
    if (f) {
        CfsFatFile *fh = NULL;
        CHKFAIL(cfs_fat_file_open(f, "/loop.bin", 0, &fh), EIO, "open loop.bin -> EIO");
        size_t got = 0;
        uint8_t buf[16];
        CHKFAIL(cfs_fat_read_file(f, "/loop.bin", buf, sizeof buf, &got), EIO,
                "read loop.bin -> EIO");
        CHK(cfs_fat_read_file(f, "/good.bin", buf, sizeof buf, &got) == 0 &&
            got == sizeof buf, "healthy file still readable");
        CHK(cfs_fat_close(f) == 0, "close after loop test");
    }
    CHK(fat_poke(c, 0, &b, lo.first_cluster, orig_loop, -1) == 0, "restore loop link");

    CHK(fat_poke(c, 0, &b, oor.first_cluster, b.max_cluster + 3, -1) == 0,
        "poke an out-of-range link");
    f = cfs_fat_open(c, 0, VOL_SZ, 0);
    CHK(f != NULL, "volume opens after range poke");
    if (f) {
        CfsFatFile *fh = NULL;
        CHKFAIL(cfs_fat_file_open(f, "/oor.bin", 0, &fh), EIO,
                "open out-of-range chain -> EIO");
        CHK(cfs_fat_close(f) == 0, "close after range test");
    }
    CHK(fat_poke(c, 0, &b, oor.first_cluster, orig_oor, -1) == 0, "restore range link");

    /* A stripped second FAT copy must be rejected at open, not ignored. */
    uint64_t fat_bytes = (uint64_t)b.fatsz * b.bps;
    uint8_t *saved = malloc(fat_bytes);
    CHK(saved != NULL, "buffer for FAT2 snapshot");
    if (saved) {
        uint64_t fat2 = (uint64_t)(b.reserved + b.fatsz) * b.bps;
        CHK(cfs_block_read(c, saved, fat_bytes, (off_t)fat2) == (ssize_t)fat_bytes,
            "snapshot FAT2");
        uint8_t *zero = calloc(1, fat_bytes);
        CHK(zero && cfs_block_write(c, zero, fat_bytes, (off_t)fat2) == 0,
            "strip FAT2");
        errno = 0;
        CfsFat *bad = cfs_fat_open(c, 0, VOL_SZ, 0);
        CHK(bad == NULL && errno == EINVAL,
            "stripped FAT copy -> open fails with EINVAL");
        if (bad) cfs_fat_close(bad);
        CHK(cfs_block_write(c, saved, fat_bytes, (off_t)fat2) == 0, "restore FAT2");
        free(zero);
        free(saved);
    }

    /* A loop in the root directory itself has to make open fail, not spin. */
    CHK(fat_poke(c, 0, &b, b.root_cluster, b.root_cluster, -1) == 0,
        "poke a root-directory self-loop");
    errno = 0;
    CfsFat *bad = cfs_fat_open(c, 0, VOL_SZ, 0);
    CHK(bad == NULL && errno == EIO, "root loop -> open fails with EIO");
    if (bad) cfs_fat_close(bad);
    CHK(fat_poke(c, 0, &b, b.root_cluster, orig_root, -1) == 0, "restore root link");

    f = cfs_fat_open(c, 0, VOL_SZ, 0);
    CHK(f != NULL, "volume is healthy after restoration");
    if (f) {
        uint8_t back[700];
        size_t got = 0;
        pattern(p, sizeof p, 601);
        CHK(cfs_fat_read_file(f, "/loop.bin", back, sizeof back, &got) == 0 &&
            got == 700 && memcmp(back, p, 700) == 0, "restored loop.bin reads");
        CHK(cfs_fat_close(f) == 0, "final close");
    }
    cfs_close(c);
    unlink(cfs_path);
}

int main(void) {
    signal(SIGALRM, on_alarm);
    alarm(300);
    setvbuf(stdout, NULL, _IOLBF, 0);

    P_CFS = own_scratch("test_fat.cfs");
    P_IMG = own_scratch("test_fat_fwd.img");
    P_LOG = own_scratch("test_fat.log");
    P_REV = own_scratch("test_fat_rev.img");
    P_REV_CFS = own_scratch("test_fat_rev.cfs");
    P_REV_OUT = own_scratch("test_fat_rev_out.img");
    fprintf(stderr, "scratch: %s\n", scratch_dir());

    test_functional();
    test_reverse();
    test_reverse_4k();
    test_fat1216_synthetic();
    test_real_efi();
    test_corruption();

    alarm(0);
    fprintf(stderr, "\n=== %s ===\n", failed ? "FAILURES" : "0 failures");
    return failed ? 1 : 0;
}
