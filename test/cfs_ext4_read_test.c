/* cfs_ext4_read_test.c — read-only ext4 driver acceptance.
 *
 * What is exercised:
 *   1. A synthetic ISO installed through cfs_mkfs_ext4_install into a
 *      partition at a 1 MiB base: every directory listed, every file read
 *      and compared byte-for-byte with the ISO.
 *   2. A host mke2fs ext4 image with 64-byte descriptors, metadata_csum,
 *      an extent tree (depth 1), uninitialised extents, punched sparse
 *      holes, both symlink forms and an indexed (htree) directory.  The
 *      host tools are also the independent judge: e2fsck -fn plus
 *      debugfs cat/dump_extents.
 *   3. 1 KiB-block ext4, classic ext3 block maps (including double
 *      indirect) and a 128-byte-inode ext2 without the filetype feature.
 *   4. Corruption: bad magic, a group descriptor outside the image, an
 *      extent outside the image, an extent-tree leaf outside the image and
 *      directory rec_len values that cannot be walked.  All must fail with
 *      EIO/EINVAL promptly (an alarm bounds the section).
 *   5. The real Alpine ISO when it is available (argv[1], $ALPINE_ISO,
 *      /data/home/alpine.iso or /tmp/alpine.iso): install, verify the whole
 *      tree through the new reader, then extract with cfs-tool cat + dd and
 *      judge the extracted filesystem with e2fsck -fn and debugfs rdump.
 *
 * Host tools are optional: each case skips cleanly when mke2fs, debugfs,
 * e2fsck or cfs-tool is missing.  Temporary files live under scratch_dir()
 * (see test/scratch.h), so TMPDIR can move them off a small /tmp.
 */

#define _POSIX_C_SOURCE 200809L
#include "cfs.h"
#include "cfs_ext4_fs.h"
#include "cfs_iso9660.h"
#include "iso_mk.h"
#include "scratch.h"

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, ...) do { \
    if (!(cond)) { failures++; printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* ── small utilities ──────────────────────────────────────────── */
static void path_in_scratch(char *out, size_t n, const char *name) {
    snprintf(out, n, "%s/%s", scratch_dir(), name);
}

/* Single-quote a path for the shell. */
static void shq(const char *in, char *out, size_t n) {
    size_t o = 0;
    if (o + 1 < n) out[o++] = '\'';
    for (const char *p = in; *p && o + 5 < n; p++) {
        if (*p == '\'') {
            memcpy(out + o, "'\\''", 4);
            o += 4;
        } else {
            out[o++] = *p;
        }
    }
    if (o + 1 < n) out[o++] = '\'';
    out[o] = 0;
}

static int run_cmd(const char *cmd) {
    int rc = system(cmd);
    return rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) == 0;
}

static int cmd_exists(const char *name) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "command -v %s >/dev/null 2>&1", name);
    return run_cmd(cmd);
}

static uint8_t *mk_content(size_t len, uint32_t seed) {
    uint8_t *p = malloc(len ? len : 1);
    if (!p) return NULL;
    uint64_t s = 0x9E3779B97F4A7C15ull ^ seed;
    for (size_t i = 0; i < len; i++) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        p[i] = (uint8_t)(s >> 33);
    }
    return p;
}

static uint8_t *read_host_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc(sz ? (size_t)sz : 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(buf); return NULL; }
    *out_len = (size_t)sz;
    return buf;
}

static int write_host_file(const char *path, const void *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t put = fwrite(buf, 1, len, f);
    int rc = fclose(f);
    return (put == len && rc == 0) ? 0 : -1;
}

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* ── expected tree from an ISO ───────────────────────────────── */
typedef struct {
    char     path[512];
    uint64_t off, size;
    uint8_t  is_dir, is_symlink;
    uint16_t mode;
    uint32_t uid, gid, mtime;
    char     link[4096];
} ExpEntry;

static int load_iso_expected(const uint8_t *iso, size_t isz,
                             ExpEntry **out) {
    IsoFs *fs = iso9660_open(iso, isz);
    if (!fs) return -1;
    int n = iso9660_nfiles(fs);
    if (n < 0) { iso9660_close(fs); return -1; }
    ExpEntry *e = calloc((size_t)n, sizeof(*e));
    if (!e && n) { iso9660_close(fs); return -1; }
    for (int i = 0; i < n; i++) {
        IsoEntry ie;
        if (iso9660_get(fs, i, &ie)) { n = i; break; }
        snprintf(e[i].path, sizeof(e[i].path), "%s", ie.path);
        e[i].off = ie.offset;
        e[i].size = ie.size;
        e[i].is_dir = ie.is_dir;
        e[i].is_symlink = ie.is_symlink;
        e[i].mode = ie.mode;
        e[i].uid = ie.uid;
        e[i].gid = ie.gid;
        e[i].mtime = ie.mtime;
        if (ie.is_symlink)
            snprintf(e[i].link, sizeof(e[i].link), "%s", ie.symlink);
    }
    iso9660_close(fs);
    *out = e;
    return n;
}

static ExpEntry *find_exp(ExpEntry *e, int n, const char *path) {
    for (int i = 0; i < n; i++)
        if (!strcmp(e[i].path, path)) return &e[i];
    return NULL;
}

static void split_path(const char *path, char *parent, size_t psz,
                       char *base, size_t bsz) {
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) {
        snprintf(parent, psz, "/");
        snprintf(base, bsz, "%s", slash ? slash + 1 : path);
    } else {
        size_t l = (size_t)(slash - path);
        if (l >= psz) l = psz - 1;
        memcpy(parent, path, l);
        parent[l] = 0;
        snprintf(base, bsz, "%s", slash + 1);
    }
}

static uint8_t expected_ft(const ExpEntry *e) {
    return (uint8_t)(e->is_dir ? CFS_EXT4_FT_DIR :
                     e->is_symlink ? CFS_EXT4_FT_SYMLINK :
                     CFS_EXT4_FT_REG_FILE);
}

/* List one directory through the API and compare it with the expected
 * children in the ISO.  This is what catches a directory block that the
 * reader walks incorrectly (missing, extra or duplicate entries). */
static void check_dir_listing(CfsExt4 *fs, ExpEntry *exp, int n,
                              const char *dir) {
    int expected = 0;
    char parent[512], base[256];
    for (int i = 0; i < n; i++) {
        if (!strcmp(exp[i].path, dir)) continue;
        split_path(exp[i].path, parent, sizeof(parent), base, sizeof(base));
        if (!strcmp(parent, dir)) expected++;
    }

    int cap = expected + 8;
    CfsExt4Dirent *de = calloc((size_t)cap, sizeof(*de));
    if (!de) { CHECK(0, "calloc listing %s", dir); return; }
    int got = cfs_ext4_ls(fs, dir, de, cap);
    CHECK(got == expected, "%s: ls returned %d, expected %d (%s)",
          dir, got, expected, got < 0 ? strerror(errno) : "ok");

    for (int j = 0; j < got; j++) {
        int found = 0;
        for (int i = 0; i < n; i++) {
            if (!strcmp(exp[i].path, dir)) continue;
            split_path(exp[i].path, parent, sizeof(parent), base, sizeof(base));
            if (!strcmp(parent, dir) && !strcmp(base, de[j].name)) {
                found = 1;
                CHECK(de[j].file_type == expected_ft(&exp[i]),
                      "%s/%s: type %u, expected %u", dir, de[j].name,
                      de[j].file_type, expected_ft(&exp[i]));
                break;
            }
        }
        CHECK(found, "%s: unexpected entry '%s'", dir, de[j].name);
    }

    /* The count and the "no stranger" pass above still accept a duplicate
     * plus a missing entry; check every expected child was named. */
    for (int i = 0; i < n; i++) {
        if (!strcmp(exp[i].path, dir)) continue;
        split_path(exp[i].path, parent, sizeof(parent), base, sizeof(base));
        if (strcmp(parent, dir)) continue;
        int seen = 0;
        for (int j = 0; j < got; j++)
            if (!strcmp(de[j].name, base)) { seen = 1; break; }
        CHECK(seen, "%s: missing entry '%s'", dir, base);
    }
    free(de);
}

/* Read every ISO entry through the reader and compare contents and
 * metadata.  Returns the number of regular files verified and their total
 * byte count through the out parameters. */
static void verify_iso_tree(CfsExt4 *fs, const uint8_t *iso,
                            ExpEntry *exp, int n,
                            int *files_out, unsigned long long *bytes_out) {
    int files = 0;
    unsigned long long bytes = 0;

    for (int i = 0; i < n; i++) {
        ExpEntry *e = &exp[i];
        if (!strcmp(e->path, "/")) continue;

        CfsExt4Stat st;
        int rc = cfs_ext4_stat(fs, e->path, &st);
        CHECK(rc == 0, "stat %s: %s", e->path, strerror(errno));
        if (rc) continue;

        if (e->is_dir) {
            CHECK(st.is_dir, "%s is not a directory", e->path);
        } else if (e->is_symlink) {
            CHECK(st.is_symlink, "%s is not a symlink", e->path);
            char link[4096];
            ssize_t lr = cfs_ext4_readlink(fs, e->path, link, sizeof(link));
            CHECK(lr >= 0, "readlink %s: %s", e->path, strerror(errno));
            if (lr >= 0) {
                CHECK(!strcmp(link, e->link),
                      "%s: link '%s' != '%s'", e->path, link, e->link);
                CHECK(st.size == strlen(e->link),
                      "%s: link size %llu != %zu", e->path,
                      (unsigned long long)st.size, strlen(e->link));
            }
        } else {
            CHECK(st.is_reg, "%s is not a regular file", e->path);
            CHECK(st.size == e->size, "%s: size %llu != %llu",
                  e->path, (unsigned long long)st.size,
                  (unsigned long long)e->size);
            if (st.size == e->size) {
                uint8_t *buf = malloc(e->size ? (size_t)e->size : 1);
                size_t got = 0;
                ssize_t r = cfs_ext4_read_file(fs, e->path, buf,
                                               (size_t)e->size, &got);
                CHECK(r == (ssize_t)e->size && got == (size_t)e->size,
                      "%s: read returned %zd/%zu, expected %llu (%s)",
                      e->path, r, got, (unsigned long long)e->size,
                      strerror(errno));
                if (r == (ssize_t)e->size && e->size)
                    CHECK(!memcmp(buf, iso + e->off, (size_t)e->size),
                          "%s: content differs from the ISO", e->path);
                free(buf);
                files++;
                bytes += e->size;
            }
        }

        /* Metadata the installer carries over from the ISO.  The root is
         * special: without Rock Ridge its inode keeps the formatter's
         * values, so only compare it when the ISO supplies RR metadata. */
        if (strcmp(e->path, "/") != 0 && e->mode) {
            CHECK((st.mode & 0170000) == (e->mode & 0170000),
                  "%s: type bits %o != %o", e->path,
                  st.mode & 0170000, e->mode & 0170000);
            CHECK((st.mode & 07777) == (e->mode & 07777),
                  "%s: perms %04o != %04o", e->path,
                  st.mode & 07777, e->mode & 07777);
            CHECK(st.uid == e->uid, "%s: uid %u != %u",
                  e->path, st.uid, e->uid);
            CHECK(st.gid == e->gid, "%s: gid %u != %u",
                  e->path, st.gid, e->gid);
            if (e->mtime)
                CHECK(st.mtime == e->mtime, "%s: mtime %llu != %u",
                      e->path, (unsigned long long)st.mtime, e->mtime);
        }
    }

    /* Every directory (root included) must list exactly its expected
     * children. */
    check_dir_listing(fs, exp, n, "/");
    for (int i = 0; i < n; i++)
        if (exp[i].is_dir) check_dir_listing(fs, exp, n, exp[i].path);

    if (files_out) *files_out = files;
    if (bytes_out) *bytes_out = bytes;
}

/* ── container helpers ────────────────────────────────────────── */
static CFS *container_with_image(const char *path, const uint8_t *img,
                                 size_t len) {
    unlink(path);
    CFS *c = cfs_create(path);
    if (!c) return NULL;
    if (cfs_block_resize(c, len) != 0 ||
        cfs_block_write(c, img, len, 0) != 0) {
        cfs_close(c);
        unlink(path);
        return NULL;
    }
    return c;
}

/* ── 1. synthetic ISO through the installer ───────────────────── */
static uint8_t *synth_img;
static size_t synth_size;
static uint32_t synth_small_ino;

#define MANY 600

static void test_synthetic(void) {
    printf("=== synthetic ISO install + read ===\n");

    enum { NDIR = 7 };
    char manyname[MANY][32];
    int nent = NDIR + 9 + MANY;
    IsoMkEntry *ent = calloc((size_t)nent, sizeof(*ent));
    uint8_t **dat = calloc((size_t)nent, sizeof(*dat));
    if (!ent || !dat) { CHECK(0, "allocate synthetic entries"); return; }

    const char *dirs[NDIR] = {"sub", "a", "a/b", "a/b/c", "a/b/c/d",
                              "a/b/c/d/e", "many"};
    const char *longlink =
        "usr/lib/some/deep/path/that/is/longer/than-sixty/bytes/"
        "target-name.bin";
    int k = 0;

    for (int i = 0; i < NDIR; i++, k++) {
        memset(&ent[k], 0, sizeof(ent[k]));
        ent[k].path = dirs[i];
        ent[k].is_dir = 1;
        ent[k].mode = 0040755;
        ent[k].uid = 1000; ent[k].gid = 100;
        ent[k].mtime = 1600000000u + (uint32_t)k;
    }

    struct {
        const char *path;
        size_t len;
        int multi;
        const char *link;
    } spec[] = {
        {"empty.bin", 0, 0, NULL},
        {"small.bin", 100, 0, NULL},
        {"block.bin", 4096, 0, NULL},
        {"cross.bin", 4097, 0, NULL},
        {"big.bin", 300000, 1, NULL},
        {"sub/nested.bin", 50000, 0, NULL},
        {"a/b/c/d/e/deep.bin", 100, 0, NULL},
        {"short.link", 0, 0, "small.bin"},
        {"long.link", 0, 0, longlink},
    };
    for (size_t i = 0; i < sizeof(spec) / sizeof(spec[0]); i++, k++) {
        uint8_t *d = spec[i].link ? NULL : mk_content(spec[i].len,
                                                      (uint32_t)(100 + i));
        dat[k] = d;
        memset(&ent[k], 0, sizeof(ent[k]));
        ent[k].path = spec[i].path;
        ent[k].data = d;
        ent[k].len = spec[i].len;
        ent[k].multiextent = spec[i].multi;
        ent[k].link = spec[i].link;
        ent[k].mode = spec[i].link ? 0120777 : 0100644;
        ent[k].uid = 1000; ent[k].gid = 100;
        ent[k].mtime = 1600000100u + (uint32_t)i;
    }

    for (int i = 0; i < MANY; i++, k++) {
        snprintf(manyname[i], sizeof(manyname[i]), "many/f%03d.bin", i);
        dat[k] = mk_content(64, (uint32_t)(5000 + i));
        memset(&ent[k], 0, sizeof(ent[k]));
        ent[k].path = manyname[i];
        ent[k].data = dat[k];
        ent[k].len = 64;
        ent[k].mode = 0100644;
        ent[k].uid = 1000; ent[k].gid = 100;
        ent[k].mtime = 1600001000u + (uint32_t)i;
    }
    CHECK(k == nent, "entry count %d != %d", k, nent);

    size_t isz = 0;
    uint8_t *iso = iso_mk_build(ent, nent, "SYNTH", &isz);
    CHECK(iso != NULL, "iso_mk_build");
    if (!iso) return;

    char cpath[600];
    path_in_scratch(cpath, sizeof(cpath), "ext4_synth.cfs");
    const uint64_t base = 1ull << 20;
    const uint64_t part = 32ull << 20;
    const uint64_t disk = base + part;

    unlink(cpath);
    CFS *c = cfs_create(cpath);
    CHECK(c != NULL, "create synthetic container");
    if (!c) { free(iso); return; }
    CHECK(cfs_block_resize(c, disk) == 0, "resize synthetic disk");
    CHECK(cfs_part_label(c, CFS_PART_MBR) == 0, "MBR label");
    int pi = cfs_part_add(c, base, part, 0x83, NULL, 0);
    CHECK(pi >= 1, "add partition (rc=%d)", pi);
    CHECK(cfs_mkfs_ext4_install(c, base, part, iso, isz) == 0,
          "install synthetic ISO");

    CfsExt4 *fs = cfs_ext4_open(c, base, part);
    CHECK(fs != NULL, "open synthetic ext4: %s", strerror(errno));
    if (!fs) { cfs_close(c); free(iso); return; }

    ExpEntry *exp = NULL;
    int n = load_iso_expected(iso, isz, &exp);
    CHECK(n > 0, "load expected tree");
    int files = 0;
    unsigned long long bytes = 0;
    if (n > 0) {
        verify_iso_tree(fs, iso, exp, n, &files, &bytes);
        printf("synthetic: %d entries, %d files, %llu bytes verified\n",
               n, files, bytes);
    }

    /* Range reads across a block boundary and at EOF. */
    ExpEntry *cr = find_exp(exp, n, "/cross.bin");
    if (cr) {
        static const uint64_t offs[] = {0, 1, 4095, 4096, 4097};
        uint8_t buf[64];
        for (size_t i = 0; i < sizeof(offs) / sizeof(offs[0]); i++) {
            uint64_t off = offs[i];
            size_t want = off < cr->size ? (size_t)(cr->size - off) : 0;
            if (want > sizeof(buf)) want = sizeof(buf);
            ssize_t r = cfs_ext4_read_range(fs, "/cross.bin", off,
                                            buf, sizeof(buf));
            CHECK(r == (ssize_t)want,
                  "read_range /cross.bin off=%llu r=%zd want=%zu",
                  (unsigned long long)off, r, want);
            if (r > 0)
                CHECK(!memcmp(buf, iso + cr->off + off, (size_t)r),
                      "read_range /cross.bin off=%llu data",
                      (unsigned long long)off);
        }
        ssize_t r = cfs_ext4_read_range(fs, "/cross.bin", cr->size, buf,
                                        sizeof(buf));
        CHECK(r == 0, "read_range at EOF r=%zd", r);
        r = cfs_ext4_read_range(fs, "/cross.bin", cr->size + 12345, buf,
                                sizeof(buf));
        CHECK(r == 0, "read_range past EOF r=%zd", r);
    }

    /* read_file with a short capacity is a short read, not an error. */
    ExpEntry *bg = find_exp(exp, n, "/big.bin");
    if (bg) {
        uint8_t buf[100];
        size_t got = 0;
        ssize_t r = cfs_ext4_read_file(fs, "/big.bin", buf, sizeof(buf), &got);
        CHECK(r == (ssize_t)sizeof(buf) && got == sizeof(buf),
              "read_file short cap r=%zd got=%zu", r, got);
        CHECK(!memcmp(buf, iso + bg->off, sizeof(buf)),
              "read_file short cap data");
    }

    /* Path handling. */
    CfsExt4Stat a, b;
    CHECK(cfs_ext4_stat(fs, "/small.bin", &a) == 0, "stat small.bin");
    CHECK(cfs_ext4_stat(fs, "/sub/../small.bin", &b) == 0 &&
          b.ino == a.ino, "resolve /sub/../small.bin");
    CHECK(cfs_ext4_stat(fs, "//./small.bin", &b) == 0 &&
          b.ino == a.ino, "resolve //./small.bin");
    CHECK(cfs_ext4_stat(fs, "/a/b/c/../../../small.bin", &b) == 0 &&
          b.ino == a.ino, "resolve deep ..");
    errno = 0;
    CHECK(cfs_ext4_stat(fs, "/small.bin/", &b) == -1 && errno == ENOTDIR,
          "trailing slash on file (errno=%d)", errno);
    errno = 0;
    CHECK(cfs_ext4_ls(fs, "/small.bin", NULL, 0) == -1 && errno == ENOTDIR,
          "ls a file (errno=%d)", errno);
    errno = 0;
    CHECK(cfs_ext4_stat(fs, "/no/such/file", &b) == -1 && errno == ENOENT,
          "missing path (errno=%d)", errno);
    errno = 0;
    uint8_t dummy[8];
    CHECK(cfs_ext4_read_file(fs, "/sub", dummy, sizeof(dummy), NULL) == -1 &&
          errno == EINVAL, "read_file a directory (errno=%d)", errno);

    /* ls truncation returns exactly max_entries. */
    CfsExt4Dirent de2[2];
    int got2 = cfs_ext4_ls(fs, "/", de2, 2);
    CHECK(got2 == 2, "ls truncation returned %d", got2);

    /* Keep a copy of the installed filesystem for the corruption cases. */
    synth_size = (size_t)part;
    synth_img = malloc(synth_size);
    CHECK(synth_img != NULL, "allocate synthetic image copy");
    if (synth_img) {
        CHECK(cfs_block_read(c, synth_img, synth_size, (off_t)base) ==
              (ssize_t)synth_size, "read synthetic partition image");
        synth_small_ino = a.ino;
    }

    free(exp);
    cfs_ext4_close(fs);
    cfs_close(c);
    unlink(cpath);
    free(iso);
    for (int i = 0; i < nent; i++) free(dat[i]);
    free(dat);
    free(ent);
}

/* ── 2. host-made ext4 + independent judge ────────────────────── */
static uint8_t *host_img;
static size_t host_size;
static uint32_t host_uninit_ino;

/* Run debugfs -R "<request>" <img> and store stdout+stderr in out_path;
 * returns 1 on success. */
static int debugfs_req(const char *img, const char *req, const char *out_path) {
    char qimg[700], qout[700], cmd[4096];
    shq(img, qimg, sizeof(qimg));
    shq(out_path, qout, sizeof(qout));
    snprintf(cmd, sizeof(cmd), "debugfs -R \"%s\" %s > %s 2>&1",
             req, qimg, qout);
    return run_cmd(cmd);
}

static int debugfs_cat(const char *img, const char *path, const char *out_path) {
    char qimg[700], qout[700], cmd[4096];
    shq(img, qimg, sizeof(qimg));
    shq(out_path, qout, sizeof(qout));
    /* Only stdout, so the output file is exactly the file's bytes; the
     * debugfs banner is on stderr. */
    snprintf(cmd, sizeof(cmd), "debugfs -R \"cat %s\" %s > %s 2>/dev/null",
             path, qimg, qout);
    return run_cmd(cmd);
}

static void test_host_ext4(void) {
    printf("=== host mke2fs ext4 (64-bit descriptors, extent tree, holes) ===\n");
    int before = failures;
    if (!cmd_exists("mke2fs") || !cmd_exists("debugfs") ||
        !cmd_exists("e2fsck")) {
        printf("SKIP: mke2fs/debugfs/e2fsck not installed\n");
        return;
    }

    char img[600], cfs[600], src1[600], src2[600], src3[600], src4[600];
    char script[600], log[600], out[600];
    path_in_scratch(img, sizeof(img), "ext4_host.img");
    path_in_scratch(cfs, sizeof(cfs), "ext4_host.cfs");
    path_in_scratch(src1, sizeof(src1), "ext4_src100k.bin");
    path_in_scratch(src2, sizeof(src2), "ext4_src1m.bin");
    path_in_scratch(src3, sizeof(src3), "ext4_src1k.bin");
    path_in_scratch(src4, sizeof(src4), "ext4_src_ea.bin");
    path_in_scratch(script, sizeof(script), "ext4_host.dbg");
    path_in_scratch(log, sizeof(log), "ext4_host.log");
    path_in_scratch(out, sizeof(out), "ext4_host.out");

    uint8_t *d1 = mk_content(100000, 11);
    uint8_t *d2 = mk_content(1u << 20, 12);
    uint8_t *d3 = mk_content(1000, 13);
    uint8_t *d4 = mk_content(3000, 14);
    CHECK(d1 && d2 && d3 && d4, "allocate host sources");
    if (!d1 || !d2 || !d3 || !d4) { free(d1); free(d2); free(d3); free(d4); return; }
    CHECK(write_host_file(src1, d1, 100000) == 0, "write src100k");
    CHECK(write_host_file(src2, d2, 1u << 20) == 0, "write src1m");
    CHECK(write_host_file(src3, d3, 1000) == 0, "write src1k");
    CHECK(write_host_file(src4, d4, 3000) == 0, "write src_ea");

    char qimg[700], qlog[700];
    shq(img, qimg, sizeof(qimg));
    shq(log, qlog, sizeof(qlog));
    char cmd[4096];
    snprintf(cmd, sizeof(cmd), "mke2fs -q -t ext4 -b 4096 -I 256 %s 64M",
             qimg);
    CHECK(run_cmd(cmd), "mke2fs ext4");

    FILE *sf = fopen(script, "w");
    CHECK(sf != NULL, "open debugfs script");
    if (!sf) return;
    fprintf(sf, "mkdir /dir\n");
    fprintf(sf, "write %s /plain.bin\n", src1);
    fprintf(sf, "write %s /dir/nested.bin\n", src1);
    fprintf(sf, "write /dev/null /empty.bin\n");
    fprintf(sf, "symlink /shortlink plain.bin\n");
    /* An external xattr block is charged to i_blocks, but the target is
     * still stored inline and the kernel still treats it as a fast
     * symlink; the reader must not send i_block[] to the block map. */
    fprintf(sf, "ea_set -f %s /shortlink user.big\n", src4);
    fprintf(sf, "symlink /longlink usr/lib/some/deep/path/that/is/longer/"
                "than-sixty/bytes/target-name.bin\n");
    fprintf(sf, "set_inode_field /plain.bin uid 70000\n");
    fprintf(sf, "set_inode_field /plain.bin gid 70001\n");
    /* A depth-1 extent tree made only of uninitialised extents. */
    fprintf(sf, "write /dev/null /uninit.bin\n");
    fprintf(sf, "fallocate /uninit.bin 0 2\n");
    fprintf(sf, "fallocate /uninit.bin 10 12\n");
    fprintf(sf, "fallocate /uninit.bin 20 22\n");
    fprintf(sf, "fallocate /uninit.bin 40 42\n");
    fprintf(sf, "fallocate /uninit.bin 60 62\n");
    fprintf(sf, "set_inode_field /uninit.bin size 262144\n");
    /* Punched holes split an ordinary extent map. */
    fprintf(sf, "write %s /punch.bin\n", src2);
    fprintf(sf, "punch /punch.bin 1 2\n");
    fprintf(sf, "punch /punch.bin 3 4\n");
    fprintf(sf, "punch /punch.bin 5 6\n");
    /* A directory large enough for e2fsck -D to make it an htree. */
    fprintf(sf, "mkdir /htree\n");
    for (int i = 1; i <= 300; i++)
        fprintf(sf, "write %s /htree/file_%03d.bin\n", src3, i);
    fclose(sf);

    char qscript[700];
    shq(script, qscript, sizeof(qscript));
    snprintf(cmd, sizeof(cmd), "debugfs -w -f %s %s > %s 2>&1",
             qscript, qimg, qlog);
    CHECK(run_cmd(cmd), "debugfs populate");
    snprintf(cmd, sizeof(cmd), "e2fsck -fyD %s > %s 2>&1", qimg, qlog);
    CHECK(run_cmd(cmd), "e2fsck -fyD");

    size_t ilen = 0;
    uint8_t *ib = read_host_file(img, &ilen);
    CHECK(ib != NULL && ilen == (64u << 20), "read host image (%zu)", ilen);
    if (!ib) return;

    uint32_t incompat = rd32(ib + 1024 + 96);
    uint16_t dsize = rd16(ib + 1024 + 254);
    CHECK(incompat & 0x0080u, "mke2fs image is 64bit");
    CHECK(dsize == 64, "mke2fs descriptor size %u", dsize);
    printf("host: incompat=0x%x (64bit set), descriptor size=%u\n",
           incompat, dsize);

    /* Prove the image really has a depth-1 extent tree of uninit extents. */
    CHECK(debugfs_req(img, "dump_extents /uninit.bin", out),
          "dump_extents");
    size_t olen = 0;
    uint8_t *ob = read_host_file(out, &olen);
    CHECK(ob != NULL, "read dump_extents output");
    if (ob) {
        CHECK(strstr((char *)ob, "0/ 1") != NULL,
              "uninit.bin has an extent tree (depth 1)");
        CHECK(strstr((char *)ob, "Uninit") != NULL,
              "uninit.bin extents are uninitialised");
        printf("host: uninit.bin has a depth-1 extent tree of Uninit extents\n");
        free(ob);
    }

    /* Prove e2fsck indexed /htree. */
    CHECK(debugfs_req(img, "stat /htree", out), "stat /htree");
    ob = read_host_file(out, &olen);
    CHECK(ob != NULL, "read stat /htree");
    if (ob) {
        unsigned flags = 0;
        char *fp = strstr((char *)ob, "Flags:");
        if (fp) sscanf(fp, "Flags: 0x%x", &flags);
        CHECK(flags & 0x1000u, "/htree is indexed (flags=0x%x)", flags);
        if (flags & 0x1000u)
            printf("host: /htree is an htree (flags=0x%x)\n", flags);
        free(ob);
    }

    /* debugfs is the independent expected content for holes/uninit. */
    char exp_uninit[600], exp_punch[600];
    path_in_scratch(exp_uninit, sizeof(exp_uninit), "ext4_uninit.exp");
    path_in_scratch(exp_punch, sizeof(exp_punch), "ext4_punch.exp");
    CHECK(debugfs_cat(img, "/uninit.bin", exp_uninit), "debugfs cat uninit");
    CHECK(debugfs_cat(img, "/punch.bin", exp_punch), "debugfs cat punch");
    size_t usz = 0, psz = 0;
    uint8_t *uexp = read_host_file(exp_uninit, &usz);
    uint8_t *pexp = read_host_file(exp_punch, &psz);
    CHECK(uexp && usz == 262144, "uninit expected size %zu", usz);
    CHECK(pexp && psz == (1u << 20), "punch expected size %zu", psz);
    if (uexp) {
        int nonzero = 0;
        for (size_t i = 0; i < usz; i++) nonzero += uexp[i] != 0;
        CHECK(nonzero == 0, "debugfs agrees uninit reads as zeros (%d nonzero)",
              nonzero);
    }
    printf("host: debugfs expected uninit=%zu bytes (all zero), punch=%zu bytes\n",
           usz, psz);

    CFS *c = container_with_image(cfs, ib, ilen);
    CHECK(c != NULL, "wrap host image");
    CfsExt4 *fs = c ? cfs_ext4_open(c, 0, ilen) : NULL;
    CHECK(fs != NULL, "open host ext4: %s", strerror(errno));
    if (fs) {
        CfsExt4Stat st;
        CHECK(cfs_ext4_stat(fs, "/plain.bin", &st) == 0, "stat plain");
        CHECK(st.size == 100000 && st.is_reg, "plain size/type");
        CHECK(st.uid == 70000 && st.gid == 70001,
              "high uid/gid %u/%u", st.uid, st.gid);

        uint8_t *b = malloc(100000);
        size_t got = 0;
        CHECK(cfs_ext4_read_file(fs, "/plain.bin", b, 100000, &got) == 100000 &&
              got == 100000 && !memcmp(b, d1, 100000), "plain content");
        free(b);

        b = malloc(262144);
        memset(b, 0xAA, 262144);
        got = 0;
        CHECK(cfs_ext4_read_file(fs, "/uninit.bin", b, 262144, &got) ==
              262144, "read uninit");
        int nz = 0;
        for (int i = 0; i < 262144; i++) nz += b[i] != 0;
        CHECK(nz == 0, "uninit extents read as zeros (%d nonzero)", nz);
        if (uexp) CHECK(!memcmp(b, uexp, 262144), "uninit vs debugfs");
        free(b);

        b = malloc(1u << 20);
        got = 0;
        CHECK(cfs_ext4_read_file(fs, "/punch.bin", b, 1u << 20, &got) ==
              (ssize_t)(1u << 20), "read punch");
        if (pexp) {
            CHECK(!memcmp(b, pexp, 1u << 20), "punch vs debugfs");
            int diff = 0;
            for (size_t i = 0; i < (1u << 20); i++) diff += b[i] != d2[i];
            CHECK(diff > 0, "punch file actually contains holes (%d bytes)", diff);
            printf("host: punch.bin has %d bytes differing from the source "
                   "(punched holes)\n", diff);
        }
        free(b);

        char link[512];
        ssize_t lr = cfs_ext4_readlink(fs, "/shortlink", link, sizeof(link));
        CHECK(lr == 9 && !strcmp(link, "plain.bin"), "short symlink");
        lr = cfs_ext4_readlink(fs, "/longlink", link, sizeof(link));
        CHECK(lr > 60 && !strcmp(link,
              "usr/lib/some/deep/path/that/is/longer/than-sixty/bytes/"
              "target-name.bin"), "long symlink");

        CHECK(cfs_ext4_stat(fs, "/dir/nested.bin", &st) == 0 &&
              st.size == 100000, "nested stat");
        b = malloc(1000);
        got = 0;
        CHECK(cfs_ext4_read_file(fs, "/htree/file_150.bin", b, 1000, &got) ==
              1000 && !memcmp(b, d3, 1000), "htree member content");
        free(b);

        CfsExt4Dirent *de = calloc(400, sizeof(*de));
        int hn = cfs_ext4_ls(fs, "/htree", de, 400);
        CHECK(hn == 300, "htree ls count %d", hn);
        printf("host: /htree lists %d entries; file_150.bin content matches\n", hn);
        free(de);

        CHECK(cfs_ext4_stat(fs, "/uninit.bin", &st) == 0, "stat uninit");
        host_uninit_ino = st.ino;

        host_size = ilen;
        host_img = ib;
        ib = NULL;

        cfs_ext4_close(fs);
    }
    if (ib) free(ib);
    if (c) cfs_close(c);
    free(uexp);
    free(pexp);
    unlink(cfs);
    free(d1); free(d2); free(d3);
    printf("host image: %s\n", failures == before ? "all checks passed"
                                                   : "FAILURES");
}

/* ── 3. other on-disk layouts ─────────────────────────────────── */
static void test_layout(const char *tag, const char *mkfs_cmd,
                        const char *size_arg,
                        const char *script_body, const char *file,
                        const char *src_path, uint64_t fsize) {
    int before = failures;
    if (!cmd_exists("mke2fs") || !cmd_exists("debugfs")) {
        printf("SKIP %s: mke2fs/debugfs not installed\n", tag);
        return;
    }
    char img[600], cfs[600], script[600], log[600];
    path_in_scratch(img, sizeof(img), "ext4_layout.img");
    path_in_scratch(cfs, sizeof(cfs), "ext4_layout.cfs");
    path_in_scratch(script, sizeof(script), "ext4_layout.dbg");
    path_in_scratch(log, sizeof(log), "ext4_layout.log");

    char qimg[700], qscript[700], qlog[700];
    shq(img, qimg, sizeof(qimg));
    shq(script, qscript, sizeof(qscript));
    shq(log, qlog, sizeof(qlog));

    char cmd[4096];
    snprintf(cmd, sizeof(cmd), "%s %s %s > %s 2>&1",
             mkfs_cmd, qimg, size_arg, qlog);
    CHECK(run_cmd(cmd), "%s: mkfs", tag);

    FILE *sf = fopen(script, "w");
    CHECK(sf != NULL, "%s: script", tag);
    if (!sf) return;
    fputs(script_body, sf);
    fclose(sf);
    snprintf(cmd, sizeof(cmd), "debugfs -w -f %s %s > %s 2>&1",
             qscript, qimg, qlog);
    CHECK(run_cmd(cmd), "%s: debugfs populate", tag);

    size_t ilen = 0;
    uint8_t *ib = read_host_file(img, &ilen);
    CHECK(ib != NULL, "%s: read image", tag);
    if (!ib) return;

    CFS *c = container_with_image(cfs, ib, ilen);
    CHECK(c != NULL, "%s: wrap image", tag);
    CfsExt4 *fs = c ? cfs_ext4_open(c, 0, ilen) : NULL;
    CHECK(fs != NULL, "%s: open: %s", tag, strerror(errno));
    if (fs) {
        CfsExt4Stat st;
        CHECK(cfs_ext4_stat(fs, file, &st) == 0, "%s: stat %s: %s",
              tag, file, strerror(errno));
        CHECK(st.size == fsize, "%s: size %llu != %llu", tag,
              (unsigned long long)st.size, (unsigned long long)fsize);
        size_t slen = 0;
        uint8_t *src = read_host_file(src_path, &slen);
        CHECK(src && slen == fsize, "%s: source", tag);
        if (src && slen == fsize) {
            uint8_t *b = malloc(fsize ? (size_t)fsize : 1);
            size_t got = 0;
            CHECK(cfs_ext4_read_file(fs, file, b, (size_t)fsize, &got) ==
                  (ssize_t)fsize && got == fsize && !memcmp(b, src, fsize),
                  "%s: content", tag);
            free(b);
        }
        free(src);

        cfs_ext4_close(fs);
    }
    cfs_close(c);
    unlink(cfs);
    free(ib);
    printf("%s: %s\n", tag, failures == before ? "content and size match"
                                               : "FAILURES");
}

static void test_other_layouts(void) {
    printf("=== 1 KiB blocks, ext3 block maps, 128-byte ext2 inodes ===\n");
    char src[600], src5[600];
    path_in_scratch(src, sizeof(src), "ext4_layout_src.bin");
    path_in_scratch(src5, sizeof(src5), "ext4_layout_src5.bin");
    uint8_t *d = mk_content(100000, 21);
    uint8_t *d5 = mk_content(5u << 20, 22);
    CHECK(d && d5, "allocate layout sources");
    if (!d || !d5) { free(d); free(d5); return; }
    CHECK(write_host_file(src, d, 100000) == 0, "write layout src");
    CHECK(write_host_file(src5, d5, 5u << 20) == 0, "write layout src5");

    char body[2048];
    snprintf(body, sizeof(body), "write %s /f.bin\n", src);
    test_layout("ext4 1K blocks",
                "mke2fs -q -t ext4 -b 1024 -I 256", "16M", body,
                "/f.bin", src, 100000);

    snprintf(body, sizeof(body),
             "mkdir /d\nwrite %s /d/big.bin\n", src5);
    test_layout("ext3 block maps",
                "mke2fs -q -t ext3 -b 4096 -I 256 -O ^extent,^64bit", "32M",
                body, "/d/big.bin", src5, 5u << 20);

    snprintf(body, sizeof(body),
             "mkdir /d\nwrite %s /d/f.bin\n", src);
    test_layout("ext2 128B inodes no filetype",
                "mke2fs -q -t ext2 -b 1024 -I 128 -O ^extent,^64bit,^filetype",
                "8M", body, "/d/f.bin", src, 100000);

    /* Type derivation in a directory entry with no filetype field. */
    {
        char img[600], cfs[600], script[600], log[600];
        path_in_scratch(img, sizeof(img), "ext4_layout.img");
        path_in_scratch(cfs, sizeof(cfs), "ext4_layout.cfs");
        path_in_scratch(script, sizeof(script), "ext4_layout.dbg");
        path_in_scratch(log, sizeof(log), "ext4_layout.log");
        char qimg[700], qscript[700], qlog[700];
        shq(img, qimg, sizeof(qimg));
        shq(script, qscript, sizeof(qscript));
        shq(log, qlog, sizeof(qlog));
        char cmd[4096];
        snprintf(cmd, sizeof(cmd),
                 "mke2fs -q -t ext2 -b 1024 -I 128 -O ^extent,^64bit,^filetype %s 8M > %s 2>&1",
                 qimg, qlog);
        if (run_cmd(cmd)) {
            FILE *sf = fopen(script, "w");
            if (sf) {
                fprintf(sf, "mkdir /d\nwrite %s /d/f.bin\n", src);
                fclose(sf);
            }
            snprintf(cmd, sizeof(cmd), "debugfs -w -f %s %s > %s 2>&1",
                     qscript, qimg, qlog);
            if (run_cmd(cmd)) {
                size_t ilen = 0;
                uint8_t *ib = read_host_file(img, &ilen);
                CFS *c = ib ? container_with_image(cfs, ib, ilen) : NULL;
                CfsExt4 *fs = c ? cfs_ext4_open(c, 0, ilen) : NULL;
                CHECK(fs != NULL, "ext2 no-filetype open");
                if (fs) {
                    CfsExt4Dirent de[8];
                    int n = cfs_ext4_ls(fs, "/d", de, 8);
                    CHECK(n == 1 && de[0].file_type == CFS_EXT4_FT_REG_FILE,
                          "ext2 no-filetype derives type (n=%d ft=%u)",
                          n, n > 0 ? de[0].file_type : 0);
                    if (n == 1 && de[0].file_type == CFS_EXT4_FT_REG_FILE)
                        printf("ext2 no-filetype: derived type %u from inode\n",
                               de[0].file_type);
                    cfs_ext4_close(fs);
                }
                if (c) cfs_close(c);
                unlink(cfs);
                free(ib);
            }
        }
    }

    free(d); free(d5);
    unlink(src); unlink(src5);
}

/* ── 4. corruption ────────────────────────────────────────────── */
struct geom {
    uint32_t bs, first, dsz, isz;
    uint64_t blocks, itab0;
};

static int image_geometry(const uint8_t *img, size_t len, struct geom *g) {
    if (len < 2048) return -1;
    const uint8_t *s = img + 1024;
    if (rd16(s + 56) != 0xEF53) return -1;
    uint32_t log = rd32(s + 24);
    if (log > 6) return -1;
    g->bs = 1024u << log;
    g->first = rd32(s + 20);
    g->blocks = rd32(s + 4);
    uint32_t incompat = rd32(s + 96);
    g->dsz = (incompat & 0x80) ? rd16(s + 254) : 32;
    g->isz = rd32(s + 76) == 0 ? 128 : rd16(s + 88);
    uint64_t gdt = ((uint64_t)g->first + 1) * g->bs;
    if (gdt + g->dsz > len) return -1;
    g->itab0 = rd32(img + gdt + 8);
    if (g->dsz >= 64) g->itab0 |= (uint64_t)rd32(img + gdt + 40) << 32;
    return 0;
}

static uint64_t inode_offset(const struct geom *g, uint32_t ino) {
    return g->itab0 * g->bs + (uint64_t)(ino - 1) * g->isz;
}

/* Try to open a mutated image; check the expected errno.  Returns the
 * container handle when the open unexpectedly succeeded (caller closes). */
static CFS *try_open_bad(const char *tag, const uint8_t *img, size_t len,
                         int expect_errno) {
    char cfs[600];
    path_in_scratch(cfs, sizeof(cfs), "ext4_corrupt.cfs");
    CFS *c = container_with_image(cfs, img, len);
    CHECK(c != NULL, "%s: wrap corrupt image", tag);
    if (!c) return NULL;
    errno = 0;
    CfsExt4 *fs = cfs_ext4_open(c, 0, len);
    if (fs) {
        CHECK(0, "%s: open unexpectedly succeeded", tag);
        cfs_ext4_close(fs);
        cfs_close(c);
        unlink(cfs);
        return NULL;
    }
    CHECK(errno == expect_errno, "%s: errno %d, expected %d", tag,
          errno, expect_errno);
    cfs_close(c);
    unlink(cfs);
    return NULL;
}

static void test_corruption(void) {
    printf("=== corruption cases ===\n");
    if (!synth_img || !host_img) {
        printf("SKIP: source images not available\n");
        return;
    }
    int before = failures;

    /* Bound the whole section so a walker that does not terminate is a
     * visible failure rather than a hung test run. */
    alarm(300);

    /* 4.1 bad superblock magic. */
    uint8_t *m = malloc(synth_size);
    CHECK(m != NULL, "corrupt copy");
    if (m) {
        memcpy(m, synth_img, synth_size);
        m[1024 + 56] = 0;
        m[1024 + 57] = 0;
        try_open_bad("bad magic", m, synth_size, EINVAL);
        free(m);
    }

    struct geom g;
    CHECK(image_geometry(synth_img, synth_size, &g) == 0,
          "synthetic geometry");
    CHECK(g.dsz == 32, "synthetic descriptor size %u", g.dsz);

    /* 4.2 group descriptor's inode table outside the image. */
    m = malloc(synth_size);
    if (m) {
        memcpy(m, synth_img, synth_size);
        uint64_t gdt = ((uint64_t)g.first + 1) * g.bs;
        wr32(m + gdt + 8, (uint32_t)(g.blocks + 100));
        try_open_bad("group descriptor outside", m, synth_size, EIO);
        free(m);
    }

    /* 4.3 an inline extent whose physical block is outside the image. */
    m = malloc(synth_size);
    if (m) {
        memcpy(m, synth_img, synth_size);
        uint64_t off = inode_offset(&g, synth_small_ino);
        CHECK(off + g.isz <= synth_size, "small.bin inode offset");
        if (off + g.isz <= synth_size)
            wr32(m + off + 60, (uint32_t)(g.blocks + 100));  /* i_block[5] */
        char cfs[600];
        path_in_scratch(cfs, sizeof(cfs), "ext4_corrupt.cfs");
        CFS *c = container_with_image(cfs, m, synth_size);
        CHECK(c != NULL, "wrap bad extent");
        if (c) {
            CfsExt4 *fs = cfs_ext4_open(c, 0, synth_size);
            CHECK(fs != NULL, "bad extent: open still succeeds (%s)",
                  strerror(errno));
            if (fs) {
                CfsExt4Stat st;
                CHECK(cfs_ext4_stat(fs, "/small.bin", &st) == 0,
                      "bad extent: stat");
                uint8_t buf[128];
                size_t got = 0;
                errno = 0;
                ssize_t r = cfs_ext4_read_file(fs, "/small.bin", buf,
                                               sizeof(buf), &got);
                CHECK(r == -1 && (errno == EIO || errno == EINVAL),
                      "bad extent: read r=%zd errno=%d", r, errno);
                cfs_ext4_close(fs);
            }
            cfs_close(c);
            unlink(cfs);
        }
        free(m);
    }

    /* 4.4 a directory block whose rec_len cannot be walked. */
    uint8_t *rootblk_img = malloc(synth_size);
    if (rootblk_img) {
        memcpy(rootblk_img, synth_img, synth_size);
        uint64_t off = inode_offset(&g, 2);
        uint64_t rootb = 0;
        int have = off + g.isz <= synth_size;
        if (have) {
            rootb = rd32(rootblk_img + off + 60);
            if (g.isz > 128 && rd16(rootblk_img + off + 58))
                rootb |= (uint64_t)rd16(rootblk_img + off + 58) << 32;
        }
        have = have && rootb != 0 && rootb * g.bs + 8 <= synth_size;
        CHECK(have, "root dir block in range");
        uint8_t dummy[8] = { 0 };
        uint8_t *dirblk = have ? rootblk_img + rootb * g.bs : dummy;

        /* rec_len = 3: below the 8-byte minimum, not 4-byte aligned. */
        uint8_t save[2] = {dirblk[4], dirblk[5]};
        dirblk[4] = 3; dirblk[5] = 0;
        char cfs[600];
        path_in_scratch(cfs, sizeof(cfs), "ext4_corrupt.cfs");
        CFS *c = container_with_image(cfs, rootblk_img, synth_size);
        CHECK(c != NULL, "wrap bad rec_len");
        if (c) {
            CfsExt4 *fs = cfs_ext4_open(c, 0, synth_size);
            CHECK(fs != NULL, "bad rec_len: open (%s)", strerror(errno));
            if (fs) {
                CfsExt4Dirent de[8];
                errno = 0;
                int n = cfs_ext4_ls(fs, "/", de, 8);
                CHECK(n == -1 && (errno == EIO || errno == EINVAL),
                      "bad rec_len: ls n=%d errno=%d", n, errno);
                cfs_ext4_close(fs);
            }
            cfs_close(c);
            unlink(cfs);
        }

        /* rec_len running past the end of the block. */
        dirblk[4] = 0xFF; dirblk[5] = 0xFF;
        c = container_with_image(cfs, rootblk_img, synth_size);
        if (c) {
            CfsExt4 *fs = cfs_ext4_open(c, 0, synth_size);
            if (fs) {
                CfsExt4Dirent de[8];
                errno = 0;
                int n = cfs_ext4_ls(fs, "/", de, 8);
                CHECK(n == -1 && (errno == EIO || errno == EINVAL),
                      "rec_len past block: ls n=%d errno=%d", n, errno);
                cfs_ext4_close(fs);
            }
            cfs_close(c);
            unlink(cfs);
        }
        dirblk[4] = save[0]; dirblk[5] = save[1];
        free(rootblk_img);
    }

    /* 4.5 a 64-byte group descriptor pointing outside (host image). */
    struct geom hg;
    CHECK(image_geometry(host_img, host_size, &hg) == 0, "host geometry");
    CHECK(hg.dsz == 64, "host descriptor size %u", hg.dsz);
    m = malloc(host_size);
    if (m) {
        memcpy(m, host_img, host_size);
        uint64_t gdt = ((uint64_t)hg.first + 1) * hg.bs;
        wr32(m + gdt + 8, (uint32_t)(hg.blocks + 100));
        try_open_bad("64-byte descriptor outside", m, host_size, EIO);
        free(m);
    }

    /* 4.6 an extent-tree index pointing outside the image. */
    m = malloc(host_size);
    if (m) {
        memcpy(m, host_img, host_size);
        uint64_t off = inode_offset(&hg, host_uninit_ino);
        CHECK(off + hg.isz <= host_size, "uninit inode offset");
        /* Inline index entry: ei_leaf_lo is i_block[4] at +56. */
        if (off + hg.isz <= host_size)
            wr32(m + off + 56, (uint32_t)(hg.blocks + 100));
        char cfs[600];
        path_in_scratch(cfs, sizeof(cfs), "ext4_corrupt.cfs");
        CFS *c = container_with_image(cfs, m, host_size);
        CHECK(c != NULL, "wrap bad extent index");
        if (c) {
            CfsExt4 *fs = cfs_ext4_open(c, 0, host_size);
            CHECK(fs != NULL, "bad extent index: open (%s)", strerror(errno));
            if (fs) {
                uint8_t buf[4096];
                size_t got = 0;
                errno = 0;
                ssize_t r = cfs_ext4_read_file(fs, "/uninit.bin", buf,
                                               sizeof(buf), &got);
                CHECK(r == -1 && (errno == EIO || errno == EINVAL),
                      "bad extent index: read r=%zd errno=%d", r, errno);
                cfs_ext4_close(fs);
            }
            cfs_close(c);
            unlink(cfs);
        }
        free(m);
    }

    printf("corruption: %s\n", failures == before
           ? "all bad images rejected with EIO/EINVAL" : "FAILURES");
    alarm(0);
}

/* ── 5. the real Alpine ISO ───────────────────────────────────── */
static const char *find_alpine_iso(int argc, char **argv) {
    static const char *cand[] = {"/data/home/alpine.iso", "/tmp/alpine.iso"};
    if (argc > 1) return argv[1];
    const char *e = getenv("ALPINE_ISO");
    if (e && *e) return e;
    for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
        if (access(cand[i], R_OK) == 0) return cand[i];
    return NULL;
}

static int host_path_exists_dir(const char *p) {
    struct stat st;
    return lstat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Compare a debugfs rdump tree with the ISO entries. */
static void compare_rdump(const char *dest, const uint8_t *iso,
                          ExpEntry *exp, int n) {
    int files = 0, bad = 0;
    unsigned long long bytes = 0;
    for (int i = 0; i < n; i++) {
        ExpEntry *e = &exp[i];
        if (!strcmp(e->path, "/")) continue;
        char hp[1200];
        snprintf(hp, sizeof(hp), "%s%s", dest, e->path);
        struct stat st;
        if (lstat(hp, &st) != 0) {
            if (bad < 10) printf("FAIL: rdump missing %s\n", e->path);
            bad++;
            continue;
        }
        if (e->is_dir) {
            if (!S_ISDIR(st.st_mode)) {
                if (bad < 10) printf("FAIL: rdump %s not a directory\n", e->path);
                bad++;
            }
        } else if (e->is_symlink) {
            char buf[4096];
            ssize_t lr = readlink(hp, buf, sizeof(buf) - 1);
            if (lr >= 0) buf[lr] = 0;
            if (lr < 0 || !S_ISLNK(st.st_mode) || strcmp(buf, e->link)) {
                if (bad < 10) printf("FAIL: rdump symlink %s\n", e->path);
                bad++;
            }
        } else {
            if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size != e->size) {
                if (bad < 10) printf("FAIL: rdump %s size/type\n", e->path);
                bad++;
                continue;
            }
            FILE *f = fopen(hp, "rb");
            if (!f) { bad++; continue; }
            uint8_t *b = malloc(e->size ? (size_t)e->size : 1);
            size_t got = e->size ? fread(b, 1, (size_t)e->size, f) : 0;
            fclose(f);
            if (got != (size_t)e->size ||
                (e->size && memcmp(b, iso + e->off, (size_t)e->size))) {
                if (bad < 10) printf("FAIL: rdump content %s\n", e->path);
                bad++;
            } else {
                files++;
                bytes += e->size;
            }
            free(b);
        }
    }
    printf("rdump judge: %d files, %llu bytes, %d mismatches\n",
           files, bytes, bad);
    CHECK(bad == 0, "rdump mismatches: %d", bad);
}

static void judge_with_host_tools(const char *cfs_path, uint64_t base,
                                  uint64_t part, const uint8_t *iso,
                                  ExpEntry *exp, int n) {
    if (!cmd_exists("debugfs") || !cmd_exists("e2fsck")) {
        printf("SKIP independent judge: debugfs/e2fsck not installed\n");
        return;
    }
    const char *tool = getenv("CFS_TOOL");
    if (!tool || !*tool)
        tool = access("./cfs-tool", X_OK) == 0 ? "./cfs-tool" : "cfs-tool";
    int tool_ok = strchr(tool, '/') ? (access(tool, X_OK) == 0)
                                    : cmd_exists(tool);
    if (!tool_ok) {
        printf("SKIP independent judge: cfs-tool not found\n");
        return;
    }
    char qtool[700];
    shq(tool, qtool, sizeof(qtool));

    char raw[600], pimg[600], dest[600], log[600];
    path_in_scratch(raw, sizeof(raw), "ext4_alpine_block.img");
    path_in_scratch(pimg, sizeof(pimg), "ext4_alpine_part.img");
    /* A fixed name could still hold files from an earlier run (or another
     * user's run): debugfs rdump then fails on the first existing file and
     * the judge compares a half-written tree.  Use a fresh directory. */
    snprintf(dest, sizeof dest, "%s/ext4_rdump_XXXXXX", scratch_dir());
    if (!mkdtemp(dest)) {
        snprintf(dest, sizeof dest, "%s", scratch_path("ext4_alpine_rdump"));
        mkdir(dest, 0700);
    }
    path_in_scratch(log, sizeof(log), "ext4_alpine_judge.log");
    char qcfs[700], qraw[700], qpimg[700], qdest[700], qlog[700];
    shq(cfs_path, qcfs, sizeof(qcfs));
    shq(raw, qraw, sizeof(qraw));
    shq(pimg, qpimg, sizeof(qpimg));
    shq(dest, qdest, sizeof(qdest));
    shq(log, qlog, sizeof(qlog));

    /* cfs-tool cat exports the whole @block stream; dd takes the partition. */
    char cmd[8192];
    snprintf(cmd, sizeof(cmd), "%s cat %s @block > %s 2>%s",
             qtool, qcfs, qraw, qlog);
    CHECK(run_cmd(cmd), "cfs-tool cat @block");
    size_t rlen = 0;
    uint8_t *rb = read_host_file(raw, &rlen);
    CHECK(rb != NULL, "read exported block stream");
    if (rb) {
        CHECK(rlen >= base + part, "exported %zu bytes, need %llu",
              rlen, (unsigned long long)(base + part));
        free(rb);
    }

    snprintf(cmd, sizeof(cmd),
             "dd if=%s of=%s bs=4096 skip=%llu count=%llu 2>%s",
             qraw, qpimg, (unsigned long long)(base / 4096),
             (unsigned long long)(part / 4096), qlog);
    CHECK(run_cmd(cmd), "dd partition");
    unlink(raw);

    size_t plen = 0;
    uint8_t *pb = read_host_file(pimg, &plen);
    CHECK(pb != NULL && plen == part, "partition image size %zu != %llu",
          plen, (unsigned long long)part);
    if (pb) {
        CHECK(plen >= 2048 && rd16(pb + 1024 + 56) == 0xEF53,
              "extracted partition has ext4 magic");
        free(pb);
    }

    snprintf(cmd, sizeof(cmd), "e2fsck -fn %s > %s 2>&1", qpimg, qlog);
    int ek = run_cmd(cmd);
    CHECK(ek, "e2fsck -fn on the extracted partition");
    if (ek) printf("judge: e2fsck -fn clean\n");
    size_t llen = 0;
    uint8_t *lb = read_host_file(log, &llen);
    if (lb) {
        while (llen && (lb[llen - 1] == '\n' || lb[llen - 1] == '\r'))
            lb[--llen] = 0;
        char *last = strrchr((char *)lb, '\n');
        printf("e2fsck: %s\n", last ? last + 1 : (char *)lb);
        free(lb);
    }

    snprintf(cmd, sizeof(cmd),
             "debugfs -R \"rdump / %s\" %s > %s 2>&1",
             dest, qpimg, qlog);
    CHECK(run_cmd(cmd), "debugfs rdump");
    if (host_path_exists_dir(dest)) {
        int before = failures;
        compare_rdump(dest, iso, exp, n);
        if (failures == before)
            printf("judge: debugfs rdump matches the ISO file-for-file\n");
    } else {
        CHECK(0, "rdump destination missing");
    }

    snprintf(cmd, sizeof(cmd), "rm -rf %s %s", qdest, qpimg);
    run_cmd(cmd);
}

static void test_alpine(int argc, char **argv) {
    printf("=== Alpine ISO (real image) ===\n");
    const char *path = find_alpine_iso(argc, argv);
    if (!path) {
        printf("SKIP: no Alpine ISO (argv[1], $ALPINE_ISO, "
               "/data/home/alpine.iso or /tmp/alpine.iso)\n");
        return;
    }
    size_t isz = 0;
    uint8_t *iso = read_host_file(path, &isz);
    CHECK(iso != NULL, "read %s", path);
    if (!iso) return;
    printf("ISO: %s (%zu bytes)\n", path, isz);

    ExpEntry *exp = NULL;
    int n = load_iso_expected(iso, isz, &exp);
    CHECK(n > 0, "parse ISO tree");
    if (n <= 0) { free(iso); return; }

    char cfs[600];
    path_in_scratch(cfs, sizeof(cfs), "ext4_alpine.cfs");
    const uint64_t base = 1ull << 20;
    const uint64_t disk = 256ull << 20;
    const uint64_t part = disk - base;

    unlink(cfs);
    CFS *c = cfs_create(cfs);
    CHECK(c != NULL, "create Alpine container");
    if (!c) { free(iso); free(exp); return; }
    CHECK(cfs_block_resize(c, disk) == 0, "resize Alpine container");
    CHECK(cfs_part_label(c, CFS_PART_MBR) == 0, "Alpine MBR label");
    int pi = cfs_part_add(c, base, part, 0x83, NULL, 0);
    CHECK(pi >= 1, "Alpine partition");
    printf("installing %zu-byte ISO into a %llu-byte partition...\n",
           isz, (unsigned long long)part);
    CHECK(cfs_mkfs_ext4_install(c, base, part, iso, isz) == 0,
          "install Alpine ISO");
    printf("installed\n");

    CfsExt4 *fs = cfs_ext4_open(c, base, part);
    CHECK(fs != NULL, "open Alpine ext4: %s", strerror(errno));
    if (fs) {
        int files = 0;
        unsigned long long bytes = 0;
        verify_iso_tree(fs, iso, exp, n, &files, &bytes);
        printf("Alpine reader: %d entries, %d files, %llu bytes verified\n",
               n, files, bytes);
        cfs_ext4_close(fs);
    }
    cfs_close(c);

    judge_with_host_tools(cfs, base, part, iso, exp, n);

    unlink(cfs);
    free(exp);
    free(iso);
}

/* ── main ─────────────────────────────────────────────────────── */
/* ── 64 KiB blocks: rec_len 65536 is stored as 0xFFFF ────────── */
static uint32_t rec64(const uint8_t *p, uint32_t bs) {
    uint32_t rec = rd16(p + 4);
    if (bs == 65536u) {
        if (rec == 0xFFFFu || rec == 0) return 65536u;
        return (rec & 0xFFFCu) | ((rec & 3u) << 16);
    }
    return rec;
}

/* Independent count of the live dirents in one block (the test's own
 * expectation, decoded from the ext4 rules rather than the driver). */
static int count_dirents(const uint8_t *blk, uint32_t bs) {
    size_t pos = 0;
    int n = 0;
    while (pos + 8 <= bs) {
        uint32_t eino = rd32(blk + pos);
        uint32_t rec = rec64(blk + pos, bs);
        if (rec < 8 || (rec & 3u) || rec > bs - pos) return -1;
        uint8_t nl = blk[pos + 6];
        if (eino && nl && pos + 8 + nl <= bs) {
            const char *nm = (const char *)(blk + pos + 8);
            if (!(nl == 1 && nm[0] == '.') &&
                !(nl == 2 && nm[0] == '.' && nm[1] == '.')) n++;
        }
        pos += rec;
    }
    return pos == bs ? n : -1;
}

static uint64_t parse_phys(const char *out, const char *key) {
    const char *p = strstr(out, key);
    return p ? strtoull(p + strlen(key), NULL, 10) : 0;
}

static void test_64k_blocks(void) {
    printf("=== 64 KiB blocks: rec_len 65536 stored as 0xFFFF ===\n");
    if (!cmd_exists("mke2fs") || !cmd_exists("debugfs")) {
        printf("SKIP: mke2fs/debugfs not installed\n");
        return;
    }
    char img[600], cfs[600], script[600], log[600], out[600];
    path_in_scratch(img, sizeof(img), "ext4_64k.img");
    path_in_scratch(cfs, sizeof(cfs), "ext4_64k.cfs");
    path_in_scratch(script, sizeof(script), "ext4_64k.dbg");
    path_in_scratch(log, sizeof(log), "ext4_64k.log");
    path_in_scratch(out, sizeof(out), "ext4_64k.out");
    char qimg[700], qscript[700], qlog[700];
    shq(img, qimg, sizeof qimg);
    shq(script, qscript, sizeof qscript);
    shq(log, qlog, sizeof qlog);

    /* 64K blocks exceed this host's page size; mke2fs proceeds only with -F,
     * and some builds refuse outright — skip rather than fail. */
    char cmd[4096];
    snprintf(cmd, sizeof cmd, "mke2fs -q -F -t ext4 -b 65536 %s 128M",
             qimg);
    (void)run_cmd(cmd);
    /* mke2fs warns (and may exit nonzero) about 64K blocks on a 4K-page
     * host but still writes the image; refuse only when it did not. */
    if (access(img, R_OK) != 0) {
        printf("SKIP: mke2fs refuses 64K blocks on this host\n");
        return;
    }

    FILE *sf = fopen(script, "w");
    if (!sf) { CHECK(0, "open 64K script"); return; }
    fprintf(sf, "mkdir /d\n");
    for (int i = 0; i < 260; i++) {
        char name[260];
        memset(name, 'a' + i % 26, 250);
        name[250] = 0;
        fprintf(sf, "mkdir /d/%s%03d\n", name, i);
    }
    fclose(sf);
    snprintf(cmd, sizeof cmd, "debugfs -w -f %s %s > %s 2>&1",
             qscript, qimg, qlog);
    CHECK(run_cmd(cmd), "debugfs populate 64K");

    CHECK(debugfs_req(img, "stat /d", out), "stat /d");
    size_t olen = 0;
    uint8_t *ob = read_host_file(out, &olen);
    if (!ob) { CHECK(0, "read 64K stat"); return; }
    /* stat prints the extent list as "(0):1072, (1):1322" (or "(0-1):…"). */
    uint64_t b0 = parse_phys((char *)ob, "(0):");
    uint64_t b1 = parse_phys((char *)ob, "(1):");
    if (!b0) {
        uint64_t r = parse_phys((char *)ob, "(0-1):");
        if (r) { b0 = r; b1 = r + 1; }
    }
    free(ob);
    if (!b0 || !b1) {
        printf("SKIP: /d did not land in two separate blocks\n");
        return;
    }

    size_t ilen = 0;
    uint8_t *ib = read_host_file(img, &ilen);
    CHECK(ib != NULL, "read 64K image");
    if (!ib) return;
    struct geom g;
    if (image_geometry(ib, ilen, &g) != 0 || g.bs != 65536u ||
        (b1 + 1) * 65536u > ilen) {
        printf("SKIP: unexpected 64K geometry\n");
        free(ib);
        return;
    }
    int expect = count_dirents(ib + b0 * 65536u, 65536u);
    CHECK(expect > 0, "live dirents in the first block (%d)", expect);
    CHECK(expect < 260, "the directory really spans two blocks");

    /* A dx_node / emptied block starts with a fake dirent covering the
     * whole block: inode 0, rec_len = blocksize, stored as 0xFFFF. */
    uint8_t *sb = ib + b1 * 65536u;
    memset(sb, 0, 8);
    sb[4] = 0xFF;
    sb[5] = 0xFF;

    CFS *c = container_with_image(cfs, ib, ilen);
    CHECK(c != NULL, "wrap 64K image");
    if (c) {
        CfsExt4 *fs = cfs_ext4_open(c, 0, ilen);
        CHECK(fs != NULL, "open 64K image: %s", strerror(errno));
        if (fs) {
            CfsExt4Dirent *de = calloc(300, sizeof *de);
            int n = de ? cfs_ext4_ls(fs, "/d", de, 300) : -2;
            CHECK(n == expect, "64K ls: %d entries, expected %d (%s)",
                  n, expect, n < 0 ? strerror(errno) : "ok");
            if (n == expect && expect > 0)
                printf("64K: %d entries listed past a fake dirent\n", n);
            free(de);
            cfs_ext4_close(fs);
        }
        cfs_close(c);
        unlink(cfs);
    }
    free(ib);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    test_synthetic();
    test_host_ext4();
    test_other_layouts();
    test_64k_blocks();
    test_corruption();
    test_alpine(argc, argv);

    free(synth_img);
    free(host_img);

    printf(failures ? "=== %d FAILURES ===\n" : "=== 0 failures ===\n",
           failures);
    return failures ? 1 : 0;
}
