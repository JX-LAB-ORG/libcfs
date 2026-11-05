/* cfs_install_test.c — ISO install into ext4 partition, verified by the
 * read-only ext2 walker.  Covers: bare-disk install, partitioned install,
 * deep trees, multi-extent ISO files, empty files, directory growth,
 * directories past four extents (depth-1 tree), >4-extent files and the
 * 64-bit inode size fields. */

#define _POSIX_C_SOURCE 200809L
#include "iso_mk.h"
#include "scratch.h"
#include "ext2_read.h"
#include "../cfs.h"
#include "../cfs_ext4.h"
#include "../cfs_ext4_fs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>

static int failures = 0;
#define CHECK(cond, ...) do { if (!(cond)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

static uint8_t *mk_content(size_t len, uint32_t seed) {
    uint8_t *p = malloc(len ? len : 1);
    uint64_t s = 0x9E3779B97F4A7C15ull ^ seed;
    for (size_t i = 0; i < len; i++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; p[i] = (uint8_t)(s >> 33); }
    return p;
}

/* verification callback: compare against expected tree */
typedef struct {
    int nfiles;
    const char **paths;
    size_t *sizes;
    const uint8_t **data;
    int found;
} ExpectCtx;

static int verify_cb(const E2Entry *e, const uint8_t *data, void *ctx) {
    ExpectCtx *x = ctx;
    if (e->is_dir) return 0;
    for (int i = 0; i < x->nfiles; i++) {
        if (!strcmp(e->path, x->paths[i])) {
            CHECK(e->size == x->sizes[i],
                  "%s size %llu != %zu", e->path, (unsigned long long)e->size, x->sizes[i]);
            if (x->sizes[i]) {
                CHECK(memcmp(data, x->data[i], x->sizes[i]) == 0,
                      "%s content mismatch", e->path);
            }
            x->found++;
            return 0;
        }
    }
    printf("FAIL: unexpected entry %s\n", e->path);
    failures++;
    return 0;
}

/* Rock Ridge expectation: path + inode metadata installed from NM/PX/TF/SL. */
typedef struct {
    const char *path;
    uint8_t is_dir, is_symlink;
    uint16_t perm;        /* low 12 bits of the mode */
    uint32_t uid, gid, mtime;
    const char *link;     /* symlink target, NULL for non-symlinks */
    int found;
} RrExpect;

typedef struct { RrExpect *exp; int n; } RrCtx;

static int rr_verify_cb(const E2Entry *e, const uint8_t *data, void *ctx) {
    (void)data;
    RrCtx *x = ctx;
    for (int i = 0; i < x->n; i++) {
        RrExpect *r = &x->exp[i];
        if (strcmp(e->path, r->path)) continue;
        r->found++;
        uint16_t type = r->is_dir ? 040000 : r->is_symlink ? 0120000 : 0100000;
        CHECK((e->mode & 0170000) == type, "%s mode type %o != %o",
              e->path, e->mode & 0170000, type);
        CHECK((e->mode & 07777) == r->perm, "%s perm %04o != %04o",
              e->path, e->mode & 07777, r->perm);
        CHECK(e->uid == r->uid, "%s uid %u != %u", e->path, e->uid, r->uid);
        CHECK(e->gid == r->gid, "%s gid %u != %u", e->path, e->gid, r->gid);
        CHECK(e->mtime == r->mtime, "%s mtime %u != %u",
              e->path, e->mtime, r->mtime);
        if (r->is_symlink) {
            CHECK(e->is_symlink, "%s not marked as a symlink", e->path);
            CHECK(!strcmp(e->link, r->link), "%s link \"%s\" != \"%s\"",
                  e->path, e->link, r->link);
        } else {
            CHECK(!e->is_symlink, "%s unexpectedly a symlink", e->path);
        }
        return 0;
    }
    printf("FAIL: unexpected entry %s\n", e->path);
    failures++;
    return 0;
}

/* read partition region into memory */
static uint8_t *read_part(CFS *c, uint64_t off, uint64_t len) {
    uint8_t *buf = malloc(len ? len : 1);
    if (!buf) return NULL;
    if (cfs_block_read(c, buf, len, (off_t)off) != (ssize_t)len) { free(buf); return NULL; }
    return buf;
}

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Read an inode's 256 raw bytes from an installer image.  The layout is the
 * one the installer documents (4KiB blocks, 256B inodes, 32-byte group
 * descriptors); this is test-side parsing, not a call into the walker. */
static int raw_inode(const uint8_t *img, size_t sz, uint32_t ino,
                     uint8_t out[256]) {
    const Ext4Super *s = (const Ext4Super *)(img + 1024);
    if (s->s_magic != 0xEF53 || s->s_inode_size != 256 ||
        !s->s_inodes_per_group)
        return -1;
    uint32_t g = (ino - 1) / s->s_inodes_per_group;
    uint32_t idx = (ino - 1) % s->s_inodes_per_group;
    uint64_t gd = (uint64_t)(1 + s->s_first_data_block) * 4096 +
                  (uint64_t)g * 32;
    if (gd + 32 > sz) return -1;
    uint32_t itab = rd32le(img + gd + 8);
    uint64_t off = (uint64_t)itab * 4096 + (uint64_t)idx * 256;
    if (off + 256 > sz) return -1;
    memcpy(out, img + off, 256);
    return 0;
}

/* Count extents described by an inode's extent tree and report its depth.
 * Validates the node headers (magic, entries <= max, leaf max) so a test
 * cannot pass by agreeing with a malformed tree. */
static int inode_extent_count(const uint8_t *img, size_t sz,
                              const uint8_t raw[256], int *out_depth) {
    uint32_t root[15];
    memcpy(root, raw + 40, sizeof(root));      /* i_block is at offset 40 */
    if ((root[0] & 0xFFFFu) != 0xF30Au) return -1;
    uint16_t entries = (uint16_t)(root[0] >> 16);
    uint16_t max = (uint16_t)(root[1] & 0xFFFFu);
    uint16_t depth = (uint16_t)(root[1] >> 16);
    if (out_depth) *out_depth = depth;
    if (entries > max) return -1;
    if (depth == 0) return entries;
    if (depth != 1 || entries == 0 || entries > 4) return -1;
    int total = 0;
    for (uint16_t i = 0; i < entries; i++) {
        uint32_t lf = root[4 + 3 * i];
        if ((uint64_t)(lf + 1) * 4096 > sz) return -1;
        uint32_t leaf[1024];
        memcpy(leaf, img + (uint64_t)lf * 4096, 4096);
        if ((leaf[0] & 0xFFFFu) != 0xF30Au) return -1;
        uint16_t le = (uint16_t)(leaf[0] >> 16);
        uint16_t lm = (uint16_t)(leaf[1] & 0xFFFFu);
        if ((leaf[1] >> 16) != 0 || le > lm || lm > (4096u - 12u) / 12u)
            return -1;
        total += le;
    }
    return total;
}

static void run_case(const char *tag, CFS *c, uint64_t base, uint64_t psize,
                     const IsoMkEntry *files, int nfiles,
                     const char **paths, size_t *sizes, const uint8_t **datas) {
    size_t isz = 0;
    uint8_t *iso = iso_mk_build(files, nfiles, "FW", &isz);
    CHECK(iso != NULL, "%s: iso_mk_build failed", tag);
    if (!iso) return;

    int rc = cfs_mkfs_ext4_install(c, base, psize, iso, isz);
    CHECK(rc == 0, "%s: install rc=%d", tag, rc);

    if (rc == 0) {
        uint8_t *img = read_part(c, base, psize);
        CHECK(img != NULL, "%s: read partition", tag);
        if (img) {
            ExpectCtx x;
            memset(&x, 0, sizeof(x));
            x.nfiles = nfiles; x.paths = paths; x.sizes = sizes; x.data = datas;
            int wrc = ext2_walk(img, psize, verify_cb, &x);
            CHECK(wrc == 0, "%s: ext2_walk rc=%d", tag, wrc);
            CHECK(x.found == nfiles, "%s: found %d/%d files", tag, x.found, nfiles);
            free(img);
        }
    }
    free(iso);
}

int main(void) {
    /* case A: bare-disk install (no partition table) */
    {
        unlink(scratch_path("inst_a.cfs"));
        CFS *c = cfs_create(scratch_path("inst_a.cfs"));
        CHECK(c != NULL, "open A");
        if (!c) return 1;

        uint8_t *bl2 = mk_content(100, 1);
        uint8_t *fip = mk_content(300000, 2);       /* multi-extent ISO */
        uint8_t *empty = mk_content(0, 3);
        uint8_t *app = mk_content(5000, 4);
        uint8_t *deep = mk_content(100, 5);
        IsoMkEntry files[] = {
            {.path = "BL2.BIN", .data = bl2, .len = 100},
            {.path = "FIP.BIN", .data = fip, .len = 300000, .multiextent = 1},
            {.path = "NVRAM.IMG", .data = empty, .len = 0},
            {.path = "fw/APP.BIN", .data = app, .len = 5000},
            {.path = "a/b/c/d/e/x.bin", .data = deep, .len = 100},
        };
        const char *paths[] = {"/BL2.BIN", "/FIP.BIN", "/NVRAM.IMG", "/FW/APP.BIN", "/A/B/C/D/E/X.BIN"};
        size_t sizes[] = {100, 300000, 0, 5000, 100};
        const uint8_t *datas[] = {bl2, fip, empty, app, deep};
        run_case("A", c, 0, 32 * 1024 * 1024, files, 5, paths, sizes, datas);

        /* The formatter must advertise large_file so i_size_high is
         * meaningful for a >=4GiB regular file. */
        {
            uint8_t sb[1024];
            if (cfs_block_read(c, sb, sizeof(sb), 1024) == (ssize_t)sizeof(sb)) {
                const Ext4Super *s = (const Ext4Super *)sb;
                CHECK(s->s_feature_ro_compat & 0x0002u,
                      "A: large_file ro_compat bit (got %#x)",
                      s->s_feature_ro_compat);
            } else {
                CHECK(0, "A: read superblock");
            }
        }

        /* reopen: install must be persistent */
        cfs_close(c);
        c = cfs_open(scratch_path("inst_a.cfs"), CFS_RDWR);
        CHECK(c != NULL, "reopen A");
        if (c) {
            uint8_t *img = read_part(c, 0, 32 * 1024 * 1024);
            ExpectCtx x;
            memset(&x, 0, sizeof(x));
            x.nfiles = 5; x.paths = paths; x.sizes = sizes; x.data = datas;
            int wrc = ext2_walk(img, 32 * 1024 * 1024, verify_cb, &x);
            CHECK(wrc == 0 && x.found == 5, "A reopen verify (rc=%d found=%d)", wrc, x.found);
            free(img);
            cfs_close(c);
        }
        free(bl2); free(fip); free(empty); free(app); free(deep);
        unlink(scratch_path("inst_a.cfs"));
    }

    /* case B: partitioned install (MBR, partition 1 at 1MB) */
    {
        unlink(scratch_path("inst_b.cfs"));
        CFS *c = cfs_create(scratch_path("inst_b.cfs"));
        CHECK(c != NULL, "open B");
        if (!c) return 1;
        cfs_block_resize(c, 33 * 1024 * 1024);
        CHECK(cfs_part_label(c, CFS_PART_MBR) == 0, "B partlabel");
        int ar = cfs_part_add(c, 1 * 1024 * 1024, 32 * 1024 * 1024, 0x83, NULL, 0);
        printf("B partadd rc=%d disk=%llu\n", ar, (unsigned long long)cfs_block_size(c));
        CHECK(ar >= 1, "B partadd (rc=%d)", ar);

        uint8_t *boot = mk_content(777, 6);
        uint8_t *cfg = mk_content(12345, 7);
        IsoMkEntry files[] = {
            {.path = "BOOT.BIN", .data = boot, .len = 777},
            {.path = "cfg/setup.ini", .data = cfg, .len = 12345},
        };
        const char *paths[] = {"/BOOT.BIN", "/CFG/SETUP.INI"};
        size_t sizes[] = {777, 12345};
        const uint8_t *datas[] = {boot, cfg};
        run_case("B", c, 1024 * 1024, 32 * 1024 * 1024, files, 2, paths, sizes, datas);
        cfs_close(c);
        free(boot); free(cfg);
        unlink(scratch_path("inst_b.cfs"));
    }

    /* case C: large directory (directory growth, multi-block dirs) */
    {
        unlink(scratch_path("inst_c.cfs"));
        CFS *c = cfs_create(scratch_path("inst_c.cfs"));
        CHECK(c != NULL, "open C");
        if (!c) return 1;

        enum { NF = 320 };
        static IsoMkEntry files[NF];
        static char pbuf[NF][32];
        static const char *paths[NF];
        static size_t sizes[NF];
        static uint8_t *datas[NF];
        for (int i = 0; i < NF; i++) {
            snprintf(pbuf[i], sizeof(pbuf[i]), "fw/mod_%03d.bin", i);
            files[i].path = pbuf[i];
            datas[i] = mk_content(64, (uint32_t)(1000 + i));
            files[i].data = datas[i];
            files[i].len = sizes[i] = 64;
            files[i].multiextent = 0;
            paths[i] = pbuf[i];
            /* path in the fs is uppercase 8.3: "FW/MOD_003.BIN" */
            snprintf(pbuf[i], sizeof(pbuf[i]), "/FW/MOD_%03d.BIN", i);
        }
        run_case("C", c, 0, 32 * 1024 * 1024, files, NF, paths, sizes,
                 (const uint8_t **)datas);
        cfs_close(c);
        for (int i = 0; i < NF; i++) free(datas[i]);
        unlink(scratch_path("inst_c.cfs"));
    }

    /* case D: a disk whose block table reaches past the old sentinel.
     *
     * The write path marks a pending entry as "this is a new block" with a
     * sentinel stored in the same array as block indices, and that sentinel
     * was PEND_MAX == 128 — an ordinary block index.  A container with more
     * than 128 blocks (1GB at the 8MB block chunk) therefore misread a patch
     * of block 128 as an append and wrote one entry past the table, which
     * `cfs-tool mkfs ext4 1200M` turned into a segfault.  Nothing here is a
     * large amount of data: the container is written sparse, the blocks are
     * zero runs, and the check is that the disk is still a disk afterwards. */
    {
        unlink(scratch_path("inst_d.cfs"));
        CFS *c = cfs_create(scratch_path("inst_d.cfs"));
        CHECK(c != NULL, "open D");
        if (c) {
            int rc = cfs_mkfs_ext4(c, 1200ULL * 1024 * 1024);
            CHECK(rc == 0, "D: mkfs ext4 1200M (rc=%d)", rc);
            cfs_close(c);

            c = cfs_open(scratch_path("inst_d.cfs"), CFS_RDONLY);
            CHECK(c != NULL, "D: reopen");
            if (c) {
                uint8_t sb[64];
                ssize_t n = cfs_block_read(c, sb, sizeof sb, 1024 + 56);
                CHECK(n == (ssize_t)sizeof sb, "D: read superblock (n=%zd)", n);
                CHECK(n == (ssize_t)sizeof sb && sb[0] == 0x53 && sb[1] == 0xEF,
                      "D: ext4 magic (got %02x%02x)", sb[0], sb[1]);
                cfs_close(c);
            }
            unlink(scratch_path("inst_d.cfs"));
        }
    }

    /* case E: a file that cannot fit in one extent.
     *
     * ext4's ee_len is 15 bits, so one extent covers at most 32768 blocks
     * (128MB at 4KB).  The installer used to require a *single contiguous
     * run* for a file, and a block group is 32768 blocks with the group's
     * bitmaps and inode table at its start: any file above ~128MB failed
     * with a silent "alloc file" even though most of the disk was free.
     * Alpine's modloop (179MB) is exactly that case, which is why a real
     * ISO install failed.  130MB is the smallest payload that must take
     * more than one extent. */
    {
        unlink(scratch_path("inst_e.cfs"));
        CFS *c = cfs_create(scratch_path("inst_e.cfs"));
        CHECK(c != NULL, "open E");
        if (c) {
            size_t biglen = 130u << 20;
            uint8_t *big = malloc(biglen);
            CHECK(big != NULL, "E: buffer");
            if (big) {
                /* Compressible, so the case stays fast; the extent count
                 * follows the file's logical size, not its encoded size. */
                for (size_t i = 0; i < biglen; i++) big[i] = (uint8_t)(i * 7 + 3);
                IsoMkEntry files[] = {
                    {.path = "big.bin", .data = big, .len = biglen},
                };
                const char *paths[] = {"/BIG.BIN"};
                size_t sizes[] = {biglen};
                const uint8_t *datas[] = {big};
                run_case("E", c, 0, 256u << 20, files, 1, paths, sizes, datas);
                free(big);
            }
            cfs_close(c);
            unlink(scratch_path("inst_e.cfs"));
        }
    }

    /* case F: Rock Ridge metadata.
     *
     * The ISO carries lowercase NM names, PX modes/uids/gids, a TF mtime
     * and SL symlinks.  One name is split through a CE continuation area
     * (the inline NM has CONTINUE set and the rest lives in the CE sector),
     * and one symlink target is longer than the 60-byte fast-symlink limit,
     * so both the inline and block symlink forms are exercised. */
    {
        unlink(scratch_path("inst_f.cfs"));
        CFS *c = cfs_create(scratch_path("inst_f.cfs"));
        CHECK(c != NULL, "open F");
        if (c) {
            const char *cename =
                "a-very-long-rock-ridge-name-that-needs-a-continuation-area.bin";
            const char *longlink =
                "usr/lib/some/deep/path/that/is/longer/than/sixty/bytes/target-name.bin";
            uint8_t *mod = mk_content(4096, 42);
            uint8_t *rc = mk_content(300, 43);
            uint8_t *lng = mk_content(64, 44);
            IsoMkEntry files[] = {
                {.path = "etc", .mode = 0040700, .mtime = 1600000500u,
                 .is_dir = 1},
                {.path = "modloop-lts", .data = mod, .len = 4096,
                 .mode = 0100750, .uid = 1000, .gid = 1000,
                 .mtime = 1600000000u},
                {.path = "etc/rc.local", .data = rc, .len = 300,
                 .mode = 0100750, .mtime = 1600000100u,
                 .rr_name = "rc.local"},
                {.path = "longce.bin", .data = lng, .len = 64,
                 .mode = 0100640, .uid = 1000, .gid = 100,
                 .mtime = 1600000200u, .rr_name = cename, .ce_name = 1},
                {.path = "shortlink", .mode = 0120777, .mtime = 1600000300u,
                 .link = "modloop-lts", .rr_name = "modloop-link"},
                {.path = "longlink", .mode = 0120777, .mtime = 1600000400u,
                 .link = longlink, .rr_name = "deep-link"},
            };
            size_t isz = 0;
            uint8_t *iso = iso_mk_build(files, 6, "FW", &isz);
            CHECK(iso != NULL, "F: iso_mk_build");
            if (iso) {
                CHECK(cfs_mkfs_ext4_install(c, 0, 32u * 1024 * 1024, iso, isz) == 0,
                      "F: install");
                uint8_t *img = read_part(c, 0, 32u * 1024 * 1024);
                CHECK(img != NULL, "F: read partition");
                if (img) {
                    char cepath[600];
                    snprintf(cepath, sizeof(cepath), "/%s", cename);
                    RrExpect exp[] = {
                        {"/etc", 1, 0, 0700, 0, 0, 1600000500u, NULL, 0},
                        {"/modloop-lts", 0, 0, 0750, 1000, 1000, 1600000000u, NULL, 0},
                        {"/etc/rc.local", 0, 0, 0750, 0, 0, 1600000100u, NULL, 0},
                        {cepath, 0, 0, 0640, 1000, 100, 1600000200u, NULL, 0},
                        {"/modloop-link", 0, 1, 0777, 0, 0, 1600000300u, "modloop-lts", 0},
                        {"/deep-link", 0, 1, 0777, 0, 0, 1600000400u, longlink, 0},
                    };
                    RrCtx x = {exp, 6};
                    int wrc = ext2_walk(img, 32u * 1024 * 1024, rr_verify_cb, &x);
                    CHECK(wrc == 0, "F: ext2_walk rc=%d", wrc);
                    for (int i = 0; i < 6; i++)
                        CHECK(exp[i].found == 1, "F: %s found %d times",
                              exp[i].path, exp[i].found);
                    free(img);
                }
                free(iso);
            }
            cfs_close(c);
            free(mod); free(rc); free(lng);
            unlink(scratch_path("inst_f.cfs"));
        }
    }

    /* case G: installing the same ISO twice must produce the same bytes.
     *
     * The formatter used time() for the superblock, the root inode and the
     * filesystem UUID, and the installer used it as the fallback timestamp,
     * so two installs of one ISO differed by a handful of bytes (and, after
     * compression, by size).  A build that cannot be reproduced cannot be
     * audited, so the timestamp now comes from the ISO's volume date. */
    {
        unlink(scratch_path("inst_g1.cfs"));
        unlink(scratch_path("inst_g2.cfs"));
        size_t isz = 0;
        uint8_t *a = mk_content(5000, 11), *b = mk_content(100, 12);
        IsoMkEntry files[] = {
            {.path = "one.bin", .data = a, .len = 5000},
            {.path = "sub/two.bin", .data = b, .len = 100},
        };
        uint8_t *iso = iso_mk_build(files, 2, "FW", &isz);
        CHECK(iso != NULL, "G: load ISO");
        uint64_t psize = 32u << 20;
        uint8_t *img1 = NULL, *img2 = NULL;
        if (iso) {
            for (int pass = 0; pass < 2; pass++) {
                const char *p = pass ? scratch_path("inst_g2.cfs") : scratch_path("inst_g1.cfs");
                CFS *c = cfs_create(p);
                CHECK(c != NULL, "G: create container");
                if (!c) break;
                int rc = cfs_mkfs_ext4_install(c, 0, psize, iso, isz);
                CHECK(rc == 0, "G: install pass %d (rc=%d)", pass, rc);
                uint8_t **dst = pass ? &img2 : &img1;
                *dst = read_part(c, 0, psize);
                cfs_close(c);
            }
            if (img1 && img2) {
                CHECK(memcmp(img1, img2, psize) == 0,
                      "G: two installs of one ISO are byte-identical");
            }
            free(img1); free(img2); free(iso);
        }
        free(a); free(b);
        unlink(scratch_path("inst_g1.cfs"));
        unlink(scratch_path("inst_g2.cfs"));
    }

    /* case H: 1200 entries in one directory.
     *
     * Before the depth-1 extent tree, dir_grow() stopped at four inline
     * extents (~16KiB, ~800 short names) and the whole install failed with
     * "install: diradd file".  1200 names of 12 characters need six 4KiB
     * directory blocks, so the directory inode has to grow into a leaf.
     * Verified three ways: the test walker, cfs_ext4_fs (list + read every
     * file) and the inode's own extent tree (depth, extent count). */
    {
        enum { NF = 1200 };
        static IsoMkEntry files[NF];
        static char paths[NF][32];
        static size_t sizes[NF];
        static uint8_t *datas[NF];
        const char *p = scratch_path("inst_h.cfs");
        unlink(p);
        CFS *c = cfs_create(p);
        CHECK(c != NULL, "H: create");
        if (!c) return 1;
        for (int i = 0; i < NF; i++) {
            snprintf(paths[i], sizeof(paths[i]), "fw/mod_%04d.bin", i);
            datas[i] = mk_content(64, (uint32_t)(7000 + i));
            files[i].path = paths[i];
            files[i].data = datas[i];
            files[i].len = sizes[i] = 64;
        }
        size_t isz = 0;
        uint8_t *iso = iso_mk_build(files, NF, "FW", &isz);
        CHECK(iso != NULL, "H: iso_mk_build");
        const uint64_t psize = 48u << 20;
        int rc = iso ? cfs_mkfs_ext4_install(c, 0, psize, iso, isz) : -1;
        CHECK(rc == 0, "H: install rc=%d", rc);
        free(iso);
        uint8_t *img = rc == 0 ? read_part(c, 0, psize) : NULL;
        CHECK(img != NULL, "H: read partition");

        CfsExt4 *fs = cfs_ext4_open(c, 0, psize);
        CHECK(fs != NULL, "H: cfs_ext4_open (%s)", strerror(errno));
        if (fs) {
            CfsExt4Dirent *de = calloc(NF + 8, sizeof(*de));
            int got = de ? cfs_ext4_ls(fs, "/FW", de, NF + 8) : -1;
            CHECK(got == NF, "H: ls /FW got %d, want %d (%s)", got, NF,
                  got < 0 ? strerror(errno) : "ok");
            int matched = 0;
            /* names come from ls(): the ISO install has no Rock Ridge, so
             * they are the uppercase 8.3 ones. */
            for (int i = 0; i < got && de; i++) {
                char full[300];
                uint8_t buf[64];
                size_t n = 0;
                int idx = -1;
                if (sscanf(de[i].name, "MOD_%d.BIN", &idx) != 1 || idx < 0 || idx >= NF)
                    continue;
                snprintf(full, sizeof(full), "/FW/%s", de[i].name);
                CfsExt4Stat st;
                if (cfs_ext4_stat(fs, full, &st) == 0 && st.size == 64 &&
                    cfs_ext4_read_file(fs, full, buf, sizeof(buf), &n) == 64 &&
                    !memcmp(buf, datas[idx], 64))
                    matched++;
            }
            CHECK(matched == NF, "H: cfs_ext4_fs read %d/%d files", matched, NF);

            /* The directory must really be a depth-1 tree, and the leaves
             * must describe exactly its data blocks. */
            CfsExt4Stat dst;
            if (img && cfs_ext4_stat(fs, "/FW", &dst) == 0) {
                uint8_t raw[256];
                memset(raw, 0, sizeof(raw));
                int depth = -1;
                int ext = raw_inode(img, psize, dst.ino, raw) == 0
                              ? inode_extent_count(img, psize, raw, &depth)
                              : -1;
                CHECK(ext > 4, "H: /FW extent count %d, want >4", ext);
                CHECK(depth == 1, "H: /FW extent depth %d, want 1", depth);
                CHECK((uint64_t)ext == dst.size / 4096,
                      "H: /FW extents %d, blocks %llu", ext,
                      (unsigned long long)(dst.size / 4096));
            } else {
                CHECK(0, "H: stat /FW");
            }
            free(de);
            cfs_ext4_close(fs);
        }
        if (img) {
            ExpectCtx x;
            memset(&x, 0, sizeof(x));
            static const char *vpaths[NF];
            static char upaths[NF][32];
            for (int i = 0; i < NF; i++) {
                snprintf(upaths[i], sizeof(upaths[i]), "/FW/MOD_%04d.BIN", i);
                vpaths[i] = upaths[i];
            }
            x.nfiles = NF; x.paths = vpaths; x.sizes = sizes;
            x.data = (const uint8_t **)datas;
            int wrc = ext2_walk(img, psize, verify_cb, &x);
            CHECK(wrc == 0, "H: ext2_walk rc=%d", wrc);
            CHECK(x.found == NF, "H: walker found %d/%d", x.found, NF);
            free(img);
        }
        cfs_close(c);
        for (int i = 0; i < NF; i++) free(datas[i]);
        unlink(p);
    }

    /* case J: the inode encoder's 64-bit size fields and depth-1 root.
     *
     * ISO9660 file sizes are 32-bit, so no ISO the installer accepts can
     * describe a >=4GiB file.  Assert the on-disk encoding directly (no
     * allocation beyond the inode): i_size_high, i_blocks including the
     * extent leaf, and the root index words. */
    {
        Ext4Inode in;
        uint32_t rblk[5] = {100, 200, 300, 400, 500};
        uint32_t rlen[5] = {32768, 32768, 32768, 32768, 1};
        uint32_t leaves[1] = {777};
        uint32_t nblk = 4 * 32768u + 1u;
        uint64_t size = 0x100001234ull;        /* >4GiB */
        cfs_ext4_install_encode_inode(&in, 0100644, 1000, 1000, size, nblk,
                                      rblk, rlen, 5, leaves, 1, 1, 0);
        CHECK(in.i_size_lo == 0x00001234u,
              "J: i_size_lo %#x", in.i_size_lo);
        CHECK(in.i_size_high == 1, "J: i_size_high %#x", in.i_size_high);
        CHECK(in.i_blocks_lo == (uint32_t)((nblk + 1) * 8),
              "J: i_blocks_lo %u, want %u", in.i_blocks_lo, (nblk + 1) * 8);
        CHECK(in.i_blocks_high == 0, "J: i_blocks_high %#x", in.i_blocks_high);
        CHECK(in.i_flags & 0x00080000u, "J: extents flag");
        CHECK((in.i_block[0] & 0xFFFFu) == 0xF30Au, "J: extent magic");
        CHECK((in.i_block[0] >> 16) == 1, "J: root entries %u",
              in.i_block[0] >> 16);
        CHECK((in.i_block[1] & 0xFFFFu) == 4, "J: root max %u",
              in.i_block[1] & 0xFFFFu);
        CHECK((in.i_block[1] >> 16) == 1, "J: root depth %u",
              in.i_block[1] >> 16);
        CHECK(in.i_block[3] == 0 && in.i_block[4] == 777 &&
              in.i_block[5] == 0, "J: first index words %u/%u/%u",
              in.i_block[3], in.i_block[4], in.i_block[5]);

        /* Inline form: four runs stay depth 0; a full 32768-block run must
         * encode as ee_len 32768 (not the uninitialised flag). */
        cfs_ext4_install_encode_inode(&in, 0100644, 0, 0, 4 * 32768ull * 4096,
                                      nblk, rblk, rlen, 4, NULL, 0, 1, 0);
        CHECK((in.i_block[0] >> 16) == 4 && (in.i_block[1] >> 16) == 0,
              "J: inline header entries=%u depth=%u",
              in.i_block[0] >> 16, in.i_block[1] >> 16);
        CHECK(in.i_block[4] == 32768, "J: ee_len %u", in.i_block[4]);
        CHECK(in.i_block[3] == 0 && in.i_block[6] == 32768 &&
              in.i_block[9] == 65536 && in.i_block[12] == 98304,
              "J: logical blocks %u/%u/%u/%u", in.i_block[3], in.i_block[6],
              in.i_block[9], in.i_block[12]);
        CHECK(in.i_blocks_lo == nblk * 8, "J: inline i_blocks %u",
              in.i_blocks_lo);
        CHECK(in.i_size_high == 0, "J: 512MiB i_size_high %u",
              in.i_size_high);

        /* Empty file: a valid zero-entry depth-0 header. */
        cfs_ext4_install_encode_inode(&in, 0100644, 0, 0, 0, 0, NULL, NULL,
                                      0, NULL, 0, 1, 0);
        CHECK((in.i_block[0] & 0xFFFFu) == 0xF30Au &&
              (in.i_block[0] >> 16) == 0 && (in.i_block[1] >> 16) == 0,
              "J: empty inode header");
    }

    /* case I: a 600MiB file.  Four inline extents (4 x 32768 blocks)
     * capped a file at ~512MiB; this one crosses more than four block-group
     * metadata gaps and therefore needs five or more runs, i.e. a depth-1
     * leaf.  Gated because it needs ~1.2GiB of transient buffers (ISO +
     * payload); run with CFS_TEST_BIG=1. */
    if (getenv("CFS_TEST_BIG")) {
        const char *p = scratch_path("inst_i.cfs");
        unlink(p);
        CFS *c = cfs_create(p);
        CHECK(c != NULL, "I: create");
        if (c) {
            const size_t biglen = 600u << 20;
            uint8_t *big = malloc(biglen);
            CHECK(big != NULL, "I: payload buffer");
            if (big) {
                for (size_t i = 0; i < biglen; i++) big[i] = (uint8_t)(i * 7 + 3);
                IsoMkEntry files[1];
                memset(files, 0, sizeof(files));
                files[0].path = "big.bin";
                files[0].data = big;
                files[0].len = biglen;
                size_t isz = 0;
                uint8_t *iso = iso_mk_build(files, 1, "FW", &isz);
                CHECK(iso != NULL, "I: iso_mk_build");
                free(big);                 /* the ISO owns the bytes now */
                const uint64_t psize = 768u << 20;
                int rc = iso ? cfs_mkfs_ext4_install(c, 0, psize, iso, isz) : -1;
                CHECK(rc == 0, "I: install rc=%d", rc);
                free(iso);
                uint8_t *img = rc == 0 ? read_part(c, 0, psize) : NULL;
                CHECK(img != NULL, "I: read partition");
                CfsExt4 *fs = rc == 0 ? cfs_ext4_open(c, 0, psize) : NULL;
                CHECK(fs != NULL, "I: cfs_ext4_open");
                if (fs) {
                    CfsExt4Stat st;
                    CHECK(cfs_ext4_stat(fs, "/BIG.BIN", &st) == 0 &&
                          st.size == biglen, "I: stat size %llu",
                          (unsigned long long)st.size);
                    if (img) {
                        uint8_t raw[256];
                        int depth = -1;
                        int ext = raw_inode(img, psize, st.ino, raw) == 0
                                      ? inode_extent_count(img, psize, raw, &depth)
                                      : -1;
                        CHECK(ext > 4, "I: extent count %d, want >4", ext);
                        CHECK(depth == 1, "I: extent depth %d, want 1", depth);
                    }
                    uint8_t *chunk = malloc(1u << 20);
                    size_t bad = 0;
                    CHECK(chunk != NULL, "I: chunk");
                    for (size_t off = 0; chunk && off < biglen; off += 1u << 20) {
                        size_t n = biglen - off < (1u << 20) ? biglen - off : (1u << 20);
                        if (cfs_ext4_read_range(fs, "/BIG.BIN", off, chunk, n) != (ssize_t)n) {
                            bad = n; break;
                        }
                        for (size_t k = 0; k < n; k++)
                            if (chunk[k] != (uint8_t)((off + k) * 7 + 3)) { bad++; break; }
                        if (bad) break;
                    }
                    CHECK(bad == 0, "I: content mismatch near a chunk");
                    free(chunk);
                    cfs_ext4_close(fs);
                }
                free(img);
            }
            cfs_close(c);
            unlink(p);
        }
    } else {
        printf("SKIP case I (600MiB file): set CFS_TEST_BIG=1 to run\n");
    }

    /* case K: a failed install must name the resource that ran out.
     *
     * An inode-space failure and a block-space failure used to share one
     * message, which sent people looking at the wrong resource.  Capture
     * stderr around two deliberate failures and check the wording. */
    {
        /* (a) 2100 empty files into a 2048-inode filesystem: inodes run
         * out while blocks are still plentiful. */
        enum { NF = 2100 };
        IsoMkEntry *files = calloc(NF, sizeof(*files));
        char (*paths)[32] = calloc(NF, 32);
        CHECK(files && paths, "K: entry arrays");
        if (files && paths) {
            for (int i = 0; i < NF; i++) {
                snprintf(paths[i], sizeof(paths[i]), "fw/f%04d", i);
                files[i].path = paths[i];
                files[i].len = 0;            /* no data blocks at all */
            }
            size_t isz = 0;
            uint8_t *iso = iso_mk_build(files, NF, "FW", &isz);
            CHECK(iso != NULL, "K: inode ISO");
            unlink(scratch_path("inst_k1.cfs"));
            CFS *c = cfs_create(scratch_path("inst_k1.cfs"));
            CHECK(c != NULL, "K: create inode container");
            if (iso && c) {
                const char *ep = scratch_path("inst_k1.err");
                fflush(stderr);
                int saved = dup(STDERR_FILENO);
                int fd = saved >= 0
                             ? open(ep, O_WRONLY | O_CREAT | O_TRUNC, 0600)
                             : -1;
                if (fd >= 0) { dup2(fd, STDERR_FILENO); close(fd); }
                int rc = cfs_mkfs_ext4_install(c, 0, 32u << 20, iso, isz);
                fflush(stderr);
                if (saved >= 0) { dup2(saved, STDERR_FILENO); close(saved); }
                char msg[4096];
                size_t got = 0;
                FILE *ef = fopen(ep, "r");
                if (ef) { got = fread(msg, 1, sizeof(msg) - 1, ef); fclose(ef); }
                msg[got] = 0;
                CHECK(rc != 0, "K: inode-exhaustion install succeeded");
                CHECK(strstr(msg, "no free inodes") != NULL,
                      "K: inode failure did not name inodes: %s", msg);
                unlink(ep);
            }
            if (c) cfs_close(c);
            free(iso);
            unlink(scratch_path("inst_k1.cfs"));
        }
        free(files); free(paths);

        /* (b) a 5MiB file into a 4MiB filesystem: blocks run out. */
        size_t biglen = 5u << 20;
        uint8_t *big = malloc(biglen);
        CHECK(big != NULL, "K: block payload");
        if (big) {
            for (size_t i = 0; i < biglen; i++) big[i] = (uint8_t)(i * 7 + 3);
            IsoMkEntry bfiles[] = {
                {.path = "big.bin", .data = big, .len = biglen},
            };
            size_t isz = 0;
            uint8_t *iso = iso_mk_build(bfiles, 1, "FW", &isz);
            CHECK(iso != NULL, "K: block ISO");
            unlink(scratch_path("inst_k2.cfs"));
            CFS *c = cfs_create(scratch_path("inst_k2.cfs"));
            CHECK(c != NULL, "K: create block container");
            if (iso && c) {
                const char *ep = scratch_path("inst_k2.err");
                fflush(stderr);
                int saved = dup(STDERR_FILENO);
                int fd = saved >= 0
                             ? open(ep, O_WRONLY | O_CREAT | O_TRUNC, 0600)
                             : -1;
                if (fd >= 0) { dup2(fd, STDERR_FILENO); close(fd); }
                int rc = cfs_mkfs_ext4_install(c, 0, 4u << 20, iso, isz);
                fflush(stderr);
                if (saved >= 0) { dup2(saved, STDERR_FILENO); close(saved); }
                char msg[4096];
                size_t got = 0;
                FILE *ef = fopen(ep, "r");
                if (ef) { got = fread(msg, 1, sizeof(msg) - 1, ef); fclose(ef); }
                msg[got] = 0;
                CHECK(rc != 0, "K: block-exhaustion install succeeded");
                CHECK(strstr(msg, "no free blocks") != NULL,
                      "K: block failure did not name blocks: %s", msg);
                unlink(ep);
            }
            if (c) cfs_close(c);
            free(iso);
            unlink(scratch_path("inst_k2.cfs"));
        }
        free(big);
    }

    /* case L: directory growth into an adjacent block extends the last
     * extent instead of adding one.  Empty files allocate no data block, so
     * consecutive growths see the allocator cursor right after the previous
     * directory block; all of /FW's blocks must end up in one extent. */
    {
        enum { NF = 500 };
        IsoMkEntry files[NF];
        char paths[NF][32];
        memset(files, 0, sizeof(files));
        for (int i = 0; i < NF; i++) {
            snprintf(paths[i], sizeof(paths[i]), "fw/f%04d", i);
            files[i].path = paths[i];
        }
        size_t isz = 0;
        uint8_t *iso = iso_mk_build(files, NF, "FW", &isz);
        CHECK(iso != NULL, "L: iso_mk_build");
        const uint64_t psize = 32u << 20;
        unlink(scratch_path("inst_l.cfs"));
        CFS *c = cfs_create(scratch_path("inst_l.cfs"));
        CHECK(c != NULL, "L: create");
        if (iso && c) {
            CHECK(cfs_mkfs_ext4_install(c, 0, psize, iso, isz) == 0,
                  "L: install");
            uint8_t *img = read_part(c, 0, psize);
            CHECK(img != NULL, "L: read partition");
            CfsExt4 *fs = cfs_ext4_open(c, 0, psize);
            CHECK(fs != NULL, "L: cfs_ext4_open");
            if (fs && img) {
                CfsExt4Stat st;
                memset(&st, 0, sizeof(st));
                uint8_t raw[256];
                memset(raw, 0, sizeof(raw));
                int depth = -1;
                int ext = cfs_ext4_stat(fs, "/FW", &st) == 0 &&
                                  raw_inode(img, psize, st.ino, raw) == 0
                              ? inode_extent_count(img, psize, raw, &depth)
                              : -1;
                CHECK(ext == 1, "L: /FW extent count %d, want 1 "
                      "(adjacent growth must extend the run)", ext);
                CHECK(depth == 0, "L: /FW extent depth %d, want 0", depth);
                /* One extent, but its ee_len must span every block. */
                uint32_t words[15];
                memcpy(words, raw + 40, sizeof(words));
                uint32_t run = words[4] & 0xFFFFu;
                CHECK(ext == 1 && (uint64_t)run == st.size / 4096,
                      "L: /FW one extent of %u blocks, want %llu", run,
                      (unsigned long long)(st.size / 4096));
                CfsExt4Dirent *de = calloc(NF + 8, sizeof(*de));
                int got = de ? cfs_ext4_ls(fs, "/FW", de, NF + 8) : -1;
                CHECK(got == NF, "L: ls /FW got %d, want %d", got, NF);
                free(de);
            }
            if (fs) cfs_ext4_close(fs);
            if (img) {
                ExpectCtx x;
                memset(&x, 0, sizeof(x));
                static const char *vpaths[NF];
                static char upaths[NF][32];
                for (int i = 0; i < NF; i++) {
                    snprintf(upaths[i], sizeof(upaths[i]), "/FW/F%04d", i);
                    vpaths[i] = upaths[i];
                }
                static size_t zsizes[NF];
                static const uint8_t *zdatas[NF];
                x.nfiles = NF; x.paths = vpaths; x.sizes = zsizes;
                x.data = zdatas;
                int wrc = ext2_walk(img, psize, verify_cb, &x);
                CHECK(wrc == 0, "L: ext2_walk rc=%d", wrc);
                CHECK(x.found == NF, "L: walker found %d/%d", x.found, NF);
                free(img);
            }
        }
        if (c) cfs_close(c);
        free(iso);
        unlink(scratch_path("inst_l.cfs"));
    }

    printf(failures ? "=== %d FAILURES ===\n" : "=== 0 failures ===\n", failures);
    return failures ? 1 : 0;
}
