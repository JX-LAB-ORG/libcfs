/* cfs_install_test.c — ISO install into ext4 partition, verified by the
 * read-only ext2 walker.  Covers: bare-disk install, partitioned install,
 * deep trees, multi-extent ISO files, empty files, directory growth. */

#define _POSIX_C_SOURCE 200809L
#include "iso_mk.h"
#include "scratch.h"
#include "ext2_read.h"
#include "../cfs.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
            {"BL2.BIN", bl2, 100, 0},
            {"FIP.BIN", fip, 300000, 1},
            {"NVRAM.IMG", empty, 0, 0},
            {"fw/APP.BIN", app, 5000, 0},
            {"a/b/c/d/e/x.bin", deep, 100, 0},
        };
        const char *paths[] = {"/BL2.BIN", "/FIP.BIN", "/NVRAM.IMG", "/FW/APP.BIN", "/A/B/C/D/E/X.BIN"};
        size_t sizes[] = {100, 300000, 0, 5000, 100};
        const uint8_t *datas[] = {bl2, fip, empty, app, deep};
        run_case("A", c, 0, 32 * 1024 * 1024, files, 5, paths, sizes, datas);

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
            {"BOOT.BIN", boot, 777, 0},
            {"cfg/setup.ini", cfg, 12345, 0},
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
        static const uint8_t *datas[NF];
        for (int i = 0; i < NF; i++) {
            snprintf(pbuf[i], sizeof(pbuf[i]), "fw/mod_%03d.bin", i);
            files[i].path = pbuf[i];
            datas[i] = mk_content(64, (uint32_t)(1000 + i));
            files[i].data = (uint8_t *)datas[i];
            files[i].len = sizes[i] = 64;
            files[i].multiextent = 0;
            paths[i] = pbuf[i];
            /* path in the fs is uppercase 8.3: "FW/MOD_003.BIN" */
            snprintf(pbuf[i], sizeof(pbuf[i]), "/FW/MOD_%03d.BIN", i);
        }
        run_case("C", c, 0, 32 * 1024 * 1024, files, NF, paths, sizes, datas);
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
                IsoMkEntry files[] = {{"big.bin", big, biglen, 0}};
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
                /* path, data, len, multi, mode, uid, gid, mtime, link,
                 * rr_name, ce_name, is_dir */
                {"etc", NULL, 0, 0, 0040700, 0, 0, 1600000500u, NULL, NULL, 0, 1},
                {"modloop-lts", mod, 4096, 0, 0100750, 1000, 1000, 1600000000u, NULL, NULL, 0},
                {"etc/rc.local", rc, 300, 0, 0100750, 0, 0, 1600000100u, NULL, "rc.local", 0},
                {"longce.bin", lng, 64, 0, 0100640, 1000, 100, 1600000200u, NULL, cename, 1},
                {"shortlink", NULL, 0, 0, 0120777, 0, 0, 1600000300u, "modloop-lts", "modloop-link", 0},
                {"longlink", NULL, 0, 0, 0120777, 0, 0, 1600000400u, longlink, "deep-link", 0},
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
            {"one.bin", a, 5000, 0},
            {"sub/two.bin", b, 100, 0},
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

    printf(failures ? "=== %d FAILURES ===\n" : "=== 0 failures ===\n", failures);
    return failures ? 1 : 0;
}
