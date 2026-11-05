/* cfs_iso_rr_test.c — regressions for the Rock Ridge parser guard rails.
 *
 * Each case builds a small (possibly hostile) ISO9660 image, drives
 * iso9660_open() and/or a full install, and checks both what the parser
 * reports and what the ext2 walker finds in the installed partition:
 *
 *   f1  directory recursion: a cycle and a 3000-deep chain must not crash;
 *       ordinary deep trees still walk fully
 *   f2  CE continuation fan-out is bounded by a per-image budget
 *   f3  base ISO identifiers with '/', "." or ".." (and empty) are skipped
 *   f4  two records with one name install once
 *   f5  SL with no components / PX symlink without SL installs no inode
 *   f6  symlink targets up to one ext4 block are kept; longer ones are
 *       skipped instead of truncated
 *   f7  Rock Ridge is ignored unless the image carried an SP entry
 *   f8  multi-extent edges: uncontinued final segment, malformed segment,
 *       continuation metadata not overriding the first record
 */

#define _POSIX_C_SOURCE 200809L
#include "iso_mk.h"
#include "scratch.h"
#include "ext2_read.h"
#include "../cfs.h"
#include "../cfs_iso9660.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <time.h>

#define SECT     2048u
#define PART_SZ  (32u * 1024u * 1024u)

static int failures = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } \
} while (0)

/* ── ISO image surgery helpers ─────────────────────────────── */
static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_both32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)v;
}

static void root_dir(const uint8_t *img, uint32_t *ext, uint32_t *sz) {
    const uint8_t *p = img + 16 * SECT;
    *ext = rd32le(p + 158);
    *sz  = rd32le(p + 166);
}

/* Find a directory record by its exact ISO identifier ("NAME.EXT;N").
 * Returns the record length and sets *off_out to its image offset. */
static int find_rec(const uint8_t *img, size_t sz, uint32_t ext, uint32_t dsz,
                    const char *id, size_t *off_out) {
    uint64_t doff = (uint64_t)ext * SECT;
    if (doff >= sz || dsz > sz - doff) return -1;
    uint32_t pos = 0;
    while (pos < dsz) {
        const uint8_t *rec = img + doff + pos;
        uint8_t len = rec[0];
        if (!len) { pos = (pos / SECT + 1) * SECT; continue; }
        if (len < 33 || pos + len > dsz) return -1;
        uint8_t nl = rec[32];
        if (nl == (uint8_t)strlen(id) && !memcmp(rec + 33, id, nl)) {
            *off_out = (size_t)(doff + pos);
            return len;
        }
        pos += len;
    }
    return -1;
}

/* Extend the image by nsec zeroed sectors, leaving one gap sector after the
 * old end.  Returns the new buffer; *first_sec is the first added sector. */
static uint8_t *grow_img(uint8_t *img, size_t *sz, int nsec, uint64_t *first_sec) {
    size_t old = *sz;
    uint64_t sectors = old / SECT;
    *first_sec = sectors + 1;
    size_t nsz = (size_t)(sectors + 1 + (uint64_t)nsec) * SECT;
    uint8_t *n = calloc(1, nsz);
    if (!n) { perror("calloc"); exit(2); }
    memcpy(n, img, old);
    free(img);
    *sz = nsz;
    return n;
}

static uint8_t *build(const IsoMkEntry *e, int n, size_t *isz) {
    uint8_t *img = iso_mk_build(e, n, "T", isz);
    if (!img) { fprintf(stderr, "iso_mk_build failed\n"); exit(2); }
    return img;
}

/* ── install + walk ────────────────────────────────────────── */
typedef struct {
    char     path[512];
    uint64_t size;
    uint8_t  is_dir, is_symlink;
    char     link[4096];
} WEnt;

static WEnt wents[128];
static int  nw;

static int collect_cb(const E2Entry *e, const uint8_t *data, void *ctx) {
    (void)data; (void)ctx;
    if (nw < (int)(sizeof wents / sizeof wents[0])) {
        WEnt *w = &wents[nw++];
        snprintf(w->path, sizeof(w->path), "%s", e->path);
        w->size = e->size;
        w->is_dir = e->is_dir;
        w->is_symlink = e->is_symlink;
        snprintf(w->link, sizeof(w->link), "%s", e->link);
    }
    return 0;
}

/* Install into a fresh 32MB partition and walk it back.  Returns the install
 * rc; *walk_rc is the walker's rc (-1 when the install failed). */
static int install_walk(const uint8_t *iso, size_t isz, int *walk_rc) {
    char cpath[128];
    snprintf(cpath, sizeof(cpath), scratch_path("cfs_iso_rr_%d.cfs"), (int)getpid());
    unlink(cpath);
    CFS *c = cfs_create(cpath);
    if (!c) { *walk_rc = -1; return -1; }
    int rc = cfs_mkfs_ext4_install(c, 0, PART_SZ, iso, isz);
    nw = 0;
    *walk_rc = -1;
    if (rc == 0) {
        uint8_t *img = malloc(PART_SZ);
        if (img && cfs_block_read(c, img, PART_SZ, 0) == (ssize_t)PART_SZ)
            *walk_rc = ext2_walk(img, PART_SZ, collect_cb, NULL);
        free(img);
    }
    cfs_close(c);
    unlink(cpath);
    return rc;
}

static WEnt *walk_get(const char *path) {
    for (int i = 0; i < nw; i++)
        if (!strcmp(wents[i].path, path)) return &wents[i];
    return NULL;
}

static int walk_has_duplicate(void) {
    for (int i = 0; i < nw; i++)
        for (int j = i + 1; j < nw; j++)
            if (!strcmp(wents[i].path, wents[j].path)) return 1;
    return 0;
}

static double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ── f1: directory recursion bounds ────────────────────────── */

/* The only file record is turned into a directory pointing back at the
 * root extent. */
static void case_dir_cycle(void) {
    uint8_t d[32]; memset(d, 'Z', sizeof d);
    IsoMkEntry e[] = {{.path = "A.BIN", .data = d, .len = sizeof d}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "A.BIN;1", &off);
    CHECK(len > 0, "f1 cycle: record not found");
    uint8_t *rec = img + off;
    rec[25] |= 0x02;                      /* directory */
    put_both32(rec + 2, rext);            /* its parent's extent */
    put_both32(rec + 10, rsz);

    double t0 = now_s();
    IsoFs *fs = iso9660_open(img, isz);
    double dt = now_s() - t0;
    CHECK(fs != NULL, "f1 cycle: open returned NULL");
    CHECK(dt < 5.0, "f1 cycle: open took %.3fs", dt);
    if (fs) {
        CHECK(iso9660_nfiles(fs) <= 1, "f1 cycle: unexpected %d entries",
              iso9660_nfiles(fs));
        iso9660_close(fs);
    }
    free(img);
}

/* A non-cyclic chain: each directory has one child directory. */
static void case_dir_chain(int n) {
    uint8_t d[8]; memset(d, 'C', 8);
    IsoMkEntry e[] = {{.path = "A.BIN", .data = d, .len = sizeof d}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "A.BIN;1", &off);
    CHECK(len > 0, "f1 chain: record not found");
    uint64_t first; img = grow_img(img, &isz, n, &first);
    for (int k = 0; k < n; k++) {
        uint64_t self = first + k, next = (k + 1 < n) ? first + k + 1 : 0;
        uint8_t *b = img + self * SECT;
        b[0] = 34; put_both32(b + 2, (uint32_t)self); put_both32(b + 10, SECT);
        b[32] = 1; b[33] = 0x00;
        uint8_t *q = b + 34; q[0] = 34;
        put_both32(q + 2, (uint32_t)(k ? self - 1 : self));
        put_both32(q + 10, SECT); q[32] = 1; q[33] = 0x01;
        uint8_t *r = b + 68; r[0] = 36;
        put_both32(r + 2, (uint32_t)next);
        put_both32(r + 10, SECT); r[25] = 0x02; r[32] = 3;
        memcpy(r + 33, "A;1", 3);
    }
    uint8_t *rec = img + off;
    rec[25] = 0x02;
    put_both32(rec + 2, (uint32_t)first); put_both32(rec + 10, SECT);

    double t0 = now_s();
    IsoFs *fs = iso9660_open(img, isz);
    double dt = now_s() - t0;
    CHECK(fs != NULL, "f1 chain %d: open returned NULL", n);
    CHECK(dt < 5.0, "f1 chain %d: open took %.3fs", n, dt);
    if (fs) {
        CHECK(iso9660_nfiles(fs) > 0 && iso9660_nfiles(fs) <= 200,
              "f1 chain %d: %d entries (expected a bounded walk)",
              n, iso9660_nfiles(fs));
        iso9660_close(fs);
    }
    free(img);
}

/* An ordinary deep tree must still be walked in full. */
static void case_dir_ordinary(void) {
    char path[256] = "";
    for (int i = 0; i < 20; i++) {
        char one[16];
        snprintf(one, sizeof one, "d%d/", i);
        strncat(path, one, sizeof(path) - strlen(path) - 1);
    }
    strncat(path, "f.bin", sizeof(path) - strlen(path) - 1);
    uint8_t d[4] = {1, 2, 3, 4};
    IsoMkEntry e[] = {{.path = path, .data = d, .len = sizeof d}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f1 ordinary: open returned NULL");
    /* 20 directories + the file */
    CHECK(fs && iso9660_nfiles(fs) == 21, "f1 ordinary: %d entries, want 21",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) iso9660_close(fs);
    free(img);
}

/* ── f2: CE fan-out budget ─────────────────────────────────── */
static void case_ce_fanout(void) {
    uint8_t data[64]; memset(data, 'A', sizeof data);
    IsoMkEntry e[] = {{"BOOT.BIN", data, sizeof data, 0, 0100644, 0, 0,
                       1700000000u, NULL, NULL, 0, 0}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);

    /* CE area: 32 mutually re-entrant CE entries, ~73 fit in a sector, so
     * depth alone would leave a ~32^8 fan-out. */
    uint64_t ce_sec; img = grow_img(img, &isz, 1, &ce_sec);
    uint8_t *ca = img + ce_sec * SECT;
    for (int i = 0; i < 32; i++) {
        uint8_t *q = ca + i * 28;
        q[0] = 'C'; q[1] = 'E'; q[2] = 28; q[3] = 1;
        put_both32(q + 4, (uint32_t)ce_sec);
        put_both32(q + 12, 0);
        put_both32(q + 20, SECT);
    }
    /* root "." SUA -> SP + CE */
    uint8_t *r = img + (size_t)rext * SECT + 34;
    memset(r, 0, 35);
    r[0] = 'S'; r[1] = 'P'; r[2] = 7; r[3] = 1; r[4] = 0xBE; r[5] = 0xEF;
    r[6] = 0;
    uint8_t *c = r + 7;
    c[0] = 'C'; c[1] = 'E'; c[2] = 28; c[3] = 1;
    put_both32(c + 4, (uint32_t)ce_sec);
    put_both32(c + 12, 0);
    put_both32(c + 20, SECT);

    double t0 = now_s();
    IsoFs *fs = iso9660_open(img, isz);
    double dt = now_s() - t0;
    CHECK(fs != NULL, "f2: open returned NULL");
    CHECK(dt < 2.0, "f2: fan-out open took %.3fs", dt);
    CHECK(fs && iso9660_nfiles(fs) == 1, "f2: %d entries",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) {
        IsoEntry x;
        if (!iso9660_get(fs, 0, &x))
            CHECK(!strcmp(x.path, "/BOOT.BIN"),
                  "f2: budget exhausted should fall back to base name, got %s",
                  x.path);
        iso9660_close(fs);
    }
    free(img);
}

/* ── f3: base ISO identifiers ──────────────────────────────── */
static void case_bad_base_id(const char *id) {
    uint8_t d1[16], d2[16];
    memset(d1, '1', sizeof d1); memset(d2, '2', sizeof d2);
    IsoMkEntry e[] = {
        {.path = "a/x", .data = d1, .len = sizeof d1},
        {.path = "y.bin", .data = d2, .len = sizeof d2},
    };
    size_t isz; uint8_t *img = build(e, 2, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "Y.BIN;1", &off);
    CHECK(len > 0, "f3 \"%s\": record not found", id);
    if (len <= 0) { free(img); return; }
    uint8_t *rec = img + off;
    rec[32] = (uint8_t)strlen(id);
    memcpy(rec + 33, id, strlen(id));

    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f3 \"%s\": open returned NULL", id);
    CHECK(fs && iso9660_nfiles(fs) == 2, "f3 \"%s\": %d entries, want 2",
          id, fs ? iso9660_nfiles(fs) : -1);
    if (fs) iso9660_close(fs);

    int wrc;
    int rc = install_walk(img, isz, &wrc);
    CHECK(rc == 0, "f3 \"%s\": install rc=%d", id, rc);
    CHECK(wrc == 0, "f3 \"%s\": walk rc=%d", id, wrc);
    CHECK(nw == 2, "f3 \"%s\": walked %d entries, want 2", id, nw);
    CHECK(!walk_has_duplicate(), "f3 \"%s\": duplicate names in the tree", id);
    CHECK(walk_get("/A") != NULL, "f3 \"%s\": /A missing", id);
    CHECK(walk_get("/A/X") != NULL, "f3 \"%s\": /A/X missing", id);
    free(img);
}

/* ── f4: duplicate names ───────────────────────────────────── */
static void case_duplicate(void) {
    uint8_t a[8], b[8];
    memset(a, 'a', sizeof a); memset(b, 'b', sizeof b);
    IsoMkEntry e[] = {
        {"a.bin", a, sizeof a, 0, 0100644, 0, 0, 1700000000u, NULL, "same", 0, 0},
        {"b.bin", b, sizeof b, 0, 0100644, 0, 0, 1700000000u, NULL, "same", 0, 0},
    };
    size_t isz; uint8_t *img = build(e, 2, &isz);
    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f4: open returned NULL");
    CHECK(fs && iso9660_nfiles(fs) == 1, "f4: %d entries, want 1",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) iso9660_close(fs);

    int wrc;
    int rc = install_walk(img, isz, &wrc);
    CHECK(rc == 0 && wrc == 0, "f4: install rc=%d walk rc=%d", rc, wrc);
    CHECK(nw == 1, "f4: walked %d entries, want 1", nw);
    CHECK(!walk_has_duplicate(), "f4: duplicate names in the tree");
    CHECK(walk_get("/same") != NULL, "f4: /same missing");
    free(img);
}

/* ── f5: empty symlink targets ─────────────────────────────── */
static void case_empty_link(void) {
    uint8_t d[8]; memset(d, 'e', sizeof d);
    IsoMkEntry e[] = {
        /* PX type says symlink, but the record has no SL */
        {"ghost", NULL, 0, 0, 0120777, 0, 0, 1700000000u, NULL, NULL, 0, 0},
        {"real",  d, sizeof d, 0, 0100644, 0, 0, 1700000000u, NULL, NULL, 0, 0},
    };
    size_t isz; uint8_t *img = build(e, 2, &isz);
    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f5: open returned NULL");
    CHECK(fs && iso9660_nfiles(fs) == 1, "f5: %d entries, want 1",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) {
        IsoEntry x;
        if (!iso9660_get(fs, 0, &x))
            CHECK(!strcmp(x.path, "/real") && !x.is_symlink,
                  "f5: unexpected entry %s", x.path);
        iso9660_close(fs);
    }
    int wrc;
    int rc = install_walk(img, isz, &wrc);
    CHECK(rc == 0 && wrc == 0, "f5: install rc=%d walk rc=%d", rc, wrc);
    CHECK(nw == 1 && walk_get("/real") != NULL, "f5: %d entries", nw);
    for (int i = 0; i < nw; i++)
        CHECK(!wents[i].is_symlink, "f5: %s is a symlink", wents[i].path);
    free(img);
}

/* An SL entry whose component length overruns the entry: no component is
 * parsed, so the target is empty. */
static void case_bad_sl(void) {
    uint8_t d[8]; memset(d, 's', sizeof d);
    IsoMkEntry e[] = {{"lnk", NULL, 0, 0, 0120777, 0, 0, 1700000000u,
                       "abc", NULL, 0, 0}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "LNK;1", &off);
    CHECK(len > 0, "f5 badsl: record not found");
    uint8_t *rec = img + off;
    size_t base = 33 + rec[32] + ((rec[32] & 1) ? 0 : 1);
    int patched = 0;
    for (size_t p = base; p + 6 <= (size_t)len;) {
        uint8_t el = rec[p + 2];
        if (el < 4) break;
        if (rec[p] == 'S' && rec[p + 1] == 'L') {
            rec[p + 6] = 250;            /* component longer than the entry */
            patched = 1;
            break;
        }
        p += el;
    }
    CHECK(patched, "f5 badsl: no SL entry found");

    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f5 badsl: open returned NULL");
    CHECK(fs && iso9660_nfiles(fs) == 0, "f5 badsl: %d entries, want 0",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) iso9660_close(fs);
    int wrc;
    int rc = install_walk(img, isz, &wrc);
    CHECK(rc == 0 && wrc == 0, "f5 badsl: install rc=%d walk rc=%d", rc, wrc);
    CHECK(nw == 0, "f5 badsl: walked %d entries, want 0", nw);
    free(img);
}

/* ── f6: long symlink targets ──────────────────────────────── */

/* Build a record whose SUA is a CE pointer to ncomp SL components of 200
 * bytes each (replacing the builder's PX/TF/SL). */
static void case_long_link(int ncomp) {
    uint8_t d[8]; memset(d, 'L', sizeof d);
    IsoMkEntry e[] = {{"lnk", NULL, 0, 0, 0120777, 0, 0, 1700000000u,
                       "short", NULL, 0, 0}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "LNK;1", &off);
    CHECK(len > 0, "f6: record not found");
    if (len <= 0) { free(img); return; }

    const int csz = 200;
    int nsec = (ncomp * (5 + 2 + csz) + (int)SECT - 1) / (int)SECT;
    if (nsec < 1) nsec = 1;
    uint64_t ce_sec;
    img = grow_img(img, &isz, nsec, &ce_sec);
    uint8_t *ca = img + ce_sec * SECT, *cp = ca;
    for (int k = 0; k < ncomp; k++) {
        cp[0] = 'S'; cp[1] = 'L';
        cp[2] = (uint8_t)(5 + 2 + csz); cp[3] = 1; cp[4] = 0;
        cp[5] = 0; cp[6] = (uint8_t)csz;
        memset(cp + 7, (char)('a' + k % 26), (size_t)csz);
        cp += 5 + 2 + csz;
    }

    uint8_t *rec = img + off;
    size_t base = 33 + rec[32] + ((rec[32] & 1) ? 0 : 1);
    size_t n = (size_t)len - base;
    CHECK(n >= 64, "f6: SUA only %zu bytes, need 64", n);
    if (n < 64) { free(img); return; }
    uint8_t *s = rec + base;
    memset(s, 0, n);
    uint8_t *c = s;                       /* CE -> the SL components */
    c[0] = 'C'; c[1] = 'E'; c[2] = 28; c[3] = 1;
    put_both32(c + 4, (uint32_t)ce_sec);
    put_both32(c + 12, 0);
    put_both32(c + 20, (uint32_t)(cp - ca));
    uint8_t *nm = c + 28;                 /* NM keeps the RR name */
    nm[0] = 'N'; nm[1] = 'M'; nm[2] = 8; nm[3] = 1; nm[4] = 0;
    memcpy(nm + 5, "lnk", 3);

    size_t expect = (size_t)ncomp * (size_t)csz + (size_t)(ncomp - 1);
    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f6 %d: open returned NULL", ncomp);
    if (expect <= 4095) {
        CHECK(fs && iso9660_nfiles(fs) == 1, "f6 %d: %d entries, want 1",
              ncomp, fs ? iso9660_nfiles(fs) : -1);
        if (fs) {
            IsoEntry x;
            if (!iso9660_get(fs, 0, &x)) {
                CHECK(x.is_symlink, "f6 %d: not a symlink", ncomp);
                CHECK(!strcmp(x.path, "/lnk"), "f6 %d: path %s", ncomp, x.path);
                CHECK(strlen(x.symlink) == expect,
                      "f6 %d: target %zu bytes, want %zu",
                      ncomp, strlen(x.symlink), expect);
            }
            iso9660_close(fs);
        }
        int wrc;
        int rc = install_walk(img, isz, &wrc);
        CHECK(rc == 0 && wrc == 0, "f6 %d: install rc=%d walk rc=%d",
              ncomp, rc, wrc);
        WEnt *w = walk_get("/lnk");
        CHECK(w != NULL, "f6 %d: /lnk missing", ncomp);
        if (w) {
            CHECK(w->is_symlink, "f6 %d: /lnk is not a symlink", ncomp);
            CHECK(w->size == expect, "f6 %d: /lnk size %llu, want %zu",
                  ncomp, (unsigned long long)w->size, expect);
            CHECK(strlen(w->link) == expect,
                  "f6 %d: installed target %zu bytes, want %zu",
                  ncomp, strlen(w->link), expect);
        }
    } else {
        /* Longer than one ext4 block: skip the record, do not truncate. */
        CHECK(fs && iso9660_nfiles(fs) == 0, "f6 %d: %d entries, want 0",
              ncomp, fs ? iso9660_nfiles(fs) : -1);
        if (fs) iso9660_close(fs);
        int wrc;
        int rc = install_walk(img, isz, &wrc);
        CHECK(rc == 0 && wrc == 0, "f6 %d: install rc=%d walk rc=%d",
              ncomp, rc, wrc);
        CHECK(nw == 0, "f6 %d: walked %d entries, want 0", ncomp, nw);
    }
    free(img);
}

/* ── f7: Rock Ridge requires SP ────────────────────────────── */
static void case_no_sp(void) {
    uint8_t d[16]; memset(d, 'N', sizeof d);
    IsoMkEntry e[] = {{.path = "orig.bin", .data = d, .len = sizeof d}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "ORIG.BIN;1", &off);
    CHECK(len > 0, "f7: record not found");
    if (len <= 0) { free(img); return; }
    uint8_t *rec = img + off;
    size_t base = 33 + rec[32] + ((rec[32] & 1) ? 0 : 1);
    const char *nm = "evilname";
    size_t nl = strlen(nm);
    size_t total = base + 5 + nl;
    if (total & 1) total++;
    rec[0] = (uint8_t)total;
    uint8_t *s = rec + base;
    s[0] = 'N'; s[1] = 'M'; s[2] = (uint8_t)(5 + nl); s[3] = 1; s[4] = 0;
    memcpy(s + 5, nm, nl);

    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f7: open returned NULL");
    CHECK(fs && iso9660_nfiles(fs) == 1, "f7: %d entries, want 1",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) {
        IsoEntry x;
        if (!iso9660_get(fs, 0, &x))
            CHECK(!strcmp(x.path, "/ORIG.BIN"),
                  "f7: NM honoured without SP: %s", x.path);
        iso9660_close(fs);
    }
    int wrc;
    int rc = install_walk(img, isz, &wrc);
    CHECK(rc == 0 && wrc == 0, "f7: install rc=%d walk rc=%d", rc, wrc);
    CHECK(nw == 1 && walk_get("/ORIG.BIN") != NULL,
          "f7: want /ORIG.BIN, walked %d entries", nw);
    free(img);
}

/* ── f8: multi-extent edges ────────────────────────────────── */

/* (a) the last segment carries 0x80 and is never continued */
static void case_multi_open_end(void) {
    uint8_t a[3000], b[8];
    memset(a, 'A', sizeof a); memset(b, 'B', sizeof b);
    IsoMkEntry e[] = {
        {.path = "one.bin", .data = a, .len = sizeof a, .multiextent = 1},
        {.path = "two.bin", .data = b, .len = sizeof b},
    };
    size_t isz; uint8_t *img = build(e, 2, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "TWO.BIN;1", &off);
    CHECK(len > 0, "f8a: record not found");
    if (len > 0) img[off + 25] |= 0x80;   /* final record, no continuation */
    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f8a: open returned NULL");
    CHECK(fs && iso9660_nfiles(fs) == 2, "f8a: %d entries, want 2",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) {
        int found = 0;
        for (int i = 0; i < iso9660_nfiles(fs); i++) {
            IsoEntry x;
            if (iso9660_get(fs, i, &x) == 0 && !strcmp(x.path, "/TWO.BIN")) {
                found = 1;
                CHECK(x.size == sizeof b, "f8a: /TWO.BIN size %llu",
                      (unsigned long long)x.size);
            }
        }
        CHECK(found, "f8a: /TWO.BIN dropped");
        iso9660_close(fs);
    }
    free(img);
}

/* (b) a continuation record that is malformed: pointing outside the image,
 *     or valid but not adjacent to the first segment */
static void case_multi_bad_cont(int outside) {
    uint8_t a[3000]; memset(a, 'A', sizeof a);
    IsoMkEntry e[] = {{.path = "one.bin", .data = a, .len = sizeof a, .multiextent = 1}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "ONE.BIN;1", &off);
    CHECK(len > 0, "f8b: record not found");
    if (len <= 0) { free(img); return; }
    uint8_t *r2 = img + off + (uint8_t)img[off];
    put_both32(r2 + 2, outside ? 999999 : 16);   /* outside / the PVD sector */

    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f8b: a bad continuation must not fail the open");
    CHECK(fs && iso9660_nfiles(fs) == 0, "f8b: %d entries, want 0",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) iso9660_close(fs);
    int wrc;
    int rc = install_walk(img, isz, &wrc);
    CHECK(rc == 0 && wrc == 0, "f8b: install rc=%d walk rc=%d", rc, wrc);
    CHECK(nw == 0, "f8b: walked %d entries, want 0", nw);
    free(img);
}

/* (c) NM/SL on a continuation must not override the first record */
static void case_multi_cont_meta(void) {
    uint8_t a[3000]; memset(a, 'A', sizeof a);
    IsoMkEntry e[] = {{"one.bin", a, sizeof a, 1, 0100644, 0, 0,
                       1700000000u, NULL, NULL, 0, 0}};
    size_t isz; uint8_t *img = build(e, 1, &isz);
    uint32_t rext, rsz; root_dir(img, &rext, &rsz);
    size_t off; int len = find_rec(img, isz, rext, rsz, "ONE.BIN;1", &off);
    CHECK(len > 0, "f8c: record not found");
    if (len <= 0) { free(img); return; }
    uint8_t *r2 = img + off + (uint8_t)img[off];
    size_t base = 33 + r2[32] + ((r2[32] & 1) ? 0 : 1);
    uint8_t *s = r2 + base;
    size_t pos = 0;
    s[pos] = 'N'; s[pos + 1] = 'M'; s[pos + 2] = 9; s[pos + 3] = 1;
    s[pos + 4] = 0; memcpy(s + pos + 5, "evil", 4); pos += 9;
    s[pos] = 'S'; s[pos + 1] = 'L'; s[pos + 2] = 13; s[pos + 3] = 1;
    s[pos + 4] = 0; s[pos + 5] = 0; s[pos + 6] = 6;
    memcpy(s + pos + 7, "target", 6); pos += 13;
    size_t total = base + pos;
    if (total & 1) total++;
    r2[0] = (uint8_t)total;

    IsoFs *fs = iso9660_open(img, isz);
    CHECK(fs != NULL, "f8c: open returned NULL");
    CHECK(fs && iso9660_nfiles(fs) == 1, "f8c: %d entries, want 1",
          fs ? iso9660_nfiles(fs) : -1);
    if (fs) {
        IsoEntry x;
        if (!iso9660_get(fs, 0, &x)) {
            CHECK(!strcmp(x.path, "/one.bin"),
                  "f8c: continuation renamed the file: %s", x.path);
            CHECK(!x.is_symlink, "f8c: continuation made it a symlink");
            CHECK((x.mode & 0170000) == 0100000,
                  "f8c: continuation changed the type: %o", x.mode);
            CHECK(x.size == 3000, "f8c: size %llu, want 3000",
                  (unsigned long long)x.size);
        }
        iso9660_close(fs);
    }
    free(img);
}

int main(void) {
    printf("f1: directory cycle and deep chains\n");
    case_dir_cycle();
    case_dir_chain(3000);
    case_dir_ordinary();

    printf("f2: CE continuation budget\n");
    case_ce_fanout();

    printf("f3: base ISO identifier validation\n");
    case_bad_base_id("A/X;1");
    case_bad_base_id("..");
    case_bad_base_id(".");
    case_bad_base_id("A/");
    case_bad_base_id("/");

    printf("f4: duplicate names\n");
    case_duplicate();

    printf("f5: empty symlink targets\n");
    case_empty_link();
    case_bad_sl();

    printf("f6: long symlink targets\n");
    case_long_link(10);      /* 2009-byte target: must be kept whole */
    case_long_link(21);      /* 4219 bytes: skipped, not truncated */

    printf("f7: Rock Ridge gated on SP\n");
    case_no_sp();

    printf("f8: multi-extent edges\n");
    case_multi_open_end();
    case_multi_bad_cont(1);
    case_multi_bad_cont(0);
    case_multi_cont_meta();

    printf(failures ? "=== %d FAILURES ===\n" : "=== 0 failures ===\n",
           failures);
    return failures ? 1 : 0;
}
