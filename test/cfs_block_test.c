#include "../cfs.h"
#include "scratch.h"
#include "../cfs_format.h"
#include "../cfs_internal.h"
#include "../libcpool/cpenc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

static int failed = 0;
#define CHK(c,m) do{if(!(c)){failed++;fprintf(stderr,"  FAIL: %s\n",m);}else{fprintf(stderr,"  OK %s\n",m);}}while(0)

#define DISK_SZ  (128ULL * 1024 * 1024)
#define PATH     scratch_path("test_block.cfs")

/* ── Test 1: shrink regression — writing at offset 0 must not shrink the disk ── */
static void test_shrink_regression(void) {
    printf("[t1] shrink regression\n");
    unlink(PATH);
    CFS *c = cfs_create(PATH);
    CHK(c != NULL, "create");
    if (!c) return;
    CHK(cfs_block_resize(c, DISK_SZ) == 0, "resize 128MB");
    CHK(cfs_block_size(c) == DISK_SZ, "size = 128MB before write");

    const char *data = "X";
    CHK(cfs_block_write(c, data, 1, 0) == 0, "write 1B @0");
    CHK(cfs_block_size(c) == DISK_SZ, "size still 128MB after 1B@0 write");

    uint8_t r[16];
    CHK(cfs_block_read(c, r, 16, 0) == 16, "read 16B @0");
    CHK(r[0] == 'X' && r[1] == 0 && r[15] == 0, "data + zero pad");
    CHK(cfs_block_read(c, r, 8, DISK_SZ - 8) == 8, "read @end");
    for (int i = 0; i < 8; i++) CHK(r[i] == 0, "trailing sparse zero");
    cfs_close(c);
    unlink(PATH);
}

/* ── Tests 2-5: in-memory model for full verification ── */
static uint8_t model[DISK_SZ];

static CFS *mk_disk(void) {
    memset(model, 0, sizeof(model));
    unlink(PATH);
    CFS *c = cfs_create(PATH);
    if (!c) return NULL;
    if (cfs_block_resize(c, DISK_SZ) != 0) { cfs_close(c); return NULL; }
    return c;
}

static void wm(CFS *c, uint64_t off, const uint8_t *d, size_t n) {
    if (cfs_block_write(c, d, n, (off_t)off) != 0) {
        failed++;
        fprintf(stderr, "  FAIL: write @%llu n=%zu\n", (unsigned long long)off, n);
    }
    memcpy(model + off, d, n);
}

static int vm(CFS *c, uint64_t off, size_t n) {
    uint8_t *rd = malloc(n);
    ssize_t got = cfs_block_read(c, rd, n, (off_t)off);
    int ok = (got == (ssize_t)n) && memcmp(rd, model + off, n) == 0;
    free(rd);
    return ok;
}

static void test_sparse_writes(void) {
    printf("[t2] sparse writes across 64MB boundary\n");
    CFS *c = mk_disk();
    CHK(c != NULL, "create");
    if (!c) return;

    uint8_t a[512], b[8], c5[5];
    for (int i = 0; i < 512; i++) a[i] = (uint8_t)(i * 7 + 1);
    for (int i = 0; i < 8; i++)  b[i] = (uint8_t)(0xA0 + i);
    for (int i = 0; i < 5; i++)  c5[i] = (uint8_t)(i * 31);

    wm(c, 0, a, 512);
    wm(c, 1000, b, 8);
    wm(c, 64ULL*1024*1024 - 4, a, 4);   /* straddles the 64MB boundary */
    wm(c, 64ULL*1024*1024 + 5, c5, 5);

    CHK(vm(c, 0, 512), "r @0");
    CHK(vm(c, 512, 488), "hole [512,1000) zero");
    CHK(vm(c, 1000, 8), "r @1000");
    CHK(vm(c, 1008, 64ULL*1024*1024 - 4 - 1008), "hole [1008,64MB-4) zero");
    CHK(vm(c, 64ULL*1024*1024 - 4, 4), "boundary straddle");
    CHK(vm(c, 64ULL*1024*1024, 5), "zero @64MB");
    CHK(vm(c, 64ULL*1024*1024 + 5, 5), "r @64MB+5");
    CHK(vm(c, 64ULL*1024*1024 + 10, DISK_SZ - (64ULL*1024*1024 + 10)), "tail hole zero");

    cfs_close(c);
    unlink(PATH);
}

static void test_patch_and_cross(void) {
    printf("[t3] in-place patch, new blocks, cross-block write\n");
    CFS *c = mk_disk();
    CHK(c != NULL, "create");
    if (!c) return;

    uint8_t patA[64 * 1024], patB[512], patC[1024];
    for (int i = 0; i < 64 * 1024; i++) patA[i] = (uint8_t)(i ^ 0x55);
    for (int i = 0; i < 512; i++)     patB[i] = (uint8_t)(i * 3);
    for (int i = 0; i < 1024; i++)    patC[i] = (uint8_t)(i * 11);

    wm(c, 0, patA, sizeof(patA));            /* block 0: [0, 64K) */
    wm(c, 100, patB, sizeof(patB));          /* patch block 0 in place */
    CHK(vm(c, 0, 64 * 1024), "block0 patched readback");

    wm(c, 64ULL*1024*1024, patB, 512);       /* new hole block at 64MB */
    CHK(vm(c, 64ULL*1024*1024, 512), "block @64MB readback");

    wm(c, 64ULL*1024*1024 - 100, patC, 1024); /* cross: hole + block1 patch + tail hole */
    CHK(vm(c, 64ULL*1024*1024 - 100, 1024), "cross-block write readback");
    CHK(vm(c, 64ULL*1024*1024 + 924, 512), "block1 tail after cross");

    cfs_close(c);
    unlink(PATH);
}

static void test_hole_does_not_touch(void) {
    printf("[t4] hole write leaves old blocks untouched\n");
    CFS *c = mk_disk();
    CHK(c != NULL, "create");
    if (!c) return;

    uint8_t a[1024], b[64];
    for (int i = 0; i < 1024; i++) a[i] = (uint8_t)(i * 13);
    for (int i = 0; i < 64; i++)   b[i] = (uint8_t)(0xF0 + i);

    wm(c, 0, a, sizeof(a));
    wm(c, 64ULL*1024*1024 + 10, b, sizeof(b));
    CHK(vm(c, 0, 1024), "block0 unchanged");
    CHK(vm(c, 64ULL*1024*1024 + 10, 64), "block1 written");

    cfs_close(c);
    unlink(PATH);
}

static void test_out_of_order_holes(void) {
    printf("[t5] out-of-order hole blocks (sorting)\n");
    CFS *c = mk_disk();
    CHK(c != NULL, "create");
    if (!c) return;

    uint8_t hi[1024], lo[1024];
    for (int i = 0; i < 1024; i++) hi[i] = (uint8_t)(0x10 + i);
    for (int i = 0; i < 1024; i++) lo[i] = (uint8_t)(0x80 + i);

    wm(c, 100ULL*1024*1024, hi, sizeof(hi));   /* first block at 100MB */
    wm(c, 50ULL*1024*1024,  lo, sizeof(lo));   /* hole block at 50MB — must be sorted first */
    CHK(vm(c, 50ULL*1024*1024, 1024), "50MB readback");
    CHK(vm(c, 50ULL*1024*1024 + 1024, 50ULL*1024*1024 - 1024), "hole [50MB+1K,100MB) zero");
    CHK(vm(c, 100ULL*1024*1024, 1024), "100MB readback");

    /* middle-of-file hole: two blocks at 0 and 100MB, write into [64MB, 64MB+1K) */
    wm(c, 64ULL*1024*1024, lo, 512);
    CHK(vm(c, 64ULL*1024*1024, 512), "middle hole block readback");
    CHK(vm(c, 64ULL*1024*1024 + 512, 100ULL*1024*1024 - (64ULL*1024*1024 + 512)), "gap after middle block zero");

    /* persistence: reopen and re-verify a few regions */
    cfs_close(c);
    c = cfs_open(PATH, CFS_RDONLY);
    CHK(c != NULL, "reopen");
    if (c) {
        CHK(vm(c, 0, 1024), "persist: block0");
        CHK(vm(c, 50ULL*1024*1024, 1024), "persist: 50MB");
        CHK(vm(c, 64ULL*1024*1024, 512), "persist: 64MB");
        CHK(vm(c, 100ULL*1024*1024, 1024), "persist: 100MB");
        cfs_close(c);
    }
    unlink(PATH);
}

/* ── Test 6: RAW mode ── */
static void test_raw_mode(void) {
    printf("[t6] RAW mode block writes\n");
    unlink(PATH);
    CFS *c = cfs_create(PATH);
    CHK(c != NULL, "create");
    if (!c) return;
    CHK(cfs_block_resize(c, DISK_SZ) == 0, "resize");
    cfs_close(c);

    c = cfs_open(PATH, CFS_RDWR | CFS_RAW);
    CHK(c != NULL, "open RAW");
    if (!c) return;
    uint8_t d[4096];
    for (int i = 0; i < 4096; i++) d[i] = (uint8_t)(i * 3);
    CHK(cfs_block_write(c, d, 4096, 0) == 0, "write 4K @0");
    CHK(cfs_block_write(c, d, 512, 64ULL*1024*1024 + 8) == 0, "write @64MB+8");
    uint8_t r[512];
    CHK(cfs_block_read(c, r, 512, 64ULL*1024*1024 + 8) == 512 && !memcmp(r, d, 512), "RAW readback");
    CHK(cfs_block_read(c, r, 16, 0) == 16 && !memcmp(r, d, 16), "RAW readback @0");
    cfs_close(c);
    unlink(PATH);
}

#include "../libcpool/cpenc.h"

/* CPEnc regression guards for the three bugs found during block-layer work:
 * LUT batch-decode bit drift, freq256 tail clobber (n%4 != 0), and
 * length-limited huffman on highly skewed distributions. */
static void test_cpenc_diag(void) {
    printf("[t0] cpenc regression\n");
    uint8_t a[64 * 1024], ap[64 * 1024], b[512];
    for (int i = 0; i < 64 * 1024; i++) a[i] = (uint8_t)(i ^ 0x55);
    memcpy(ap, a, sizeof(a));
    for (int i = 0; i < 512; i++) b[i] = (uint8_t)(i * 3);
    memcpy(ap + 100, b, 512);   /* patched variant */
    size_t mc = cpenc_max_compressed_size(sizeof(a));
    uint8_t *c = malloc(mc), *out = malloc(sizeof(a));
    size_t cl = mc, dl = sizeof(a);
    int rc = cpenc_compress(a, sizeof(a), c, &cl, 2);
    int rc2 = rc ? -9 : cpenc_decompress(c, cl, out, &dl);
    CHK(rc == 0 && rc2 == 0 && dl == sizeof(a) && !memcmp(out, a, sizeof(a)),
        "cpenc 64K raw roundtrip (stride-8 LUT groups)");
    cl = mc; dl = sizeof(a);
    rc = cpenc_compress(ap, sizeof(ap), c, &cl, 2);
    rc2 = rc ? -9 : cpenc_decompress(c, cl, out, &dl);
    CHK(rc == 0 && rc2 == 0 && dl == sizeof(a) && !memcmp(out, ap, sizeof(ap)),
        "cpenc 64K patched roundtrip");
    free(c); free(out);

    /* 64MB zero-pad + 64B tail: freq256 tail (n%4 == 2) + huffman skew */
    {
        size_t plen = 67107850, sz = plen + 64;
        uint8_t *big = malloc(sz), *bigout = malloc(sz);
        memset(big, 0, plen);
        for (int i = 0; i < 64; i++) big[plen + i] = (uint8_t)(0xF0 + i);
        size_t mc2 = cpenc_max_compressed_size(sz);
        uint8_t *c2 = malloc(mc2);
        size_t cl2 = mc2, dl2 = sz;
        rc = cpenc_compress(big, sz, c2, &cl2, 2);
        rc2 = rc ? -9 : cpenc_decompress(c2, cl2, bigout, &dl2);
        CHK(rc == 0 && rc2 == 0 && dl2 == sz && !memcmp(bigout, big, sz),
            "cpenc 64MB pad+tail roundtrip");
        free(big); free(bigout); free(c2);
    }
}

/* ── Test 7: disk identity carried by the container ── */
static void test_disk_identity(void) {
    printf("[t7] disk identity (ssd/hdd/usb/sd)\n");
    unlink(PATH);
    CFS *c = cfs_create(PATH);
    CHK(c != NULL, "identity: create");
    if (!c) return;
    CfsDiskAttrs a;
    CHK(cfs_disk_get(c, &a) == 0 && a.kind == CFS_DISK_SSD, "identity: default ssd");
    CHK(cfs_disk_set(c, CFS_DISK_SD) == 0, "identity: set sd");
    CHK(cfs_disk_get(c, &a) == 0 && a.kind == CFS_DISK_SD && a.removable && !a.rotational
        && !strcmp(a.model, "CFS SD Card"), "identity: reports sd card");
    CHK(cfs_disk_set(c, 99) != 0, "identity: rejects bad kind");
    cfs_close(c);
    c = cfs_open(PATH, CFS_RDONLY);
    CHK(c != NULL && cfs_disk_get(c, &a) == 0 && a.kind == CFS_DISK_SD,
        "identity: persists across reopen");
    if (c) cfs_close(c);
    unlink(PATH);
}

/* ── Test 8: the declared size is a hard capacity, not a high-water mark ──
 * Both halves matter for the guest-container case: a container is the blast
 * radius for whatever runs inside it, which only holds if a guest cannot
 * push it past the size it was created with — and if merely reading it
 * cannot either. */
static void test_capacity_is_a_limit(void) {
    printf("[t8] declared size is a hard capacity\n");
    unlink(PATH);
    CFS *c = cfs_create(PATH);
    CHK(c != NULL, "cap: create");
    if (!c) return;
    CHK(cfs_block_resize(c, DISK_SZ) == 0, "cap: resize 128MB");

    uint8_t d[8192], r[8192];
    memset(d, 0xAB, sizeof(d));

    /* a read past the end returns zeros and leaves the device alone */
    CHK(cfs_block_read(c, r, 4096, (off_t)(DISK_SZ + 64ULL*1024*1024)) == 4096,
        "cap: read past the end returns zeros");
    CHK(cfs_block_size(c) == DISK_SZ, "cap: read did not resize the device");

    /* data written at the start, to be checked after a refused write */
    CHK(cfs_block_write(c, d, 4096, 0) == 0, "cap: write 4K @0");

    /* past the end, exactly at it, and straddling it: all refused */
    CHK(cfs_block_write(c, d, 4096, (off_t)DISK_SZ) != 0, "cap: write past the end fails");
    CHK(cfs_block_write(c, d, 4096, (off_t)(DISK_SZ - 2048)) != 0, "cap: write straddling the end fails");
    CHK(cfs_block_write(c, d, 4096, (off_t)(DISK_SZ + 1)) != 0, "cap: write beyond the end fails");
    CHK(cfs_block_size(c) == DISK_SZ, "cap: device size unchanged by refused writes");

    /* the last byte is writable, and nothing before it was disturbed */
    CHK(cfs_block_write(c, d, 1, (off_t)(DISK_SZ - 1)) == 0, "cap: write the last byte");
    CHK(cfs_block_read(c, r, 4096, 0) == 4096 && r[0] == 0xAB && r[4095] == 0xAB,
        "cap: earlier data survives a refused write");

    /* and it is persistent: a reopen still sees the same capacity */
    cfs_close(c);
    c = cfs_open(PATH, CFS_RDWR);
    CHK(c != NULL && cfs_block_size(c) == DISK_SZ, "cap: capacity persists across reopen");
    if (c) cfs_close(c);
    unlink(PATH);
}

/* ── Test 9: the physical quota bounds the host file ──
 * The declared size says how big the container looks from the inside; the
 * quota says how much host space it may take.  They are independent on
 * purpose: a repetitive archive expands to terabytes inside while costing
 * almost nothing outside.  This is the backstop for the other kind — a small
 * archive that carries a lot of unique data — so it is exercised with
 * incompressible bytes, which grow the file roughly one for one. */
static void test_physical_quota(void) {
    printf("[t9] physical quota bounds the host file\n");
    unlink(PATH);
    CFS *c = cfs_create(PATH);
    CHK(c != NULL, "quota: create");
    if (!c) return;
    CHK(cfs_block_resize(c, 64ULL*1024*1024) == 0, "quota: declare 64MB");
    CHK(cfs_set_physical_limit(c, 2ULL*1024*1024) == 0, "quota: set 2MB");
    CHK(cfs_physical_limit(c) == 2ULL*1024*1024, "quota: reports 2MB");

    const size_t MB = 1u << 20;
    uint8_t *buf = malloc(MB);
    uint64_t s = 0x243F6A8885A308D3ull;
    for (size_t i = 0; i < MB; i++) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; buf[i] = (uint8_t)(s >> 33); }

    int refused = 0;
    uint64_t off = 0, accepted = 0;
    for (; off < 64ULL*1024*1024; off += MB) {
        if (cfs_block_write(c, buf, MB, (off_t)off) != 0) { refused = 1; break; }
        accepted++;
    }
    CHK(refused, "quota: a write is eventually refused");
    CHK(accepted > 0, "quota: writes are accepted until the quota is reached");
    CHK(cfs_physical_used(c) <= 2ULL*1024*1024, "quota: host file stayed within the limit");
    CHK(cfs_block_size(c) == 64ULL*1024*1024, "quota: declared size unaffected by the quota");

    /* what was accepted before the refusal is intact, and persists */
    uint8_t *r = malloc(MB);
    CHK(cfs_block_read(c, r, MB, 0) == (ssize_t)MB && r[0] == buf[0] && r[MB-1] == buf[MB-1],
        "quota: accepted data reads back");
    cfs_close(c);
    c = cfs_open(PATH, CFS_RDWR);
    CHK(c != NULL && cfs_block_read(c, r, MB, 0) == (ssize_t)MB && r[0] == buf[0],
        "quota: accepted data survives reopen");
    if (c) cfs_close(c);
    free(buf); free(r);
    unlink(PATH);
}

/* ── Test: a slice patch keeps the whole-block CRC valid ── */
static void test_crc_patch(void) {
    printf("[t?] incremental crc patch\n");
    size_t n = 8u << 20, cap = 65536;
    uint8_t *b = malloc(n), *old = malloc(cap);
    uint64_t x = 0x9E3779B97F4A7C15ull;
    for (size_t i = 0; i < n; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[i] = (uint8_t)x; }
    static const size_t lens[] = {512, 4096, 16384, 65536};
    for (int t = 0; t < 8; t++) {
        size_t nl = lens[t % 4];
        uint64_t off = ((x >> 11) % ((n - nl) / 4096)) * 4096;
        if (t == 7) off = 0;
        memcpy(old, b + off, nl);
        uint32_t oc = cpenc_crc32(b, n);
        for (size_t i = 0; i < nl; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; b[off + i] = (uint8_t)x; }
        uint32_t want = cpenc_crc32(b, n), got = 0;
        CHK(cpenc_crc32_patch(oc, &got, old, b + off, nl, off, n) == 0 && got == want,
            "incremental crc equals a full recompute");
    }
    free(b); free(old);
}

/* Offset of a block's stored payload inside the container file. */
static uint64_t block_offset(CFS *c, const char *entry, uint32_t b) {
    for (uint32_t i = 0; i < c->inode_count; i++)
        if (c->inodes[i].path && !strcmp(c->inodes[i].path, entry) &&
            b < c->inodes[i].raw.block_count)
            return c->inodes[i].raw.blocks[b].offset;
    return 0;
}

/* ── Test: verbatim blocks serve slices without inflating the block ── */
static void test_raw_slice(void) {
    printf("[t?] raw block slice I/O\n");
    unlink(PATH);
    CFS *c = cfs_create(PATH);
    CHK(c != NULL, "create");
    if (!c) return;
    CHK(cfs_set_raw(c) == 0, "set raw policy");
    CHK(cfs_block_resize(c, 16ULL << 20) == 0, "resize 16MB");
    cfs_close(c);

    c = cfs_open(PATH, CFS_RDWR | CFS_RAW);
    CHK(c != NULL, "open RAW");
    if (!c) return;
    size_t N = 8u << 20;
    uint8_t *img = malloc(N), *back = malloc(N);
    if (!img || !back) { cfs_close(c); return; }
    for (size_t i = 0; i < N; i++) img[i] = (uint8_t)(i * 7 + 3);
    CHK(cfs_block_write(c, img, N, 0) == 0, "write one 8MB block");
    CHK(cfs_block_read(c, back, N, 0) == (ssize_t)N && !memcmp(back, img, N),
        "full read verifies the block crc");

    uint8_t p[4096];
    for (int i = 0; i < 4096; i++) p[i] = (uint8_t)(i ^ 0x5A);
    CHK(cfs_block_write(c, p, 4096, 4ULL << 20) == 0, "patch 4K @4MB");
    memcpy(img + (4ULL << 20), p, 4096);
    CHK(cfs_block_read(c, back, N, 0) == (ssize_t)N && !memcmp(back, img, N),
        "full read verifies the incremental crc");
    CHK(cfs_block_read(c, back, 4096, 4ULL << 20) == 4096 && !memcmp(back, p, 4096),
        "slice read sees the patch");

    uint64_t boff = block_offset(c, "@block", 0);
    CHK(boff != 0, "block offset known");
    int fd = open(PATH, O_RDWR);
    uint8_t orig = 0, bad = 0;
    uint64_t corrupt_at = boff + 13 + 100;      /* in piece 0 */
    CHK(fd >= 0 && pread(fd, &orig, 1, (off_t)corrupt_at) == 1, "snapshot payload byte");
    bad = (uint8_t)(orig ^ 0xFF);
    CHK(pwrite(fd, &bad, 1, (off_t)corrupt_at) == 1, "corrupt payload byte");
    CHK(cfs_block_read(c, back, 4096, 0) == -1,
        "slice read catches a corrupt piece");
    CHK(cfs_block_read(c, back, 4096, 1ULL << 20) == 4096,
        "a slice in a healthy piece still reads");
    CHK(cfs_block_read(c, back, N, 0) == -1, "full read catches the bad crc");
    CHK(pwrite(fd, &orig, 1, (off_t)corrupt_at) == 1, "restore payload byte");
    close(fd);
    CHK(cfs_block_read(c, back, N, 0) == (ssize_t)N && !memcmp(back, img, N),
        "full read healthy again");

    /* A slice write must fix up its own piece's entry, and leave the rest
     * of the block readable — including pieces the write did not touch. */
    CHK(cfs_block_write(c, p, 4096, 4ULL << 20) == 0, "rewrite 4K @4MB");
    CHK(cfs_block_read(c, back, 4096, 4ULL << 20) == 4096 && !memcmp(back, p, 4096),
        "rewritten slice verifies");
    CHK(cfs_block_read(c, back, 4096, 0) == 4096 && !memcmp(back, img, 4096),
        "untouched slice still verifies after a write elsewhere");
    CHK(cfs_block_read(c, back, N, 0) == (ssize_t)N && !memcmp(back, img, N),
        "full read verifies after slice writes");

    CHK(cfs_block_write(c, p, 4096, 0) == 0, "patch first 4K");
    memcpy(img, p, 4096);
    CHK(cfs_block_write(c, p, 4096, N - 4096) == 0, "patch last 4K");
    memcpy(img + N - 4096, p, 4096);
    CHK(cfs_block_read(c, back, N, 0) == (ssize_t)N && !memcmp(back, img, N),
        "full read after edge patches");
    cfs_close(c);

    c = cfs_open(PATH, CFS_RDONLY);
    CHK(c != NULL, "reopen");
    if (c) {
        CHK(cfs_block_read(c, back, N, 0) == (ssize_t)N && !memcmp(back, img, N),
            "full read after reopen");
        cfs_close(c);
    }
    free(img); free(back);
    unlink(PATH);
}

/* ── Test: a compressed block serves a range from its own segments ── */
static void test_compressed_slice(void) {
    printf("[t?] compressed block range reads\n");
    unlink(PATH);
    CFS *c = cfs_create(PATH);            /* default policy: compressed */
    CHK(c != NULL, "create");
    if (!c) return;
    CHK(cfs_block_resize(c, 16ULL << 20) == 0, "resize 16MB");
    size_t N = 8u << 20;
    uint8_t *img = malloc(N), *back = malloc(N), *part = malloc(N);
    if (!img || !back || !part) { cfs_close(c); return; }
    /* Text-shaped so the encoder segments it (SEG), which is the case this
     * path exists for; a random block would take RAW and use the verbatim
     * reader instead. */
    for (size_t i = 0; i < N; i++) img[i] = (uint8_t)("the quick brown fox jumps over the lazy dog "[ (i / 3) % 44]);
    CHK(cfs_block_write(c, img, N, 0) == 0, "write one 8MB compressed block");
    CHK(cfs_block_read(c, back, N, 0) == (ssize_t)N && !memcmp(back, img, N),
        "full read still verifies the block");

    int bad = 0;
    for (size_t off = 0; off + 4096 <= N; off += (256u << 10)) {
        memset(part, 0, 4096);
        if (cfs_block_read(c, part, 4096, (off_t)off) != 4096 ||
            memcmp(part, img + off, 4096)) { bad = 1; printf("  bad 4K @%zu\n", off); }
    }
    CHK(!bad, "4K reads at segment boundaries match the source");
    /* Unaligned and single-byte, plus the last byte of the block. */
    CHK(cfs_block_read(c, part, 1000, 4095) == 1000 && !memcmp(part, img + 4095, 1000),
        "unaligned read across a segment edge");
    CHK(cfs_block_read(c, part, 1, (off_t)(N - 1)) == 1 && part[0] == img[N - 1],
        "last byte of the block");
    CHK(cfs_block_read(c, part, 3 * 4096, (off_t)(N - 3 * 4096)) == 3 * 4096 &&
        !memcmp(part, img + N - 3 * 4096, 3 * 4096), "tail read");
    cfs_close(c);

    c = cfs_open(PATH, CFS_RDONLY);
    CHK(c != NULL, "reopen");
    if (c) {
        CHK(cfs_block_read(c, part, 4096, (off_t)(N / 2)) == 4096 &&
            !memcmp(part, img + N / 2, 4096), "4K read after reopen");
        cfs_close(c);
    }
    free(img); free(back); free(part);
    unlink(PATH);
}

int main(void) {
    test_cpenc_diag();
    test_crc_patch();
    test_raw_slice();
    test_compressed_slice();
    test_shrink_regression();
    test_sparse_writes();
    test_patch_and_cross();
    test_hole_does_not_touch();
    test_out_of_order_holes();
    test_raw_mode();
    test_disk_identity();
    test_capacity_is_a_limit();
    test_physical_quota();
    printf("\n=== %d failures ===\n", failed);
    return failed ? 1 : 0;
}
