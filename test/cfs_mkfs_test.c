/* cfs_mkfs_test.c — formatter layout arithmetic and refusal diagnostics.
 *
 * Two gaps live here:
 *
 *  A4  ext4 group sizing.  s_inodes_per_group cannot exceed the bits in one
 *      inode-bitmap block (8 x block_size), inode counts have to divide
 *      evenly over the groups, and the superblock's free counts have to
 *      agree with the group descriptors and the bitmaps.  The arithmetic is
 *      checked directly for 1TiB and the 32-bit block ceiling (too large to
 *      write in a unit test), and a real two-group image is written and
 *      parsed block by block.
 *
 *  A14 formatter diagnostics.  A refused request must name the constraint
 *      and both numbers ("need X, have Y"), the same way for all four
 *      formatters, with errno set to the class of failure. */
#include "../cfs.h"
#include "../cfs_ext4.h"
#include "scratch.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failed = 0;
#define CHK(cond, msg) do { \
    if (!(cond)) { failed++; fprintf(stderr, "  FAIL: %s\n", msg); } \
    else fprintf(stderr, "  OK %s\n", msg); \
} while (0)

/* ── little-endian readers for the raw metadata blocks ─────────── */
static uint16_t le16p(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32p(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Independent statement of ext4's sparse-super rule, used to cross-check
 * the formatter's free-block count. */
static int test_has_super(uint32_t g) {
    if (g <= 1) return 1;
    for (uint64_t b = 3; b <= g; b *= 3) if (b == g) return 1;
    for (uint64_t b = 5; b <= g; b *= 5) if (b == g) return 1;
    for (uint64_t b = 7; b <= g; b *= 7) if (b == g) return 1;
    return 0;
}

static unsigned bits_clear(const uint8_t *bm, uint32_t nbits) {
    unsigned n = 0;
    for (uint32_t i = 0; i < nbits; i++)
        if (!((bm[i / 8] >> (i % 8)) & 1u)) n++;
    return n;
}

static int padding_set(const uint8_t *bm, uint32_t from, uint32_t nbits) {
    for (uint32_t i = from; i < nbits; i++)
        if (!((bm[i / 8] >> (i % 8)) & 1u)) return 0;
    return 1;
}

/* ── A4: layout arithmetic ─────────────────────────────────────── */
static void check_plan(const CfsExt4Plan *p, const char *label) {
    char m[160];
    snprintf(m, sizeof m, "%s: block size 4096", label);
    CHK(p->block_size == 4096u, m);

    snprintf(m, sizeof m, "%s: groups == ceil(blocks/32768)", label);
    CHK(p->groups == (uint32_t)(((uint64_t)p->blocks + 32767u) / 32768u), m);

    snprintf(m, sizeof m, "%s: inodes-per-group fits the one-block bitmap", label);
    CHK(p->inodes_per_group > 0 &&
        p->inodes_per_group <= 8u * p->block_size, m);

    snprintf(m, sizeof m, "%s: inodes-per-group fits bg_free_inodes_count_lo", label);
    CHK(p->inodes_per_group <= 65535u, m);

    snprintf(m, sizeof m, "%s: s_inodes_count == ipg * groups", label);
    CHK((uint64_t)p->inodes_per_group * p->groups == p->inodes_count, m);

    snprintf(m, sizeof m, "%s: inode table blocks match inode size", label);
    CHK(p->itable_blocks ==
        (p->inodes_per_group * 256u + p->block_size - 1) / p->block_size, m);

    snprintf(m, sizeof m, "%s: GDT blocks match 32-byte descriptors", label);
    CHK(p->gdt_blocks ==
        (p->groups * 32u + p->block_size - 1) / p->block_size, m);

    snprintf(m, sizeof m, "%s: group 0 metadata layout", label);
    CHK(p->group0_used == 1u + p->gdt_blocks + 2u + p->itable_blocks + 1u, m);

    snprintf(m, sizeof m, "%s: last group fits its metadata", label);
    CHK(p->last_group == p->groups - 1 &&
        p->last_group_blocks >= 1 && p->last_group_blocks <= 32768u &&
        p->last_group_used <= p->last_group_blocks, m);

    snprintf(m, sizeof m, "%s: last group used matches its shape", label);
    if (p->groups == 1)
        CHK(p->last_group_used == p->group0_used, m);
    else
        CHK(p->last_group_used ==
            (test_has_super(p->last_group) ? 1u + p->gdt_blocks : 0u) +
            2u + p->itable_blocks, m);

    uint64_t sups = 0;
    for (uint32_t g = 0; g < p->groups; g++)
        if (test_has_super(g)) sups++;
    snprintf(m, sizeof m, "%s: free blocks equal blocks minus all metadata", label);
    CHK(p->free_blocks + sups * (1u + p->gdt_blocks) +
        (uint64_t)p->groups * (2u + p->itable_blocks) + 1u == p->blocks, m);

    snprintf(m, sizeof m, "%s: free blocks fit the superblock field", label);
    CHK(p->free_blocks <= p->blocks && p->free_blocks <= 0xFFFFFFFFULL, m);
}

static void test_plan_large(void) {
    CfsExt4Plan p;

    fprintf(stderr, "[A4.1] 1TiB layout arithmetic\n");
    memset(&p, 0, sizeof p);
    CHK(cfs_ext4_plan(1ULL << 40, &p) == 0, "1TiB plans");
    check_plan(&p, "1TiB");
    CHK(p.blocks == 268435456u, "1TiB is 268435456 blocks");
    CHK(p.groups == 8192u, "1TiB spans 8192 groups");
    CHK(p.inodes_per_group == 2048u, "1TiB uses 2048 inodes per group");
    CHK(p.inodes_count == 8192u * 2048u, "1TiB inode count is ipg * groups");
    CHK(p.itable_blocks == 128u, "1TiB inode table is 128 blocks per group");
    CHK(p.gdt_blocks == 64u, "1TiB GDT is 64 blocks");

    fprintf(stderr, "[A4.2] 32-bit block-count ceiling\n");
    /* 2^32 blocks is the largest s_blocks_count_lo can hold; without the
     * 64BIT feature 16TiB exactly has no representation. */
    memset(&p, 0, sizeof p);
    CHK(cfs_ext4_plan(0xFFFFFFFFULL * 4096ULL, &p) == 0,
        "4294967295 blocks plans");
    check_plan(&p, "2^32-1 blocks");
    CHK(p.blocks == 0xFFFFFFFFu, "ceiling size uses 4294967295 blocks");
    CHK(p.groups == 131072u, "ceiling size spans 131072 groups");
    CHK(p.inodes_count == 131072u * 2048u, "ceiling inode count fits 32 bits");
    CHK(p.gdt_blocks == 1024u, "ceiling GDT is 1024 blocks");
    CHK(p.group0_used == 1156u, "ceiling group 0 metadata is 1156 blocks");
    CHK(p.last_group_blocks == 32767u, "ceiling last group is one block short");

    fprintf(stderr, "[A4.3] sizes outside the 32-bit layout\n");
    errno = 0;
    CHK(cfs_ext4_plan(1ULL << 44, &p) == -1 && errno == EFBIG,
        "16TiB exactly is EFBIG (2^32 blocks do not fit)");
    CHK(p.request_blocks == (1ULL << 32), "16TiB reports 4294967296 requested blocks");
    errno = 0;
    CHK(cfs_ext4_plan(0xFFFFFFFFULL * 4096ULL + 4096ULL, &p) == -1 &&
        errno == EFBIG, "one block past the ceiling is EFBIG");
    errno = 0;
    CHK(cfs_ext4_plan(0, &p) == -1 && errno == ENOSPC,
        "zero size is ENOSPC");
    errno = 0;
    CHK(cfs_ext4_plan(4096, &p) == -1 && errno == ENOSPC,
        "one block cannot hold group 0 metadata");

    fprintf(stderr, "[A4.4] group-tail refusal names the group and the shortfall\n");
    errno = 0;
    CHK(cfs_ext4_plan((128ULL << 20) + 4096, &p) == -1 && errno == ENOSPC,
        "128MiB + one block cannot hold group 1");
    CHK(p.last_group == 1 && p.last_group_blocks == 1,
        "the refusal names group 1 with one block");
    CHK(p.last_group_used == 132,
        "group 1 needs 132 blocks (backup super + GDT + bitmaps + itable)");

    fprintf(stderr, "[A4.5] ordinary layouts\n");
    memset(&p, 0, sizeof p);
    CHK(cfs_ext4_plan(128ULL << 20, &p) == 0, "128MiB plans");
    check_plan(&p, "128MiB");
    CHK(p.groups == 1 && p.group0_used == 133, "128MiB is one 133-block group");
    CHK(p.free_blocks == 32768u - 133u, "128MiB free-block count");

    memset(&p, 0, sizeof p);
    CHK(cfs_ext4_plan((128ULL << 20) + (1ULL << 20), &p) == 0,
        "128MiB + 1MiB plans");
    check_plan(&p, "128MiB+1MiB");
    CHK(p.groups == 2 && p.last_group_blocks == 256,
        "the second group is 256 blocks");
}

/* ── A4: written image, superblock/GDT/bitmap cross-check ──────── */
static CFS *ext4_image(uint64_t size, char *path, size_t pathsz) {
    snprintf(path, pathsz, "%s", scratch_path("test_mkfs_ext4.cfs"));
    unlink(path);
    CFS *c = cfs_create(path);
    if (!c) return NULL;
    if (cfs_mkfs_ext4_at_time(c, 0, size, 1700000000u) != 0) {
        cfs_close(c);
        unlink(path);
        return NULL;
    }
    cfs_close(c);
    return cfs_open(path, CFS_RDONLY);
}

static void test_ext4_image(void) {
    const uint64_t size = (128ULL << 20) + (1ULL << 20);   /* 2 groups, last=256 */
    char path[600];
    CFS *c = ext4_image(size, path, sizeof path);
    fprintf(stderr, "[A4.6] written 2-group image: superblock and descriptors\n");
    CHK(c != NULL, "format and reopen 129MiB image");
    if (!c) return;

    CfsExt4Plan plan;
    CHK(cfs_ext4_plan(size, &plan) == 0, "plan the same image");

    uint8_t *sbraw = malloc(sizeof(Ext4Super));
    CHK(sbraw && cfs_block_read(c, sbraw, sizeof(Ext4Super), 1024) ==
        (ssize_t)sizeof(Ext4Super), "read superblock");
    Ext4Super sb;
    memcpy(&sb, sbraw, sizeof sb);
    free(sbraw);

    CHK(sb.s_magic == 0xEF53, "ext4 magic");
    CHK(sb.s_blocks_count_lo == plan.blocks, "s_blocks_count matches the plan");
    CHK(sb.s_blocks_per_group == 32768u, "s_blocks_per_group is 32768");
    CHK(sb.s_inodes_per_group == plan.inodes_per_group,
        "s_inodes_per_group matches the plan");
    CHK(sb.s_inodes_count == plan.inodes_count, "s_inodes_count matches the plan");
    CHK(sb.s_free_blocks_count_lo == (uint32_t)plan.free_blocks,
        "s_free_blocks_count matches the plan");
    CHK(sb.s_free_inodes_count == plan.inodes_count - 10u,
        "s_free_inodes_count is the inode count minus the reserved ten");
    CHK(sb.s_inodes_per_group <= 8u * 4096u,
        "on-disk ipg fits one inode-bitmap block");

    uint8_t *gdt = malloc(4096);
    CHK(gdt && cfs_block_read(c, gdt, 4096, 4096) == 4096, "read group descriptors");

    uint64_t sum_free_blocks = 0, sum_free_inodes = 0;
    uint8_t *bb = malloc(4096), *ib = malloc(4096);
    int all_ok = bb && ib;
    for (uint32_t g = 0; g < plan.groups && all_ok; g++) {
        const uint8_t *d = gdt + (size_t)g * 32;
        uint32_t bmp  = le32p(d + 0);
        uint32_t ibmp = le32p(d + 4);
        uint32_t itab = le32p(d + 8);
        uint32_t freeb = le16p(d + 12);
        uint32_t freei = le16p(d + 14);
        uint32_t gstart = g * 32768u;
        uint32_t gblocks = plan.blocks - gstart < 32768u ?
                           plan.blocks - gstart : 32768u;
        uint32_t meta = (g == 0) ? 1u + plan.gdt_blocks
                                 : gstart + (test_has_super(g) ?
                                     1u + plan.gdt_blocks : 0u);
        uint32_t used = (g == 0) ? plan.group0_used :
                        (test_has_super(g) ? 1u + plan.gdt_blocks : 0u) +
                        2u + plan.itable_blocks;

        if (bmp != meta || ibmp != meta + 1 || itab != meta + 2) {
            fprintf(stderr, "  FAIL: group %u metadata placement\n", g);
            failed++; all_ok = 0; break;
        }
        if (freeb != gblocks - used) {
            fprintf(stderr, "  FAIL: group %u bg_free_blocks_count %u != %u\n",
                    g, freeb, gblocks - used);
            failed++; all_ok = 0; break;
        }
        if (freei != (g == 0 ? plan.inodes_per_group - 10u
                             : plan.inodes_per_group)) {
            fprintf(stderr, "  FAIL: group %u bg_free_inodes_count %u\n", g, freei);
            failed++; all_ok = 0; break;
        }
        if (cfs_block_read(c, bb, 4096, (off_t)bmp * 4096) != 4096 ||
            cfs_block_read(c, ib, 4096, (off_t)ibmp * 4096) != 4096) {
            fprintf(stderr, "  FAIL: group %u bitmap read\n", g);
            failed++; all_ok = 0; break;
        }
        if (bits_clear(bb, gblocks) != freeb) {
            fprintf(stderr, "  FAIL: group %u block bitmap disagrees with descriptor\n", g);
            failed++; all_ok = 0; break;
        }
        if (!padding_set(bb, gblocks, 32768u)) {
            fprintf(stderr, "  FAIL: group %u block-bitmap padding\n", g);
            failed++; all_ok = 0; break;
        }
        if (bits_clear(ib, plan.inodes_per_group) != freei) {
            fprintf(stderr, "  FAIL: group %u inode bitmap disagrees with descriptor\n", g);
            failed++; all_ok = 0; break;
        }
        if (!padding_set(ib, plan.inodes_per_group, 32768u)) {
            fprintf(stderr, "  FAIL: group %u inode-bitmap padding\n", g);
            failed++; all_ok = 0; break;
        }
        if (g == 0) {
            /* inodes 1..10 are reserved; the bitmap also marks them used */
            int reserved_set = 1;
            for (uint32_t i = 0; i < 10; i++)
                if (!((ib[i / 8] >> (i % 8)) & 1u)) reserved_set = 0;
            if (!reserved_set) {
                fprintf(stderr, "  FAIL: reserved inodes are not marked used\n");
                failed++; all_ok = 0; break;
            }
        }
        sum_free_blocks += freeb;
        sum_free_inodes += freei;
    }
    free(bb);
    free(ib);
    CHK(all_ok, "every group descriptor matches its bitmaps and the plan");
    CHK(sum_free_blocks == sb.s_free_blocks_count_lo,
        "group free-block counts sum to the superblock");
    CHK(sum_free_inodes == sb.s_free_inodes_count,
        "group free-inode counts sum to the superblock");

    fprintf(stderr, "[A4.7] backup superblock and descriptor table (group 1)\n");
    uint8_t *bsb_raw = malloc(sizeof(Ext4Super));
    uint64_t g1_off = (uint64_t)32768u * 4096u;
    CHK(bsb_raw && cfs_block_read(c, bsb_raw, sizeof(Ext4Super),
                                  (off_t)(g1_off + 1024)) ==
        (ssize_t)sizeof(Ext4Super), "read group 1 backup superblock");
    if (bsb_raw) {
        Ext4Super bsb;
        memcpy(&bsb, bsb_raw, sizeof bsb);
        CHK(bsb.s_magic == 0xEF53, "backup superblock magic");
        CHK(bsb.s_block_group_nr == 1, "backup superblock names group 1");
        CHK(bsb.s_blocks_count_lo == sb.s_blocks_count_lo &&
            bsb.s_inodes_count == sb.s_inodes_count &&
            bsb.s_inodes_per_group == sb.s_inodes_per_group,
            "backup superblock agrees with the primary");
        free(bsb_raw);
    }
    uint8_t *gdt_copy = malloc(4096);
    CHK(gdt_copy && cfs_block_read(c, gdt_copy, 4096,
                                   (off_t)(g1_off + 4096)) == 4096,
        "read group 1 backup GDT");
    CHK(gdt_copy && !memcmp(gdt_copy, gdt, 4096),
        "backup GDT is byte-identical to the primary");
    free(gdt_copy);

    fprintf(stderr, "[A4.8] root inode and directory\n");
    uint32_t itab0 = 1u + plan.gdt_blocks + 2u;
    uint32_t root_b = plan.group0_used - 1u;
    Ext4Inode ri;
    CHK(cfs_block_read(c, &ri, sizeof ri,
                       (off_t)((uint64_t)itab0 * 4096 + 256)) ==
        (ssize_t)sizeof ri, "read root inode");
    CHK(ri.i_mode == 0x41ED, "root inode mode is a directory");
    CHK(ri.i_block[5] == root_b, "root extent points at the planned block");
    uint8_t *root = malloc(4096);
    CHK(root && cfs_block_read(c, root, 4096, (off_t)root_b * 4096) == 4096,
        "read root directory block");
    if (root) {
        CHK(le32p(root) == 2 && root[6] == 1 && root[8] == '.',
            "root directory starts with .");
        CHK(le32p(root + 12) == 2 && root[18] == 2 &&
            root[20] == '.' && root[21] == '.', "root directory continues with ..");
        free(root);
    }
    free(gdt);
    cfs_close(c);
    unlink(path);
}

/* ── A14: refusal diagnostics ──────────────────────────────────── */
static FILE *cap_file;
static int   cap_saved = -1;
static char  cap_buf[8192];

static void cap_begin(void) {
    fflush(stderr);
    cap_file = tmpfile();
    if (!cap_file) return;
    cap_saved = dup(fileno(stderr));
    dup2(fileno(cap_file), fileno(stderr));
}

static const char *cap_end(void) {
    if (!cap_file) return "";
    fflush(stderr);
    if (cap_saved >= 0) { dup2(cap_saved, fileno(stderr)); close(cap_saved); }
    cap_saved = -1;
    fseek(cap_file, 0, SEEK_SET);
    size_t n = fread(cap_buf, 1, sizeof cap_buf - 1, cap_file);
    cap_buf[n] = 0;
    fclose(cap_file);
    cap_file = NULL;
    return cap_buf;
}

static CFS *cap_cfs;

static int fail_ext4_large(CFS *c)    { return cfs_mkfs_ext4(c, 1ULL << 44); }
static int fail_ext4_group(CFS *c)    { return cfs_mkfs_ext4(c, (128ULL << 20) + 4096); }
static int fail_ext4_tiny(CFS *c)     { return cfs_mkfs_ext4(c, 262144); }
static int fail_fat_small(CFS *c)     { return cfs_mkfs_fat32(c, 32ULL << 20); }
static int fail_fat_large(CFS *c)     { return cfs_mkfs_fat32(c, (2ULL << 40) + 512); }
static int fail_fat_align(CFS *c)     { return cfs_mkfs_fat32_at(c, 1, 64ULL << 20); }
static int fail_exfat_spc(CFS *c)     { return cfs_mkfs_exfat_at_spc(c, 0, 64ULL << 20, 3); }
static int fail_exfat_spc_max(CFS *c) { return cfs_mkfs_exfat_at_spc(c, 0, 64ULL << 20, 65537); }
static int fail_exfat_heap(CFS *c)    { return cfs_mkfs_exfat(c, 26 * 512); }
static int fail_exfat_tiny(CFS *c)    { return cfs_mkfs_exfat(c, 4096); }
static int fail_exfat_large(CFS *c)   { return cfs_mkfs_exfat(c, 1ULL << 58); }
static int fail_swap_small(CFS *c)    { return cfs_mkfs_swap(c, 4096); }
static int fail_swap_large(CFS *c)    { return cfs_mkfs_swap(c, (1ULL << 44) + 4096); }
static int fail_swap_align(CFS *c)    { return cfs_mkfs_swap_at(c, 512, 1ULL << 20); }
static int fail_null(CFS *c)          { (void)c; return cfs_mkfs_ext4(NULL, 1ULL << 20); }

static void expect_fail(const char *label, int (*fn)(CFS *), int want_errno,
                        const char *n1, const char *n2) {
    errno = 0;
    cap_begin();
    int rc = fn(cap_cfs);
    const char *msg = cap_end();
    int e = errno;
    char m[256];

    snprintf(m, sizeof m, "%s: refused", label);
    CHK(rc == -1, m);
    snprintf(m, sizeof m, "%s: errno %d (want %d)", label, e, want_errno);
    CHK(e == want_errno, m);
    snprintf(m, sizeof m, "%s: message names the constraint ('%.60s')", label, n1);
    CHK(strstr(msg, n1) != NULL, m);
    if (n2) {
        snprintf(m, sizeof m, "%s: message carries the numbers ('%.60s')", label, n2);
        CHK(strstr(msg, n2) != NULL, m);
    }
    snprintf(m, sizeof m, "%s: message has the shared prefix", label);
    CHK(strstr(msg, "cfs: mkfs ") == msg, m);
}

static void test_diagnostics(void) {
    fprintf(stderr, "[A14.1] ext4 refusals\n");
    expect_fail("ext4 too large", fail_ext4_large, EFBIG,
                "size is past the 32-bit block count",
                "need 4294967295 blocks, have 4294967296 blocks");
    expect_fail("ext4 tail group", fail_ext4_group, ENOSPC,
                "block group 1 metadata does not fit",
                "need 132 blocks, have 1 blocks");
    expect_fail("ext4 too small", fail_ext4_tiny, ENOSPC,
                "block group 0 metadata does not fit",
                "need 133 blocks, have 64 blocks");

    fprintf(stderr, "[A14.2] FAT32 refusals\n");
    expect_fail("fat32 too small", fail_fat_small, ENOSPC,
                "volume too small for FAT32",
                "need 34603008 bytes, have 33554432 bytes");
    expect_fail("fat32 too large", fail_fat_large, EFBIG,
                "past the 32-bit sector count",
                "need 4294967295 sectors, have 4294967297 sectors");
    expect_fail("fat32 misaligned start", fail_fat_align, EINVAL,
                "partition start must be 512-byte aligned",
                "have offset 1");

    fprintf(stderr, "[A14.3] exFAT refusals\n");
    expect_fail("exfat non-power-of-two cluster", fail_exfat_spc, EINVAL,
                "sectors per cluster must be a power of two", "have 3");
    expect_fail("exfat cluster too large", fail_exfat_spc_max, EINVAL,
                "exceed the 32 MiB cluster limit",
                "need 65536 sectors, have 65537 sectors");
    expect_fail("exfat heap collision", fail_exfat_heap, ENOSPC,
                "cluster heap cannot hold",
                "need 14 clusters, have 1 clusters");
    expect_fail("exfat too small", fail_exfat_tiny, ENOSPC,
                "volume too small for the boot region and FAT",
                "need 26 sectors, have 8 sectors");
    expect_fail("exfat too large", fail_exfat_large, EFBIG,
                "cluster count exceeds the 32-bit window",
                "need 4294967285 clusters");

    fprintf(stderr, "[A14.4] swap refusals\n");
    expect_fail("swap too small", fail_swap_small, ENOSPC,
                "area too small for a swap header",
                "need 40960 bytes, have 4096 bytes");
    expect_fail("swap too large", fail_swap_large, EFBIG,
                "past the 32-bit page count",
                "need 17592186044416 bytes, have 17592186048512 bytes");
    expect_fail("swap misaligned start", fail_swap_align, EINVAL,
                "partition start must be 4096-byte aligned",
                "have offset 512");

    fprintf(stderr, "[A14.5] null container\n");
    expect_fail("ext4 null", fail_null, EINVAL, "no container", NULL);
}

static void test_success_paths(void) {
    fprintf(stderr, "[A14.6] accepted requests still format\n");
    char path[600];
    snprintf(path, sizeof path, "%s", scratch_path("test_mkfs_ok.cfs"));
    unlink(path);
    CFS *c = cfs_create(path);
    CHK(c != NULL, "create scratch container");
    if (!c) return;
    CHK(cfs_mkfs_ext4(c, 128ULL << 20) == 0, "ext4 128MiB accepted");
    CHK(cfs_mkfs_fat32(c, 64ULL << 20) == 0, "fat32 64MiB accepted");
    CHK(cfs_mkfs_exfat(c, 16ULL << 20) == 0, "exfat 16MiB accepted");
    CHK(cfs_mkfs_swap(c, 1ULL << 20) == 0, "swap 1MiB accepted");
    cfs_close(c);
    unlink(path);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    cap_cfs = cfs_create(scratch_path("test_mkfs_diag.cfs"));
    CHK(cap_cfs != NULL, "create diagnostics scratch container");

    test_plan_large();
    test_ext4_image();
    if (cap_cfs) {
        test_diagnostics();
        cfs_close(cap_cfs);
        unlink(scratch_path("test_mkfs_diag.cfs"));
    }
    test_success_paths();

    fprintf(stderr, "\n=== %d failures ===\n", failed);
    return failed ? 1 : 0;
}
