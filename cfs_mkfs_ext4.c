/* cfs_mkfs_ext4 — Self-contained ext4 formatter.
 * Builds the entire metadata in memory, writes once via cfs_block_write. */

#include "cfs.h"
#include "cfs_format.h"
#include "cfs_ext4.h"
#include "cfs_mkfs_diag.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

/* 4KiB blocks throughout.  Two limits come straight out of the format:
 *
 *  - a block group holds at most 8 x block_size blocks (EXT4_BPG = 32768),
 *    which is what keeps the block bitmap inside one block;
 *  - an inode bitmap is one block, so s_inodes_per_group can never exceed
 *    8 x block_size = 32768 bits.  bg_free_inodes_count_lo is 16 bits as
 *    well, and e2fsprogs caps inodes-per-group at the bitmap size already.
 *    EXT4_IPG stays well inside both; the assertions below make sure a
 *    future change cannot silently cross either line. */
#define EXT4_BLOCK_SIZE 4096u
#define EXT4_BPG        (8u * EXT4_BLOCK_SIZE)      /* blocks per group */
#define EXT4_IPG        2048u                       /* inodes per group */
#define EXT4_IPG_MAX    (8u * EXT4_BLOCK_SIZE)      /* one inode-bitmap block */
#define EXT4_IPG_U16    65535u                      /* bg_free_inodes_count_lo */

_Static_assert(EXT4_BPG == 32768u, "4KiB blocks hold 32768 blocks per group");
_Static_assert(EXT4_INODE_SIZE == 256u, "inode table arithmetic assumes 256-byte inodes");
_Static_assert(EXT4_IPG <= EXT4_IPG_MAX, "inode bitmap is a single block");
_Static_assert(EXT4_IPG <= EXT4_IPG_U16, "bg_free_inodes_count_lo is 16 bits");
_Static_assert(EXT4_IPG % 8 == 0, "inode bitmap padding is byte aligned");
_Static_assert(EXT4_BPG % 8 == 0, "block bitmap padding is byte aligned");

/* Sparse-super rule: group 0, group 1, and groups that are powers of 3, 5
 * or 7 carry a backup superblock and group descriptor table.  A group that
 * needs one starts with [super][GDT] before its own bitmaps. */
static int ext4_has_super(uint32_t g) {
    if (g <= 1) return 1;
    for (uint64_t b = 3; b <= g; b *= 3) if (b == g) return 1;
    for (uint64_t b = 5; b <= g; b *= 5) if (b == g) return 1;
    for (uint64_t b = 7; b <= g; b *= 7) if (b == g) return 1;
    return 0;
}

/* Compute the whole group layout without touching a device.  The formatter
 * calls this once and then only writes what the plan describes; the tests
 * call it with 1TiB and the 32-bit ceiling, sizes whose group tables are
 * too expensive to write just to check the arithmetic.
 *
 * The one consistency rule that matters here: every group has exactly
 * s_inodes_per_group inodes (inode numbers are ino/ipg), so
 * s_inodes_count must be ipg * groups, and every group's inode bitmap
 * holds ipg bits.  The block side is analogous: each group owns
 * s_blocks_per_group blocks (the last one may be shorter), its block bitmap
 * holds one bit per block, and the bits past the group's real length are
 * set so e2fsck does not read them as free blocks. */
int cfs_ext4_plan(uint64_t size, CfsExt4Plan *out) {
    if (!out) { errno = EINVAL; return -1; }
    memset(out, 0, sizeof(*out));
    out->block_size = EXT4_BLOCK_SIZE;
    out->request_blocks = size / EXT4_BLOCK_SIZE;

    if (out->request_blocks == 0) { errno = ENOSPC; return -1; }
    /* s_blocks_count_lo is 32 bits (the 64BIT feature is not set), so a
     * filesystem of 2^32 blocks or more has no representable size.  Reject
     * it before the cast: truncating made a 16TiB request look like 0. */
    if (out->request_blocks > UINT32_MAX) { errno = EFBIG; return -1; }

    uint32_t blocks = (uint32_t)out->request_blocks;
    /* 64-bit arithmetic: blocks + EXT4_BPG - 1 overflows 32 bits when
     * blocks is near the 2^32 ceiling, and the wrapped quotient made a
     * 16TiB-minus-one-block filesystem plan zero groups (s_inodes_count 0,
     * an empty descriptor table) instead of 131072 groups. */
    uint32_t groups = (uint32_t)(((uint64_t)blocks + EXT4_BPG - 1) /
                                 EXT4_BPG);
    uint32_t ipg    = EXT4_IPG;
    /* Kept as a runtime check as well as a static assertion: if inodes per
     * group ever becomes size-dependent, crossing either limit is refused
     * rather than written into a field that cannot hold it. */
    if (ipg == 0 || ipg > EXT4_IPG_MAX || ipg > EXT4_IPG_U16) {
        errno = EINVAL;
        return -1;
    }
    uint64_t ic = (uint64_t)ipg * groups;
    if (ic > UINT32_MAX) { errno = EFBIG; return -1; }

    uint32_t itab_b = (uint32_t)(((uint64_t)ipg * EXT4_INODE_SIZE +
                                  EXT4_BLOCK_SIZE - 1) / EXT4_BLOCK_SIZE);
    uint32_t gdt_b  = (uint32_t)(((uint64_t)groups * 32 +
                                  EXT4_BLOCK_SIZE - 1) / EXT4_BLOCK_SIZE);
    /* group 0: [0] superblock, [1..gdt_b] descriptors, block bitmap, inode
     * bitmap, inode table, root directory. */
    uint32_t g0_used = 1 + gdt_b + 2 + itab_b + 1;
    if (g0_used > EXT4_BPG) { errno = EINVAL; return -1; }

    uint32_t last = groups - 1;
    uint32_t last_blocks = blocks - last * EXT4_BPG;   /* 1..EXT4_BPG */
    uint32_t last_used;
    if (groups == 1) {
        /* Group 0 is the last group and carries the root directory too. */
        last_used = g0_used;
    } else {
        last_used = (uint32_t)(ext4_has_super(last) ? 1 + gdt_b : 0) +
                    2 + itab_b;
    }
    if (last_used > last_blocks) {
        out->last_group        = last;
        out->last_group_blocks = last_blocks;
        out->last_group_used   = last_used;
        errno = ENOSPC;
        return -1;
    }

    out->blocks           = blocks;
    out->groups           = groups;
    out->inodes_per_group = ipg;
    out->inodes_count     = (uint32_t)ic;
    out->itable_blocks    = itab_b;
    out->gdt_blocks       = gdt_b;
    out->group0_used      = g0_used;
    out->last_group       = last;
    out->last_group_blocks= last_blocks;
    out->last_group_used  = last_used;

    /* Every group contributes 2 bitmaps + its inode table; every group with
     * a backup superblock also contributes the superblock and a full GDT;
     * group 0 additionally contributes the root directory block. */
    uint64_t sups = 0;
    for (uint32_t g = 0; g < groups; g++)
        if (ext4_has_super(g)) sups++;
    uint64_t used = sups * (1 + gdt_b) +
                    (uint64_t)groups * (2 + itab_b) + 1;
    if (used > blocks) { errno = ENOSPC; return -1; }   /* cannot happen after the check above */
    out->free_blocks = blocks - used;
    return 0;
}

/* Deterministic UUID: seeded by the filesystem's own timestamp, size and
 * location instead of the clock and pid.  Two identical images must be
 * byte-identical, and a UUID derived from time() breaks that. */
static void uuid_gen(uint8_t out[16], uint32_t t, uint64_t size, uint64_t base) {
    uint64_t h = 1469598103934665603ULL;
    h = (h ^ (uint64_t)t)    * 1099511628211ULL;
    h = (h ^ size)           * 1099511628211ULL;
    h = (h ^ base)           * 1099511628211ULL;
    uint64_t h2 = h * 1099511628211ULL ^ (size >> 32) ^ (base << 16);
    memset(out, 0, 16);
    memcpy(out, &h, 8); memcpy(out + 8, &h2, 8);
    out[6] = (out[6] & 0x0F) | 0x40;
    out[8] = (out[8] & 0x3F) | 0x80;
}

int cfs_mkfs_ext4(CFS *c, uint64_t disk_sz) {
    return cfs_mkfs_ext4_at(c, 0, disk_sz);
}

int cfs_mkfs_ext4_at(CFS *c, uint64_t base_off, uint64_t size) {
    return cfs_mkfs_ext4_at_time(c, base_off, size, (uint32_t)time(NULL));
}

/* Same formatter with the filesystem's timestamp supplied by the caller.  The
 * installer passes the ISO's volume date, so the same ISO always produces the
 * same image (the plain mkfs command passes the current time, as mkfs does). */
int cfs_mkfs_ext4_at_time(CFS *c, uint64_t base_off, uint64_t size, uint32_t t) {
    if (!c) { errno = EINVAL; CFS_MKFS_MSG("ext4", "no container\n"); return -1; }

    /* Refuse what the format cannot encode before touching the device: a
     * plan failure here leaves the container exactly as it was found. */
    CfsExt4Plan plan;
    if (cfs_ext4_plan(size, &plan) != 0) {
        int e = errno;
        if (e == EFBIG) {
            cfs_mkfs_need_have("ext4", "size is past the 32-bit block count",
                               UINT32_MAX, "blocks",
                               plan.request_blocks, "blocks");
            CFS_MKFS_MSG("ext4", "           (%llu bytes is more than the "
                         "17592186040320-byte maximum)\n",
                         (unsigned long long)size);
        } else if (e == ENOSPC && plan.request_blocks == 0) {
            cfs_mkfs_need_have("ext4", "size is smaller than one block",
                               EXT4_BLOCK_SIZE, "bytes", size, "bytes");
        } else if (e == ENOSPC) {
            char what[80];
            snprintf(what, sizeof(what),
                     "block group %u metadata does not fit",
                     plan.last_group);
            cfs_mkfs_need_have("ext4", what,
                               plan.last_group_used, "blocks",
                               plan.last_group_blocks, "blocks");
            CFS_MKFS_MSG("ext4", "           (group %u has %llu bytes; the "
                         "formatter needs %u blocks)\n", plan.last_group,
                         (unsigned long long)plan.last_group_blocks *
                             EXT4_BLOCK_SIZE, plan.last_group_used);
        } else {
            CFS_MKFS_MSG("ext4", "cannot lay out a %llu-byte filesystem\n",
                         (unsigned long long)size);
        }
        errno = e;
        return -1;
    }
    if (base_off > UINT64_MAX - size) {
        errno = EFBIG;
        cfs_mkfs_need_have("ext4", "partition start plus size overflows",
                           UINT64_MAX - base_off, "bytes", size, "bytes");
        return -1;
    }

    const uint32_t bs = plan.block_size;
    uint32_t bc      = plan.blocks;
    uint32_t groups  = plan.groups;
    uint32_t ipg     = plan.inodes_per_group;
    uint32_t ic      = plan.inodes_count;
    uint32_t itab_b  = plan.itable_blocks;
    /* Without the 64bit feature the descriptors are 32 bytes each — the
     * s_desc_size field is only honoured when 64bit is set, so spacing them
     * 64 wide makes every group past the first read half of the descriptor
     * before it (which is how group 1's bitmap "became" block 0). */
    uint32_t dsz     = 32;
    uint32_t gdt_b   = plan.gdt_blocks;
    /* group 0: [0] superblock, [1..gdt_b] descriptors, then its own bitmaps
     * and inode table, then the root directory */
    uint32_t bmp_b   = 1 + gdt_b;
    uint32_t ibmp_b  = bmp_b + 1;
    uint32_t itab0_b = ibmp_b + 1;
    uint32_t root_b  = itab0_b + itab_b;
    uint32_t g0_used = plan.group0_used;                /* blocks 0..root_b */
    uint32_t meta_sz = g0_used * bs;

    /* Establish the capacity BEFORE the first write.  The declared size is a
     * hard limit (cfs_block_write refuses anything past it), so a formatter
     * that wrote first and resized at the end would have every write
     * refused — the CLI path only worked because cfs-tool resized for it. */
    /* Grow to fit, but never pass a size below the current capacity: resize
     * is grow-only (a smaller request is refused), and the caller may have
     * declared a device slightly larger than this partition — the GPT tail
     * reserves 34 sectors for the backup table. */
    if (cfs_block_size(c) < base_off + size &&
        cfs_block_resize(c, base_off + size) != 0) {
        int e = errno;
        CFS_MKFS_MSG("ext4", "cannot grow the device to %llu bytes: %s\n",
                     (unsigned long long)(base_off + size), strerror(e));
        errno = e;
        return -1;
    }

    uint8_t *img = calloc(1, meta_sz);
    if (!img) {
        errno = ENOMEM;
        CFS_MKFS_MSG("ext4", "out of memory for %u bytes of metadata\n", meta_sz);
        return -1;
    }

    uint64_t free_b = 0;
    for (uint32_t g = 0; g < groups; g++) {
        uint32_t gstart  = g * EXT4_BPG;
        uint32_t gblocks = bc - gstart < EXT4_BPG ? bc - gstart : EXT4_BPG;
        uint32_t used    = (g == 0) ? g0_used
                         : (ext4_has_super(g) ? 1 + gdt_b : 0) + 2 + itab_b;
        if (used > gblocks) {
            /* cfs_ext4_plan() already rejected this; keep the belt-and-braces
             * check so a future layout change cannot write a descriptor whose
             * free count underflows. */
            char what[80];
            snprintf(what, sizeof(what),
                     "block group %u metadata does not fit", g);
            cfs_mkfs_need_have("ext4", what, used, "blocks",
                               gblocks, "blocks");
            free(img);
            errno = ENOSPC;
            return -1;
        }
        free_b += gblocks - used;
    }

    /* Superblock at offset 1024 */
    Ext4Super sb; memset(&sb, 0, sizeof(sb));
    sb.s_inodes_count      = ic;
    sb.s_blocks_count_lo   = bc;
    sb.s_free_blocks_count_lo = (uint32_t)free_b;
    /* inodes 1..10 are reserved (s_first_ino); 2 is the root directory */
    sb.s_free_inodes_count = ic - 10;
    sb.s_first_data_block  = 0;
    sb.s_log_block_size    = 2; /* 4KB */
    sb.s_log_cluster_size  = 2;
    sb.s_blocks_per_group  = EXT4_BPG;
    sb.s_clusters_per_group = EXT4_BPG;   /* must equal blocks_per_group; 0 makes
                                           * e2fsck call the superblock corrupt
                                           * before it looks at anything else */
    sb.s_inodes_per_group  = ipg;
    sb.s_magic       = 0xEF53;
    sb.s_state       = 1;   /* EXT4_VALID_FS — no journal, clean state */
    sb.s_errors      = 1;
    sb.s_creator_os  = 0;
    sb.s_rev_level   = 1;
    sb.s_first_ino   = 11;  /* first non-reserved inode (dynamic rev) */
    sb.s_inode_size  = 256;
    sb.s_min_extra_isize  = 32;
    sb.s_want_extra_isize = 32;
    sb.s_block_group_nr = 0;
    /* compat = EXT_ATTR only. HAS_JOURNAL was set but no journal inode
     * exists — kernels reject such a mount. No-journal (ext2-style)
     * filesystem is fully mountable by ext4. */
    sb.s_feature_compat   = 0x0008;
    sb.s_feature_incompat = 0x0002 | 0x0040;
    /* ro_compat bits must all be defined features: an undefined bit makes
     * e2fsck refuse the filesystem outright ("unsupported feature"). */
    sb.s_feature_ro_compat= 0x0001 | 0x0002 | 0x0008 | 0x0020 | 0x0040;
    uuid_gen(sb.s_uuid, t, size, base_off);
    snprintf(sb.s_volume_name, 16, "cfs-disk");
    sb.s_desc_size   = 32;
    sb.s_mkfs_time   = t;
    sb.s_flags       = 0x0002;
    memcpy(img + 1024, &sb, sizeof(sb));

    /* One descriptor per group (32 bytes each — see dsz above) */
    for (uint32_t g = 0; g < groups; g++) {
        uint32_t gstart  = g * EXT4_BPG;
        uint32_t gblocks = bc - gstart < EXT4_BPG ? bc - gstart : EXT4_BPG;
        uint32_t used    = (g == 0) ? g0_used
                         : (ext4_has_super(g) ? 1 + gdt_b : 0) + 2 + itab_b;
        uint32_t meta = (g == 0) ? 1 + gdt_b : gstart + (ext4_has_super(g) ? 1 + gdt_b : 0);
        Ext4BgDesc bgd; memset(&bgd, 0, sizeof(bgd));
        bgd.bg_block_bitmap_lo = (g == 0) ? bmp_b  : meta;
        bgd.bg_inode_bitmap_lo = (g == 0) ? ibmp_b : meta + 1;
        bgd.bg_inode_table_lo  = (g == 0) ? itab0_b : meta + 2;
        bgd.bg_free_blocks_count_lo = (uint16_t)(gblocks - used);
        bgd.bg_free_inodes_count_lo = (uint16_t)(g == 0 ? ipg - 10 : ipg);
        bgd.bg_used_dirs_count = (g == 0) ? 1 : 0;
        memcpy(img + (uint64_t)bs + (uint64_t)g * dsz, &bgd, dsz);
    }

    /* Group 0 block bitmap: its metadata + the root directory, then padding */
    for (uint32_t i = 0; i < g0_used; i++)
        img[bmp_b * bs + i / 8] |= (uint8_t)(1 << (i % 8));
    for (uint32_t i = (groups == 1 ? bc : EXT4_BPG); i < bs * 8; i++)
        img[bmp_b * bs + i / 8] |= (uint8_t)(1 << (i % 8));

    /* Group 0 inode bitmap: reserved inodes 1..10, then padding */
    img[ibmp_b * bs + 0] = 0xFF;   /* inodes 1..8 */
    img[ibmp_b * bs + 1] = 0x03;   /* inodes 9,10 */
    for (uint32_t i = ipg; i < bs * 8; i++)
        img[ibmp_b * bs + i / 8] |= (uint8_t)(1 << (i % 8));

    /* Root inode (inode 2 = index 1) in group 0's inode table */
    Ext4Inode ri; memset(&ri, 0, sizeof(ri));
    ri.i_mode       = 0x41ED;
    ri.i_size_lo    = bs;
    ri.i_links_count= 2;
    ri.i_flags      = 0x00080000;
    ri.i_extra_isize= 32;
    uint64_t now = (uint64_t)t;
    ri.i_atime = (uint32_t)now; ri.i_ctime = (uint32_t)now;
    ri.i_mtime = (uint32_t)now; ri.i_crtime = (uint32_t)now;
    ri.i_blocks_lo = (bs + 511) / 512;
    /* Extent header: magic | entries=1, max=4, depth=0, gen=0 */
    ri.i_block[0] = 0xF30A | (1u << 16);
    ri.i_block[1] = 4;
    ri.i_block[2] = 0;
    /* Extent entry: ee_block=0, ee_len=1, ee_start_hi=0, ee_start_lo=root_b */
    ri.i_block[3] = 0;
    ri.i_block[4] = 1;
    ri.i_block[5] = root_b;
    memcpy(img + itab0_b * bs + 1 * 256, &ri, sizeof(ri));

    /* Root directory at root_b */
    Ext4DirEntry *d1 = (Ext4DirEntry*)(img + root_b * bs);
    d1->inode = 2; d1->rec_len = 12; d1->name_len = 1; d1->file_type = 2; d1->name[0] = '.';
    Ext4DirEntry *d2 = (Ext4DirEntry*)(img + root_b * bs + 12);
    d2->inode = 2; d2->rec_len = (uint16_t)(bs - 12); d2->name_len = 2;
    d2->file_type = 2; d2->name[0] = '.'; d2->name[1] = '.';

    /* Write group 0's metadata at the partition base.  img stays alive: the
     * descriptor block is copied into every backup GDT below. */
    int rc = cfs_block_write(c, img, meta_sz, (off_t)base_off);
    if (rc != 0) {
        int e = errno;
        CFS_MKFS_MSG("ext4", "write of group 0 metadata at %llu failed: %s\n",
                     (unsigned long long)base_off, strerror(e));
        free(img);
        errno = e;
        return -1;
    }

    /* Every other group: optional backup superblock + GDT, then its own
     * bitmaps.  The inode table is left as a hole — the block layer reads
     * holes back as zeros, which is what a fresh inode table holds. */
    /* buffer must hold [backup super][backup GDT][block bitmap][inode bitmap] */
    uint32_t gsz = ((1 + gdt_b) + 2) * bs;
    uint8_t *gb = calloc(1, (size_t)gsz);
    if (!gb) {
        errno = ENOMEM;
        CFS_MKFS_MSG("ext4", "out of memory for %u bytes of group metadata\n",
                     gsz);
        free(img);
        return -1;
    }
    for (uint32_t g = 1; g < groups; g++) {
        uint32_t gstart  = g * EXT4_BPG;
        uint32_t gblocks = bc - gstart < EXT4_BPG ? bc - gstart : EXT4_BPG;
        int sup = ext4_has_super(g);
        uint32_t meta = (uint32_t)(sup ? 1 + gdt_b : 0);
        memset(gb, 0, gsz);
        if (sup) {                      /* backup superblock + descriptor table */
            Ext4Super bsb = sb;
            bsb.s_block_group_nr = (uint16_t)g;
            memcpy(gb + 1024, &bsb, sizeof(bsb));
            memcpy(gb + bs, img + bs, (size_t)gdt_b * bs);
        }
        /* its own bitmaps sit after the backup, indexed within the group */
        for (uint32_t i = 0; i < meta + 2 + itab_b; i++)
            gb[meta * bs + i / 8] |= (uint8_t)(1 << (i % 8));
        for (uint32_t i = gblocks; i < bs * 8; i++)
            gb[meta * bs + i / 8] |= (uint8_t)(1 << (i % 8));
        for (uint32_t i = ipg; i < bs * 8; i++)
            gb[(meta + 1) * bs + i / 8] |= (uint8_t)(1 << (i % 8));
        if (cfs_block_write(c, gb, (meta + 2) * bs,
                            (off_t)(base_off + (uint64_t)gstart * bs)) != 0) {
            int e = errno;
            CFS_MKFS_MSG("ext4", "write of block group %u metadata failed: %s\n",
                         g, strerror(e));
            free(gb);
            free(img);
            errno = e;
            return -1;
        }
    }
    free(gb);
    free(img);

    return 0;   /* the capacity was set before the first write */
}
