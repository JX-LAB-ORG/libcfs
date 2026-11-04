/* cfs_ext4_fs.c — read-only ext2/3/4 driver on a device range.
 *
 * The on-disk structures come from cfs_ext4.h (the same ones the formatter
 * and installer write).  Everything is little-endian and read through
 * cfs_block_read() at (base + fs offset); nothing is ever written.
 *
 * Layout assumptions that are validated at open:
 *   - block size from s_log_block_size (1024 << n);
 *   - the primary group descriptor table follows the superblock
 *     (first_data_block + 1) and holds s_desc_size bytes per group;
 *   - every group's inode table and both bitmaps lie inside
 *     s_blocks_count.
 * Anything that fails these checks is refused before a caller can see a
 * byte of file data.
 */

#include "cfs_ext4_fs.h"
#include "cfs_ext4.h"
#include "cfs.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* ── on-disk constants ─────────────────────────────────────────── */
#define EXT4_MAGIC              0xEF53u
/* EXT4_ROOT_INO comes from cfs_ext4.h. */

#define EXT4_INCOMPAT_COMPRESSION 0x0001u
#define EXT4_INCOMPAT_FILETYPE    0x0002u
#define EXT4_INCOMPAT_RECOVER     0x0004u
#define EXT4_INCOMPAT_JOURNAL_DEV 0x0008u
#define EXT4_INCOMPAT_META_BG     0x0010u
#define EXT4_INCOMPAT_EXTENTS     0x0040u
#define EXT4_INCOMPAT_64BIT       0x0080u
#define EXT4_INCOMPAT_DIRDATA     0x1000u
#define EXT4_INCOMPAT_INLINE_DATA 0x8000u
#define EXT4_INCOMPAT_ENCRYPT     0x10000u
#define EXT4_INCOMPAT_MMP         0x0100u
#define EXT4_INCOMPAT_FLEX_BG     0x0200u
#define EXT4_INCOMPAT_EA_INODE    0x0400u
#define EXT4_INCOMPAT_CSUM_SEED   0x2000u
#define EXT4_INCOMPAT_LARGEDIR    0x4000u
#define EXT4_INCOMPAT_CASE_FOLD   0x20000u

/* Incompatible features this reader understands well enough to read the
 * filesystem: filetype, extents, 64bit (with 32-bit block numbers), MMP
 * (irrelevant to a reader), flex_bg (descriptor table still primary),
 * ea_inode, csum_seed (checksums ignored), large_dir (linear leaves) and
 * casefold (lookups are exact). */
#define EXT4_INCOMPAT_SUPPORTED \
    (EXT4_INCOMPAT_FILETYPE | EXT4_INCOMPAT_EXTENTS | EXT4_INCOMPAT_64BIT | \
     EXT4_INCOMPAT_MMP | EXT4_INCOMPAT_FLEX_BG | EXT4_INCOMPAT_EA_INODE | \
     EXT4_INCOMPAT_CSUM_SEED | EXT4_INCOMPAT_LARGEDIR | \
     EXT4_INCOMPAT_CASE_FOLD)

#define EXT4_RO_COMPAT_LARGE_FILE 0x0002u
#define EXT4_RO_COMPAT_BIGALLOC   0x0200u

#define EXT4_EXTENTS_FL         0x00080000u
#define EXT4_INDEX_FL           0x00001000u
#define EXT4_EXTENT_MAGIC       0xF30Au
#define EXT4_EXTENT_MAX_DEPTH   5

#define EXT4_INODE_EXTRA_ISIZE_OFF 128

/* Maximum path we accept, including the terminating NUL. */
#define EXT4_PATH_MAX 4096u

/* Per-handle directory cache.  A path lookup walks one directory per
 * component, and stat/ls/read by path repeat those walks; caching the last
 * few directories turns that into memory instead of block-layer reads.
 * Directories larger than the cap are read and released per call. */
#define EXT4_DIR_CACHE_SLOTS 4
#define EXT4_DIR_CACHE_MAX   (4u << 20)

/* Inode-table block cache: a path lookup and a stat each read an inode, and
 * consecutive inodes share a block.  Eight blocks cover 128 inodes with
 * 4 KiB blocks (and 32 with 1 KiB blocks), which turns a directory walk of
 * many small files into a handful of block-layer reads. */
#define EXT4_INODE_CACHE_SLOTS 8

/* ── little-endian readers (structures are packed, so no aliasing) ── */
static uint16_t le16p(const void *p) {
    const uint8_t *b = p;
    return (uint16_t)(b[0] | ((uint16_t)b[1] << 8));
}
static uint32_t le32p(const void *p) {
    const uint8_t *b = p;
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

/* ── handle ────────────────────────────────────────────────────── */
struct CfsExt4 {
    CFS     *c;          /* borrowed */
    uint64_t base;       /* byte offset of the filesystem in the device */
    uint64_t size;       /* byte length of the filesystem range */
    uint64_t blocks;     /* s_blocks_count */
    uint32_t bs;         /* block size in bytes */
    uint32_t isz;        /* inode size in bytes */
    uint32_t dsz;        /* group descriptor size: 32 or 64 */
    uint32_t ipg;        /* inodes per group */
    uint32_t bpg;        /* blocks per group */
    uint32_t groups;
    uint32_t first;      /* s_first_data_block */
    uint32_t itab_blocks;/* blocks per group's inode table */
    uint32_t inodes;     /* s_inodes_count */
    uint32_t incompat;
    uint32_t ro_compat;
    uint8_t *gdt;        /* primary group descriptor table, groups*dsz bytes */
    struct {
        uint32_t ino;
        uint64_t size;
        uint8_t *data;
    } dcache[EXT4_DIR_CACHE_SLOTS];
    unsigned dcache_next;
    struct {
        uint64_t blk;
        uint8_t *data;
    } icache[EXT4_INODE_CACHE_SLOTS];
    unsigned icache_next;
};

/* Read [off, off+n) inside the filesystem range.  Short reads are EIO. */
static int fs_read(CfsExt4 *fs, uint64_t off, void *buf, size_t n) {
    if (off > fs->size || n > fs->size - off) { errno = EIO; return -1; }
    if (cfs_block_read(fs->c, buf, n, (off_t)(fs->base + off)) != (ssize_t)n) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int fs_read_block(CfsExt4 *fs, uint64_t blk, void *buf) {
    if (blk >= fs->blocks) { errno = EIO; return -1; }
    return fs_read(fs, blk * fs->bs, buf, fs->bs);
}

/* Group descriptor fields.  The high halves only exist in a 64-byte
 * descriptor; callers have already rejected a non-zero high half (the
 * supported block range is 32 bits). */
static uint64_t gd_itab(const CfsExt4 *fs, uint32_t g) {
    const uint8_t *d = fs->gdt + (size_t)g * fs->dsz;
    uint64_t v = le32p(d + 8);
    if (fs->dsz >= 64) v |= (uint64_t)le32p(d + 40) << 32;
    return v;
}
static uint64_t gd_bbm(const CfsExt4 *fs, uint32_t g) {
    const uint8_t *d = fs->gdt + (size_t)g * fs->dsz;
    uint64_t v = le32p(d + 0);
    if (fs->dsz >= 64) v |= (uint64_t)le32p(d + 32) << 32;
    return v;
}
static uint64_t gd_ibm(const CfsExt4 *fs, uint32_t g) {
    const uint8_t *d = fs->gdt + (size_t)g * fs->dsz;
    uint64_t v = le32p(d + 4);
    if (fs->dsz >= 64) v |= (uint64_t)le32p(d + 36) << 32;
    return v;
}

/* ── open / close ─────────────────────────────────────────────── */
static void fs_free(CfsExt4 *fs) {
    if (!fs) return;
    for (int i = 0; i < EXT4_DIR_CACHE_SLOTS; i++) free(fs->dcache[i].data);
    for (int i = 0; i < EXT4_INODE_CACHE_SLOTS; i++) free(fs->icache[i].data);
    free(fs->gdt);
    free(fs);
}

static CfsExt4 *bad(int err) {
    errno = err;
    return NULL;
}

CfsExt4 *cfs_ext4_open(CFS *c, uint64_t base, uint64_t size) {
    uint8_t sbraw[1024];
    Ext4Super *s;
    CfsExt4 *fs;
    uint64_t cap;

    if (!c || !size) return bad(EINVAL);
    if (base > UINT64_MAX - size) return bad(EINVAL);
    cap = cfs_block_size(c);
    if (base > cap || size > cap - base) return bad(EINVAL);
    if (size < EXT4_SB_OFFSET + EXT4_SB_SIZE) return bad(EINVAL);

    /* The superblock is at byte 1024 of the filesystem, for every block
     * size.  Read it through the range, not from a cached image. */
    if (cfs_block_read(c, sbraw, sizeof(sbraw),
                       (off_t)(base + EXT4_SB_OFFSET)) != (ssize_t)sizeof(sbraw))
        return bad(EIO);
    s = (Ext4Super *)sbraw;

    if (le16p(&s->s_magic) != EXT4_MAGIC) return bad(EINVAL);

    /* Geometry. */
    uint32_t log_bs = le32p(&s->s_log_block_size);
    if (log_bs > 6) return bad(EINVAL);                 /* > 64 KiB */
    uint32_t bs = 1024u << log_bs;
    if (bs < 1024u || bs > 65536u) return bad(EINVAL);

    uint64_t blocks_lo = le32p(&s->s_blocks_count_lo);
    uint32_t blocks_hi = le32p(&s->s_blocks_count_hi);
    if (blocks_hi) return bad(EOVERFLOW);               /* 64-bit block numbers */
    if (!blocks_lo) return bad(EINVAL);
    if (blocks_lo > size / bs) return bad(EINVAL);

    uint32_t inodes = le32p(&s->s_inodes_count);
    uint32_t bpg = le32p(&s->s_blocks_per_group);
    uint32_t ipg = le32p(&s->s_inodes_per_group);
    uint32_t first = le32p(&s->s_first_data_block);
    if (!inodes || !bpg || !ipg) return bad(EINVAL);
    if (bpg > bs * 8u || ipg > bs * 8u) return bad(EINVAL);
    if (first > 1u) return bad(EINVAL);
    if (bs == 1024u && first != 1u) return bad(EINVAL);
    if (bs > 1024u && first != 0u) return bad(EINVAL);
    if (first >= blocks_lo) return bad(EINVAL);

    uint64_t groups64 = (blocks_lo - first + bpg - 1) / bpg;
    if (!groups64 || groups64 > UINT32_MAX) return bad(EINVAL);
    uint32_t groups = (uint32_t)groups64;
    if (inodes > (uint64_t)groups * ipg) return bad(EINVAL);

    /* Inode size: 128 on a revision-0 filesystem, otherwise s_inode_size. */
    uint32_t rev = le32p(&s->s_rev_level);
    uint32_t isz = rev == 0 ? 128u : le16p(&s->s_inode_size);
    if (isz < 128u || isz > bs || (isz & (isz - 1u)) != 0) return bad(EINVAL);

    uint32_t incompat = le32p(&s->s_feature_incompat);
    uint32_t ro = le32p(&s->s_feature_ro_compat);

    if (incompat & EXT4_INCOMPAT_COMPRESSION) return bad(ENOTSUP);
    if (incompat & EXT4_INCOMPAT_RECOVER)     return bad(EIO);
    if (incompat & EXT4_INCOMPAT_JOURNAL_DEV) return bad(ENOTSUP);
    if (incompat & EXT4_INCOMPAT_META_BG)     return bad(ENOTSUP);
    if (incompat & EXT4_INCOMPAT_DIRDATA)     return bad(ENOTSUP);
    if (incompat & EXT4_INCOMPAT_INLINE_DATA) return bad(ENOTSUP);
    if (incompat & EXT4_INCOMPAT_ENCRYPT)     return bad(ENOTSUP);
    if (incompat & ~EXT4_INCOMPAT_SUPPORTED)  return bad(ENOTSUP);
    if (ro & EXT4_RO_COMPAT_BIGALLOC)         return bad(ENOTSUP);

    /* A filesystem that is not marked clean may need journal replay; the
     * on-disk bytes are not the current state, so refuse rather than hand
     * out stale data. */
    if (!(le16p(&s->s_state) & 1u)) return bad(EIO);

    uint32_t dsz;
    if (incompat & EXT4_INCOMPAT_64BIT) {
        dsz = le16p(&s->s_desc_size);
        if (dsz < 64u || dsz > bs) return bad(EINVAL);
    } else {
        dsz = 32u;
    }
    if (dsz & 7u) return bad(EINVAL);

    uint64_t gdt_blocks = ((uint64_t)groups * dsz + bs - 1) / bs;
    uint64_t gdt_start = (uint64_t)first + 1;
    if (gdt_start > blocks_lo || gdt_blocks > blocks_lo - gdt_start)
        return bad(EINVAL);

    uint64_t itab_blocks = ((uint64_t)ipg * isz + bs - 1) / bs;
    if (!itab_blocks || itab_blocks > UINT32_MAX) return bad(EINVAL);

    fs = calloc(1, sizeof(*fs));
    if (!fs) return bad(ENOMEM);
    fs->c = c;
    fs->base = base;
    fs->size = size;
    fs->blocks = blocks_lo;
    fs->bs = bs;
    fs->isz = isz;
    fs->dsz = dsz;
    fs->ipg = ipg;
    fs->bpg = bpg;
    fs->groups = groups;
    fs->first = first;
    fs->itab_blocks = (uint32_t)itab_blocks;
    fs->inodes = inodes;
    fs->incompat = incompat;
    fs->ro_compat = ro;

    size_t gdt_bytes = (size_t)gdt_blocks * bs;
    fs->gdt = malloc(gdt_bytes);
    if (!fs->gdt) { fs_free(fs); return bad(ENOMEM); }
    if (fs_read(fs, gdt_start * bs, fs->gdt, gdt_bytes)) {
        fs_free(fs);
        return NULL;
    }

    /* Every group descriptor has to point at metadata inside the
     * filesystem.  Checking all of them at open means a broken descriptor
     * is reported as a mount failure, not as a puzzling EIO on the one
     * path that happens to touch that group later. */
    for (uint32_t g = 0; g < groups; g++) {
        uint64_t itab = gd_itab(fs, g);
        uint64_t bbm = gd_bbm(fs, g);
        uint64_t ibm = gd_ibm(fs, g);
        if (fs->dsz >= 64) {
            const uint8_t *d = fs->gdt + (size_t)g * fs->dsz;
            if (le32p(d + 32) || le32p(d + 36) || le32p(d + 40)) {
                fs_free(fs);
                return bad(EOVERFLOW);
            }
        }
        if (!itab || itab >= blocks_lo || itab_blocks > blocks_lo - itab ||
            !bbm || bbm >= blocks_lo || !ibm || ibm >= blocks_lo) {
            fs_free(fs);
            return bad(EIO);
        }
    }

    return fs;
}

void cfs_ext4_close(CfsExt4 *fs) {
    fs_free(fs);
}

/* ── inodes ───────────────────────────────────────────────────── */
static int read_inode(CfsExt4 *fs, uint32_t ino, Ext4Inode *out) {
    if (!fs || !out || ino == 0 || ino > fs->inodes) { errno = EINVAL; return -1; }

    uint32_t g = (ino - 1u) / fs->ipg;
    uint32_t idx = (ino - 1u) % fs->ipg;
    if (g >= fs->groups) { errno = EIO; return -1; }

    uint64_t itab = gd_itab(fs, g);
    uint64_t off = itab * fs->bs + (uint64_t)idx * fs->isz;
    size_t need = fs->isz < sizeof(*out) ? fs->isz : sizeof(*out);
    uint64_t blk = off / fs->bs;
    size_t boff = (size_t)(off % fs->bs);

    if (itab >= fs->blocks || off + fs->isz > fs->blocks * fs->bs ||
        boff + need > fs->bs) {
        errno = EIO;
        return -1;
    }

    uint8_t *data = NULL;
    for (int i = 0; i < EXT4_INODE_CACHE_SLOTS; i++) {
        if (fs->icache[i].data && fs->icache[i].blk == blk) {
            data = fs->icache[i].data;
            break;
        }
    }
    if (!data) {
        data = malloc(fs->bs);
        if (!data) { errno = ENOMEM; return -1; }
        if (fs_read_block(fs, blk, data)) { free(data); return -1; }
        unsigned slot = fs->icache_next++ % EXT4_INODE_CACHE_SLOTS;
        free(fs->icache[slot].data);
        fs->icache[slot].data = data;
        fs->icache[slot].blk = blk;
    }

    memset(out, 0, sizeof(*out));
    memcpy(out, data + boff, need);
    return 0;
}

static int mode_type(uint16_t mode) {
    switch (mode & 0170000u) {
    case 0040000u: return CFS_EXT4_FT_DIR;
    case 0100000u: return CFS_EXT4_FT_REG_FILE;
    case 0120000u: return CFS_EXT4_FT_SYMLINK;
    case 0020000u: return CFS_EXT4_FT_CHRDEV;
    case 0060000u: return CFS_EXT4_FT_BLKDEV;
    case 0010000u: return CFS_EXT4_FT_FIFO;
    case 0140000u: return CFS_EXT4_FT_SOCK;
    default:       return CFS_EXT4_FT_UNKNOWN;
    }
}

static int inode_is_dir(const Ext4Inode *in) {
    return (in->i_mode & 0170000u) == 0040000u;
}
static int inode_is_reg(const Ext4Inode *in) {
    return (in->i_mode & 0170000u) == 0100000u;
}
static int inode_is_symlink(const Ext4Inode *in) {
    return (in->i_mode & 0170000u) == 0120000u;
}

/* File size.  Directories and symlinks normally use only the low 32 bits
 * (the field next to it is i_dir_acl / legacy), regular files use
 * i_size_high too — and so do directories once the large_dir feature says
 * the high half is live (the kernel's ext4_isize() does exactly that).
 * A sparse regular file may legitimately be larger than the filesystem's
 * own block count, so the bound is ext4's block-address space (2^32
 * blocks), not s_blocks_count; callers only ever read the range they ask
 * for. */
static uint64_t inode_size(const CfsExt4 *fs, const Ext4Inode *in) {
    uint64_t sz = in->i_size_lo;
    int large = inode_is_reg(in) ||
                (fs->incompat & EXT4_INCOMPAT_LARGEDIR);
    if (large) {
        /* i_size_high is meaningful only with the large_file feature (for
         * regular files) or large_dir (for directories); on an old ext2
         * filesystem that field is unused (or i_dir_acl on a directory)
         * and must not be read as size. */
        if ((inode_is_reg(in) && (fs->ro_compat & EXT4_RO_COMPAT_LARGE_FILE)) ||
            (!inode_is_reg(in) && (fs->incompat & EXT4_INCOMPAT_LARGEDIR)))
            sz |= (uint64_t)in->i_size_high << 32;
        uint64_t max = ((uint64_t)UINT32_MAX + 1u) * fs->bs;
        if (sz > max) return UINT64_MAX;
    }
    return sz;
}

static uint32_t inode_uid(const CfsExt4 *fs, const Ext4Inode *in) {
    uint32_t v = in->i_uid_lo;
    if (fs->isz > 128u) v |= (uint32_t)in->i_uid_high << 16;
    return v;
}
static uint32_t inode_gid(const CfsExt4 *fs, const Ext4Inode *in) {
    uint32_t v = in->i_gid_lo;
    if (fs->isz > 128u) v |= (uint32_t)in->i_gid_high << 16;
    return v;
}
static uint64_t inode_blocks(const CfsExt4 *fs, const Ext4Inode *in) {
    uint64_t v = in->i_blocks_lo;
    if (fs->isz > 128u) v |= (uint64_t)in->i_blocks_high << 32;
    return v;
}

/* ── extent mapping ───────────────────────────────────────────── */
/* Translate a logical block through an extent node.  `hdr` is a 60-byte
 * inline root or a whole block; `inline_node` selects the capacity limit
 * and `expected_depth` is checked against the node's own depth so a corrupt
 * pointer cannot make the recursion disagree with itself.
 *
 * On success *hole is set when the block is not mapped (sparse hole) or is
 * inside an uninitialised extent; otherwise *pblk is the physical block.
 * The returned run is the number of contiguous logical blocks described by
 * the extent that covers `lblk` (at least 1). */
static int extent_map(CfsExt4 *fs, const uint8_t *hdr, int inline_node,
                      unsigned expected_depth, uint64_t lblk,
                      int *hole, uint64_t *pblk, uint64_t *run) {
    if (le16p(hdr) != EXT4_EXTENT_MAGIC) { errno = EIO; return -1; }
    uint16_t entries = le16p(hdr + 2);
    uint16_t max = le16p(hdr + 4);
    uint16_t depth = le16p(hdr + 6);

    size_t capacity = inline_node ? 4u : (size_t)((fs->bs - 12u) / 12u);
    if (depth != expected_depth || depth > EXT4_EXTENT_MAX_DEPTH)
        { errno = EIO; return -1; }
    if (entries > max || max > capacity) { errno = EIO; return -1; }
    if (depth > 0 && entries == 0) { errno = EIO; return -1; }
    if (12u + (size_t)entries * 12u > (inline_node ? 60u : fs->bs))
        { errno = EIO; return -1; }

    if (depth == 0) {
        for (uint16_t e = 0; e < entries; e++) {
            const uint8_t *p = hdr + 12u + (size_t)e * 12u;
            uint32_t eb = le32p(p);
            uint16_t raw = le16p(p + 4);
            uint64_t start = le32p(p + 8);
            uint32_t len;
            int uninit;

            if (raw == 0) { errno = EIO; return -1; }
            if (raw > 32768u) { len = (uint32_t)raw - 32768u; uninit = 1; }
            else              { len = raw;                  uninit = 0; }
            if (!len) { errno = EIO; return -1; }

            if (lblk < eb || lblk - eb >= len) continue;

            uint64_t within = lblk - eb;
            *run = len - within;
            if (uninit) {
                *hole = 1;
                *pblk = 0;
                return 0;
            }
            /* ee_start_hi is always present (48-bit extent start), whether
             * or not the 64bit feature is set. */
            start |= (uint64_t)le16p(p + 6) << 32;
            start += within;
            if (start >> 32) { errno = EOVERFLOW; return -1; }
            if (start >= fs->blocks) { errno = EIO; return -1; }
            /* The run has to stop at the end of the filesystem: the caller
             * reads it in one go, and the blocks after the first one were
             * never range-checked. */
            if (*run > fs->blocks - start) {
                *run = fs->blocks - start;
                if (*run == 0) { errno = EIO; return -1; }
            }
            *hole = 0;
            *pblk = start;
            return 0;
        }
        /* No extent covers this logical block: a sparse hole. */
        *hole = 1;
        *pblk = 0;
        *run = 1;
        return 0;
    }

    /* Index node: pick the last entry whose first logical block is <=
     * lblk, then descend.  A missing entry means a hole beyond the last
     * extent, not a corrupt node. */
    const uint8_t *best = NULL;
    uint32_t best_block = 0;
    for (uint16_t e = 0; e < entries; e++) {
        const uint8_t *p = hdr + 12u + (size_t)e * 12u;
        uint32_t ei_block = le32p(p);
        if (ei_block <= lblk && (!best || ei_block >= best_block)) {
            best = p;
            best_block = ei_block;
        }
    }
    if (!best) {
        *hole = 1;
        *pblk = 0;
        *run = 1;
        return 0;
    }

    /* ext4_extent_idx: ei_block(+0), ei_leaf_lo(+4), ei_leaf_hi(+8).
     * Note this differs from ext4_extent, whose start fields are at +8/+6. */
    uint64_t leaf = le32p(best + 4);
    leaf |= (uint64_t)le16p(best + 8) << 32;
    if (leaf >> 32) { errno = EOVERFLOW; return -1; }
    if (leaf >= fs->blocks) { errno = EIO; return -1; }

    uint8_t *block = malloc(fs->bs);
    if (!block) { errno = ENOMEM; return -1; }
    int rc = fs_read_block(fs, leaf, block);
    if (rc == 0)
        rc = extent_map(fs, block, 0, expected_depth - 1u, lblk,
                        hole, pblk, run);
    free(block);
    return rc;
}

/* Classic block map (ext2/ext3): 12 direct, then single/double/triple
 * indirect.  Pointer blocks hold 4-byte little-endian block numbers.
 *
 * The mapping returns the longest contiguous run found in the pointer block
 * being examined, so a sequential file costs one block-layer read per
 * pointer block instead of one per data block. */
static int block_map(CfsExt4 *fs, const Ext4Inode *in, uint64_t lblk,
                     int *hole, uint64_t *pblk, uint64_t *run) {
    uint64_t ptrs = fs->bs / 4u;

    if (lblk < 12u) {
        uint64_t b = in->i_block[lblk];
        uint32_t r = 1;
        if (!b) {
            while (lblk + r < 12u && in->i_block[lblk + r] == 0) r++;
            *hole = 1; *pblk = 0; *run = r;
            return 0;
        }
        if (b >= fs->blocks) { errno = EIO; return -1; }
        while (lblk + r < 12u) {
            uint64_t want = b + r;
            if (want >= fs->blocks || in->i_block[lblk + r] != (uint32_t)want)
                break;
            r++;
        }
        *hole = 0; *pblk = b; *run = r;
        return 0;
    }

    uint64_t idx = lblk - 12u;
    int levels;
    uint32_t blk;
    if (idx < ptrs) {
        levels = 1; blk = in->i_block[12];
    } else {
        idx -= ptrs;
        if (idx < ptrs * ptrs) {
            levels = 2; blk = in->i_block[13];
        } else {
            idx -= ptrs * ptrs;
            if (idx >= ptrs * ptrs * ptrs) {
                *hole = 1; *pblk = 0; *run = 1;
                return 0;
            }
            levels = 3; blk = in->i_block[14];
        }
    }

    uint8_t *buf = malloc(fs->bs);
    if (!buf) { errno = ENOMEM; return -1; }

    for (int l = levels; l >= 1; l--) {
        if (!blk) {
            *hole = 1; *pblk = 0; *run = 1;
            free(buf);
            return 0;
        }
        if (blk >= fs->blocks) { free(buf); errno = EIO; return -1; }
        if (fs_read_block(fs, blk, buf)) { free(buf); return -1; }

        uint64_t div = 1;
        for (int k = 1; k < l; k++) div *= ptrs;
        uint64_t slot = (idx / div) % ptrs;

        uint32_t b = le32p(buf + (size_t)slot * 4u);
        if (l > 1) {
            idx %= div;
            blk = b;
            continue;
        }

        if (!b) {
            uint32_t r = 1;
            while (slot + r < ptrs &&
                   le32p(buf + (size_t)(slot + r) * 4u) == 0)
                r++;
            *hole = 1; *pblk = 0; *run = r;
        } else {
            if (b >= fs->blocks) { free(buf); errno = EIO; return -1; }
            uint32_t r = 1;
            while (slot + r < ptrs) {
                uint64_t want = (uint64_t)b + r;
                if (want >= fs->blocks ||
                    le32p(buf + (size_t)(slot + r) * 4u) != (uint32_t)want)
                    break;
                r++;
            }
            *hole = 0; *pblk = b; *run = r;
        }
        free(buf);
        return 0;
    }

    free(buf);
    errno = EIO;
    return -1;
}

static int inode_map(CfsExt4 *fs, const Ext4Inode *in, uint64_t lblk,
                     int *hole, uint64_t *pblk, uint64_t *run) {
    if (in->i_flags & EXT4_EXTENTS_FL) {
        const uint8_t *hdr = (const uint8_t *)in->i_block;
        unsigned depth = le16p(hdr + 6);
        if (le16p(hdr) != EXT4_EXTENT_MAGIC || depth > EXT4_EXTENT_MAX_DEPTH) {
            errno = EIO;
            return -1;
        }
        return extent_map(fs, hdr, 1, depth, lblk, hole, pblk, run);
    }
    return block_map(fs, in, lblk, hole, pblk, run);
}

/* Copy [off, off+len) of an inode, clamped to `fsize`.  Holes and
 * uninitialised extents yield zeros.  Runs from extent_map let a large
 * contiguous extent be read in one cfs_block_read() per call. */
static ssize_t inode_read_data(CfsExt4 *fs, const Ext4Inode *in,
                               uint64_t off, uint64_t fsize,
                               void *buf, size_t len) {
    uint8_t *dst = buf;
    size_t done = 0;
    uint64_t pos;
    uint64_t run_start = 0, run_end = 0, run_pb = 0;
    int run_hole = 0;

    if (off >= fsize) return 0;
    if ((uint64_t)len > fsize - off) len = (size_t)(fsize - off);
    pos = off;

    while (done < len) {
        uint64_t lb = pos / fs->bs;
        size_t boff = (size_t)(pos % fs->bs);

        if (lb >= run_end) {
            uint64_t run, pb;
            int hole;
            if (inode_map(fs, in, lb, &hole, &pb, &run)) return -1;
            if (!run) { errno = EIO; return -1; }
            run_start = lb;
            run_end = lb + run;
            run_pb = pb;
            run_hole = hole;
        }

        /* One read per mapped run, not per block: a 128 MiB extent then
         * costs one call into the block layer instead of 32768. */
        size_t chunk = len - done;
        uint64_t run_bytes = (run_end - lb) * (uint64_t)fs->bs - boff;
        if ((uint64_t)chunk > run_bytes) chunk = (size_t)run_bytes;
        if (!chunk) { errno = EIO; return -1; }

        if (run_hole) {
            memset(dst + done, 0, chunk);
        } else {
            uint64_t pb = run_pb + (lb - run_start);
            if (fs_read(fs, pb * fs->bs + boff, dst + done, chunk)) return -1;
        }
        pos += chunk;
        done += chunk;
    }
    return (ssize_t)done;
}

/* ── directories ──────────────────────────────────────────────── */
typedef int (*dir_cb)(void *ctx, const CfsExt4Dirent *de);

/* Scan every block of a directory linearly.  This is also the fallback for
 * an htree (EXT4_INDEX_FL): the root block's ".." entry has rec_len
 * covering the index area, and dx_node blocks begin with a fake dirent
 * whose rec_len spans the block, so parsing the blocks as ordinary
 * directories visits exactly the real entries and skips the index. */
static int dir_scan(CfsExt4 *fs, uint32_t dir_ino, const Ext4Inode *in,
                    dir_cb cb, void *ctx) {
    uint64_t dsize = in->i_size_lo;              /* directories use the low half */
    if (dsize > fs->blocks * (uint64_t)fs->bs || dsize % fs->bs != 0) {
        errno = EIO;
        return -1;
    }
    if (!dsize) return 0;

    uint8_t *data = NULL;
    int owned = 0;                 /* 1 = this call must free data */

    for (int i = 0; i < EXT4_DIR_CACHE_SLOTS; i++) {
        if (fs->dcache[i].data && fs->dcache[i].ino == dir_ino &&
            fs->dcache[i].size == dsize) {
            data = fs->dcache[i].data;
            break;
        }
    }
    if (!data) {
        data = malloc((size_t)dsize);
        if (!data) { errno = ENOMEM; return -1; }
        if (inode_read_data(fs, in, 0, dsize, data, (size_t)dsize) !=
            (ssize_t)dsize) {
            free(data);
            return -1;
        }
        if (dsize <= EXT4_DIR_CACHE_MAX) {
            unsigned slot = fs->dcache_next++ % EXT4_DIR_CACHE_SLOTS;
            free(fs->dcache[slot].data);
            fs->dcache[slot].data = data;
            fs->dcache[slot].ino = dir_ino;
            fs->dcache[slot].size = dsize;
        } else {
            owned = 1;
        }
    }

    int rc = 0;
    uint64_t nblk = dsize / fs->bs;
    for (uint64_t b = 0; b < nblk && rc == 0; b++) {
        const uint8_t *blk = data + b * fs->bs;
        size_t pos = 0;
        while (pos < fs->bs) {
            if (fs->bs - pos < 8u) { errno = EIO; rc = -1; break; }
            const uint8_t *de = blk + pos;
            uint32_t eino = le32p(de);
            uint32_t rec = le16p(de + 4);
            if (fs->bs == 65536u) {
                /* A 64K block cannot be described by a 16-bit field: the
                 * kernel stores blocksize as 0xFFFF (or 0) and the two top
                 * bits of other lengths in the low two bits
                 * (ext4_rec_len_from_disk).  Internal dx_node blocks and
                 * full-block dirents rely on it. */
                if (rec == 0xFFFFu || rec == 0)
                    rec = 65536u;
                else
                    rec = (rec & 0xFFFCu) | ((rec & 3u) << 16);
            }
            uint8_t nlen = de[6];
            uint8_t ftype = de[7];

            if (rec < 8u || (rec & 3u) || rec > fs->bs - pos) {
                errno = EIO;
                rc = -1;
                break;
            }
            if (eino) {
                if (eino > fs->inodes || nlen == 0 ||
                    8u + (size_t)nlen > rec || memchr(de + 8, 0, nlen)) {
                    errno = EIO;
                    rc = -1;
                    break;
                }
                /* Dot entries are returned here because resolve() finds
                 * ".." through the same path; the public ls callback
                 * filters them out. */
                {
                    CfsExt4Dirent out;
                    memset(&out, 0, sizeof(out));
                    memcpy(out.name, de + 8, nlen);
                    out.name[nlen] = 0;
                    out.ino = eino;
                    if (ftype == CFS_EXT4_FT_UNKNOWN) {
                        /* Revision-0 ext2 stores no type in the entry. */
                        Ext4Inode child;
                        if (read_inode(fs, eino, &child)) {
                            errno = EIO;   /* a dirent must name a live inode */
                            rc = -1;
                            break;
                        }
                        ftype = (uint8_t)mode_type(child.i_mode);
                    }
                    out.file_type = ftype;
                    if (cb(ctx, &out)) { rc = 0; goto out; }
                }
            }
            pos += rec;
        }
        if (rc == 0 && pos != fs->bs) { errno = EIO; rc = -1; }
    }

out:
    if (owned) free(data);
    return rc;
}

typedef struct {
    const char *name;
    size_t len;
    uint32_t ino;
    uint8_t file_type;
    int found;
} LookupCtx;

static int lookup_cb(void *ctx, const CfsExt4Dirent *de) {
    LookupCtx *l = ctx;
    if (strlen(de->name) == l->len && !memcmp(de->name, l->name, l->len)) {
        l->ino = de->ino;
        l->file_type = de->file_type;
        l->found = 1;
        return 1;
    }
    return 0;
}

static int dir_lookup(CfsExt4 *fs, uint32_t dir_ino, const char *name,
                      size_t len, uint32_t *out_ino, uint8_t *out_type) {
    Ext4Inode in;
    LookupCtx l;

    if (read_inode(fs, dir_ino, &in)) return -1;
    if (!inode_is_dir(&in)) { errno = ENOTDIR; return -1; }

    memset(&l, 0, sizeof(l));
    l.name = name;
    l.len = len;
    if (dir_scan(fs, dir_ino, &in, lookup_cb, &l)) return -1;
    if (!l.found) { errno = ENOENT; return -1; }
    if (out_ino) *out_ino = l.ino;
    if (out_type) *out_type = l.file_type;
    return 0;
}

/* Resolve an absolute/relative path to an inode.  Every component except
 * the last is required to be a directory; a trailing slash requires the
 * result to be a directory too.  Symlinks are not followed. */
static int resolve(CfsExt4 *fs, const char *path, uint32_t *out_ino) {
    size_t plen;
    const char *p;
    uint32_t cur = EXT4_ROOT_INO;
    int trailing;

    if (!fs || !path) { errno = EINVAL; return -1; }
    plen = strlen(path);
    if (!plen) { errno = EINVAL; return -1; }
    if (plen >= EXT4_PATH_MAX) { errno = ENAMETOOLONG; return -1; }
    trailing = (path[plen - 1] == '/');

    p = path;
    for (;;) {
        while (*p == '/') p++;
        if (!*p) break;

        const char *start = p;
        while (*p && *p != '/') p++;
        size_t clen = (size_t)(p - start);
        if (clen > 255u) { errno = ENAMETOOLONG; return -1; }

        /* The object we are looking inside must be a directory. */
        Ext4Inode ci;
        if (read_inode(fs, cur, &ci)) return -1;
        if (!inode_is_dir(&ci)) { errno = ENOTDIR; return -1; }

        if (clen == 1 && start[0] == '.') {
            /* current directory */
        } else if (clen == 2 && start[0] == '.' && start[1] == '.') {
            uint32_t next;
            if (dir_lookup(fs, cur, "..", 2, &next, NULL)) return -1;
            cur = next;
        } else {
            uint32_t next;
            if (dir_lookup(fs, cur, start, clen, &next, NULL)) return -1;
            cur = next;
        }
    }

    if (trailing) {
        Ext4Inode in;
        if (read_inode(fs, cur, &in)) return -1;
        if (!inode_is_dir(&in)) { errno = ENOTDIR; return -1; }
    }

    *out_ino = cur;
    return 0;
}

/* ── public operations ────────────────────────────────────────── */
typedef struct {
    CfsExt4Dirent *out;
    int max;
    int count;
} LsCtx;

static int ls_cb(void *ctx, const CfsExt4Dirent *de) {
    LsCtx *l = ctx;
    /* dir_scan returns dot entries so resolve() can look up ".."; a
     * directory listing never shows them. */
    if (!strcmp(de->name, ".") || !strcmp(de->name, "..")) return 0;
    if (l->count < l->max) l->out[l->count] = *de;
    l->count++;
    return l->count >= l->max ? 1 : 0;
}

int cfs_ext4_ls(CfsExt4 *fs, const char *path,
                CfsExt4Dirent *out, int max_entries) {
    uint32_t ino;
    Ext4Inode in;
    LsCtx l;

    if (!fs || !path || max_entries < 0 || (max_entries && !out)) {
        errno = EINVAL;
        return -1;
    }
    if (resolve(fs, path, &ino)) return -1;
    if (read_inode(fs, ino, &in)) return -1;
    if (!inode_is_dir(&in)) { errno = ENOTDIR; return -1; }
    if (!max_entries) return 0;

    l.out = out;
    l.max = max_entries;
    l.count = 0;
    if (dir_scan(fs, ino, &in, ls_cb, &l)) return -1;
    return l.count < max_entries ? l.count : max_entries;
}

int cfs_ext4_stat(CfsExt4 *fs, const char *path, CfsExt4Stat *out) {
    uint32_t ino;
    Ext4Inode in;

    if (!fs || !path || !out) { errno = EINVAL; return -1; }
    if (resolve(fs, path, &ino)) return -1;
    if (read_inode(fs, ino, &in)) return -1;
    if (!in.i_mode) { errno = EIO; return -1; }

    uint64_t size = inode_size(fs, &in);
    if (size == UINT64_MAX) { errno = EIO; return -1; }

    memset(out, 0, sizeof(*out));
    out->ino = ino;
    out->mode = in.i_mode;
    out->uid = inode_uid(fs, &in);
    out->gid = inode_gid(fs, &in);
    out->size = size;
    out->blocks = inode_blocks(fs, &in);
    out->mtime = in.i_mtime;
    out->is_dir = inode_is_dir(&in);
    out->is_reg = inode_is_reg(&in);
    out->is_symlink = inode_is_symlink(&in);
    return 0;
}

ssize_t cfs_ext4_read_file(CfsExt4 *fs, const char *path,
                           void *buf, size_t cap, size_t *out_len) {
    uint32_t ino;
    Ext4Inode in;
    uint64_t size;
    size_t n;
    ssize_t r;

    if (out_len) *out_len = 0;
    if (!fs || !path || (cap && !buf)) { errno = EINVAL; return -1; }
    if (resolve(fs, path, &ino)) return -1;
    if (read_inode(fs, ino, &in)) return -1;
    if (!inode_is_reg(&in)) { errno = EINVAL; return -1; }

    size = inode_size(fs, &in);
    if (size == UINT64_MAX) { errno = EIO; return -1; }
    n = size < cap ? (size_t)size : cap;

    if (n) {
        r = inode_read_data(fs, &in, 0, size, buf, n);
        if (r < 0) return -1;
        if ((size_t)r != n) { errno = EIO; return -1; }
    }
    if (out_len) *out_len = n;
    return (ssize_t)n;
}

ssize_t cfs_ext4_read_range(CfsExt4 *fs, const char *path,
                            uint64_t off, void *buf, size_t len) {
    uint32_t ino;
    Ext4Inode in;
    uint64_t size;
    uint64_t rem;

    if (!fs || !path || (len && !buf)) { errno = EINVAL; return -1; }
    if (resolve(fs, path, &ino)) return -1;
    if (read_inode(fs, ino, &in)) return -1;
    if (!inode_is_reg(&in)) { errno = EINVAL; return -1; }

    size = inode_size(fs, &in);
    if (size == UINT64_MAX) { errno = EIO; return -1; }
    if (off >= size || !len) return 0;
    rem = size - off;
    if ((uint64_t)len > rem) len = (size_t)rem;
    return inode_read_data(fs, &in, off, size, buf, len);
}

ssize_t cfs_ext4_readlink(CfsExt4 *fs, const char *path,
                          char *buf, size_t cap) {
    uint32_t ino;
    Ext4Inode in;
    uint64_t size;
    size_t n;

    if (!fs || !path || !buf || !cap) { errno = EINVAL; return -1; }
    if (resolve(fs, path, &ino)) return -1;
    if (read_inode(fs, ino, &in)) return -1;
    if (!inode_is_symlink(&in)) { errno = EINVAL; return -1; }

    size = in.i_size_lo;                     /* a symlink target is small */
    if (size > fs->blocks * (uint64_t)fs->bs) { errno = EIO; return -1; }
    n = size < cap - 1u ? (size_t)size : cap - 1u;

    if (n) {
        /* The kernel decides "fast symlink" by comparing i_blocks with the
         * external xattr block it may own (ext4_inode_is_fast_symlink):
         * i_blocks counts that block, so a short target with big xattrs is
         * still stored inline. */
        uint64_t acl = in.i_file_acl_lo;
        if (fs->isz > 128u) acl |= (uint64_t)in.i_file_acl_high << 32;
        uint64_t ea = acl ? fs->bs / 512u : 0;
        int fast = !(in.i_flags & EXT4_EXTENTS_FL) &&
                   inode_blocks(fs, &in) == ea;
        if (fast) {
            if (size > 60u) { errno = EIO; return -1; }
            memcpy(buf, in.i_block, n);
        } else {
            ssize_t r = inode_read_data(fs, &in, 0, size, buf, n);
            if (r < 0) return -1;
            if ((size_t)r != n) { errno = EIO; return -1; }
        }
    }
    buf[n] = 0;
    return (ssize_t)n;
}
