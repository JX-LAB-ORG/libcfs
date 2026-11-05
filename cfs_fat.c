/* cfs_fat.c — FAT32 read/write, FAT12/FAT16 read-only, on a device range.
 *
 * Layout comes entirely from the BPB, so this works on a freshly formatted
 * container, on a partition inside one, and on an image some other tool
 * wrote.  Every byte goes through cfs_block_read()/cfs_block_write() at
 * (base + fs_offset); nothing here knows about containers.
 *
 * FAT32 volumes get the write path.  FAT12 and FAT16 volumes (including the
 * 1.44MB El Torito EFI image in an Alpine ISO) are read through the same
 * directory and file code: 12-bit packed and 16-bit FAT entries, and the
 * fixed root region that those variants use instead of a root cluster
 * chain.  Writes to them are refused at open with EROFS.
 *
 * The write path keeps the FAT in a small sector cache and commits it as
 * coalesced runs on close.  Cluster runs are allocated contiguously when
 * they can be, which keeps file data writes to one large block-layer call
 * instead of one call per cluster.  The free-cluster count is computed by
 * scanning the FAT at open; FSInfo is updated from that number at close
 * when the sector is present and carries the expected signatures.
 *
 * Corrupt input is treated as corrupt, not as a hint: FAT links outside
 * the data region, free (0) links inside a chain, and chains longer than
 * the volume's cluster count all fail with EIO.  Mirrored FAT copies that
 * disagree fail the volume at open rather than silently picking one.
 */
#include "cfs.h"
#include "cfs_fat.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define FAT_MASK  0x0FFFFFFFu
#define FAT_EOC   0x0FFFFFFFu
#define FAT_MAX_CLUSTER 0x0FFFFFF5u
#define FAT_ROOT_MARKER 0xFFFFFFFFu
#define FAT_ATTR_DIR    0x10u
#define FAT_ATTR_VOLUME 0x08u
#define FAT_ATTR_LFN    0x0Fu
#define FAT_ATTR_ARCHIVE 0x20u
#define FAT_DIRENT      32u
#define FAT_CACHE_SLOTS 1024
#define FAT_CACHE_BYTES (1u << 20)   /* cap the FAT sector cache at 1 MiB */
#define FAT_CHUNK       (64u * 1024u)

typedef struct {
    uint8_t *data;
    uint32_t sector;      /* FAT-relative sector number */
    uint32_t stamp;
    uint8_t  valid;
    uint8_t  dirty;
} FatSlot;

typedef struct CfsFatFile {
    CfsFat  *f;
    uint32_t first_cluster;
    uint32_t last_cluster;
    uint32_t nclusters;
    uint64_t size;
    uint64_t ent_off;     /* absolute fs offset of the 8.3 directory entry */
    uint8_t  raw[32];     /* that entry, as last read/built */
    uint32_t cur_index;
    uint32_t cur_cluster;
    int      cur_valid;
    int      writable;
    int      dirty;
    CfsFatFile *next;
} CfsFatFile;

struct CfsFat {
    CFS     *c;
    uint64_t base, size;
    int      writable;

    /* Optional fixed timestamp for entries written through this handle (see
     * cfs_fat_set_fixed_time).  has_fixed_time == 0 means the wall clock. */
    uint32_t fixed_time;
    int      has_fixed_time;

    /* Geometry, all from the BPB. */
    uint32_t bps;          /* bytes per sector */
    uint32_t spc;          /* sectors per cluster */
    uint32_t cluster_size;
    uint32_t reserved;     /* reserved sectors before FAT1 */
    uint32_t num_fats;
    uint32_t fat_sz;       /* sectors per FAT */
    uint64_t total_sectors;
    uint32_t root_cluster; /* FAT32 root cluster, or FAT_ROOT_MARKER */
    uint32_t root_start;   /* FAT12/16 fixed root: first sector */
    uint32_t root_entries; /* FAT12/16 fixed root: 32-byte slots */
    int      is_fat32;
    uint32_t fat_bits;     /* 12, 16 or 32 */
    uint32_t data_start;   /* first data sector */
    uint32_t cluster_count;
    uint32_t max_cluster;  /* highest valid cluster number */
    uint16_t fsinfo_sector;
    uint16_t backup_boot;
    uint16_t ext_flags;
    uint32_t active_fat;
    int      mirror;       /* ext_flags bit 7 clear: FAT copies are mirrored */
    int      fsinfo_valid;

    uint64_t free_clusters;
    uint32_t next_free;

    /* FAT sector cache; flush writes every target copy. */
    FatSlot *slots;
    int      nslots;
    uint8_t *pool;
    uint32_t stamp;
    int      fat_dirty;

    CfsFatFile *files;
};

/* ── little-endian helpers ──────────────────────────────────── */
static uint16_t le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* End-of-chain and bad-cluster markers depend on the FAT width. */
static uint32_t fat_eoc_min(const CfsFat *f) {
    return f->fat_bits == 12 ? 0x0FF8u : f->fat_bits == 16 ? 0xFFF8u : 0x0FFFFFF8u;
}
static uint32_t fat_bad_marker(const CfsFat *f) {
    return f->fat_bits == 12 ? 0x0FF7u : f->fat_bits == 16 ? 0xFFF7u : 0x0FFFFFF7u;
}
static int fat_is_eoc(const CfsFat *f, uint32_t v) {
    return v >= fat_eoc_min(f);
}
static int fat_is_bad(const CfsFat *f, uint32_t v) {
    return v == fat_bad_marker(f);
}

/* ── device-range I/O ───────────────────────────────────────── */
static int fs_read(CfsFat *f, uint64_t off, void *buf, size_t n) {
    if (off > f->size || n > f->size - off) { errno = EIO; return -1; }
    ssize_t r = cfs_block_read(f->c, buf, n, (off_t)(f->base + off));
    if (r != (ssize_t)n) { errno = EIO; return -1; }
    return 0;
}

static int fs_write(CfsFat *f, uint64_t off, const void *buf, size_t n) {
    if (!f->writable) { errno = EROFS; return -1; }
    if (off > f->size || n > f->size - off) { errno = ENOSPC; return -1; }
    int r = cfs_block_write(f->c, buf, n, (off_t)(f->base + off));
    if (r != 0) {
        if (r == CFS_ENOSPC) errno = ENOSPC;
        else if (errno == 0) errno = EIO;
        return -1;
    }
    return 0;
}

static uint64_t cluster_off(const CfsFat *f, uint32_t cluster) {
    return ((uint64_t)f->data_start + (uint64_t)(cluster - 2) * f->spc) * f->bps;
}

/* Offset of FAT copy `copy` inside the volume. */
static uint64_t fat_copy_off(const CfsFat *f, uint32_t copy) {
    return (uint64_t)(f->reserved + copy * f->fat_sz) * f->bps;
}

static int read_cluster(CfsFat *f, uint32_t cluster, uint8_t *buf) {
    if (cluster < 2 || cluster > f->max_cluster) { errno = EIO; return -1; }
    return fs_read(f, cluster_off(f, cluster), buf, f->cluster_size);
}

/* Follow one link.  1 = another cluster, 0 = end of chain, -1 = corrupt. */
static int chain_next(CfsFat *f, uint32_t cluster, uint32_t *next);

/* ── FAT sector cache ───────────────────────────────────────── */
static FatSlot *slot_for(CfsFat *f, uint32_t sector);

static int slot_flush(CfsFat *f, FatSlot *s) {
    if (!s->dirty) return 0;
    for (uint32_t copy = 0; copy < f->num_fats; copy++) {
        if (!f->mirror && copy != f->active_fat) continue;
        if (fs_write(f, fat_copy_off(f, copy) + (uint64_t)s->sector * f->bps,
                     s->data, f->bps) != 0)
            return -1;
    }
    s->dirty = 0;
    return 0;
}

static FatSlot *slot_for(CfsFat *f, uint32_t sector) {
    FatSlot *victim = NULL;
    for (int i = 0; i < f->nslots; i++) {
        FatSlot *s = &f->slots[i];
        if (s->valid && s->sector == sector) {
            s->stamp = ++f->stamp;
            return s;
        }
    }
    for (int i = 0; i < f->nslots; i++) {
        if (!f->slots[i].valid) { victim = &f->slots[i]; break; }
    }
    if (!victim) {
        for (int i = 0; i < f->nslots; i++) {
            if (!f->slots[i].dirty) { victim = &f->slots[i]; break; }
        }
    }
    if (!victim) {
        uint32_t oldest = UINT32_MAX;
        for (int i = 0; i < f->nslots; i++) {
            if (f->slots[i].stamp < oldest) { oldest = f->slots[i].stamp; victim = &f->slots[i]; }
        }
        if (slot_flush(f, victim) != 0) { victim = NULL; }
    }
    if (!victim) return NULL;
    if (fs_read(f, fat_copy_off(f, f->active_fat) + (uint64_t)sector * f->bps,
                victim->data, f->bps) != 0)
        return NULL;
    victim->sector = sector;
    victim->valid = 1;
    victim->dirty = 0;
    victim->stamp = ++f->stamp;
    return victim;
}

/* Little-endian 16-bit read from the active FAT.  A FAT12 entry can land on
 * the last byte of a sector (the packed entries are 1.5 bytes wide), so the
 * two bytes may come from two cached sectors. */
static int fat_read_u16(CfsFat *f, uint64_t byte, uint16_t *out) {
    uint64_t fat_bytes = (uint64_t)f->fat_sz * f->bps;
    if (byte + 2 > fat_bytes) { errno = EIO; return -1; }
    uint32_t sec = (uint32_t)(byte / f->bps);
    uint32_t off = (uint32_t)(byte % f->bps);
    FatSlot *s = slot_for(f, sec);
    if (!s) return -1;
    if (off + 2 <= f->bps) {
        *out = le16(s->data + off);
        return 0;
    }
    uint8_t lo = s->data[off];
    FatSlot *s2 = slot_for(f, sec + 1);
    if (!s2) return -1;
    *out = (uint16_t)(lo | ((uint16_t)s2->data[0] << 8));
    return 0;
}

static int fat_get_raw(CfsFat *f, uint32_t cluster, uint32_t *out) {
    if (cluster > f->max_cluster) { errno = EIO; return -1; }
    uint64_t fat_bytes = (uint64_t)f->fat_sz * f->bps;
    if (f->fat_bits == 32) {
        uint64_t byte = (uint64_t)cluster * 4;
        if (byte + 4 > fat_bytes) { errno = EIO; return -1; }
        FatSlot *s = slot_for(f, (uint32_t)(byte / f->bps));
        if (!s) return -1;
        *out = le32(s->data + (byte % f->bps)) & FAT_MASK;
    } else if (f->fat_bits == 16) {
        uint16_t w;
        if (fat_read_u16(f, (uint64_t)cluster * 2, &w) != 0) return -1;
        *out = w;
    } else {
        uint64_t byte = (uint64_t)cluster + (cluster >> 1);
        uint16_t w;
        if (fat_read_u16(f, byte, &w) != 0) return -1;
        *out = (cluster & 1) ? (uint32_t)(w >> 4) : (uint32_t)(w & 0x0FFF);
    }
    return 0;
}

static int fat_set_raw(CfsFat *f, uint32_t cluster, uint32_t value) {
    if (!f->writable) { errno = EROFS; return -1; }
    /* FAT12/FAT16 are read-only in this driver; refusing here means a write
     * that slipped past the open-time check still cannot corrupt them. */
    if (f->fat_bits != 32) { errno = EROFS; return -1; }
    if (cluster > f->max_cluster) { errno = EIO; return -1; }
    uint64_t byte = (uint64_t)cluster * 4;
    uint64_t fat_bytes = (uint64_t)f->fat_sz * f->bps;
    if (byte + 4 > fat_bytes) { errno = EIO; return -1; }
    FatSlot *s = slot_for(f, (uint32_t)(byte / f->bps));
    if (!s) return -1;
    wr32(s->data + (byte % f->bps), value & FAT_MASK);
    s->dirty = 1;
    f->fat_dirty = 1;
    return 0;
}

static int slot_ptr_cmp(const void *a, const void *b) {
    const FatSlot *x = *(FatSlot *const *)a;
    const FatSlot *y = *(FatSlot *const *)b;
    if (x->sector < y->sector) return -1;
    if (x->sector > y->sector) return 1;
    return 0;
}

/* Commit every dirty FAT sector, merging adjacent ones into one write per
 * target copy.  This is what keeps a many-cluster allocation from making
 * one block-layer call per FAT sector. */
static int fat_commit(CfsFat *f) {
    if (!f->fat_dirty) return 0;
    if (!f->writable) { errno = EROFS; return -1; }
    FatSlot **list = malloc((size_t)f->nslots * sizeof(*list));
    if (!list) { errno = ENOMEM; return -1; }
    int n = 0;
    for (int i = 0; i < f->nslots; i++)
        if (f->slots[i].valid && f->slots[i].dirty) list[n++] = &f->slots[i];
    qsort(list, (size_t)n, sizeof(*list), slot_ptr_cmp);

    uint8_t *stage = malloc((size_t)f->nslots * f->bps);
    if (!stage) {
        free(list);
        errno = ENOMEM;
        return -1;
    }
    int rc = 0;
    for (int i = 0; i < n && rc == 0; ) {
        int j = i + 1;
        while (j < n && list[j]->sector == list[j - 1]->sector + 1) j++;
        uint32_t start = list[i]->sector;
        size_t run = (size_t)(j - i);
        for (int k = i; k < j; k++)
            memcpy(stage + (size_t)(k - i) * f->bps, list[k]->data, f->bps);
        for (uint32_t copy = 0; copy < f->num_fats && rc == 0; copy++) {
            if (!f->mirror && copy != f->active_fat) continue;
            if (fs_write(f, fat_copy_off(f, copy) + (uint64_t)start * f->bps,
                         stage, run * f->bps) != 0)
                rc = -1;
        }
        if (rc == 0)
            for (int k = i; k < j; k++) list[k]->dirty = 0;
        i = j;
    }
    free(stage);
    free(list);
    if (rc == 0) f->fat_dirty = 0;
    return rc;
}

/* ── FAT copy agreement and free count ──────────────────────── */
static int fat_compare_copies(CfsFat *f) {
    if (f->num_fats < 2 || !f->mirror) return 0;
    uint64_t total = (uint64_t)f->fat_sz * f->bps;
    uint8_t *a = malloc(FAT_CHUNK), *b = malloc(FAT_CHUNK);
    if (!a || !b) { free(a); free(b); errno = ENOMEM; return -1; }
    int rc = 0;
    for (uint64_t off = 0; off < total && rc == 0; off += FAT_CHUNK) {
        size_t n = (total - off) > FAT_CHUNK ? FAT_CHUNK : (size_t)(total - off);
        if (fs_read(f, fat_copy_off(f, f->active_fat) + off, a, n) != 0) { rc = -1; break; }
        for (uint32_t copy = 0; copy < f->num_fats; copy++) {
            if (copy == f->active_fat) continue;
            if (fs_read(f, fat_copy_off(f, copy) + off, b, n) != 0) { rc = -1; break; }
            if (memcmp(a, b, n) != 0) { errno = EINVAL; rc = -1; break; }
        }
    }
    free(a);
    free(b);
    return rc;
}

static int fat_preload(CfsFat *f) {
    uint64_t total = (uint64_t)f->fat_sz * f->bps;
    if (total > (uint64_t)f->nslots * f->bps) return 0;
    if (fs_read(f, fat_copy_off(f, f->active_fat), f->pool, (size_t)total) != 0)
        return -1;
    for (uint32_t s = 0; s < f->fat_sz; s++) {
        f->slots[s].sector = s;
        f->slots[s].valid = 1;
        f->slots[s].dirty = 0;
        f->slots[s].stamp = ++f->stamp;
    }
    return 0;
}

/* Count free clusters and remember the first one.  Scanning instead of
 * trusting FSInfo is what makes a container written by another tool (or a
 * stale FSInfo) safe to allocate in.  FAT12/FAT16 entries are packed, so
 * those widths go through the entry reader; FAT32 keeps the fast bulk scan
 * that does not touch the sector cache entry by entry. */
static int fat_scan_free(CfsFat *f) {
    uint64_t first = 0, freec = 0;
    if (f->fat_bits != 32) {
        for (uint32_t c = 2; c <= f->max_cluster; c++) {
            uint32_t v;
            if (fat_get_raw(f, c, &v) != 0) return -1;
            if (v == 0) {
                freec++;
                if (!first) first = c;
            }
        }
    } else {
        uint64_t entries = (uint64_t)f->fat_sz * f->bps / 4;
        uint8_t *buf = malloc(FAT_CHUNK);
        if (!buf) { errno = ENOMEM; return -1; }
        for (uint64_t idx = 0; idx < entries; ) {
            uint64_t left = entries - idx;
            size_t count = left > FAT_CHUNK / 4 ? FAT_CHUNK / 4 : (size_t)left;
            if (fs_read(f, fat_copy_off(f, f->active_fat) + idx * 4, buf,
                        count * 4) != 0) {
                free(buf);
                return -1;
            }
            for (size_t i = 0; i < count; i++) {
                uint64_t cluster = idx + i;
                if (cluster < 2) continue;
                if (cluster > f->max_cluster) break;
                if ((le32(buf + i * 4) & FAT_MASK) == 0) {
                    freec++;
                    if (!first) first = cluster;
                }
            }
            idx += count;
        }
        free(buf);
    }
    if (freec > f->cluster_count) { errno = EINVAL; return -1; }
    f->free_clusters = freec;
    f->next_free = first ? (uint32_t)first : 2;
    return 0;
}

static int fsinfo_commit(CfsFat *f) {
    if (!f->writable || !f->fsinfo_valid) return 0;
    uint8_t *buf = malloc(f->bps);
    if (!buf) { errno = ENOMEM; return -1; }
    if (fs_read(f, (uint64_t)f->fsinfo_sector * f->bps, buf, f->bps) != 0) {
        free(buf);
        return -1;
    }
    if (le32(buf) != 0x41615252u || le32(buf + 484) != 0x61417272u ||
        le32(buf + 508) != 0xAA550000u) {
        free(buf);
        return 0;   /* the sector changed under us; leave it alone */
    }
    wr32(buf + 488, (uint32_t)f->free_clusters);
    wr32(buf + 492, f->free_clusters ? f->next_free : 0xFFFFFFFFu);
    int rc = fs_write(f, (uint64_t)f->fsinfo_sector * f->bps, buf, f->bps);
    if (rc == 0 && f->backup_boot != 0 && f->backup_boot != 0xFFFF &&
        (uint32_t)f->backup_boot + f->fsinfo_sector < f->reserved) {
        uint64_t off = (uint64_t)(f->backup_boot + f->fsinfo_sector) * f->bps;
        rc = fs_write(f, off, buf, f->bps);
    }
    free(buf);
    return rc;
}

/* ── cluster chains ─────────────────────────────────────────── */
static int chain_next(CfsFat *f, uint32_t cluster, uint32_t *next) {
    uint32_t v;
    if (cluster < 2 || cluster > f->max_cluster) { errno = EIO; return -1; }
    if (fat_get_raw(f, cluster, &v) != 0) return -1;
    if (fat_is_eoc(f, v)) { *next = 0; return 0; }
    if (fat_is_bad(f, v) || v < 2 || v > f->max_cluster) { errno = EIO; return -1; }
    *next = v;
    return 1;
}

static int chain_count(CfsFat *f, uint32_t first, uint32_t *count) {
    if (first == 0) { *count = 0; return 0; }
    if (first < 2 || first > f->max_cluster) { errno = EIO; return -1; }
    uint32_t cl = first, n = 0;
    for (;;) {
        if (++n > f->cluster_count) { errno = EIO; return -1; }   /* loop */
        uint32_t v;
        if (fat_get_raw(f, cl, &v) != 0) return -1;
        if (fat_is_eoc(f, v)) break;
        if (fat_is_bad(f, v) || v < 2 || v > f->max_cluster) { errno = EIO; return -1; }
        cl = v;
    }
    *count = n;
    return 0;
}

/* Longest run of free clusters at or after `from`, searching `from..max`
 * then wrapping to 2.  Used to keep freshly written files contiguous. */
static int find_free_run(CfsFat *f, uint32_t want, uint32_t *start) {
    uint32_t hint = f->next_free;
    if (hint < 2 || hint > f->max_cluster) hint = 2;
    int pass;
    for (pass = 0; pass < 2; pass++) {
        uint32_t lo = pass ? 2 : hint;
        uint32_t hi = pass ? (hint > 2 ? hint - 1 : 1) : f->max_cluster;
        uint32_t run = 0, run_at = 0;
        for (uint32_t c = lo; c <= hi; c++) {
            uint32_t v;
            if (fat_get_raw(f, c, &v) != 0) return -1;
            if (v == 0) {
                if (run == 0) run_at = c;
                if (++run == want) { *start = run_at; return 1; }
            } else {
                run = 0;
            }
        }
    }
    return 0;
}

/* Allocate `need` clusters and link them into a chain of their own.  The
 * FAST path is one contiguous run; the fallback scans once and takes the
 * free clusters it finds, so a fragmented volume still fits a file (just
 * not contiguously). */
static int alloc_chain(CfsFat *f, uint32_t need, uint32_t *first, uint32_t *last) {
    if (need == 0) { *first = *last = 0; return 0; }
    if (f->fat_bits != 32) { errno = EROFS; return -1; }
    if (f->free_clusters < need) { errno = ENOSPC; return -1; }
    uint32_t start;
    int r = find_free_run(f, need, &start);
    if (r < 0) return -1;
    if (r == 1) {
        for (uint32_t i = 0; i < need; i++) {
            uint32_t v = (i + 1 == need) ? FAT_EOC : start + i + 1;
            if (fat_set_raw(f, start + i, v) != 0) return -1;
        }
        f->free_clusters -= need;
        f->next_free = (start + need > f->max_cluster) ? 2 : start + need;
        *first = start;
        *last = start + need - 1;
        return 0;
    }

    uint32_t got = 0, prev = 0, fst = 0;
    for (int pass = 0; pass < 2 && got < need; pass++) {
        uint32_t lo = pass ? 2 : f->next_free;
        uint32_t hi = pass ? (f->next_free > 2 ? f->next_free - 1 : 1)
                           : f->max_cluster;
        for (uint32_t c = lo; c <= hi && got < need; c++) {
            uint32_t v;
            if (fat_get_raw(f, c, &v) != 0) return -1;
            if (v != 0) continue;
            if (fat_set_raw(f, c, FAT_EOC) != 0) return -1;
            if (got == 0) fst = c;
            else if (fat_set_raw(f, prev, c) != 0) return -1;
            prev = c;
            got++;
        }
    }
    if (got < need) {
        /* The free count said this could not happen; if it does, hand the
         * partial run back rather than leaking it. */
        uint32_t c = fst, n = 0;
        while (c && n < got) {
            uint32_t v;
            if (fat_get_raw(f, c, &v) != 0) break;
            fat_set_raw(f, c, 0);
            n++;
            if (v >= fat_eoc_min(f)) break;
            c = v;
        }
        if (fst < f->next_free) f->next_free = fst;
        errno = ENOSPC;
        return -1;
    }
    f->free_clusters -= got;
    f->next_free = (prev >= f->max_cluster) ? 2 : prev + 1;
    *first = fst;
    *last = prev;
    return 0;
}

/* Free a chain.  Callers validate with chain_count() first, so a corrupt
 * link cannot leave the entry pointing at a half-freed chain. */
static int fat_free_chain(CfsFat *f, uint32_t first) {
    if (first == 0) return 0;
    if (f->fat_bits != 32) { errno = EROFS; return -1; }
    if (first < 2 || first > f->max_cluster) { errno = EIO; return -1; }
    uint32_t cl = first;
    for (;;) {
        uint32_t v;
        if (fat_get_raw(f, cl, &v) != 0) return -1;
        if (fat_set_raw(f, cl, 0) != 0) return -1;
        f->free_clusters++;
        if (cl < f->next_free) f->next_free = cl;
        if (fat_is_eoc(f, v)) break;
        if (fat_is_bad(f, v) || v < 2 || v > f->max_cluster) { errno = EIO; return -1; }
        cl = v;
    }
    return 0;
}

/* ── timestamps ─────────────────────────────────────────────── */
static void fat_now(const CfsFat *f, uint16_t *date, uint16_t *ftime) {
    time_t now = f->has_fixed_time ? (time_t)f->fixed_time : time(NULL);
    struct tm tmv;
    /* A fixed timestamp is encoded as UTC so the same image built under two
     * different TZ settings stays byte-identical; ordinary writes keep the
     * local-time convention the on-disk format is normally read with. */
    int ok = f->has_fixed_time ? gmtime_r(&now, &tmv) != NULL
                               : localtime_r(&now, &tmv) != NULL;
    if (!ok) { *date = 0; *ftime = 0; return; }
    int y = tmv.tm_year + 1900;
    if (y < 1980) y = 1980;
    if (y > 2107) y = 2107;
    *date = (uint16_t)(((y - 1980) << 9) | ((tmv.tm_mon + 1) << 5) | tmv.tm_mday);
    *ftime = (uint16_t)((tmv.tm_hour << 11) | (tmv.tm_min << 5) | (tmv.tm_sec / 2));
}

static uint64_t fat_time_to_unix(uint16_t date, uint16_t ftime) {
    if (date == 0) return 0;
    struct tm tmv;
    memset(&tmv, 0, sizeof tmv);
    tmv.tm_year = ((date >> 9) & 0x7F) + 80;
    tmv.tm_mon = ((date >> 5) & 0x0F) - 1;
    tmv.tm_mday = date & 0x1F;
    tmv.tm_hour = (ftime >> 11) & 0x1F;
    tmv.tm_min = (ftime >> 5) & 0x3F;
    tmv.tm_sec = (ftime & 0x1F) * 2;
    tmv.tm_isdst = -1;
    time_t r = mktime(&tmv);
    return r < 0 ? 0 : (uint64_t)r;
}

/* ── names ──────────────────────────────────────────────────── */
static int u8_upper(int c) { return (c >= 'a' && c <= 'z') ? c - 32 : c; }

static int valid83(int c) {
    if (c >= 'A' && c <= 'Z') return 1;
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= '0' && c <= '9') return 1;
    return c && strchr("$%'-_@~`!(){}^#&", c) != NULL;
}

static int name_eq(const char *a, const char *b) {
    while (*a && *b) {
        unsigned int ca = (unsigned char)*a++;
        unsigned int cb = (unsigned char)*b++;
        if (ca < 0x80) ca = (unsigned)u8_upper((int)ca);
        if (cb < 0x80) cb = (unsigned)u8_upper((int)cb);
        if (ca != cb) return 0;
    }
    return *a == 0 && *b == 0;
}

/* Decode an 11-byte 8.3 name, applying the NT case flags. */
static void short_to_name(const uint8_t *raw, char *out, size_t outsz) {
    uint8_t sn[11];
    memcpy(sn, raw, 11);
    if (sn[0] == 0x05) sn[0] = 0xE5;
    char base[9], ext[4];
    int bl = 0, el = 0;
    for (int i = 0; i < 8; i++) {
        if (sn[i] == ' ') break;
        base[bl++] = (char)sn[i];
    }
    base[bl] = 0;
    for (int i = 8; i < 11; i++) {
        if (sn[i] == ' ') break;
        ext[el++] = (char)sn[i];
    }
    ext[el] = 0;
    uint8_t nt = raw[12];
    if (nt & 0x08) for (int i = 0; i < bl; i++)
        if (base[i] >= 'A' && base[i] <= 'Z') base[i] += 32;
    if (nt & 0x10) for (int i = 0; i < el; i++)
        if (ext[i] >= 'A' && ext[i] <= 'Z') ext[i] += 32;
    if (el) snprintf(out, outsz, "%s.%s", base, ext);
    else snprintf(out, outsz, "%s", base);
}

static void short_to_upper(const uint8_t *sn, char *out, size_t outsz) {
    char base[9], ext[4];
    int bl = 0, el = 0;
    for (int i = 0; i < 8; i++) {
        if (sn[i] == ' ') break;
        base[bl++] = (char)u8_upper(sn[i]);
    }
    base[bl] = 0;
    for (int i = 8; i < 11; i++) {
        if (sn[i] == ' ') break;
        ext[el++] = (char)u8_upper(sn[i]);
    }
    ext[el] = 0;
    if (el) snprintf(out, outsz, "%s.%s", base, ext);
    else snprintf(out, outsz, "%s", base);
}

/* UTF-8 -> UTF-16, rejecting malformed input.  Returns the unit count or
 * -1 with EINVAL/ENAMETOOLONG. */
static int utf8_to_utf16(const char *s, uint16_t *out, int maxunits) {
    int n = 0;
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        uint32_t cp;
        unsigned char c = *p++;
        int extra;
        uint32_t min;
        if (c < 0x80) { cp = c; extra = 0; min = 0; }
        else if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; extra = 1; min = 0x80; }
        else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; extra = 2; min = 0x800; }
        else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; extra = 3; min = 0x10000; }
        else { errno = EINVAL; return -1; }
        for (int i = 0; i < extra; i++) {
            if ((*p & 0xC0) != 0x80) { errno = EINVAL; return -1; }
            cp = (cp << 6) | (*p++ & 0x3F);
        }
        if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            errno = EINVAL;
            return -1;
        }
        if (cp >= 0x10000) {
            if (n + 2 > maxunits) { errno = ENAMETOOLONG; return -1; }
            cp -= 0x10000;
            out[n++] = (uint16_t)(0xD800 + (cp >> 10));
            out[n++] = (uint16_t)(0xDC00 + (cp & 0x3FF));
        } else {
            if (n + 1 > maxunits) { errno = ENAMETOOLONG; return -1; }
            out[n++] = (uint16_t)cp;
        }
    }
    return n;
}

static int utf16_to_utf8(const uint16_t *u, int n, char *out, size_t outsz) {
    size_t o = 0;
    for (int i = 0; i < n; i++) {
        uint32_t cp = u[i];
        if (cp == 0) break;
        if (cp >= 0xD800 && cp <= 0xDBFF) {
            if (i + 1 < n && u[i + 1] >= 0xDC00 && u[i + 1] <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (u[i + 1] - 0xDC00);
                i++;
            } else {
                cp = 0xFFFD;
            }
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            cp = 0xFFFD;
        }
        int need = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
        if (o + (size_t)need >= outsz) { out[o] = 0; return -1; }
        if (need == 1) out[o++] = (char)cp;
        else if (need == 2) {
            out[o++] = (char)(0xC0 | (cp >> 6));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else if (need == 3) {
            out[o++] = (char)(0xE0 | (cp >> 12));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else {
            out[o++] = (char)(0xF0 | (cp >> 18));
            out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        }
    }
    out[o] = 0;
    return 0;
}

static int validate_name(const char *name) {
    if (!name || !*name) { errno = EINVAL; return -1; }
    size_t len = strlen(name);
    if (len > 1024) { errno = ENAMETOOLONG; return -1; }
    uint16_t units[256];
    int n = utf8_to_utf16(name, units, 255);
    if (n < 0) return -1;
    if (n == 0) { errno = EINVAL; return -1; }
    if (!strcmp(name, ".") || !strcmp(name, "..")) { errno = EINVAL; return -1; }
    if (name[len - 1] == ' ' || name[len - 1] == '.') { errno = EINVAL; return -1; }
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p < 0x20 || strchr("\"*/:<>?\\|", *p)) { errno = EINVAL; return -1; }
    }
    return 0;
}

/* Strict 8.3 representation: valid chars, 1..8 base, 0..3 extension. */
static int name_to_83(const char *name, uint8_t out[11]) {
    size_t len = strlen(name);
    if (len == 0 || len > 12) return -1;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++)
        if (*p >= 0x80 || *p == ' ') return -1;
    const char *dot = strrchr(name, '.');
    size_t bl = dot ? (size_t)(dot - name) : len;
    const char *ext = dot ? dot + 1 : NULL;
    size_t el = dot ? len - bl - 1 : 0;
    if (bl < 1 || bl > 8 || el > 3) return -1;
    if (dot && el == 0) return -1;
    if (memchr(name, '.', bl)) return -1;
    for (size_t i = 0; i < bl; i++) if (!valid83((unsigned char)name[i])) return -1;
    for (size_t i = 0; i < el; i++) if (!valid83((unsigned char)ext[i])) return -1;
    memset(out, ' ', 11);
    for (size_t i = 0; i < bl; i++) out[i] = (uint8_t)u8_upper((unsigned char)name[i]);
    for (size_t i = 0; i < el; i++) out[8 + i] = (uint8_t)u8_upper((unsigned char)ext[i]);
    return 0;
}

/* Sanitised "NAME~N.EXT" alias for a name that cannot be 8.3. */
static void alias_name(const char *name, int n, uint8_t out[11]) {
    const char *dot = strrchr(name, '.');
    size_t blen = dot ? (size_t)(dot - name) : strlen(name);
    const char *extp = dot ? dot + 1 : NULL;
    size_t elen = dot ? strlen(dot + 1) : 0;
    char base[300];
    int bl = 0;
    for (size_t i = 0; i < blen && bl < (int)sizeof base - 1; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c >= 0x80) continue;
        if (c == ' ' || c == '.') continue;
        c = (unsigned char)u8_upper(c);
        base[bl++] = valid83(c) ? (char)c : '_';
    }
    if (bl == 0) base[bl++] = '_';
    char suf[16];
    snprintf(suf, sizeof suf, "~%d", n);
    size_t sl = strlen(suf);
    size_t keep = sl < 8 ? 8 - sl : 1;
    if ((size_t)bl > keep) bl = (int)keep;
    memset(out, ' ', 11);
    for (int i = 0; i < bl; i++) out[i] = (uint8_t)base[i];
    for (size_t i = 0; i < sl && (size_t)bl + i < 8; i++) out[bl + i] = (uint8_t)suf[i];
    for (size_t i = 0; i < elen && i < 3; i++) {
        unsigned char c = (unsigned char)extp[i];
        if (c >= 0x80) continue;
        c = (unsigned char)u8_upper(c);
        out[8 + i] = valid83(c) ? (uint8_t)c : (uint8_t)'_';
    }
}

/* NT case flags: set a bit only when every letter of that part is lower
 * case, which is the rule FAT readers and fsck.fat expect. */
static uint8_t nt_case_flags(const char *name, int direct) {
    if (!direct) return 0;
    const char *dot = strrchr(name, '.');
    size_t blen = dot ? (size_t)(dot - name) : strlen(name);
    const char *ext = dot ? dot + 1 : NULL;
    size_t elen = dot ? strlen(dot + 1) : 0;
    int base_lower = 1, base_alpha = 0, ext_lower = 1, ext_alpha = 0;
    for (size_t i = 0; i < blen; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c >= 0x80) return 0;
        if (c >= 'A' && c <= 'Z') { base_lower = 0; base_alpha = 1; }
        else if (c >= 'a' && c <= 'z') base_alpha = 1;
    }
    for (size_t i = 0; i < elen; i++) {
        unsigned char c = (unsigned char)ext[i];
        if (c >= 0x80) return 0;
        if (c >= 'A' && c <= 'Z') { ext_lower = 0; ext_alpha = 1; }
        else if (c >= 'a' && c <= 'z') ext_alpha = 1;
    }
    uint8_t nt = 0;
    if (base_alpha && base_lower) nt |= 0x08;
    if (ext_alpha && ext_lower) nt |= 0x10;
    return nt;
}

static uint8_t lfn_checksum(const uint8_t *sn) {
    uint8_t sum = 0;
    for (int i = 0; i < 11; i++)
        sum = (uint8_t)(((sum & 1) << 7) + (sum >> 1) + sn[i]);
    return sum;
}

/* Build the LFN records in directory order (highest sequence first). */
static int make_lfn(const char *name, const uint8_t sn[11], uint8_t *out, int *count) {
    uint16_t units[256];
    int nu = utf8_to_utf16(name, units, 255);
    if (nu < 0) return -1;
    int n = (nu + 12) / 13;
    if (n < 1) n = 1;
    if (n > 20) { errno = ENAMETOOLONG; return -1; }
    uint8_t sum = lfn_checksum(sn);
    for (int k = 1; k <= n; k++) {
        uint8_t *e = out + (size_t)(n - k) * 32;
        memset(e, 0, 32);
        e[0] = (uint8_t)(k | (k == n ? 0x40 : 0));
        e[11] = FAT_ATTR_LFN;
        e[13] = sum;
        uint16_t chunk[13];
        for (int j = 0; j < 13; j++) {
            int idx = (k - 1) * 13 + j;
            if (idx < nu) chunk[j] = units[idx];
            else if (idx == nu) chunk[j] = 0x0000;
            else chunk[j] = 0xFFFF;
        }
        for (int j = 0; j < 5; j++) wr16(e + 1 + 2 * j, chunk[j]);
        for (int j = 0; j < 6; j++) wr16(e + 14 + 2 * j, chunk[5 + j]);
        for (int j = 0; j < 2; j++) wr16(e + 28 + 2 * j, chunk[11 + j]);
    }
    *count = n;
    return 0;
}

/* ── directory iteration ────────────────────────────────────── */
typedef struct {
    char     name[768];
    char     short_name[16];
    uint8_t  raw[32];
    uint8_t  attr;
    uint32_t cluster;
    uint64_t size;
    uint64_t mtime;
    uint64_t ent_off;
    uint32_t slot;
    uint32_t lfn_start;
    uint32_t lfn_n;
    int      is_dir;
    int      is_dot;
} FatEnt;

typedef struct {
    uint32_t slots;      /* slots examined (including the end marker) */
    uint32_t end_slot;
    int      has_end;
} DirInfo;

typedef struct {
    uint16_t ch[20][13];
    uint8_t  have[20];
    uint8_t  sum;
    uint32_t first_slot;
    int      maxseq;
    int      n;
    int      bad;
} LfnState;

static void lfn_reset(LfnState *l) { memset(l, 0, sizeof *l); }

static void lfn_add(LfnState *l, const uint8_t *raw, uint32_t slot) {
    int seq = raw[0] & 0x1F;
    if (l->n == 0) l->first_slot = slot;
    if (raw[0] & 0x40) l->maxseq = seq;
    if (seq < 1 || seq > 20 || l->have[seq - 1]) { l->bad = 1; return; }
    for (int j = 0; j < 5; j++) l->ch[seq - 1][j] = le16(raw + 1 + 2 * j);
    for (int j = 0; j < 6; j++) l->ch[seq - 1][5 + j] = le16(raw + 14 + 2 * j);
    for (int j = 0; j < 2; j++) l->ch[seq - 1][11 + j] = le16(raw + 28 + 2 * j);
    l->have[seq - 1] = 1;
    l->n++;
    l->sum = raw[13];
}

static int lfn_apply(LfnState *l, const uint8_t *short11, char *out, size_t outsz) {
    if (l->bad || l->maxseq < 1 || l->n != l->maxseq) return -1;
    for (int i = 0; i < l->maxseq; i++) if (!l->have[i]) return -1;
    if (l->sum != lfn_checksum(short11)) return -1;
    uint16_t units[20 * 13];
    int nu = 0;
    for (int i = 0; i < l->maxseq; i++)
        for (int j = 0; j < 13; j++) units[nu++] = l->ch[i][j];
    int len = 0;
    while (len < nu && units[len] != 0x0000) len++;
    if (len == 0) return -1;
    return utf16_to_utf8(units, len, out, outsz);
}

typedef int (*fat_dir_cb)(CfsFat *f, const FatEnt *e, void *ctx);

typedef struct {
    CfsFat     *f;
    fat_dir_cb  cb;
    void       *ctx;
    DirInfo    *info;
    LfnState    lfn;
    uint32_t    slot;
} DirWalk;

/* Process one 32-byte directory slot: 0 continue, 1 stop, -1 error. */
static int dir_slot(DirWalk *w, const uint8_t *raw, uint64_t off) {
    CfsFat *f = w->f;
    if (raw[0] == 0x00) {
        if (w->info) {
            w->info->slots = w->slot;
            w->info->end_slot = w->slot;
            w->info->has_end = 1;
        }
        return 1;
    }
    if (raw[0] == 0xE5) { lfn_reset(&w->lfn); w->slot++; return 0; }
    uint8_t attr = raw[11];
    if (attr == FAT_ATTR_LFN) { lfn_add(&w->lfn, raw, w->slot); w->slot++; return 0; }
    if (attr & FAT_ATTR_VOLUME) { lfn_reset(&w->lfn); w->slot++; return 0; }

    FatEnt e;
    memset(&e, 0, sizeof e);
    memcpy(e.raw, raw, 32);
    e.attr = attr;
    e.cluster = ((uint32_t)le16(raw + 20) << 16) | le16(raw + 26);
    e.size = le32(raw + 28);
    e.is_dir = (attr & FAT_ATTR_DIR) ? 1 : 0;
    e.is_dot = 0;
    short_to_name(raw, e.short_name, sizeof e.short_name);
    if (lfn_apply(&w->lfn, raw, e.name, sizeof e.name) != 0)
        snprintf(e.name, sizeof e.name, "%s", e.short_name);
    e.mtime = fat_time_to_unix(le16(raw + 24), le16(raw + 22));
    e.ent_off = off;
    e.slot = w->slot;
    e.lfn_n = (uint32_t)w->lfn.n;
    e.lfn_start = w->lfn.n ? w->lfn.first_slot : w->slot;
    e.is_dot = !strcmp(e.short_name, ".") || !strcmp(e.short_name, "..");

    lfn_reset(&w->lfn);
    w->slot++;
    if (w->cb && w->cb(f, &e, w->ctx)) return 1;
    return 0;
}

static int dir_iter(CfsFat *f, uint32_t first, fat_dir_cb cb, void *ctx,
                    DirInfo *info) {
    DirWalk w;
    memset(&w, 0, sizeof w);
    w.f = f;
    w.cb = cb;
    w.ctx = ctx;
    w.info = info;
    lfn_reset(&w.lfn);
    if (info) { info->slots = 0; info->end_slot = 0; info->has_end = 0; }

    /* FAT12/FAT16 root: a fixed region of root_entries 32-byte slots; it is
     * not a cluster chain and has no "." or ".." records. */
    if (!f->is_fat32 && first == f->root_cluster) {
        uint64_t nbytes = (uint64_t)f->root_entries * 32;
        uint8_t *buf = malloc(f->bps);
        if (!buf) { errno = ENOMEM; return -1; }
        int rc = 0;
        for (uint64_t pos = 0; pos < nbytes && rc == 0; pos += f->bps) {
            size_t n = (nbytes - pos) > f->bps ? f->bps : (size_t)(nbytes - pos);
            uint64_t base = (uint64_t)f->root_start * f->bps + pos;
            if (fs_read(f, base, buf, n) != 0) { rc = -1; break; }
            for (size_t i = 0; i + 32 <= n; i += 32) {
                int r = dir_slot(&w, buf + i, base + i);
                if (r != 0) { rc = r; break; }
            }
        }
        free(buf);
        return rc;
    }

    if (first < 2 || first > f->max_cluster) { errno = EIO; return -1; }
    uint8_t *cbuf = malloc(f->cluster_size);
    if (!cbuf) { errno = ENOMEM; return -1; }
    uint32_t epc = f->cluster_size / 32;
    uint32_t cl = first, guard = 0;
    int rc = 0;
    for (;;) {
        if (++guard > f->cluster_count + 1) { errno = EIO; rc = -1; break; }
        if (read_cluster(f, cl, cbuf) != 0) { rc = -1; break; }
        for (uint32_t i = 0; i < epc; i++) {
            int r = dir_slot(&w, cbuf + (size_t)i * 32,
                             cluster_off(f, cl) + (uint64_t)i * 32);
            if (r != 0) { rc = r; break; }
        }
        if (rc != 0) break;
        uint32_t next;
        int r = chain_next(f, cl, &next);
        if (r < 0) { rc = -1; break; }
        if (r == 0) break;
        cl = next;
    }
    free(cbuf);
    return rc;
}

typedef struct {
    const char *name;
    FatEnt *out;
    int found;
} FindCtx;

static int dir_find_cb(CfsFat *f, const FatEnt *e, void *v) {
    FindCtx *c = v;
    (void)f;
    if (name_eq(e->name, c->name) || name_eq(e->short_name, c->name)) {
        *c->out = *e;
        c->found = 1;
        return 1;
    }
    return 0;
}

static int dir_find(CfsFat *f, uint32_t dir, const char *name, FatEnt *out) {
    FindCtx c;
    c.name = name; c.out = out; c.found = 0;
    int r = dir_iter(f, dir, dir_find_cb, &c, NULL);
    if (r < 0) return -1;
    if (!c.found) { errno = ENOENT; return -1; }
    return 0;
}

static int dir_slot_offset(CfsFat *f, uint32_t first, uint32_t slot, uint64_t *off) {
    uint32_t epc = f->cluster_size / 32;
    uint32_t ci = slot / epc, si = slot % epc;
    uint32_t cl = first;
    for (uint32_t i = 0; i < ci; i++) {
        uint32_t next;
        int r = chain_next(f, cl, &next);
        if (r <= 0) { errno = EIO; return -1; }
        cl = next;
    }
    *off = cluster_off(f, cl) + (uint64_t)si * 32;
    return 0;
}

/* Write directory slots in directory order; they may cross a cluster. */
static int dir_write_slots(CfsFat *f, uint32_t first, uint32_t start,
                           const uint8_t *data, uint32_t count) {
    uint32_t epc = f->cluster_size / 32;
    uint32_t ci = start / epc, si = start % epc;
    uint32_t cl = first;
    for (uint32_t i = 0; i < ci; i++) {
        uint32_t next;
        int r = chain_next(f, cl, &next);
        if (r <= 0) { errno = EIO; return -1; }
        cl = next;
    }
    uint32_t pos = 0;
    while (count) {
        uint32_t n = epc - si;
        if (n > count) n = count;
        if (fs_write(f, cluster_off(f, cl) + (uint64_t)si * 32,
                     data + (size_t)pos * 32, (size_t)n * 32) != 0)
            return -1;
        pos += n;
        count -= n;
        si = 0;
        if (count) {
            uint32_t next;
            int r = chain_next(f, cl, &next);
            if (r <= 0) { errno = EIO; return -1; }
            cl = next;
        }
    }
    return 0;
}

static int dir_chain_info(CfsFat *f, uint32_t first, uint32_t *ncl,
                          uint32_t *last) {
    uint32_t cl = first, n = 0, prev = 0;
    for (;;) {
        if (++n > f->cluster_count) { errno = EIO; return -1; }
        prev = cl;
        uint32_t next;
        int r = chain_next(f, cl, &next);
        if (r < 0) return -1;
        if (r == 0) break;
        cl = next;
    }
    *ncl = n;
    *last = prev;
    return 0;
}

/* Zero a freshly allocated chain.  A directory's unused slots have to read
 * as 0x00 (end of directory), and a cluster reclaimed from a deleted file
 * is not zero — the volume may have been written by another tool. */
static int zero_chain(CfsFat *f, uint32_t first, uint32_t count) {
    uint8_t *z = calloc(1, f->cluster_size);
    if (!z) { errno = ENOMEM; return -1; }
    uint32_t cl = first;
    for (uint32_t i = 0; i < count; i++) {
        if (fs_write(f, cluster_off(f, cl), z, f->cluster_size) != 0) {
            free(z);
            return -1;
        }
        if (i + 1 < count) {
            uint32_t next;
            if (fat_get_raw(f, cl, &next) != 0 || fat_is_eoc(f, next)) {
                if (errno == 0) errno = EIO;
                free(z);
                return -1;
            }
            cl = next;
        }
    }
    free(z);
    return 0;
}

/* Find `need` consecutive free slots in a directory, extending its chain
 * when the end marker leaves too few.  Slot order is chain order, so a run
 * may cross from the old last cluster into the new ones. */
static int dir_alloc_slots(CfsFat *f, uint32_t dir, uint32_t need,
                           uint32_t *start) {
    uint32_t ncl, last;
    if (need == 0) { errno = EINVAL; return -1; }
    if (dir_chain_info(f, dir, &ncl, &last) != 0) return -1;
    uint32_t epc = f->cluster_size / 32;
    uint64_t total64 = (uint64_t)ncl * epc;
    if (total64 > 0x7FFFFFFFu) { errno = ENOSPC; return -1; }
    uint32_t total = (uint32_t)total64;
    uint8_t *cbuf = malloc(f->cluster_size);
    if (!cbuf) { errno = ENOMEM; return -1; }
    uint32_t cl = dir, run = 0, run_at = 0;
    for (uint32_t ci = 0; ci < ncl; ci++) {
        if (read_cluster(f, cl, cbuf) != 0) { free(cbuf); return -1; }
        for (uint32_t i = 0; i < epc; i++) {
            uint32_t idx = ci * epc + i;
            const uint8_t *raw = cbuf + (size_t)i * 32;
            if (raw[0] == 0x00) {
                uint64_t avail = (uint64_t)total - idx;
                if (avail >= need) { *start = idx; free(cbuf); return 0; }
                uint32_t add = (uint32_t)(((need - avail) + epc - 1) / epc);
                uint32_t nf, nl;
                if (alloc_chain(f, add, &nf, &nl) != 0) { free(cbuf); return -1; }
                if (zero_chain(f, nf, add) != 0) {
                    fat_free_chain(f, nf);
                    free(cbuf);
                    return -1;
                }
                if (fat_set_raw(f, last, nf) != 0) {
                    fat_free_chain(f, nf);
                    free(cbuf);
                    return -1;
                }
                *start = idx;
                free(cbuf);
                return 0;
            }
            if (raw[0] == 0xE5) {
                if (run == 0) run_at = idx;
                if (++run == need) { *start = run_at; free(cbuf); return 0; }
            } else {
                run = 0;
            }
        }
        uint32_t next;
        int r = chain_next(f, cl, &next);
        if (r < 0) { free(cbuf); return -1; }
        if (r == 0) break;
        cl = next;
    }
    uint32_t add = (uint32_t)((need + epc - 1) / epc);
    uint32_t nf, nl;
    if (alloc_chain(f, add, &nf, &nl) != 0) { free(cbuf); return -1; }
    if (zero_chain(f, nf, add) != 0) {
        fat_free_chain(f, nf);
        free(cbuf);
        return -1;
    }
    if (fat_set_raw(f, last, nf) != 0) {
        fat_free_chain(f, nf);
        free(cbuf);
        return -1;
    }
    *start = total;
    free(cbuf);
    return 0;
}

typedef struct { const uint8_t *sn; const char *text; int used; } ShortCtx;
static int short_cb(CfsFat *f, const FatEnt *e, void *v) {
    (void)f;
    ShortCtx *c = v;
    if (memcmp(e->raw, c->sn, 11) == 0) { c->used = 1; return 1; }
    if (c->text && (name_eq(e->name, c->text) || name_eq(e->short_name, c->text))) {
        c->used = 1;
        return 1;
    }
    return 0;
}

static int short_used(CfsFat *f, uint32_t dir, const uint8_t sn[11],
                      const char *text) {
    ShortCtx c;
    c.sn = sn; c.text = text; c.used = 0;
    int r = dir_iter(f, dir, short_cb, &c, NULL);
    if (r < 0) return -1;
    return c.used;
}

/* Pick the 8.3 alias and decide whether an LFN record is needed. */
static int make_short(CfsFat *f, uint32_t dir, const char *name,
                      uint8_t sn[11], uint8_t *ntres, int *need_lfn) {
    uint8_t direct[11];
    *ntres = 0;
    *need_lfn = 1;
    if (name_to_83(name, direct) == 0) {
        char text[16];
        short_to_upper(direct, text, sizeof text);
        int used = short_used(f, dir, direct, text);
        if (used < 0) return -1;
        if (!used) {
            memcpy(sn, direct, 11);
            if (strcmp(name, text) == 0) { *need_lfn = 0; return 0; }
            if (name_eq(name, text)) {
                *ntres = nt_case_flags(name, 1);
                return 0;
            }
        }
    }
    for (int n = 1; n <= 999999; n++) {
        uint8_t cand[11];
        char text[16];
        alias_name(name, n, cand);
        short_to_upper(cand, text, sizeof text);
        int used = short_used(f, dir, cand, text);
        if (used < 0) return -1;
        if (!used) { memcpy(sn, cand, 11); return 0; }
    }
    errno = ENOSPC;
    return -1;
}

static void build_raw(CfsFat *f, uint8_t raw[32], const uint8_t sn[11],
                      uint8_t attr, uint8_t ntres, uint32_t cluster,
                      uint32_t size) {
    uint16_t d, t;
    fat_now(f, &d, &t);
    memset(raw, 0, 32);
    memcpy(raw, sn, 11);
    raw[11] = attr;
    raw[12] = ntres;
    wr16(raw + 14, t);
    wr16(raw + 16, d);
    wr16(raw + 18, d);
    wr16(raw + 20, (uint16_t)(cluster >> 16));
    wr16(raw + 22, t);
    wr16(raw + 24, d);
    wr16(raw + 26, (uint16_t)cluster);
    wr32(raw + 28, size);
}

/* Add one entry to a directory, writing its LFN records when the exact
 * spelling needs them.  On success `out` describes the new short entry. */
static int dir_add_entry(CfsFat *f, uint32_t dir, const char *name,
                         uint8_t attr, uint32_t cluster, uint32_t size,
                         FatEnt *out) {
    if (validate_name(name) != 0) return -1;
    FatEnt tmp;
    if (dir_find(f, dir, name, &tmp) == 0) {
        errno = EEXIST;
        return -1;
    }
    if (errno != ENOENT) return -1;

    uint8_t sn[11], ntres;
    int need_lfn;
    if (make_short(f, dir, name, sn, &ntres, &need_lfn) != 0) return -1;

    uint8_t raws[32];
    build_raw(f, raws, sn, attr, ntres, cluster, size);

    uint8_t lfns[20 * 32];
    int nlfn = 0;
    if (need_lfn && make_lfn(name, sn, lfns, &nlfn) != 0) return -1;

    uint32_t need = (uint32_t)nlfn + 1;
    uint32_t start;
    if (dir_alloc_slots(f, dir, need, &start) != 0) return -1;

    uint8_t *buf = malloc((size_t)need * 32);
    if (!buf) { errno = ENOMEM; return -1; }
    if (nlfn) memcpy(buf, lfns, (size_t)nlfn * 32);
    memcpy(buf + (size_t)nlfn * 32, raws, 32);
    int rc = dir_write_slots(f, dir, start, buf, need);
    free(buf);
    if (rc != 0) return -1;

    if (out) {
        memset(out, 0, sizeof *out);
        memcpy(out->raw, raws, 32);
        snprintf(out->name, sizeof out->name, "%s", name);
        short_to_name(raws, out->short_name, sizeof out->short_name);
        out->attr = attr;
        out->is_dir = (attr & FAT_ATTR_DIR) ? 1 : 0;
        out->cluster = cluster;
        out->size = size;
        out->mtime = fat_time_to_unix(le16(raws + 24), le16(raws + 22));
        out->slot = start + (uint32_t)nlfn;
        out->lfn_n = (uint32_t)nlfn;
        out->lfn_start = start;
        if (dir_slot_offset(f, dir, out->slot, &out->ent_off) != 0) return -1;
    }
    return 0;
}

/* ── path resolution ────────────────────────────────────────── */
static void root_ent(CfsFat *f, FatEnt *e) {
    memset(e, 0, sizeof *e);
    e->attr = FAT_ATTR_DIR;
    e->is_dir = 1;
    e->cluster = f->root_cluster;
    snprintf(e->name, sizeof e->name, "/");
    snprintf(e->short_name, sizeof e->short_name, "/");
    e->slot = UINT32_MAX;
}

static int path_split(const char *path, char *buf, size_t bufsz,
                      char **comp, int maxcomp, int *ncomp) {
    if (!path) { errno = EINVAL; return -1; }
    size_t len = strlen(path);
    if (len >= bufsz) { errno = ENAMETOOLONG; return -1; }
    memcpy(buf, path, len + 1);
    int n = 0;
    char *p = buf;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        if (n >= maxcomp) { errno = ENAMETOOLONG; return -1; }
        comp[n++] = p;
        while (*p && *p != '/') p++;
        if (*p) *p++ = 0;
    }
    *ncomp = n;
    return 0;
}

static int resolve_comp(CfsFat *f, char **comp, int ncomp, FatEnt *out) {
    FatEnt cur;
    root_ent(f, &cur);
    for (int i = 0; i < ncomp; i++) {
        if (!cur.is_dir) { errno = ENOTDIR; return -1; }
        if (!strcmp(comp[i], ".")) continue;
        if (!strcmp(comp[i], "..")) {
            if (cur.cluster == f->root_cluster) { root_ent(f, &cur); continue; }
            FatEnt up;
            if (dir_find(f, cur.cluster, "..", &up) != 0) return -1;
            if (!up.is_dir) { errno = EIO; return -1; }
            if (up.cluster == 0) root_ent(f, &cur);
            else if (up.cluster < 2 || up.cluster > f->max_cluster) { errno = EIO; return -1; }
            else cur = up;
            continue;
        }
        FatEnt e;
        if (dir_find(f, cur.cluster, comp[i], &e) != 0) return -1;
        cur = e;
    }
    *out = cur;
    return 0;
}

static int fat_lookup(CfsFat *f, const char *path, FatEnt *out) {
    char buf[1024];
    char *comp[64];
    int n;
    if (path_split(path, buf, sizeof buf, comp, 64, &n) != 0) return -1;
    return resolve_comp(f, comp, n, out);
}

/* Split a path whose last component is about to be created or removed.
 * Returns the parent directory and copies the leaf into `leaf`. */
static int split_parent(CfsFat *f, const char *path, FatEnt *parent,
                        char *leaf, size_t leafsz) {
    char buf[1024];
    char *comp[64];
    int n;
    if (path_split(path, buf, sizeof buf, comp, 64, &n) != 0) return -1;
    if (n == 0) { errno = EINVAL; return -1; }
    if (resolve_comp(f, comp, n - 1, parent) != 0) return -1;
    if (!parent->is_dir) { errno = ENOTDIR; return -1; }
    snprintf(leaf, leafsz, "%s", comp[n - 1]);
    return 0;
}

/* ── file handles ───────────────────────────────────────────── */
static int file_cluster_at(CfsFatFile *fh, uint32_t idx, uint32_t *out) {
    CfsFat *f = fh->f;
    if (idx >= fh->nclusters) { errno = EIO; return -1; }
    uint32_t ci, cl;
    if (fh->cur_valid && idx >= fh->cur_index) {
        ci = fh->cur_index;
        cl = fh->cur_cluster;
    } else {
        ci = 0;
        cl = fh->first_cluster;
    }
    while (ci < idx) {
        uint32_t v;
        if (cl < 2 || cl > f->max_cluster) { errno = EIO; return -1; }
        if (fat_get_raw(f, cl, &v) != 0) return -1;
        if (fat_is_eoc(f, v) || fat_is_bad(f, v) || v < 2 || v > f->max_cluster) {
            errno = EIO;
            return -1;
        }
        cl = v;
        ci++;
    }
    fh->cur_index = ci;
    fh->cur_cluster = cl;
    fh->cur_valid = 1;
    *out = cl;
    return 0;
}

static int ensure_capacity(CfsFatFile *fh, uint64_t end) {
    CfsFat *f = fh->f;
    uint64_t cs = f->cluster_size;
    uint64_t want = (end + cs - 1) / cs;
    if (want <= fh->nclusters) return 0;
    uint64_t need = want - fh->nclusters;
    while (need) {
        uint32_t chunk = need > (1u << 20) ? (1u << 20) : (uint32_t)need;
        uint32_t first, last;
        if (alloc_chain(f, chunk, &first, &last) != 0) return -1;
        if (fh->nclusters == 0) fh->first_cluster = first;
        else if (fat_set_raw(f, fh->last_cluster, first) != 0) return -1;
        fh->last_cluster = last;
        fh->nclusters += chunk;
        fh->dirty = 1;
        need -= chunk;
    }
    return 0;
}

static ssize_t write_data(CfsFatFile *fh, const uint8_t *buf, size_t n,
                          uint64_t off) {
    CfsFat *f = fh->f;
    uint64_t cs = f->cluster_size;
    size_t done = 0;
    while (done < n) {
        uint32_t idx = (uint32_t)(off / cs);
        uint32_t within = (uint32_t)(off % cs);
        uint32_t cl;
        if (file_cluster_at(fh, idx, &cl) != 0) return -1;
        uint32_t run = 1;
        while (idx + run < fh->nclusters) {
            uint32_t nx;
            if (file_cluster_at(fh, idx + run, &nx) != 0) return -1;
            if (nx != cl + run) break;
            run++;
        }
        uint64_t avail = (uint64_t)run * cs - within;
        size_t chunk = (size_t)avail;
        if (chunk > n - done) chunk = n - done;
        if (fs_write(f, cluster_off(f, cl) + within, buf + done, chunk) != 0)
            return -1;
        done += chunk;
        off += chunk;
    }
    return (ssize_t)done;
}

static int zero_range(CfsFatFile *fh, uint64_t from, uint64_t to) {
    uint8_t *z = calloc(1, FAT_CHUNK);
    if (!z) { errno = ENOMEM; return -1; }
    while (from < to) {
        size_t n = (to - from) > FAT_CHUNK ? FAT_CHUNK : (size_t)(to - from);
        if (write_data(fh, z, n, from) != (ssize_t)n) { free(z); return -1; }
        from += n;
    }
    free(z);
    return 0;
}

static int file_commit(CfsFatFile *fh) {
    if (!fh->dirty) return 0;
    CfsFat *f = fh->f;
    uint8_t raw[32];
    uint16_t d, t;
    memcpy(raw, fh->raw, 32);
    wr16(raw + 20, (uint16_t)(fh->first_cluster >> 16));
    wr16(raw + 26, (uint16_t)fh->first_cluster);
    wr32(raw + 28, (uint32_t)fh->size);
    fat_now(f, &d, &t);
    wr16(raw + 22, t);
    wr16(raw + 24, d);
    if (fs_write(f, fh->ent_off, raw, 32) != 0) return -1;
    memcpy(fh->raw, raw, 32);
    fh->dirty = 0;
    return 0;
}

int cfs_fat_file_open(CfsFat *f, const char *path, int flags, CfsFatFile **out) {
    if (!f || !out || (flags & ~(CFS_FAT_CREATE | CFS_FAT_TRUNC))) {
        errno = EINVAL;
        return -1;
    }
    if ((flags & (CFS_FAT_CREATE | CFS_FAT_TRUNC)) && !f->writable) {
        errno = EROFS;
        return -1;
    }
    FatEnt ent;
    int found = 0;
    if (fat_lookup(f, path, &ent) == 0) found = 1;
    else if (errno != ENOENT) return -1;

    if (!found) {
        if (!(flags & CFS_FAT_CREATE)) { errno = ENOENT; return -1; }
        FatEnt parent;
        char leaf[1024];
        if (split_parent(f, path, &parent, leaf, sizeof leaf) != 0) return -1;
        if (dir_add_entry(f, parent.cluster, leaf, FAT_ATTR_ARCHIVE, 0, 0, &ent) != 0)
            return -1;
    } else {
        if (ent.is_dir) { errno = EISDIR; return -1; }
        if (flags & CFS_FAT_TRUNC) {
            uint32_t n = 0;
            if (ent.cluster && chain_count(f, ent.cluster, &n) != 0) return -1;
            if (ent.cluster && fat_free_chain(f, ent.cluster) != 0) return -1;
            ent.cluster = 0;
            ent.size = 0;
            wr16(ent.raw + 20, 0);
            wr16(ent.raw + 26, 0);
            wr32(ent.raw + 28, 0);
            if (fs_write(f, ent.ent_off, ent.raw, 32) != 0) return -1;
        }
    }

    uint32_t nclusters = 0;
    if (ent.cluster && chain_count(f, ent.cluster, &nclusters) != 0) return -1;
    if (ent.cluster == 0 && ent.size != 0) { errno = EIO; return -1; }
    if (ent.size > (uint64_t)nclusters * f->cluster_size) { errno = EIO; return -1; }

    CfsFatFile *fh = calloc(1, sizeof *fh);
    if (!fh) { errno = ENOMEM; return -1; }
    fh->f = f;
    fh->first_cluster = ent.cluster;
    fh->last_cluster = nclusters ? ent.cluster : 0;
    fh->nclusters = nclusters;
    if (nclusters) {
        /* find the last cluster once, so extension can append in O(1) */
        uint32_t cl = ent.cluster;
        for (uint32_t i = 1; i < nclusters; i++) {
            uint32_t v;
            if (fat_get_raw(f, cl, &v) != 0) { free(fh); return -1; }
            cl = v;
        }
        fh->last_cluster = cl;
    }
    fh->size = ent.size;
    fh->ent_off = ent.ent_off;
    memcpy(fh->raw, ent.raw, 32);
    fh->writable = f->writable;
    fh->next = f->files;
    f->files = fh;
    *out = fh;
    return 0;
}

ssize_t cfs_fat_file_read(CfsFatFile *fh, void *buf, size_t size, uint64_t offset) {
    if (!fh || (!buf && size)) { errno = EINVAL; return -1; }
    if (offset >= fh->size) return 0;
    if (size > fh->size - offset) size = (size_t)(fh->size - offset);
    CfsFat *f = fh->f;
    uint64_t cs = f->cluster_size;
    size_t done = 0;
    while (done < size) {
        uint32_t idx = (uint32_t)(offset / cs);
        uint32_t within = (uint32_t)(offset % cs);
        uint32_t cl;
        if (file_cluster_at(fh, idx, &cl) != 0) return -1;
        uint32_t run = 1;
        while (idx + run < fh->nclusters) {
            uint32_t nx;
            if (file_cluster_at(fh, idx + run, &nx) != 0) return -1;
            if (nx != cl + run) break;
            run++;
        }
        uint64_t avail = (uint64_t)run * cs - within;
        size_t chunk = (size_t)avail;
        if (chunk > size - done) chunk = size - done;
        if (fs_read(f, cluster_off(f, cl) + within, (uint8_t *)buf + done, chunk) != 0)
            return -1;
        done += chunk;
        offset += chunk;
    }
    return (ssize_t)done;
}

ssize_t cfs_fat_file_write(CfsFatFile *fh, const void *buf, size_t size,
                           uint64_t offset) {
    if (!fh || (!buf && size)) { errno = EINVAL; return -1; }
    if (!fh->f->writable || !fh->writable) { errno = EROFS; return -1; }
    if (size == 0) return 0;
    if (offset > 0xFFFFFFFFULL || size > 0xFFFFFFFFULL - offset) {
        errno = EFBIG;
        return -1;
    }
    uint64_t end = offset + size;
    if (ensure_capacity(fh, end) != 0) return -1;
    if (offset > fh->size) {
        if (zero_range(fh, fh->size, offset) != 0) return -1;
        fh->size = offset;
    }
    if (write_data(fh, buf, size, offset) != (ssize_t)size) return -1;
    if (end > fh->size) fh->size = end;
    fh->dirty = 1;
    return (ssize_t)size;
}

uint64_t cfs_fat_file_size(CfsFatFile *fh) {
    return fh ? fh->size : 0;
}

int cfs_fat_file_sync(CfsFatFile *fh) {
    if (!fh) { errno = EINVAL; return -1; }
    int rc = 0;
    if (fh->dirty && file_commit(fh) != 0) rc = -1;
    if (rc == 0 && fh->f->writable && fat_commit(fh->f) != 0) rc = -1;
    return rc;
}

int cfs_fat_file_close(CfsFatFile *fh) {
    if (!fh) return 0;
    CfsFat *f = fh->f;
    int rc = 0;
    if (fh->dirty && file_commit(fh) != 0) rc = -1;
    CfsFatFile **pp = &f->files;
    while (*pp && *pp != fh) pp = &(*pp)->next;
    if (*pp == fh) *pp = fh->next;
    free(fh);
    return rc;
}

/* ── volume open/close ──────────────────────────────────────── */
CfsFat *cfs_fat_open(CFS *c, uint64_t base, uint64_t size, int writable) {
    if (!c || size == 0) { errno = EINVAL; return NULL; }
    if (base > UINT64_MAX - size) { errno = EINVAL; return NULL; }
    uint64_t devsz = cfs_block_size(c);
    if (base + size > devsz) { errno = EINVAL; return NULL; }

    CfsFat *f = calloc(1, sizeof *f);
    if (!f) { errno = ENOMEM; return NULL; }
    f->c = c;
    f->base = base;
    f->size = size;
    f->writable = writable ? 1 : 0;

    uint8_t bs[512];
    if (cfs_block_read(c, bs, sizeof bs, (off_t)base) != (ssize_t)sizeof bs) {
        errno = EIO;
        goto fail;
    }
    if (bs[510] != 0x55 || bs[511] != 0xAA) { errno = EINVAL; goto fail; }

    f->bps = le16(bs + 0x0B);
    f->spc = bs[0x0D];
    f->reserved = le16(bs + 0x0E);
    f->num_fats = bs[0x10];
    uint16_t root_ents = le16(bs + 0x11);
    uint16_t total16 = le16(bs + 0x13);
    uint16_t fat16 = le16(bs + 0x16);
    uint32_t total32 = le32(bs + 0x20);
    uint32_t fat32 = le32(bs + 0x24);

    if (f->bps != 512 && f->bps != 1024 && f->bps != 2048 && f->bps != 4096) {
        errno = EINVAL; goto fail;
    }
    if (!f->spc || (f->spc & (f->spc - 1)) || f->spc > 128) { errno = EINVAL; goto fail; }
    f->cluster_size = f->bps * f->spc;
    if (f->cluster_size > 65536) { errno = EINVAL; goto fail; }
    if (f->reserved == 0 || f->num_fats == 0) { errno = EINVAL; goto fail; }

    /* Both BPB shapes are accepted.  FAT32 is identified by its geometry
     * (zero root entries, fat_sz16 zero, fat_sz32 set) rather than the
     * cluster-count heuristic, so the small FAT32 images mkfs.fat makes are
     * readable too.  FAT12/16 has a fixed root directory and fat_sz16; the
     * cluster count then picks which of the two.  The bytes at 0x24 for a
     * FAT12/16 volume are boot code, not fat_sz32 — the Alpine EFI image
     * carries a nonzero value there — so only the FAT32 branch reads them. */
    int is32 = (root_ents == 0 && fat16 == 0 && fat32 != 0);
    int is1216 = (root_ents != 0 && fat16 != 0);
    if (!is32 && !is1216) { errno = EINVAL; goto fail; }
    f->is_fat32 = is32;
    f->total_sectors = total16 ? total16 : total32;
    if (f->total_sectors == 0) { errno = EINVAL; goto fail; }
    if ((uint64_t)f->total_sectors * f->bps > size) { errno = EINVAL; goto fail; }

    uint64_t data_start;
    if (is32) {
        f->fat_bits = 32;
        f->fat_sz = fat32;
        f->ext_flags = le16(bs + 0x28);
        f->root_cluster = le32(bs + 0x2C);
        f->fsinfo_sector = le16(bs + 0x30);
        f->backup_boot = le16(bs + 0x32);
        data_start = (uint64_t)f->reserved + (uint64_t)f->num_fats * f->fat_sz;
        if (data_start >= f->total_sectors) { errno = EINVAL; goto fail; }
        uint64_t clusters = (f->total_sectors - data_start) / f->spc;
        if (clusters == 0 || clusters > FAT_MAX_CLUSTER) { errno = EINVAL; goto fail; }
        f->cluster_count = (uint32_t)clusters;
        f->max_cluster = (uint32_t)clusters + 1;
        if ((uint64_t)f->fat_sz * f->bps / 4 < (uint64_t)f->cluster_count + 2) {
            errno = EINVAL;
            goto fail;
        }
        if (f->root_cluster < 2 || f->root_cluster > f->max_cluster) {
            errno = EINVAL;
            goto fail;
        }
        if (f->ext_flags & 0x80) {
            f->mirror = 0;
            f->active_fat = f->ext_flags & 0x0F;
            if (f->active_fat >= f->num_fats) f->active_fat = 0;
        } else {
            f->mirror = 1;
            f->active_fat = 0;
        }
    } else {
        f->fat_sz = fat16;
        uint64_t root_start = (uint64_t)f->reserved +
                              (uint64_t)f->num_fats * f->fat_sz;
        uint64_t root_sectors = ((uint64_t)root_ents * 32 + f->bps - 1) / f->bps;
        data_start = root_start + root_sectors;
        if (data_start >= f->total_sectors) { errno = EINVAL; goto fail; }
        uint64_t clusters = (f->total_sectors - data_start) / f->spc;
        if (clusters == 0) { errno = EINVAL; goto fail; }
        if (clusters < 4085) f->fat_bits = 12;
        else if (clusters < 65525) f->fat_bits = 16;
        else { errno = EINVAL; goto fail; }
        f->cluster_count = (uint32_t)clusters;
        f->max_cluster = (uint32_t)clusters + 1;
        if (f->max_cluster >= fat_eoc_min(f)) { errno = EINVAL; goto fail; }
        uint64_t need_bytes = f->fat_bits == 12
            ? ((uint64_t)(f->cluster_count + 2) * 3 + 1) / 2
            : (uint64_t)(f->cluster_count + 2) * 2;
        if (need_bytes > (uint64_t)f->fat_sz * f->bps) { errno = EINVAL; goto fail; }
        f->root_start = (uint32_t)root_start;
        f->root_entries = root_ents;
        f->root_cluster = FAT_ROOT_MARKER;   /* sentinel: fixed root region */
        f->mirror = 1;
        f->active_fat = 0;
        f->fsinfo_sector = 0;
        f->backup_boot = 0;
        /* Writing FAT12/16 is deliberately out of scope.  Refuse instead of
         * exposing a writable handle that would have to invent 12-bit
         * packing, root-region growth and FSInfo semantics. */
        if (writable) { errno = EROFS; goto fail; }
    }
    f->data_start = (uint32_t)data_start;

    f->nslots = (int)(FAT_CACHE_BYTES / f->bps);
    if (f->nslots > FAT_CACHE_SLOTS) f->nslots = FAT_CACHE_SLOTS;
    if (f->nslots < 16) f->nslots = 16;
    f->pool = malloc((size_t)f->nslots * f->bps);
    f->slots = calloc((size_t)f->nslots, sizeof(*f->slots));
    if (!f->pool || !f->slots) { errno = ENOMEM; goto fail; }
    for (int i = 0; i < f->nslots; i++) f->slots[i].data = f->pool + (size_t)i * f->bps;

    if (fat_compare_copies(f) != 0) goto fail;
    if (fat_preload(f) != 0) goto fail;
    if (fat_scan_free(f) != 0) goto fail;

    if (f->is_fat32) {
        uint32_t root_n = 0;
        if (chain_count(f, f->root_cluster, &root_n) != 0) goto fail;
        if (root_n == 0) { errno = EIO; goto fail; }

        if (f->fsinfo_sector != 0 && f->fsinfo_sector != 0xFFFF &&
            (uint32_t)f->fsinfo_sector < f->reserved) {
            uint8_t *fi = malloc(f->bps);
            if (!fi) { errno = ENOMEM; goto fail; }
            if (fs_read(f, (uint64_t)f->fsinfo_sector * f->bps, fi, f->bps) == 0 &&
                le32(fi) == 0x41615252u && le32(fi + 484) == 0x61417272u &&
                le32(fi + 508) == 0xAA550000u)
                f->fsinfo_valid = 1;
            free(fi);
        }
    } else {
        /* The fixed root has no chain to validate; make sure its first
         * sector is readable so an out-of-range geometry fails here. */
        uint8_t probe[32];
        if (fs_read(f, (uint64_t)f->root_start * f->bps, probe, sizeof probe) != 0)
            goto fail;
    }
    return f;

fail:
    {
        int saved = errno;
        free(f->slots);
        free(f->pool);
        free(f);
        errno = saved;
    }
    return NULL;
}

void cfs_fat_set_fixed_time(CfsFat *f, uint32_t t) {
    if (!f) return;
    f->fixed_time = t;
    f->has_fixed_time = 1;
}

int cfs_fat_close(CfsFat *f) {
    if (!f) return 0;
    int rc = 0;
    CfsFatFile *fh = f->files;
    while (fh) {
        CfsFatFile *next = fh->next;
        if (fh->dirty && file_commit(fh) != 0) rc = -1;
        free(fh);
        fh = next;
    }
    f->files = NULL;
    if (f->writable) {
        if (fat_commit(f) != 0) rc = -1;
        if (fsinfo_commit(f) != 0) rc = -1;
    }
    free(f->slots);
    free(f->pool);
    free(f);
    return rc;
}

int cfs_fat_statfs(CfsFat *f, uint64_t *total_bytes, uint64_t *free_bytes) {
    if (!f) { errno = EINVAL; return -1; }
    if (total_bytes)
        *total_bytes = (uint64_t)f->cluster_count * f->cluster_size;
    if (free_bytes)
        *free_bytes = f->free_clusters * f->cluster_size;
    return 0;
}

/* ── directories and whole-file helpers ─────────────────────── */
typedef struct { CfsFatEntry *out; int max; int n; } LsCtx;
static int ls_cb(CfsFat *f, const FatEnt *e, void *v) {
    (void)f;
    LsCtx *c = v;
    if (e->is_dot) return 0;
    if (c->n >= c->max) return 1;
    CfsFatEntry *o = &c->out[c->n++];
    memset(o, 0, sizeof *o);
    snprintf(o->name, sizeof o->name, "%s", e->name);
    snprintf(o->short_name, sizeof o->short_name, "%s", e->short_name);
    o->is_dir = (e->attr & FAT_ATTR_DIR) ? 1 : 0;
    o->attr = e->attr;
    o->first_cluster = e->cluster;
    o->size = e->size;
    o->mtime = e->mtime;
    return c->n >= c->max;
}

int cfs_fat_ls(CfsFat *f, const char *path, CfsFatEntry *out, int max) {
    if (!f || max < 0 || (max && !out)) { errno = EINVAL; return -1; }
    FatEnt ent;
    if (fat_lookup(f, path, &ent) != 0) return -1;
    if (!ent.is_dir) { errno = ENOTDIR; return -1; }
    if (max == 0) return 0;
    LsCtx c;
    c.out = out; c.max = max; c.n = 0;
    int r = dir_iter(f, ent.cluster, ls_cb, &c, NULL);
    if (r < 0) return -1;
    return c.n;
}

static void ent_to_public(const FatEnt *e, CfsFatEntry *o) {
    memset(o, 0, sizeof *o);
    snprintf(o->name, sizeof o->name, "%s", e->name);
    snprintf(o->short_name, sizeof o->short_name, "%s", e->short_name);
    o->is_dir = (e->attr & FAT_ATTR_DIR) ? 1 : 0;
    o->attr = e->attr;
    o->first_cluster = e->cluster;
    o->size = e->size;
    o->mtime = e->mtime;
}

int cfs_fat_stat(CfsFat *f, const char *path, CfsFatEntry *out) {
    if (!f || !out) { errno = EINVAL; return -1; }
    FatEnt ent;
    if (fat_lookup(f, path, &ent) != 0) return -1;
    ent_to_public(&ent, out);
    if (ent.cluster == f->root_cluster) {
        snprintf(out->name, sizeof out->name, "/");
        out->is_dir = 1;
    }
    return 0;
}

int cfs_fat_mkdir(CfsFat *f, const char *path) {
    if (!f) { errno = EINVAL; return -1; }
    if (!f->writable) { errno = EROFS; return -1; }
    FatEnt parent;
    char leaf[1024];
    if (split_parent(f, path, &parent, leaf, sizeof leaf) != 0) return -1;
    if (validate_name(leaf) != 0) return -1;

    uint32_t cl, last;
    if (alloc_chain(f, 1, &cl, &last) != 0) return -1;
    uint8_t *buf = calloc(1, f->cluster_size);
    if (!buf) { errno = ENOMEM; fat_free_chain(f, cl); return -1; }
    static const uint8_t dot[11] = { '.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ' };
    static const uint8_t dotdot[11] = { '.', '.', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ' };
    uint8_t raw[32];
    build_raw(f, raw, dot, FAT_ATTR_DIR, 0, cl, 0);
    memcpy(buf, raw, 32);
    uint32_t up = (parent.cluster == f->root_cluster) ? 0 : parent.cluster;
    build_raw(f, raw, dotdot, FAT_ATTR_DIR, 0, up, 0);
    memcpy(buf + 32, raw, 32);
    int rc = fs_write(f, cluster_off(f, cl), buf, f->cluster_size);
    free(buf);
    if (rc != 0) { fat_free_chain(f, cl); return -1; }

    if (dir_add_entry(f, parent.cluster, leaf, FAT_ATTR_DIR, cl, 0, NULL) != 0) {
        fat_free_chain(f, cl);
        return -1;
    }
    return 0;
}

typedef struct { int nonempty; } EmptyCtx;
static int empty_cb(CfsFat *f, const FatEnt *e, void *v) {
    (void)f;
    if (e->is_dot) return 0;
    ((EmptyCtx *)v)->nonempty = 1;
    return 1;
}

static int dir_empty(CfsFat *f, uint32_t dir) {
    EmptyCtx c;
    c.nonempty = 0;
    int r = dir_iter(f, dir, empty_cb, &c, NULL);
    if (r < 0) return -1;
    return c.nonempty ? 0 : 1;
}

int cfs_fat_unlink(CfsFat *f, const char *path) {
    if (!f) { errno = EINVAL; return -1; }
    if (!f->writable) { errno = EROFS; return -1; }
    FatEnt parent;
    char leaf[1024];
    if (split_parent(f, path, &parent, leaf, sizeof leaf) != 0) return -1;

    if (!strcmp(leaf, ".") || !strcmp(leaf, "..")) { errno = EINVAL; return -1; }
    FatEnt ent;
    if (dir_find(f, parent.cluster, leaf, &ent) != 0) return -1;
    if (ent.is_dir) {
        int empty = dir_empty(f, ent.cluster);
        if (empty < 0) return -1;
        if (!empty) { errno = ENOTEMPTY; return -1; }
    }
    if (ent.cluster) {
        uint32_t n;
        if (chain_count(f, ent.cluster, &n) != 0) return -1;
    }

    uint32_t count = ent.slot - ent.lfn_start + 1;
    if (count == 0 || count > 21) { errno = EIO; return -1; }
    uint8_t *buf = malloc((size_t)count * 32);
    if (!buf) { errno = ENOMEM; return -1; }
    memset(buf, 0, (size_t)count * 32);
    for (uint32_t i = 0; i < count; i++) buf[(size_t)i * 32] = 0xE5;
    int rc = dir_write_slots(f, parent.cluster, ent.lfn_start, buf, count);
    free(buf);
    if (rc != 0) return -1;
    if (ent.cluster && fat_free_chain(f, ent.cluster) != 0) return -1;
    return 0;
}

int cfs_fat_read_file(CfsFat *f, const char *path, void *buf, size_t bufsz,
                      size_t *out_size) {
    if (!f || (!buf && bufsz)) { errno = EINVAL; return -1; }
    CfsFatFile *fh;
    if (cfs_fat_file_open(f, path, 0, &fh) != 0) return -1;
    uint64_t sz = cfs_fat_file_size(fh);
    size_t want = sz > bufsz ? bufsz : (size_t)sz;
    ssize_t r = cfs_fat_file_read(fh, buf, want, 0);
    int saved = errno;
    int rc = 0;
    if (r < 0) rc = -1;
    else if (out_size) *out_size = (size_t)r;
    if (cfs_fat_file_close(fh) != 0) rc = -1;
    errno = saved;
    return rc;
}

int cfs_fat_write_file(CfsFat *f, const char *path, const void *buf, size_t size) {
    if (!f || (!buf && size)) { errno = EINVAL; return -1; }
    CfsFatFile *fh;
    if (cfs_fat_file_open(f, path, CFS_FAT_CREATE | CFS_FAT_TRUNC, &fh) != 0)
        return -1;
    int rc = 0;
    if (size && cfs_fat_file_write(fh, buf, size, 0) != (ssize_t)size) rc = -1;
    int saved = errno;
    if (cfs_fat_file_close(fh) != 0) rc = -1;
    errno = saved;
    return rc;
}