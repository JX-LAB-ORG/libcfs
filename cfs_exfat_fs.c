/* cfs_exfat_fs.c — exFAT read/write on a device range.
 *
 * Layout comes entirely from the boot sector, so this works on a freshly
 * formatted container, on a partition inside one, and on an image some other
 * tool wrote.  Every byte goes through cfs_block_read()/cfs_block_write() at
 * (base + fs_offset); nothing here knows about containers.
 *
 * exFAT has no fixed directory records: a file is a *set* of 32-byte entries
 * (0x85 primary, 0xC0 stream extension, one or more 0xC1 name entries) tied
 * together by a 16-bit rotate-right checksum and a 16-bit name hash.  Both
 * are verified before a set is believed; a set that fails is skipped whole,
 * never decoded.  Cluster chains are walked with ClusterCount as a hard
 * bound, and a cluster the allocation bitmap does not mark allocated is
 * treated as corruption.  The bitmap, not the boot sector's PercentInUse
 * byte, decides what is free.
 *
 * The write path keeps the FAT in a sector cache and commits it as coalesced
 * runs on sync/close, writing every FAT copy.  Allocation is bitmap-first:
 * a contiguous run when one exists, otherwise the free clusters in scan
 * order.  Directory streams grow by appending clusters and rewriting their
 * own stream entry (DataLength/ValidDataLength) in the parent.
 *
 * A subtle point about directory growth: readers stop at the first 0x00
 * EntryType ("end of directory").  If the tail of the old last cluster is
 * too small for the new entry set, appending would put the set after that
 * 0x00 and hide it, so the unused tail is filled with deleted entries
 * (InUse cleared) first, which moves the visible end to the new cluster.
 */
#include "cfs.h"
#include "cfs_exfat_fs.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EXFAT_ENTRY_SIZE    32u
/* Reads accept the whole spec range 0xFFFFFFF8..0xFFFFFFFF; writes use
 * 0xFFFFFFFF because exfatprogs' fsck treats only that value as EOF. */
#define EXFAT_EOC_MIN       0xFFFFFFF8u
#define EXFAT_EOC           0xFFFFFFFFu
#define EXFAT_BAD_CLUSTER   0xFFFFFFF7u
#define EXFAT_MAX_CLUSTERS  0xFFFFFFF5u
#define EXFAT_ATTR_RO       0x0001u
#define EXFAT_ATTR_DIR      0x0010u
#define EXFAT_ATTR_ARCHIVE  0x0020u
#define EXFAT_CACHE_SLOTS   256
#define EXFAT_CHUNK         (64u * 1024u)
#define EXFAT_BMP_MAX       (256ull << 20)
#define EXFAT_CLUSTER_MAX   (32u * 1024 * 1024)

typedef struct {
    uint8_t *data;
    uint32_t sector;
    uint32_t stamp;
    uint8_t  valid;
    uint8_t  dirty;
} ExSlot;

struct CfsExfatFile {
    CfsExfat   *f;
    uint64_t    ent_off;      /* absolute offset of the 0x85 primary entry */
    uint16_t    sec_count;
    uint16_t    attr;
    uint32_t    first_cluster;
    uint64_t    size;         /* DataLength */
    uint64_t    vdl;          /* ValidDataLength */
    uint32_t   *clusters;
    uint32_t    nclusters;
    uint32_t    clcap;
    int         no_fat_chain;
    int         writable;
    int         dirty;
    /* Parent directory of this file's entry, for a set that straddles a
     * cluster boundary on update. */
    uint32_t    pfirst;
    uint64_t    plen;
    int         pis_root;
    int         pnofat;
    int         has_parent;
    CfsExfatFile *next;
};

struct CfsExfat {
    CFS     *c;
    uint64_t base, size;
    int      writable;

    /* Geometry, all from the boot sector. */
    uint32_t bps;             /* bytes per sector (512..4096) */
    uint32_t spc;             /* sectors per cluster */
    uint32_t cluster_size;
    uint64_t volume_sectors;
    uint32_t fat_offset;      /* sectors */
    uint32_t fat_length;      /* sectors */
    uint32_t heap_offset;     /* sectors */
    uint32_t cluster_count;
    uint32_t max_cluster;     /* cluster_count + 1 */
    uint32_t root_cluster;
    uint32_t serial;
    uint32_t num_fats;
    uint32_t active_fat;
    uint64_t heap_byte;

    /* Allocation bitmap, authoritative and cached whole. */
    uint8_t *bitmap;
    uint64_t bmp_length;
    uint32_t *bmp_clusters;
    uint32_t bmp_nclusters;
    uint64_t free_clusters;
    uint32_t next_free;
    int      bitmap_dirty;

    /* FAT sector cache; every commit writes every copy. */
    ExSlot  *slots;
    int      nslots;
    uint8_t *pool;
    uint32_t stamp;
    int      fat_dirty;

    /* The first 512 bytes of the boot sector.  VolumeFlags and PercentInUse
     * are excluded from the boot-region checksum, so updating them needs no
     * checksum rewrite; both the main and backup regions are written. */
    uint8_t  boot[512];
    int      boot_dirty;
    int      dirty_on_disk;

    CfsExfatFile *files;
};

/* ── little-endian helpers ──────────────────────────────────── */
static uint16_t le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t le64(const uint8_t *p) {
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}
static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32));
}

/* ── device-range I/O ───────────────────────────────────────── */
static int fs_read(CfsExfat *f, uint64_t off, void *buf, size_t n) {
    if (off > f->size || n > f->size - off) { errno = EIO; return -1; }
    ssize_t r = cfs_block_read(f->c, buf, n, (off_t)(f->base + off));
    if (r != (ssize_t)n) { errno = EIO; return -1; }
    return 0;
}

static int fs_write(CfsExfat *f, uint64_t off, const void *buf, size_t n) {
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

static uint64_t cluster_off(const CfsExfat *f, uint32_t cluster) {
    return f->heap_byte + (uint64_t)(cluster - 2) * f->cluster_size;
}

static uint64_t fat_copy_off(const CfsExfat *f, uint32_t copy) {
    return ((uint64_t)f->fat_offset + (uint64_t)copy * f->fat_length) * f->bps;
}

static int read_cluster(CfsExfat *f, uint32_t cluster, uint8_t *buf) {
    if (cluster < 2 || cluster > f->max_cluster) { errno = EIO; return -1; }
    return fs_read(f, cluster_off(f, cluster), buf, f->cluster_size);
}

static int write_cluster(CfsExfat *f, uint32_t cluster, const uint8_t *buf) {
    if (cluster < 2 || cluster > f->max_cluster) { errno = EIO; return -1; }
    return fs_write(f, cluster_off(f, cluster), buf, f->cluster_size);
}

/* ── FAT sector cache ───────────────────────────────────────── */
static int slot_flush(CfsExfat *f, ExSlot *s) {
    if (!s->dirty) return 0;
    for (uint32_t copy = 0; copy < f->num_fats; copy++) {
        if (fs_write(f, fat_copy_off(f, copy) + (uint64_t)s->sector * f->bps,
                     s->data, f->bps) != 0)
            return -1;
    }
    s->dirty = 0;
    return 0;
}

static ExSlot *slot_for(CfsExfat *f, uint32_t sector) {
    ExSlot *victim = NULL;
    for (int i = 0; i < f->nslots; i++) {
        ExSlot *s = &f->slots[i];
        if (s->valid && s->sector == sector) {
            s->stamp = ++f->stamp;
            return s;
        }
    }
    for (int i = 0; i < f->nslots; i++)
        if (!f->slots[i].valid) { victim = &f->slots[i]; break; }
    if (!victim)
        for (int i = 0; i < f->nslots; i++)
            if (!f->slots[i].dirty) { victim = &f->slots[i]; break; }
    if (!victim) {
        uint32_t oldest = UINT32_MAX;
        for (int i = 0; i < f->nslots; i++)
            if (f->slots[i].stamp < oldest) {
                oldest = f->slots[i].stamp;
                victim = &f->slots[i];
            }
        if (slot_flush(f, victim) != 0) return NULL;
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

static int fat_cache_init(CfsExfat *f) {
    uint64_t total = (uint64_t)f->fat_length * f->bps;
    uint32_t n = EXFAT_CACHE_SLOTS;
    uint64_t fit = (total + f->bps - 1) / f->bps;
    if ((uint64_t)n > fit) n = (uint32_t)fit;
    if (n < 1) n = 1;
    f->slots = calloc(n, sizeof *f->slots);
    f->pool = malloc((size_t)n * f->bps);
    if (!f->slots || !f->pool) { errno = ENOMEM; return -1; }
    f->nslots = (int)n;
    for (uint32_t i = 0; i < n; i++)
        f->slots[i].data = f->pool + (size_t)i * f->bps;
    if (total <= (uint64_t)n * f->bps) {
        if (fs_read(f, fat_copy_off(f, f->active_fat), f->pool,
                    (size_t)total) != 0)
            return -1;
        for (uint32_t s = 0; s < fit; s++) {
            f->slots[s].sector = s;
            f->slots[s].valid = 1;
            f->slots[s].stamp = ++f->stamp;
        }
    }
    return 0;
}

static int fat_get(CfsExfat *f, uint32_t cluster, uint32_t *out) {
    if (cluster < 2 || cluster > f->max_cluster) { errno = EIO; return -1; }
    uint64_t byte = (uint64_t)cluster * 4;
    uint64_t total = (uint64_t)f->fat_length * f->bps;
    if (byte + 4 > total) { errno = EIO; return -1; }
    ExSlot *s = slot_for(f, (uint32_t)(byte / f->bps));
    if (!s) return -1;
    *out = le32(s->data + (byte % f->bps));
    return 0;
}

static int fat_set(CfsExfat *f, uint32_t cluster, uint32_t value) {
    if (!f->writable) { errno = EROFS; return -1; }
    if (cluster < 2 || cluster > f->max_cluster) { errno = EIO; return -1; }
    uint64_t byte = (uint64_t)cluster * 4;
    uint64_t total = (uint64_t)f->fat_length * f->bps;
    if (byte + 4 > total) { errno = EIO; return -1; }
    ExSlot *s = slot_for(f, (uint32_t)(byte / f->bps));
    if (!s) return -1;
    wr32(s->data + (byte % f->bps), value);
    s->dirty = 1;
    f->fat_dirty = 1;
    return 0;
}

static int slot_ptr_cmp(const void *a, const void *b) {
    const ExSlot *x = *(ExSlot *const *)a;
    const ExSlot *y = *(ExSlot *const *)b;
    if (x->sector < y->sector) return -1;
    if (x->sector > y->sector) return 1;
    return 0;
}

/* Commit every dirty FAT sector, coalescing adjacent sectors into one write
 * per copy.  A many-cluster allocation therefore does not make one block
 * call per 4-byte entry. */
static int fat_commit(CfsExfat *f) {
    if (!f->fat_dirty) return 0;
    if (!f->writable) { errno = EROFS; return -1; }
    ExSlot **list = malloc((size_t)f->nslots * sizeof *list);
    if (!list) { errno = ENOMEM; return -1; }
    int n = 0;
    for (int i = 0; i < f->nslots; i++)
        if (f->slots[i].valid && f->slots[i].dirty) list[n++] = &f->slots[i];
    qsort(list, (size_t)n, sizeof *list, slot_ptr_cmp);

    uint8_t *stage = malloc((size_t)f->nslots * f->bps);
    if (!stage) { free(list); errno = ENOMEM; return -1; }
    int rc = 0;
    for (int i = 0; i < n && rc == 0; ) {
        int j = i + 1;
        while (j < n && list[j]->sector == list[j - 1]->sector + 1) j++;
        uint32_t start = list[i]->sector;
        size_t run = (size_t)(j - i);
        for (int k = i; k < j; k++)
            memcpy(stage + (size_t)(k - i) * f->bps, list[k]->data, f->bps);
        for (uint32_t copy = 0; copy < f->num_fats && rc == 0; copy++)
            if (fs_write(f, fat_copy_off(f, copy) + (uint64_t)start * f->bps,
                         stage, run * f->bps) != 0)
                rc = -1;
        if (rc == 0)
            for (int k = i; k < j; k++) list[k]->dirty = 0;
        i = j;
    }
    free(stage);
    free(list);
    if (rc == 0) f->fat_dirty = 0;
    return rc;
}

/* ── allocation bitmap ──────────────────────────────────────── */
static int bmp_get(const CfsExfat *f, uint32_t cluster) {
    if (!f->bitmap) return 0;
    if (cluster < 2 || cluster > f->max_cluster) return 0;
    uint32_t idx = cluster - 2;
    if ((uint64_t)idx >= f->cluster_count) return 0;
    return (f->bitmap[idx >> 3] >> (idx & 7)) & 1;
}

static void bmp_set(CfsExfat *f, uint32_t cluster) {
    uint32_t idx = cluster - 2;
    f->bitmap[idx >> 3] |= (uint8_t)(1u << (idx & 7));
    f->bitmap_dirty = 1;
}

static void bmp_clear(CfsExfat *f, uint32_t cluster) {
    uint32_t idx = cluster - 2;
    f->bitmap[idx >> 3] &= (uint8_t)~(1u << (idx & 7));
    f->bitmap_dirty = 1;
}

/* Read/write a byte range of a cluster stream (the bitmap's own chain or a
 * file's chain), coalescing physically contiguous clusters. */
static int clusters_read(CfsExfat *f, const uint32_t *cl, uint32_t ncl,
                         uint64_t off, void *buf, size_t len) {
    if (len == 0) return 0;
    if (ncl == 0 || off > (uint64_t)ncl * f->cluster_size ||
        len > (uint64_t)ncl * f->cluster_size - off) { errno = EIO; return -1; }
    uint8_t *p = buf;
    while (len) {
        uint32_t idx = (uint32_t)(off / f->cluster_size);
        uint32_t within = (uint32_t)(off % f->cluster_size);
        uint32_t run = 1;
        while (idx + run < ncl && cl[idx + run] == cl[idx] + run) run++;
        size_t avail = (size_t)run * f->cluster_size - within;
        size_t chunk = len < avail ? len : avail;
        if (fs_read(f, cluster_off(f, cl[idx]) + within, p, chunk) != 0)
            return -1;
        p += chunk;
        off += chunk;
        len -= chunk;
    }
    return 0;
}

static int clusters_write(CfsExfat *f, const uint32_t *cl, uint32_t ncl,
                          uint64_t off, const void *buf, size_t len) {
    if (len == 0) return 0;
    if (ncl == 0 || off > (uint64_t)ncl * f->cluster_size ||
        len > (uint64_t)ncl * f->cluster_size - off) { errno = ENOSPC; return -1; }
    const uint8_t *p = buf;
    while (len) {
        uint32_t idx = (uint32_t)(off / f->cluster_size);
        uint32_t within = (uint32_t)(off % f->cluster_size);
        uint32_t run = 1;
        while (idx + run < ncl && cl[idx + run] == cl[idx] + run) run++;
        size_t avail = (size_t)run * f->cluster_size - within;
        size_t chunk = len < avail ? len : avail;
        if (fs_write(f, cluster_off(f, cl[idx]) + within, p, chunk) != 0)
            return -1;
        p += chunk;
        off += chunk;
        len -= chunk;
    }
    return 0;
}

static int bmp_commit(CfsExfat *f) {
    if (!f->bitmap_dirty) return 0;
    if (!f->writable) { errno = EROFS; return -1; }
    int rc = clusters_write(f, f->bmp_clusters, f->bmp_nclusters, 0,
                            f->bitmap, (size_t)f->bmp_length);
    if (rc == 0) f->bitmap_dirty = 0;
    return rc;
}

/* ── boot sector ────────────────────────────────────────────── */
static uint32_t exfat_sum32(const uint8_t *p, size_t n, int skip_boot) {
    uint32_t cs = 0;
    for (size_t i = 0; i < n; i++) {
        if (skip_boot && (i == 106 || i == 107 || i == 112)) continue;
        cs = ((cs & 1u) ? 0x80000000u : 0u) + (cs >> 1) + p[i];
    }
    return cs;
}

static uint16_t exfat_sum16(const uint8_t *p, size_t n) {
    uint16_t cs = 0;
    for (size_t i = 0; i < n; i++) {
        if (i == 2 || i == 3) continue;      /* the set checksum field */
        cs = (uint16_t)(((cs & 1u) ? 0x8000u : 0u) + (cs >> 1) + p[i]);
    }
    return cs;
}

static int boot_header_ok(const uint8_t *bs) {
    if (memcmp(bs + 3, "EXFAT   ", 8) != 0) return 0;
    if (bs[510] != 0x55 || bs[511] != 0xAA) return 0;
    unsigned shift = bs[108];
    if (shift < 9 || shift > 12) return 0;
    return 1;
}

/* The boot region is the boot sector plus 10 more sectors; sector 11 carries
 * the checksum (the same 32-bit value repeated to fill it). */
static int boot_region_ok(CfsExfat *f, uint64_t off, uint32_t bps) {
    size_t n = 11u * bps;
    uint8_t *buf = malloc(n);
    uint8_t *sum = malloc(bps);
    if (!buf || !sum) { free(buf); free(sum); errno = ENOMEM; return -1; }
    int rc = -1;
    if (fs_read(f, off, buf, n) == 0 &&
        fs_read(f, off + n, sum, bps) == 0) {
        uint32_t want = exfat_sum32(buf, n, 1);
        rc = 0;
        for (uint32_t i = 0; i < bps; i += 4)
            if (le32(sum + i) != want) { rc = -1; break; }
    }
    free(buf);
    free(sum);
    return rc;
}

/* ── cluster chains ─────────────────────────────────────────── */
/* Load a chain.  `known_len` (bytes) with `exact` bounds and (for FAT
 * chains) validates the length; `validate` additionally requires every
 * cluster to be marked allocated in the bitmap.  Detects loops, free links
 * and out-of-range links by construction: the walk is capped at
 * ClusterCount and every link is range-checked. */
static int chain_load(CfsExfat *f, uint32_t first, int no_fat_chain,
                      uint64_t known_len, int exact, int validate,
                      uint32_t **out, uint32_t *out_n) {
    *out = NULL;
    *out_n = 0;
    uint64_t expected = 0;
    if (known_len) {
        expected = known_len / f->cluster_size +
                   (known_len % f->cluster_size ? 1 : 0);
        if (expected > f->cluster_count) { errno = EIO; return -1; }
    }
    if (first == 0) {
        if (exact && known_len != 0) { errno = EIO; return -1; }
        return 0;
    }
    if (first < 2 || first > f->max_cluster) { errno = EIO; return -1; }

    uint32_t cap = no_fat_chain ? (uint32_t)expected : 16;
    if (cap == 0) cap = 1;
    uint32_t n = 0;
    uint32_t *cl = malloc((size_t)cap * sizeof *cl);
    if (!cl) { errno = ENOMEM; return -1; }

    if (no_fat_chain) {
        if (!exact || expected == 0) { free(cl); errno = EIO; return -1; }
        if ((uint64_t)first + expected - 1 > f->max_cluster) {
            free(cl);
            errno = EIO;
            return -1;
        }
        for (uint64_t i = 0; i < expected; i++) {
            uint32_t c = first + (uint32_t)i;
            if (validate && !bmp_get(f, c)) { free(cl); errno = EIO; return -1; }
            cl[n++] = c;
        }
    } else {
        uint32_t c = first;
        for (;;) {
            if (n >= f->cluster_count) { free(cl); errno = EIO; return -1; }
            if (c < 2 || c > f->max_cluster) { free(cl); errno = EIO; return -1; }
            if (validate && !bmp_get(f, c)) { free(cl); errno = EIO; return -1; }
            if (n == cap) {
                uint64_t ncap = (uint64_t)cap * 2;
                if (ncap > (uint64_t)f->cluster_count + 1)
                    ncap = (uint64_t)f->cluster_count + 1;
                if (ncap <= n) { free(cl); errno = EIO; return -1; }
                cap = (uint32_t)ncap;
                uint32_t *nc = realloc(cl, (size_t)cap * sizeof *cl);
                if (!nc) { free(cl); errno = ENOMEM; return -1; }
                cl = nc;
            }
            cl[n++] = c;
            if (exact && n > expected) { free(cl); errno = EIO; return -1; }
            uint32_t next;
            if (fat_get(f, c, &next) != 0) { free(cl); return -1; }
            if (next >= EXFAT_EOC_MIN) break;
            if (next == EXFAT_BAD_CLUSTER || next < 2 ||
                next > f->max_cluster || next == c) {
                free(cl);
                errno = EIO;
                return -1;
            }
            c = next;
        }
        if (exact && n != expected) { free(cl); errno = EIO; return -1; }
    }
    *out = cl;
    *out_n = n;
    return 0;
}

/* Load a file's chain.  A foreign implementation may leave a preallocated
 * tail (more clusters than DataLength needs) on a FAT-chained file; that is
 * legal, so n >= expected is accepted and the tail stays allocated.  A
 * contiguous (NoFatChain) stream has no explicit chain length — its length
 * is exactly the rounded DataLength — so it stays exact. */
static int file_chain_load(CfsExfat *f, uint32_t first, int nofat,
                           uint64_t data_len, uint32_t **out, uint32_t *n) {
    if (chain_load(f, first, nofat, data_len, nofat ? 1 : 0, 1, out, n) != 0)
        return -1;
    uint64_t expected = data_len / f->cluster_size +
                        (data_len % f->cluster_size ? 1 : 0);
    if (*n < expected) {
        free(*out);
        *out = NULL;
        *n = 0;
        errno = EIO;
        return -1;
    }
    return 0;
}

/* Find a run of `want` free bitmap bits, starting at next_free and wrapping.
 * Returns 1 with *first set, 0 when no run exists. */
static int bmp_find_run(CfsExfat *f, uint32_t want, uint32_t *first) {
    if (want == 0) return 0;
    uint32_t hint = f->next_free;
    if (hint < 2 || hint > f->max_cluster) hint = 2;
    for (int pass = 0; pass < 2; pass++) {
        uint32_t lo = pass ? 2 : hint;
        uint32_t hi = pass ? (hint > 2 ? hint - 1 : 1) : f->max_cluster;
        uint32_t run = 0, run_at = 0;
        for (uint32_t c = lo; c <= hi; c++) {
            if (!bmp_get(f, c)) {
                if (run == 0) run_at = c;
                if (++run == want) { *first = run_at; return 1; }
            } else {
                run = 0;
            }
        }
    }
    return 0;
}

/* Allocate `need` clusters and link them into a FAT chain of their own.
 * Returns the cluster array (caller frees) and its first cluster.  The
 * bitmap is marked first; on a FAT write failure the bits are rolled back. */
static int alloc_chain(CfsExfat *f, uint32_t need, uint32_t **out,
                       uint32_t *out_first) {
    *out = NULL;
    *out_first = 0;
    if (need == 0) return 0;
    if (!f->writable) { errno = EROFS; return -1; }
    if (need > f->free_clusters) { errno = ENOSPC; return -1; }
    uint32_t *cl = malloc((size_t)need * sizeof *cl);
    if (!cl) { errno = ENOMEM; return -1; }

    uint32_t got = 0;
    uint32_t start;
    if (bmp_find_run(f, need, &start)) {
        for (uint32_t i = 0; i < need; i++) cl[got++] = start + i;
    } else {
        for (uint32_t c = 2; c <= f->max_cluster && got < need; c++)
            if (!bmp_get(f, c)) cl[got++] = c;
    }
    if (got < need) { free(cl); errno = ENOSPC; return -1; }

    for (uint32_t i = 0; i < need; i++) bmp_set(f, cl[i]);
    f->free_clusters -= need;
    f->next_free = (cl[need - 1] >= f->max_cluster) ? 2 : cl[need - 1] + 1;

    for (uint32_t i = 0; i < need; i++) {
        uint32_t v = (i + 1 == need) ? EXFAT_EOC : cl[i + 1];
        if (fat_set(f, cl[i], v) != 0) {
            for (uint32_t k = 0; k < need; k++) {
                fat_set(f, cl[k], 0);
                if (bmp_get(f, cl[k])) { bmp_clear(f, cl[k]); f->free_clusters++; }
            }
            free(cl);
            return -1;
        }
    }
    *out = cl;
    *out_first = cl[0];
    return 0;
}

static void free_chain(CfsExfat *f, const uint32_t *cl, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        if (cl[i] < 2 || cl[i] > f->max_cluster) continue;
        fat_set(f, cl[i], 0);
        if (bmp_get(f, cl[i])) {
            bmp_clear(f, cl[i]);
            f->free_clusters++;
        }
        if (cl[i] < f->next_free) f->next_free = cl[i];
    }
}

/* ── timestamps ─────────────────────────────────────────────── */
static uint32_t exfat_now(void) {
    time_t now = time(NULL);
    struct tm tmv;
    if (!localtime_r(&now, &tmv)) return 0;
    int y = tmv.tm_year + 1900;
    if (y < 1980) y = 1980;
    if (y > 2107) y = 2107;
    return ((uint32_t)(y - 1980) << 25) |
           ((uint32_t)(tmv.tm_mon + 1) << 21) |
           ((uint32_t)tmv.tm_mday << 16) |
           ((uint32_t)tmv.tm_hour << 11) |
           ((uint32_t)tmv.tm_min << 5) |
           (uint32_t)(tmv.tm_sec / 2);
}

static uint64_t exfat_time_to_unix(uint32_t ts) {
    if (ts == 0) return 0;
    struct tm tmv;
    memset(&tmv, 0, sizeof tmv);
    tmv.tm_year = (int)((ts >> 25) & 0x7F) + 80;
    tmv.tm_mon  = (int)((ts >> 21) & 0x0F) - 1;
    tmv.tm_mday = (int)((ts >> 16) & 0x1F);
    tmv.tm_hour = (int)((ts >> 11) & 0x1F);
    tmv.tm_min  = (int)((ts >> 5) & 0x3F);
    tmv.tm_sec  = (int)(ts & 0x1F) * 2;
    if (tmv.tm_mon < 0 || tmv.tm_mday < 1) return 0;
    tmv.tm_isdst = -1;
    time_t r = mktime(&tmv);
    return r < 0 ? 0 : (uint64_t)r;
}

/* ── names ──────────────────────────────────────────────────── */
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

/* The name hash in a Stream Extension entry.  ASCII folding is exactly what
 * the standard up-case table does for ASCII, which is the name set this
 * driver writes (see the header). */
static uint16_t exfat_name_hash(const uint16_t *u, int n) {
    uint16_t h = 0;
    for (int i = 0; i < n; i++) {
        uint16_t c = u[i];
        if (c >= 'a' && c <= 'z') c = (uint16_t)(c - 32);
        h = (uint16_t)(((h & 1u) ? 0x8000u : 0u) + (h >> 1) + (c & 0xFF));
        h = (uint16_t)(((h & 1u) ? 0x8000u : 0u) + (h >> 1) + (c >> 8));
    }
    return h;
}

static int name_eq_units(const uint16_t *a, const uint16_t *b, int n) {
    for (int i = 0; i < n; i++) {
        uint16_t ca = a[i], cb = b[i];
        if (ca < 0x80 && ca >= 'a' && ca <= 'z') ca = (uint16_t)(ca - 32);
        if (cb < 0x80 && cb >= 'a' && cb <= 'z') cb = (uint16_t)(cb - 32);
        if (ca != cb) return 0;
    }
    return 1;
}

/* Validate a name we are about to write.  The up-case table is not applied,
 * so only ASCII names are accepted by the write path. */
static int validate_name(const char *name, uint16_t *units, int *nunits) {
    if (!name || !*name) { errno = EINVAL; return -1; }
    size_t len = strlen(name);
    if (len > 4096) { errno = ENAMETOOLONG; return -1; }
    if (!strcmp(name, ".") || !strcmp(name, "..")) { errno = EINVAL; return -1; }
    if (name[len - 1] == ' ' || name[len - 1] == '.') { errno = EINVAL; return -1; }
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p < 0x20 || *p >= 0x80 || strchr("\"*/:<>?\\|", *p)) {
            errno = EINVAL;
            return -1;
        }
    }
    int n = utf8_to_utf16(name, units, 255);
    if (n <= 0) return -1;
    *nunits = n;
    return 0;
}

/* ── directory entries ──────────────────────────────────────── */
typedef struct {
    uint64_t ent_off;        /* absolute offset of the primary entry */
    uint32_t slot;
    uint16_t sec_count;
    uint16_t attr;
    uint32_t first_cluster;
    uint64_t data_len;
    uint64_t vdl;
    uint8_t  sflags;
    uint8_t  name_len;
    uint16_t name_hash;
    uint16_t units[256];
    int      n_units;
    char     name[768];
    uint64_t mtime;
    /* Set when resolve_path synthesised this entry for a path that ended in
     * "." or ".." (or was "/"): the node is real, but there is no primary
     * entry on disk to delete. */
    uint8_t  synthetic;
} ExEnt;

/* Decode and verify one entry set.  Returns 0 only when the checksum, the
 * secondary layout, the name length and the name hash all agree. */
static int ent_parse_set(const uint8_t *set, uint32_t nent, ExEnt *e) {
    if (nent < 3 || set[0] != 0x85) return -1;
    uint32_t sec = set[1];
    if (sec + 1 != nent) return -1;
    if (exfat_sum16(set, (size_t)nent * EXFAT_ENTRY_SIZE) != le16(set + 2))
        return -1;

    const uint8_t *stream = set + EXFAT_ENTRY_SIZE;
    if (stream[0] != 0xC0) return -1;
    uint8_t name_len = stream[3];
    if (name_len == 0) return -1;
    uint32_t name_entries = (name_len + 14u) / 15u;
    if (sec != 1 + name_entries) return -1;

    uint64_t dlen = le64(stream + 24);
    uint64_t vdl  = le64(stream + 8);
    if (vdl > dlen) return -1;
    if (dlen == 0 && le32(stream + 20) != 0) return -1;

    uint16_t units[256];
    uint32_t got = 0;
    for (uint32_t i = 0; i < name_entries; i++) {
        const uint8_t *ne = set + (size_t)(2 + i) * EXFAT_ENTRY_SIZE;
        if (ne[0] != 0xC1) return -1;
        for (int j = 0; j < 15 && got < name_len; j++)
            units[got++] = le16(ne + 2 + 2 * j);
    }
    if (got != name_len) return -1;
    for (uint32_t i = 0; i < name_len; i++)
        if (units[i] == 0) return -1;
    if (exfat_name_hash(units, (int)name_len) != le16(stream + 4))
        return -1;

    memset(e, 0, sizeof *e);
    e->sec_count = (uint16_t)sec;
    e->attr = le16(set + 4);
    e->mtime = exfat_time_to_unix(le32(set + 12));
    e->sflags = stream[1];
    e->name_len = name_len;
    e->name_hash = le16(stream + 4);
    e->first_cluster = le32(stream + 20);
    e->data_len = dlen;
    e->vdl = vdl;
    e->n_units = (int)name_len;
    memcpy(e->units, units, (size_t)name_len * sizeof *units);
    if (utf16_to_utf8(units, (int)name_len, e->name, sizeof e->name) != 0)
        return -1;
    return 0;
}

typedef struct {
    uint32_t first;
    uint32_t *cl;
    uint32_t nclusters;
    uint64_t data_len;
    uint64_t self_ent_off;   /* absolute offset of this dir's own 0x85 entry */
    int      is_root;
    int      no_fat_chain;
    /* The directory containing this one, when the path walk knows it.  An
     * entry set may straddle a cluster boundary, and rewriting this
     * directory's own entry then needs the parent's chain to address it. */
    uint32_t pfirst;
    uint64_t plen;
    int      pis_root;
    int      pnofat;
    int      has_parent;
} ExDir;

typedef struct {
    uint32_t first;
    uint64_t data_len;
    uint64_t ent_off;
    int      is_root;
    int      no_fat_chain;
    uint32_t pfirst;         /* parent of this node, same caveat as ExDir */
    uint64_t plen;
    int      pis_root;
    int      pnofat;
    int      has_parent;
} ExNode;

static int dir_open_node(CfsExfat *f, const ExNode *n, ExDir *d) {
    memset(d, 0, sizeof *d);
    d->first = n->first;
    d->self_ent_off = n->ent_off;
    d->is_root = n->is_root;
    d->no_fat_chain = n->no_fat_chain;
    d->pfirst = n->pfirst;
    d->plen = n->plen;
    d->pis_root = n->pis_root;
    d->pnofat = n->pnofat;
    d->has_parent = n->has_parent;
    uint32_t *cl = NULL, ncl = 0;
    if (n->is_root) {
        if (chain_load(f, n->first, 0, 0, 0, 1, &cl, &ncl) != 0) return -1;
        d->data_len = (uint64_t)ncl * f->cluster_size;
        if (d->data_len / EXFAT_ENTRY_SIZE > 0xFFFFFFFFull) {
            free(cl);
            errno = EIO;
            return -1;
        }
    } else {
        if (n->data_len == 0 || n->data_len % f->cluster_size != 0 ||
            n->data_len < f->cluster_size) {
            errno = EIO;
            return -1;
        }
        if (chain_load(f, n->first, n->no_fat_chain, n->data_len, 1, 1,
                       &cl, &ncl) != 0)
            return -1;
        uint64_t want = n->data_len / f->cluster_size;
        if (ncl != want) { free(cl); errno = EIO; return -1; }
        d->data_len = n->data_len;
        if (d->data_len / EXFAT_ENTRY_SIZE > 0xFFFFFFFFull) {
            free(cl);
            errno = EIO;
            return -1;
        }
    }
    d->cl = cl;
    d->nclusters = ncl;
    return 0;
}

static void dir_close(ExDir *d) {
    free(d->cl);
    d->cl = NULL;
    d->nclusters = 0;
}

/* ── FAT/timestamp forward declarations used by directory writes ── */
/* Rewrite the stream fields of an entry set.  `parent` (when not NULL) is
 * the directory that contains the set; it lets a set that straddles a
 * cluster boundary be addressed through the parent's chain. */
static int ent_update_stream(CfsExfat *f, const ExDir *parent,
                             uint64_t ent_off, uint32_t first,
                             uint64_t data_len, uint64_t vdl, int nofat,
                             int touch_mtime);
static int parent_dir_of(CfsExfat *f, const ExDir *d, ExDir *out);
static uint64_t dir_slot_off(const CfsExfat *f, const ExDir *d, uint32_t slot);

/* Write the 32-byte end marker at `slot`, growing the directory when the
 * slot is exactly at the current end. */
static int dir_marker_after(CfsExfat *f, ExDir *d, uint32_t slot);

static int dir_extend(CfsExfat *f, ExDir *d, uint32_t add);

/* Fill slots [from, to) with deleted entries (InUse bit clear).  This moves
 * the visible end-of-directory marker past the old tail so an entry set
 * written in an appended cluster is not hidden behind an earlier 0x00. */
static int dir_tail_fill(CfsExfat *f, ExDir *d, uint64_t from, uint64_t to) {
    uint8_t e[EXFAT_ENTRY_SIZE];
    memset(e, 0, sizeof e);
    e[0] = 0x05;   /* a deleted File entry: skipped by every reader */
    for (uint64_t slot = from; slot < to; slot++)
        if (clusters_write(f, d->cl, d->nclusters,
                           slot * EXFAT_ENTRY_SIZE, e, sizeof e) != 0)
            return -1;
    return 0;
}

static int dir_marker_after(CfsExfat *f, ExDir *d, uint32_t slot) {
    if ((uint64_t)slot * EXFAT_ENTRY_SIZE >= d->data_len) {
        if (dir_extend(f, d, 1) != 0) return -1;
    }
    uint8_t z[EXFAT_ENTRY_SIZE];
    memset(z, 0, sizeof z);
    return clusters_write(f, d->cl, d->nclusters,
                          (uint64_t)slot * EXFAT_ENTRY_SIZE, z, sizeof z);
}

/* Find a run of `need` consecutive free slots.  The run may cross cluster
 * boundaries: exFAT permits a set to span clusters, and a 255-unit name
 * needs more slots than a 512-byte cluster holds. */
static int dir_alloc_slots(CfsExfat *f, ExDir *d, uint32_t need,
                           uint32_t *out) {
    uint32_t epc = f->cluster_size / EXFAT_ENTRY_SIZE;
    if (need == 0 || need > 255) { errno = ENAMETOOLONG; return -1; }
    uint64_t total = d->data_len / EXFAT_ENTRY_SIZE;
    uint64_t run = 0, run_at = 0;
    for (uint64_t slot = 0; slot < total; slot++) {
        uint8_t b;
        if (clusters_read(f, d->cl, d->nclusters,
                          slot * EXFAT_ENTRY_SIZE, &b, 1) != 0)
            return -1;
        if (b == 0x00) {
            /* The end marker: use the free tail of this cluster when the set
             * fits, otherwise turn the tail into deleted entries and append
             * enough clusters for the set. */
            uint32_t within = (uint32_t)(slot % epc);
            if (epc - within >= need) {
                *out = (uint32_t)slot;
                return dir_marker_after(f, d, *out + need);
            }
            uint64_t old_total = total;
            if (dir_tail_fill(f, d, slot, old_total) != 0) return -1;
            if (dir_extend(f, d, (need + epc - 1) / epc) != 0) return -1;
            *out = (uint32_t)old_total;
            return dir_marker_after(f, d, *out + need);
        }
        if (!(b & 0x80)) {
            if (run == 0) run_at = slot;
            if (++run == need) { *out = (uint32_t)run_at; return 0; }
        } else {
            run = 0;
        }
    }
    uint64_t old_total = total;
    if (dir_extend(f, d, (need + epc - 1) / epc) != 0) return -1;
    *out = (uint32_t)old_total;
    return dir_marker_after(f, d, *out + need);
}

/* ── directory scanning ─────────────────────────────────────── */
typedef int (*ExScanFn)(CfsExfat *f, const ExEnt *e, void *ctx);

/* Walk the directory stream.  Entry sets are decoded only after their
 * checksum verifies; the secondary slots of a set (valid or not) are skipped
 * so a corrupt secondary can never be mistaken for an entry of its own.
 *
 * A set may span a cluster boundary (exFAT allows it, and a 255-unit name
 * cannot fit in a 512-byte cluster any other way), so a set that crosses is
 * reassembled from the stream with clusters_read() rather than decoded from
 * the current cluster's buffer. */
static int dir_scan(CfsExfat *f, ExDir *d, ExScanFn fn, void *ctx) {
    uint32_t epc = f->cluster_size / EXFAT_ENTRY_SIZE;
    uint64_t total = d->data_len / EXFAT_ENTRY_SIZE;
    if (d->nclusters == 0) return 0;
    uint8_t *cbuf = malloc(f->cluster_size);
    uint8_t *set = malloc(256 * EXFAT_ENTRY_SIZE);
    if (!cbuf || !set) {
        free(cbuf);
        free(set);
        errno = ENOMEM;
        return -1;
    }
    int rc = 0;
    uint32_t ci = 0;
    if (read_cluster(f, d->cl[0], cbuf) != 0) { rc = -1; goto done; }
    for (uint64_t slot = 0; slot < total; ) {
        /* The buffer always has to hold the cluster that `slot` falls in.
         * sets are advanced as a unit below, but single slots are walked one
         * at a time, so the reload belongs here and not after a set. */
        uint32_t nci = (uint32_t)(slot / epc);
        if (nci != ci) {
            if (read_cluster(f, d->cl[nci], cbuf) != 0) { rc = -1; goto done; }
            ci = nci;
        }
        uint32_t si = (uint32_t)(slot % epc);
        uint8_t *e = cbuf + (size_t)si * EXFAT_ENTRY_SIZE;
        if (e[0] == 0x00) break;
        if (e[0] != 0x85) { slot++; continue; }
        uint32_t sec = e[1];
        uint32_t n = sec + 1;
        if (sec < 2 || slot + n > total) { slot++; continue; }
        ExEnt ent;
        int ok;
        if (n <= epc - si) {
            ok = ent_parse_set(e, n, &ent) == 0;
        } else {
            if (clusters_read(f, d->cl, d->nclusters,
                              slot * EXFAT_ENTRY_SIZE, set,
                              (size_t)n * EXFAT_ENTRY_SIZE) != 0) {
                rc = -1;
                goto done;
            }
            ok = ent_parse_set(set, n, &ent) == 0;
        }
        if (ok) {
            ent.slot = (uint32_t)slot;
            ent.ent_off = dir_slot_off(f, d, (uint32_t)slot);
            int r = fn(f, &ent, ctx);
            if (r < 0) { rc = -1; goto done; }
            if (r > 0) goto done;
        }
        slot += n;
    }
done:
    free(cbuf);
    free(set);
    return rc;
}

typedef struct {
    const uint16_t *want;
    int             n;
    ExEnt          *out;
    int             found;
} LookupCtx;

static int lookup_cb(CfsExfat *f, const ExEnt *e, void *v) {
    (void)f;
    LookupCtx *c = v;
    if (e->n_units == c->n && name_eq_units(e->units, c->want, c->n)) {
        if (c->out) *c->out = *e;
        c->found = 1;
        return 1;
    }
    return 0;
}

static int dir_lookup(CfsExfat *f, ExDir *d, const char *name, ExEnt *out) {
    uint16_t units[256];
    int n = utf8_to_utf16(name, units, 255);
    if (n < 0) return -1;
    if (n == 0) { errno = ENOENT; return -1; }
    LookupCtx c = { units, n, out, 0 };
    if (dir_scan(f, d, lookup_cb, &c) != 0) return -1;
    if (!c.found) { errno = ENOENT; return -1; }
    return 0;
}

/* Locate the allocation bitmap entry in the root directory.  This runs
 * before the bitmap exists in memory, so it cannot validate chains against
 * it; it follows the FAT chain and the entry-set SecondaryCount instead. */
static int root_find_bitmap(CfsExfat *f, ExDir *d, uint32_t *first,
                            uint64_t *len) {
    uint32_t epc = f->cluster_size / EXFAT_ENTRY_SIZE;
    uint8_t *cbuf = malloc(f->cluster_size);
    if (!cbuf) { errno = ENOMEM; return -1; }
    int rc = 0, found = 0;
    for (uint32_t ci = 0; ci < d->nclusters && !found && rc == 0; ci++) {
        if (read_cluster(f, d->cl[ci], cbuf) != 0) { rc = -1; break; }
        for (uint32_t si = 0; si < epc; si++) {
            uint64_t slot = (uint64_t)ci * epc + si;
            if ((slot + 1) * EXFAT_ENTRY_SIZE > d->data_len) break;
            uint8_t *e = cbuf + (size_t)si * EXFAT_ENTRY_SIZE;
            if (e[0] == 0x00) { found = -1; break; }
            if (e[0] == 0x85) {
                uint32_t sec = e[1];
                if (sec + 1 < 2 || sec + 1 > epc - si) { si = epc; break; }
                si += sec;
                continue;
            }
            if (e[0] == 0x81) {
                *first = le32(e + 20);
                *len = le64(e + 24);
                found = 1;
                break;
            }
        }
    }
    free(cbuf);
    if (rc != 0) return -1;
    if (found != 1) { errno = EINVAL; return -1; }
    return 0;
}

/* ── boot-visible state ─────────────────────────────────────── */
static int boot_flush(CfsExfat *f, int dirty, int update_percent) {
    if (!f->writable) return 0;
    if (update_percent && f->cluster_count) {
        uint32_t used = f->cluster_count - (uint32_t)f->free_clusters;
        uint8_t pct = (uint8_t)(((uint64_t)used * 100) / f->cluster_count);
        if (f->boot[112] != pct) { f->boot[112] = pct; f->boot_dirty = 1; }
    }
    uint16_t flags = le16(f->boot + 106);
    uint16_t nf = dirty ? (uint16_t)(flags | 0x0002u)
                        : (uint16_t)(flags & ~0x0002u);
    if (nf != flags) { wr16(f->boot + 106, nf); f->boot_dirty = 1; }
    if (!f->boot_dirty) return 0;
    if (fs_write(f, 0, f->boot, 512) != 0) return -1;
    if (fs_write(f, (uint64_t)12 * f->bps, f->boot, 512) != 0) return -1;
    f->boot_dirty = 0;
    f->dirty_on_disk = dirty;
    return 0;
}

static int exfat_begin_write(CfsExfat *f) {
    if (!f->writable) { errno = EROFS; return -1; }
    if (f->dirty_on_disk) return 0;
    return boot_flush(f, 1, 0);
}

static int exfat_commit(CfsExfat *f) {
    int rc = 0;
    if (fat_commit(f) != 0) rc = -1;
    if (bmp_commit(f) != 0) rc = -1;
    if (rc == 0 && f->writable) {
        if (boot_flush(f, 0, 1) != 0) rc = -1;
    }
    return rc;
}

/* ── entry set creation and update ──────────────────────────── */
/* Open a directory so that an entry inside it can be addressed.  The node's
 * recorded length may be stale — a directory grows after the path walk that
 * produced the node — so a FAT chain longer than the record is accepted;
 * only a chain shorter than the record is an error.  (A stale NoFatChain
 * length cannot be stretched that way and stays exact.) */
static int dir_open_lenient(CfsExfat *f, const ExNode *n, ExDir *d) {
    if (n->is_root || n->no_fat_chain) return dir_open_node(f, n, d);
    uint32_t *cl = NULL, ncl = 0;
    if (chain_load(f, n->first, 0, n->data_len, 0, 1, &cl, &ncl) != 0)
        return -1;
    uint64_t want = n->data_len / f->cluster_size +
                    (n->data_len % f->cluster_size ? 1 : 0);
    if ((uint64_t)ncl < want) { free(cl); errno = EIO; return -1; }
    memset(d, 0, sizeof *d);
    d->first = n->first;
    d->self_ent_off = n->ent_off;
    d->is_root = 0;
    d->no_fat_chain = 0;
    d->pfirst = n->pfirst;
    d->plen = n->plen;
    d->pis_root = n->pis_root;
    d->pnofat = n->pnofat;
    d->has_parent = n->has_parent;
    d->cl = cl;
    d->nclusters = ncl;
    d->data_len = (uint64_t)ncl * f->cluster_size;
    if (d->data_len / EXFAT_ENTRY_SIZE > 0xFFFFFFFFull) {
        free(cl);
        d->cl = NULL;
        errno = EIO;
        return -1;
    }
    return 0;
}

/* Open the directory that contains `d`, when the path walk recorded it. */
static int parent_dir_of(CfsExfat *f, const ExDir *d, ExDir *out) {
    if (!d->has_parent) { errno = EINVAL; return -1; }
    ExNode pn;
    memset(&pn, 0, sizeof pn);
    pn.first = d->pfirst;
    pn.data_len = d->plen;
    pn.is_root = d->pis_root;
    pn.no_fat_chain = d->pnofat;
    return dir_open_lenient(f, &pn, out);
}

/* Map the absolute offset of an entry set's primary into `d`'s stream. */
static int dir_find_slot(CfsExfat *f, const ExDir *d, uint64_t ent_off,
                         uint64_t *slot) {
    if (ent_off < f->heap_byte) return -1;
    uint64_t rel = ent_off - f->heap_byte;
    uint64_t within = rel % f->cluster_size;
    if (within % EXFAT_ENTRY_SIZE) return -1;
    uint32_t cl = (uint32_t)(rel / f->cluster_size) + 2;
    uint32_t epc = f->cluster_size / EXFAT_ENTRY_SIZE;
    for (uint32_t i = 0; i < d->nclusters; i++)
        if (d->cl[i] == cl) {
            *slot = (uint64_t)i * epc + within / EXFAT_ENTRY_SIZE;
            return 0;
        }
    return -1;
}

static int ent_update_stream(CfsExfat *f, const ExDir *parent,
                             uint64_t ent_off, uint32_t first,
                             uint64_t data_len, uint64_t vdl, int nofat,
                             int touch_mtime) {
    uint8_t head[EXFAT_ENTRY_SIZE];
    if (fs_read(f, ent_off, head, sizeof head) != 0) return -1;
    if (head[0] != 0x85) { errno = EIO; return -1; }
    uint32_t sec = head[1];
    if (sec < 2 || sec > 255) { errno = EIO; return -1; }
    uint32_t n = sec + 1;
    uint64_t slot = 0;
    int via_dir = parent && dir_find_slot(f, parent, ent_off, &slot) == 0;
    if (!via_dir) {
        /* Without the parent's chain only a set that fits inside one
         * cluster can be rewritten in place. */
        uint64_t within = (ent_off - f->heap_byte) % f->cluster_size;
        if (within + (uint64_t)n * EXFAT_ENTRY_SIZE > f->cluster_size) {
            errno = EIO;
            return -1;
        }
    }
    uint8_t *buf = malloc((size_t)n * EXFAT_ENTRY_SIZE);
    if (!buf) { errno = ENOMEM; return -1; }
    int rc;
    if (via_dir)
        rc = clusters_read(f, parent->cl, parent->nclusters,
                           slot * EXFAT_ENTRY_SIZE, buf,
                           (size_t)n * EXFAT_ENTRY_SIZE);
    else
        rc = fs_read(f, ent_off, buf, (size_t)n * EXFAT_ENTRY_SIZE);
    if (rc != 0) { free(buf); return -1; }
    if (touch_mtime) wr32(buf + 12, exfat_now());
    uint8_t *stream = buf + EXFAT_ENTRY_SIZE;
    if (stream[0] != 0xC0) { free(buf); errno = EIO; return -1; }
    /* AllocationPossible is always 1 for a Stream Extension entry (spec
     * 7.6.2.1), even for an empty file; NoFatChain only when allocated. */
    stream[1] = (uint8_t)(0x01 | (first != 0 && nofat ? 0x02 : 0));
    wr64(stream + 8, vdl);
    wr32(stream + 20, first);
    wr64(stream + 24, data_len);
    wr16(buf + 2, exfat_sum16(buf, (size_t)n * EXFAT_ENTRY_SIZE));
    if (via_dir)
        rc = clusters_write(f, parent->cl, parent->nclusters,
                            slot * EXFAT_ENTRY_SIZE, buf,
                            (size_t)n * EXFAT_ENTRY_SIZE);
    else
        rc = fs_write(f, ent_off, buf, (size_t)n * EXFAT_ENTRY_SIZE);
    free(buf);
    return rc;
}

static uint64_t dir_slot_off(const CfsExfat *f, const ExDir *d, uint32_t slot) {
    uint32_t epc = f->cluster_size / EXFAT_ENTRY_SIZE;
    uint32_t ci = slot / epc;
    uint32_t si = slot % epc;
    return cluster_off(f, d->cl[ci]) + (uint64_t)si * EXFAT_ENTRY_SIZE;
}

/* Rewrite the entry set of `d` itself, which lives in d's parent. */
static int dir_update_self(CfsExfat *f, const ExDir *d, uint32_t first,
                           uint64_t data_len, uint64_t vdl, int nofat,
                           int touch_mtime) {
    ExDir p;
    if (parent_dir_of(f, d, &p) != 0) return -1;
    int rc = ent_update_stream(f, &p, d->self_ent_off, first, data_len, vdl,
                               nofat, touch_mtime);
    dir_close(&p);
    return rc;
}


/* Convert a contiguous (NoFatChain) directory into a real FAT chain so new
 * clusters can be appended.  Updating the stream entry is enough: the FAT
 * writes are visible immediately and the chain is legal either way. */
static int dir_to_fat_chain(CfsExfat *f, ExDir *d) {
    if (!d->no_fat_chain) return 0;
    for (uint32_t i = 0; i < d->nclusters; i++) {
        uint32_t v = (i + 1 == d->nclusters) ? EXFAT_EOC : d->cl[i + 1];
        if (fat_set(f, d->cl[i], v) != 0) return -1;
    }
    d->no_fat_chain = 0;
    if (!d->is_root) {
        if (dir_update_self(f, d, d->first, d->data_len, d->data_len, 0, 0) != 0)
            return -1;
    }
    return 0;
}

static int dir_extend(CfsExfat *f, ExDir *d, uint32_t add) {
    if (add == 0) return 0;
    if (d->nclusters == 0) { errno = EIO; return -1; }
    if (dir_to_fat_chain(f, d) != 0) return -1;
    uint32_t *newcl = NULL, first = 0;
    if (alloc_chain(f, add, &newcl, &first) != 0) return -1;

    /* Grow the array before anything points at the new clusters: a failed
     * realloc must not leave the old last cluster linked to a freed run. */
    uint64_t ncap = (uint64_t)d->nclusters + add;
    if (ncap > UINT32_MAX) {
        free_chain(f, newcl, add);
        free(newcl);
        errno = ENOSPC;
        return -1;
    }
    uint32_t *nc = realloc(d->cl, (size_t)ncap * sizeof *nc);
    if (!nc) {
        free_chain(f, newcl, add);
        free(newcl);
        errno = ENOMEM;
        return -1;
    }
    d->cl = nc;

    uint8_t *zero = calloc(1, f->cluster_size);
    if (!zero) {
        free_chain(f, newcl, add);
        free(newcl);
        errno = ENOMEM;
        return -1;
    }
    for (uint32_t i = 0; i < add; i++) {
        if (write_cluster(f, newcl[i], zero) != 0) {
            free(zero);
            free_chain(f, newcl, add);
            free(newcl);
            return -1;
        }
    }
    free(zero);

    if (fat_set(f, d->cl[d->nclusters - 1], first) != 0) {
        free_chain(f, newcl, add);
        free(newcl);
        return -1;
    }
    memcpy(d->cl + d->nclusters, newcl, (size_t)add * sizeof *newcl);
    d->nclusters += add;
    d->data_len += (uint64_t)add * f->cluster_size;
    free(newcl);
    if (!d->is_root) {
        if (dir_update_self(f, d, d->first, d->data_len, d->data_len, 0, 0) != 0)
            return -1;
    }
    return 0;
}

/* Add one entry set to `d`.  The caller has already allocated any clusters
 * the file/dir needs; on failure they are the caller's to free. */
static int dir_add_entry(CfsExfat *f, ExDir *d, const char *name,
                         uint16_t attr, uint32_t first, uint64_t data_len,
                         uint64_t vdl, ExEnt *out) {
    uint16_t units[256];
    int nunits = 0;
    if (validate_name(name, units, &nunits) != 0) return -1;

    ExEnt exist;
    if (dir_lookup(f, d, name, &exist) == 0) { errno = EEXIST; return -1; }
    if (errno != ENOENT) return -1;

    uint32_t ne = ((uint32_t)nunits + 14u) / 15u;
    uint32_t sec = 1 + ne;
    uint32_t nent = 1 + sec;
    if (nent > 256 || sec > 255) { errno = ENAMETOOLONG; return -1; }

    uint8_t *set = calloc(1, (size_t)nent * EXFAT_ENTRY_SIZE);
    if (!set) { errno = ENOMEM; return -1; }
    uint32_t ts = exfat_now();
    set[0] = 0x85;
    set[1] = (uint8_t)sec;
    wr16(set + 4, attr);
    wr32(set + 8, ts);
    wr32(set + 12, ts);
    wr32(set + 16, ts);
    uint8_t *stream = set + EXFAT_ENTRY_SIZE;
    stream[0] = 0xC0;
    stream[1] = 0x01;   /* AllocationPossible is always 1 for a stream */
    stream[3] = (uint8_t)nunits;
    wr16(stream + 4, exfat_name_hash(units, nunits));
    wr64(stream + 8, vdl);
    wr32(stream + 20, first);
    wr64(stream + 24, data_len);
    for (uint32_t i = 0; i < ne; i++) {
        uint8_t *ne_p = set + (size_t)(2 + i) * EXFAT_ENTRY_SIZE;
        ne_p[0] = 0xC1;
        for (int j = 0; j < 15; j++) {
            uint32_t idx = i * 15u + (uint32_t)j;
            uint16_t u = idx < (uint32_t)nunits ? units[idx] : 0;
            wr16(ne_p + 2 + 2 * j, u);
        }
    }
    wr16(set + 2, exfat_sum16(set, (size_t)nent * EXFAT_ENTRY_SIZE));

    uint32_t slot = 0;
    if (dir_alloc_slots(f, d, nent, &slot) != 0) {
        free(set);
        return -1;
    }
    uint64_t ent_off = dir_slot_off(f, d, slot);
    int rc = clusters_write(f, d->cl, d->nclusters,
                            (uint64_t)slot * EXFAT_ENTRY_SIZE,
                            set, (size_t)nent * EXFAT_ENTRY_SIZE);
    free(set);
    if (rc != 0) return -1;
    if (out) {
        memset(out, 0, sizeof *out);
        out->ent_off = ent_off;
        out->slot = slot;
        out->sec_count = (uint16_t)sec;
        out->attr = attr;
        out->first_cluster = first;
        out->data_len = data_len;
        out->vdl = vdl;
        out->name_len = (uint8_t)nunits;
        out->name_hash = exfat_name_hash(units, nunits);
        out->n_units = nunits;
        memcpy(out->units, units, (size_t)nunits * sizeof *units);
        snprintf(out->name, sizeof out->name, "%s", name);
        out->mtime = exfat_time_to_unix(ts);
    }
    return 0;
}

/* ── path resolution ────────────────────────────────────────── */
static void root_node(const CfsExfat *f, ExNode *n) {
    memset(n, 0, sizeof *n);
    n->first = f->root_cluster;
    n->is_root = 1;
}

static void node_from_ent(const ExEnt *e, ExNode *n) {
    memset(n, 0, sizeof *n);
    n->first = e->first_cluster;
    n->data_len = e->data_len;
    n->ent_off = e->ent_off;
    n->no_fat_chain = (e->sflags >> 1) & 1;
}

/* Record that `p` is the directory that contains `n`. */
static void node_set_parent(ExNode *n, const ExNode *p) {
    n->pfirst = p->first;
    n->plen = p->is_root ? 0 : p->data_len;
    n->pis_root = p->is_root;
    n->pnofat = p->no_fat_chain;
    n->has_parent = 1;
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

/* Resolve `path` from the root.  When want_ent is set the final entry is
 * returned; out_node always describes the final directory/file location.
 * A stack of parent nodes implements "..", since exFAT has no dot entries. */
static int resolve_path(CfsExfat *f, const char *path, int want_ent,
                        ExNode *out_node, ExEnt *out_ent) {
    char buf[1024];
    char *comp[64];
    int n;
    if (path_split(path, buf, sizeof buf, comp, 64, &n) != 0) return -1;

    ExNode cur, parent;
    root_node(f, &cur);
    memset(&parent, 0, sizeof parent);
    ExNode stack[64], pstack[64];
    int depth = 0;

    for (int i = 0; i < n; i++) {
        if (!strcmp(comp[i], ".")) continue;
        if (!strcmp(comp[i], "..")) {
            if (depth > 0) {
                depth--;
                cur = stack[depth];
                parent = pstack[depth];
            } else {
                root_node(f, &cur);
                memset(&parent, 0, sizeof parent);
            }
            continue;
        }
        if (!cur.is_root && cur.first == 0) { errno = ENOTDIR; return -1; }
        ExDir d;
        if (dir_open_node(f, &cur, &d) != 0) return -1;
        ExEnt e;
        int r = dir_lookup(f, &d, comp[i], &e);
        dir_close(&d);
        if (r != 0) return -1;
        if (i == n - 1) {
            if (want_ent) *out_ent = e;
            if (out_node) {
                node_from_ent(&e, out_node);
                node_set_parent(out_node, &cur);
            }
            return 0;
        }
        if (!(e.attr & EXFAT_ATTR_DIR)) { errno = ENOTDIR; return -1; }
        if (depth >= 64) { errno = ENAMETOOLONG; return -1; }
        stack[depth] = cur;
        pstack[depth] = parent;
        depth++;
        ExNode prev = cur;
        node_from_ent(&e, &cur);
        node_set_parent(&cur, &prev);
        parent = prev;
    }
    /* The path ended in "." or ".." (or was "/"): the final entry is the
     * directory we are standing in, which has no primary entry of its own
     * unless it is a real child.  Synthesise the few fields stat needs. */
    if (want_ent) {
        memset(out_ent, 0, sizeof *out_ent);
        out_ent->attr = EXFAT_ATTR_DIR;
        out_ent->first_cluster = cur.first;
        out_ent->data_len = cur.data_len;
        out_ent->vdl = cur.data_len;
        out_ent->ent_off = cur.ent_off;
        out_ent->sflags = cur.no_fat_chain ? 0x02 : 0;
        out_ent->synthetic = 1;
        if (n > 0) snprintf(out_ent->name, sizeof out_ent->name, "%s",
                            comp[n - 1]);
        else snprintf(out_ent->name, sizeof out_ent->name, "/");
    }
    if (out_node) *out_node = cur;
    return 0;
}

static int split_parent(CfsExfat *f, const char *path, ExNode *parent,
                        char *leaf, size_t leafsz) {
    char buf[1024];
    char *comp[64];
    int n;
    if (path_split(path, buf, sizeof buf, comp, 64, &n) != 0) return -1;
    if (n == 0) { errno = EINVAL; return -1; }
    if (n == 1) {
        root_node(f, parent);
    } else {
        char joined[1024];
        size_t o = 0;
        for (int i = 0; i < n - 1; i++) {
            size_t l = strlen(comp[i]);
            if (o + l + 2 >= sizeof joined) { errno = ENAMETOOLONG; return -1; }
            joined[o++] = '/';
            memcpy(joined + o, comp[i], l);
            o += l;
        }
        joined[o] = 0;
        ExEnt pe;
        if (resolve_path(f, joined, 1, parent, &pe) != 0) return -1;
        /* The parent of a new entry must be a directory.  Without this a
         * file whose length happens to be a whole number of clusters opens
         * as a directory stream and the new entry overwrites its data. */
        if (!(pe.attr & EXFAT_ATTR_DIR)) { errno = ENOTDIR; return -1; }
    }
    snprintf(leaf, leafsz, "%s", comp[n - 1]);
    return 0;
}

/* ── volume open/close ──────────────────────────────────────── */
static int parse_geometry(CfsExfat *f, const uint8_t *bs) {
    unsigned bshift = bs[108], sshift = bs[109];
    if (bshift < 9 || bshift > 12) { errno = EINVAL; return -1; }
    if (sshift > 25 - bshift) { errno = EINVAL; return -1; }
    f->bps = 1u << bshift;
    f->spc = 1u << sshift;
    f->cluster_size = f->bps * f->spc;
    if (f->cluster_size > EXFAT_CLUSTER_MAX) { errno = EINVAL; return -1; }

    f->volume_sectors = le64(bs + 72);
    f->fat_offset     = le32(bs + 80);
    f->fat_length     = le32(bs + 84);
    f->heap_offset    = le32(bs + 88);
    f->cluster_count  = le32(bs + 92);
    f->root_cluster   = le32(bs + 96);
    f->serial         = le32(bs + 100);
    f->num_fats       = bs[110];
    f->active_fat     = (le16(bs + 106) & 1u) ? 1u : 0u;

    if (f->fat_offset < 24) { errno = EINVAL; return -1; }   /* boot region */
    if (f->fat_offset == 0 || f->fat_length == 0 || f->heap_offset == 0 ||
        f->cluster_count == 0 || f->cluster_count > EXFAT_MAX_CLUSTERS ||
        (f->num_fats != 1 && f->num_fats != 2)) {
        errno = EINVAL;
        return -1;
    }
    if (f->active_fat >= f->num_fats) { errno = EINVAL; return -1; }
    if (f->volume_sectors == 0 ||
        (uint64_t)f->heap_offset +
            (uint64_t)f->cluster_count * f->spc > f->volume_sectors) {
        errno = EINVAL;
        return -1;
    }
    if ((uint64_t)f->heap_offset <
        (uint64_t)f->fat_offset + (uint64_t)f->fat_length * f->num_fats) {
        errno = EINVAL;
        return -1;
    }
    if ((uint64_t)f->fat_length * f->bps / 4 <
        (uint64_t)f->cluster_count + 2) {
        errno = EINVAL;
        return -1;
    }
    f->max_cluster = f->cluster_count + 1;
    if (f->root_cluster < 2 || f->root_cluster > f->max_cluster) {
        errno = EINVAL;
        return -1;
    }
    if (f->volume_sectors > f->size / f->bps) { errno = EINVAL; return -1; }
    f->heap_byte = (uint64_t)f->heap_offset * f->bps;
    return 0;
}

CfsExfat *cfs_exfat_open(CFS *c, uint64_t base, uint64_t size, int writable) {
    if (!c || size < 512) { errno = EINVAL; return NULL; }
    CfsExfat *f = calloc(1, sizeof *f);
    if (!f) { errno = ENOMEM; return NULL; }
    f->c = c;
    f->base = base;
    f->size = size;
    f->writable = writable ? 1 : 0;

    uint8_t hdr[512];
    if (fs_read(f, 0, hdr, sizeof hdr) != 0 || !boot_header_ok(hdr)) {
        errno = EINVAL;
        goto fail;
    }
    uint32_t bps = 1u << hdr[108];

    /* Main boot region first; the backup at sector 12 is the fallback. */
    uint8_t chosen[512];
    int have = 0;
    if (boot_region_ok(f, 0, bps) == 0) {
        memcpy(chosen, hdr, sizeof chosen);
        have = 1;
    } else {
        uint8_t bh[512];
        if (fs_read(f, (uint64_t)12 * bps, bh, sizeof bh) == 0 &&
            boot_header_ok(bh) && (1u << bh[108]) == bps &&
            boot_region_ok(f, (uint64_t)12 * bps, bps) == 0) {
            memcpy(chosen, bh, sizeof chosen);
            have = 1;
        }
    }
    if (!have) { errno = EINVAL; goto fail; }
    if (parse_geometry(f, chosen) != 0) goto fail;
    memcpy(f->boot, chosen, sizeof f->boot);

    if (fat_cache_init(f) != 0) goto fail;

    /* Root directory first.  It cannot be validated against the bitmap yet
     * (the bitmap entry lives in it), so follow the FAT chain only. */
    ExNode root;
    root_node(f, &root);
    ExDir rd;
    memset(&rd, 0, sizeof rd);
    rd.first = f->root_cluster;
    rd.is_root = 1;
    if (chain_load(f, rd.first, 0, 0, 0, 0, &rd.cl, &rd.nclusters) != 0)
        goto fail;
    rd.data_len = (uint64_t)rd.nclusters * f->cluster_size;
    uint32_t bmp_first = 0;
    uint64_t bmp_len = 0;
    if (root_find_bitmap(f, &rd, &bmp_first, &bmp_len) != 0) {
        dir_close(&rd);
        goto fail;
    }
    dir_close(&rd);

    uint64_t need = ((uint64_t)f->cluster_count + 7) / 8;
    if (bmp_len < need || bmp_len > EXFAT_BMP_MAX || bmp_len > f->size) {
        errno = EINVAL;
        goto fail;
    }
    f->bmp_length = bmp_len;
    if (chain_load(f, bmp_first, 0, bmp_len, 1, 0,
                   &f->bmp_clusters, &f->bmp_nclusters) != 0)
        goto fail;
    f->bitmap = calloc(1, (size_t)bmp_len);
    if (!f->bitmap) { errno = ENOMEM; goto fail; }
    if (clusters_read(f, f->bmp_clusters, f->bmp_nclusters, 0,
                      f->bitmap, (size_t)bmp_len) != 0)
        goto fail;

    /* The bitmap must cover its own clusters and the root chain, and the
     * free count is derived from it — never from PercentInUse. */
    for (uint32_t i = 0; i < f->bmp_nclusters; i++)
        if (!bmp_get(f, f->bmp_clusters[i])) { errno = EIO; goto fail; }
    if (dir_open_node(f, &root, &rd) != 0) goto fail;
    for (uint32_t i = 0; i < rd.nclusters; i++)
        if (!bmp_get(f, rd.cl[i])) { dir_close(&rd); errno = EIO; goto fail; }
    dir_close(&rd);

    f->free_clusters = 0;
    f->next_free = 2;
    for (uint32_t idx = 0; idx < f->cluster_count; idx++) {
        uint32_t cl = idx + 2;
        if (!bmp_get(f, cl)) {
            if (!f->free_clusters) f->next_free = cl;
            f->free_clusters++;
        }
    }
    return f;

fail:
    {
        int saved = errno;
        if (f) {
            free(f->slots);
            free(f->pool);
            free(f->bitmap);
            free(f->bmp_clusters);
            free(f);
        }
        errno = saved;
    }
    return NULL;
}

int cfs_exfat_close(CfsExfat *f) {
    if (!f) { errno = EINVAL; return -1; }
    int rc = 0;
    while (f->files) {
        CfsExfatFile *fh = f->files;
        if (cfs_exfat_file_close(fh) != 0) rc = -1;
    }
    if (exfat_commit(f) != 0) rc = -1;
    free(f->slots);
    free(f->pool);
    free(f->bitmap);
    free(f->bmp_clusters);
    free(f);
    return rc;
}

int cfs_exfat_statfs(CfsExfat *f, uint64_t *total_bytes, uint64_t *free_bytes) {
    if (!f) { errno = EINVAL; return -1; }
    if (total_bytes)
        *total_bytes = (uint64_t)f->cluster_count * f->cluster_size;
    if (free_bytes)
        *free_bytes = f->free_clusters * f->cluster_size;
    return 0;
}

/* ── directories: ls/stat/mkdir/unlink ──────────────────────── */
typedef struct {
    CfsExfatEntry *out;
    int            max;
    int            n;
} LsCtx;

static int ls_cb(CfsExfat *f, const ExEnt *e, void *v) {
    (void)f;
    LsCtx *c = v;
    if (c->n >= c->max) return 1;
    CfsExfatEntry *o = &c->out[c->n++];
    memset(o, 0, sizeof *o);
    snprintf(o->name, sizeof o->name, "%s", e->name);
    o->is_dir = (e->attr & EXFAT_ATTR_DIR) ? 1 : 0;
    o->attr = e->attr;
    o->first_cluster = e->first_cluster;
    o->size = o->is_dir ? 0 : e->data_len;
    o->mtime = e->mtime;
    return 0;
}

int cfs_exfat_ls(CfsExfat *f, const char *path, CfsExfatEntry *out, int max) {
    if (!f || !out || max < 0) { errno = EINVAL; return -1; }
    ExNode n;
    if (resolve_path(f, path, 0, &n, NULL) != 0) return -1;
    if (!n.is_root) {
        ExEnt e;
        if (resolve_path(f, path, 1, &n, &e) != 0) return -1;
        if (!(e.attr & EXFAT_ATTR_DIR)) { errno = ENOTDIR; return -1; }
    }
    ExDir d;
    if (dir_open_node(f, &n, &d) != 0) return -1;
    LsCtx c = { out, max, 0 };
    int rc = dir_scan(f, &d, ls_cb, &c);
    dir_close(&d);
    if (rc != 0) return -1;
    return c.n;
}

static void fill_stat(const ExEnt *e, CfsExfatEntry *out) {
    memset(out, 0, sizeof *out);
    snprintf(out->name, sizeof out->name, "%s", e->name);
    out->is_dir = (e->attr & EXFAT_ATTR_DIR) ? 1 : 0;
    out->attr = e->attr;
    out->first_cluster = e->first_cluster;
    out->size = out->is_dir ? 0 : e->data_len;
    out->mtime = e->mtime;
}

int cfs_exfat_stat(CfsExfat *f, const char *path, CfsExfatEntry *out) {
    if (!f || !out || !path) { errno = EINVAL; return -1; }
    ExNode n;
    ExEnt e;
    if (!strcmp(path, "/") || !strcmp(path, "")) {
        root_node(f, &n);
        memset(out, 0, sizeof *out);
        snprintf(out->name, sizeof out->name, "/");
        out->is_dir = 1;
        out->attr = EXFAT_ATTR_DIR;
        out->first_cluster = f->root_cluster;
        return 0;
    }
    if (resolve_path(f, path, 1, &n, &e) != 0) return -1;
    fill_stat(&e, out);
    return 0;
}

int cfs_exfat_mkdir(CfsExfat *f, const char *path) {
    if (!f || !path) { errno = EINVAL; return -1; }
    if (!f->writable) { errno = EROFS; return -1; }
    ExNode parent;
    char leaf[1024];
    if (split_parent(f, path, &parent, leaf, sizeof leaf) != 0) return -1;
    uint16_t units[256];
    int nu = 0;
    if (validate_name(leaf, units, &nu) != 0) return -1;

    if (exfat_begin_write(f) != 0) return -1;
    ExDir d;
    if (dir_open_node(f, &parent, &d) != 0) return -1;
    ExEnt exist;
    if (dir_lookup(f, &d, leaf, &exist) == 0) {
        dir_close(&d);
        errno = EEXIST;
        return -1;
    }
    if (errno != ENOENT) { dir_close(&d); return -1; }

    uint32_t *cl = NULL, first = 0;
    if (alloc_chain(f, 1, &cl, &first) != 0) { dir_close(&d); return -1; }
    uint8_t *zero = calloc(1, f->cluster_size);
    if (!zero) {
        free_chain(f, cl, 1);
        free(cl);
        dir_close(&d);
        errno = ENOMEM;
        return -1;
    }
    int rc = write_cluster(f, first, zero);
    free(zero);
    free(cl);
    if (rc == 0) {
        ExEnt e;
        rc = dir_add_entry(f, &d, leaf, (uint16_t)(EXFAT_ATTR_DIR | EXFAT_ATTR_ARCHIVE),
                           first, f->cluster_size, f->cluster_size, &e);
    }
    dir_close(&d);
    if (rc != 0) {
        uint32_t one = first;
        free_chain(f, &one, 1);
        return -1;
    }
    return 0;
}

typedef struct {
    int any;
} EmptyCtx;

static int empty_cb(CfsExfat *f, const ExEnt *e, void *v) {
    (void)f; (void)e;
    EmptyCtx *c = v;
    c->any = 1;
    return 1;
}

int cfs_exfat_unlink(CfsExfat *f, const char *path) {
    if (!f || !path) { errno = EINVAL; return -1; }
    if (!f->writable) { errno = EROFS; return -1; }
    ExNode n, pnode;
    char leaf[1024];
    ExEnt e;
    if (split_parent(f, path, &pnode, leaf, sizeof leaf) != 0) return -1;
    if (resolve_path(f, path, 1, &n, &e) != 0) return -1;
    /* "." and ".." resolve to a synthesised entry with no primary entry of
     * its own; deleting one would free the directory's chain and leave its
     * old entry set behind.  POSIX asks for EINVAL. */
    if (e.synthetic || e.sec_count == 0) { errno = EINVAL; return -1; }
    /* A handle left open on this entry would write through the slot after
     * the chain is freed and the slot reused, silently overwriting another
     * file (and its close would rewrite that file's stream entry). */
    for (CfsExfatFile *h = f->files; h; h = h->next)
        if (h->ent_off == e.ent_off) { errno = EBUSY; return -1; }
    if (e.attr & EXFAT_ATTR_DIR) {
        if (n.is_root) { errno = EINVAL; return -1; }
        ExDir d;
        if (dir_open_node(f, &n, &d) != 0) return -1;
        EmptyCtx c = { 0 };
        int r = dir_scan(f, &d, empty_cb, &c);
        dir_close(&d);
        if (r != 0) return -1;
        if (c.any) { errno = ENOTEMPTY; return -1; }
    }

    uint32_t *cl = NULL, ncl = 0;
    if (file_chain_load(f, e.first_cluster, (e.sflags >> 1) & 1, e.data_len,
                        &cl, &ncl) != 0)
        return -1;

    if (exfat_begin_write(f) != 0) { free(cl); return -1; }

    /* Clear InUse on the primary and every secondary entry.  The set may
     * straddle a cluster boundary, so address it through the parent. */
    uint32_t nent = (uint32_t)e.sec_count + 1;
    uint8_t *set = malloc((size_t)nent * EXFAT_ENTRY_SIZE);
    if (!set) { free(cl); errno = ENOMEM; return -1; }
    ExDir pd;
    if (dir_open_node(f, &pnode, &pd) != 0) {
        free(set);
        free(cl);
        return -1;
    }
    uint64_t slot = 0;
    if (dir_find_slot(f, &pd, e.ent_off, &slot) != 0) {
        dir_close(&pd);
        free(set);
        free(cl);
        errno = EIO;
        return -1;
    }
    int rc = clusters_read(f, pd.cl, pd.nclusters, slot * EXFAT_ENTRY_SIZE,
                           set, (size_t)nent * EXFAT_ENTRY_SIZE);
    if (rc == 0) {
        /* Keep the original bytes: clearing InUse is several block writes
         * when the set straddles a cluster, and a failure part-way left a
         * half-deleted set (the primary gone, name secondaries still live)
         * that fsck reports as an unknown entry type. */
        uint8_t *save = malloc((size_t)nent * EXFAT_ENTRY_SIZE);
        if (save) memcpy(save, set, (size_t)nent * EXFAT_ENTRY_SIZE);
        for (uint32_t i = 0; i < nent; i++)
            set[(size_t)i * EXFAT_ENTRY_SIZE] &= 0x7Fu;
        rc = clusters_write(f, pd.cl, pd.nclusters, slot * EXFAT_ENTRY_SIZE,
                            set, (size_t)nent * EXFAT_ENTRY_SIZE);
        if (rc != 0 && save)
            clusters_write(f, pd.cl, pd.nclusters, slot * EXFAT_ENTRY_SIZE,
                           save, (size_t)nent * EXFAT_ENTRY_SIZE);
        free(save);
    }
    dir_close(&pd);
    free(set);
    if (rc == 0) free_chain(f, cl, ncl);
    free(cl);
    return rc;
}

/* ── whole-file helpers ─────────────────────────────────────── */
int cfs_exfat_read_file(CfsExfat *f, const char *path, void *buf,
                        size_t bufsz, size_t *out_size) {
    if (!f || !path || !buf) { errno = EINVAL; return -1; }
    ExNode n;
    ExEnt e;
    if (resolve_path(f, path, 1, &n, &e) != 0) return -1;
    if (e.attr & EXFAT_ATTR_DIR) { errno = EISDIR; return -1; }

    uint32_t *cl = NULL, ncl = 0;
    if (file_chain_load(f, e.first_cluster, (e.sflags >> 1) & 1, e.data_len,
                        &cl, &ncl) != 0)
        return -1;
    uint64_t want = e.data_len < (uint64_t)bufsz ? e.data_len : bufsz;
    uint64_t disk = want < e.vdl ? want : e.vdl;
    int rc = 0;
    if (disk && clusters_read(f, cl, ncl, 0, buf, (size_t)disk) != 0) rc = -1;
    if (rc == 0 && want > disk)
        memset((uint8_t *)buf + disk, 0, (size_t)(want - disk));
    free(cl);
    if (rc != 0) return -1;
    if (out_size) *out_size = (size_t)want;
    return 0;
}

static int file_append_clusters(CfsExfatFile *fh, uint32_t add) {
    CfsExfat *f = fh->f;
    if (add == 0) return 0;
    /* Appending to a contiguous stream turns it into a real FAT chain so the
     * old last cluster has a link to follow.  This is the only place the
     * representation changes. */
    if (fh->no_fat_chain) {
        for (uint32_t i = 0; i < fh->nclusters; i++) {
            uint32_t v = (i + 1 == fh->nclusters) ? EXFAT_EOC
                                                  : fh->clusters[i + 1];
            if (fat_set(f, fh->clusters[i], v) != 0) return -1;
        }
        fh->no_fat_chain = 0;
        fh->dirty = 1;
    }
    uint32_t *newcl = NULL, first = 0;
    if (alloc_chain(f, add, &newcl, &first) != 0) return -1;
    if ((uint64_t)fh->nclusters + add > fh->clcap) {
        uint64_t nc = fh->clcap ? fh->clcap : 16;
        while (nc < (uint64_t)fh->nclusters + add) nc *= 2;
        if (nc > UINT32_MAX) {
            free_chain(f, newcl, add);
            free(newcl);
            errno = ENOSPC;
            return -1;
        }
        uint32_t *p = realloc(fh->clusters, (size_t)nc * sizeof *p);
        if (!p) {
            free_chain(f, newcl, add);
            free(newcl);
            errno = ENOMEM;
            return -1;
        }
        fh->clusters = p;
        fh->clcap = (uint32_t)nc;
    }
    if (fh->nclusters && fat_set(f, fh->clusters[fh->nclusters - 1], first) != 0) {
        free_chain(f, newcl, add);
        free(newcl);
        return -1;
    }
    memcpy(fh->clusters + fh->nclusters, newcl, (size_t)add * sizeof *newcl);
    fh->nclusters += add;
    fh->first_cluster = fh->clusters[0];
    free(newcl);
    return 0;
}

static int file_ensure(CfsExfatFile *fh, uint64_t end) {
    uint64_t cs = fh->f->cluster_size;
    uint64_t want = end / cs + (end % cs ? 1 : 0);
    if (want <= fh->nclusters) return 0;
    uint64_t add64 = want - fh->nclusters;
    if (add64 > UINT32_MAX) { errno = ENOSPC; return -1; }
    return file_append_clusters(fh, (uint32_t)add64);
}

static int file_write_disk(CfsExfatFile *fh, const uint8_t *buf, size_t n,
                           uint64_t off) {
    return clusters_write(fh->f, fh->clusters, fh->nclusters, off, buf, n);
}

static int file_zero_range(CfsExfatFile *fh, uint64_t from, uint64_t to) {
    uint8_t *z = calloc(1, EXFAT_CHUNK);
    if (!z) { errno = ENOMEM; return -1; }
    while (from < to) {
        size_t n = (to - from) > EXFAT_CHUNK ? EXFAT_CHUNK
                                             : (size_t)(to - from);
        if (file_write_disk(fh, z, n, from) != 0) { free(z); return -1; }
        from += n;
    }
    free(z);
    return 0;
}

/* Undo a failed growth: unlink and free only the clusters this call added,
 * leaving the file exactly as it was before the write. */
static void file_rollback_growth(CfsExfatFile *fh, uint32_t old_nclusters,
                                 int old_nofat, int old_dirty) {
    if (fh->nclusters > old_nclusters) {
        if (old_nclusters)
            fat_set(fh->f, fh->clusters[old_nclusters - 1], EXFAT_EOC);
        free_chain(fh->f, fh->clusters + old_nclusters,
                   fh->nclusters - old_nclusters);
        fh->nclusters = old_nclusters;
    }
    fh->no_fat_chain = old_nofat;
    fh->dirty = old_dirty;
    fh->first_cluster = fh->nclusters ? fh->clusters[0] : 0;
}

static int file_commit_meta(CfsExfatFile *fh) {
    if (!fh->dirty) return 0;
    CfsExfat *f = fh->f;
    uint32_t first = fh->nclusters ? fh->clusters[0] : 0;
    int rc;
    if (fh->has_parent) {
        ExNode pn;
        memset(&pn, 0, sizeof pn);
        pn.first = fh->pfirst;
        pn.data_len = fh->plen;
        pn.is_root = fh->pis_root;
        pn.no_fat_chain = fh->pnofat;
        ExDir pd;
        if (dir_open_lenient(f, &pn, &pd) != 0) return -1;
        rc = ent_update_stream(f, &pd, fh->ent_off, first, fh->size, fh->vdl,
                               fh->no_fat_chain, 1);
        dir_close(&pd);
    } else {
        rc = ent_update_stream(f, NULL, fh->ent_off, first, fh->size, fh->vdl,
                               fh->no_fat_chain, 1);
    }
    if (rc != 0) return -1;
    fh->first_cluster = first;
    fh->dirty = 0;
    return 0;
}

static void file_unlink_from_volume(CfsExfatFile *fh) {
    CfsExfatFile **pp = &fh->f->files;
    while (*pp && *pp != fh) pp = &(*pp)->next;
    if (*pp) *pp = fh->next;
}

int cfs_exfat_file_open(CfsExfat *f, const char *path, int flags,
                        CfsExfatFile **out) {
    if (!f || !path || !out || (flags & ~(CFS_EXFAT_CREATE | CFS_EXFAT_TRUNC))) {
        errno = EINVAL;
        return -1;
    }
    if ((flags & (CFS_EXFAT_CREATE | CFS_EXFAT_TRUNC)) && !f->writable) {
        errno = EROFS;
        return -1;
    }
    if (!strcmp(path, "/") || !*path) { errno = EISDIR; return -1; }
    ExEnt e;
    ExNode parent;
    char leaf[1024];
    if (split_parent(f, path, &parent, leaf, sizeof leaf) != 0) return -1;
    int found = resolve_path(f, path, 1, NULL, &e) == 0;
    if (!found && errno != ENOENT) return -1;

    if (found && (e.attr & EXFAT_ATTR_DIR)) { errno = EISDIR; return -1; }
    if (!found && !(flags & CFS_EXFAT_CREATE)) { errno = ENOENT; return -1; }

    /* Parent state as the handle will record it; the create branch below
     * refreshes it if adding the entry grows or converts the directory. */
    uint32_t fh_pfirst = parent.first;
    uint64_t fh_plen = parent.is_root ? 0 : parent.data_len;
    int fh_pis_root = parent.is_root;
    int fh_pnofat = parent.no_fat_chain;

    /* One handle per file at a time: each handle snapshots the chain and the
     * directory entry, and two writable handles disagreeing at close wrote
     * over each other's size/first cluster and leaked the loser's clusters.
     * Refusing the second handle is the honest contract for this driver.
     * Checked before TRUNC so a refused open changes nothing. */
    if (found) {
        for (CfsExfatFile *h = f->files; h; h = h->next)
            if (h->ent_off == e.ent_off) { errno = EBUSY; return -1; }
    }

    if (found && (flags & CFS_EXFAT_TRUNC)) {
        if (exfat_begin_write(f) != 0) return -1;
        uint32_t *cl = NULL, ncl = 0;
        if (file_chain_load(f, e.first_cluster, (e.sflags >> 1) & 1,
                            e.data_len, &cl, &ncl) != 0)
            return -1;
        /* Clear the entry before releasing the chain.  The other order freed
         * the clusters first, so a failed entry write left the on-disk entry
         * pointing at clusters the bitmap now called free: the file became
         * unopenable and fsck reported "cluster is marked as free". */
        ExDir pd;
        if (dir_open_lenient(f, &parent, &pd) != 0) { free(cl); return -1; }
        int urc = ent_update_stream(f, &pd, e.ent_off, 0, 0, 0, 0, 1);
        dir_close(&pd);
        if (urc != 0) { free(cl); return -1; }
        if (ncl) free_chain(f, cl, ncl);
        free(cl);
        e.first_cluster = 0;
        e.data_len = 0;
        e.vdl = 0;
    }

    /* One handle per file at a time was checked above, before TRUNC. */

    if (!found) {
        if (exfat_begin_write(f) != 0) return -1;
        ExDir d;
        if (dir_open_node(f, &parent, &d) != 0) return -1;
        int rc = dir_add_entry(f, &d, leaf, EXFAT_ATTR_ARCHIVE, 0, 0, 0, &e);
        /* The add can grow the directory and convert it from NoFatChain to a
         * FAT chain (dir_extend); the handle must record the state after
         * that, or its close cannot find a set in the new clusters. */
        if (rc == 0) {
            fh_pfirst = d.first;
            fh_plen = d.data_len;
            fh_pis_root = d.is_root;
            fh_pnofat = d.no_fat_chain;
        }
        dir_close(&d);
        if (rc != 0) return -1;
    }

    CfsExfatFile *fh = calloc(1, sizeof *fh);
    if (!fh) { errno = ENOMEM; return -1; }
    fh->f = f;
    fh->ent_off = e.ent_off;
    fh->sec_count = e.sec_count;
    fh->attr = e.attr;
    fh->size = e.data_len;
    fh->vdl = e.vdl;
    fh->first_cluster = e.first_cluster;
    fh->no_fat_chain = (e.sflags >> 1) & 1;
    fh->writable = f->writable;
    fh->pfirst = fh_pfirst;
    fh->plen = fh_plen;
    fh->pis_root = fh_pis_root;
    fh->pnofat = fh_pnofat;
    fh->has_parent = 1;

    if (file_chain_load(f, e.first_cluster, fh->no_fat_chain, e.data_len,
                        &fh->clusters, &fh->nclusters) != 0) {
        free(fh);
        return -1;
    }
    fh->clcap = fh->nclusters;

    /* A contiguous (NoFatChain) stream is left exactly as it is until the
     * first growth; opening a file for reading must not rewrite its layout. */
    fh->next = f->files;
    f->files = fh;
    *out = fh;
    return 0;
}

ssize_t cfs_exfat_file_read(CfsExfatFile *fh, void *buf, size_t size,
                            uint64_t offset) {
    if (!fh || (!buf && size)) { errno = EINVAL; return -1; }
    if (offset >= fh->size) return 0;
    uint64_t n = fh->size - offset;
    if (n > size) n = size;
    uint64_t disk = 0;
    if (offset < fh->vdl) {
        disk = fh->vdl - offset;
        if (disk > n) disk = n;
    }
    if (disk && clusters_read(fh->f, fh->clusters, fh->nclusters, offset,
                              buf, (size_t)disk) != 0)
        return -1;
    if (n > disk)
        memset((uint8_t *)buf + disk, 0, (size_t)(n - disk));
    return (ssize_t)n;
}

ssize_t cfs_exfat_file_write(CfsExfatFile *fh, const void *buf, size_t size,
                             uint64_t offset) {
    if (!fh || (!buf && size)) { errno = EINVAL; return -1; }
    if (!fh->writable) { errno = EROFS; return -1; }
    if (size == 0) return 0;
    if (offset > UINT64_MAX - size) { errno = EINVAL; return -1; }
    if (exfat_begin_write(fh->f) != 0) return -1;
    uint32_t old_nclusters = fh->nclusters;
    int old_nofat = fh->no_fat_chain;
    int old_dirty = fh->dirty;
    uint64_t end = offset + size;
    if (file_ensure(fh, end) != 0) return -1;
    /* [ValidDataLength, DataLength) must read as zero.  A write past the VDL
     * — including a write beyond EOF, where the gap is [size, offset) — has
     * to zero everything it jumps over before the VDL advances, or stale
     * cluster bytes become visible. */
    if (offset > fh->vdl && file_zero_range(fh, fh->vdl, offset) != 0) {
        file_rollback_growth(fh, old_nclusters, old_nofat, old_dirty);
        return -1;
    }
    if (file_write_disk(fh, buf, size, offset) != 0) {
        file_rollback_growth(fh, old_nclusters, old_nofat, old_dirty);
        return -1;
    }
    if (end > fh->size) fh->size = end;
    if (end > fh->vdl) fh->vdl = end;
    fh->dirty = 1;
    return (ssize_t)size;
}

uint64_t cfs_exfat_file_size(CfsExfatFile *fh) {
    return fh ? fh->size : 0;
}

int cfs_exfat_file_sync(CfsExfatFile *fh) {
    if (!fh) { errno = EINVAL; return -1; }
    if (file_commit_meta(fh) != 0) return -1;
    if (exfat_commit(fh->f) != 0) return -1;
    return 0;
}

int cfs_exfat_file_close(CfsExfatFile *fh) {
    if (!fh) { errno = EINVAL; return -1; }
    int rc = 0;
    if (file_commit_meta(fh) != 0) rc = -1;
    if (exfat_commit(fh->f) != 0) rc = -1;
    file_unlink_from_volume(fh);
    free(fh->clusters);
    free(fh);
    return rc;
}

int cfs_exfat_write_file(CfsExfat *f, const char *path, const void *buf,
                         size_t size) {
    if (!f || !path || (!buf && size)) { errno = EINVAL; return -1; }
    CfsExfatFile *fh = NULL;
    if (cfs_exfat_file_open(f, path, CFS_EXFAT_CREATE | CFS_EXFAT_TRUNC,
                            &fh) != 0)
        return -1;
    int rc = 0;
    if (size && cfs_exfat_file_write(fh, buf, size, 0) != (ssize_t)size)
        rc = -1;
    if (cfs_exfat_file_close(fh) != 0) rc = -1;
    return rc;
}
