/* cfs_iso9660.c — ISO9660 + Rock Ridge reader for cfs-tool install.
 *
 * The base ISO9660 tree is always parsed.  When a SUSP "SP" entry is found
 * in the root directory, the per-record system-use areas are parsed for
 * Rock Ridge entries:
 *   NM  alternate (real) name, possibly split across several NM entries
 *       and/or a CE continuation area
 *   PX  POSIX mode / uid / gid (the 8-byte both-endian fields; LE half)
 *   TF  timestamps (create/modify/access/attribute; 7- or 17-byte form)
 *   SL  symlink target, assembled from its component records
 *   CE  pointer to a continuation area elsewhere in the image
 *
 * Corrupt system-use data never fails the whole image: every entry length
 * is bounds-checked and parsing simply stops at the first inconsistency,
 * falling back to the base ISO9660 fields (the kernel's isofs takes the
 * same "make the file visible anyway" approach). */

#include "cfs_iso9660.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ISO_SECT 2048
#define PVD_OFF  16 * ISO_SECT

/* A CE area larger than this is treated as corruption.  Real images use a
 * few hundred bytes at most (long names, deep SL chains). */
#define RR_CE_MAX_LEN   (64 * 1024)
#define RR_CE_MAX_DEPTH 8
/* Depth alone does not bound the work: a 64KB CE area holds ~73 CE entries
 * that each recurse, so a 2KB image can fan out exponentially.  These are
 * per-image budgets for following CE continuations; when one runs out,
 * Rock Ridge parsing stops for the rest of the image and the base 8.3
 * names are used.  Real images stay far below both. */
#define RR_CE_MAX_ENTRIES 4096
#define RR_CE_MAX_BYTES   (4u * 1024u * 1024u)

/* Directory nesting limit.  Real trees are nowhere near this; a chain of
 * records (or a cycle) is corruption, and unbounded recursion exhausts the
 * stack. */
#define RR_DIR_MAX_DEPTH 128

struct IsoFs {
    const uint8_t *img;
    size_t        sz;
    IsoEntry     *entries;
    int           n, cap;
    int           rr;        /* SUSP SP entry seen (Rock Ridge present) */
    int           rr_skip;   /* SUSP skip byte, -1 until SP is found */
    int           rr_dead;   /* CE budget exhausted: stop parsing RR */
    uint64_t      ce_entries, ce_bytes;   /* CE budget consumed so far */
    uint64_t     *dirs;      /* hash set of directory extents walked */
    size_t        dir_cap, ndirs;
    char        **paths;     /* hash set of installed paths (duplicates) */
    size_t        path_cap, npaths;
    /* The root directory's own Rock Ridge metadata (only its "." record
     * carries it; the walker skips that record as an entry). */
    int           has_root_meta;
    uint16_t      root_mode;
    uint32_t      root_mtime, root_uid, root_gid;
    /* El Torito boot catalog.  boot_state: 0 = no boot record, 1 = parsed,
     * -1 = boot record found but the catalog is malformed. */
    int           boot_state;
    int           boot_has_rec;
    uint32_t      boot_catalog_lba;
    IsoBootEntry *boot_entries;
    int           nboot;
};

typedef struct {
    /* NM */
    int      has_nm;
    char     name[256];
    size_t   name_len;
    int      nm_cont;        /* last NM had the CONTINUE flag */
    /* PX */
    int      has_px;
    uint16_t mode;
    uint32_t uid, gid;
    /* TF */
    int      has_tf;
    uint32_t mtime;
    /* SL */
    int      has_sl;
    char     sl[4096];       /* one ext4 symlink block */
    size_t   sl_len;
    int      sl_sep;         /* put '/' before the next component */
    int      sl_overflow;    /* target did not fit (skip the record) */
} RRInfo;

/* little-endian u32 at p */
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
/* both-endian u16 at p: LE half at p, BE half at p+2 */
static uint16_t rd_both16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/* days from 1970-01-01 (Howard Hinnant civil algorithm) */
static long days_from_civil(int y, int m, int d) {
    y -= m <= 2;
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long)doe - 719468;
}

/* broken-down UTC-ish time + tz offset (quarter-hours) -> POSIX seconds */
static uint32_t ymd_to_time(int y, int mo, int d, int h, int mi, int s, int tz) {
    long secs = days_from_civil(y, mo, d) * 86400L + h * 3600L + mi * 60L + s;
    secs -= (long)tz * 900L;           /* local -> UTC */
    if (secs < 0) secs = 0;
    return (uint32_t)secs;
}

/* ISO 7-byte date (with tz) -> POSIX seconds, UTC */
static uint32_t iso_date_to_time(const uint8_t *p) {
    if (p[0] == 0) return 0; /* zeroed = no date */
    return ymd_to_time(1900 + p[0], p[1], p[2], p[3], p[4], p[5],
                       (int)(int8_t)p[6]);
}

/* RRIP TF short form: same 7-byte layout as a directory record date. */
static uint32_t rr_time7(const uint8_t *p) {
    return ymd_to_time(1900 + p[0], p[1], p[2], p[3], p[4], p[5],
                       (int)(int8_t)p[6]);
}

static int ascii_num(const uint8_t *p, int n) {
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') return -1;
        v = v * 10 + (p[i] - '0');
    }
    return v;
}

/* RRIP TF long form: the 17-byte ECMA-119 §8.4.26.1 volume-descriptor date,
 * "YYYYMMDDHHMMSScc" in ASCII plus a signed quarter-hour tz byte (the
 * "century byte" is the leading pair of year digits). */
static uint32_t rr_time17(const uint8_t *p) {
    int y  = ascii_num(p, 4), mo = ascii_num(p + 4, 2);
    int d  = ascii_num(p + 6, 2), h  = ascii_num(p + 8, 2);
    int mi = ascii_num(p + 10, 2), s = ascii_num(p + 12, 2);
    if (y < 0 || mo < 0 || d < 0 || h < 0 || mi < 0 || s < 0) return 0;
    return ymd_to_time(y, mo, d, h, mi, s, (int)(int8_t)p[16]);
}

/* Volume modification time from the primary volume descriptor (the same
 * 17-byte ECMA-119 format as the Rock Ridge TF long form).  The installer uses
 * it as the filesystem timestamp so an install is a pure function of its
 * input.  Returns 0 when the field is absent or unparsable. */
uint32_t iso9660_volume_time(const IsoFs *fs) {
    if (!fs || !fs->img || fs->sz < 16 * 2048 + 2048) return 0;
    return rr_time17(fs->img + 16 * 2048 + 830);
}

/* ── Rock Ridge system-use parsing ─────────────────────────── */

static void rr_name_reset(RRInfo *rr) { rr->name_len = 0; rr->name[0] = 0; }

static void rr_name_add(RRInfo *rr, const char *s, size_t n) {
    if (n >= sizeof(rr->name) - rr->name_len)
        n = sizeof(rr->name) - 1 - rr->name_len;
    if (!n) return;
    memcpy(rr->name + rr->name_len, s, n);
    rr->name_len += n;
    rr->name[rr->name_len] = 0;
    rr->has_nm = 1;
}

static void sl_add_raw(RRInfo *rr, const char *s, size_t n) {
    if (n > sizeof(rr->sl) - 1 - rr->sl_len) {
        /* A truncated target must not be installed as if it were whole. */
        rr->sl_overflow = 1;
        n = sizeof(rr->sl) - 1 - rr->sl_len;
    }
    if (!n) return;
    memcpy(rr->sl + rr->sl_len, s, n);
    rr->sl_len += n;
    rr->sl[rr->sl_len] = 0;
}

/* One SL component (flags: 1=continue, 2=current, 4=parent, 8=root). */
static void sl_add_comp(RRInfo *rr, const uint8_t *p, size_t n, uint8_t fl) {
    if (fl & 0x08) {                       /* root directory */
        sl_add_raw(rr, "/", 1);
        rr->sl_sep = 0;                    /* "/bin", not "//bin" */
    } else {
        if (rr->sl_len && rr->sl_sep) sl_add_raw(rr, "/", 1);
        if (fl & 0x02)      sl_add_raw(rr, ".", 1);
        else if (fl & 0x04) sl_add_raw(rr, "..", 2);
        else                sl_add_raw(rr, (const char *)p, n);
        rr->sl_sep = 1;
    }
    if (fl & 0x01) rr->sl_sep = 0;         /* component continues */
    rr->has_sl = 1;
}

static void rr_parse(IsoFs *fs, const uint8_t *p, size_t len, RRInfo *rr,
                     int depth);

/* Parse one record's system-use area.  `allow_sp` is true only for the
 * root directory's "." record, which is the only place SUSP defines SP. */
static void rr_parse_sua(IsoFs *fs, const uint8_t *p, size_t len, RRInfo *rr,
                         int depth, int allow_sp) {
    if (len >= 7 && p[0] == 'S' && p[1] == 'P' && p[2] == 7 && p[3] == 1 &&
        p[4] == 0xBE && p[5] == 0xEF) {
        if (allow_sp) {
            fs->rr = 1;
            fs->rr_skip = p[6] & 0x7F;     /* bit 7 is reserved/CE-ish */
        }
        /* The SP entry itself is parsed by rr_parse (which ignores it). */
    } else if (fs->rr && fs->rr_skip > 0) {
        if ((size_t)fs->rr_skip >= len) return;
        p += fs->rr_skip;
        len -= (size_t)fs->rr_skip;
    }
    /* Rock Ridge is in effect only when the image announced it with SP.
     * Without SP the system-use area is opaque: honouring an NM in it would
     * rename files of a plain ISO9660 image. */
    if (!fs->rr) return;
    rr_parse(fs, p, len, rr, depth);
}

static void rr_parse(IsoFs *fs, const uint8_t *p, size_t len, RRInfo *rr,
                     int depth) {
    if (fs->rr_dead) return;
    size_t pos = 0;
    while (pos + 4 <= len) {
        const uint8_t *q = p + pos;
        uint8_t elen = q[2];
        /* Bounds-check before looking at anything else.  A zero or short
         * length ends the usable area, exactly as isofs does. */
        if (elen < 4 || elen > len - pos) break;

        if (q[0] == 'S' && q[1] == 'T') break;          /* SUSP terminator */

        if (q[0] == 'N' && q[1] == 'M') {
            if (elen >= 5) {
                uint8_t fl = q[4];
                size_t n = (size_t)elen - 5;
                if (fl & 0x02) {                        /* current */
                    rr_name_reset(rr);
                    rr_name_add(rr, ".", 1);
                    rr->nm_cont = 0;
                } else if (fl & 0x04) {                 /* parent */
                    rr_name_reset(rr);
                    rr_name_add(rr, "..", 2);
                    rr->nm_cont = 0;
                } else {
                    if (!rr->nm_cont) rr_name_reset(rr);
                    rr_name_add(rr, (const char *)(q + 5), n);
                    rr->nm_cont = fl & 0x01;
                }
            }
        } else if (q[0] == 'P' && q[1] == 'X') {
            /* mode/links/uid/gid are 8-byte both-endian; LE half first */
            if (elen >= 36) {
                rr->mode = (uint16_t)rd32(q + 4);
                rr->uid  = rd32(q + 20);
                rr->gid  = rd32(q + 28);
                rr->has_px = 1;
            }
        } else if (q[0] == 'T' && q[1] == 'F') {
            if (elen >= 5) {
                uint8_t fl = q[4];
                int lf = (fl & 0x80) != 0;              /* long form */
                size_t ts = lf ? 17 : 7;
                const uint8_t *t = q + 5;
                size_t avail = (size_t)elen - 5;
                uint32_t create = 0, modify = 0, access = 0;
                int have_create = 0, have_modify = 0, have_access = 0;
                /* Bits 0..3 in RRIP order: create, modify, access,
                 * attribute.  Only the first three interest us, but the
                 * attribute slot (if present) still occupies a timestamp
                 * position, hence the loop. */
                for (int bit = 0; bit < 4; bit++) {
                    if (!(fl & (1u << bit))) continue;
                    if (avail < ts) break;
                    uint32_t v = lf ? rr_time17(t) : rr_time7(t);
                    if (bit == 0) { create = v; have_create = 1; }
                    if (bit == 1) { modify = v; have_modify = 1; }
                    if (bit == 2) { access = v; have_access = 1; }
                    t += ts;
                    avail -= ts;
                }
                if (have_modify)      { rr->mtime = modify; rr->has_tf = 1; }
                else if (have_create) { rr->mtime = create; rr->has_tf = 1; }
                else if (have_access) { rr->mtime = access; rr->has_tf = 1; }
            }
        } else if (q[0] == 'S' && q[1] == 'L') {
            if (elen >= 6) {
                uint8_t hfl = q[4];
                const uint8_t *c = q + 5;
                size_t clen = (size_t)elen - 5;
                rr->has_sl = 1;
                while (clen >= 2) {
                    uint8_t cfl = c[0], cn = c[1];
                    if ((size_t)cn + 2 > clen) break;    /* corrupt */
                    sl_add_comp(rr, c + 2, cn, cfl);
                    c += 2 + cn;
                    clen -= 2 + cn;
                }
                /* SL header bit 0: last component continues in the next
                 * SL entry (usually inside a CE area). */
                if (hfl & 0x01) rr->sl_sep = 0;
            } else if (elen >= 5) {
                rr->has_sl = 1;                     /* empty target */
            }
        } else if (q[0] == 'C' && q[1] == 'E') {
            if (elen >= 28 && depth < RR_CE_MAX_DEPTH) {
                uint64_t blk = rd32(q + 4);
                uint64_t off = rd32(q + 12);
                uint64_t clen = rd32(q + 20);
                uint64_t coff = blk * ISO_SECT + off;
                if (clen && clen <= RR_CE_MAX_LEN &&
                    coff <= fs->sz && clen <= fs->sz - coff) {
                    if (fs->ce_entries >= RR_CE_MAX_ENTRIES ||
                        clen > (uint64_t)RR_CE_MAX_BYTES - fs->ce_bytes) {
                        /* The image is relying on CE recursion to make the
                         * parser do exponential work.  Stop parsing Rock
                         * Ridge for the rest of the image (base names are
                         * still installed) instead of failing the open. */
                        fs->rr_dead = 1;
                        fprintf(stderr, "iso9660: Rock Ridge CE budget "
                                "exhausted; using base names\n");
                        return;
                    }
                    fs->ce_entries++;
                    fs->ce_bytes += clen;
                    rr_parse(fs, fs->img + coff, (size_t)clen, rr, depth + 1);
                    if (fs->rr_dead) return;
                }
            }
        }
        /* SP/RR/ER/RE/CL/PL/PN/ZF: nothing the installer needs. */
        pos += elen;
    }
}

/* Merge RR data found on a further multi-extent segment.  A continuation
 * record may repeat metadata, but it must not change what the first segment
 * established: the name, the POSIX type/mode and the symlink target belong
 * to the first record (a continuation that renamed the file or turned it
 * into a symlink was a way to smuggle a hostile entry into an install).
 * Only a timestamp the first segment lacked is filled in. */
static void rr_merge(RRInfo *dst, const RRInfo *src) {
    if (!dst->has_tf && src->has_tf) {
        dst->has_tf = 1;
        dst->mtime = src->mtime;
    }
}

/* ── bookkeeping: visited directories, installed paths ──────── */

/* Mark a directory extent as walked.  Returns 1 the first time, 0 if the
 * extent was already reached (a cycle in a corrupt image) or the set could
 * not grow.  The caller drops the branch in both cases. */
static int dir_visit(IsoFs *fs, uint64_t extent) {
    uint64_t key = extent + 1;            /* 0 marks an empty slot */
    if (!fs->dirs) {
        fs->dir_cap = 64;
        fs->dirs = calloc(fs->dir_cap, sizeof(*fs->dirs));
        if (!fs->dirs) { fs->dir_cap = 0; return 0; }
    }
    if ((fs->ndirs + 1) * 4 >= fs->dir_cap * 3) {
        size_t nc = fs->dir_cap * 2;
        uint64_t *nd = calloc(nc, sizeof(*nd));
        if (!nd) return 0;
        for (size_t i = 0; i < fs->dir_cap; i++) {
            if (!fs->dirs[i]) continue;
            size_t j = (size_t)(fs->dirs[i] * 1099511628211ull) & (nc - 1);
            while (nd[j]) j = (j + 1) & (nc - 1);
            nd[j] = fs->dirs[i];
        }
        free(fs->dirs);
        fs->dirs = nd;
        fs->dir_cap = nc;
    }
    size_t i = (size_t)(key * 1099511628211ull) & (fs->dir_cap - 1);
    while (fs->dirs[i]) {
        if (fs->dirs[i] == key) return 0;
        i = (i + 1) & (fs->dir_cap - 1);
    }
    fs->dirs[i] = key;
    fs->ndirs++;
    return 1;
}

static uint64_t str_hash(const char *s) {
    uint64_t h = 1469598103934665603ull;
    while (*s) { h ^= (unsigned char)*s++; h *= 1099511628211ull; }
    return h;
}

/* Record an installed path.  Returns 1 when new, 0 for a duplicate (the
 * caller skips the record), -1 on allocation failure. */
static int path_visit(IsoFs *fs, const char *path) {
    if (!fs->paths) {
        fs->path_cap = 64;
        fs->paths = calloc(fs->path_cap, sizeof(*fs->paths));
        if (!fs->paths) { fs->path_cap = 0; return -1; }
    }
    if ((fs->npaths + 1) * 4 >= fs->path_cap * 3) {
        size_t nc = fs->path_cap * 2;
        char **np = calloc(nc, sizeof(*np));
        if (!np) return -1;
        for (size_t i = 0; i < fs->path_cap; i++) {
            if (!fs->paths[i]) continue;
            size_t j = (size_t)str_hash(fs->paths[i]) & (nc - 1);
            while (np[j]) j = (j + 1) & (nc - 1);
            np[j] = fs->paths[i];
        }
        free(fs->paths);
        fs->paths = np;
        fs->path_cap = nc;
    }
    size_t i = (size_t)str_hash(path) & (fs->path_cap - 1);
    while (fs->paths[i]) {
        if (!strcmp(fs->paths[i], path)) return 0;
        i = (i + 1) & (fs->path_cap - 1);
    }
    size_t n = strlen(path) + 1;
    char *cp = malloc(n);
    if (!cp) return -1;
    memcpy(cp, path, n);
    fs->paths[i] = cp;
    fs->npaths++;
    return 1;
}

/* ── entries ───────────────────────────────────────────────── */

/* Returns 0 when the entry was added, 1 when it was deliberately skipped
 * (duplicate name, empty/oversized symlink target), -1 on failure. */
static int entry_add(IsoFs *fs, const char *path, uint64_t off,
                     uint64_t size, uint8_t is_dir, uint32_t iso_mtime,
                     const RRInfo *rr) {
    if (rr) {
        int is_link = rr->has_sl ||
                      (rr->has_px && (rr->mode & 0xF000) == 0xA000);
        /* An SL with no components, or a PX symlink without SL, would
         * become a zero-length symlink inode (e2fsck rejects it).  Never
         * install a broken link; skip the record. */
        if (is_link && (rr->sl_len == 0 || rr->sl[0] == 0 || rr->sl_overflow)) {
            fprintf(stderr, "iso9660: %s: symlink with %s target; record "
                    "skipped\n", path,
                    rr->sl_overflow ? "oversized" : "empty");
            return 1;
        }
    }
    int fresh = path_visit(fs, path);
    if (fresh < 0) return -1;
    if (!fresh) {
        /* Two records with the same name in one directory: ext4 cannot hold
         * both, so keep the first and warn. */
        fprintf(stderr, "iso9660: duplicate name %s; record skipped\n", path);
        return 1;
    }
    if (fs->n == fs->cap) {
        int nc = fs->cap ? fs->cap * 2 : 64;
        IsoEntry *ne = realloc(fs->entries, (size_t)nc * sizeof(*ne));
        if (!ne) return -1;
        fs->entries = ne; fs->cap = nc;
    }
    IsoEntry *e = &fs->entries[fs->n++];
    memset(e, 0, sizeof(*e));
    strncpy(e->path, path, sizeof(e->path) - 1);
    e->offset = off; e->size = size; e->is_dir = is_dir;
    e->mtime = iso_mtime;
    e->mode = is_dir ? 0755 : 0644;
    if (rr) {
        if (rr->has_tf) e->mtime = rr->mtime;
        if (rr->has_px) {
            e->mode = rr->mode;
            e->uid = rr->uid;
            e->gid = rr->gid;
        }
        if (rr->has_sl) {
            e->is_symlink = 1;
            memcpy(e->symlink, rr->sl, sizeof(e->symlink) - 1);
            if (!rr->has_px) e->mode = 0777;
        } else if (rr->has_px && (rr->mode & 0xF000) == 0xA000) {
            e->is_symlink = 1;     /* PX says symlink but SL was absent */
        }
    }
    return 0;
}

/* strip ";N" version suffix (ISO9660 names are "NAME.EXT;1") */
static void strip_version(char *name, size_t nlen) {
    for (size_t i = 0; i < nlen; i++) {
        if (name[i] == ';') { name[i] = 0; return; }
    }
}

typedef struct {
    char     name[512];    /* full path, Rock Ridge name if present */
    char     base[256];    /* stripped ISO identifier, for segment match */
    uint64_t extent;       /* first extent sector */
    uint64_t size;         /* accumulated bytes */
    uint64_t seg_sectors;  /* sectors consumed so far */
    uint32_t mtime;        /* base ISO date of the first segment */
    uint8_t  seen_multi;
    RRInfo   rr;
} PendingMulti;

/* Install the segments collected for one multi-extent file and clear the
 * pending state.  Returns entry_add()'s result. */
static int pend_flush(IsoFs *fs, PendingMulti *p) {
    p->seen_multi = 0;
    return entry_add(fs, p->name, p->extent * ISO_SECT, p->size, 0,
                     p->mtime, &p->rr);
}

/* Walk one directory extent.  `depth` bounds the recursion; directory
 * extents already walked are refused by the caller, so a cyclic image ends
 * at the cycle instead of recursing until the stack dies. */
static int walk_dir(IsoFs *fs, uint64_t extent, uint64_t dsize,
                    const char *path, int depth) {
    const uint8_t *img = fs->img;
    size_t sz = fs->sz;
    uint64_t doff = extent * ISO_SECT;
    if (doff >= sz || dsize > sz - doff) return -1;

    PendingMulti pend;
    memset(&pend, 0, sizeof(pend));

    /* iterate records inside the directory data */
    uint64_t pos = 0;
    while (pos < dsize) {
        const uint8_t *rec = img + doff + pos;
        uint8_t len_dr = rec[0];
        if (len_dr == 0) {
            /* padding: skip to next sector boundary */
            uint64_t next = (pos / ISO_SECT + 1) * ISO_SECT;
            if (next <= pos) return -1;
            pos = next;
            continue;
        }
        if (len_dr < 33 || pos + len_dr > dsize) return -1;

        uint8_t flags = rec[25];
        uint8_t nl = rec[32];
        if (33 + nl > len_dr) return -1;

        /* System-use area starts after the identifier and its pad byte
         * (the record length is even, so an even name length has a pad). */
        size_t su = (size_t)33 + nl + ((nl & 1) ? 0 : 1);
        RRInfo rr;
        memset(&rr, 0, sizeof(rr));
        if (su <= len_dr)
            rr_parse_sua(fs, rec + su, (size_t)len_dr - su, &rr, 0,
                         path[0] == '/' && path[1] == 0);

        char name[256];
        memcpy(name, rec + 33, nl);
        name[nl] = 0;
        strip_version(name, nl);
        if (name[0] == 0 || (nl == 1 && name[0] == 1)) {
            /* The root's "." record carries the directory's own PX/TF; the
             * installer needs it to give the installed root the ISO's mode
             * and date instead of mkfs's defaults. */
            if (name[0] == 0 && path[0] == '/' && path[1] == 0) {
                fs->has_root_meta = 1;
                fs->root_mode  = rr.has_px ? (uint16_t)(rr.mode & 07777) : 0755;
                fs->root_uid   = rr.uid;
                fs->root_gid   = rr.gid;
                fs->root_mtime = rr.has_tf ? rr.mtime : 0;
            }
            pos += len_dr;
            continue; /* "." and ".." (their SUA still carried SP/PX/TF) */
        }

        /* The base identifier is used verbatim whenever there is no valid
         * NM, so reject the same shapes a corrupt NM is rejected for: a
         * separator would redirect the install, and a dot entry or an empty
         * name would collide or install a zero-length name. */
        if (strchr(name, '/') || !strcmp(name, ".") || !strcmp(name, "..")) {
            fprintf(stderr, "iso9660: invalid ISO identifier; record skipped\n");
            pos += len_dr;
            continue;
        }

        /* Prefer the Rock Ridge name; reject empty names and embedded
         * slashes (an NM never carries a path separator, and a corrupt one
         * must not be able to redirect the install). */
        const char *use = name;
        if (rr.has_nm && rr.name[0] && !strchr(rr.name, '/') &&
            strcmp(rr.name, ".") && strcmp(rr.name, ".."))
            use = rr.name;

        uint64_t fext = rd32(rec + 2);
        uint64_t fsize = rd32(rec + 10);
        uint8_t is_dir = flags & 0x02;
        uint8_t is_multi = flags & 0x80;
        uint32_t mtime = iso_date_to_time(rec + 18);
        uint64_t sect = fext * ISO_SECT;
        uint64_t seg_sectors = (fsize + ISO_SECT - 1) / ISO_SECT;

        char full[512];
        if (!strcmp(path, "/")) snprintf(full, sizeof(full), "/%s", use);
        else snprintf(full, sizeof(full), "%s/%s", path, use);

        if (sect >= sz || fsize > sz - sect) {
            /* One record pointing outside the image (for instance a corrupt
             * multi-extent continuation) must not fail the whole open; skip
             * that file and keep walking. */
            fprintf(stderr, "iso9660: %s: extent outside the image; record "
                    "skipped\n", full);
            pend.seen_multi = 0;
            pos += len_dr;
            continue;
        }

        if (is_multi) {
            if (is_dir) {
                fprintf(stderr, "iso9660: %s: multi-extent directory; record "
                        "skipped\n", full);
                pend.seen_multi = 0;
                pos += len_dr;
                continue;
            }
            if (pend.seen_multi) {
                /* continuation must match the pending identifier and
                 * directly follow the previous segment.  Compare the ISO
                 * identifier, not the RR name: continuation records are
                 * allowed to omit NM. */
                if (strcmp(name, pend.base)) {
                    /* A different file: the pending one ended without a
                     * terminator, so keep what was accumulated and start a
                     * new segment below. */
                    if (pend_flush(fs, &pend) < 0) return -1;
                } else if (fext != (pend.extent + pend.seg_sectors)) {
                    /* Malformed continuation of the same file: drop it
                     * instead of failing the open. */
                    fprintf(stderr, "iso9660: %s: malformed multi-extent "
                            "continuation; file skipped\n", pend.name);
                    pend.seen_multi = 0;
                    pos += len_dr;
                    continue;
                } else {
                    pend.size += fsize;
                    pend.seg_sectors += seg_sectors;
                    rr_merge(&pend.rr, &rr);
                    pos += len_dr;
                    continue;
                }
            }
            strncpy(pend.name, full, sizeof(pend.name) - 1);
            pend.name[sizeof(pend.name) - 1] = 0;
            strncpy(pend.base, name, sizeof(pend.base) - 1);
            pend.base[sizeof(pend.base) - 1] = 0;
            pend.extent = fext;
            pend.size = fsize;
            pend.seg_sectors = seg_sectors;
            pend.mtime = mtime;
            pend.seen_multi = 1;
            pend.rr = rr;
            pos += len_dr;
            continue;
        }

        if (pend.seen_multi) {
            /* terminator record of a multi-extent file: same identifier,
             * no 0x80 flag, extent directly after the previous segment */
            if (strcmp(name, pend.base)) {
                /* The multi-extent file ended without a terminator (its
                 * last record carried 0x80): keep the extents accumulated
                 * so far instead of dropping the file. */
                if (pend_flush(fs, &pend) < 0) return -1;
            } else if (fext != (pend.extent + pend.seg_sectors)) {
                fprintf(stderr, "iso9660: %s: malformed multi-extent "
                        "terminator; file skipped\n", pend.name);
                pend.seen_multi = 0;
                pos += len_dr;
                continue;
            } else {
                pend.size += fsize;
                rr_merge(&pend.rr, &rr);
                if (pend_flush(fs, &pend) < 0) return -1;
                pos += len_dr;
                continue;
            }
        }

        if (is_dir) {
            if (depth + 1 > RR_DIR_MAX_DEPTH) {
                fprintf(stderr, "iso9660: %s: directory nesting too deep; "
                        "record skipped\n", full);
                pos += len_dr;
                continue;
            }
            if (!dir_visit(fs, fext)) {
                fprintf(stderr, "iso9660: %s: directory extent %llu already "
                        "visited; record skipped\n", full,
                        (unsigned long long)fext);
                pos += len_dr;
                continue;
            }
            int ar = entry_add(fs, full, sect, fsize, 1, mtime, &rr);
            if (ar < 0) return -1;
            if (ar == 0 && walk_dir(fs, fext, fsize, full, depth + 1))
                return -1;
        } else {
            if (entry_add(fs, full, sect, fsize, 0, mtime, &rr) < 0)
                return -1;
        }
        pos += len_dr;
    }
    /* A file whose last segment carried 0x80 and was never continued. */
    if (pend.seen_multi && pend_flush(fs, &pend) < 0) return -1;
    return 0;
}

/* ── El Torito boot catalog ─────────────────────────────────────────────
 *
 * The boot record volume descriptor (ECMA-119 type 0) names a catalog
 * sector.  Its first 32 bytes are the validation entry, the next 32 the
 * initial/default boot entry, and the rest is a chain of section header
 * entries (0x90 = last, 0x91 = more) each followed by its entries.  The
 * catalog is one 2048-byte sector, so every offset below is bounded by
 * min(that sector, the image).  A malformed catalog never affects the
 * file walk: it only makes the boot API return -1. */
#define BOOT_DESC_MAX        64     /* volume descriptors scanned (bounded) */
#define BOOT_CATALOG_SIZE    2048u  /* El Torito: one logical block */
#define BOOT_ENT_SIZE        32u
#define BOOT_CATALOG_LBA_OFF 0x47

/* Parse one 32-byte catalog entry.  Returns 0 and fills *out when the
 * entry's image range lies inside the image; -1 otherwise (an entry that
 * points outside is skipped, not fatal to the catalog). */
static int boot_catalog_entry(const IsoFs *fs, const uint8_t *e, int section,
                              uint8_t platform, IsoBootEntry *out) {
    uint32_t lba = rd32(e + 8);
    uint16_t sc  = rd_both16(e + 6);       /* LE half: catalog is LE-only */
    uint64_t off = (uint64_t)lba * ISO_SECT;
    uint64_t size = (uint64_t)sc * 512u;

    if (off >= fs->sz) return -1;
    if (size > fs->sz - off) return -1;

    memset(out, 0, sizeof(*out));
    out->platform     = platform;
    out->bootable     = (e[0] == 0x88);
    out->media_type   = e[1];
    out->system_type  = e[4];
    out->load_segment = rd_both16(e + 2);  /* LE half (0 = 0x07C0) */
    out->sector_count = sc;
    out->image_lba    = lba;
    out->image_offset = off;
    out->image_size   = size;
    out->section      = section;
    return 0;
}

/* Parse the catalog at lba.  Sets fs->boot_entries/nboot on success and
 * returns 0; returns -1 (leaving no entries) if it is malformed. */
static int boot_catalog_parse(IsoFs *fs, uint32_t lba) {
    /* The system area (LBA 0..15) cannot hold a catalog; LBA 0 is the
     * location a truncated/never-written boot record points at. */
    if (lba < 16) return -1;
    uint64_t off = (uint64_t)lba * ISO_SECT;
    if (off >= fs->sz || fs->sz - off < BOOT_ENT_SIZE) return -1;
    const uint8_t *cat = fs->img + off;

    /* Validation entry: header id 1, 0x55AA signature at the end, and the
     * 16-bit word checksum over all 32 bytes must be zero. */
    if (cat[0] != 0x01 || cat[30] != 0x55 || cat[31] != 0xAA) return -1;
    uint32_t sum = 0;
    for (int i = 0; i < 32; i += 2)
        sum += (uint32_t)cat[i] | ((uint32_t)cat[i + 1] << 8);
    if ((sum & 0xFFFFu) != 0) return -1;

    /* The initial/default entry is mandatory; a catalog truncated after
     * the validation entry has no usable entries. */
    if (fs->sz - off < 2 * BOOT_ENT_SIZE) return -1;

    size_t cat_bytes = BOOT_CATALOG_SIZE;
    if (cat_bytes > fs->sz - off) cat_bytes = fs->sz - off;

    IsoBootEntry *ents = calloc(BOOT_CATALOG_SIZE / BOOT_ENT_SIZE,
                                sizeof(*ents));
    if (!ents) return -1;
    int n = 0;
    uint8_t platform = cat[1];

    if (boot_catalog_entry(fs, cat + BOOT_ENT_SIZE, 0, platform, &ents[n]) == 0)
        n++;

    size_t k = 2 * BOOT_ENT_SIZE;
    int section = 0;
    while (k + BOOT_ENT_SIZE <= cat_bytes) {
        const uint8_t *h = cat + k;
        /* 0x90 = final section, 0x91 = another follows.  Anything else is
         * padding (zeros) or a foreign layout: stop here. */
        if (h[0] != 0x90 && h[0] != 0x91) break;
        uint16_t cnt = rd_both16(h + 2);
        size_t estart = k + BOOT_ENT_SIZE;
        size_t avail = cat_bytes - estart;
        /* A count that cannot fit in the catalog sector means the layout
         * is bogus; entries beyond it cannot be trusted, so stop.  Keep
         * whatever was already parsed. */
        if ((size_t)cnt > avail / BOOT_ENT_SIZE) break;
        section++;
        for (uint16_t j = 0; j < cnt; j++) {
            if (boot_catalog_entry(fs, cat + estart + (size_t)j * BOOT_ENT_SIZE,
                                   section, h[1], &ents[n]) == 0)
                n++;
        }
        k = estart + (size_t)cnt * BOOT_ENT_SIZE;
        if (h[0] == 0x90) break;           /* last section */
    }

    fs->boot_entries = ents;
    fs->nboot = n;
    return 0;
}

/* Scan the volume descriptor set for an El Torito boot record. */
static void boot_scan(IsoFs *fs) {
    fs->boot_state = 0;
    for (uint64_t sec = 16; sec < 16 + BOOT_DESC_MAX; sec++) {
        uint64_t off = sec * ISO_SECT;
        if (off + ISO_SECT > fs->sz) break;
        const uint8_t *d = fs->img + off;
        if (d[0] == 255) break;            /* set terminator */
        if (d[0] == 0 && !memcmp(d + 1, "CD001", 5) && d[6] == 1 &&
            !memcmp(d + 7, "EL TORITO SPECIFICATION", 23)) {
            fs->boot_has_rec = 1;
            fs->boot_catalog_lba = rd32(d + BOOT_CATALOG_LBA_OFF);
            fs->boot_state = (boot_catalog_parse(fs, fs->boot_catalog_lba) == 0)
                             ? 1 : -1;
            return;
        }
    }
}

IsoFs *iso9660_open(const uint8_t *img, size_t sz) {
    if (!img || sz < 17 * ISO_SECT) return NULL;
    const uint8_t *pvd = img + PVD_OFF;
    if (pvd[0] != 1 || memcmp(pvd + 1, "CD001", 5) || pvd[6] != 1) return NULL;
    if (rd_both16(pvd + 128) != ISO_SECT) return NULL; /* logical block size */

    /* root directory record inside PVD (34 bytes) */
    uint64_t root_ext = rd32(pvd + 158);
    uint64_t root_sz = rd32(pvd + 166);

    IsoFs *fs = calloc(1, sizeof(*fs));
    if (!fs) return NULL;
    fs->img = img;
    fs->sz = sz;
    fs->rr_skip = -1;

    dir_visit(fs, root_ext);          /* the root extent may not reappear */
    if (walk_dir(fs, root_ext, root_sz, "/", 0)) {
        iso9660_close(fs);
        return NULL;
    }
    boot_scan(fs);                    /* El Torito; failures are non-fatal */
    return fs;
}

int iso9660_nfiles(const IsoFs *fs) { return fs->n; }

int iso9660_root_meta(const IsoFs *fs, uint16_t *mode, uint32_t *mtime,
                      uint32_t *uid, uint32_t *gid) {
    if (!fs || !fs->has_root_meta) return -1;
    if (mode)  *mode  = fs->root_mode;
    if (mtime) *mtime = fs->root_mtime;
    if (uid)   *uid   = fs->root_uid;
    if (gid)   *gid   = fs->root_gid;
    return 0;
}

int iso9660_get(const IsoFs *fs, int i, IsoEntry *out) {
    if (!fs || i < 0 || i >= fs->n) return -1;
    *out = fs->entries[i];
    return 0;
}

int iso9660_boot_count(const IsoFs *fs) {
    if (!fs) return -1;
    if (fs->boot_state < 0) return -1;
    return fs->nboot;
}

int iso9660_boot_entry(const IsoFs *fs, int i, IsoBootEntry *out) {
    if (!fs || !out || fs->boot_state < 0 || i < 0 || i >= fs->nboot)
        return -1;
    *out = fs->boot_entries[i];
    return 0;
}

int iso9660_boot_catalog_lba(const IsoFs *fs, uint32_t *lba) {
    if (!fs || !fs->boot_has_rec) return -1;
    if (lba) *lba = fs->boot_catalog_lba;
    return 0;
}

int iso9660_boot_image(const IsoFs *fs, int i,
                       const uint8_t **data, size_t *len) {
    if (!fs || fs->boot_state < 0 || i < 0 || i >= fs->nboot) return -1;
    const IsoBootEntry *e = &fs->boot_entries[i];
    if (e->image_offset > fs->sz ||
        e->image_size > fs->sz - e->image_offset)
        return -1;
    if (data) *data = fs->img + e->image_offset;
    if (len)  *len = (size_t)e->image_size;
    return 0;
}

const char *iso9660_boot_platform_name(uint8_t platform) {
    switch (platform) {
    case ISO_BOOT_PLATFORM_X86: return "x86 BIOS";
    case ISO_BOOT_PLATFORM_PPC: return "PowerPC";
    case ISO_BOOT_PLATFORM_MAC: return "Mac";
    case ISO_BOOT_PLATFORM_EFI: return "EFI";
    default:                    return "unknown";
    }
}

void iso9660_close(IsoFs *fs) {
    if (!fs) return;
    if (fs->paths)
        for (size_t i = 0; i < fs->path_cap; i++) free(fs->paths[i]);
    free(fs->paths);
    free(fs->dirs);
    free(fs->entries);
    free(fs->boot_entries);
    free(fs);
}
