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

struct IsoFs {
    const uint8_t *img;
    size_t        sz;
    IsoEntry     *entries;
    int           n, cap;
    int           rr;        /* SUSP SP entry seen (Rock Ridge present) */
    int           rr_skip;   /* SUSP skip byte, -1 until SP is found */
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
    char     sl[1024];
    size_t   sl_len;
    int      sl_sep;         /* put '/' before the next component */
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
    if (n >= sizeof(rr->sl) - rr->sl_len)
        n = sizeof(rr->sl) - 1 - rr->sl_len;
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
    } else if (fs->rr_skip > 0) {
        if ((size_t)fs->rr_skip >= len) return;
        p += fs->rr_skip;
        len -= (size_t)fs->rr_skip;
    }
    rr_parse(fs, p, len, rr, depth);
}

static void rr_parse(IsoFs *fs, const uint8_t *p, size_t len, RRInfo *rr,
                     int depth) {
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
                    coff <= fs->sz && clen <= fs->sz - coff)
                    rr_parse(fs, fs->img + coff, (size_t)clen, rr, depth + 1);
            }
        }
        /* SP/RR/ER/RE/CL/PL/PN/ZF: nothing the installer needs. */
        pos += elen;
    }
}

/* Merge RR data found on a further multi-extent segment: only fields that
 * are present there override what the first segment carried. */
static void rr_merge(RRInfo *dst, const RRInfo *src) {
    if (src->has_nm) {
        dst->has_nm = 1;
        dst->name_len = src->name_len;
        memcpy(dst->name, src->name, sizeof(dst->name));
        dst->nm_cont = 0;
    }
    if (src->has_px) {
        dst->has_px = 1;
        dst->mode = src->mode;
        dst->uid = src->uid;
        dst->gid = src->gid;
    }
    if (src->has_tf) { dst->has_tf = 1; dst->mtime = src->mtime; }
    if (src->has_sl) {
        dst->has_sl = 1;
        memcpy(dst->sl, src->sl, sizeof(dst->sl));
        dst->sl_len = src->sl_len;
        dst->sl_sep = 0;
    }
}

/* ── entries ───────────────────────────────────────────────── */

static int entry_add(IsoFs *fs, const char *path, uint64_t off,
                     uint64_t size, uint8_t is_dir, uint32_t iso_mtime,
                     const RRInfo *rr) {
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
    uint8_t  seen_multi;
    RRInfo   rr;
} PendingMulti;

/* Walk one directory extent; recursion depth bounded by the directory
 * chain.  `path` is the directory's own path (no trailing slash). */
static int walk_dir(IsoFs *fs, uint64_t extent, uint64_t dsize,
                    const char *path) {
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
            pos += len_dr;
            continue; /* "." and ".." (their SUA still carried SP/PX/TF) */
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

        if (sect >= sz || fsize > sz - sect) return -1;

        char full[512];
        if (!strcmp(path, "/")) snprintf(full, sizeof(full), "/%s", use);
        else snprintf(full, sizeof(full), "%s/%s", path, use);

        if (is_multi) {
            /* multi-extent: first (or continuation) segment */
            if (pend.seen_multi) {
                /* continuation must match the pending identifier and
                 * directly follow the previous segment.  Compare the ISO
                 * identifier, not the RR name: continuation records are
                 * allowed to omit NM. */
                if (strcmp(name, pend.base)) return -1;
                if (fext != (pend.extent + pend.seg_sectors)) return -1;
                pend.size += fsize;
                pend.seg_sectors += seg_sectors;
                rr_merge(&pend.rr, &rr);
            } else {
                if (is_dir) return -1; /* multi-extent dir not supported */
                strncpy(pend.name, full, sizeof(pend.name) - 1);
                pend.name[sizeof(pend.name) - 1] = 0;
                strncpy(pend.base, name, sizeof(pend.base) - 1);
                pend.base[sizeof(pend.base) - 1] = 0;
                pend.extent = fext;
                pend.size = fsize;
                pend.seg_sectors = seg_sectors;
                pend.seen_multi = 1;
                pend.rr = rr;
            }
            pos += len_dr;
            continue;
        }

        if (pend.seen_multi) {
            /* terminator record of a multi-extent file: same identifier,
             * no 0x80 flag, extent directly after the previous segment */
            if (strcmp(name, pend.base)) return -1;
            if (fext != (pend.extent + pend.seg_sectors)) return -1;
            pend.size += fsize;
            rr_merge(&pend.rr, &rr);
            if (entry_add(fs, pend.name, pend.extent * ISO_SECT,
                          pend.size, 0, mtime, &pend.rr)) return -1;
            pend.seen_multi = 0;
            pos += len_dr;
            continue;
        }

        if (is_dir) {
            if (entry_add(fs, full, sect, fsize, 1, mtime, &rr)) return -1;
            if (walk_dir(fs, fext, fsize, full)) return -1;
        } else {
            if (entry_add(fs, full, sect, fsize, 0, mtime, &rr)) return -1;
        }
        pos += len_dr;
    }
    return 0;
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

    if (walk_dir(fs, root_ext, root_sz, "/")) {
        iso9660_close(fs);
        return NULL;
    }
    return fs;
}

int iso9660_nfiles(const IsoFs *fs) { return fs->n; }

int iso9660_get(const IsoFs *fs, int i, IsoEntry *out) {
    if (!fs || i < 0 || i >= fs->n) return -1;
    *out = fs->entries[i];
    return 0;
}

void iso9660_close(IsoFs *fs) {
    if (!fs) return;
    free(fs->entries);
    free(fs);
}
