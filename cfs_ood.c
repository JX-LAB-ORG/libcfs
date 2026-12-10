/*
 * cfs_ood.c — Out-of-Domain (乱域) asynchronous write & compression engine
 *             for libcfs's block device layer.
 *
 * Architecture:
 *   - Domain 1 (Frontline Hot Domain):
 *       4KB dirty pages indexed inside 8MB chunk domains (matching BLOCK_CHUNK).
 *       Foreground writes copy directly into RAM pages with zero compression
 *       and zero fsync on the hot path. Repeated writes to the same 4KB page
 *       coalesce in-place (saving redundant compression work).
 *       Reads overlay disk -> in-flight flushing snapshot -> hot pages in
 *       strict causal order, so read-your-own-writes is always immediate.
 *
 *   - Domain 2 (Background Out-of-Order Compression Domain):
 *       A pool of worker threads harvests coldest/threshold-crossing domains
 *       by detaching an immutable snapshot of their 4KB dirty pages. Workers
 *       decompress/patch and run cpenc v9 compression completely lock-free
 *       and out-of-order across multiple CPU cores.
 *       A thin serialized commit point appends pre-compressed blocks and
 *       updates metadata; superblock epoch flips (cfs_sync) happen per batch
 *       or on explicit cfs_ood_flush() / cfs_close().
 */

#include "cfs_ood.h"
#include "cfs_internal.h"
#include "cpenc/cpenc.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#define OOD_CHUNK_SIZE      (8u << 20)      /* 8MB chunk domain */
#define OOD_PAGE_SIZE       4096u           /* 4KB hot page */
#define OOD_PAGES_PER_DOM   (OOD_CHUNK_SIZE / OOD_PAGE_SIZE) /* 2048 */
#define OOD_DEFAULT_WORKERS 4
#define OOD_DEFAULT_BUDGET  (32u << 20)     /* 32MB hot dirty budget */
#define OOD_MAX_WORKERS     32

typedef struct {
    uint16_t page_idx;     /* 0 .. 2047 */
    uint16_t valid_len;    /* 1 .. 4096 */
    uint8_t *data;         /* 4096-byte page buffer */
} OodPage;

typedef struct {
    OodPage *slots;        /* open-addressed hash table; data == NULL => empty */
    size_t   cap;          /* power of two */
    size_t   count;
    size_t   bytes;        /* sum of valid_len */
} OodPageMap;

typedef struct OodDomain {
    uint64_t          id;          /* offset / OOD_CHUNK_SIZE */
    OodPageMap        hot;         /* frontline mutable dirty 4KB pages */
    OodPageMap        flushing;    /* immutable snapshot owned by worker */
    int               in_flight;   /* 1 while queued or being compressed */
    uint64_t          last_touch;  /* LRU sequence for eviction */
    struct OodDomain *hash_next;
    struct OodDomain *q_next;      /* worker ready queue link */
} OodDomain;

struct CfsOod {
    CFS            *c;
    pthread_mutex_t mu;            /* protects domains, queues, stats */
    pthread_mutex_t io_mu;         /* serializes disk pread/pwrite/metadata */
    pthread_cond_t  work_cv;
    pthread_cond_t  done_cv;
    pthread_cond_t  space_cv;

    OodDomain     **buckets;
    size_t          nbuckets;
    size_t          ndomains;

    OodDomain      *q_head;
    OodDomain      *q_tail;

    size_t          hot_budget;
    size_t          hot_bytes;
    size_t          in_flight_cnt;
    uint64_t        touch_seq;

    int             nworkers;
    pthread_t      *workers;
    int             stop;
    int             sticky_err;    /* first async I/O or ENOSPC error */

    CfsOodStats     stats;
};

/* ── OodPageMap helpers ─────────────────────────────────────────────────── */

static void pmap_init(OodPageMap *m) {
    memset(m, 0, sizeof(*m));
}

static void pmap_free(OodPageMap *m) {
    if (m->slots) {
        for (size_t i = 0; i < m->cap; i++) free(m->slots[i].data);
        free(m->slots);
    }
    memset(m, 0, sizeof(*m));
}

static int pmap_grow(OodPageMap *m, size_t new_cap) {
    OodPage *ns = calloc(new_cap, sizeof(OodPage));
    if (!ns) return -1;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->slots[i].data) continue;
        size_t pos = ((size_t)m->slots[i].page_idx * 2654435761u) & mask;
        while (ns[pos].data) pos = (pos + 1) & mask;
        ns[pos] = m->slots[i];
    }
    free(m->slots);
    m->slots = ns;
    m->cap = new_cap;
    return 0;
}

static OodPage *pmap_find(const OodPageMap *m, uint16_t page_idx) {
    if (!m->slots || m->count == 0) return NULL;
    size_t mask = m->cap - 1;
    size_t pos = ((size_t)page_idx * 2654435761u) & mask;
    while (m->slots[pos].data) {
        if (m->slots[pos].page_idx == page_idx) return &m->slots[pos];
        pos = (pos + 1) & mask;
    }
    return NULL;
}

static OodPage *pmap_insert(OodPageMap *m, uint16_t page_idx,
                            uint8_t *data, uint16_t valid_len) {
    if (m->cap == 0) {
        if (pmap_grow(m, 64) != 0) return NULL;
    } else if ((m->count + 1) * 10 >= m->cap * 7) {
        if (pmap_grow(m, m->cap * 2) != 0) return NULL;
    }
    size_t mask = m->cap - 1;
    size_t pos = ((size_t)page_idx * 2654435761u) & mask;
    while (m->slots[pos].data) {
        if (m->slots[pos].page_idx == page_idx) {
            /* Should not happen if caller checked pmap_find first */
            free(m->slots[pos].data);
            m->bytes -= m->slots[pos].valid_len;
            m->slots[pos].data = data;
            m->slots[pos].valid_len = valid_len;
            m->bytes += valid_len;
            return &m->slots[pos];
        }
        pos = (pos + 1) & mask;
    }
    m->slots[pos].page_idx = page_idx;
    m->slots[pos].valid_len = valid_len;
    m->slots[pos].data = data;
    m->count++;
    m->bytes += valid_len;
    return &m->slots[pos];
}

/* ── Domain hash table helpers (caller holds ood->mu) ───────────────────── */

static size_t dom_hash(uint64_t id, size_t nbuckets) {
    uint64_t h = id ^ (id >> 33);
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return (size_t)(h & (nbuckets - 1));
}

static OodDomain *dom_find(CfsOod *ood, uint64_t id) {
    size_t b = dom_hash(id, ood->nbuckets);
    for (OodDomain *d = ood->buckets[b]; d; d = d->hash_next) {
        if (d->id == id) return d;
    }
    return NULL;
}

static OodDomain *dom_get_or_create(CfsOod *ood, uint64_t id) {
    OodDomain *d = dom_find(ood, id);
    if (d) return d;
    d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->id = id;
    pmap_init(&d->hot);
    pmap_init(&d->flushing);
    size_t b = dom_hash(id, ood->nbuckets);
    d->hash_next = ood->buckets[b];
    ood->buckets[b] = d;
    ood->ndomains++;
    return d;
}

/* Enqueue domain for background out-of-order compression (caller holds ood->mu). */
static void dom_dispatch_locked(CfsOod *ood, OodDomain *d) {
    /* Move hot map into immutable flushing snapshot */
    d->flushing = d->hot;
    pmap_init(&d->hot);
    ood->hot_bytes -= d->flushing.bytes;
    ood->stats.hot_bytes_current = ood->hot_bytes;

    d->in_flight = 1;
    d->q_next = NULL;
    if (ood->q_tail) ood->q_tail->q_next = d;
    else ood->q_head = d;
    ood->q_tail = d;
    ood->in_flight_cnt++;
    ood->stats.domains_dispatched++;
    pthread_cond_signal(&ood->work_cv);
}

/* Pick the coldest dirty domain that is not currently in_flight (caller holds ood->mu). */
static OodDomain *dom_pick_victim_locked(CfsOod *ood) {
    OodDomain *best = NULL;
    for (size_t b = 0; b < ood->nbuckets; b++) {
        for (OodDomain *d = ood->buckets[b]; d; d = d->hash_next) {
            if (d->in_flight || d->hot.count == 0) continue;
            if (!best || d->last_touch < best->last_touch) best = d;
        }
    }
    return best;
}

/* ── Worker thread: lock-free out-of-order compression ─────────────────── */

static inline uint32_t ood_ld32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline void ood_st32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* Incremental segment-level patch: reads only the compressed SEG stream,
 * decompresses & recompresses ONLY the dirty sub-segments (e.g. 1 of 16),
 * copies clean sub-segments verbatim, and updates the whole-block CRC32 via
 * cpenc_crc32_combine() with zero full-block decompression or CRC scan. */
static int ood_try_patch_seg_domain(const uint8_t *old_comp, size_t old_len,
                                    size_t dom_len, const OodPageMap *snap,
                                    uint8_t **out_buf, size_t *out_len) {
    *out_buf = NULL; *out_len = 0;
    if (!old_comp || old_len < CPENC_HEADER_SIZE + 4 + 4) return -1;
    if (old_comp[0] != 'C' || old_comp[1] != 'P') return -1;
    if (old_comp[2] < 8 || old_comp[3] != CPENC_STRIDE_SEG) return -1;
    uint32_t orig_total = ood_ld32le(old_comp + 4);
    uint32_t comp_total = ood_ld32le(old_comp + 8);
    if (orig_total != dom_len) return -1;
    if ((size_t)CPENC_HEADER_SIZE + comp_total > old_len || comp_total < 8) return -1;

    uint32_t n_seg = ood_ld32le(old_comp + CPENC_HEADER_SIZE);
    if (n_seg < 2 || n_seg > 2048) return -1;
    if (comp_total < 4 + (size_t)n_seg * 4 + 4) return -1;

    const uint8_t *lp = old_comp + CPENC_HEADER_SIZE + 4;
    const uint8_t *sp = lp + (size_t)n_seg * 4;
    const uint8_t *stream_end = old_comp + CPENC_HEADER_SIZE + comp_total - 4;

    uint32_t *old_clen = malloc((size_t)n_seg * sizeof(uint32_t));
    uint32_t *seg_orig = malloc((size_t)n_seg * sizeof(uint32_t));
    size_t   *seg_off  = malloc((size_t)n_seg * sizeof(size_t));
    const uint8_t **old_sp = malloc((size_t)n_seg * sizeof(uint8_t *));
    uint8_t  *dirty    = calloc(n_seg, 1);
    uint8_t **new_seg  = calloc(n_seg, sizeof(uint8_t *));
    uint32_t *new_clen = calloc(n_seg, sizeof(uint32_t));
    if (!old_clen || !seg_orig || !seg_off || !old_sp || !dirty || !new_seg || !new_clen) {
        free(old_clen); free(seg_orig); free(seg_off); free(old_sp);
        free(dirty); free(new_seg); free(new_clen);
        return -1;
    }

    size_t acc_orig = 0;
    int valid = 1;
    for (uint32_t k = 0; k < n_seg; k++) {
        uint32_t cl = ood_ld32le(lp + (size_t)k * 4);
        if (cl < CPENC_HEADER_SIZE + 4 || sp + cl > stream_end) { valid = 0; break; }
        if (sp[2] < 8 || sp[3] == CPENC_STRIDE_HEX) { valid = 0; break; }
        uint32_t sc = ood_ld32le(sp + 8);
        if (sc < 4 || CPENC_HEADER_SIZE + (size_t)sc > cl) { valid = 0; break; }
        old_clen[k] = cl;
        old_sp[k]   = sp;
        seg_off[k]  = acc_orig;
        seg_orig[k] = ood_ld32le(sp + 4);
        acc_orig   += seg_orig[k];
        sp += cl;
    }
    if (!valid || acc_orig != dom_len || sp != stream_end) {
        free(old_clen); free(seg_orig); free(seg_off); free(old_sp);
        free(dirty); free(new_seg); free(new_clen);
        return -1;
    }

    /* Map dirty 4KB pages to affected sub-segments */
    uint32_t n_dirty = 0;
    for (size_t i = 0; i < snap->cap; i++) {
        if (!snap->slots[i].data) continue;
        size_t p0 = (size_t)snap->slots[i].page_idx * OOD_PAGE_SIZE;
        if (p0 >= dom_len) continue;
        size_t p1 = p0 + snap->slots[i].valid_len;
        if (p1 > dom_len) p1 = dom_len;
        for (uint32_t k = 0; k < n_seg; k++) {
            size_t s0 = seg_off[k], s1 = s0 + seg_orig[k];
            if (p0 < s1 && p1 > s0) {
                if (!dirty[k]) { dirty[k] = 1; n_dirty++; }
            }
        }
    }

    /* If >= 60% of segments are dirty, full-domain pack is just as cheap */
    if (n_dirty == 0 || n_dirty * 5 >= n_seg * 3) {
        free(old_clen); free(seg_orig); free(seg_off); free(old_sp);
        free(dirty); free(new_seg); free(new_clen);
        return -1;
    }

    /* Decompress + patch + recompress ONLY dirty segments */
    int ok = 1;
    size_t total_payload = 4 + (size_t)n_seg * 4 + 4; /* n_seg + lenp + outer crc */
    for (uint32_t k = 0; k < n_seg && ok; k++) {
        if (!dirty[k]) {
            new_clen[k] = old_clen[k];
            total_payload += new_clen[k];
            continue;
        }
        size_t slen = seg_orig[k];
        uint8_t *sbuf = malloc(slen);
        if (!sbuf) { ok = 0; break; }
        size_t dl = slen;
        if (cpenc_decompress(old_sp[k], old_clen[k], sbuf, &dl) != 0 || dl != slen) {
            free(sbuf); ok = 0; break;
        }
        size_t s0 = seg_off[k], s1 = s0 + slen;
        for (size_t i = 0; i < snap->cap; i++) {
            if (!snap->slots[i].data) continue;
            size_t p0 = (size_t)snap->slots[i].page_idx * OOD_PAGE_SIZE;
            size_t p1 = p0 + snap->slots[i].valid_len;
            if (p0 >= s1 || p1 <= s0) continue;
            size_t o0 = p0 > s0 ? p0 : s0;
            size_t o1 = p1 < s1 ? p1 : s1;
            memcpy(sbuf + (o0 - s0), snap->slots[i].data + (o0 - p0), o1 - o0);
        }
        size_t ccap = cpenc_max_compressed_size(slen);
        uint8_t *cbuf = malloc(ccap);
        if (!cbuf) { free(sbuf); ok = 0; break; }
        size_t cl = ccap;
        if (cpenc_compress_ex(sbuf, slen, cbuf, &cl, 2, CPENC_F_RANDOM_ACCESS) != 0) {
            free(cbuf); free(sbuf); ok = 0; break;
        }
        free(sbuf);
        new_seg[k]  = cbuf;
        new_clen[k] = (uint32_t)cl;
        total_payload += cl;
    }

    if (ok) {
        size_t out_tot = CPENC_HEADER_SIZE + total_payload;
        uint8_t *out = malloc(out_tot);
        if (!out) {
            ok = 0;
        } else {
            out[0] = 'C';
            out[1] = 'P';
            out[2] = CPENC_VERSION;
            out[3] = CPENC_STRIDE_SEG;
            ood_st32le(out + 4, (uint32_t)dom_len);
            ood_st32le(out + 8, (uint32_t)total_payload);
            uint8_t *op = out + CPENC_HEADER_SIZE;
            ood_st32le(op, n_seg); op += 4;
            uint8_t *nlp = op; op += (size_t)n_seg * 4;
            uint32_t acc_crc = 0;
            for (uint32_t k = 0; k < n_seg; k++) {
                const uint8_t *src_seg = dirty[k] ? new_seg[k] : old_sp[k];
                uint32_t cl = new_clen[k];
                ood_st32le(nlp + (size_t)k * 4, cl);
                memcpy(op, src_seg, cl);
                uint32_t sc = ood_ld32le(src_seg + 8);
                uint32_t scrc = ood_ld32le(src_seg + CPENC_HEADER_SIZE + sc - 4);
                acc_crc = (k == 0) ? scrc : cpenc_crc32_combine(acc_crc, scrc, seg_orig[k]);
                op += cl;
            }
            ood_st32le(op, acc_crc);
            *out_buf = out;
            *out_len = out_tot;
        }
    }

    for (uint32_t k = 0; k < n_seg; k++) free(new_seg[k]);
    free(old_clen); free(seg_orig); free(seg_off); free(old_sp);
    free(dirty); free(new_seg); free(new_clen);
    return ok ? 0 : -1;
}

static void *ood_worker_main(void *arg) {
    CfsOod *ood = (CfsOod *)arg;
    CFS *c = ood->c;

    for (;;) {
        pthread_mutex_lock(&ood->mu);
        while (!ood->q_head && !ood->stop)
            pthread_cond_wait(&ood->work_cv, &ood->mu);
        if (ood->stop && !ood->q_head) {
            pthread_mutex_unlock(&ood->mu);
            break;
        }
        OodDomain *d = ood->q_head;
        ood->q_head = d->q_next;
        if (!ood->q_head) ood->q_tail = NULL;
        d->q_next = NULL;

        /* Snapshot metadata is immutable while d->in_flight == 1 */
        uint64_t dom_id = d->id;
        OodPageMap snap = d->flushing;
        int already_err = ood->sticky_err;
        pthread_mutex_unlock(&ood->mu);

        int rc = 0;
        size_t dom_len = 0;
        size_t comp_len = 0;
        uint8_t *work_buf = NULL;
        uint8_t *comp_buf = NULL;

        if (!already_err) {
            uint64_t dom_off = dom_id * (uint64_t)OOD_CHUNK_SIZE;

            /* Determine domain logical length bounded by device capacity */
            pthread_mutex_lock(&ood->io_mu);
            uint64_t dev_sz = cfs_block_size(c);
            if (dom_off < dev_sz) {
                uint64_t rem = dev_sz - dom_off;
                dom_len = rem > OOD_CHUNK_SIZE ? OOD_CHUNK_SIZE : (size_t)rem;
            }
            if (dom_len > 0 && (c->flags & CFS_RAW)) {
                /* RAW fast path: patch only dirty 4KB pages in place (zero 8MB RMW!) */
                size_t raw_written = 0;
                for (size_t i = 0; i < snap.cap && rc == 0; i++) {
                    if (!snap.slots[i].data) continue;
                    size_t poff = (size_t)snap.slots[i].page_idx * OOD_PAGE_SIZE;
                    if (poff >= dom_len) continue;
                    size_t plen = snap.slots[i].valid_len;
                    if (poff + plen > dom_len) plen = dom_len - poff;
                    if (cfs_block_write_direct(c, snap.slots[i].data, plen,
                                               (off_t)(dom_off + poff)) != 0) {
                        rc = -1;
                    } else {
                        raw_written += plen;
                    }
                }
                pthread_mutex_unlock(&ood->io_mu);
                comp_len = raw_written;
            } else {
                uint8_t *old_comp = NULL;
                size_t old_clen = 0, old_orig = 0;
                size_t expected_pages = dom_len ? ((dom_len + OOD_PAGE_SIZE - 1) / OOD_PAGE_SIZE) : 0;
                int tried_inc = 0;
                if (dom_len > 0 && snap.count < expected_pages) {
                    if (cfs_block_read_comp_domain(c, dom_id, &old_comp, &old_clen, &old_orig) == 0 &&
                        old_orig == dom_len && old_comp && old_clen >= CPENC_HEADER_SIZE + 8 &&
                        old_comp[3] == CPENC_STRIDE_SEG) {
                        tried_inc = 1;
                    } else {
                        free(old_comp);
                        old_comp = NULL;
                    }
                }
                if (tried_inc) {
                    pthread_mutex_unlock(&ood->io_mu);
                    if (ood_try_patch_seg_domain(old_comp, old_clen, dom_len, &snap,
                                                 &comp_buf, &comp_len) == 0) {
                        free(old_comp);
                        pthread_mutex_lock(&ood->io_mu);
                        rc = cfs_block_commit_domain(c, dom_id, NULL, comp_buf, comp_len, dom_len);
                        pthread_mutex_unlock(&ood->io_mu);
                        comp_buf = NULL;
                        goto worker_done;
                    }
                    free(old_comp);
                    pthread_mutex_lock(&ood->io_mu);
                }
                if (dom_len > 0) {
                    work_buf = malloc(dom_len);
                    if (!work_buf) {
                        rc = -1;
                    } else if (snap.count < expected_pages) {
                        /* Partial domain overwrite fallback: read base block from disk */
                        ssize_t nr = cfs_block_read_direct(c, work_buf, dom_len, (off_t)dom_off);
                        if (nr < 0) rc = -1;
                        else if ((size_t)nr < dom_len)
                            memset(work_buf + nr, 0, dom_len - (size_t)nr);
                    }
                }
                pthread_mutex_unlock(&ood->io_mu);

                /* Overlay immutable snapshot pages onto work_buf (lock-free!) */
                if (rc == 0 && work_buf && dom_len > 0) {
                    for (size_t i = 0; i < snap.cap; i++) {
                        if (!snap.slots[i].data) continue;
                        size_t poff = (size_t)snap.slots[i].page_idx * OOD_PAGE_SIZE;
                        if (poff >= dom_len) continue;
                        size_t plen = snap.slots[i].valid_len;
                        if (poff + plen > dom_len) plen = dom_len - poff;
                        memcpy(work_buf + poff, snap.slots[i].data, plen);
                    }

                    /* Heavy cpenc v9 compression runs 100% lock-free in parallel! */
                    rc = cfs_block_pack_domain(c, work_buf, dom_len, &comp_buf, &comp_len);
                }

                /* Thin atomic commit point: append pre-compressed payload */
                if (rc == 0 && comp_buf && dom_len > 0) {
                    pthread_mutex_lock(&ood->io_mu);
                    rc = cfs_block_commit_domain(c, dom_id, work_buf, comp_buf, comp_len, dom_len);
                    pthread_mutex_unlock(&ood->io_mu);
                    /* cfs_block_commit_domain consumes comp_buf on success or frees it on failure */
                    comp_buf = NULL;
                } else {
                    free(comp_buf);
                }
                free(work_buf);
            }
        worker_done:;
        }

        pthread_mutex_lock(&ood->mu);
        if (rc != 0 && ood->sticky_err == 0) ood->sticky_err = rc;
        pmap_free(&d->flushing);
        d->in_flight = 0;
        ood->in_flight_cnt--;
        if (rc == 0 && dom_len > 0) {
            ood->stats.domains_committed++;
            ood->stats.bytes_compressed_in += dom_len;
            ood->stats.bytes_compressed_out += comp_len;
        }
        pthread_cond_broadcast(&ood->space_cv);
        if (ood->in_flight_cnt == 0) pthread_cond_broadcast(&ood->done_cv);
        pthread_mutex_unlock(&ood->mu);
    }
    return NULL;
}

/* ── Frontline Hot Domain read & write ──────────────────────────────────── */

ssize_t cfs_ood_read(CFS *c, void *buf, size_t size, off_t offset) {
    CfsOod *ood = c->ood;
    if (!ood || !buf || size == 0 || offset < 0) return -1;

    uint8_t *dst = (uint8_t *)buf;
    uint64_t r0 = (uint64_t)offset;
    uint64_t r1 = r0 + size;
    if (r1 < r0) return -1;

    /* Fast check: see if all requested pages are already in hot/flushing RAM */
    pthread_mutex_lock(&ood->mu);
    int all_in_ram = 1;
    int any_in_ram = 0;
    uint64_t cur = r0;
    while (cur < r1) {
        uint64_t dom_id = cur / OOD_CHUNK_SIZE;
        uint32_t dom_off = (uint32_t)(cur % OOD_CHUNK_SIZE);
        uint16_t pidx = (uint16_t)(dom_off / OOD_PAGE_SIZE);
        uint32_t poff = dom_off % OOD_PAGE_SIZE;
        size_t take = OOD_PAGE_SIZE - poff;
        if (cur + take > r1) take = (size_t)(r1 - cur);

        OodDomain *d = dom_find(ood, dom_id);
        OodPage *p = d ? pmap_find(&d->hot, pidx) : NULL;
        if (!p && d) p = pmap_find(&d->flushing, pidx);
        if (p && poff + take <= p->valid_len) {
            any_in_ram = 1;
        } else {
            all_in_ram = 0;
            if (p) any_in_ram = 1;
        }
        cur += take;
    }

    if (all_in_ram) {
        cur = r0;
        while (cur < r1) {
            uint64_t dom_id = cur / OOD_CHUNK_SIZE;
            uint32_t dom_off = (uint32_t)(cur % OOD_CHUNK_SIZE);
            uint16_t pidx = (uint16_t)(dom_off / OOD_PAGE_SIZE);
            uint32_t poff = dom_off % OOD_PAGE_SIZE;
            size_t take = OOD_PAGE_SIZE - poff;
            if (cur + take > r1) take = (size_t)(r1 - cur);

            OodDomain *d = dom_find(ood, dom_id);
            OodPage *p = pmap_find(&d->hot, pidx);
            if (!p) p = pmap_find(&d->flushing, pidx);
            memcpy(dst + (cur - r0), p->data + poff, take);
            cur += take;
        }
        ood->stats.hot_read_hits++;
        pthread_mutex_unlock(&ood->mu);
        return (ssize_t)size;
    }
    pthread_mutex_unlock(&ood->mu);

    /* Mixed or cold path: read base range from disk, then overlay causal layers */
    pthread_mutex_lock(&ood->io_mu);
    ssize_t nr = cfs_block_read_direct(c, buf, size, offset);
    pthread_mutex_unlock(&ood->io_mu);
    if (nr < 0) return -1;

    if (any_in_ram || 1) {
        /* Always re-check under mu in case a concurrent write/flush happened */
        pthread_mutex_lock(&ood->mu);
        int hit = 0;
        cur = r0;
        uint64_t end = r0 + (uint64_t)nr;
        while (cur < end) {
            uint64_t dom_id = cur / OOD_CHUNK_SIZE;
            uint32_t dom_off = (uint32_t)(cur % OOD_CHUNK_SIZE);
            uint16_t pidx = (uint16_t)(dom_off / OOD_PAGE_SIZE);
            uint32_t poff = dom_off % OOD_PAGE_SIZE;
            size_t take = OOD_PAGE_SIZE - poff;
            if (cur + take > end) take = (size_t)(end - cur);

            OodDomain *d = dom_find(ood, dom_id);
            if (d) {
                OodPage *pf = pmap_find(&d->flushing, pidx);
                if (pf && poff < pf->valid_len) {
                    size_t n = take;
                    if (poff + n > pf->valid_len) n = pf->valid_len - poff;
                    memcpy(dst + (cur - r0), pf->data + poff, n);
                    hit = 1;
                }
                OodPage *ph = pmap_find(&d->hot, pidx);
                if (ph && poff < ph->valid_len) {
                    size_t n = take;
                    if (poff + n > ph->valid_len) n = ph->valid_len - poff;
                    memcpy(dst + (cur - r0), ph->data + poff, n);
                    hit = 1;
                }
            }
            cur += take;
        }
        if (hit) ood->stats.hot_read_hits++;
        pthread_mutex_unlock(&ood->mu);
    }
    return nr;
}

int cfs_ood_write(CFS *c, const void *buf, size_t size, off_t offset) {
    CfsOod *ood = c->ood;
    if (!ood || !buf || size == 0 || offset < 0) return -1;
    if (!(c->flags & CFS_RDWR)) return -1;

    uint64_t w0 = (uint64_t)offset;
    uint64_t w1 = w0 + (uint64_t)size;
    if (w1 < w0) { errno = ENOSPC; return CFS_ENOSPC; }

    pthread_mutex_lock(&ood->io_mu);
    uint64_t dev_sz = cfs_block_size(c);
    pthread_mutex_unlock(&ood->io_mu);
    if (w1 > dev_sz) { errno = ENOSPC; return CFS_ENOSPC; }

    if (c->part_kind != -1 && w0 < CFS_PART_TABLE_BYTES) {
        c->part_kind = -1;
        c->part_n = 0;
    }

    const uint8_t *src = (const uint8_t *)buf;
    uint64_t cur = w0;

    pthread_mutex_lock(&ood->mu);
    if (ood->sticky_err != 0) {
        int err = ood->sticky_err;
        pthread_mutex_unlock(&ood->mu);
        return err;
    }

    /* RAW large-write direct passthrough: when writing >= 64KB in CFS_RAW mode
     * and none of the target domains have pending hot/flushing pages, bypass
     * 4KB page slicing completely for full native sequential throughput. */
    if ((c->flags & CFS_RAW) && size >= 65536) {
        uint64_t d0 = w0 / OOD_CHUNK_SIZE;
        uint64_t d1 = (w1 - 1) / OOD_CHUNK_SIZE;
        int clean = 1;
        for (uint64_t did = d0; did <= d1; did++) {
            OodDomain *d = dom_find(ood, did);
            if (d && (d->hot.count > 0 || d->in_flight)) { clean = 0; break; }
        }
        if (clean) {
            pthread_mutex_unlock(&ood->mu);
            pthread_mutex_lock(&ood->io_mu);
            int rc = cfs_block_write_direct(c, buf, size, offset);
            pthread_mutex_unlock(&ood->io_mu);
            if (rc == 0) {
                pthread_mutex_lock(&ood->mu);
                ood->stats.hot_writes++;
                pthread_mutex_unlock(&ood->mu);
            }
            return rc;
        }
    }

    while (cur < w1) {
        /* Backpressure / threshold-driven out-of-order harvest */
        while (ood->hot_bytes >= ood->hot_budget) {
            OodDomain *victim = dom_pick_victim_locked(ood);
            if (victim) {
                dom_dispatch_locked(ood, victim);
            } else if (ood->in_flight_cnt > 0) {
                pthread_cond_wait(&ood->space_cv, &ood->mu);
            } else {
                break;
            }
        }

        uint64_t dom_id = cur / OOD_CHUNK_SIZE;
        uint32_t dom_off = (uint32_t)(cur % OOD_CHUNK_SIZE);
        uint16_t pidx = (uint16_t)(dom_off / OOD_PAGE_SIZE);
        uint32_t poff = dom_off % OOD_PAGE_SIZE;

        uint64_t page_base = dom_id * (uint64_t)OOD_CHUNK_SIZE + (uint64_t)pidx * OOD_PAGE_SIZE;
        uint16_t page_len = (dev_sz - page_base < OOD_PAGE_SIZE)
                            ? (uint16_t)(dev_sz - page_base) : (uint16_t)OOD_PAGE_SIZE;
        size_t take = page_len - poff;
        if (cur + take > w1) take = (size_t)(w1 - cur);

        OodDomain *d = dom_get_or_create(ood, dom_id);
        if (!d) { pthread_mutex_unlock(&ood->mu); return -1; }

        OodPage *p = pmap_find(&d->hot, pidx);
        if (p) {
            memcpy(p->data + poff, src + (cur - w0), take);
            d->last_touch = ++ood->touch_seq;
            ood->stats.hot_coalesced++;
        } else {
            uint8_t *page_buf = malloc(OOD_PAGE_SIZE);
            if (!page_buf) { pthread_mutex_unlock(&ood->mu); return -1; }
            if (poff == 0 && take == page_len) {
                /* Full page overwrite: zero disk read! */
                memcpy(page_buf, src + (cur - w0), take);
                if (page_len < OOD_PAGE_SIZE)
                    memset(page_buf + page_len, 0, OOD_PAGE_SIZE - page_len);
            } else {
                /* Partial page write: seed from flushing snapshot or disk */
                OodPage *pf = pmap_find(&d->flushing, pidx);
                if (pf) {
                    memcpy(page_buf, pf->data, OOD_PAGE_SIZE);
                } else {
                    pthread_mutex_unlock(&ood->mu);
                    pthread_mutex_lock(&ood->io_mu);
                    ssize_t nr = cfs_block_read_direct(c, page_buf, page_len, (off_t)page_base);
                    pthread_mutex_unlock(&ood->io_mu);
                    if (nr < 0) { free(page_buf); return -1; }
                    if ((size_t)nr < OOD_PAGE_SIZE)
                        memset(page_buf + nr, 0, OOD_PAGE_SIZE - (size_t)nr);
                    pthread_mutex_lock(&ood->mu);
                    d = dom_get_or_create(ood, dom_id);
                    if (!d) { free(page_buf); pthread_mutex_unlock(&ood->mu); return -1; }
                    /* Re-check if another thread inserted while unlocked */
                    OodPage *p2 = pmap_find(&d->hot, pidx);
                    if (p2) {
                        free(page_buf);
                        memcpy(p2->data + poff, src + (cur - w0), take);
                        d->last_touch = ++ood->touch_seq;
                        ood->stats.hot_coalesced++;
                        cur += take;
                        continue;
                    }
                }
                memcpy(page_buf + poff, src + (cur - w0), take);
            }
            if (!pmap_insert(&d->hot, pidx, page_buf, page_len)) {
                free(page_buf);
                pthread_mutex_unlock(&ood->mu);
                return -1;
            }
            ood->hot_bytes += page_len;
            ood->stats.hot_bytes_current = ood->hot_bytes;
            d->last_touch = ++ood->touch_seq;
            if (!d->in_flight && d->hot.count >= OOD_PAGES_PER_DOM) {
                /* Full 8MB domain ready: dispatch immediately to pipeline with foreground */
                dom_dispatch_locked(ood, d);
            }
        }
        cur += take;
    }

    ood->stats.hot_writes++;
    pthread_mutex_unlock(&ood->mu);
    return 0;
}

/* ── Public lifecycle & flush API ───────────────────────────────────────── */

int cfs_ood_enable(CFS *c, int workers, size_t hot_budget_bytes) {
    if (!c || !(c->flags & CFS_RDWR)) return -1;
    if (c->ood) return 0; /* already enabled */

    if (workers <= 0) workers = OOD_DEFAULT_WORKERS;
    if (workers > OOD_MAX_WORKERS) workers = OOD_MAX_WORKERS;
    if (hot_budget_bytes == 0) hot_budget_bytes = OOD_DEFAULT_BUDGET;
    if (hot_budget_bytes < OOD_PAGE_SIZE * 4) hot_budget_bytes = OOD_PAGE_SIZE * 4;

    CfsOod *ood = calloc(1, sizeof(*ood));
    if (!ood) return -1;
    ood->c = c;
    ood->nbuckets = 256;
    ood->buckets = calloc(ood->nbuckets, sizeof(OodDomain *));
    ood->workers = calloc((size_t)workers, sizeof(pthread_t));
    if (!ood->buckets || !ood->workers) {
        free(ood->buckets);
        free(ood->workers);
        free(ood);
        return -1;
    }
    ood->hot_budget = hot_budget_bytes;
    ood->nworkers = workers;

    pthread_mutex_init(&ood->mu, NULL);
    pthread_mutex_init(&ood->io_mu, NULL);
    pthread_cond_init(&ood->work_cv, NULL);
    pthread_cond_init(&ood->done_cv, NULL);
    pthread_cond_init(&ood->space_cv, NULL);

    c->ood = ood;

    for (int i = 0; i < workers; i++) {
        if (pthread_create(&ood->workers[i], NULL, ood_worker_main, ood) != 0) {
            ood->nworkers = i;
            cfs_ood_destroy(c);
            return -1;
        }
    }
    return 0;
}

int cfs_ood_flush(CFS *c) {
    if (!c || !c->ood) return 0;
    CfsOod *ood = c->ood;

    pthread_mutex_lock(&ood->mu);
    for (;;) {
        int dispatched = 0;
        for (size_t b = 0; b < ood->nbuckets; b++) {
            for (OodDomain *d = ood->buckets[b]; d; d = d->hash_next) {
                if (!d->in_flight && d->hot.count > 0) {
                    dom_dispatch_locked(ood, d);
                    dispatched = 1;
                }
            }
        }
        if (!dispatched && ood->in_flight_cnt == 0) break;
        pthread_cond_wait(&ood->done_cv, &ood->mu);
    }
    int err = ood->sticky_err;
    ood->sticky_err = 0;
    pthread_mutex_unlock(&ood->mu);

    if (err != 0) return err;

    /* Single atomic metadata epoch flip (superblock slot + fsync) */
    pthread_mutex_lock(&ood->io_mu);
    int rc = 0;
    if (c->dirty || c->pend_n || c->dt_dirty) {
        rc = cfs_sync(c);
        if (rc == 0) {
            pthread_mutex_lock(&ood->mu);
            ood->stats.commit_epochs++;
            pthread_mutex_unlock(&ood->mu);
        }
    }
    pthread_mutex_unlock(&ood->io_mu);
    return rc;
}

void cfs_ood_destroy(CFS *c) {
    if (!c || !c->ood) return;
    CfsOod *ood = c->ood;

    /* Drain all dirty domains & commit final epoch before stopping workers */
    (void)cfs_ood_flush(c);

    pthread_mutex_lock(&ood->mu);
    ood->stop = 1;
    pthread_cond_broadcast(&ood->work_cv);
    pthread_mutex_unlock(&ood->mu);

    for (int i = 0; i < ood->nworkers; i++)
        pthread_join(ood->workers[i], NULL);

    for (size_t b = 0; b < ood->nbuckets; b++) {
        OodDomain *d = ood->buckets[b];
        while (d) {
            OodDomain *next = d->hash_next;
            pmap_free(&d->hot);
            pmap_free(&d->flushing);
            free(d);
            d = next;
        }
    }
    free(ood->buckets);
    free(ood->workers);

    pthread_mutex_destroy(&ood->mu);
    pthread_mutex_destroy(&ood->io_mu);
    pthread_cond_destroy(&ood->work_cv);
    pthread_cond_destroy(&ood->done_cv);
    pthread_cond_destroy(&ood->space_cv);

    c->ood = NULL;
    free(ood);
}

int cfs_ood_disable(CFS *c) {
    if (!c || !c->ood) return 0;
    int rc = cfs_ood_flush(c);
    cfs_ood_destroy(c);
    return rc;
}

int cfs_ood_stats(CFS *c, CfsOodStats *out) {
    if (!c || !c->ood || !out) return -1;
    CfsOod *ood = c->ood;
    pthread_mutex_lock(&ood->mu);
    *out = ood->stats;
    pthread_mutex_unlock(&ood->mu);
    return 0;
}
