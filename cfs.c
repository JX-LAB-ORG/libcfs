#define _GNU_SOURCE
#include "cfs_internal.h"
#include "cfs_ood.h"
#include "../libcpool/cpenc.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>

/* Inode mtime for a handle: the fixed date in reproducible-build mode
 * (cfs_create_at) or the wall clock for an ordinary container. */
static uint64_t inode_mtime(const CFS *c) {
    return c->has_fixed_mtime ? c->fixed_mtime : (uint64_t)time(NULL);
}

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0]|((uint16_t)p[1]<<8); }
static inline uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }
static inline uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p)|((uint64_t)rd32(p+4)<<32); }
static void wr16(uint8_t *p, uint16_t v) { p[0]=v&0xFF;p[1]=v>>8; }
static void wr32(uint8_t *p, uint32_t v) { p[0]=v&0xFF;p[1]=(v>>8)&0xFF;p[2]=(v>>16)&0xFF;p[3]=v>>24; }
static void wr64(uint8_t *p, uint64_t v) { wr32(p,(uint32_t)(v&0xFFFFFFFFULL)); wr32(p+4,(uint32_t)(v>>32)); }
/* Names are stored without trailing slashes: "d/" and "d" name the same
 * entry, as they do on a real filesystem.  Without this, mkdir("d/") stored
 * an entry literally called "d/", ls("d/") produced a bogus empty child and
 * unlink("d/") failed to see "d/x" as its child, so a non-empty directory
 * could be removed and its contents orphaned.  Root ("/") keeps its slash. */
static const char *norm_path(const char *p, char *buf, size_t n) {
    size_t l = strlen(p);
    while (l > 1 && p[l - 1] == '/') l--;
    if (l == strlen(p)) return p;
    if (l >= n) return p;              /* leave the original for its own checks */
    memcpy(buf, p, l);
    buf[l] = 0;
    return buf;
}

static InodeEntry *lu_path(CFS *c, const char *path) {
    char nb[1024];
    const char *p = norm_path(path, nb, sizeof nb);
    for (uint32_t i = 0; i < c->inode_count; i++)
        if (c->inodes[i].path && !strcmp(c->inodes[i].path, p))
            return &c->inodes[i];
    return NULL;
}
#define lu(c, path) lu_path((c), (path))

/* ── Opt-in block I/O trace (CFS_BLOCK_TRACE) ─────────────────────
 * A guest that cannot mount root is a question about the reads it issued:
 * which offsets it touched, what they returned, and whether the bytes came
 * from a verbatim slice or a whole-block decode.  Off by default; when off
 * every traced call pays one cached load and branch.  When on, each public
 * block call appends one line to CFS_BLOCK_TRACE.
 *
 *   CFS_BLOCK_TRACE=<path>     append trace lines to <path>
 *   CFS_BLOCK_TRACE_MAX=<n>    cap the entries (default 10000); the line
 *                              after the cap is "op=truncated" and closes
 *                              the file
 *
 * Line grammar (one write(2) per line, CLOCK_MONOTONIC):
 *   CFSBLK ts=SEC.NSEC op=read off=OFF len=LEN ret=RET errno=E path=P
 *          slice=S decode=D zero=Z dedup=U
 *   CFSBLK ts=SEC.NSEC op=write off=OFF len=LEN ret=RET errno=E
 *   CFSBLK ts=SEC.NSEC op=truncated entries=N max=N
 *
 * path is the mechanism that served the read: slice (verbatim bytes,
 * checked against the slice table where the block has one), decode (whole
 * block CPEnc decode), zeros (sparse bytes never written), dedup (reference
 * table), mixed (more than one of those in the call) or none (the call
 * failed before serving a byte).  slice/decode/zero/dedup are the byte
 * counts the mechanism returned.  errno is the value at return and is only
 * meaningful when ret<0 (some failing paths do not set it).
 *
 * Diagnostic only: an unset/invalid environment, an unopenable file or a
 * failed write are all swallowed, and errno is restored, so a traced run
 * and an untraced one return exactly the same results. */
#define CFS_TR_DEFAULT_MAX 10000UL
static int       g_tr_state;            /* 0 = unread, 1 = off, 2 = on */
static int       g_tr_fd = -1;
static unsigned long g_tr_count, g_tr_max;
/* Bytes the current traced cfs_block_read got from each mechanism.  Only
 * cfs_read() calls on g_tr_handle touch these, so an unrelated file read in
 * the same process cannot pollute the line. */
static uint64_t  g_tr_slice, g_tr_decode, g_tr_zero, g_tr_dedup;
static CFS      *g_tr_handle;

static void cfs_tr_init(void) {
    const char *path = getenv("CFS_BLOCK_TRACE");
    g_tr_state = 1;                      /* off unless proven otherwise */
    if (!path || !*path) return;
    g_tr_max = CFS_TR_DEFAULT_MAX;
    const char *mx = getenv("CFS_BLOCK_TRACE_MAX");
    if (mx && *mx) {
        char *end = NULL;
        unsigned long v = strtoul(mx, &end, 10);
        if (end && *end == '\0' && v > 0) g_tr_max = v;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (fd < 0) return;                  /* unopenable: stay silent */
    g_tr_fd = fd;
    g_tr_count = 0;
    g_tr_state = 2;
}

/* Append one prepared line, or the truncation notice.  Never lets a trace
 * failure reach the caller: errno is saved on entry and restored on exit. */
static void cfs_tr_put(const char *line, int n) {
    int saved = errno;
    if (g_tr_state == 0) cfs_tr_init();
    if (g_tr_state != 2) { errno = saved; return; }
    if (g_tr_count >= g_tr_max) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        char t[128];
        int tn = snprintf(t, sizeof t,
                          "CFSBLK ts=%lld.%09ld op=truncated entries=%lu max=%lu\n",
                          (long long)ts.tv_sec, ts.tv_nsec, g_tr_count, g_tr_max);
        if (tn >= (int)sizeof t) tn = (int)sizeof t - 1;
        if (tn > 0) { ssize_t w = write(g_tr_fd, t, (size_t)tn); (void)w; }
        close(g_tr_fd);
        g_tr_fd = -1;
        g_tr_state = 1;                  /* stop paying for the trace */
        errno = saved;
        return;
    }
    if (n > 0) { ssize_t w = write(g_tr_fd, line, (size_t)n); (void)w; }
    g_tr_count++;
    errno = saved;
}

static void cfs_tr_emit_read(off_t off, size_t len, long long ret,
                             const char *path) {
    int saved = errno;
    int err = ret < 0 ? saved : 0;
    struct timespec ts;
    char line[320];
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int n = snprintf(line, sizeof line,
        "CFSBLK ts=%lld.%09ld op=read off=%lld len=%zu ret=%lld errno=%d "
        "path=%s slice=%llu decode=%llu zero=%llu dedup=%llu\n",
        (long long)ts.tv_sec, ts.tv_nsec, (long long)off, len, ret, err, path,
        (unsigned long long)g_tr_slice, (unsigned long long)g_tr_decode,
        (unsigned long long)g_tr_zero, (unsigned long long)g_tr_dedup);
    if (n >= (int)sizeof line) n = (int)sizeof line - 1;
    cfs_tr_put(line, n);
    errno = saved;
}

static void cfs_tr_emit_write(off_t off, size_t len, long long ret) {
    int saved = errno;
    int err = ret < 0 ? saved : 0;
    struct timespec ts;
    char line[200];
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int n = snprintf(line, sizeof line,
        "CFSBLK ts=%lld.%09ld op=write off=%lld len=%zu ret=%lld errno=%d\n",
        (long long)ts.tv_sec, ts.tv_nsec, (long long)off, len, ret, err);
    if (n >= (int)sizeof line) n = (int)sizeof line - 1;
    cfs_tr_put(line, n);
    errno = saved;
}

/* Which mechanism served a read, from the byte counts the traced cfs_read
 * accumulated.  dedup wins: its reconstruction reads @store through
 * cfs_read as well, so the slice/decode counts also advance. */
static const char *cfs_tr_path(long long ret) {
    if (ret < 0) return "none";
    if (g_tr_dedup) return "dedup";
    int kinds = (g_tr_slice != 0) + (g_tr_decode != 0) + (g_tr_zero != 0);
    if (kinds == 0) return "empty";
    if (kinds > 1) return "mixed";
    return g_tr_slice ? "slice" : g_tr_decode ? "decode" : "zeros";
}

/* Count bytes only while cfs_read() is serving the block handle a traced
 * cfs_block_read is inside of.  Callers resolve `tr` once per call, so the
 * disabled path pays one cached check, not one per block. */
#define CFS_TR_ADD(field, n) do { if (tr) (field) += (uint64_t)(n); } while (0)

/* dynamic block table helpers */
static void inode_clear_blocks(InodeEntry *e) {
    free(e->raw.blocks);
    e->raw.blocks = NULL;
    e->raw.block_count = 0;
}
static int inode_grow_blocks(InodeEntry *e, uint32_t n) {
    CfsBlock *nb = realloc(e->raw.blocks, (size_t)(n ? n : 1) * sizeof(CfsBlock));
    if (!nb) return -1;
    if (n > e->raw.block_count)
        memset(nb + e->raw.block_count, 0, (size_t)(n - e->raw.block_count) * sizeof(CfsBlock));
    e->raw.blocks = nb;
    e->raw.block_count = n;
    return 0;
}

/* Block payload builder — defined with the block layer, used by truncate. */
static int block_hole_pack(CFS *c, const uint8_t *seg, size_t len,
                           uint8_t **out, size_t *outcl, unsigned flags);

/* Encoder policy for an entry's blocks.  @block is a device: a guest reads it
 * in 4 KiB pieces, so its blocks must stay decodable piecewise.  Measured on
 * a 32 MB ELF, the default policy lets a whole-block match candidate replace
 * the segmented layout on half the blocks, and those blocks then cost a
 * whole-block decode (~56 ms) per 4 KiB read; with CPENC_F_RANDOM_ACCESS all
 * blocks stay segmented (6.5 ms per read) for 8% less ratio.  Ordinary files
 * keep the default. */
static unsigned cfs_block_policy(const char *path) {
    return (path && !strcmp(path, "@block")) ? CPENC_F_RANDOM_ACCESS : 0;
}

/* Merge layer — defined at the end of this file. */
static ssize_t dedup_read(CFS *c, InodeEntry *e, void *buf, size_t size, off_t offset);
static int dt_load(CFS *c, InodeEntry *e);
static void dedup_cache_drop(CFS *c);
static int dedup_fi_add(CFS *c, const uint8_t *p, size_t n, uint64_t off);
static int dedup_pend_ready(CFS *c);
static int dedup_pend_flush(CFS *c);
static int dedup_table_flush(CFS *c);
static int dedup_emit(CFS *c, const uint8_t *p, size_t n, uint64_t *out_off);
static int dedup_index_ready(CFS *c);
static int cfs_write_dedup(CFS *c, const char *path, const void *buf, size_t size);
static int cfs_lock(CFS *c);

/* ── Container-file writes: two kinds, one of them quota-guarded ──
 * Data blocks grow the file and answer to the physical quota.  Metadata (the
 * inode table and the superblock) must always land: refusing those would not
 * leave a full container, it would leave a corrupt one, and the data blocks
 * they describe are already on disk by then.  Every write to the container
 * file goes through one of these two, so there is a single place to audit. */
static int cfs_phys_room(CFS *c, off_t off, size_t n) {
    if (!c->phys_limit) return 0;                     /* unlimited */
    off_t end = lseek(c->fd, 0, SEEK_END);
    uint64_t proj = (uint64_t)off + (uint64_t)n;
    /* An in-place rewrite of an existing block may not extend the file, so
     * the projection is the file's own end when that is further out. */
    if (end > 0 && (uint64_t)end > proj) proj = (uint64_t)end;
    /* The inode table and the slot region are written past the data and are
     * never refused, so keep room for them — otherwise a container sitting
     * exactly at its quota would still grow by the table on the next sync. */
    proj += (uint64_t)c->sb.inode_size + CFS_SB_REGION;
    if (proj > c->phys_limit) { errno = ENOSPC; return CFS_ENOSPC; }
    return 0;
}

static ssize_t cfs_pw(CFS *c, const void *b, size_t n, off_t off) {
    int rc = cfs_phys_room(c, off, n);
    if (rc) { errno = ENOSPC; return -1; }
    ssize_t w = pwrite(c->fd, b, n, off);
    /* A full filesystem can accept a prefix of the write and report only the
     * bytes that landed (tmpfs does this when the page allocation that would
     * extend the file fails).  Treat a short write as "no room": every caller
     * expects all-or-nothing, and a short one leaves errno untouched. */
    if (w >= 0 && (size_t)w != n) { errno = ENOSPC; return -1; }
    return w;
}

static ssize_t cfs_pw_meta(CFS *c, const void *b, size_t n, off_t off) {
    ssize_t w = pwrite(c->fd, b, n, off);
    if (w >= 0 && (size_t)w != n) { errno = ENOSPC; return -1; }
    return w;
}

/* ── Fault injection for the crash-consistency test ─────────────
 * test/cfs_crash_test.c runs a child with CFS_CRASH_STAGE set to one of the
 * names below and expects it to die by SIGKILL at exactly that point.  The
 * windows are too narrow to hit by racing, so the code kills itself.  With
 * the variable unset this is a no-op, and it cannot fire in a normal run. */
static void cfs_crash_stage(const char *stage) {
    const char *s = getenv("CFS_CRASH_STAGE");
    if (s && *s && !strcmp(s, stage)) {
        fflush(NULL);
        raise(SIGKILL);
    }
}

/* ── Superblock slots ───────────────────────────────────────────
 * The current superblock lives in one of two 512-byte sectors.  A commit
 * writes the data, then the table, then the slot that is NOT live, and only
 * then updates the in-memory view: at any instant the newest valid slot
 * points at a complete table.  sb_commit() writes a v3 record with a
 * sequence number and a CRC over its own fields, so a torn sector write
 * fails validation and the reader falls back to the other slot. */
static int sb_commit(CFS *c, int slot, uint32_t seq,
                     uint64_t table_off, uint32_t table_size) {
    CfsSuperBlock sb = c->sb;
    sb.version      = CFS_VERSION;
    sb.inode_offset = table_off;
    sb.inode_size   = table_size;
    sb.file_count   = c->inode_count;
    uint8_t rec[CFS_SB_REC_SIZE];
    cfs_sb_encode(rec, &sb, seq);
    if (cfs_pw_meta(c, rec, sizeof rec,
                    (off_t)slot * CFS_SB_SLOT_SIZE) != (ssize_t)sizeof rec)
        return -1;
    c->slot_valid[slot] = 1;
    c->slot_off[slot]  = table_off;
    c->slot_size[slot] = table_size;
    c->sb        = sb;
    c->sb_slot   = slot;
    c->sb_seq    = seq;
    c->legacy    = 0;
    return 0;
}

/* Point a still-v2 primary slot at a table that is already on disk.  Used
 * once, while upgrading a legacy container: the 40 legacy fields at offset 0
 * do not reach the seq/CRC bytes at 36..43, so a crash leaves either the old
 * or the new legacy record, and both point at a complete table. */
static int sb_write_legacy(CFS *c, uint64_t table_off, uint32_t table_size) {
    CfsSuperBlock sb = c->sb;
    sb.version      = CFS_VERSION_LEGACY;
    sb.inode_offset = table_off;
    sb.inode_size   = table_size;
    sb.file_count   = c->inode_count;
    uint8_t rec[CFS_SB_SIZE];
    memset(rec, 0, sizeof rec);
    memcpy(rec, sb.magic, 8);
    cfs_wr16(rec + 8,  sb.version);
    cfs_wr64(rec + 10, sb.inode_offset);
    cfs_wr32(rec + 18, sb.inode_size);
    cfs_wr32(rec + 22, sb.file_count);
    cfs_wr64(rec + 26, sb.created_at);
    cfs_wr16(rec + 34, sb.flags);
    return cfs_pw_meta(c, rec, sizeof rec, 0) == (ssize_t)sizeof rec ? 0 : -1;
}

/* Do any live data blocks intersect [start, end)? */
static int blocks_overlap(CFS *c, uint64_t start, uint64_t end) {
    for (uint32_t i = 0; i < c->inode_count; i++)
        for (uint32_t b = 0; b < c->inodes[i].raw.block_count; b++) {
            const CfsBlock *bl = &c->inodes[i].raw.blocks[b];
            uint64_t span = cfs_block_span(c->inodes[i].raw.mode, bl);
            if (span && bl->offset < end && start < bl->offset + span)
                return 1;
        }
    return 0;
}

/* A v2 container's first block can start at offset 40 and its table can sit
 * anywhere the old append cursor left it, so both may overlap the 1024-byte
 * slot region.  Copy every live block that does past CFS_SB_REGION and
 * repoint its inode entry.  The old bytes stay where they are, so the v2
 * record still describes a complete (pre-upgrade) container until the new
 * table is committed; the old table itself is superseded by that commit. */
static int upgrade_relocate(CFS *c) {
    if (c->append_off < CFS_SB_REGION) c->append_off = CFS_SB_REGION;
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        for (uint32_t b = 0; b < e->raw.block_count; b++) {
            CfsBlock *bl = &e->raw.blocks[b];
            if (bl->comp_size == 0 || bl->offset >= CFS_SB_REGION) continue;
            uint8_t *buf = malloc(bl->comp_size);
            if (!buf) return -1;
            if (pread(c->fd, buf, bl->comp_size, (off_t)bl->offset) !=
                    (ssize_t)bl->comp_size ||
                cfs_pw_meta(c, buf, bl->comp_size, (off_t)c->append_off) !=
                    (ssize_t)bl->comp_size) {
                free(buf);
                return -1;
            }
            free(buf);
            bl->offset = c->append_off;
            c->append_off += bl->comp_size;
        }
    }
    return 0;
}

/* ── Write superblock + inode table to disk ──────────────────────
 * Order: data (already appended by the caller) -> new inode table -> the
 * slot that is not live -> fsync.  The live table is never touched: it is
 * the region the newest valid slot points at.  The new table may reuse the
 * *other* slot's region, because that slot's record is about to be
 * overwritten and a crash before then leaves the newer, untouched slot
 * pointing at the intact live table.  When it does not fit there it lands
 * after the data, which is what makes a long series of metadata-only syncs
 * stop growing the file (the old code moved the table to the previous
 * table's end on every sync). */
int cfs_sync(CFS *c) {
    volatile uint64_t canary_a = 0xCAFEBABECAFEBABEULL;
    volatile uint64_t canary_b = 0xDEADBEEFDEADBEEFULL;
    if (!c || !(c->flags & CFS_RDWR)) return -1;
    c->last_commit_landed = 0;

    /* Merge layer: buffered store bytes and edited reference tables have to
     * reach disk before the inode table that points at them. */
    if (dedup_pend_flush(c) != 0) return -1;
    if (dedup_table_flush(c) != 0) return -1;

    /* Crash window (b): every data block is on disk, no new table yet.  A
     * reboot must land on the previous superblock and lose only this write. */
    cfs_crash_stage("after-data");

    /* v2 upgrade: get every live block out of the slot region before
     * anything is written there.  Before serialising, because it rewrites
     * block offsets. */
    if (c->legacy && upgrade_relocate(c) != 0) return -1;

    /* Serialise inode table */
    size_t ts = 0;
    for (uint32_t i = 0; i < c->inode_count; i++)
        ts += CFS_INODE_FIXED_SIZE + (size_t)c->inodes[i].raw.block_count * 16
            + c->inodes[i].raw.path_len;
    uint8_t *tab = calloc(1, ts ? ts : 1);
    if (!tab) return -1;
    uint8_t *op = tab;
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        wr64(op, e->raw.orig_size); op += 8;
        wr64(op, e->raw.mtime);     op += 8;
        wr16(op, e->raw.mode);      op += 2;
        wr16(op, e->raw.path_len);  op += 2;
        wr32(op, e->raw.block_count); op += 4;
        for (uint32_t b = 0; b < e->raw.block_count; b++) {
            wr64(op, e->raw.blocks[b].offset);     op += 8;
            wr32(op, e->raw.blocks[b].comp_size);  op += 4;
            wr32(op, e->raw.blocks[b].orig_size);  op += 4;
        }
        memcpy(op, e->path, e->raw.path_len);
        op += e->raw.path_len;
    }
    uint32_t tsz = (uint32_t)(op - tab);

    /* Find physical end of last data block */
    uint64_t data_end = CFS_SB_SIZE;
    int have_flash = 0;
    c->st.total_compressed_size = 0;
    c->st.total_orig_size = 0;
    c->st.file_count = 0;
    for (uint32_t i = 0; i < c->inode_count; i++) {
        /* Reserved entries (@block, @store) are internal — see cfs_open. */
        int user = !(c->inodes[i].path && c->inodes[i].path[0] == '@');
        /* @store is the bytes a DEDUP file's reference table points at, so it
         * counts toward the compressed side even though it is not a user
         * file; without it a packed duplicate tree reports only its tables
         * as its size.  @block is a device image, not user content, and stays
         * out. */
        int store = c->inodes[i].path && !strcmp(c->inodes[i].path, CFS_STORE_PATH);
        if (c->inodes[i].raw.mode == CFS_MODE_FLASH) have_flash = 1;
        if (user) {
            c->st.total_orig_size += c->inodes[i].raw.orig_size;
            c->st.file_count++;
        }
        for (uint32_t b = 0; b < c->inodes[i].raw.block_count; b++) {
            /* A flash extent occupies orig_size bytes of the file, not
             * comp_size (which is 0, the raw marker).  Using comp_size here
             * would let the next table land inside the medium as soon as the
             * slot-reuse branch below picks a pre-medium region. */
            uint64_t be = c->inodes[i].raw.blocks[b].offset +
                          cfs_block_span(c->inodes[i].raw.mode,
                                        &c->inodes[i].raw.blocks[b]);
            if (be > data_end) data_end = be;
            if (user || store) c->st.total_compressed_size += c->inodes[i].raw.blocks[b].comp_size;
        }
    }
    /* A single sticky bit tells newer tools (and a human reading the
     * superblock) that this container holds a flash medium.  Old readers
     * ignore unknown flag bits, and the mode-4 entry is what actually makes
     * them fail closed. */
    if (have_flash) c->sb.flags |= CFS_SB_FLAG_FLASH;
    c->st.compress_ratio = c->st.total_compressed_size > 0
        ? (float)c->st.total_orig_size / (float)c->st.total_compressed_size : 1.0f;
    c->sb.file_count = c->inode_count;

    /* Regions that must survive this commit */
    int live = c->sb_slot;
    uint64_t live_off = c->slot_off[live];
    uint64_t live_end = live_off + c->slot_size[live];
    int target = live ^ 1;
    int was_legacy = c->legacy;

    uint64_t io = c->append_off;
    if (data_end > io) io = data_end;
    if (live_end > io) io = live_end;

    /* Reuse the older slot's table region when the new table fits there and
     * nothing live is in the way.  That region is only referenced by the
     * record this commit overwrites; before that write, the newest valid
     * record (the live slot) is the one a reader uses, and it is untouched. */
    if (c->slot_valid[target] && c->slot_size[target] > 0 &&
        c->slot_off[target] >= CFS_SB_REGION && tsz <= c->slot_size[target]) {
        uint64_t oo = c->slot_off[target];
        uint64_t oend = oo + c->slot_size[target];
        if (!(oo < live_end && live_off < oend) &&
            !blocks_overlap(c, oo, oo + tsz))
            io = oo;
    }
    if (io < CFS_SB_REGION) io = CFS_SB_REGION;

    if (cfs_pw_meta(c, tab, tsz, (off_t)io) != (ssize_t)tsz) {
        free(tab);
        return -1;
    }
    free(tab);

    /* Crash window (c): the new table is complete, no slot points at it. */
    cfs_crash_stage("before-slot");

    /* Upgrading a v2 container: if the live table intersects the backup
     * slot's 44 bytes, the backup write itself could damage the only record
     * that still describes a valid container.  Point the primary at the new
     * table in v2 form first (40 bytes, no seq/CRC), so a crash during the
     * backup write still finds a v2 record describing a complete table. */
    int shield = 0;
    if (was_legacy) {
        uint64_t s = CFS_SB_SLOT_SIZE, se = s + CFS_SB_REC_SIZE;
        shield = (live_off < se && s < live_end);
    }
    uint32_t seq = c->sb_seq + 1;
    if (shield && sb_write_legacy(c, io, tsz) != 0) return -1;
    if (sb_commit(c, target, seq, io, tsz) != 0) return -1;
    /* The target slot now points at a complete table: the container describes
     * the new state from here on, even if the legacy re-seal or the fsync
     * below fails.  Callers that would roll back in memory check this. */
    c->last_commit_landed = 1;
    if (was_legacy) {
        /* Seal the primary as a v3 record too.  Its 44 bytes may reach into
         * [40,44), which upgrade_relocate() has already emptied. */
        if (sb_commit(c, live, seq + 1, io, tsz) != 0) return -1;
    }
    if (fsync(c->fd) != 0) return -1;

    if (io + tsz > c->append_off) c->append_off = io + tsz;
    if (c->append_off < CFS_SB_REGION) c->append_off = CFS_SB_REGION;
    c->dirty = 0;                     /* in-memory table is now on disk */
    if (canary_a != 0xCAFEBABECAFEBABEULL || canary_b != 0xDEADBEEFDEADBEEFULL)
        write(2, "CANARY CORRUPT in cfs_sync\n", 27);
    return 0;
}

/* ── Create new container ────────────────────────────────── */
static CFS *create_common(const char *path, uint64_t created_at, int fixed) {
    CFS *c = calloc(1, sizeof(*c)); if(!c)return NULL;
    c->flash_ref = calloc(1, sizeof *c->flash_ref);
    if (!c->flash_ref) { free(c); return NULL; }
    c->fd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0644);
    if(c->fd < 0) { free(c->flash_ref); free(c); return NULL; }
    c->cpath = strdup(path);
    if (!c->cpath) { close(c->fd); free(c->flash_ref); free(c); return NULL; }
    c->flags = CFS_RDWR;
    /* O_TRUNC has already cut the file down, so this is the last chance to
     * notice that someone else was using it — without the lock, "create"
     * silently destroys a container another handle is writing. */
    if (cfs_lock(c) != 0) { errno = EBUSY; close(c->fd); free(c->flash_ref); free(c); return NULL; }
    c->part_kind = -1;   /* partition cache starts unparsed */
    memcpy(c->sb.magic, CFS_MAGIC, 8);
    c->sb.version = CFS_VERSION;
    c->sb.created_at = created_at;
    c->fixed_mtime = created_at;
    c->has_fixed_mtime = fixed;
    c->sb.inode_offset = CFS_SB_REGION;
    c->sb.inode_size = 0;
    /* Both slots start invalid; the first commit writes slot 0 (sb_slot 1 is
     * merely "the other one").  Data and tables live past the slot region. */
    c->sb_slot = 1;
    c->sb_seq = 0;
    c->append_off = CFS_SB_REGION;
    /* Write initial superblock */
    if (cfs_sync(c) != 0) { close(c->fd); free(c->flash_ref); free(c); return NULL; }
    return c;
}

CFS *cfs_create(const char *path) {
    return create_common(path, (uint64_t)time(NULL), 0);
}

CFS *cfs_create_at(const char *path, uint64_t created_at) {
    return create_common(path, created_at, 1);
}

int cfs_set_raw(CFS *c) {
    if (!c || !(c->flags & CFS_RDWR)) return -1;
    c->flags |= CFS_RAW;
    c->sb.flags |= CFS_SB_FLAG_RAW;
    return cfs_sync(c);
}

/* ── Add file (builder API) ───────────────────────────────── */
/* Build a RAW block payload: 12-byte header, lag byte, data, and the v8
 * CRC32 trailer.  Blocks built by hand have to match what the encoder emits,
 * or a container we write is one its own decoder and `verify --deep` refuse:
 * with CPENC_VERSION 8 the trailer is part of compressed_size (everything
 * after the header), and the CRC is over the original bytes — which for RAW
 * is the payload itself. */
/* Slice checksums for verbatim blocks.
 *
 * A 4 KiB read of a raw block costs one 4 KiB pread, but the block's only
 * checksum covers the whole block — checking it would mean reading the block
 * back, which is exactly the cost slice access exists to avoid.  So a raw
 * block also carries one CRC32 per SLICE_PIECE bytes of payload, in a table
 * after the whole-block trailer:
 *
 *   [12-byte CPEnc header][lag][data][4-byte whole-block CRC][u32 count]
 *   [count x 4-byte slice CRC]                      <- the slice table
 *
 * The table is outside the CPEnc stream: compressed_size still counts only
 * everything up to and including the whole-block CRC, so an ordinary decoder
 * ignores it and older containers (no table) stay readable — their slices
 * fall back to a full-block decode, which verifies.
 *
 * Layout rule: a block IS slice-checked iff comp_size == 12 + 1 + orig + 8 +
 * 4*npieces.  That single equality (plus the header agreeing with the block
 * table) is what SELECT_RAW_PROBE / the writers below key on, so a block
 * written today and a block written before the table are told apart by the
 * bytes, never by a version bump. */
#define SLICE_PIECE CFS_SLICE_PIECE
#define SLICE_HDR   (CPENC_HEADER_SIZE + 1)      /* header + lag byte */
#define SLICE_TAIL  CFS_SLICE_CRC                /* whole-block v8 CRC */

static uint32_t slice_n(uint32_t orig) {
    return (orig + SLICE_PIECE - 1) / SLICE_PIECE;
}
/* Stored size of a raw block carrying the slice table. */
static size_t raw_block_size(uint32_t orig) {
    return (size_t)SLICE_HDR + orig + SLICE_TAIL + 4 + (size_t)slice_n(orig) * 4;
}

/* Fill a slice table from in-memory payload bytes. */
static void slice_fill(const uint8_t *data, uint32_t orig, uint8_t *tab) {
    uint32_t n = slice_n(orig);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t off = i * SLICE_PIECE;
        uint32_t len = orig - off < SLICE_PIECE ? orig - off : SLICE_PIECE;
        uint32_t c = cpenc_crc32(data + off, len);
        memcpy(tab + (size_t)i * 4, &c, 4);
    }
}

static uint8_t *raw_block_build(const void *data, size_t len, size_t *out_len) {
    uint32_t orig = (uint32_t)len;
    uint32_t n = slice_n(orig);
    size_t cl = raw_block_size(orig);
    uint8_t *b = malloc(cl);
    if (!b) return NULL;
    CPEncHeader *h = (CPEncHeader *)b;
    memset(h, 0, CPENC_HEADER_SIZE);
    h->magic = CPENC_MAGIC; h->version = CPENC_VERSION;
    h->stride = CPENC_STRIDE_RAW;
    h->original_size = orig;
    /* Only the CPEnc stream, not the slice table (see the layout rule). */
    h->compressed_size = (uint32_t)(1 + orig + SLICE_TAIL);
    b[CPENC_HEADER_SIZE] = CPENC_LAG_NONE;
    if (len) memcpy(b + SLICE_HDR, data, len);
    {
        const uint8_t *p = (const uint8_t *)data;
        uint32_t crc = cpenc_crc32(p, len);
        uint8_t *t = b + SLICE_HDR + orig;
        memcpy(t, &crc, 4);
        uint8_t *cnt = t + SLICE_TAIL;
        memcpy(cnt, &n, 4);
        slice_fill(p, orig, cnt + 4);
    }
    *out_len = cl;
    return b;
}

/* ── Verbatim ("raw") blocks: slice-level access ──────────────────
 * Layout and the slice table are described above raw_block_build().  This
 * asks the block's own header — not the handle's CFS_RAW flag, which says
 * what *new* writes will do — whether that layout applies.
 *
 * Returns 0 when slice access is valid, 1 otherwise (decode the block the
 * ordinary way), and reports through `table` whether the slice table is
 * present (1) or the block predates it (0).  A header that cannot be read,
 * or that disagrees with the block table, is "not raw": the decode path
 * judges the block. */
static int block_raw_probe(CFS *c, const CfsBlock *b, int *table) {
    if (table) *table = 0;
    if (b->comp_size < SLICE_HDR) return 1;
    uint8_t hdr[SLICE_HDR];
    if (pread(c->fd, hdr, sizeof hdr, (off_t)b->offset) != (ssize_t)sizeof hdr)
        return 1;
    CPEncHeader h;
    memcpy(&h, hdr, CPENC_HEADER_SIZE);
    if (h.magic != CPENC_MAGIC || h.version < 3) return 1;
    if (h.stride != CPENC_STRIDE_RAW) return 1;
    if (h.original_size != b->orig_size) return 1;
    if (hdr[CPENC_HEADER_SIZE] != CPENC_LAG_NONE) return 1;
    size_t stream = (size_t)SLICE_HDR + b->orig_size + SLICE_TAIL;
    if (h.version >= 8 && b->comp_size == stream) { /* pre-table raw block */
        if (table) *table = 0;
        return 0;
    }
    if (b->comp_size == raw_block_size(b->orig_size)) {
        if (table) *table = 1;
        return 0;
    }
    return 1;
}

/* ── Slice access for verbatim blocks ─────────────────────────────
 * A read of [off, off+len) inside a raw block is served by reading only the
 * 4 KiB pieces it touches (plus the partial pieces at each end) and checking
 * each of those pieces against its own table entry.  No whole-block read, no
 * decode, no whole-block CRC. */
#define SLICE_ALIGN_UP(x)   (((x) + SLICE_PIECE - 1) / SLICE_PIECE * SLICE_PIECE)

/* Read and verify the piece span covering [off, off+len) into a fresh
 * buffer.  Returns the buffer (caller frees) or NULL on I/O error or a
 * checksum mismatch (errno = EIO).  *span_off receives the payload offset
 * the buffer starts at. */
static int slice_read_into(CFS *c, const CfsBlock *b, uint64_t off,
                           size_t len, uint8_t *dst) {
    uint32_t n = slice_n(b->orig_size);
    uint32_t first = (uint32_t)(off / SLICE_PIECE);
    uint32_t last = (uint32_t)((off + len - 1) / SLICE_PIECE);
    if (last >= n) { errno = EIO; return -1; }
    uint32_t pbeg = first * SLICE_PIECE;
    uint32_t pend = (last + 1) * SLICE_PIECE;
    if (pend > b->orig_size) pend = b->orig_size;
    size_t span = pend - pbeg;
    uint32_t count = last - first + 1;

    uint8_t sbuf[16384];
    uint8_t *buf = (span <= sizeof(sbuf)) ? sbuf : malloc(span);
    if (!buf) return -1;
    if (pread(c->fd, buf, span, (off_t)(b->offset + SLICE_HDR + pbeg)) != (ssize_t)span) {
        if (buf != sbuf) free(buf);
        return -1;
    }
    uint8_t stbuf[256];
    size_t tbytes = (size_t)count * 4;
    uint8_t *tbuf = (tbytes <= sizeof(stbuf)) ? stbuf : malloc(tbytes);
    if (!tbuf) {
        if (buf != sbuf) free(buf);
        return -1;
    }
    size_t tbase = (size_t)b->offset + SLICE_HDR + b->orig_size + SLICE_TAIL + 4;
    if (pread(c->fd, tbuf, tbytes, (off_t)(tbase + (size_t)first * 4)) != (ssize_t)tbytes) {
        if (tbuf != stbuf) free(tbuf);
        if (buf != sbuf) free(buf);
        return -1;
    }
    for (uint32_t i = first; i <= last; i++) {
        uint32_t poff = i * SLICE_PIECE;
        uint32_t plen = b->orig_size - poff < SLICE_PIECE
                        ? b->orig_size - poff : SLICE_PIECE;
        const uint8_t *tb = tbuf + (size_t)(i - first) * 4;
        uint32_t w = (uint32_t)tb[0] | ((uint32_t)tb[1] << 8) |
                     ((uint32_t)tb[2] << 16) | ((uint32_t)tb[3] << 24);
        if (cpenc_crc32(buf + (poff - pbeg), plen) != w) {
            if (tbuf != stbuf) free(tbuf);
            if (buf != sbuf) free(buf);
            errno = EIO;
            return -1;
        }
    }
    memcpy(dst, buf + (off - pbeg), len);
    if (tbuf != stbuf) free(tbuf);
    if (buf != sbuf) free(buf);
    return 0;
}

static int slice_update_table_mem(CFS *c, const CfsBlock *b, uint64_t off,
                                  const uint8_t *nw, size_t len) {
    uint32_t n = slice_n(b->orig_size);
    uint32_t first = (uint32_t)(off / SLICE_PIECE);
    uint32_t last = (uint32_t)((off + len - 1) / SLICE_PIECE);
    if (last >= n) return -1;
    uint32_t count = last - first + 1;
    size_t tbytes = (size_t)count * 4;
    uint8_t stbuf[256];
    uint8_t *tbuf = (tbytes <= sizeof(stbuf)) ? stbuf : malloc(tbytes);
    if (!tbuf) return -1;
    uint8_t pbuf[SLICE_PIECE];

    for (uint32_t i = first; i <= last; i++) {
        uint32_t poff = i * SLICE_PIECE;
        uint32_t plen = b->orig_size - poff < SLICE_PIECE
                        ? b->orig_size - poff : SLICE_PIECE;
        uint32_t v;
        if (nw && off <= poff && off + len >= (uint64_t)poff + plen) {
            /* Entire piece came from nw in memory — zero disk read-back */
            v = cpenc_crc32(nw + (poff - off), plen);
        } else {
            if (pread(c->fd, pbuf, plen, (off_t)(b->offset + SLICE_HDR + poff)) != (ssize_t)plen) {
                if (tbuf != stbuf) free(tbuf);
                return -1;
            }
            v = cpenc_crc32(pbuf, plen);
        }
        uint8_t *tb = tbuf + (size_t)(i - first) * 4;
        tb[0] = (uint8_t)v; tb[1] = (uint8_t)(v >> 8);
        tb[2] = (uint8_t)(v >> 16); tb[3] = (uint8_t)(v >> 24);
    }
    size_t tbase = (size_t)b->offset + SLICE_HDR + b->orig_size + SLICE_TAIL + 4;
    int rc = (cfs_pw(c, tbuf, tbytes, (off_t)(tbase + (size_t)first * 4)) == (ssize_t)tbytes) ? 0 : -1;
    if (tbuf != stbuf) free(tbuf);
    return rc;
}

/* On-demand SEG partial read: reads ONLY the compressed segment(s) overlapping
 * [ob, ob+nl) instead of preading the entire multi-MB compressed block.
 * Returns 0 on success, 1 to fall back to full-block read, -1 on hard error. */
static int seg_read_partial(CFS *c, const CfsBlock *bl, uint64_t ob, size_t nl, uint8_t *dst) {
    if (ob == 0 && nl == (size_t)bl->orig_size) return 1;
    if (bl->comp_size < CPENC_HEADER_SIZE + 4) return 1;
    uint8_t head[CPENC_HEADER_SIZE + 4];
    if (pread(c->fd, head, sizeof(head), (off_t)bl->offset) != (ssize_t)sizeof(head)) return 1;
    CPEncHeader h;
    memcpy(&h, head, CPENC_HEADER_SIZE);
    if (h.magic != CPENC_MAGIC || h.version < 1 || h.version > CPENC_VERSION) return 1;
    if (h.stride != CPENC_STRIDE_SEG || h.original_size != bl->orig_size) return 1;
    uint32_t n_seg = (uint32_t)head[12] | ((uint32_t)head[13] << 8) |
                     ((uint32_t)head[14] << 16) | ((uint32_t)head[15] << 24);
    if (n_seg < 2 || n_seg > bl->orig_size / (4u << 10) + 2) return 1;
    size_t tab_bytes = (size_t)n_seg * 4;
    if (CPENC_HEADER_SIZE + 4 + tab_bytes > bl->comp_size) return 1;

    uint8_t lstack[1024];
    uint8_t *ltab = (tab_bytes <= sizeof(lstack)) ? lstack : malloc(tab_bytes);
    if (!ltab) return 1;
    if (pread(c->fd, ltab, tab_bytes, (off_t)(bl->offset + CPENC_HEADER_SIZE + 4)) != (ssize_t)tab_bytes) {
        if (ltab != lstack) free(ltab);
        return 1;
    }

    uint64_t seg_off = bl->offset + CPENC_HEADER_SIZE + 4 + tab_bytes;
    uint64_t blk_end = bl->offset + bl->comp_size;
    size_t uoff = 0;
    uint8_t *tmp = NULL; size_t tmpcap = 0;
    uint8_t *cbuf = NULL; size_t ccap = 0;
    int rc = 0;

    for (uint32_t k = 0; k < n_seg && uoff < ob + nl; k++) {
        uint32_t clen = (uint32_t)ltab[k*4] | ((uint32_t)ltab[k*4+1] << 8) |
                        ((uint32_t)ltab[k*4+2] << 16) | ((uint32_t)ltab[k*4+3] << 24);
        if (clen < CPENC_HEADER_SIZE || seg_off + clen > blk_end) { rc = 1; break; }
        CPEncHeader sh;
        if (pread(c->fd, &sh, CPENC_HEADER_SIZE, (off_t)seg_off) != CPENC_HEADER_SIZE) { rc = 1; break; }
        if (sh.magic != CPENC_MAGIC || sh.version < 1 || sh.version > CPENC_VERSION ||
            sh.stride == CPENC_STRIDE_HEX || sh.original_size == 0) { rc = 1; break; }
        size_t ulen = sh.original_size;
        if (uoff + ulen > ob && uoff < ob + nl) {
            if (clen > ccap) {
                uint8_t *nc = realloc(cbuf, clen);
                if (!nc) { rc = -1; break; }
                cbuf = nc; ccap = clen;
            }
            if (ulen > tmpcap) {
                uint8_t *nt = realloc(tmp, ulen);
                if (!nt) { rc = -1; break; }
                tmp = nt; tmpcap = ulen;
            }
            if (pread(c->fd, cbuf, clen, (off_t)seg_off) != (ssize_t)clen) { rc = -1; break; }
            size_t dl = ulen;
            if (cpenc_decompress(cbuf, clen, tmp, &dl) != 0 || dl != ulen) { rc = -1; break; }
            size_t a = uoff > ob ? uoff : (size_t)ob;
            size_t b = uoff + ulen < ob + nl ? uoff + ulen : (size_t)(ob + nl);
            memcpy(dst + (a - ob), tmp + (a - uoff), b - a);
        }
        uoff += ulen;
        seg_off += clen;
    }
    free(tmp); free(cbuf);
    if (ltab != lstack) free(ltab);
    if (rc == 0 && uoff < ob + nl) return 1;
    return rc;
}

int cfs_add_file(CFS *c, const char *vpath, const void *buf, size_t size) {
    if(!c||!vpath||!buf||size==0) return -1;
    size_t cl=0; uint8_t *comp=NULL;

    if(c->flags & CFS_RAW){
        /* Store uncompressed: CPEnc RAW header + lag byte + raw data */
        comp = raw_block_build(buf, size, &cl);
        if (!comp) return -1;
    }else{
        size_t mc=cpenc_max_compressed_size(size);
        comp=malloc(mc); if(!comp)return -1;
        cl=mc;
        if(cpenc_compress(buf,size,comp,&cl,2)!=0){free(comp);return -1;}
    }

    off_t write_off = (off_t)c->append_off;
    if(cfs_pw(c,comp,cl,write_off)!=(ssize_t)cl){free(comp);return -1;}
    /* Move the append cursor past the block, so a sync that flushes pending
     * @store bytes cannot land them on top of it (see cfs_write). */
    c->append_off = (uint64_t)write_off + cl;

    InodeEntry *na=realloc(c->inodes,(c->inode_count+1)*sizeof(InodeEntry));
    if(!na){free(comp);return -1;} c->inodes=na;
    InodeEntry *e=&c->inodes[c->inode_count++];
    memset(e,0,sizeof(*e));
    e->path=strdup(vpath);
    e->raw.orig_size=size; e->raw.mtime=inode_mtime(c);
    e->raw.mode=CFS_MODE_FILE; e->raw.path_len=(uint16_t)strlen(vpath);
    if (inode_grow_blocks(e, 1) != 0) { free(e->path); c->inode_count--; free(comp); return -1; }
    e->raw.blocks[0].offset=(uint64_t)write_off;
    e->raw.blocks[0].comp_size=(uint32_t)cl;
    e->raw.blocks[0].orig_size=(uint32_t)size;
    free(comp);
    return cfs_sync(c);
}

/* ── Finalise ────────────────────────────────────────────── */
int cfs_finalise(CFS *c) {
    return cfs_sync(c);
}

int cfs_set_batch(CFS *c, int on) {
    if (!c || !(c->flags & CFS_RDWR)) return -1;
    if (!on && (c->pend_n || c->dirty || c->dt_dirty) && cfs_sync(c) != 0) return -1;
    c->batch = on ? 1 : 0;
    return 0;
}

/* ── Open ─────────────────────────────────────────────────── */
/* ── One writer at a time ────────────────────────────────────────
 * A sync updates the data blocks, then the inode table, then the superblock,
 * in several passes; a second writer interleaving with that, or a reader
 * walking in between two of the passes, sees a table pointing at bytes that
 * are not there yet.  Nothing in the format prevents it, so the container
 * takes an advisory lock: writers exclusive, readers shared.  flock rather
 * than fcntl because it conflicts between two file descriptors even inside
 * one process, which is where a second handle would otherwise slip through.
 *
 * CFS_NO_LOCK=1 skips it, for reading a container whose writer is known to
 * be idle (inspection, recovery).  It does not make concurrent writing
 * safe — it only removes the seatbelt. */
static int cfs_lock(CFS *c) {
    const char *off = getenv("CFS_NO_LOCK");
    if (off && *off && *off != '0') return 0;
    if (flock(c->fd, ((c->flags & CFS_RDWR) ? LOCK_EX : LOCK_SH) | LOCK_NB) != 0)
        return -1;
    c->locked = 1;
    return 0;
}

CFS *cfs_open(const char *path, int flags) {
    int oflags = (flags & CFS_RDWR) ? O_RDWR : O_RDONLY;
    CFS *c = calloc(1, sizeof(*c)); if (!c) return NULL;
    c->flash_ref = calloc(1, sizeof *c->flash_ref);
    if (!c->flash_ref) { free(c); return NULL; }
    c->part_kind = -1;   /* partition cache starts unparsed (calloc would give NONE) */
    c->flags = flags & (CFS_RDONLY | CFS_RDWR);
    c->fd = open(path, oflags);
    if (c->fd < 0) { free(c->flash_ref); free(c); return NULL; }
    c->cpath = strdup(path);
    if (!c->cpath) { close(c->fd); free(c->flash_ref); free(c); return NULL; }
    /* Lock before reading anything: a table read while another handle is
     * halfway through a sync is exactly the torn state this prevents. */
    if (cfs_lock(c) != 0) { errno = EBUSY; close(c->fd); free(c->flash_ref); free(c); return NULL; }
    /* Host policy, not container content: the physical quota is set by
     * whoever opens the container (the hook and the CLI both honour
     * CFS_MAX_PHYSICAL), so it never has to live in the format. */
    {
        const char *lim = getenv("CFS_MAX_PHYSICAL");
        if (lim && *lim) c->phys_limit = strtoull(lim, NULL, 0);
    }

    uint8_t rec0[CFS_SB_REC_SIZE], rec1[CFS_SB_REC_SIZE];
    CfsSbSlot s[2];
    uint8_t *it = NULL;      /* raw inode table; freed on every exit path */
    ssize_t n0 = pread(c->fd, rec0, sizeof rec0, 0);
    ssize_t n1 = pread(c->fd, rec1, sizeof rec1, (off_t)CFS_SB_SLOT_SIZE);
    cfs_sb_decode(rec0, n0 > 0 ? (size_t)n0 : 0, &s[0]);
    cfs_sb_decode(rec1, n1 > 0 ? (size_t)n1 : 0, &s[1]);
    /* A v2 record is only a superblock in slot 0.  In slot 1 those bytes are
     * an old container's data, not a second copy, and must never be used. */
    if (s[1].kind == CFS_SB_SLOT_LEGACY) s[1].kind = CFS_SB_SLOT_INVALID;

    int pick;
    if (s[0].kind && s[1].kind)
        pick = (s[1].seq > s[0].seq) ? 1 : 0;    /* tie: the primary */
    else if (s[0].kind)
        pick = 0;
    else if (s[1].kind)
        pick = 1;
    else
        goto fail;

    /* If a slot looks like a record but failed its CRC, that is the torn
     * write this format is built to survive: say so, and say which older
     * state was used instead.  Zeroed/unused slots stay quiet. */
    for (int i = 0; i < 2; i++) {
        if (i == pick || s[i].kind != CFS_SB_SLOT_INVALID) continue;
        const uint8_t *r = i == 0 ? rec0 : rec1;
        size_t n = i == 0 ? (n0 > 0 ? (size_t)n0 : 0) : (n1 > 0 ? (size_t)n1 : 0);
        if (n >= CFS_SB_SIZE && !memcmp(r, CFS_MAGIC, CFS_MAGIC_LEN)) {
            uint16_t v = cfs_rd16(r + 8);
            if (v == CFS_VERSION || v == CFS_VERSION_LEGACY)
                fprintf(stderr, "libcfs: superblock slot %d failed its CRC; "
                        "recovered slot %d (sequence %u)\n",
                        i, pick, (unsigned)s[pick].seq);
        }
    }

    c->sb = s[pick].sb;
    c->sb_slot = pick;
    c->sb_seq  = s[pick].seq;
    c->legacy  = (s[pick].kind == CFS_SB_SLOT_LEGACY);
    for (int i = 0; i < 2; i++) {
        c->slot_off[i]  = s[i].kind ? s[i].sb.inode_offset : 0;
        c->slot_size[i] = s[i].kind ? s[i].sb.inode_size : 0;
        c->slot_valid[i] = s[i].kind != CFS_SB_SLOT_INVALID;
    }
    /* container self-describes: RAW flag on disk forces uncompressed mode
     * regardless of the caller's open flags */
    if (c->sb.flags & CFS_SB_FLAG_RAW) c->flags |= CFS_RAW;
    c->st.file_count   = 0;   /* counted below, user files only */
    /* The table's position and size come from the superblock, so neither is
     * trusted: inode_size is a u32 (up to 4GB) and file_count a u32 that
     * would be multiplied by sizeof(InodeEntry).  A crafted container kills
     * the process allocating them before any parser sees the contents —
     * fuzzing the container parser found exactly that, as an out-of-memory
     * far from any crash inside cfs.  The table has to fit in the file, and
     * the entry count has to fit in the table.  A zero-sized table may sit
     * past the end of the file: there is nothing to read. */
    off_t fsz = lseek(c->fd, 0, SEEK_END);
    if (fsz < 0) goto fail;
    {
        uint64_t ioff = c->sb.inode_offset, isz = c->sb.inode_size;
        /* Subtract rather than add: both fields are untrusted, and
         * ioff + isz can wrap. */
        if (isz && (ioff < CFS_SB_SIZE || ioff > (uint64_t)fsz ||
                    isz > (uint64_t)fsz - ioff))
            goto fail;
    }
    if (c->sb.file_count > c->sb.inode_size / CFS_INODE_FIXED_SIZE)
        goto fail;
    if (!c->legacy && c->sb.inode_size && c->sb.inode_offset < CFS_SB_REGION)
        goto fail;

    /* First cut at the append cursor: past both slots' tables.  The block
     * high-water is folded in as the table is parsed. */
    c->append_off = CFS_SB_REGION;
    for (int i = 0; i < 2; i++)
        if (c->slot_valid[i] &&
            c->slot_off[i] + c->slot_size[i] > c->append_off)
            c->append_off = c->slot_off[i] + c->slot_size[i];

    if (c->sb.file_count == 0) return c;

    it = malloc(c->sb.inode_size);
    if (!it || pread(c->fd, it, c->sb.inode_size, (off_t)c->sb.inode_offset) != (ssize_t)c->sb.inode_size)
        goto fail;
    c->inodes = calloc(c->sb.file_count, sizeof(InodeEntry));
    if (!c->inodes) { free(it); goto fail; }

    const uint8_t *p = it, *end = it + c->sb.inode_size;
    for (uint32_t i = 0; i < c->sb.file_count && p + CFS_INODE_FIXED_SIZE <= end; i++) {
        InodeEntry *e = &c->inodes[i];
        e->raw.orig_size   = rd64(p); p += 8;
        e->raw.mtime       = rd64(p); p += 8;
        e->raw.mode        = rd16(p); p += 2;
        e->raw.path_len    = rd16(p); p += 2;
        e->raw.block_count = rd32(p); p += 4;
        if (e->raw.mode > CFS_MODE_FLASH) goto fail;
        /* A medium is one extent; block_count 0 would skip the checks
         * below and leave an entry cfs_flash_open() cannot use. */
        if (e->raw.mode == CFS_MODE_FLASH && e->raw.block_count != 1) goto fail;
        if (e->raw.block_count > CFS_BLOCK_SANITY) goto fail;
        e->raw.blocks = calloc(e->raw.block_count ? e->raw.block_count : 1, sizeof(CfsBlock));
        if (!e->raw.blocks) goto fail;
        if ((size_t)(end - p) < (size_t)e->raw.block_count * 16) goto fail;
        for (uint32_t b = 0; b < e->raw.block_count; b++) {
            CfsBlock *bl = &e->raw.blocks[b];
            bl->offset    = rd64(p); p += 8;
            bl->comp_size = rd32(p); p += 4;
            bl->orig_size = rd32(p); p += 4;
            /* Every user of a block entry trusts these three fields: the read
             * path allocates the two sizes, the write path re-materialises
             * the block before patching it, and compact copies comp_size
             * bytes.  Reject a table entry the codec could not have produced
             * or that points outside the file, once, here — a 522-byte
             * container that declared comp_size = 1.7GB still made
             * block_patch malloc it, which is the fifth time fuzzing found
             * the same shape in a new place. */
            /* A flash entry is not a CPEnc stream: one contiguous raw range
             * holding the medium plus its descriptor (see cfs_format.h).
             * comp_size == 0 is the raw marker, so none of the codec checks
             * below apply — but the range itself has to be inside the file,
             * aligned, and consistent with the inode's declared size. */
            if (e->raw.mode == CFS_MODE_FLASH) {
                if (e->raw.block_count != 1 || bl->comp_size != 0) goto fail;
                if (bl->orig_size < CFS_FLASH_DESC_SIZE ||
                    bl->orig_size > CFS_FLASH_MAX + CFS_FLASH_DESC_SIZE) goto fail;
                if ((bl->offset % CFS_FLASH_DESC_SIZE) != 0) goto fail;
                /* The extent must not sit on the superblock slots: a guest
                 * erase there would destroy both records. */
                if (bl->offset < CFS_SB_REGION) goto fail;
                /* Subtract rather than add: both fields are untrusted. */
                if (bl->offset > (uint64_t)fsz ||
                    bl->orig_size > (uint64_t)fsz - bl->offset) goto fail;
                if (e->raw.orig_size != bl->orig_size) goto fail;
                /* The extent is the high-water mark even though comp_size is
                 * zero.  Missing this is not cosmetic: append_off would fall
                 * back before the medium and the next write would land on
                 * guest byte 0. */
                if (bl->offset + (uint64_t)bl->orig_size > c->append_off)
                    c->append_off = bl->offset + (uint64_t)bl->orig_size;
                continue;
            }
            if (bl->orig_size > CFS_BLOCK_MAX || bl->comp_size == 0) goto fail;
            if (bl->comp_size > cpenc_max_compressed_size(bl->orig_size)) goto fail;
            if ((uint64_t)bl->offset + bl->comp_size > (uint64_t)fsz) goto fail;
            /* Cross-check the codec's own header against this entry.  The
             * read path sizes its output buffer from bl->orig_size while the
             * decoder trusts the header's original_size; a container where
             * the two disagree is either torn or hostile, and handing it to
             * the decoder is how a tampered block reached a heap overflow
             * (the BWT branch, fixed in cpenc, but this is the layer that
             * should never have passed the mismatch through).  HEX is exempt
             * from the size equality: its header records the folded length,
             * not the text length the table holds, and the payload carries
             * the true size for the decoder to check. */
            if (bl->comp_size < CPENC_HEADER_SIZE) goto fail;
            {
                uint8_t hb[CPENC_HEADER_SIZE];
                if (pread(c->fd, hb, sizeof hb, (off_t)bl->offset) != (ssize_t)sizeof hb) goto fail;
                if (rd16(hb) != CPENC_MAGIC) goto fail;
                if (hb[2] < 1 || hb[2] > CPENC_VERSION) goto fail;
                if (hb[3] != CPENC_STRIDE_HEX && rd32(hb + 4) != bl->orig_size) goto fail;
                /* A verbatim block appends its slice table after the CPEnc
                 * stream, so its stored size is the stream plus the table;
                 * every other block must match the header exactly. */
                if (hb[3] == CPENC_STRIDE_RAW) {
                    size_t stream = (size_t)rd32(hb + 8) + CPENC_HEADER_SIZE;
                    if (bl->comp_size != stream &&
                        bl->comp_size != raw_block_size(bl->orig_size)) goto fail;
                } else if ((uint64_t)rd32(hb + 8) + CPENC_HEADER_SIZE != bl->comp_size) goto fail;
            }
            if ((uint64_t)bl->offset + bl->comp_size > c->append_off)
                c->append_off = (uint64_t)bl->offset + bl->comp_size;
        }
        /* The path has to be there.  Leaving e->path NULL with a non-zero
         * path_len used to "work" for reads — lu() checks for NULL — and
         * then crash the first write, because cfs_sync serialises path_len
         * bytes from it.  A table whose paths do not fit is malformed. */
        if (e->raw.path_len == 0 || (size_t)(end - p) < e->raw.path_len) goto fail;
        e->path = malloc(e->raw.path_len + 1);
        if (!e->path) goto fail;
        memcpy(e->path, p, e->raw.path_len);
        e->path[e->raw.path_len] = 0;
        p += e->raw.path_len;
        /* @store is the backing data every reference resolves through.  A
         * container that marks it DEDUP would make dedup_read() call
         * cfs_read("@store") and recurse into itself forever; refuse the
         * image instead. */
        if (e->raw.mode == CFS_MODE_DEDUP &&
            !strcmp(e->path, CFS_STORE_PATH)) goto fail;
        /* Reserved entries (@block, @store) are internal: they are not
         * user files and would double-count merged bytes.  The store's own
         * blocks are still the bytes the DEDUP files read, so they are part
         * of the compressed side (see the same accounting in cfs_sync). */
        if (!(e->path && e->path[0] == '@')) {
            c->st.total_orig_size += e->raw.orig_size;
            for (uint32_t b = 0; b < e->raw.block_count; b++)
                c->st.total_compressed_size += e->raw.blocks[b].comp_size;
            c->st.file_count++;
        } else if (e->path && !strcmp(e->path, CFS_STORE_PATH)) {
            for (uint32_t b = 0; b < e->raw.block_count; b++)
                c->st.total_compressed_size += e->raw.blocks[b].comp_size;
        }
        c->inode_count++;
    }
    free(it);

    /* A flash extent is directly writable through its API (and through a
     * guest's XIP mapping), so it must not sit on anything the container
     * needs: one erase would turn the superblock, a slot table or the inode
     * table into 0xFF, and cfs_flash_read would hand host metadata to the
     * guest.  Reject such a table at open rather than let verify be the only
     * place that notices. */
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *fe = &c->inodes[i];
        if (fe->raw.mode != CFS_MODE_FLASH) continue;
        uint64_t fs = fe->raw.blocks[0].offset;
        uint64_t fe_end = fs + (uint64_t)fe->raw.blocks[0].orig_size;
        if (c->sb.inode_size &&
            fs < (uint64_t)c->sb.inode_offset + c->sb.inode_size &&
            (uint64_t)c->sb.inode_offset < fe_end) goto fail;
        for (int sl = 0; sl < CFS_SB_SLOTS; sl++)
            if (c->slot_valid[sl] && c->slot_size[sl] &&
                fs < c->slot_off[sl] + c->slot_size[sl] &&
                c->slot_off[sl] < fe_end) goto fail;
        for (uint32_t j = 0; j < c->inode_count; j++) {
            if (j == i) continue;
            for (uint32_t b = 0; b < c->inodes[j].raw.block_count; b++) {
                const CfsBlock *ob = &c->inodes[j].raw.blocks[b];
                uint64_t os = ob->offset;
                uint64_t oe = os + cfs_block_span(c->inodes[j].raw.mode, ob);
                if (oe && fs < oe && os < fe_end) goto fail;
            }
        }
    }

    c->st.compress_ratio = c->st.total_compressed_size > 0
        ? (float)c->st.total_orig_size / (float)c->st.total_compressed_size : 1.0f;
    return c;
fail:
    /* Everything allocated before the refusal has to go back: a container
     * whose table fails validation is exactly the case a reader is most
     * likely to hit on purpose (cfs_verify does), and leaking one table per
     * attempt is how an inspection loop becomes an OOM.  The inode array is
     * calloc'd to file_count, so entries an early goto never reached are
     * zeroed and safe to walk. */
    free(it);
    if (c->inodes) {
        for (uint32_t i = 0; i < c->sb.file_count; i++) {
            free(c->inodes[i].path);
            free(c->inodes[i].raw.blocks);
        }
        free(c->inodes);
    }
    free(c->cpath);
    close(c->fd); free(c->flash_ref); free(c); return NULL;
}

int cfs_lock_now(CFS *c) {
    if (!c || !(c->flags & CFS_RDWR)) { errno = EINVAL; return -1; }
    if (c->locked) return 0;
    if (cfs_lock(c) != 0) { errno = EBUSY; return -1; }
    return 0;
}

void cfs_close(CFS *c) {
    if (!c) return;
    if (c->ood) cfs_ood_destroy(c);
    if ((c->flags & CFS_RDWR) && (c->pend_n || c->dt_dirty || c->dirty)) cfs_sync(c);
    if (c->locked) flock(c->fd, LOCK_UN);   /* close would drop it anyway */
    if (c->fd >= 0) close(c->fd);
    dedup_cache_drop(c);
    free(c->pend_buf);
    if (c->fi_ready) cfs_feat_index_free(&c->fi);
    for (uint32_t i = 0; i < c->inode_count; i++) { free(c->inodes[i].path); free(c->inodes[i].raw.blocks); }
    free(c->inodes);
    free(c->cpath);
    if (c->flash_ref) {
        if (c->flash_ref->n == 0) free(c->flash_ref);
        else c->flash_ref->orphan = 1;   /* the last flash handle frees it */
    }
    free(c);
}

ssize_t cfs_read(CFS *c,const char *path,void *buf,size_t size,off_t offset){
    if(!c||!buf)return -1;
    if(size==0)return 0;
    InodeEntry *e=lu(c,path);
    if(!e)return -1;
    int tr = __builtin_expect(g_tr_state == 2, 0) && c == g_tr_handle;
    if(e->raw.mode==CFS_MODE_DEDUP){
        ssize_t _dr=dedup_read(c,e,buf,size,offset);
        if(_dr>0) CFS_TR_ADD(g_tr_dedup,_dr);
        return _dr;
    }
    if(e->raw.mode!=CFS_MODE_FILE&&e->raw.mode!=CFS_MODE_SYMLINK)return -1;
    if(e->raw.block_count==0||e->raw.orig_size==0)return 0;
    if(offset<0||(uint64_t)offset>=e->raw.orig_size)return 0;
    size_t rem=size;if((uint64_t)(offset+size)>e->raw.orig_size)rem=(size_t)(e->raw.orig_size-(uint64_t)offset);
    size_t total=0; uint64_t cur_off=0; /* cur_off tracks position in file */

    for(uint32_t b=0;b<e->raw.block_count&&rem>0;b++){
        uint64_t blk_off = cur_off;
        uint64_t blk_end = cur_off + e->raw.blocks[b].orig_size;

        if((uint64_t)offset >= blk_end){cur_off=blk_end;continue;}

        /* Hole before this block? Zero-fill. */
        if((uint64_t)offset < blk_off){
            size_t nl=(size_t)(blk_off-(uint64_t)offset);if(nl>rem)nl=rem;
            memset((uint8_t*)buf+total,0,nl);total+=nl;rem-=nl;
            CFS_TR_ADD(g_tr_zero,nl);
            if(rem==0)break;
            offset=(off_t)blk_off;
        }

        /* Read overlapping portion of this block */
        uint64_t ob=(uint64_t)offset-blk_off;
        size_t nl=(size_t)(blk_end-(uint64_t)offset);if(nl>rem)nl=rem;
        /* Both sizes come from the inode table, which is as untrusted as the
         * data: cap the compressed one by the file it has to live in, and
         * the decompressed one by what the decoder itself accepts.  Without
         * this a corrupt block table asks for 4GB here, per block. */
        {
            uint64_t cs = e->raw.blocks[b].comp_size, os = e->raw.blocks[b].orig_size;
            off_t fsz = lseek(c->fd, 0, SEEK_END);
            if (cs == 0 || os > CFS_BLOCK_MAX || fsz < 0 ||
                (uint64_t)e->raw.blocks[b].offset + cs > (uint64_t)fsz)
                return (ssize_t)total > 0 ? (ssize_t)total : -1;
        }
        /* Verbatim block and this read does not cover it whole: read only
         * the pieces the request touches and check each against its own
         * table entry.  A read that does cover the block whole falls through
         * to the decode path, which verifies the whole-block CRC. */
        {
            uint32_t osz = e->raw.blocks[b].orig_size;
            int table = 0;
            if ((ob != 0 || nl != (size_t)osz) &&
                block_raw_probe(c, &e->raw.blocks[b], &table) == 0) {
                const CfsBlock *bl = &e->raw.blocks[b];
                if (table) {
                    if (slice_read_into(c, bl, ob, nl, (uint8_t*)buf + total) != 0)
                        return (ssize_t)total > 0 ? (ssize_t)total : -1;
                } else if (pread(c->fd, (uint8_t*)buf + total, nl,
                                 (off_t)(bl->offset + SLICE_HDR + ob)) != (ssize_t)nl) {
                    return (ssize_t)total > 0 ? (ssize_t)total : -1;
                }
                CFS_TR_ADD(g_tr_slice,nl);
                total += nl; rem -= nl;
                offset = (off_t)blk_end; cur_off = blk_end;
                continue;
            }
        }
        /* Compressed block.  A SEG block is a run of independently decodable
         * 512 KiB segments, so decode only the segments this request touches
         * instead of inflating the whole block: the caller pays for the slice
         * rather than the block.  Other strides decode whole and the range is
         * copied out — same result, and a whole-block read still verifies the
         * block's own CRC. */
        {
            const CfsBlock *bl = &e->raw.blocks[b];
            int prc = seg_read_partial(c, bl, ob, nl, (uint8_t*)buf + total);
            if (prc < 0) return (ssize_t)total > 0 ? (ssize_t)total : -1;
            if (prc > 0) {
                uint8_t *comp = malloc(bl->comp_size);
                if (!comp) return (ssize_t)total > 0 ? (ssize_t)total : -1;
                if (pread(c->fd, comp, bl->comp_size, (off_t)bl->offset) != (ssize_t)bl->comp_size ||
                    cpenc_decompress_range(comp, bl->comp_size, (uint8_t*)buf + total, nl,
                                           bl->orig_size, (size_t)ob, nl) != 0) {
                    free(comp);
                    return (ssize_t)total > 0 ? (ssize_t)total : -1;
                }
                free(comp);
            }
        }
        CFS_TR_ADD(g_tr_decode,nl);
        total+=nl;rem-=nl;
        offset=(off_t)blk_end; cur_off=blk_end;
    }
    /* Trailing hole after last block? Zero-fill. */
    if(rem>0){memset((uint8_t*)buf+total,0,rem);total+=rem;CFS_TR_ADD(g_tr_zero,rem);}
    return (ssize_t)total;
}

void *cfs_read_all(CFS *c,const char *path,size_t *out){
    InodeEntry *e = lu(c, path);
    if (!e || (e->raw.mode != CFS_MODE_FILE && e->raw.mode != CFS_MODE_SYMLINK &&
               e->raw.mode != CFS_MODE_DEDUP)) return NULL;
    /* Take the size before the call: a read of a merge-layer file can flush
     * pending bytes, which adds @store and reallocs the inode array, so `e`
     * is not valid across cfs_read() — reading it again on the other side of
     * the comparison was a use-after-free whose visible symptom was a file
     * that had just been written "failing to read back". */
    size_t need = e->raw.orig_size;
    /* Only the bytes backed by blocks carry data; everything after them is
     * a hole.  Reading just that extent (and getting the zeros from calloc)
     * keeps a hostile inode that claims 2^63 bytes from turning into a
     * memset of the same size — a 1 KB container could otherwise make any
     * reader (cat, unpack, the preload mount) allocate and touch gigabytes.
     * A DEDUP inode's blocks hold its reference table, not its logical
     * bytes, so its extent is the claimed size. */
    uint64_t real = need;
    if (e->raw.mode == CFS_MODE_FILE || e->raw.mode == CFS_MODE_SYMLINK) {
        real = 0;
        for (uint32_t i = 0; i < e->raw.block_count; i++)
            real += e->raw.blocks[i].orig_size;
        if (real > need) real = need;
    }
    void *b = calloc(1, need ? need : 1);
    if (!b) return NULL;
    if (need == 0) { if (out) *out = 0; return b; }
    if (real && cfs_read(c, path, b, (size_t)real, 0) != (ssize_t)real) {
        free(b);
        return NULL;
    }
    if (out) *out = need;
    return b;
}

int cfs_ls(CFS *c,const char *dir,CfsDirEntry *ents,int max){
    if(!c||!dir||!ents||max<=0)return 0;
    char nb[1024];
    dir = norm_path(dir, nb, sizeof nb);
    size_t dl=strlen(dir);int n=0;
    /* Strip trailing slash for consistency */
    if(dl>0&&dir[dl-1]=='/')dl--;
    for(uint32_t i=0;i<c->inode_count&&n<max;i++){
        InodeEntry *e=&c->inodes[i];if(!e->path)continue;
        if(!strcmp(e->path,CFS_STORE_PATH))continue;   /* internal */
        /* Must be under dir */
        if(strncmp(e->path,dir,dl))continue;
        /* If dir is non-root, the next char must be '/' */
        if(dl>0&&e->path[dl]!='/'&&e->path[dl]!='\0')continue;
        /* Skip the directory entry itself */
        if(dl>0&&e->path[dl]=='\0')continue;
        /* Must be a direct child: no further '/' after dir prefix */
        const char *rest = e->path + dl;
        if(*rest=='/')rest++;
        if(strchr(rest,'/'))continue;
        strncpy(ents[n].name,rest,255);ents[n].name[255]=0;
        ents[n].is_dir=(e->raw.mode==CFS_MODE_DIR);ents[n].size=e->raw.orig_size;ents[n].mtime=e->raw.mtime;n++;
    }
    return n;
}

int cfs_stat(CFS *c,const char *path,CfsStat *out){if(!c||!out)return -1;InodeEntry *e=lu(c,path);if(!e)return -1;out->size=e->raw.orig_size;out->mtime=e->raw.mtime;out->mode=(uint16_t)e->raw.mode;out->block_count=e->raw.block_count;return 0;}

void cfs_stats(CFS *c,CfsStats *out){if(c&&out)*out=c->st;}

/* ═══════════════════════════════════════════════════════════════════
   cfs_write — write a file into an existing container.
   Files > CFS_BLOCK_SPLIT are split into independent compressed blocks.
   New blocks overwrite the old inode-table area; the inode table
   is rebuilt immediately after.  Old blocks of overwritten files
   are orphaned (compact not yet implemented).
   ═══════════════════════════════════════════════════════════════════ */
int cfs_write(CFS *c, const char *path, const void *buf, size_t size) {
    if (!c || !(c->flags & CFS_RDWR) || !path) return -1;
    char nb[1024];
    path = norm_path(path, nb, sizeof nb);
    /* A directory is not a file: writing through one converted its entry to
     * a file and orphaned every child (the CLI cannot reach it, but the
     * library could). */
    {
        InodeEntry *ex = lu(c, path);
        if (ex && ex->raw.mode == CFS_MODE_DIR) { errno = EISDIR; return -1; }
    }
    /* Crash window (a): nothing of this write has reached the file yet. */
    cfs_crash_stage("before-data");
    if (size == 0) {
        /* Touch: create or clear to 0 bytes */
        InodeEntry *e = lu(c, path);
        /* A flash medium is not a file.  The touch path used to reset any
         * existing entry to mode FILE; doing that to a medium would orphan
         * its range and leave a bogus empty file where the device was. */
        if (e && e->raw.mode == CFS_MODE_FLASH) { errno = EINVAL; return -1; }
        if (!e) {
            InodeEntry *na = realloc(c->inodes, (c->inode_count + 1) * sizeof(InodeEntry));
            if (!na) return -1;
            c->inodes = na;
            e = &c->inodes[c->inode_count++];
            memset(e, 0, sizeof(*e));
            e->path = strdup(path);
            if (!e->path) { c->inode_count--; return -1; }
        } else { free(e->path); e->path = strdup(path); }
        e->raw.orig_size = 0; e->raw.block_count = 0;
        e->raw.mtime = inode_mtime(c);
        e->raw.mode = CFS_MODE_FILE;
        e->raw.path_len = (uint16_t)strlen(path);
        inode_clear_blocks(e);
        return cfs_sync(c);
    }
    if (!buf) return -1;

    /* Content-addressed write path (v7 G3).  A regular file large enough to
     * hold at least one content-defined chunk is written as a reference
     * table over the shared @store: the first copy of any chunk lands in the
     * store, later copies (in this file or any other) become references.  The
     * reserved entries (@store, @block) and RAW containers keep the plain
     * block path — @store cannot reference itself, and RAW stores bytes
     * verbatim, so chunking would only add indirection. */
    if (!(c->flags & CFS_RAW) && path[0] != '@' && size >= CFS_CDC_MIN)
        return cfs_write_dedup(c, path, buf, size);

    InodeEntry *e = lu(c, path);
    /* Replacing a medium's content with a file would silently discard the
     * device; the flash API is the only writer. */
    if (e && e->raw.mode == CFS_MODE_FLASH) { errno = EINVAL; return -1; }
    int is_new = (e == NULL);
    uint32_t n_blocks = (uint32_t)((size + CFS_BLOCK_SPLIT - 1) / CFS_BLOCK_SPLIT);
    if (n_blocks > CFS_BLOCK_SANITY) return -2;

    /* Allocate block metadata array */
    struct { uint8_t *data; size_t cl; } *blks =
        calloc(n_blocks, sizeof(*blks));
    if (!blks) return -1;
    int ok = 1;

    /* Compress (or RAW-store) each block */
    for (uint32_t b = 0; b < n_blocks && ok; b++) {
        size_t bo = (size_t)b * CFS_BLOCK_SPLIT;
        size_t bs = bo + CFS_BLOCK_SPLIT <= size ? CFS_BLOCK_SPLIT : size - bo;

        if (c->flags & CFS_RAW) {
            blks[b].data = raw_block_build((const uint8_t*)buf + bo, bs, &blks[b].cl);
            if (!blks[b].data) { ok = 0; break; }
        } else {
            size_t mc = cpenc_max_compressed_size(bs);
            blks[b].data = malloc(mc);
            if (!blks[b].data) { ok = 0; break; }
            blks[b].cl = mc;
            if (cpenc_compress_ex((const uint8_t*)buf + bo, bs, blks[b].data, &blks[b].cl, 2,
                                  cfs_block_policy(path))) {
                ok = 0; break;
            }
        }
    }

    if (!ok) {
        for (uint32_t b = 0; b < n_blocks; b++) free(blks[b].data);
        free(blks); return -1;
    }

    /* Physical quota, checked for the whole batch before any in-memory state
     * changes: a refusal here must leave the handle exactly as it was, or a
     * later read would walk a block table whose blocks were never written. */
    {
        uint64_t tot = 0;
        for (uint32_t b = 0; b < n_blocks; b++) tot += blks[b].cl;
        if (cfs_phys_room(c, (off_t)c->append_off, (size_t)tot)) {
            for (uint32_t b = 0; b < n_blocks; b++) free(blks[b].data);
            free(blks); return CFS_ENOSPC;
        }
    }

    /* Allocate or reuse inode entry.  An overwrite is about to discard the
     * entry's old path and block table, so keep them until the write has
     * actually landed: a failure here used to free the path and leave the
     * entry pointing at it, and the next sync memcpy's path_len bytes from
     * that pointer while lu() strcmp's it (ENOSPC is an ordinary condition,
     * not a corner case).  Restoring the old entry keeps the file that was
     * already there instead of dropping it from the table. */
    char *old_path = NULL;
    CfsInode old_raw;
    memset(&old_raw, 0, sizeof old_raw);
    if (!is_new) { old_path = e->path; old_raw = e->raw; }

    if (is_new) {
        InodeEntry *na = realloc(c->inodes, (c->inode_count + 1) * sizeof(InodeEntry));
        if (!na) { ok = 0; }
        else { c->inodes = na; e = &c->inodes[c->inode_count]; c->inode_count++; }
    }
    if (!ok) {
        for (uint32_t b = 0; b < n_blocks; b++) free(blks[b].data);
        free(blks); return -1;
    }
    memset(e, 0, sizeof(*e));
    if (inode_grow_blocks(e, n_blocks) != 0) {
        for (uint32_t b = 0; b < n_blocks; b++) free(blks[b].data);
        free(blks);
        if (!is_new) { e->path = old_path; e->raw = old_raw; }
        else c->inode_count--;
        return -1;
    }
    e->path = strdup(path);
    if (!e->path) {
        for (uint32_t b = 0; b < n_blocks; b++) free(blks[b].data);
        free(blks);
        inode_clear_blocks(e);
        if (!is_new) { e->path = old_path; e->raw = old_raw; }
        else c->inode_count--;
        return -1;
    }

    /* Write blocks sequentially */
    uint64_t cur_off = c->append_off;
    for (uint32_t b = 0; b < n_blocks; b++) {
        if (cfs_pw(c, blks[b].data, blks[b].cl, (off_t)cur_off) != (ssize_t)blks[b].cl) {
            ok = 0; break;
        }
        e->raw.blocks[b].offset    = cur_off;
        e->raw.blocks[b].comp_size = (uint32_t)blks[b].cl;
        e->raw.blocks[b].orig_size = (uint32_t)(b < n_blocks - 1 ? CFS_BLOCK_SPLIT
                                          : size - (size_t)b * CFS_BLOCK_SPLIT);
        cur_off += blks[b].cl;
    }

    for (uint32_t b = 0; b < n_blocks; b++) free(blks[b].data);
    free(blks);

    if (!ok) {
        free(e->path);
        inode_clear_blocks(e);
        if (!is_new) { e->path = old_path; e->raw = old_raw; }
        else c->inode_count--;
        return -1;
    }
    free(old_path);
    free(old_raw.blocks);

    /* Advance the append cursor past the blocks just written.  cfs_sync()
     * flushes pending @store bytes *before* it writes the inode table, and it
     * appends them through this cursor: leaving it at the old position made
     * the store slab land on top of the block appended here, which broke both
     * the block and (once the block table pointed at the overwritten header)
     * the container's ability to open at all.  Every other appender
     * (store_append, dedup_write_table, truncate, gc) already moves it. */
    c->append_off = cur_off;

    e->raw.orig_size   = size;
    e->raw.mtime       = inode_mtime(c);
    e->raw.mode        = CFS_MODE_FILE;
    e->raw.path_len    = (uint16_t)strlen(path);
    e->raw.block_count = n_blocks;

    return cfs_sync(c);
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_pack — import a local file into the container.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_pack(CFS *c, const char *cfs_path, const char *local_path) {
    if (!c || !cfs_path || !local_path) return -1;
    int lfd = open(local_path, O_RDONLY);
    if (lfd < 0) return -1;
    struct stat st;
    if (fstat(lfd, &st) != 0) { close(lfd); return -1; }
    off_t end = lseek(lfd, 0, SEEK_END);
    if (end < 0 || end > 0x7FFFFFFF) { close(lfd); return -1; }
    size_t sz = (size_t)end;
    /* An empty file still needs an entry: cfs_write(path, "", 0) touches it. */
    if (sz == 0) {
        int rc = cfs_write(c, cfs_path, "", 0);
        if (rc == 0) cfs_utimens(c, cfs_path, (uint64_t)st.st_atime, (uint64_t)st.st_mtime);
        close(lfd);
        return rc;
    }
    uint8_t *buf = malloc(sz);
    if (!buf) { close(lfd); return -1; }
    if (pread(lfd, buf, sz, 0) != (ssize_t)sz) { free(buf); close(lfd); return -1; }
    close(lfd);
    int rc = cfs_write(c, cfs_path, buf, sz);
    if (rc == 0) cfs_utimens(c, cfs_path, (uint64_t)st.st_atime, (uint64_t)st.st_mtime);
    free(buf);
    return rc;
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_mkdir — create an empty directory entry.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_mkdir(CFS *c, const char *path) {
    if (!c || !(c->flags & CFS_RDWR) || !path || !*path) return -1;
    char nb[1024];
    path = norm_path(path, nb, sizeof nb);
    /* Check for existing entry (file or dir) */
    if (lu(c, path)) { errno = EEXIST; return -1; }

    InodeEntry *na = realloc(c->inodes, (c->inode_count + 1) * sizeof(InodeEntry));
    if (!na) return -1;
    c->inodes = na;
    InodeEntry *e = &c->inodes[c->inode_count];
    memset(e, 0, sizeof(*e));
    e->path = strdup(path);
    if (!e->path) return -1;
    c->inode_count++;

    e->raw.orig_size   = 0;
    e->raw.mtime       = inode_mtime(c);
    e->raw.mode        = CFS_MODE_DIR;
    e->raw.path_len    = (uint16_t)strlen(path);
    inode_clear_blocks(e);

    return cfs_sync(c);
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_unlink — remove a file or empty directory entry.
   Blocks are orphaned; a future cfs_compact can reclaim them.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_unlink(CFS *c, const char *path) {
    if (!c || !(c->flags & CFS_RDWR) || !path) return -1;
    char nb[1024];
    path = norm_path(path, nb, sizeof nb);

    for (uint32_t i = 0; i < c->inode_count; i++) {
        if (c->inodes[i].path && !strcmp(c->inodes[i].path, path)) {
            /* Refuse to remove non-empty directory */
            if (c->inodes[i].raw.mode == CFS_MODE_DIR) {
                /* Check if any file has this dir as a prefix */
                size_t plen = strlen(path);
                for (uint32_t j = 0; j < c->inode_count; j++) {
                    if (i == j || !c->inodes[j].path) continue;
                    if (!strncmp(c->inodes[j].path, path, plen) &&
                        c->inodes[j].path[plen] == '/') {
                        errno = ENOTEMPTY;
                        return -1;
                    }
                }
            }
            /* A medium is a device, not a file: removing the entry would
             * orphan its whole extent (compact cannot reclaim it while an
             * XIP medium pins the container).  The CLI refuses as well; the
             * guard lives here so library callers get the same answer. */
            if (c->inodes[i].raw.mode == CFS_MODE_FLASH) {
                errno = EINVAL;
                return -1;
            }
            /* The table cache is keyed by path.  If it still names this path,
             * drop it: the entry is going away, so its edits (dirty or not)
             * are irrelevant — and a later entry created under the same name
             * (unlink "a" + rename "b" -> "a") would otherwise be read
             * through the deleted file's table and return its content. */
            if (c->dt_path && !strcmp(c->dt_path, path)) dedup_cache_drop(c);
            /* Finish any buffered work before mutating the table.  cfs_sync()
             * below would otherwise be the first place the pending @store
             * bytes are attempted, and a quota refusal there came *after* the
             * entry had been removed in memory — and, when store_ensure()
             * still synced, after a nested sync had committed the removal to
             * disk — so the call reported failure for a change already
             * applied.  A refusal here leaves memory and disk untouched. */
            if ((c->pend_n || c->dt_dirty || c->dirty) && cfs_sync(c) != 0)
                return -1;
            /* Free and shift remaining entries.  The removed entry's block
             * table has to go too: the memmove overwrites the slot without
             * freeing what it held, which leaked one block array per unlink
             * (the ASan run of cfs_dir_test is what found it).  The tail slot
             * the memmove leaves behind is a duplicate of the last live entry
             * and sits past inode_count, so it is never freed twice. */
            free(c->inodes[i].path);
            free(c->inodes[i].raw.blocks);
            if (i < c->inode_count - 1)
                memmove(&c->inodes[i], &c->inodes[i + 1],
                        (c->inode_count - i - 1) * sizeof(InodeEntry));
            c->inode_count--;
            return cfs_sync(c);
        }
    }
    errno = ENOENT;
    return -1;
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_truncate — truncate or extend a file.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_truncate(CFS *c, const char *path, uint64_t size) {
    if (!c || !(c->flags & CFS_RDWR) || !path) return -1;
    InodeEntry *e = lu(c, path);
    if (!e) return -1;

    /* Only a file and a reference table have a truncatable length.  DIR,
     * SYMLINK and FLASH must fail even when the requested size happens to
     * equal the entry's size: the old early return below reported success
     * for those, and for a medium that "success" looked like a truncate. */
    if (e->raw.mode != CFS_MODE_FILE && e->raw.mode != CFS_MODE_DEDUP) {
        errno = EINVAL;
        return -1;
    }

    if (size == e->raw.orig_size) return 0;

    /* A reference table is trimmed in place: refs past the new end are
     * dropped and the one straddling it is shortened.  What is cut off were
     * only references into @store, so nothing has to be written there; those
     * bytes become dead and GC reclaims them later.  Extending past the old
     * end leaves a hole, which the read path already returns as zeros. */
    if (e->raw.mode == CFS_MODE_DEDUP) {
        if (dt_load(c, e) != 0) return -1;
        uint32_t w = 0;
        for (uint32_t i = 0; i < c->dt.n; i++) {
            CfsRef r = c->dt.v[i];
            if (r.logical >= size) break;
            if (r.logical + r.length > size) r.length = size - r.logical;
            c->dt.v[w++] = r;
        }
        c->dt.n = w;
        c->dt.logical_size = size;
        c->dt_dirty = 1;
        e->raw.orig_size = size;
        e->raw.mtime = inode_mtime(c);
        return cfs_sync(c);
    }

    if (e->raw.mode != CFS_MODE_FILE) { errno = EINVAL; return -1; }

    if (size == 0) {
        e->raw.orig_size   = 0;
        e->raw.block_count = 0;
        e->raw.mtime       = inode_mtime(c);
        inode_clear_blocks(e);
        return cfs_sync(c);
    }

    /* Growing a multi-block file only moves the end: the read path returns
     * the hole as zeros, so no block changes.  (The truncation code below
     * treats the leftover `rem` as a within-block length; on growth that
     * value is the number of bytes past the old end, and recompressing the
     * last block down to it silently threw its tail away.)  Single-block and
     * empty files go through the decompress/extend path just below, which
     * materialises the zeros. */
    if (e->raw.block_count >= 2) {
        uint64_t old_total = 0;
        for (uint32_t b = 0; b < e->raw.block_count; b++)
            old_total += e->raw.blocks[b].orig_size;
        if (size >= old_total) {
            e->raw.orig_size = size;
            e->raw.mtime = inode_mtime(c);
            return cfs_sync(c);
        }
    }

    /* For single-block files, decompress → truncate/extend → recompress */
    if (e->raw.block_count <= 1) {
        void *old = NULL; size_t osz = e->raw.orig_size;
        if (e->raw.block_count == 1) {
            old = malloc(osz);
            if (!old) return -1;
            if (cfs_read(c, path, old, osz, 0) != (ssize_t)osz) {
                free(old); return -1;
            }
        }
        void *nb = malloc(size);
        if (!nb) { free(old); return -1; }
        size_t cp = size < osz ? size : osz;
        if (old && cp > 0) memcpy(nb, old, cp);
        if (size > cp) memset((uint8_t*)nb + cp, 0, size - cp);
        free(old);
        int r = cfs_write(c, path, nb, size);
        free(nb);
        return r;
    }

    /* Multi-block: truncation — shrink to fit */
    uint64_t rem = size;
    uint32_t keep = 0;
    for (uint32_t b = 0; b < e->raw.block_count && rem > 0; b++) {
        keep++;
        if (rem <= e->raw.blocks[b].orig_size) break;
        rem -= e->raw.blocks[b].orig_size;
    }

    /* Recompress the last kept block if truncated mid-block */
    if (keep > 0 && rem < (uint64_t)e->raw.blocks[keep - 1].orig_size) {
        uint64_t lb_off = 0;
        for (uint32_t b = 0; b < keep - 1; b++)
            lb_off += e->raw.blocks[b].orig_size;
        uint8_t *lb = malloc(e->raw.blocks[keep - 1].orig_size);
        if (!lb) return -1;
        if (cfs_read(c, path, lb, e->raw.blocks[keep - 1].orig_size,
                     (off_t)lb_off) != (ssize_t)e->raw.blocks[keep - 1].orig_size) {
            free(lb); return -1;
        }
        /* Compress the surviving prefix the way this container stores blocks
         * — raw when the container is raw, compressed otherwise. */
        size_t cl = 0;
        uint8_t *comp = NULL;
        if (block_hole_pack(c, lb, (size_t)rem, &comp, &cl, cfs_block_policy(e->path)) != 0) { free(lb); return -1; }
        free(lb);
        CfsBlock *lb_blk = &e->raw.blocks[keep - 1];
        if (cl <= lb_blk->comp_size) {
            if (cfs_pw(c, comp, cl, (off_t)lb_blk->offset) != (ssize_t)cl) {
                free(comp); return -1;
            }
        } else {
            /* Compressed size is not monotonic in length: a prefix can cost
             * more than the whole block, because the codec picks its mode
             * (stride, delta, hex folding, BWT, reference) from the entire
             * content.  Writing the longer payload in place ran over whatever
             * followed — for `@block` that is another file's reference table
             * and store slab, and the container stopped opening at all while
             * truncate still returned success.  Append it and move the block
             * instead; the old bytes stay as garbage for compact to reclaim. */
            off_t wo = (off_t)c->append_off;
            if (cfs_pw(c, comp, cl, wo) != (ssize_t)cl) { free(comp); return -1; }
            lb_blk->offset = (uint64_t)wo;
            c->append_off = (uint64_t)wo + cl;
        }
        lb_blk->comp_size = (uint32_t)cl;
        lb_blk->orig_size = (uint32_t)rem;
        free(comp);
    }

    e->raw.block_count = keep;
    e->raw.orig_size   = size;
    e->raw.mtime       = inode_mtime(c);
    return cfs_sync(c);
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_symlink — create a symbolic link.
   Target is stored as raw inline data.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_symlink(CFS *c, const char *target, const char *linkpath) {
    if (!c || !(c->flags & CFS_RDWR) || !target || !linkpath) return -1;
    if (lu(c, linkpath)) { errno = EEXIST; return -1; }

    size_t tl = strlen(target);
    if (tl > 4095) return -1;

    InodeEntry *na = realloc(c->inodes, (c->inode_count + 1) * sizeof(InodeEntry));
    if (!na) return -1;
    c->inodes = na;
    InodeEntry *e = &c->inodes[c->inode_count];
    memset(e, 0, sizeof(*e));
    e->path = strdup(linkpath);
    if (!e->path) return -1;
    c->inode_count++;

    /* Store target string as a single uncompressed (RAW) block for simplicity */
    off_t wo = (off_t)c->append_off;
    size_t sl_cl = 0;
    uint8_t *sl_blk = raw_block_build(target, tl, &sl_cl);
    if (!sl_blk) { free(e->path); c->inode_count--; return -1; }
    if (cfs_pw(c, sl_blk, sl_cl, wo) != (ssize_t)sl_cl) {
        free(sl_blk); free(e->path); c->inode_count--; return -1;
    }
    free(sl_blk);
    /* Same cursor discipline as every other appender (see cfs_write). */
    c->append_off = (uint64_t)wo + sl_cl;

    e->raw.orig_size   = tl;
    e->raw.mtime       = inode_mtime(c);
    e->raw.mode        = CFS_MODE_SYMLINK;
    e->raw.path_len    = (uint16_t)strlen(linkpath);
    if (inode_grow_blocks(e, 1) != 0) { free(e->path); c->inode_count--; return -1; }
    e->raw.blocks[0].offset    = (uint64_t)wo;
    e->raw.blocks[0].comp_size = (uint32_t)sl_cl;   /* includes the v8 CRC trailer */
    e->raw.blocks[0].orig_size = (uint32_t)tl;
    return cfs_sync(c);
}

/* ── Read symlink target ────────────────────────────────────── */
ssize_t cfs_readlink(CFS *c, const char *path, char *buf, size_t bufsiz) {
    InodeEntry *e = lu(c, path);
    if (!e || e->raw.mode != CFS_MODE_SYMLINK) return -1;
    if (bufsiz == 0) return 0;
    ssize_t n = cfs_read(c, path, buf, bufsiz, 0);
    if (n > 0 && (size_t)n < bufsiz) buf[n] = 0;
    return n;
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_rename — rename/move a file or directory within the container.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_rename(CFS *c, const char *oldpath, const char *newpath) {
    if (!c || !(c->flags & CFS_RDWR) || !oldpath || !newpath) return -1;
    char nb[1024];
    newpath = norm_path(newpath, nb, sizeof nb);
    InodeEntry *e = lu(c, oldpath);
    if (!e) { errno = ENOENT; return -1; }
    if (lu(c, newpath)) { errno = EEXIST; return -1; }
    /* The "@flash." prefix and the tag are what cfs_flash_open() resolves;
     * renaming the entry (or a file onto it) would leave a medium that no
     * longer answers to its tag. */
    if (e->raw.mode == CFS_MODE_FLASH) { errno = EINVAL; return -1; }

    /* Pending reference-table edits are found by the path the cache was
     * loaded under.  Renaming first would make dedup_table_flush() look the
     * old name up, find nothing and silently discard the edits — so flush
     * before the path changes.  Doing it first also means the sync at the end
     * has only metadata left to write, so a quota refusal cannot come after
     * the rename has been applied (and committed by store_ensure's nested
     * sync) while this call reports failure. */
    if ((c->pend_n || c->dt_dirty || c->dirty) && cfs_sync(c) != 0) return -1;
    /* The flush can create @store and realloc the inode array. */
    e = lu(c, oldpath);
    if (!e) { errno = ENOENT; return -1; }
    /* Any cached table is keyed by a name this call changes (for a directory,
     * a whole prefix of names); let the next access reload from disk. */
    if (c->dt_path) dedup_cache_drop(c);

    size_t opl = strlen(oldpath), npl = strlen(newpath);
    int is_dir = (e->raw.mode == CFS_MODE_DIR);

    /* Update renamed entry */
    free(e->path);
    e->path = strdup(newpath);
    if (!e->path) return -1;
    e->raw.path_len = (uint16_t)npl;
    e->raw.mtime    = inode_mtime(c);

    /* If directory, cascade rename all children */
    if (is_dir) {
        for (uint32_t i = 0; i < c->inode_count; i++) {
            if (!c->inodes[i].path) continue;
            if (!strncmp(c->inodes[i].path, oldpath, opl) &&
                c->inodes[i].path[opl] == '/') {
                size_t rest = strlen(c->inodes[i].path + opl);
                char *np = malloc(npl + rest + 1);
                if (!np) return -1;
                memcpy(np, newpath, npl);
                memcpy(np + npl, c->inodes[i].path + opl, rest + 1);
                free(c->inodes[i].path);
                c->inodes[i].path = np;
                c->inodes[i].raw.path_len = (uint16_t)(npl + rest);
            }
        }
    }
    return cfs_sync(c);
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_utimens — set access and modification times.
   (atime stored only in v3+ format; here only mtime persisted)
   ═══════════════════════════════════════════════════════════════════ */
int cfs_utimens(CFS *c, const char *path, uint64_t atime, uint64_t mtime) {
    (void)atime;
    if (!c || !(c->flags & CFS_RDWR) || !path) return -1;
    InodeEntry *e = lu(c, path);
    if (!e) { errno = ENOENT; return -1; }
    e->raw.mtime = mtime;
    return cfs_sync(c);
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_compact — reclaim orphaned blocks by rewriting active data
   sequentially into a temporary file, then atomically rename.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_compact(CFS *c) {
    if (c && c->ood && cfs_ood_flush(c) != 0) return -1;
    if (!c || !(c->flags & CFS_RDWR)) return -1;

    /* A medium created with F_XIP promises its extent never moves: a consumer
     * may hold a mapping of it, and the extent's file offset is part of the
     * contract.  Compacting rebuilds the whole file at new offsets, so any
     * such medium forbids the pass.  (A medium without the flag is an image
     * sitting in an ordinary container and is copied verbatim below.) */
    if (cfs_flash_any_xip(c)) { errno = EOPNOTSUPP; return -1; }
    /* A live flash handle owns a dup of the old fd and a snapshot of the
     * extent offset.  Compaction renames a new file into place, so those
     * would silently point at the unlinked inode: writes would "succeed"
     * and then be invisible.  Refuse instead. */
    if (c->flash_ref && c->flash_ref->n) { errno = EBUSY; return -1; }
    /* A previous compact may have lost the lock to a racing opener;
     * rewriting the file without it is exactly what the lock exists
     * to prevent. */
    if (!c->locked && cfs_lock(c) != 0) { errno = EBUSY; return -1; }

    /* The copy below reads blocks back through the file descriptor, so a
     * bulk-mode handle that still holds store bytes or an unwritten table in
     * memory has to land them first. */
    if ((c->pend_n || c->dirty) && cfs_sync(c) != 0) return -1;

    /* The rebuilt copy and the container are both on disk while this runs,
     * so compact needs transient double space.  Refuse up front rather than
     * filling the host — a container sitting at its quota has no room for
     * its own replacement. */
    if (c->phys_limit && cfs_physical_used(c) > c->phys_limit / 2) {
        errno = ENOSPC;
        return CFS_ENOSPC;
    }

    /* The scratch file has to sit NEXT TO the container: rename() is only
     * atomic within one filesystem, and /tmp is a different one on most
     * systems — where this used to either fail with EXDEV at the very end,
     * after copying everything, or try to hold the whole container in a
     * RAM-backed tmpfs. */
    char tmp[4096];
    if (strlen(c->cpath) + 12 >= sizeof(tmp)) return -1;
    snprintf(tmp, sizeof(tmp), "%s.cmpXXXXXX", c->cpath);
    int tfd = mkstemp(tmp);
    if (tfd < 0) return -1;

    /* Walk inodes, copy active blocks to temp file.  The rebuilt container
     * uses the v3 layout: the slot region is reserved, data starts after it.
     *
     * New offsets go into a side array and are published only after the
     * rename succeeds.  Rewriting them in place meant any failure in this
     * pass left the live inode table pointing into the temporary file, which
     * is then unlinked — later reads would take bytes from the wrong file. */
    uint64_t cur_off = CFS_SB_REGION;
    size_t total_blocks = 0;
    for (uint32_t i = 0; i < c->inode_count; i++)
        total_blocks += c->inodes[i].raw.block_count;
    uint64_t *new_off = malloc((total_blocks ? total_blocks : 1) * sizeof(uint64_t));
    if (!new_off) { close(tfd); unlink(tmp); return -1; }
    size_t k = 0;
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        int copyable = e->path && e->raw.mode != CFS_MODE_DIR;
        for (uint32_t b = 0; b < e->raw.block_count; b++) {
            CfsBlock *bl = &e->raw.blocks[b];
            if (!copyable) { new_off[k++] = bl->offset; continue; }
            /* A flash extent is one contiguous raw range: align its start to
             * the format's 4 KiB boundary and copy orig_size bytes verbatim.
             * Its comp_size is 0 (the raw marker), so the generic path below
             * would skip it and lose the whole medium. */
            if (e->raw.mode == CFS_MODE_FLASH) {
                uint64_t falign = cfs_flash_align();
                cur_off = (cur_off + falign - 1) & ~(falign - 1);
                uint64_t span = bl->orig_size, done = 0;
                uint8_t *bounce = malloc(1024 * 1024);
                if (!bounce) { free(new_off); close(tfd); unlink(tmp); return -1; }
                while (done < span) {
                    size_t n = span - done < 1024 * 1024 ? (size_t)(span - done)
                                                         : 1024 * 1024;
                    if (pread(c->fd, bounce, n, (off_t)(bl->offset + done)) != (ssize_t)n ||
                        pwrite(tfd, bounce, n, (off_t)(cur_off + done)) != (ssize_t)n) {
                        free(bounce); free(new_off); close(tfd); unlink(tmp); return -1;
                    }
                    done += n;
                }
                free(bounce);
                new_off[k++] = cur_off;
                cur_off += span;
                continue;
            }
            if (bl->comp_size == 0) { new_off[k++] = bl->offset; continue; }
            uint8_t *blk = malloc(bl->comp_size);
            if (!blk) { free(new_off); close(tfd); unlink(tmp); return -1; }
            if (pread(c->fd, blk, bl->comp_size, (off_t)bl->offset) !=
                (ssize_t)bl->comp_size) {
                free(blk); free(new_off); close(tfd); unlink(tmp); return -1;
            }
            if (pwrite(tfd, blk, bl->comp_size, (off_t)cur_off) !=
                (ssize_t)bl->comp_size) {
                free(blk); free(new_off); close(tfd); unlink(tmp); return -1;
            }
            free(blk);
            new_off[k++] = cur_off;
            cur_off += bl->comp_size;
        }
    }
    if (k != total_blocks) { free(new_off); close(tfd); unlink(tmp); return -1; }

    /* Write inode table */
    size_t ts = 0;
    for (uint32_t i = 0; i < c->inode_count; i++)
        ts += CFS_INODE_FIXED_SIZE + (size_t)c->inodes[i].raw.block_count * 16
            + c->inodes[i].raw.path_len;
    uint8_t *tab = calloc(1, ts ? ts : 1);
    if (!tab) { free(new_off); close(tfd); unlink(tmp); return -1; }
    uint8_t *op = tab;
    size_t j = 0;
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        wr64(op, e->raw.orig_size); op += 8;
        wr64(op, e->raw.mtime);     op += 8;
        wr16(op, e->raw.mode);      op += 2;
        wr16(op, e->raw.path_len);  op += 2;
        wr32(op, e->raw.block_count); op += 4;
        for (uint32_t b = 0; b < e->raw.block_count; b++) {
            wr64(op, new_off[j++]);  op += 8;
            wr32(op, e->raw.blocks[b].comp_size);  op += 4;
            wr32(op, e->raw.blocks[b].orig_size);  op += 4;
        }
        memcpy(op, e->path, e->raw.path_len);
        op += e->raw.path_len;
    }
    off_t inode_off = (off_t)cur_off;
    if (pwrite(tfd, tab, ts, inode_off) != (ssize_t)ts) {
        free(tab); free(new_off); close(tfd); unlink(tmp); return -1;
    }
    free(tab);

    /* Both slots describe the table just written; the higher sequence wins,
     * so a torn rewrite of either one still leaves the other usable.  The
     * rename below is atomic, so a crash during this whole pass leaves the
     * old container untouched. */
    {
        CfsSuperBlock nsb;
        memset(&nsb, 0, sizeof nsb);
        memcpy(nsb.magic, CFS_MAGIC, 8);
        nsb.version      = CFS_VERSION;
        nsb.inode_offset = (uint64_t)inode_off;
        nsb.inode_size   = (uint32_t)ts;
        nsb.file_count   = c->inode_count;
        nsb.created_at   = (uint64_t)time(NULL);
        nsb.flags        = c->sb.flags;   /* keep RAW containers self-describing */
        for (int slot = 0; slot < CFS_SB_SLOTS; slot++) {
            uint8_t rec[CFS_SB_REC_SIZE];
            cfs_sb_encode(rec, &nsb, (uint32_t)slot + 1);
            if (pwrite(tfd, rec, sizeof rec,
                       (off_t)slot * CFS_SB_SLOT_SIZE) != (ssize_t)sizeof rec) {
                free(new_off); close(tfd); unlink(tmp); return -1;
            }
        }
    }
    if (fsync(tfd) != 0) { free(new_off); close(tfd); unlink(tmp); return -1; }

    /* Atomic replace: rename temp over original */
    /* Get original path from /proc/self/fd since we only have fd */
    char proc_path[64], orig_path[1024];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", c->fd);
    ssize_t rl = readlink(proc_path, orig_path, sizeof(orig_path) - 1);
    if (rl < 0) { free(new_off); close(tfd); unlink(tmp); return -1; }
    orig_path[rl] = 0;

    /* Close old fd before rename */
    close(c->fd);
    close(tfd);

    if (rename(tmp, orig_path) != 0) {
        /* Try to reopen old file; the lock was on the old inode and is still
         * held by the closed fd's open file description only until close, so
         * take it again on the reopened one. */
        c->fd = open(orig_path, O_RDWR);
        if (c->fd >= 0 && c->locked) {
            c->locked = 0;
            cfs_lock(c);          /* best effort: the caller gets -1 anyway */
        }
        unlink(tmp);
        free(new_off);
        return -1;
    }

    /* Reopen the compacted file */
    c->fd = open(orig_path, O_RDWR);
    if (c->fd < 0) { free(new_off); return -1; }

    /* The rename made the rebuilt file live; publish its block offsets now. */
    {
        size_t a = 0;
        for (uint32_t i = 0; i < c->inode_count; i++)
            for (uint32_t b = 0; b < c->inodes[i].raw.block_count; b++)
                c->inodes[i].raw.blocks[b].offset = new_off[a++];
    }
    free(new_off);

    /* The disk is already the compacted file at this point, so update the
     * in-memory layout BEFORE trying to re-lock: if the lock is lost to a
     * racing writer, the handle must still describe the file it now has,
     * not a pre-compact layout with post-compact bytes. */
    memcpy(c->sb.magic, CFS_MAGIC, 8);
    c->sb.version      = CFS_VERSION;
    c->sb.inode_offset = (uint64_t)inode_off;
    c->sb.inode_size   = (uint32_t)ts;
    c->sb.file_count   = c->inode_count;
    c->sb.created_at   = (uint64_t)time(NULL);
    /* Slot 0 was written last (sequence 2); both point at the same table, so
     * the next commit cannot reuse either region and appends instead. */
    c->sb_slot = 0;
    c->sb_seq = CFS_SB_SLOTS;
    for (int i = 0; i < CFS_SB_SLOTS; i++) {
        c->slot_off[i]  = (uint64_t)inode_off;
        c->slot_size[i] = (uint32_t)ts;
        c->slot_valid[i] = 1;
    }
    c->append_off = (uint64_t)inode_off + ts;
    if (c->append_off < CFS_SB_REGION) c->append_off = CFS_SB_REGION;
    c->legacy = 0;

    /* rename() replaced the inode the flock was taken on, so the old lock now
     * protects an unlinked file.  Take it again on the new one.  The handle
     * is consistent either way (the state above describes the file on disk);
     * losing the race is reported so the caller does not assume exclusivity. */
    if (c->locked) {
        c->locked = 0;
        if (cfs_lock(c) != 0) return -1;
    }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════
   cfs_unpack — extract a file from the container to the local
   filesystem.  Creates intermediate directories as needed.
   ═══════════════════════════════════════════════════════════════════ */
int cfs_unpack(CFS *c, const char *cfs_path, const char *local_path) {
    if (!c || !cfs_path || !local_path) return -1;

    /* Read the file data */
    size_t size;
    void *data = cfs_read_all(c, cfs_path, &size);
    if (!data) return -1;

    /* Create intermediate directories */
    char dir[4096];
    strncpy(dir, local_path, sizeof(dir) - 1);
    dir[sizeof(dir) - 1] = 0;
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = 0;
        /* Walk path, creating directories */
        char *p = dir;
        if (*p == '/') p++; /* skip leading / */
        while (*p) {
            char *next = strchr(p, '/');
            if (next) *next = 0;
            mkdir(dir, 0755);
            if (next) *next = '/', p = next + 1;
            else p += strlen(p);
        }
    }

    /* Write the file */
    FILE *f = fopen(local_path, "wb");
    if (!f) { free(data); return -1; }
    size_t nw = fwrite(data, 1, size, f);
    fclose(f);
    free(data);
    if (nw != size) { unlink(local_path); return -1; }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════
   Block Device Layer — exposes the container as a linear byte range
   backed by CPEnc-compressed 64MB chunks.  Uses an internal "@block"
   file entry;  no separate format layer required.
   ═══════════════════════════════════════════════════════════════════ */

#define BLOCK_PATH "@block"

static void block_sizefile(CFS *c, uint64_t sz) {
    /* Directly set a file's inode to the given size with zero blocks.
     * The next write will create real data blocks on demand. */
    InodeEntry *e = lu(c, BLOCK_PATH);
    if(!e) return;
    e->raw.orig_size = sz;
    inode_clear_blocks(e);
    e->raw.mtime = inode_mtime(c);
    cfs_sync(c);
}

static int block_ensure(CFS *c, uint64_t minsz) {
    InodeEntry *e = lu(c, BLOCK_PATH);
    if(e) {
        if(minsz > e->raw.orig_size) block_sizefile(c, minsz);
        return 0;
    }
    return cfs_write(c, BLOCK_PATH, NULL, 0);
}

static ssize_t cfs_block_read_impl(CFS *c, void *buf, size_t size, off_t offset) {
    if(!c||!buf||size==0) return -1;
    /* Create the entry if it is missing, but never grow the device: a read
     * must not mutate the container.  The zero-fill below already covers
     * every unwritten byte, so the grow this used to do was pure side
     * effect — and it meant a guest probing past the end of its disk (which
     * is ordinary behaviour) silently resized it. */
    if(block_ensure(c, 0)!=0) return -1;
    if(offset<0) return -1;
    InodeEntry *e = lu(c, BLOCK_PATH);
    if(!e) return -1;
    /* Return zeros for sparse regions beyond written data */
    size_t total = 0; ssize_t nr;
    while(total < size) {
        nr = cfs_read(c, BLOCK_PATH, (uint8_t*)buf+total,
                       size-total, (off_t)((uint64_t)offset+total));
        if(nr < 0) return total > 0 ? (ssize_t)total : -1;
        if(nr == 0) break;
        total += (size_t)nr;
    }
    /* Zero-fill trailing sparse */
    if(total < size) {
        if (__builtin_expect(g_tr_state == 2, 0) && c == g_tr_handle)
            g_tr_zero += (uint64_t)(size-total);
        memset((uint8_t*)buf+total, 0, size-total), total=size;
    }
    return (ssize_t)total;
}

/* Trace wrapper: one cached load when the trace is off, one line when it is
 * on.  The body is untouched apart from the byte counters, so results and
 * errno are exactly those of the untraced call. */
ssize_t cfs_block_read(CFS *c, void *buf, size_t size, off_t offset) {
    if (c && c->ood) return cfs_ood_read(c, buf, size, offset);
    if (__builtin_expect(g_tr_state == 1, 1))
        return cfs_block_read_impl(c, buf, size, offset);
    if (g_tr_state == 0) { int saved = errno; cfs_tr_init(); errno = saved; }
    if (g_tr_state != 2)
        return cfs_block_read_impl(c, buf, size, offset);
    g_tr_slice = g_tr_decode = g_tr_zero = g_tr_dedup = 0;
    g_tr_handle = c;
    ssize_t ret = cfs_block_read_impl(c, buf, size, offset);
    cfs_tr_emit_read(offset, size, (long long)ret, cfs_tr_path(ret));
    g_tr_handle = NULL;
    return ret;
}

#define BLOCK_CHUNK (8u << 20)   /* 8MB compression unit: bounds RMW cost */
/* Appends at or above this size get their own block instead of extending the
 * previous one (see the pad == 0 branch); below it, small writes keep filling
 * the block, which is what keeps a 4KB-at-a-time writer at one entry per 8MB
 * rather than one entry per write. */
#define APPEND_OWN_BLOCK (1u << 20)
/* Largest zero gap one write may materialise.  Block layout is gap-free, so
 * writing at the end of a sparse device first fills every byte before it with
 * zero blocks (chunked, and they compress to almost nothing).  That work is
 * proportional to the gap, so a container that merely declares a huge device
 * size must not be able to force an unbounded fill — but the gap is also the
 * whole device size for the GPT live layout, which writes its backup table at
 * the last LBA.  64GiB covers the disk images cfs targets (the spec asks for
 * at least 8GiB) while bounding the fill to 8192 chunk-sized zero blocks. */
#define BLOCK_MAX_PAD (64ULL << 30)
#define PEND_MAX 128              /* pending-patch slots per write (<=2 touched) */
/* Sentinel for "this pending entry is a new block, not a patch".
 * It used to be PEND_MAX, which is also a perfectly ordinary block index: once
 * a container held 129 blocks (1GB at 8MB a block), patching block 128 was read
 * back as "new block" and the append pass wrote one entry past the table
 * (found by `cfs-tool mkfs ext4 1200M`, a heap overflow of 8 bytes). */
#define PEND_NEW ((uint32_t)-1)

/* ── Block-write path: block-granular patching ───────────────────
 * Random writes touch only the blocks they overlap (decompress →
 * patch → recompress → rewrite in place, or append if the recompressed
 * payload grew).  The format's read path locates blocks by prefix sum
 * of orig_size, so block layout is kept gap-free: writes beyond the
 * current data end zero-pad the gap (zeros compress to almost nothing),
 * and a write exactly at the data end extends the last block in place.
 * Falls back to whole-file RMW only when CFS_BLOCK_SANITY (65536 blocks)
 * would be exceeded. */

/* Logical (file-coordinate) start of block b, assuming ordered blocks. */
static uint64_t block_blk_start(const InodeEntry *e, uint32_t b) {
    uint64_t acc = 0;
    for (uint32_t i = 0; i < b && i < e->raw.block_count; i++)
        acc += e->raw.blocks[i].orig_size;
    return acc;
}

/* Patch block b: overlap [po,pe) from src[po-w0, pe-w0), and optionally
 * extend it by ext bytes appended past its current end (last block only —
 * growing a middle block would shift every later block's implied offset).
 * Shrinking recompression rewrites in place; growth is staged for the
 * unified append pass.  Block layout stays contiguous: the read path
 * locates blocks by prefix sum of orig_size, so holes cannot exist. */
static int block_patch(CFS *c, InodeEntry *e, uint32_t b, const uint8_t *src,
                       uint64_t w0, uint64_t po, uint64_t pe, size_t ext,
                       uint8_t *pend_data[], uint32_t pend_idx[], size_t pend_cl[], size_t pend_orig[], int *np) {
    CfsBlock *blk = &e->raw.blocks[b];
    /* The device layer never makes a block larger than BLOCK_CHUNK, and
     * orig_size comes from the inode table: a corrupt table can declare a
     * 256MB block, and patching it allocates, decompresses and recompresses
     * that much — fuzzing found an 8.5-second write from a 746-byte
     * container.  Reject anything the chunking discipline could not have
     * produced. */
    if (blk->orig_size > CFS_BLOCK_MAX) return -1;
    uint32_t olen = blk->orig_size;
    /* ext is the tail of the caller's write.  nolen is 32-bit, so an ext
     * past the ceiling wraps it and the copy below then writes past dec:
     * the write is bounded in size, not in the arithmetic. */
    if (ext > CFS_BLOCK_MAX || (uint64_t)olen + ext > CFS_BLOCK_MAX) return -1;
    uint32_t nolen = olen + (uint32_t)ext;
    uint64_t bo = block_blk_start(e, b);
    size_t clen = (size_t)(pe - po);

    /* Ask the block's own header what it is: the CFS_RAW handle flag only
     * says how new writes will be stored, so a compressed block can sit in a
     * container opened raw (and vice versa). */
    int has_table = 0;
    int raw = block_raw_probe(c, blk, &has_table);

    /* Verbatim block that keeps its size: write the slice in place, then
     * bring both checksums up to date — each costs the slice, not the block:
     *   - the whole-block CRC moves by the delta formula (affine CRC), so a
     *     full-block read still verifies;
     *   - the slice-table entries of the pieces the write touched are
     *     recomputed from those pieces alone, so a slice read still verifies.
     * Growing a block (ext) keeps the decode path below. */
    if (raw == 0 && ext == 0 && clen > 0) {
        size_t doff = (size_t)(po - bo);
        const uint8_t *nw = src + (size_t)(po - w0);
        uint8_t *old = malloc(clen);
        uint32_t nv = 0;
        if (!old) return -1;
        if (pread(c->fd, old, clen, (off_t)(blk->offset + SLICE_HDR + doff))
            != (ssize_t)clen) { free(old); return -1; }
        {
            /* whole-block CRC trailer, straight after the payload */
            uint8_t cb[4];
            if (pread(c->fd, cb, 4, (off_t)(blk->offset + SLICE_HDR + olen)) != 4) {
                free(old); return -1;
            }
            uint32_t oc = (uint32_t)cb[0] | ((uint32_t)cb[1] << 8) |
                          ((uint32_t)cb[2] << 16) | ((uint32_t)cb[3] << 24);
            if (cpenc_crc32_patch(oc, &nv, old, nw, clen, doff, olen) != 0) {
                free(old); return -1;
            }
        }
        free(old);
        if (cfs_pw(c, nw, clen, (off_t)(blk->offset + SLICE_HDR + doff)) != (ssize_t)clen)
            return -1;
        {
            uint8_t cb[4] = { (uint8_t)nv, (uint8_t)(nv >> 8),
                              (uint8_t)(nv >> 16), (uint8_t)(nv >> 24) };
            if (cfs_pw(c, cb, 4, (off_t)(blk->offset + SLICE_HDR + olen)) != 4)
                return -1;
        }
        if (has_table && slice_update_table_mem(c, blk, doff, nw, clen) != 0)
            return -1;
        return 0;
    }

    uint8_t *dec = malloc(nolen);
    if (!dec) return -1;
    if (raw == 0) {
        /* On-disk RAW payload = 12-byte header + 1 lag byte + data.  Read it
         * into a buffer sized for the *stored* payload: reading comp_size
         * bytes into a dec buffer sized for the uncompressed length wrote one
         * byte past the heap block per byte of payload and corrupted the
         * allocator (ASan: 544781-byte write into a 544768-byte region). */
        /* 12-byte header + lag + data, plus the v8 CRC trailer when the block
         * was written by this version.  Take the stored size rather than
         * recomputing it, and accept exactly those two shapes. */
        size_t need = blk->comp_size;
        size_t base = CPENC_HEADER_SIZE + 1 + olen;
        if (need < base || need > raw_block_size(olen)) { free(dec); return -1; }
        uint8_t *comp = malloc(need);
        if (!comp) { free(dec); return -1; }
        if (pread(c->fd, comp, need, (off_t)blk->offset) != (ssize_t)need) {
            free(comp); free(dec); return -1;
        }
        memcpy(dec, comp + SLICE_HDR, olen);
        free(comp);
    } else {
        uint8_t *comp = malloc(blk->comp_size);
        if (!comp) { free(dec); return -1; }
        if (pread(c->fd, comp, blk->comp_size, (off_t)blk->offset) != (ssize_t)blk->comp_size)
            { free(comp); free(dec); return -1; }
        size_t dl = olen;
        if (cpenc_decompress(comp, blk->comp_size, dec, &dl) != 0 || dl != (size_t)olen)
            { free(comp); free(dec); return -1; }
        free(comp);
    }

    memcpy(dec + (size_t)(po - bo), src + (size_t)(po - w0), clen);
    if (ext)
        memcpy(dec + olen, src + (size_t)((bo + (uint64_t)olen) - w0), ext);

    /* orig_size is deliberately NOT set here.  The payload may end up in a
     * pend slot written later, and the commit can still be refused (a full
     * container) — mutating the block now would leave the handle describing
     * a block whose bytes were never written, and the read path locates
     * blocks by prefix sums of orig_size.  Each branch below applies it once
     * its write has actually landed. */
    if (c->flags & CFS_RAW) {
        /* RAW payload = header + nolen; only in-place when size unchanged */
        if (ext) {
            size_t nclen = 0;
            uint8_t *nc = raw_block_build(dec, nolen, &nclen);
            free(dec);
            if (!nc) return -1;
            pend_data[*np] = nc; pend_idx[*np] = b; pend_orig[*np] = nolen;
            pend_cl[*np] = nclen; (*np)++;
            return 0;
        }
        /* rewrite the payload in place (same size) */
        size_t nclen = 0;
        uint8_t *nc = raw_block_build(dec, olen, &nclen);
        free(dec);
        if (!nc) return -1;
        /* In place only if it still fits.  A block written before the slice
         * table is smaller than the rebuilt one, and growing it in place would
         * run into whatever follows, so that case is queued as an appended
         * block the same way a grown compressed payload is — which also
         * upgrades the block to the slice-checked layout. */
        if (nclen > blk->comp_size) {
            pend_data[*np] = nc; pend_idx[*np] = b; pend_orig[*np] = nolen;
            pend_cl[*np] = nclen; (*np)++;
            return 0;
        }
        if (cfs_pw(c, nc, nclen, (off_t)blk->offset) != (ssize_t)nclen)
            { free(nc); return -1; }
        blk->comp_size = (uint32_t)nclen;
        blk->orig_size = nolen;
        free(nc);
        return 0;
    }

    size_t mc = cpenc_max_compressed_size(nolen);
    uint8_t *nc = malloc(mc);
    if (!nc) { free(dec); return -1; }
    size_t ncl = mc;
    if (cpenc_compress_ex(dec, nolen, nc, &ncl, 2, cfs_block_policy(e->path)) != 0) {
        free(nc); free(dec); return -1;
    }
    free(dec);

    if (ncl <= blk->comp_size) {
        if (cfs_pw(c, nc, ncl, (off_t)blk->offset) != (ssize_t)ncl) { free(nc); return -1; }
        blk->comp_size = (uint32_t)ncl;
        blk->orig_size = nolen;
        free(nc);
    } else {
        pend_data[*np] = nc; pend_idx[*np] = b; pend_orig[*np] = nolen;
        pend_cl[*np] = ncl; (*np)++;
    }
    return 0;
}

/* Compress a hole segment into a standalone block payload. */
static int block_hole_pack(CFS *c, const uint8_t *seg, size_t len,
                           uint8_t **out, size_t *outcl, unsigned flags) {
    if (c->flags & CFS_RAW) {
        *out = raw_block_build(seg, len, outcl);
        return *out ? 0 : -1;
    }
    size_t mc = cpenc_max_compressed_size(len);
    uint8_t *d = malloc(mc);
    if (!d) return -1;
    size_t cl = mc;
    if (cpenc_compress_ex(seg, len, d, &cl, 2, flags) != 0) { free(d); return -1; }
    *out = d; *outcl = cl;
    return 0;
}

/* Whole-file read-modify-write fallback (block cap exceeded). */
static int block_write_fallback(CFS *c, const uint8_t *buf, size_t size,
                                uint64_t offset, uint64_t minsz, uint64_t prev_sz) {
    uint64_t new_sz = minsz > prev_sz ? minsz : prev_sz;
    /* This path materialises the whole device, and the device's declared
     * size comes from the inode table — as untrusted as anything else.  A
     * crafted container with a full block table and a multi-gigabyte
     * declared size turns every write into a multi-gigabyte allocation
     * (fuzzing found it at 2.1GB RSS).  Real devices cannot reach this path
     * at all: it only runs when the block table would exceed
     * CFS_BLOCK_SANITY, which is 512GB of 8MB blocks. */
    if (new_sz > (uint64_t)CFS_BLOCK_MAX * 4) {
        errno = ENOSPC;
        return -1;
    }
    size_t rbsz = 0;
    void *old = cfs_read_all(c, BLOCK_PATH, &rbsz);
    uint8_t *full = calloc(1, new_sz);
    if (!full) { free(old); return -1; }
    if (old && rbsz > 0) memcpy(full, old, rbsz < new_sz ? rbsz : new_sz);
    free(old);
    memcpy(full + offset, buf, size);
    int rc = cfs_write(c, BLOCK_PATH, full, new_sz);
    free(full);
    return rc;
}


/* Short-write form: cut the request at 8MB boundaries and stop at the first
 * piece that is refused, reporting how far it got.  The pieces never
 * straddle a boundary, so the split inside the implementation never fires
 * from here — and calling it directly (rather than the public wrapper) is
 * what keeps the two from recursing through each other. */
static int cfs_block_write_impl(CFS *c, const void *buf, size_t size, off_t offset);

static ssize_t cfs_block_write_some_impl(CFS *c, const void *buf, size_t size, off_t offset) {
    if (!c || !buf || size == 0 || offset < 0) return -1;
    size_t done = 0;
    while (done < size) {
        uint64_t off = (uint64_t)offset + done;
        uint64_t ce = (off / BLOCK_CHUNK + 1) * BLOCK_CHUNK;
        size_t part = (size_t)(ce - off);
        if (part > size - done) part = size - done;
        if (cfs_block_write_impl(c, (const uint8_t *)buf + done, part, (off_t)off) != 0)
            return done ? (ssize_t)done : -1;
        done += part;
    }
    return (ssize_t)done;
}

/* Trace wrapper for writes.  cfs_block_write() reaches the device through
 * this same function, so one guest write produces one line (plus any
 * internal split an append makes, which is a real device write of its own). */
ssize_t cfs_block_write_some(CFS *c, const void *buf, size_t size, off_t offset) {
    if (c && c->ood) {
        int rc = cfs_ood_write(c, buf, size, offset);
        return rc == 0 ? (ssize_t)size : -1;
    }
    if (__builtin_expect(g_tr_state == 1, 1))
        return cfs_block_write_some_impl(c, buf, size, offset);
    if (g_tr_state == 0) { int saved = errno; cfs_tr_init(); errno = saved; }
    if (g_tr_state != 2)
        return cfs_block_write_some_impl(c, buf, size, offset);
    ssize_t ret = cfs_block_write_some_impl(c, buf, size, offset);
    cfs_tr_emit_write(offset, size, (long long)ret);
    return ret;
}

int cfs_block_write(CFS *c, const void *buf, size_t size, off_t offset) {
    if (!c || !buf || size == 0 || offset < 0) return -1;
    /* All-or-nothing, as cfs.h promises: a request whose end lies past the
     * declared capacity has to fail before the first 8MB segment is written.
     * cfs_block_write_some() stops at the first refused piece, which is the
     * right contract for a guest-facing short write but not for this one — it
     * returned -1 after part of the buffer had already landed. */
    {
        uint64_t w1 = (uint64_t)offset + (uint64_t)size;
        if (w1 < (uint64_t)offset || w1 > cfs_block_size(c)) {
            errno = ENOSPC;
            /* This refusal never reaches cfs_block_write_some(), so the
             * trace wrapper there cannot see it. */
            if (__builtin_expect(g_tr_state != 1, 0))
                cfs_tr_emit_write(offset, size, CFS_ENOSPC);
            return CFS_ENOSPC;      /* the code cfs.h documents for this case */
        }
    }
    return cfs_block_write_some(c, buf, size, offset) == (ssize_t)size ? 0 : -1;
}

static int cfs_block_write_impl(CFS *c, const void *buf, size_t size, off_t offset) {
    if(!c||!buf||size==0) return -1;
    if(offset<0) return -1;
    if(!(c->flags & CFS_RDWR)) return -1;
    /* The declared size is the device capacity, not a high-water mark: a
     * write past it fails here, the way it would on a real disk.  Growing
     * the device is explicit (cfs_block_resize), so a guest cannot push the
     * container — and the host file behind it — past what it was created
     * with.  Checked before the dedup branch and the chunk split so neither
     * can route around it.  This also keeps block_ensure()'s grow path
     * unreachable from here, and that path clears the block table. */
    {
        uint64_t w1 = (uint64_t)offset + (uint64_t)size;
        if (w1 < (uint64_t)offset) { errno = ENOSPC; return CFS_ENOSPC; }   /* offset+size wrapped */
        if (w1 > cfs_block_size(c)) { errno = ENOSPC; return CFS_ENOSPC; }
    }
    /* A merged device takes the reference path: appends to @store instead of
     * decompressing and recompressing the 8MB chunk the write lands in. */
    {
        InodeEntry *be = lu(c, BLOCK_PATH);
        if (be && be->raw.mode == CFS_MODE_DEDUP)
            return cfs_dedup_write(c, BLOCK_PATH, buf, size, offset) < 0 ? -1 : 0;
    }
    /* Chunk-boundary split: a growing block would make sequential fills
     * O(n^2) (every 1MB append recompresses the whole block).  Cut every
     * write at an 8MB boundary so each block stays <= 8MB and every
     * random-write RMW is bounded at 8MB. */
    {
        uint64_t w1 = (uint64_t)offset + size;
        uint64_t chunk_end = ((uint64_t)offset / BLOCK_CHUNK + 1) * BLOCK_CHUNK;
        if (w1 > chunk_end) {
            size_t part = (size_t)(chunk_end - (uint64_t)offset);
            int rc1 = cfs_block_write(c, buf, part, offset);
            if (rc1 != 0) return rc1;
            return cfs_block_write(c, (const uint8_t*)buf + part, size - part,
                                   (off_t)chunk_end);
        }
    }

    /* A write into the partition-table region invalidates the parsed cache */
    if (c->part_kind != -1 && (uint64_t)offset < CFS_PART_TABLE_BYTES) {
        c->part_kind = -1;
        c->part_n = 0;
    }

    uint64_t minsz = (uint64_t)offset + (uint64_t)size;
    if(block_ensure(c, minsz)!=0) return -1;
    InodeEntry *e = lu(c, BLOCK_PATH);
    if(!e) return -1;
    uint64_t prev_sz = e->raw.orig_size;

    /* Fast path A: sparse empty disk, write from offset 0 — full write,
     * keep declared size (cfs_write sets orig_size = size, which would
     * shrink the disk).  Non-zero offsets on an empty disk go through the
     * regular zero-padded append path so data lands at the right place. */
    if (e->raw.block_count == 0 && offset == 0) {
        int rc = cfs_write(c, BLOCK_PATH, buf, size);
        if (rc) return rc;
        e = lu(c, BLOCK_PATH);
        if (!e) return -1;
        uint64_t want = prev_sz > minsz ? prev_sz : minsz;
        if (e->raw.orig_size != want) {
            e->raw.orig_size = want;
            return cfs_sync(c);
        }
        return 0;
    }

    const uint8_t *src = (const uint8_t *)buf;
    uint64_t w0 = (uint64_t)offset, w1 = minsz;

    uint8_t   *pend_data[PEND_MAX];
    uint32_t   pend_idx[PEND_MAX];   /* block idx, or PEND_NEW = new block */
    size_t     pend_cl[PEND_MAX];
    size_t     pend_orig[PEND_MAX];  /* orig size of new blocks */
    int        np = 0;
    int        nnew = 0;

    uint32_t nb = e->raw.block_count;
    uint64_t cur_end = 0;
    for (uint32_t b = 0; b < nb; b++) cur_end += e->raw.blocks[b].orig_size;

    if (w0 >= cur_end) {
        /* Append-only: pad the gap with zeros.  A gap-free layout is
         * required (read path locates blocks by prefix sums).  A zero pad
         * compresses to almost nothing, so this stays cheap.  Split at the
         * next 8MB boundary so no block exceeds BLOCK_CHUNK. */
        uint64_t blk_limit = ((uint64_t)w0 / BLOCK_CHUNK + 1) * BLOCK_CHUNK;
        if (w1 > blk_limit) {
            size_t part = (size_t)(blk_limit - w0);
            int rc1 = cfs_block_write(c, src, part, (off_t)w0);
            if (rc1 != 0) return rc1;
            return cfs_block_write(c, (const uint8_t*)src + part,
                                   size - part, (off_t)blk_limit);
        }
        uint64_t pad = w0 - cur_end;
        /* Fill a far gap in chunk-sized zero blocks rather than one
         * allocation of the whole thing.  The gap is materialised because
         * block layout has to stay gap-free, and w0 comes from the device
         * size the container declares: one allocation of it turned a
         * 746-byte container into a 2GB allocation and eight seconds of
         * work (fuzzing found both).  The total is still capped — that is a
         * time bound, not a memory one. */
        if (pad >= BLOCK_CHUNK) {
            /* >=, not >: a pad of exactly BLOCK_CHUNK packed together with the
             * write produced a block of BLOCK_CHUNK + size, contradicting the
             * "no block exceeds BLOCK_CHUNK" invariant this branch exists to
             * uphold.  A full chunk of zeros belongs in its own block. */
            if (pad > BLOCK_MAX_PAD) { errno = ENOSPC; return -1; }
            uint8_t *z = calloc(1, BLOCK_CHUNK);
            if (!z) return -1;
            uint64_t left = pad, at = cur_end;
            while (left) {
                size_t zn = left > BLOCK_CHUNK ? BLOCK_CHUNK : (size_t)left;
                if (cfs_block_write(c, z, zn, (off_t)at) != 0) { free(z); return -1; }
                at += zn; left -= zn;
            }
            free(z);
            return cfs_block_write(c, src, size, (off_t)w0);
        }
        if (pad == 0) {
            /* A write this large is worth its own block.  Extending the last
             * block means decoding and re-encoding it whole, and if the
             * result is bigger (it is, the block just grew) the block layer
             * appends a fresh copy and leaves the old one dead.  For a
             * sequential writer that streams in multi-megabyte pieces — the
             * ISO installer, a disk image being laid down — that made both
             * the work and the container quadratic (18MB of payload wrote a
             * 284MB container in three minutes).  A fresh block costs one
             * encode of exactly the bytes being written. */
            if ((nb > 0 && e->raw.blocks[nb-1].orig_size >= BLOCK_CHUNK) ||
                size >= APPEND_OWN_BLOCK) {
                /* last block full — start a fresh one */
                uint8_t *b2 = malloc(size);
                if (!b2) return -1;
                memcpy(b2, src, size);
                int rc = block_hole_pack(c, b2, size, &pend_data[np], &pend_cl[np],
                                         cfs_block_policy(e->path));
                free(b2);
                if (rc != 0) goto fail_pend;
                pend_idx[np] = PEND_NEW;
                pend_orig[np] = size;
                np++; nnew++;
            } else if (block_patch(c, e, nb - 1, src, w0, cur_end, cur_end, size,
                            pend_data, pend_idx, pend_cl, pend_orig, &np) != 0)
                goto fail_pend;
        } else {
            size_t plen = (size_t)pad;
            uint8_t *b2 = malloc(plen + size);
            if (!b2) return -1;
            memset(b2, 0, plen);
            memcpy(b2 + plen, src, size);
            int rc = block_hole_pack(c, b2, plen + size, &pend_data[np], &pend_cl[np],
                                     cfs_block_policy(e->path));
            free(b2);
            if (rc != 0) goto fail_pend;
            pend_idx[np] = PEND_NEW;
            pend_orig[np] = plen + size;
            np++; nnew++;
        }
    } else {
        /* Patch overlapping blocks; the last block may extend past its
         * current end to absorb a tail write.  A block never grows past
         * BLOCK_CHUNK: split the write at the block's 8MB boundary so the
         * remainder lands in a fresh block (keeps every RMW bounded). */
        uint64_t acc = 0;
        for (uint32_t b = 0; b < nb; b++) {
            uint64_t bo = acc, be = acc + e->raw.blocks[b].orig_size;
            uint64_t blk_limit = bo + BLOCK_CHUNK;
            if (w1 > blk_limit && w0 < blk_limit) {
                size_t part = (size_t)(blk_limit - w0);
                int rc1 = cfs_block_write(c, src, part, (off_t)w0);
                if (rc1 != 0) return rc1;
                return cfs_block_write(c, (const uint8_t*)src + part,
                                       size - part, (off_t)blk_limit);
            }
            acc = be;
            if (be <= w0) continue;
            if (bo >= w1) break;
            uint64_t po = w0 > bo ? w0 : bo;
            uint64_t pe = w1 < be ? w1 : be;
            size_t ext = 0;
            if (b == nb - 1 && w1 > be) ext = (size_t)(w1 - be);
            if (po < pe || ext) {
                /* One slot per block this write rewrites, and a device image
                 * built by many small writes has many small blocks — the
                 * array size is not a bound on how many a single write can
                 * touch.  When the slots run out, rewrite the file whole
                 * instead: slower, bounded, and it cannot corrupt the stack
                 * the way running past pend_data[] did. */
                if (np >= PEND_MAX) {
                    for (int i = 0; i < np; i++) free(pend_data[i]);
                    return block_write_fallback(c, src, size, w0, minsz, prev_sz);
                }
                if (block_patch(c, e, b, src, w0, po, pe, ext,
                                pend_data, pend_idx, pend_cl, pend_orig, &np) != 0)
                    goto fail_pend;
            }
            if (ext) break;   /* last block absorbed the tail */
        }
    }

    /* Block-cap exceeded → whole-file RMW fallback */
    if (nb + (uint32_t)nnew > CFS_BLOCK_SANITY) {
        for (int i = 0; i < np; i++) free(pend_data[i]);
        return block_write_fallback(c, src, size, w0, minsz, prev_sz);
    }
    /* Physical quota for the whole batch, before the table grows (see the
     * note in cfs_write: a refusal must not leave a half-built table). */
    {
        uint64_t tot = 0;
        for (int i = 0; i < np; i++) tot += pend_cl[i];
        if (cfs_phys_room(c, (off_t)c->append_off, (size_t)tot)) {
            for (int i = 0; i < np; i++) free(pend_data[i]);
            return CFS_ENOSPC;
        }
    }
    if (nnew && inode_grow_blocks(e, nb + (uint32_t)nnew) != 0) {
        for (int i = 0; i < np; i++) free(pend_data[i]);
        return -1;
    }

    /* Unified append pass: grown patches + new blocks, written at the
     * old inode-table position, cursor advancing. */
    {
        uint64_t app = c->append_off;
        int hi = 0;
        for (int i = 0; i < np; i++) {
            if (cfs_pw(c, pend_data[i], pend_cl[i], (off_t)app) != (ssize_t)pend_cl[i]) {
                for (int j = i; j < np; j++) free(pend_data[j]);
                return -1;
            }
            free(pend_data[i]);
            if (pend_idx[i] == PEND_NEW) {
                /* The grow above reserved exactly nnew slots; if that ever
                 * disagrees with the number of new-block entries, writing
                 * here would run past the table, so refuse instead. */
                if (nb + (uint32_t)hi >= e->raw.block_count) {
                    for (int j = i; j < np; j++) free(pend_data[j]);
                    return -1;
                }
                CfsBlock *blk = &e->raw.blocks[nb + hi];
                memset(blk, 0, sizeof(*blk));
                blk->offset = app; blk->comp_size = (uint32_t)pend_cl[i];
                blk->orig_size = (uint32_t)pend_orig[i];   /* written at pend slot i, not hi */
                app += pend_cl[i];
                hi++;
            } else {
                CfsBlock *blk = &e->raw.blocks[pend_idx[i]];
                blk->offset = app; blk->comp_size = (uint32_t)pend_cl[i];
                blk->orig_size = (uint32_t)pend_orig[i];
                app += pend_cl[i];
            }
        }
        nb += (uint32_t)hi;
        e->raw.block_count = nb;
        /* Advance the cursor past the slabs just appended, for the same
         * reason cfs_write() does: cfs_sync() flushes pending @store bytes
         * through this cursor before it writes the inode table, and a cursor
         * left at the old table position would put them on top of the block
         * that was just appended here. */
        c->append_off = app;
    }

    uint64_t want = prev_sz > minsz ? prev_sz : minsz;
    int meta_changed = (np > 0 || nnew > 0 || e->raw.orig_size != want ||
                        c->pend_n || c->dt_dirty || c->dirty);
    if (e->raw.orig_size != want) e->raw.orig_size = want;
    if (!meta_changed) return 0;
    {
        int rc2 = cfs_sync(c);
        return rc2;
    }

fail_pend:
    for (int i = 0; i < np; i++) free(pend_data[i]);
    return -1;
}

/* ── Disk identity: carried in the superblock so the image itself declares
 * what kind of drive it is (see cfs.h). ── */
int cfs_disk_set(CFS *c, int kind) {
    if (!c || !(c->flags & CFS_RDWR)) return -1;
    if (kind < CFS_DISK_SSD || kind > CFS_DISK_SD) return -1;
    c->sb.flags &= (uint16_t)~(CFS_SB_FLAG_REMOVABLE | CFS_SB_FLAG_ROTATIONAL |
                               CFS_SB_FLAG_SD);
    if (kind == CFS_DISK_HDD) c->sb.flags |= CFS_SB_FLAG_ROTATIONAL;
    if (kind == CFS_DISK_USB) c->sb.flags |= CFS_SB_FLAG_REMOVABLE;
    if (kind == CFS_DISK_SD)  c->sb.flags |= CFS_SB_FLAG_REMOVABLE | CFS_SB_FLAG_SD;
    return cfs_sync(c);
}

int cfs_disk_get(CFS *c, CfsDiskAttrs *out) {
    if (!c || !out) return -1;
    out->removable  = (c->sb.flags & CFS_SB_FLAG_REMOVABLE) != 0;
    out->rotational = (c->sb.flags & CFS_SB_FLAG_ROTATIONAL) != 0;
    if (out->removable)
        out->kind = (c->sb.flags & CFS_SB_FLAG_SD) ? CFS_DISK_SD : CFS_DISK_USB;
    else
        out->kind = out->rotational ? CFS_DISK_HDD : CFS_DISK_SSD;
    static const char *models[] = { "CFS SSD", "CFS HDD", "CFS USB Disk", "CFS SD Card" };
    snprintf(out->model, sizeof(out->model), "%s", models[out->kind]);
    return 0;
}

uint64_t cfs_block_size(CFS *c) {
    if(!c) return 0;
    if(block_ensure(c, 0)!=0) return 0;
    InodeEntry *e = lu(c, BLOCK_PATH);
    return e ? e->raw.orig_size : 0;
}

int cfs_block_resize(CFS *c, uint64_t size) {
    if (c && c->ood && cfs_ood_flush(c) != 0) return -1;
    if(!c || !(c->flags & CFS_RDWR)) return -1;
    if(block_ensure(c, 0)!=0) return -1;
    InodeEntry *e = lu(c, BLOCK_PATH);
    if(!e) return -1;
    /* Grow-only.  Shrinking would leave the blocks past the new end holding
     * bytes the device no longer exposes, and nothing here reclaims them —
     * the old code simply ignored the request and returned success, which
     * told the caller the device had shrunk when it had not. */
    if(size < e->raw.orig_size) { errno = EINVAL; return -1; }
    /* Just extend the declared size — don't clear data blocks */
    if(size > e->raw.orig_size) {
        /* A merged @block keeps its length in the reference table as well as
         * the inode.  Updating only the inode made every read of the new tail
         * fail (dedup_read stops where the table stops) although the plain
         * path zero-fills it, so a guest saw an I/O error on a disk it had
         * just enlarged. */
        if (e->raw.mode == CFS_MODE_DEDUP) {
            if (dt_load(c, e) != 0) return -1;
            c->dt.logical_size = size;
            c->dt_dirty = 1;
            e = lu(c, BLOCK_PATH);      /* dt_load may have realloced */
            if (!e) return -1;
        }
        e->raw.orig_size = size;
    }
    return cfs_sync(c);
}

/* ── Physical quota ────────────────────────────────────────────── */
int cfs_set_physical_limit(CFS *c, uint64_t bytes) {
    if (!c) return -1;
    c->phys_limit = bytes;
    return 0;
}

uint64_t cfs_physical_limit(CFS *c) { return c ? c->phys_limit : 0; }

uint64_t cfs_physical_used(CFS *c) {
    if (!c) return 0;
    off_t e = lseek(c->fd, 0, SEEK_END);   /* every write is a pwrite */
    return e > 0 ? (uint64_t)e : 0;
}

/* ═══════════════════════════════════════════════════════════════════
   Merge layer — content-addressed dedup.

   @store holds the append-only stream of unique bytes.  It is an ordinary
   file entry, so the existing block table and orig_size prefix-sum lookup
   locate any range of it unchanged.  A merged file's blocks[] hold a
   serialised reference table instead of content; reads resolve each
   (logical, length, store) tuple through @store.  Table layout is
   documented in cfs_format.h.
   ═══════════════════════════════════════════════════════════════════ */

#define DEDUP_IO_CHUNK (8u << 20)   /* merge-pass append unit */
#define DEDUP_WIN      (8u << 20)   /* merge-pass read window */
/* Largest slab @store is compressed in.  The pending buffer grows on demand
 * up to this size, so the write path gives the store the same compression
 * context the plain block path gives a file of the same size, instead of
 * resetting it every 8MB.  A store made only of misses is byte-for-byte the
 * input file, so at this size its compressed form matches what the plain path
 * would have produced. */
#define DEDUP_IO_MAX   ((size_t)CFS_BLOCK_SPLIT)

static void dedup_cache_drop(CFS *c) {
    cfs_dedup_table_free(&c->dt);
    free(c->dt_path);
    c->dt_path = NULL;
}

static void free_pieces(uint8_t **data, size_t *cl, size_t *ol,
                        uint32_t n, uint32_t from) {
    for (uint32_t i = from; i < n; i++) free(data[i]);
    free(data); free(cl); free(ol);
}

/* Decompress one block payload into dec, which must hold orig_size bytes. */
static int block_payload_read(CFS *c, const CfsBlock *b, uint8_t *dec) {
    uint8_t *comp = malloc(b->comp_size ? b->comp_size : 1);
    if (!comp) return -1;
    if (pread(c->fd, comp, b->comp_size, (off_t)b->offset) != (ssize_t)b->comp_size) {
        free(comp); return -1;
    }
    size_t dl = b->orig_size;
    int rc = (cpenc_decompress(comp, b->comp_size, dec, &dl) != 0 || dl != b->orig_size) ? -1 : 0;
    free(comp);
    return rc;
}

/* Load the decoded reference table of a merged file into the handle cache. */
static int dt_load(CFS *c, InodeEntry *e) {
    if (c->dt_path && !strcmp(c->dt_path, e->path)) return 0;
    /* One table is cached at a time: switching files must not throw away the
     * edits the outgoing file has not been flushed with yet. */
    if (c->dt_dirty && dedup_table_flush(c) != 0) return -1;
    dedup_cache_drop(c);
    size_t tl = 0;
    for (uint32_t b = 0; b < e->raw.block_count; b++) tl += e->raw.blocks[b].orig_size;
    uint8_t *buf = malloc(tl ? tl : 1);
    if (!buf) return -1;
    size_t off = 0;
    for (uint32_t b = 0; b < e->raw.block_count; b++) {
        if (block_payload_read(c, &e->raw.blocks[b], buf + off) != 0) { free(buf); return -1; }
        off += e->raw.blocks[b].orig_size;
    }
    int rc = cfs_dedup_parse(buf, tl, &c->dt);
    free(buf);
    if (rc != 0) return -1;
    c->dt_path = strdup(e->path);
    return c->dt_path ? 0 : -1;
}

/* First tuple starting at or after off (logical_size when there is none). */
static uint64_t dt_next_start(const CfsDedupTable *t, uint64_t off) {
    uint32_t lo = 0, hi = t->n;
    uint64_t best = t->logical_size;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (t->v[mid].logical > off) { best = t->v[mid].logical; hi = mid; }
        else lo = mid + 1;
    }
    return best;
}

/* Store bytes written this session may still sit in the pending buffer, and
 * anything reading @store would read a hole there.  Flush only when the range
 * being read actually reaches into the unwritten tail. */
static int dedup_pend_gate(CFS *c, uint64_t store_off, size_t len) {
    if (!c->pend_n) return 0;
    /* Flush when the read *overlaps* the unflushed region, not only when it
     * starts inside it.  Adjacent chunks merge into one reference, so a
     * reference routinely begins on bytes already written and ends in the
     * buffer that is still pending; comparing start offsets alone let that
     * read through, it came back short, and data the caller had already
     * written successfully read as missing until the next sync. */
    uint64_t end = store_off + len;
    if (end < store_off) return dedup_pend_flush(c);        /* wrapped */
    if (store_off < c->pend_off + c->pend_n && end > c->pend_off)
        return dedup_pend_flush(c);
    return 0;
}

static ssize_t dedup_read(CFS *c, InodeEntry *e, void *buf, size_t size, off_t offset) {
    if (size == 0) return 0;
    /* Belt and braces for a container opened before the check in cfs_open()
     * (or built through the API): the store cannot be a reference table. */
    if (e->path && !strcmp(e->path, CFS_STORE_PATH)) { errno = EIO; return -1; }
    if (offset < 0 || (uint64_t)offset >= e->raw.orig_size) return 0;
    /* A read returns everything already written, including bytes the merge
     * layer is still holding: flush first rather than letting the per-
     * reference gate decide.  Flushing mid-read left the references before
     * the flush point pointing at bytes that had not been written yet, so the
     * first read of a batch-written file returned its length but not its
     * contents, and only the second read was right. */
    if (dt_load(c, e) != 0) return -1;
    size_t rem = size;
    if ((uint64_t)offset + rem > e->raw.orig_size)
        rem = (size_t)(e->raw.orig_size - (uint64_t)offset);
    size_t total = 0;
    uint64_t cur = (uint64_t)offset;
    while (rem > 0) {
        const CfsRef *r = cfs_dedup_table_find(&c->dt, cur);
        if (!r) {                       /* hole — same semantics as a plain file */
            uint64_t next = dt_next_start(&c->dt, cur);
            /* A table that stops short of the inode's orig_size (cur is at or
             * past logical_size) makes dt_next_start() return `cur` itself:
             * nl was 0 and this loop never advanced, so a read of a crafted
             * or truncated table spun forever.  Stop and say the table is
             * short (the verifier reports the same inconsistency). */
            if (next <= cur) return total > 0 ? (ssize_t)total : -1;
            size_t nl = (size_t)(next - cur);
            if (nl > rem) nl = rem;
            memset((uint8_t*)buf + total, 0, nl);
            total += nl; cur += nl; rem -= nl;
            continue;
        }
        uint64_t within = cur - r->logical;
        size_t nl = (size_t)(r->length - within);
        if (nl > rem) nl = rem;
        if (dedup_pend_gate(c, r->store + within, nl) != 0) return -1;
        { ssize_t _rr = cfs_read(c, CFS_STORE_PATH, (uint8_t*)buf + total, nl,
                     (off_t)(r->store + within));
          if (_rr != (ssize_t)nl)
            return total > 0 ? (ssize_t)total : -1; }
        /* A reference walked in full is one stored feature; its bytes are in
         * hand right here, so this is where the feature index comes from —
         * reconstruction feeds it, no separate scanning pass does. */
        if (within == 0 && nl == r->length)
            dedup_fi_add(c, (const uint8_t*)buf + total, nl, r->store);
        total += nl; cur += nl; rem -= nl;
    }
    return (ssize_t)total;
}

static InodeEntry *store_ensure(CFS *c) {
    InodeEntry *e = lu(c, CFS_STORE_PATH);
    if (e) return e;
    /* Create the entry in memory only.  cfs_write(path, "", 0) would sync,
     * and that sync writes the inode table — which already contains the
     * caller's new references — before the store bytes they point at have
     * been appended.  If the append is then refused (quota) the container is
     * left resolving into a hole while the caller is told it failed, and the
     * caller's caller may already have dropped the bytes.  The caller's own
     * sync (store_append's tail) writes the table once the bytes are there. */
    InodeEntry *na = realloc(c->inodes, (c->inode_count + 1) * sizeof(InodeEntry));
    if (!na) return NULL;
    c->inodes = na;
    e = &c->inodes[c->inode_count++];
    memset(e, 0, sizeof(*e));
    e->path = strdup(CFS_STORE_PATH);
    if (!e->path) { c->inode_count--; return NULL; }
    e->raw.orig_size = 0;
    e->raw.mtime     = inode_mtime(c);
    e->raw.mode      = CFS_MODE_FILE;
    e->raw.path_len  = (uint16_t)strlen(CFS_STORE_PATH);
    c->dirty = 1;      /* the table now has an entry that is not on disk yet */
    return e;
}

/* Append len bytes to @store; *out_off receives where they landed. */
static int store_append(CFS *c, const uint8_t *buf, size_t len, uint64_t *out_off) {
    InodeEntry *e = store_ensure(c);
    if (!e) return -1;
    *out_off = e->raw.orig_size;
    if (len == 0) return 0;
    uint32_t nb = (uint32_t)((len + DEDUP_IO_MAX - 1) / DEDUP_IO_MAX);
    uint8_t **data = calloc(nb, sizeof(*data));
    size_t *cl = calloc(nb, sizeof(*cl));
    size_t *ol = calloc(nb, sizeof(*ol));
    if (!data || !cl || !ol) { free_pieces(data, cl, ol, nb, 0); return -1; }
    for (uint32_t i = 0; i < nb; i++) {
        size_t bo = (size_t)i * DEDUP_IO_MAX;
        size_t bs = bo + DEDUP_IO_MAX <= len ? DEDUP_IO_MAX : len - bo;
        if (block_hole_pack(c, buf + bo, bs, &data[i], &cl[i], cfs_block_policy(e->path)) != 0) {
            free_pieces(data, cl, ol, nb, i); return -1;
        }
        ol[i] = bs;
    }
    uint32_t old = e->raw.block_count;
    {
        uint64_t tot = 0;
        for (uint32_t i = 0; i < nb; i++) tot += cl[i];
        if (cfs_phys_room(c, (off_t)c->append_off, (size_t)tot)) {
            free_pieces(data, cl, ol, nb, 0); return CFS_ENOSPC;
        }
    }
    if (inode_grow_blocks(e, old + nb) != 0) { free_pieces(data, cl, ol, nb, 0); return -1; }
    uint64_t off = c->append_off;
    for (uint32_t i = 0; i < nb; i++) {
        if (cfs_pw(c, data[i], cl[i], (off_t)off) != (ssize_t)cl[i]) {
            /* Roll the reserved slots back: their bytes never landed, so the
             * block table must not describe them.  Slots already written are
             * unreferenced garbage until GC. */
            e->raw.block_count = old;
            free_pieces(data, cl, ol, nb, i); return -1;
        }
        e->raw.blocks[old + i].offset    = off;
        e->raw.blocks[old + i].comp_size = (uint32_t)cl[i];
        e->raw.blocks[old + i].orig_size = (uint32_t)ol[i];
        off += cl[i];
        free(data[i]);
    }
    free_pieces(data, cl, ol, nb, nb);
    e->raw.orig_size += len;
    e->raw.mtime = inode_mtime(c);
    /* Advance the append cursor past these blocks.  cfs_sync() below flushes
     * other writers (a dirty reference table) through the same cursor, and
     * without this they would land on top of what was just written. */
    c->append_off = off;
    return cfs_sync(c);
}

/* Replace a file's content blocks with a serialised reference table. */
static int dedup_write_table(CFS *c, InodeEntry *e, const CfsDedupTable *t) {
    uint8_t *ser = NULL;
    size_t sl = 0;
    if (cfs_dedup_serialize(t, &ser, &sl) != 0) return -1;
    uint32_t nb = (uint32_t)((sl + CFS_DEDUP_BLOCK - 1) / CFS_DEDUP_BLOCK);
    if (nb == 0) nb = 1;
    uint8_t **data = calloc(nb, sizeof(*data));
    size_t *cl = calloc(nb, sizeof(*cl));
    size_t *ol = calloc(nb, sizeof(*ol));
    if (!data || !cl || !ol) { free(ser); free_pieces(data, cl, ol, nb, 0); return -1; }
    for (uint32_t i = 0; i < nb; i++) {
        size_t bo = (size_t)i * CFS_DEDUP_BLOCK;
        size_t bs = bo + CFS_DEDUP_BLOCK <= sl ? CFS_DEDUP_BLOCK : sl - bo;
        if (block_hole_pack(c, ser + bo, bs, &data[i], &cl[i], 0) != 0) {
            free(ser); free_pieces(data, cl, ol, nb, i); return -1;
        }
        ol[i] = bs;
    }
    free(ser);
    {
        uint64_t tot = 0;
        for (uint32_t i = 0; i < nb; i++) tot += cl[i];
        if (cfs_phys_room(c, (off_t)c->append_off, (size_t)tot)) {
            free_pieces(data, cl, ol, nb, 0); return CFS_ENOSPC;
        }
    }
    inode_clear_blocks(e);
    if (inode_grow_blocks(e, nb) != 0) { free_pieces(data, cl, ol, nb, 0); return -1; }
    uint64_t off = c->append_off;
    for (uint32_t i = 0; i < nb; i++) {
        if (cfs_pw(c, data[i], cl[i], (off_t)off) != (ssize_t)cl[i]) {
            free_pieces(data, cl, ol, nb, i); return -1;
        }
        e->raw.blocks[i].offset    = off;
        e->raw.blocks[i].comp_size = (uint32_t)cl[i];
        e->raw.blocks[i].orig_size = (uint32_t)ol[i];
        off += cl[i];
        free(data[i]);
    }
    free_pieces(data, cl, ol, nb, nb);
    e->raw.orig_size = t->logical_size;
    e->raw.mode      = CFS_MODE_DEDUP;
    e->raw.mtime     = inode_mtime(c);
    /* Only where the table lives changed, not what it says — so a cache
     * holding THIS file's table stays valid.  Dropping it here would free the
     * table out from under a read or write that is midway through it. */
    if (c->dt_path && strcmp(c->dt_path, e->path) != 0) dedup_cache_drop(c);
    /* Reserve the bytes for the next writer (see store_append). */
    c->append_off = off;
    return 0;
}

/* Append a reference, coalescing with the previous one when both the
 * logical and the store ranges continue where it left off. */
static int ref_push(CfsDedupTable *t, uint64_t logical, uint64_t len, uint64_t store) {
    CfsRef *pv = t->n ? &t->v[t->n - 1] : NULL;
    if (pv && pv->logical + pv->length == logical && pv->store + pv->length == store) {
        pv->length += len;
        return 0;
    }
    return cfs_dedup_table_push(t, logical, len, store);
}

/* Unmatched chunks are buffered in the handle (see dedup_emit) and appended
 * in bulk: one cfs_sync per 8MB instead of one per 4KB chunk. */

/* Scan one logical stream content-defined.  With `emit` the stream is being
 * merged: matches become references and misses are appended to @store.
 * Without `emit` the stream IS @store — its chunks are only indexed, which
 * is how a later merge matches against content stored earlier. */
static int scan_stream(CFS *c, const char *path, uint64_t size, CfsDedupTable *emit) {
    uint8_t *win = malloc(DEDUP_WIN + CFS_CDC_MAX);
    if (!win) return -1;
    size_t carry = 0;          /* unprocessed bytes at the front of win */
    uint64_t base = 0;         /* stream offset of win[0] */
    int rc = 0;

    while (rc == 0 && (base + carry < size || carry > 0)) {
        size_t want = DEDUP_WIN - carry;
        if (base + carry + want > size) want = (size_t)(size - base - carry);
        if (want && cfs_read(c, path, win + carry, want,
                             (off_t)(base + carry)) != (ssize_t)want) { rc = -1; break; }
        carry += want;
        int eof = (base + carry == size);
        size_t done = 0;
        while (carry - done > 0) {
            size_t avail = carry - done;
            size_t clen;
            if (avail < CFS_CDC_MIN) {
                if (!eof) break;                     /* wait for more bytes */
                clen = avail;                        /* short tail at EOF */
            } else {
                clen = cfs_cdc_next(win + done, avail);
                if (clen == 0) break;
                if (clen == avail && clen < CFS_CDC_MAX && !eof)
                    break;                           /* cut point lies beyond the window */
            }
            uint64_t logical = base + done;
            uint64_t k[2], soff = 0;
            cfs_feature_hash(win + done, clen, k);
            if (c->fi_ready && cfs_feat_index_get(&c->fi, k, (uint32_t)clen, &soff)) {
                if (emit && ref_push(emit, logical, clen, soff) != 0) { rc = -1; break; }
            } else if (!emit) {
                /* scanning @store itself: the chunk already lives at `logical` */
                if (dedup_fi_add(c, win + done, clen, logical) != 0) { rc = -1; break; }
            } else {
                if (dedup_emit(c, win + done, clen, &soff) != 0) { rc = -1; break; }
                if (dedup_fi_add(c, win + done, clen, soff) != 0 ||
                    ref_push(emit, logical, clen, soff) != 0) { rc = -1; break; }
            }
            done += clen;
        }
        memmove(win, win + done, carry - done);
        base += done;
        carry -= done;
        if (done == 0 && eof) break;              /* no further progress possible */
    }
    free(win);
    return rc;
}

/* Merge pass: chunk every plain file content-defined, match each chunk
 * against the feature index, and either reference the earlier copy or
 * append it to @store and index it. */
int cfs_dedup_merge(CFS *c) {
    if (!c || !(c->flags & CFS_RDWR)) return -1;
    /* The merge reads @store and every file back from disk; bulk mode may
     * still be holding both in memory. */
    if ((c->pend_n || c->dirty) && cfs_sync(c) != 0) return -1;
    /* Snapshot the paths first: creating @store reallocs the inode array. */
    char **paths = malloc(sizeof(char*) * (c->inode_count + 1));
    if (!paths) return -1;
    uint32_t n = 0;
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        if (!e->path || e->raw.mode != CFS_MODE_FILE) continue;
        if (e->raw.orig_size == 0) continue;
        if (!strcmp(e->path, CFS_STORE_PATH)) continue;   /* not the store itself */
        paths[n] = strdup(e->path);      /* @block IS merged: it is the guest disk */
        if (!paths[n]) break;
        n++;
    }

    int rc = dedup_pend_ready(c);

    /* Seed the index from what @store already holds, so merging again after
     * adding files still matches against earlier content. */
    InodeEntry *se = lu(c, CFS_STORE_PATH);
    if (rc == 0 && se && se->raw.orig_size)
        rc = scan_stream(c, CFS_STORE_PATH, se->raw.orig_size, NULL);
    se = lu(c, CFS_STORE_PATH);
    c->pend_off = se ? se->raw.orig_size : 0;

    for (uint32_t i = 0; i < n && rc == 0; i++) {
        CfsStat st;
        if (cfs_stat(c, paths[i], &st) != 0) { rc = -1; break; }
        CfsDedupTable t;
        cfs_dedup_table_init(&t, st.size);
        rc = scan_stream(c, paths[i], st.size, &t);
        if (rc == 0) {
            InodeEntry *e = lu(c, paths[i]);
            if (!e || dedup_write_table(c, e, &t) != 0) rc = -1;
            /* Bound the unsynced window: until cfs_sync runs, the on-disk
             * inode table is the pre-merge one and its bytes have been
             * overwritten, so an interruption would lose the container. */
            else if ((i & 255) == 255 && cfs_sync(c) != 0) rc = -1;
        }
        cfs_dedup_table_free(&t);
    }

    /* Both run even after a failure: the bytes at the old inode-table
     * position have already been reused, so the table must be rewritten
     * either way or the container on disk no longer describes itself. */
    if (dedup_pend_flush(c) != 0 && rc == 0) rc = -1;
    if (cfs_sync(c) != 0 && rc == 0) rc = -1;
    for (uint32_t i = 0; i < n; i++) free(paths[i]);
    free(paths);
    return rc;
}

int cfs_dedup_stats(CFS *c, CfsDedupStats *out) {
    if (!c || !out) return -1;
    memset(out, 0, sizeof(*out));
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        if (!e->path) continue;
        if (e->raw.mode == CFS_MODE_DEDUP) {
            out->merged_files++;
            out->logical_bytes += e->raw.orig_size;
            for (uint32_t b = 0; b < e->raw.block_count; b++)
                out->table_bytes += e->raw.blocks[b].orig_size;
        } else if (e->raw.mode == CFS_MODE_FILE && e->path[0] != '@') {
            out->skipped++;
        }
    }
    InodeEntry *s = lu(c, CFS_STORE_PATH);
    if (s) out->store_bytes = s->raw.orig_size;
    return 0;
}

/* ── runtime write path ─────────────────────────────────────────
 * A write into a merged file:
 *   1. if the target range already maps to exactly these bytes, the write is
 *      a no-op — nothing is appended and no table entry changes.  A guest
 *      rewriting a block it already wrote is the common case;
 *   2. otherwise the range is chunked, each chunk matched against the feature
 *      index, and the misses appended to @store;
 *   3. the table entries covering the written range are replaced.
 * The table itself is only written back at the next cfs_sync, so a burst of
 * writes costs one table rewrite, not one per write.
 * ─────────────────────────────────────────────────────────────── */

static int dedup_pend_ready(CFS *c) {
    if (c->pend_buf) return 0;
    c->pend_cap = DEDUP_IO_CHUNK;
    c->pend_buf = malloc(c->pend_cap);
    if (!c->pend_buf) return -1;
    InodeEntry *se = lu(c, CFS_STORE_PATH);
    c->pend_off = se ? se->raw.orig_size : 0;
    return 0;
}

static int dedup_pend_flush(CFS *c) {
    if (!c->pend_n) return 0;
    /* store_append() ends with cfs_sync(), which re-enters here.  By then the
     * append has landed and there is nothing left to flush; without this
     * guard the flush would recurse (the count is deliberately kept until the
     * append succeeds). */
    if (c->pend_flushing) return 0;
    /* The count and the cursor are cleared only once the append has actually
     * landed.  Clearing the count first is what lost data: the reference
     * table written before this sync already points at these bytes, so a
     * refused append left the container with references past @store, and the
     * next close/sync committed them.  On failure the buffer stays exactly as
     * it was and the next sync retries. */
    size_t n = c->pend_n;
    uint64_t want = c->pend_off;
    uint64_t soff = 0;
    c->pend_flushing = 1;
    int rc = store_append(c, c->pend_buf, n, &soff);
    c->pend_flushing = 0;
    if (rc != 0) return rc;
    /* The bytes are on disk now whatever the landing-offset check says. */
    c->pend_n = 0;
    c->pend_off = soff + n;
    if (soff != want) return -1;        /* predicted landing offset must hold */
    return 0;
}

static int dedup_emit(CFS *c, const uint8_t *p, size_t n, uint64_t *out_off) {
    if (dedup_pend_ready(c) != 0) return -1;
    /* The bytes reach @store only when the pending buffer is flushed, so the
     * quota has to be answered here rather than at the flush: by then the
     * caller has already put a reference into the table, and a refusal would
     * strand that reference on bytes that were never written — the file
     * stops resolving.  The projection is the position the whole pending
     * buffer will occupy once appended (the append cursor plus everything
     * buffered), charging raw bytes where the append will charge compressed
     * ones: conservative, which is the right direction for a safety limit. */
    if (cfs_phys_room(c, (off_t)c->append_off, c->pend_n + n) != 0) return -1;
    /* Grow the staging buffer instead of flushing as soon as it fills, up to
     * one block: that keeps the store's compression context intact across
     * many small misses.  Beyond the cap the buffer is flushed and the chunk
     * (at most CFS_CDC_MAX) goes into the fresh one. */
    while (c->pend_n + n > c->pend_cap && c->pend_cap < DEDUP_IO_MAX) {
        size_t nc = c->pend_cap ? c->pend_cap * 2 : DEDUP_IO_CHUNK;
        if (nc > DEDUP_IO_MAX) nc = DEDUP_IO_MAX;
        uint8_t *nb = realloc(c->pend_buf, nc);
        if (!nb) break;
        c->pend_buf = nb;
        c->pend_cap = nc;
    }
    if (c->pend_n + n > c->pend_cap && dedup_pend_flush(c) != 0) return -1;
    *out_off = c->pend_off + c->pend_n;
    memcpy(c->pend_buf + c->pend_n, p, n);
    c->pend_n += n;
    return 0;
}

static int dedup_fi_add(CFS *c, const uint8_t *p, size_t n, uint64_t off) {
    if (!c->fi_ready) { cfs_feat_index_init(&c->fi); c->fi_ready = 1; }
    uint64_t k[2];
    cfs_feature_hash(p, n, k);
    return cfs_feat_index_put(&c->fi, k, off, (uint32_t)n);
}

/* Make the feature index usable for matching against bytes that reached
 * @store before this handle was opened.
 *
 * The index is not persisted; it is rebuilt once, lazily, on the first write
 * that needs it, by re-chunking @store exactly the way the writer chunked the
 * bytes that went into it (the CDC cut points are content-defined, so a
 * second pass over the store finds the same boundaries).  Cost: one sequential
 * decompress of the whole store, O(store bytes) time, and 32 B of index per
 * ~4 KB chunk (≈ 8 MB per GB of store at a load factor of 0.7, rounded up to
 * the power of two).  It is never redone per write or per file.  Containers
 * written in one session never pay it at all: the index is filled as chunks
 * are emitted.
 *
 * Chunks at a file's end whose cut was forced by EOF rather than found by the
 * mask are a known blind spot of the rebuild (in the store they are followed
 * by other content, so the re-chunk joins them to it); such a chunk is simply
 * stored again if a later session writes the same file, never mis-referenced. */
static int dedup_index_ready(CFS *c) {
    if (c->fi_ready) return 0;
    cfs_feat_index_init(&c->fi);
    c->fi_ready = 1;
    InodeEntry *se = lu(c, CFS_STORE_PATH);
    if (se && se->raw.orig_size) {
        if (scan_stream(c, CFS_STORE_PATH, se->raw.orig_size, NULL) != 0) {
            cfs_feat_index_free(&c->fi);
            c->fi_ready = 0;
            return -1;
        }
    }
    return 0;
}

/* Put (logical, length, store) into a sorted table, replacing whatever it
 * overlaps and trimming the entries at its ends.  Extending past the current
 * end is the fast path. */
static int dedup_table_put(CfsDedupTable *t, uint64_t logical, uint64_t length,
                           uint64_t store) {
    uint64_t lo = logical, hi = logical + length;
    if (length == 0 || hi < lo) return -1;
    if (t->n == 0 || lo >= t->v[t->n - 1].logical + t->v[t->n - 1].length) {
        if (cfs_dedup_table_push(t, logical, length, store) != 0) return -1;
        if (hi > t->logical_size) t->logical_size = hi;   /* push() does not know */
        return 0;
    }
    CfsRef *nv = malloc(((size_t)t->n + 2) * sizeof *nv);
    if (!nv) return -1;
    uint32_t w = 0, i = 0;
    CfsRef tail; int has_tail = 0;
    while (i < t->n && t->v[i].logical + t->v[i].length <= lo) nv[w++] = t->v[i++];
    if (i < t->n && t->v[i].logical < lo) {
        CfsRef *r = &t->v[i];
        nv[w++] = (CfsRef){ r->logical, lo - r->logical, r->store };
        /* one entry can straddle both ends of the written range */
        if (r->logical + r->length > hi) {
            tail = (CfsRef){ hi, r->logical + r->length - hi, r->store + (hi - r->logical) };
            has_tail = 1;
        }
        i++;
    }
    nv[w++] = (CfsRef){ logical, length, store };
    while (i < t->n && t->v[i].logical < hi) {
        uint64_t a = t->v[i].logical;
        if (a + t->v[i].length > hi) {
            tail = (CfsRef){ hi, a + t->v[i].length - hi, t->v[i].store + (hi - a) };
            has_tail = 1;
        }
        i++;
    }
    if (has_tail) nv[w++] = tail;
    while (i < t->n) nv[w++] = t->v[i++];
    free(t->v);
    t->v = nv;
    t->n = w;
    t->cap = w;
    if (hi > t->logical_size) t->logical_size = hi;
    return 0;
}

/* True when [off, off+n) already maps to exactly these bytes. */
static int dedup_range_matches(CFS *c, const CfsDedupTable *t, const uint8_t *buf,
                               uint64_t off, size_t n) {
    uint8_t *tmp = malloc(n ? n : 1);
    if (!tmp) return 0;
    int same = 1;
    size_t done = 0;
    while (done < n && same) {
        const CfsRef *r = cfs_dedup_table_find(t, off + done);
        if (!r) { same = 0; break; }                 /* a hole is all zeros */
        uint64_t within = (off + done) - r->logical;
        size_t take = (size_t)(r->length - within);
        if (take > n - done) take = n - done;
        if (dedup_pend_gate(c, r->store + within, take) != 0) { same = 0; break; }
        if (cfs_read(c, CFS_STORE_PATH, tmp, take,
                     (off_t)(r->store + within)) != (ssize_t)take) { same = 0; break; }
        if (memcmp(tmp, buf + done, take) != 0) same = 0;
        done += take;
    }
    free(tmp);
    return same;
}

ssize_t cfs_dedup_write(CFS *c, const char *path, const void *vbuf, size_t size,
                        off_t offset) {
    if (!c || !path || !vbuf || size == 0) return -1;
    if (!(c->flags & CFS_RDWR) || offset < 0) return -1;
    InodeEntry *e = lu(c, path);
    if (!e || e->raw.mode != CFS_MODE_DEDUP) return -1;
    if (dt_load(c, e) != 0) return -1;               /* c->dt is this file's */
    if (dedup_index_ready(c) != 0) return -1;        /* matches earlier sessions too */
    const uint8_t *buf = vbuf;
    uint64_t off = (uint64_t)offset;

    if (dedup_range_matches(c, &c->dt, buf, off, size)) return (ssize_t)size;
    /* The match check flushes pending store bytes, which can create @store
     * and realloc c->inodes; the `e` resolved above is not valid across it. */
    e = lu(c, path);
    if (!e) return -1;

    /* Reserve for the whole write before touching anything.  The loop below
     * emits and references one chunk at a time, so a refusal in the middle
     * would leave the earlier chunks referenced but never stored — the file
     * stops resolving.  Charging the raw size where the append will charge
     * the compressed size is conservative, which is the right direction. */
    if (cfs_phys_room(c, (off_t)c->append_off, c->pend_n + size) != 0) return -1;

    /* And a snapshot, for everything that is not the quota: an I/O failure
     * part-way through has the same shape. */
    size_t snap_n = c->dt.n;
    uint64_t snap_ls = c->dt.logical_size;
    CfsRef *snap = NULL;
    if (snap_n) {
        snap = malloc(snap_n * sizeof *snap);
        if (!snap) return -1;
        memcpy(snap, c->dt.v, snap_n * sizeof *snap);
    }

    size_t done = 0;
    while (done < size) {
        size_t avail = size - done;
        size_t clen;
        if (avail < CFS_CDC_MIN) {
            clen = avail;
        } else {
            clen = cfs_cdc_next(buf + done, avail);
            if (clen == 0 || clen > avail) clen = avail;
        }
        uint64_t k[2] = { 0, 0 }, soff = 0;
        int hit = 0;
        if (clen >= CFS_CDC_MIN && c->fi_ready) {
            cfs_feature_hash(buf + done, clen, k);
            hit = cfs_feat_index_get(&c->fi, k, (uint32_t)clen, &soff);
        }
        if (!hit) {
            if (dedup_emit(c, buf + done, clen, &soff) != 0) goto rollback;
            if (clen >= CFS_CDC_MIN && dedup_fi_add(c, buf + done, clen, soff) != 0)
                goto rollback;
        }
        if (dedup_table_put(&c->dt, off + done, clen, soff) != 0) goto rollback;
        done += clen;
    }
    /* dedup_emit() can flush, and a flush can create @store and realloc
     * c->inodes: re-resolve before touching the entry (this was a
     * use-after-free that ASan caught writing the mtime into a freed slot). */
    e = lu(c, path);
    if (!e) goto rollback;
    if (off + size > e->raw.orig_size) e->raw.orig_size = off + size;
    e->raw.mtime = inode_mtime(c);
    c->dt_dirty = 1;
    free(snap);
    return (ssize_t)size;

rollback:
    /* Put the reference table back exactly as it was.  Bytes already staged
     * in the pending buffer stay there and will be appended unreferenced, so
     * they cost a little space until GC reclaims them and cannot corrupt
     * anything; the feature index entries for them stay valid too, because
     * those bytes do reach the store. */
    if (snap) {
        /* dedup_table_put() compacts through a fresh allocation whose size
         * can be smaller than the table was before the write; restoring the
         * snapshot into it would run off the end.  Make room first. */
        if (c->dt.cap < snap_n) {
            CfsRef *p = realloc(c->dt.v, snap_n * sizeof *p);
            if (!p) {
                /* No room to restore: leave the partially updated table as
                 * it is rather than writing past the allocation.  The write
                 * already failed; the table stays internally consistent. */
                free(snap);
                return -1;
            }
            c->dt.v = p;
            c->dt.cap = snap_n;
        }
        memcpy(c->dt.v, snap, snap_n * sizeof *snap);
        free(snap);
    }
    c->dt.n = snap_n;
    c->dt.logical_size = snap_ls;
    return -1;
}

/* Whole-file content-addressed write: the path cfs_write() takes for a
 * regular file on a writable, non-RAW container.
 *
 * The file is chunked with the same CDC pass the merge layer uses, every chunk
 * is looked up in the feature index, and only misses are appended to @store;
 * the file's blocks[] become a reference table (CFS_MODE_DEDUP).  Nothing is
 * ever rewritten afterwards: a duplicate costs one table and no store bytes,
 * which is what `cfs-tool dedup` used to achieve with a full merge + compact.
 *
 * Ordering: store bytes are staged in the handle's pending buffer and the
 * table blocks are written at the append cursor.  cfs_sync() flushes the
 * pending store bytes *before* the inode table that points at them, so a sync
 * that completes leaves no table resolving to a hole.  (As everywhere in this
 * format, the unsafe window is an append that has already overwritten the old
 * table's bytes and has not synced yet; bulk mode only lengthens it.)
 *
 * Quota: dedup_emit() charges the raw bytes it stages (the append will charge
 * their compressed size — conservative), and dedup_write_table() charges the
 * table blocks it writes.  The content never goes through the plain block
 * path, so no byte is charged twice. */
static int cfs_write_dedup(CFS *c, const char *path, const void *vbuf, size_t size) {
    const uint8_t *buf = vbuf;
    if (dedup_pend_ready(c) != 0) return -1;
    if (dedup_index_ready(c) != 0) return -1;

    /* A table cached for another file (this is the write path, so no read or
     * in-place write is holding it) must reach disk before dedup_write_table()
     * would drop it; and a cached table for THIS path is about to become
     * stale.  Either way, drop the cache after flushing. */
    if (c->dt_dirty && dedup_table_flush(c) != 0) return -1;
    dedup_cache_drop(c);

    CfsDedupTable t;
    cfs_dedup_table_init(&t, size);
    size_t done = 0;
    while (done < size) {
        size_t avail = size - done;
        size_t clen;
        if (avail < CFS_CDC_MIN) {
            clen = avail;                    /* short tail: too small to cut */
        } else {
            clen = cfs_cdc_next(buf + done, avail);
            if (clen == 0 || clen > avail) clen = avail;
        }
        uint64_t k[2], soff = 0;
        int hit = 0;
        /* The last chunk of a file may be shorter than CFS_CDC_MIN; those are
         * stored but never indexed, exactly as cfs_dedup_write() does, so the
         * two write paths agree on what the index contains. */
        if (clen >= CFS_CDC_MIN) {
            cfs_feature_hash(buf + done, clen, k);
            hit = cfs_feat_index_get(&c->fi, k, (uint32_t)clen, &soff);
        }
        if (!hit) {
            if (dedup_emit(c, buf + done, clen, &soff) != 0) goto fail;
            if (clen >= CFS_CDC_MIN && dedup_fi_add(c, buf + done, clen, soff) != 0)
                goto fail;
        }
        /* Offsets are file-relative: the whole file is being replaced, so the
         * table starts at logical 0.  Adjacent chunks whose store ranges also
         * continue coalesce into one tuple, which keeps a plain unique file's
         * table at a single reference. */
        if (ref_push(&t, done, clen, soff) != 0) goto fail;
        done += clen;
    }

    InodeEntry *e = lu(c, path);
    int is_new = (e == NULL);
    if (is_new) {
        InodeEntry *na = realloc(c->inodes, (c->inode_count + 1) * sizeof(InodeEntry));
        if (!na) goto fail;
        c->inodes = na;
        e = &c->inodes[c->inode_count];
        memset(e, 0, sizeof(*e));
        e->path = strdup(path);
        if (!e->path) goto fail;
        e->raw.path_len = (uint16_t)strlen(path);
        c->inode_count++;
    }
    if (dedup_write_table(c, e, &t) != 0) {
        if (is_new) {      /* the table write may have allocated a block list */
            free(e->path);
            free(e->raw.blocks);
            e->path = NULL; e->raw.blocks = NULL; e->raw.block_count = 0;
            c->inode_count--;
        }
        goto fail;
    }
    cfs_dedup_table_free(&t);
    /* In bulk mode the pending store bytes and the new table stay in memory;
     * one sync at the end then flushes them together, so the store is
     * compressed in few large slabs and can still see the similarity the
     * dedup itself does.  A non-bulk write syncs here, as before. */
    if (c->batch) { c->dirty = 1; return 0; }
    return cfs_sync(c);

fail:
    /* Store bytes already staged stay staged: they will be appended
     * unreferenced (a few bytes of dead data until GC), never mis-referenced. */
    cfs_dedup_table_free(&t);
    return -1;
}

/* ── maintenance: threshold-driven re-merge and store reclamation ──
 * Writes only append and re-split, so a long-lived container accumulates two
 * kinds of slack: reference tables with more entries than an ideal layout
 * (fragmentation) and @store bytes nothing points at any more (dead data).
 * Both are only worth fixing once they are big enough to pay for a whole-file
 * / whole-store pass, so each has a threshold and this runs at maintenance
 * time, never on the write path.
 * ─────────────────────────────────────────────────────────────── */

typedef struct { uint64_t start, end; } Range;

typedef struct {
    Range   *v;
    uint32_t n, cap;
} Ranges;

static int ranges_add(Ranges *r, uint64_t start, uint64_t end) {
    if (start >= end) return 0;
    if (r->n == r->cap) {
        uint32_t nc = r->cap ? r->cap * 2 : 256;
        Range *nv = realloc(r->v, (size_t)nc * sizeof *nv);
        if (!nv) return -1;
        r->v = nv; r->cap = nc;
    }
    r->v[r->n].start = start;
    r->v[r->n].end = end;
    r->n++;
    return 0;
}

static int range_cmp(const void *a, const void *b) {
    const Range *x = a, *y = b;
    return x->start < y->start ? -1 : x->start > y->start ? 1 : 0;
}

/* Sort and coalesce, so the store's live bytes form disjoint runs. */
static void ranges_merge(Ranges *r) {
    if (r->n < 2) return;
    qsort(r->v, r->n, sizeof *r->v, range_cmp);
    uint32_t w = 0;
    for (uint32_t i = 1; i < r->n; i++) {
        if (r->v[i].start <= r->v[w].end) {
            if (r->v[i].end > r->v[w].end) r->v[w].end = r->v[i].end;
        } else {
            r->v[++w] = r->v[i];
        }
    }
    r->n = w + 1;
}

/* Where a live range ends up after the dead bytes are dropped. */
static uint64_t range_remap(const Ranges *r, uint64_t off) {
    uint64_t acc = 0;
    for (uint32_t i = 0; i < r->n; i++) {
        if (off < r->v[i].start) break;
        if (off < r->v[i].end) return acc + (off - r->v[i].start);
        acc += r->v[i].end - r->v[i].start;
    }
    return acc;      /* dead byte: only reachable from a stale reference */
}

static uint64_t range_total(const Ranges *r) {
    uint64_t t = 0;
    for (uint32_t i = 0; i < r->n; i++) t += r->v[i].end - r->v[i].start;
    return t;
}

/* Split a pending-byte cursor advance so the next writer does not reuse it. */
static void dedup_cursor_reserve(CFS *c, uint64_t off) {
    c->append_off = off;
}

int cfs_dedup_gc(CFS *c, CfsDedupGcStats *out) {
    if (!c || !(c->flags & CFS_RDWR)) return -1;
    /* Same as merge: everything below reads the container from disk. */
    if ((c->pend_n || c->dirty) && cfs_sync(c) != 0) return -1;
    CfsDedupGcStats st;
    memset(&st, 0, sizeof st);
    InodeEntry *se = lu(c, CFS_STORE_PATH);
    if (!se || se->raw.orig_size == 0) { if (out) *out = st; return 0; }
    uint64_t store_sz = se->raw.orig_size;
    st.store_before = store_sz;

    /* Which merged files are fragmented enough to be worth rebuilding. */
    char **paths = malloc(sizeof(char*) * (c->inode_count + 1));
    if (!paths) return -1;
    uint32_t nfrag = 0;
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        if (!e->path || e->raw.mode != CFS_MODE_DEDUP || e->raw.orig_size == 0) continue;
        if (dt_load(c, e) != 0) continue;
        uint64_t ideal = (c->dt.logical_size / CFS_DEDUP_AVG_CHUNK) + 1;
        if ((uint64_t)c->dt.n >= ideal * CFS_DEDUP_FRAG_MAX) {
            paths[nfrag] = strdup(e->path);
            if (!paths[nfrag]) break;
            nfrag++;
        }
    }

    /* Rebuild them: chunk the file against the store's content again, which
     * turns many small fragments back into few large references. */
    int rc = 0;
    if (nfrag) {
        if (dedup_pend_ready(c) != 0) rc = -1;
        if (rc == 0) rc = scan_stream(c, CFS_STORE_PATH, store_sz, NULL);   /* seed index */
        for (uint32_t i = 0; i < nfrag && rc == 0; i++) {
            CfsStat fst;
            if (cfs_stat(c, paths[i], &fst) != 0) { rc = -1; break; }
            CfsDedupTable t;
            cfs_dedup_table_init(&t, fst.size);
            rc = scan_stream(c, paths[i], fst.size, &t);
            if (rc == 0) {
                InodeEntry *e = lu(c, paths[i]);
                if (!e || dedup_write_table(c, e, &t) != 0) rc = -1;
                else {
                    st.refrag_files++;
                    /* Reading the file to rebuild it loaded its OLD table into
                     * the cache; it no longer describes the file. */
                    dedup_cache_drop(c);
                }
            }
            cfs_dedup_table_free(&t);
            if (rc == 0 && (i & 255) == 255) cfs_sync(c);
        }
        if (dedup_pend_flush(c) != 0 && rc == 0) rc = -1;
        if (cfs_sync(c) != 0 && rc == 0) rc = -1;
        se = lu(c, CFS_STORE_PATH);
        if (se) store_sz = se->raw.orig_size;
        st.store_before = store_sz;      /* rebuilding appends; measure from here */
    }
    for (uint32_t i = 0; i < nfrag; i++) free(paths[i]);
    free(paths);
    if (rc != 0) return rc;

    /* Collect every live byte of @store from the (now current) tables. */
    Ranges live;
    memset(&live, 0, sizeof live);
    for (uint32_t i = 0; i < c->inode_count; i++) {
        InodeEntry *e = &c->inodes[i];
        if (!e->path || e->raw.mode != CFS_MODE_DEDUP || e->raw.orig_size == 0) continue;
        if (dt_load(c, e) != 0) continue;
        for (uint32_t r = 0; r < c->dt.n; r++)
            if (ranges_add(&live, c->dt.v[r].store, c->dt.v[r].store + c->dt.v[r].length) != 0) {
                free(live.v); return -1;
            }
    }
    ranges_merge(&live);
    uint64_t tot = range_total(&live);
    st.dead_bytes = tot < store_sz ? store_sz - tot : 0;
    dedup_cache_drop(c);
    if (st.dead_bytes * 100 < store_sz * CFS_DEDUP_DEAD_MAX) {   /* not worth a pass */
        free(live.v);
        if (out) *out = st;
        return 0;
    }

    /* Write the live bytes into a fresh entry, then swap it in for @store. */
    const char *tmp_path = "@store.gc";
    if (cfs_write(c, tmp_path, NULL, 0) != 0) { free(live.v); return -1; }
    uint8_t *buf = malloc(DEDUP_IO_CHUNK);
    if (!buf) { free(live.v); return -1; }
    uint64_t moved = 0;
    for (uint32_t i = 0; i < live.n && rc == 0; i++) {
        uint64_t off = live.v[i].start, end = live.v[i].end;
        while (off < end && rc == 0) {
            size_t want = (size_t)(end - off < DEDUP_IO_CHUNK ? end - off : DEDUP_IO_CHUNK);
            if (cfs_read(c, CFS_STORE_PATH, buf, want, (off_t)off) != (ssize_t)want) { rc = -1; break; }
            InodeEntry *te = lu(c, tmp_path);
            if (!te) { rc = -1; break; }
            /* append through the same cursor discipline as store_append */
            uint32_t nb = 1;
            uint8_t *comp = NULL; size_t cl = 0;
            if (block_hole_pack(c, buf, want, &comp, &cl, 0) != 0) { rc = -1; break; }
            uint32_t old = te->raw.block_count;
            if (cfs_phys_room(c, (off_t)c->append_off, cl)) { free(comp); rc = CFS_ENOSPC; break; }
            if (inode_grow_blocks(te, old + nb) != 0) { free(comp); rc = -1; break; }
            if (cfs_pw(c, comp, cl, (off_t)c->append_off) != (ssize_t)cl) {
                free(comp); rc = -1; break;
            }
            te->raw.blocks[old].offset = c->append_off;
            te->raw.blocks[old].comp_size = (uint32_t)cl;
            te->raw.blocks[old].orig_size = (uint32_t)want;
            dedup_cursor_reserve(c, c->append_off + cl);
            te->raw.orig_size += want;
            free(comp);
            off += want;
            moved += want;
        }
    }
    free(buf);
    if (rc != 0) { free(live.v); cfs_unlink(c, tmp_path); return -1; }

    /* Remap every reference to the compacted layout, then retire the old store. */
    for (uint32_t i = 0; i < c->inode_count && rc == 0; i++) {
        InodeEntry *e = &c->inodes[i];
        if (!e->path || e->raw.mode != CFS_MODE_DEDUP) continue;
        if (!strcmp(e->path, tmp_path)) continue;
        if (dt_load(c, e) != 0) { rc = -1; break; }
        for (uint32_t r = 0; r < c->dt.n; r++)
            c->dt.v[r].store = range_remap(&live, c->dt.v[r].store);
        c->dt_dirty = 1;
        if (dedup_table_flush(c) != 0) { rc = -1; break; }
    }
    st.store_after = moved;
    free(live.v);
    if (rc == 0) {
        InodeEntry *te = lu(c, tmp_path);
        InodeEntry *s2 = lu(c, CFS_STORE_PATH);
        if (!te || !s2) rc = -1;
        else {
            inode_clear_blocks(s2);
            s2->raw.blocks = te->raw.blocks;      /* take the compacted blocks */
            s2->raw.block_count = te->raw.block_count;
            s2->raw.orig_size = te->raw.orig_size;
            s2->raw.mtime = inode_mtime(c);
            te->raw.blocks = NULL;                /* old store bytes are orphaned */
            te->raw.block_count = 0;
            /* @store is now a different, shorter stream, so the pending
             * buffer's append cursor has to follow it.  Nothing can be
             * pending here — gc synced on entry, and the re-merge above
             * flushed — but the cursor is where the *next* write stages its
             * store offsets: left at the old, larger size, every later
             * dedup_emit() would reference bytes past the new store end, the
             * write would still report success, and the reads would fail. */
            c->pend_off = s2->raw.orig_size;
            cfs_unlink(c, tmp_path);
        }
    }
    dedup_cache_drop(c);
    /* Reclamation moved every store byte to a new offset, so the in-memory
     * feature index (whose entries are store offsets) no longer describes the
     * container.  Drop it; the next write rebuilds it from the new @store.
     * Leaving it would make later writes reference the wrong bytes. */
    if (c->fi_ready) { cfs_feat_index_free(&c->fi); c->fi_ready = 0; }
    if (cfs_sync(c) != 0) rc = -1;
    if (out) *out = st;
    return rc;
}
static int dedup_table_flush(CFS *c) {
    if (!c->dt_dirty || !c->dt_path) { c->dt_dirty = 0; return 0; }
    InodeEntry *e = lu(c, c->dt_path);
    if (!e || e->raw.mode != CFS_MODE_DEDUP) { c->dt_dirty = 0; return 0; }
    c->dt_dirty = 0;
    e->raw.orig_size = c->dt.logical_size;
    return dedup_write_table(c, e, &c->dt);
}

/* ── Internal helpers for cfs_ood.c ─────────────────────────────────────── */

ssize_t cfs_block_read_direct(CFS *c, void *buf, size_t size, off_t offset) {
    return cfs_block_read_impl(c, buf, size, offset);
}

int cfs_block_write_direct(CFS *c, const void *buf, size_t size, off_t offset) {
    return cfs_block_write_impl(c, buf, size, offset);
}

int cfs_block_pack_domain(CFS *c, const uint8_t *seg, size_t len,
                          uint8_t **out, size_t *out_cl) {
    return block_hole_pack(c, seg, len, out, out_cl, cfs_block_policy(BLOCK_PATH));
}

int cfs_block_read_comp_domain(CFS *c, uint64_t domain_id,
                               uint8_t **out_buf, size_t *out_len,
                               size_t *out_orig) {
    if (!c || !out_buf || !out_len || !out_orig) return -1;
    *out_buf = NULL; *out_len = 0; *out_orig = 0;
    InodeEntry *e = lu(c, BLOCK_PATH);
    if (!e || e->raw.mode == CFS_MODE_DEDUP) return -1;
    if (domain_id >= e->raw.block_count) return -1;
    for (uint32_t b = 0; b < (uint32_t)domain_id; b++) {
        if (e->raw.blocks[b].orig_size != BLOCK_CHUNK) return -1;
    }
    CfsBlock *blk = &e->raw.blocks[domain_id];
    if (blk->comp_size < CPENC_HEADER_SIZE + 8) return -1;
    uint8_t *buf = malloc(blk->comp_size);
    if (!buf) return -1;
    if (pread(c->fd, buf, blk->comp_size, (off_t)blk->offset) != (ssize_t)blk->comp_size) {
        free(buf);
        return -1;
    }
    *out_buf = buf;
    *out_len = blk->comp_size;
    *out_orig = blk->orig_size;
    return 0;
}

int cfs_block_commit_domain(CFS *c, uint64_t domain_id,
                            const uint8_t *raw_fallback,
                            uint8_t *comp_buf, size_t comp_len,
                            size_t orig_len) {
    if (!c || !comp_buf || orig_len == 0) { free(comp_buf); return -1; }
    uint64_t dom_off = domain_id * (uint64_t)BLOCK_CHUNK;
    uint64_t minsz = dom_off + (uint64_t)orig_len;
    if (block_ensure(c, minsz) != 0) { free(comp_buf); return -1; }
    InodeEntry *e = lu(c, BLOCK_PATH);
    if (!e || e->raw.mode == CFS_MODE_DEDUP) {
        free(comp_buf);
        return raw_fallback ? cfs_block_write_impl(c, raw_fallback, orig_len, (off_t)dom_off) : -1;
    }

    /* Check whether existing block table is 8MB-aligned up to domain_id */
    uint32_t nb = e->raw.block_count;
    int aligned = 1;
    uint64_t cur_end = 0;
    for (uint32_t b = 0; b < nb; b++) {
        if (b < domain_id && e->raw.blocks[b].orig_size != BLOCK_CHUNK) {
            aligned = 0;
            break;
        }
        cur_end += e->raw.blocks[b].orig_size;
    }
    if (!aligned) {
        free(comp_buf);
        return raw_fallback ? cfs_block_write_impl(c, raw_fallback, orig_len, (off_t)dom_off) : -1;
    }

    /* Case 1: replace existing aligned block at index domain_id */
    if (domain_id < nb && e->raw.blocks[domain_id].orig_size == orig_len) {
        if (cfs_phys_room(c, (off_t)c->append_off, comp_len)) {
            free(comp_buf);
            return CFS_ENOSPC;
        }
        uint64_t app = c->append_off;
        if (cfs_pw(c, comp_buf, comp_len, (off_t)app) != (ssize_t)comp_len) {
            free(comp_buf);
            return -1;
        }
        free(comp_buf);
        e->raw.blocks[domain_id].offset = app;
        e->raw.blocks[domain_id].comp_size = (uint32_t)comp_len;
        e->raw.blocks[domain_id].orig_size = (uint32_t)orig_len;
        c->append_off = app + comp_len;
        c->dirty = 1;
        return 0;
    }

    /* Case 2: append at or past cur_end (zero-fill intermediate 8MB blocks if needed) */
    if (domain_id >= nb && cur_end == (uint64_t)nb * (uint64_t)BLOCK_CHUNK) {
        uint64_t pad_blocks = domain_id - nb;
        if (nb + pad_blocks + 1 > CFS_BLOCK_SANITY) {
            free(comp_buf);
            return raw_fallback ? cfs_block_write_impl(c, raw_fallback, orig_len, (off_t)dom_off) : -1;
        }
        uint8_t *zcomp = NULL;
        size_t zcl = 0;
        if (pad_blocks > 0) {
            uint8_t *zeros = calloc(1, BLOCK_CHUNK);
            if (!zeros) { free(comp_buf); return -1; }
            int zrc = block_hole_pack(c, zeros, BLOCK_CHUNK, &zcomp, &zcl,
                                      cfs_block_policy(BLOCK_PATH));
            free(zeros);
            if (zrc != 0) { free(comp_buf); return -1; }
        }
        uint64_t tot_bytes = pad_blocks * (uint64_t)zcl + (uint64_t)comp_len;
        if (cfs_phys_room(c, (off_t)c->append_off, (size_t)tot_bytes)) {
            free(zcomp); free(comp_buf);
            return CFS_ENOSPC;
        }
        if (inode_grow_blocks(e, (uint32_t)(domain_id + 1)) != 0) {
            free(zcomp); free(comp_buf);
            return -1;
        }
        uint64_t app = c->append_off;
        for (uint64_t p = 0; p < pad_blocks; p++) {
            if (cfs_pw(c, zcomp, zcl, (off_t)app) != (ssize_t)zcl) {
                free(zcomp); free(comp_buf);
                return -1;
            }
            CfsBlock *zb = &e->raw.blocks[nb + p];
            memset(zb, 0, sizeof(*zb));
            zb->offset = app;
            zb->comp_size = (uint32_t)zcl;
            zb->orig_size = BLOCK_CHUNK;
            app += zcl;
        }
        free(zcomp);
        if (cfs_pw(c, comp_buf, comp_len, (off_t)app) != (ssize_t)comp_len) {
            free(comp_buf);
            return -1;
        }
        free(comp_buf);
        CfsBlock *blk = &e->raw.blocks[domain_id];
        memset(blk, 0, sizeof(*blk));
        blk->offset = app;
        blk->comp_size = (uint32_t)comp_len;
        blk->orig_size = (uint32_t)orig_len;
        app += comp_len;
        e->raw.block_count = (uint32_t)(domain_id + 1);
        if (e->raw.orig_size < minsz) e->raw.orig_size = minsz;
        c->append_off = app;
        c->dirty = 1;
        return 0;
    }

    /* Fallback for non-aligned tail block */
    free(comp_buf);
    return raw_fallback ? cfs_block_write_impl(c, raw_fallback, orig_len, (off_t)dom_off) : -1;
}
