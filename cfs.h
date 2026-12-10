#ifndef CFS_H
#define CFS_H
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>      /* FILE, for cfs_verify()'s report stream */
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ─── Versions ─────────────────────────────────────────────── */
/* The release this source tree is.  Kept apart from CFS_VERSION, which is
 * the on-disk container format: the code can move without the format
 * moving, and vice versa, so a bug report has to be able to name both. */
#define CFS_TOOL_VERSION "0.1.0"

/* ─── Flags ────────────────────────────────────────────────── */
#define CFS_RDONLY  0x01
#define CFS_RDWR    0x02
#define CFS_CREATE  0x04
#define CFS_RAW     0x08   /* store data uncompressed (RAW passthrough); enabled
                            * by cfs_set_raw() or at build time (mkfs --raw)
                            * and persisted in the superblock.  Raw blocks
                            * serve reads and writes at slice granularity —
                            * see the README. */

/* ─── Error codes ──────────────────────────────────────────── */
/* cfs_block_write() returns this when the write would land past the device
 * capacity.  The declared size is a hard limit, the way a real disk's is —
 * growing the device is explicit (cfs_block_resize), so a guest cannot push
 * the container, or the host file behind it, past what it was created with.
 * Layers that surface errors to a guest map this to ENOSPC, so a full
 * container reads as a full disk rather than as an I/O error. */
#define CFS_ENOSPC  (-28)   /* same value as ENOSPC */

/* ─── Opaque container handle ──────────────────────────────── */
typedef struct CFS CFS;

/* ─── Directory entry ──────────────────────────────────────── */
typedef struct {
    char     name[256];
    uint8_t  is_dir;
    uint64_t size;
    uint64_t mtime;
} CfsDirEntry;

/* ─── Stat ─────────────────────────────────────────────────── */
typedef struct {
    uint64_t size;
    uint64_t mtime;
    uint16_t mode;     /* 0=file, 1=dir, 2=symlink, 3=dedup, 4=flash */
    uint32_t block_count;
} CfsStat;

/* ─── Truncate ──────────────────────────────────────────────── */
int    cfs_truncate(CFS *cfs, const char *path, uint64_t size);

/* ─── Symlink ───────────────────────────────────────────────── */
int    cfs_symlink(CFS *cfs, const char *target, const char *linkpath);
ssize_t cfs_readlink(CFS *cfs, const char *path, char *buf, size_t bufsiz);

/* ─── Rename ────────────────────────────────────────────────── */
int    cfs_rename(CFS *cfs, const char *oldpath, const char *newpath);

/* ─── Utimens / Chmod / Chown ───────────────────────────────── */
int    cfs_utimens(CFS *cfs, const char *path, uint64_t atime, uint64_t mtime);

/* ─── Compact / Unpack ─────────────────────────────────────── */
int    cfs_compact(CFS *cfs);
int    cfs_unpack(CFS *cfs, const char *cfs_path, const char *local_path);

/* ─── Merge layer (content-addressed dedup) ──────────────────
 * cfs_dedup_merge() walks every plain file, moves its bytes into the
 * shared @store stream and rewrites the inode as a reference table.
 * Step 1 stores each file as a single whole-file reference (plumbing
 * only, no matching); feature matching lands on top of the same tables. */
typedef struct {
    uint32_t merged_files;   /* files converted to reference tables */
    uint32_t skipped;        /* files left alone (empty/dirs/reserved) */
    uint64_t logical_bytes;  /* bytes now served through references */
    uint64_t store_bytes;    /* bytes appended to @store */
    uint64_t table_bytes;    /* serialised reference-table bytes */
} CfsDedupStats;

typedef struct {
    uint32_t refrag_files;   /* files rebuilt because they fragmented */
    uint64_t dead_bytes;     /* unreferenced @store bytes found */
    uint64_t store_before;   /* @store size entering the reclamation */
    uint64_t store_after;    /* @store size leaving it (0 = no pass run) */
} CfsDedupGcStats;

int    cfs_dedup_merge(CFS *cfs);
int    cfs_dedup_stats(CFS *cfs, CfsDedupStats *out);
/* Threshold-driven maintenance: rebuild the tables that fragmented past
 * CFS_DEDUP_FRAG_MAX and drop @store bytes nothing references once they pass
 * CFS_DEDUP_DEAD_MAX.  Never runs on the write path. */
int    cfs_dedup_gc(CFS *cfs, CfsDedupGcStats *out);
/* Write into a file that cfs_dedup_merge() turned into a reference table.
 * Identical bytes are a no-op; otherwise the range is chunked, matched
 * against the feature index and the misses appended to @store. */
ssize_t cfs_dedup_write(CFS *cfs, const char *path, const void *buf,
                        size_t size, off_t offset);

/* ─── Physical quota ───────────────────────────────────────────
 * The declared device size says how big the container looks from the inside;
 * this says how much host space it may occupy.  A repetitive archive can
 * expand to terabytes inside while costing almost nothing outside, so the
 * two are deliberately independent — and only this one protects the host
 * when a small archive carries a lot of *unique* data.
 *
 * Enforced where data blocks are appended; metadata always lands, so a full
 * container stays consistent instead of corrupt.  0 = unlimited.  The
 * CFS_MAX_PHYSICAL environment variable sets it at open. */
int      cfs_set_physical_limit(CFS *cfs, uint64_t bytes);
uint64_t cfs_physical_limit(CFS *cfs);
uint64_t cfs_physical_used(CFS *cfs);   /* bytes the container file occupies */

/* ─── Block Device Layer ───────────────────────────────────── */
/* Opt-in I/O trace.  Set CFS_BLOCK_TRACE to a file path before the process
 * issues its first block call; every cfs_block_read() and device write then
 * appends one line to that file (append-only, one write(2) per line):
 *
 *   CFSBLK ts=SEC.NSEC op=read off=OFF len=LEN ret=RET errno=E path=P
 *          slice=S decode=D zero=Z dedup=U
 *   CFSBLK ts=SEC.NSEC op=write off=OFF len=LEN ret=RET errno=E
 *   CFSBLK ts=SEC.NSEC op=truncated entries=N max=N
 *
 * P names the mechanism that served the read: slice (verbatim bytes, checked
 * against the slice table where the block has one), decode (whole-block
 * CPEnc decode), zeros (sparse bytes that were never written), dedup
 * (reference table), mixed, or none (the call failed before serving a byte).
 * The *_= fields are the byte counts.  CFS_BLOCK_TRACE_MAX caps the number of
 * entries (default 10000); the entry after the cap is op=truncated and the
 * file is closed.
 *
 * The trace is diagnostic only: when the variable is unset the block path
 * pays one cached check, and an unopenable file, a failed write or a full
 * trace never changes a result or errno.  test/cfs_block_trace_sum.sh
 * summarises a log (first 20 reads, distinct offset ranges, failures, total).
 *
 * The block-hook shim needs no extra switch: its read()/pread()/mmap() and
 * write() paths call these functions, so setting the variable in the process
 * that preloads cfs_block_hook.so is enough.  Like the rest of the block
 * layer, the trace assumes one thread per handle. */
ssize_t cfs_block_read(CFS *cfs, void *buf, size_t size, off_t offset);
/* All-or-nothing: 0 on success, non-zero if any part was refused. */
int     cfs_block_write(CFS *cfs, const void *buf, size_t size, off_t offset);
/* Short-write form, like write(2): returns the number of bytes that landed,
 * or -1 if none did.  A device write is cut at 8MB boundaries, so a range
 * that runs into the end of the device — or into the physical quota — can
 * land its early part and refuse the rest; callers that face a guest should
 * use this one and report the short count rather than failing the whole
 * write. */
ssize_t cfs_block_write_some(CFS *cfs, const void *buf, size_t size, off_t offset);
uint64_t cfs_block_size(CFS *cfs);
/* Grow-only: extends the declared device capacity.  A size below the current
 * one is refused with EINVAL — shrinking would strand the blocks past the new
 * end (nothing reclaims them), so reporting success for it would claim a
 * shrink that never happened. */
int     cfs_block_resize(CFS *cfs, uint64_t size);

/* ─── Disk identity ────────────────────────────────────────────
 * Declared when the container is created, carried by the container itself:
 * the image says what kind of drive it is, the way a USB stick carries its
 * own identity.  The hook and external device models report it.  This
 * is device metadata, not disk content — no formatter can put it in a
 * filesystem, which is why it lives in the superblock. */
#define CFS_DISK_SSD 0   /* fixed, non-rotating */
#define CFS_DISK_HDD 1   /* fixed, spinning */
#define CFS_DISK_USB 2   /* removable flash drive */
#define CFS_DISK_SD  3   /* removable SD card */

typedef struct {
    int  kind;         /* CFS_DISK_* */
    int  removable;    /* USB/SD style removable media */
    int  rotational;   /* spinning disk vs SSD/flash */
    char model[24];    /* derived from the kind */
} CfsDiskAttrs;

int cfs_disk_set(CFS *cfs, int kind);
int cfs_disk_get(CFS *cfs, CfsDiskAttrs *out);

/* ─── Partition layer (standard MBR/GPT inside @block) ─────── */
typedef struct {
    int      index;      /* 1-based partition number */
    uint64_t start;      /* byte offset inside @block */
    uint64_t size;       /* byte size */
    int      is_gpt;     /* 1 = GPT partition, 0 = MBR */
    uint8_t  mbr_type;   /* MBR type byte (0 for GPT) */
    int      bootable;   /* 1 = boot flag (MBR status 0x80) */
    char     type_str[40];
    char     guid[37];   /* GPT partition *type* GUID */
    char     uguid[37];  /* GPT unique partition GUID (preserved on rebuild) */
    char     name[37];   /* GPT partition name (UTF-8, preserved on rebuild) */
    uint64_t attrs;      /* GPT attribute bits (bit 2 = legacy bootable,
                          * bit 60 = read-only); 0 for MBR */
} CfsPartition;

#define CFS_PART_NONE 0
#define CFS_PART_MBR  1
#define CFS_PART_GPT  2

int     cfs_part_count(CFS *cfs);                 /* 0 = no table (bare disk) */
int     cfs_part_get(CFS *cfs, int idx, CfsPartition *out);
ssize_t cfs_part_read(CFS *cfs, int idx, void *buf, size_t size, off_t offset);
int     cfs_part_write(CFS *cfs, int idx, const void *buf, size_t size, off_t offset);
int     cfs_part_label(CFS *cfs, int kind);       /* CFS_PART_NONE/MBR/GPT */
int     cfs_part_table_kind(CFS *cfs);            /* parsed table kind, -1 on error */
int     cfs_part_add(CFS *cfs, uint64_t start, uint64_t size,
                     uint8_t mbr_type, const char *guid, int bootable);
/* Same as cfs_part_add, but the GPT attribute bits are stored by the save
 * that creates the entry, so a reader never sees a partition whose flags are
 * still to be applied.  Ignored for MBR. */
int     cfs_part_add_attrs(CFS *cfs, uint64_t start, uint64_t size,
                           uint8_t mbr_type, const char *guid, int bootable,
                           uint64_t attrs);
int     cfs_part_del(CFS *cfs, int idx);
int     cfs_part_type(CFS *cfs, int idx, uint8_t mbr_type, const char *guid, int bootable);
void    cfs_part_invalidate(CFS *cfs);

/* ─── Self-contained mkfs ──────────────────────────────────── */
int     cfs_mkfs_ext4(CFS *cfs, uint64_t disk_sz);
int     cfs_mkfs_ext4_at(CFS *cfs, uint64_t base_off, uint64_t size);
/* Same, with the filesystem timestamp chosen by the caller instead of the
 * clock: the installer passes the ISO's volume date so installing the same
 * ISO twice produces byte-identical images. */
int     cfs_mkfs_ext4_at_time(CFS *cfs, uint64_t base_off, uint64_t size, uint32_t t);
int     cfs_mkfs_ext4_install(CFS *cfs, uint64_t base_off, uint64_t size,
                              const uint8_t *iso_img, size_t iso_sz);
int     cfs_mkfs_fat32(CFS *cfs, uint64_t disk_sz);
int     cfs_mkfs_fat32_at(CFS *cfs, uint64_t base_off, uint64_t size);
/* Same, with the volume id derived from `t` and the geometry instead of the
 * clock and pid: the installer passes the ISO's volume date so building the
 * ESP twice from one ISO produces byte-identical bytes. */
int     cfs_mkfs_fat32_at_time(CFS *cfs, uint64_t base_off, uint64_t size,
                               uint32_t t);
int     cfs_mkfs_exfat(CFS *cfs, uint64_t disk_sz);
int     cfs_mkfs_exfat_at(CFS *cfs, uint64_t base_off, uint64_t size);
/* Same, with sectors-per-cluster forced (0 = choose by volume size). */
int     cfs_mkfs_exfat_at_spc(CFS *cfs, uint64_t base_off, uint64_t size,
                              uint32_t spc);
int     cfs_mkfs_swap(CFS *cfs, uint64_t disk_sz);
int     cfs_mkfs_swap_at(CFS *cfs, uint64_t base_off, uint64_t size);

/* ─── FAT32 reader/writer ──────────────────────────────────────
 * The formatter above creates an empty volume; cfs_fat.h drives one:
 * BPB parsing, directory/LFN listing, files, directories, allocation and
 * deletion on the range (base, size).  Included next to the formatter it
 * complements, so a caller that can make a FAT volume can also fill it. */
#include "cfs_fat.h"

/* ─── exFAT reader/writer ──────────────────────────────────────
 * The same shape as cfs_fat.h, for the other formatter above: boot-sector
 * parsing, entries in checksummed/name-hashed sets, cluster chains, the
 * allocation bitmap, and file/directory creation and deletion on the range
 * (base, size). */
#include "cfs_exfat_fs.h"

/* ─── ext2/3/4 reader ──────────────────────────────────────────
 * Read an ext4 (or ext2/ext3) filesystem inside a device range: superblock
 * and group descriptor validation, extents and classic block maps,
 * directories, symlinks and file data.  Included next to the formatter and
 * installer, so a caller that can write an ext4 partition can also inspect
 * one — including a disk produced by the host's mke2fs. */
#include "cfs_ext4_fs.h"

/* ─── Stats ────────────────────────────────────────────────── */
typedef struct {
    uint64_t total_orig_size;
    uint64_t total_compressed_size;
    float    compress_ratio;
    uint32_t file_count;
} CfsStats;

/* ─── Lifecycle ────────────────────────────────────────────── */
CFS   *cfs_open(const char *path, int flags);
/* Take the exclusive lock on a handle opened with CFS_NO_LOCK set.  errno is
 * EBUSY when another process holds it.  The preload hook defers its lock to
 * the first container path it resolves, so that a process which merely shares
 * a shell pipeline with a mount client never takes the lock at all. */
int    cfs_lock_now(CFS *cfs);   /* 0 = locked, -1 = EBUSY / invalid */
void   cfs_close(CFS *cfs);

/* ─── Read (auto-decompress) ───────────────────────────────── */
ssize_t cfs_read(CFS *cfs, const char *path,
                 void *buf, size_t size, off_t offset);
void   *cfs_read_all(CFS *cfs, const char *path, size_t *out_size);

/* ─── Directory ────────────────────────────────────────────── */
int    cfs_ls(CFS *cfs, const char *dir,
              CfsDirEntry *entries, int max_entries);
int    cfs_stat(CFS *cfs, const char *path, CfsStat *out);
int    cfs_mkdir(CFS *cfs, const char *path);
int    cfs_unlink(CFS *cfs, const char *path);

/* ─── Write (P1 — append new file) ─────────────────────────── */
int    cfs_write(CFS *cfs, const char *path,
                 const void *buf, size_t size);
int    cfs_pack(CFS *cfs, const char *cfs_path, const char *local_path);

/* Bulk-write mode.  With `on`, a successful write leaves the pending @store
 * bytes and the inode table in memory until the next cfs_sync(), finalise or
 * close, so importing many files compresses @store in a few large slabs
 * instead of one small slab per file — small slabs cannot see the similarity
 * between files, which is what dedup relies on.  The sync window is the one a
 * single write already has (an append reuses the old inode-table bytes), only
 * longer; use it for a build/import that can be redone, not as a durability
 * promise.  Turning it off syncs first.  Returns 0, or -1 on a read-only
 * handle or a failed final sync. */
int    cfs_set_batch(CFS *cfs, int on);

/* ─── Batch creation (build container from scratch) ──────────── */
CFS   *cfs_create(const char *path);
/* Same, with the superblock's creation timestamp chosen by the caller
 * instead of the clock.  Every inode mtime this handle writes is fixed to
 * the same value too, including superseded copies of the metadata the
 * container keeps after a crash (the bytes stay), so two builds driven
 * through cfs_create_at() are byte-identical containers, not just disks.
 * The installer passes the ISO's volume date; cfs_create() keeps the wall
 * clock. */
CFS   *cfs_create_at(const char *path, uint64_t created_at);
/* Mark a container as RAW (uncompressed) and persist it in the
 * superblock.  Must be called on a fresh container before writing data;
 * afterwards every open() of the file enters uncompressed mode
 * automatically. */
int    cfs_set_raw(CFS *c);
int    cfs_add_file(CFS *cfs, const char *vpath,
                    const void *buf, size_t size);
int    cfs_finalise(CFS *cfs);

/* ─── Stats ────────────────────────────────────────────────── */
void   cfs_stats(CFS *cfs, CfsStats *out);

/* ─── Container self-check ─────────────────────────────────────
 * Walks the superblock, the inode table, every block table and every DEDUP
 * reference table with a parser of its own — independent of cfs.c's, so the
 * two disagreeing is itself a finding — and reports each inconsistency with
 * the offending inode, path and field.  Read-only, and deliberately *not*
 * taking a CFS*: it has to work on containers too broken for cfs_open() to
 * accept, which is exactly the case worth checking.  Takes a path and writes
 * its report to `out`.
 *
 * Returns the number of errors found (0 = consistent), or -1 if the file
 * could not be opened at all. */
#define CFS_VERIFY_DEEP  0x01   /* decode every block and re-read every file */
int    cfs_verify(const char *path, unsigned flags, FILE *out);

/* ─── Flash media ──────────────────────────────────────────────
 * A "@flash.<tag>" entry is a real flash medium, not a file; its API lives in
 * cfs_flash.h.  Included last so this header owns the CFS typedef. */
/* ─── Out-of-Domain (乱域) async block write & compression ────
 * Separates the frontline 4KB dirty hot domain from background multi-core
 * out-of-order cpenc compression with atomic epoch metadata flips. */
typedef struct {
    uint64_t hot_writes;
    uint64_t hot_coalesced;
    uint64_t hot_read_hits;
    uint64_t domains_dispatched;
    uint64_t domains_committed;
    uint64_t bytes_compressed_in;
    uint64_t bytes_compressed_out;
    uint64_t hot_bytes_current;
    uint64_t commit_epochs;
} CfsOodStats;

int  cfs_ood_enable(CFS *cfs, int workers, size_t hot_budget_bytes);
int  cfs_ood_flush(CFS *cfs);
int  cfs_ood_disable(CFS *cfs);
int  cfs_ood_stats(CFS *cfs, CfsOodStats *out);

#include "cfs_flash.h"

#ifdef __cplusplus
}
#endif
#endif /* CFS_H */
