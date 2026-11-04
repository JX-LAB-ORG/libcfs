/* cfs_exfat_fs.h — exFAT read/write on a device range.
 *
 * The formatter (cfs_mkfs_exfat.c) can only create an empty volume.  This
 * driver is the other half, exactly as cfs_fat.h is for FAT32: it parses the
 * exFAT boot sector, walks directory entry sets, follows cluster chains and
 * fills an already-formatted volume.  Every access goes through
 * cfs_block_read()/cfs_block_write() on the range (base, size), so the volume
 * may start at any offset and the BPB's sector size may be 512, 1024, 2048 or
 * 4096 bytes.
 *
 * On-disk input is treated as hostile.  A file directory entry set is only
 * trusted after its 16-bit set checksum and its UTF-16 name hash both match;
 * a set that fails either check is skipped, never decoded.  Cluster chains
 * are bounded by ClusterCount, so a loop, a free link, an end-of-chain
 * marker in the middle of a chain or a link outside the cluster heap is EIO
 * rather than a hang.  Every cluster a chain names must also be marked
 * allocated in the allocation bitmap — the bitmap is authoritative, and is
 * what allocation consults; the PercentInUse byte is maintained but never
 * believed.
 *
 * Scope: one handle per volume, one thread; a file handle must be closed
 * before its volume, but cfs_exfat_close() commits handles left open rather
 * than losing their metadata (they become invalid afterwards).  TextFAT,
 * ACLs, timestamps beyond create/last-modified, and up-case-table
 * normalisation are not implemented.  Names are stored as UTF-16LE and may
 * be up to 255 units; because the standard up-case table is not applied,
 * writes accept ASCII names only (errno EINVAL otherwise), which is the
 * subset for which ASCII folding equals the table.  Reads still parse any
 * UTF-16 name; a set whose hash was computed with a non-ASCII mapping is
 * skipped like any other unverifiable set.
 */
#ifndef CFS_EXFAT_FS_H
#define CFS_EXFAT_FS_H
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* CFS is declared the same way in cfs.h; a repeated typedef of one struct
 * type is legal in C11 and lets either header be included first. */
typedef struct CFS CFS;

typedef struct CfsExfat CfsExfat;

/* One directory entry as the driver presents it.  `name` is UTF-8.  `size`
 * for a directory is 0 (its stream length is internal).  `mtime` is Unix
 * seconds from the LastModifiedTimestamp, or 0 when the field is empty. */
typedef struct {
    char     name[768];       /* at most 255 UTF-16 units, 3 bytes each */
    uint8_t  is_dir;
    uint16_t attr;            /* raw exFAT FileAttributes */
    uint32_t first_cluster;
    uint64_t size;            /* bytes; always 0 for directories */
    uint64_t mtime;
} CfsExfatEntry;

#define CFS_EXFAT_CREATE 0x01   /* create the file when it does not exist */
#define CFS_EXFAT_TRUNC  0x02   /* discard its contents first */

/* ─── Volume ────────────────────────────────────────────────── */
/* Parse the volume at (base, size) inside the container.  Returns NULL with
 * errno set: EINVAL for a missing/unsupported boot sector, a boot-region
 * checksum that matches neither the main nor the backup region, or geometry
 * that does not add up (FAT offset/length zero, ClusterCount zero or past
 * its 32-bit ceiling, the root cluster outside the heap, the heap overlapping
 * the FATs, or the volume running past `size`); EIO when a required read
 * fails or the root directory / allocation bitmap cannot be walked;
 * ENOMEM; EROFS is never returned at open — a read-only handle simply
 * refuses the write half later.
 *
 * The free-cluster count is recomputed from the allocation bitmap at open,
 * so a stale PercentInUse byte cannot make allocation overwrite live data.
 * cfs_exfat_close() commits the FAT cache, the bitmap, any file handle still
 * open and the boot sector's dirty/PercentInUse fields, then releases
 * everything.  Returns 0, or -1 if a commit failed. */
CfsExfat *cfs_exfat_open(CFS *c, uint64_t base, uint64_t size, int writable);
int       cfs_exfat_close(CfsExfat *f);

/* Capacity in bytes of the cluster heap, and the free part of it. */
int cfs_exfat_statfs(CfsExfat *f, uint64_t *total_bytes, uint64_t *free_bytes);

/* ─── Directories ───────────────────────────────────────────── */
/* Store up to max entries in out and return their number.  Volume labels,
 * allocation-bitmap and up-case-table records and deleted entries are not
 * listed.  path must name a directory.  Returns -1 with errno (ENOENT,
 * ENOTDIR, EIO) on failure. */
int cfs_exfat_ls(CfsExfat *f, const char *path, CfsExfatEntry *out, int max);
/* Stat one path; "/" names the root directory.  Does not walk a file's
 * cluster chain (open does), so a corrupt file is still stat-able. */
int cfs_exfat_stat(CfsExfat *f, const char *path, CfsExfatEntry *out);

/* Create one directory.  Paths may be nested; the parents must exist.  A
 * directory starts as one zeroed cluster (exFAT has no "." / ".." entries).
 * Returns 0 or -1 with errno (EEXIST, ENOENT, ENOTDIR, ENOSPC,
 * ENAMETOOLONG, EINVAL, EROFS). */
int cfs_exfat_mkdir(CfsExfat *f, const char *path);

/* Delete a file, or an empty directory.  The chain is validated before the
 * entry is touched, so a damaged chain leaves the entry in place and fails
 * with EIO instead of leaking half of it.  The in-use bit is cleared on the
 * primary entry and its secondary entries, and the chain's FAT entries and
 * bitmap bits return to the free pool.
 * Returns 0 or -1 (ENOENT, ENOTEMPTY, EIO, EROFS). */
int cfs_exfat_unlink(CfsExfat *f, const char *path);

/* ─── Whole-file helpers ────────────────────────────────────── */
/* Read at most bufsz bytes of path into buf; *out_size receives the number
 * of bytes read (which may be less than the file size).  Bytes past
 * ValidDataLength read as zero.  A directory is EISDIR.  Returns 0 or -1. */
int cfs_exfat_read_file(CfsExfat *f, const char *path, void *buf,
                        size_t bufsz, size_t *out_size);
/* Create (or truncate) path and write size bytes.  On ENOSPC the file is
 * left with the bytes that did land and the error is reported.  Returns 0
 * or -1. */
int cfs_exfat_write_file(CfsExfat *f, const char *path, const void *buf,
                         size_t size);

/* ─── File handles ──────────────────────────────────────────── */
typedef struct CfsExfatFile CfsExfatFile;

/* flags is a combination of CFS_EXFAT_CREATE and CFS_EXFAT_TRUNC (0 opens
 * an existing file).  Opening validates the whole cluster chain — loops,
 * out-of-range links and clusters the bitmap does not mark allocated fail
 * with EIO here rather than during a read — and checks that the size fits
 * the chain.  A directory is EISDIR; a missing file without CREATE is
 * ENOENT; create/truncate on a read-only volume is EROFS. */
int cfs_exfat_file_open(CfsExfat *f, const char *path, int flags,
                        CfsExfatFile **out);
/* Read up to size bytes at offset; returns the count (0 at/past EOF) or -1
 * with EIO for a broken chain.  Writes extend the file, zero-filling a gap
 * left by an offset past EOF.  Metadata (size, first cluster, ValidDataLength,
 * write time) reaches the directory entry on cfs_exfat_file_sync()/close(). */
ssize_t cfs_exfat_file_read(CfsExfatFile *fh, void *buf, size_t size,
                            uint64_t offset);
ssize_t cfs_exfat_file_write(CfsExfatFile *fh, const void *buf, size_t size,
                             uint64_t offset);
uint64_t cfs_exfat_file_size(CfsExfatFile *fh);
int cfs_exfat_file_sync(CfsExfatFile *fh);   /* commit dirent + FAT + bitmap */
int cfs_exfat_file_close(CfsExfatFile *fh);

#ifdef __cplusplus
}
#endif
#endif /* CFS_EXFAT_FS_H */
