/* cfs_fat.h — FAT32 read/write on a device range.
 *
 * The formatter (cfs_mkfs_fat32.c) can only create an empty volume.  This
 * driver is the other half: it parses the BPB of a volume that already
 * exists — in a container, in a partition of one, or in an image written
 * into one — and reads and writes files the way an ESP needs to be filled
 * (a UEFI firmware volume is FAT).  Every access goes through
 * cfs_block_read()/cfs_block_write() on the range (base, size), so the
 * volume may start at any offset and its sectors may be any power-of-two
 * size the BPB declares.
 *
 * Scope: FAT32 read/write; FAT12 and FAT16 are read-only.  A FAT12/16
 * volume (fixed root region, 12-bit packed or 16-bit entries) is opened
 * for reading, and cfs_fat_open(..., writable=1) refuses it with EROFS
 * rather than risk corrupting it.  FAT12 vs FAT16 follows the BPB's
 * cluster count (below 4085 / below 65525), as the specification does.
 * LFN (long file name) entries are read and written; names that fit 8.3
 * with the same uppercase spelling are stored without one.  FSInfo is
 * maintained on close for FAT32 when the sector is present and
 * well-formed; the free count is computed by scanning the FAT rather than
 * trusted from the sector.
 *
 * Concurrency: one handle per volume, one thread.  A file handle must be
 * closed before its volume, but cfs_fat_close() commits handles left open
 * rather than losing their metadata (they become invalid afterwards).
 */
#ifndef CFS_FAT_H
#define CFS_FAT_H
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* CFS is declared the same way in cfs.h; a repeated typedef of one struct
 * type is legal in C11 and lets either header be included first. */
typedef struct CFS CFS;

typedef struct CfsFat CfsFat;

/* One directory entry as the driver presents it.  `name` is the long name
 * when a valid LFN sequence precedes the entry, otherwise the decoded 8.3
 * name (lowercased where the NT case flags ask for it).  `short_name` is
 * always the decoded 8.3 alias; a lookup matches either spelling, the way
 * DOS tools let a volume be reached by its short names.
 *
 * The 8.3 bytes are copied as stored (OEM code page), not transcoded: a
 * name that only exists as a short name and contains bytes >= 0x80 is
 * returned as those raw bytes, which may not be valid UTF-8.  ASCII short
 * names are exact; long names arrive through the LFN entries as UTF-16 and
 * are converted properly. */
typedef struct {
    char     name[768];       /* LFN is at most 255 UTF-16 units (3 bytes/unit) */
    char     short_name[16];
    uint8_t  is_dir;
    uint8_t  attr;            /* raw FAT attribute byte */
    uint32_t first_cluster;
    uint64_t size;            /* bytes; always 0 for directories */
    uint64_t mtime;           /* Unix seconds; 0 when the entry carries no time */
} CfsFatEntry;

#define CFS_FAT_CREATE 0x01   /* create the file when it does not exist */
#define CFS_FAT_TRUNC  0x02   /* discard its contents first */

/* ─── Volume ────────────────────────────────────────────────── */
/* Parse the volume at (base, size) inside the container.  writable enables
 * the write half of the API for FAT32; a FAT12/FAT16 volume is read-only,
 * and requesting writable on one returns NULL with errno EROFS.  Returns
 * NULL with errno set: EINVAL for a volume that is not a supported FAT
 * variant or whose geometry does not add up, EIO when the boot sector/FAT
 * cannot be read, EINVAL when mirrored FAT copies disagree, and EIO when
 * the FAT32 root directory chain is broken.  The free-cluster count is
 * computed by scanning the FAT, so a stale FSInfo cannot make later
 * allocation overwrite live data.
 *
 * cfs_fat_close() commits the FAT cache, FSInfo and any file handle still
 * open, then releases everything.  Returns 0, or -1 if a commit failed. */
CfsFat *cfs_fat_open(CFS *c, uint64_t base, uint64_t size, int writable);
int     cfs_fat_close(CfsFat *f);

/* Stamp directory entries this handle creates or updates with the fixed
 * POSIX time `t` (encoded as UTC, so the bytes do not depend on TZ) instead
 * of the wall clock.  A writable-volume image builder uses this to make two
 * builds of the same content byte-identical; it has no effect on a
 * read-only handle. */
void    cfs_fat_set_fixed_time(CfsFat *f, uint32_t t);

/* Capacity in bytes of the data area, and the free part of it. */
int cfs_fat_statfs(CfsFat *f, uint64_t *total_bytes, uint64_t *free_bytes);

/* ─── Directories ───────────────────────────────────────────── */
/* Store up to max entries in out and return their number.  "." and ".."
 * and volume-label records are not listed.  path must name a directory.
 * Returns -1 with errno (ENOENT, ENOTDIR) on failure. */
int cfs_fat_ls(CfsFat *f, const char *path, CfsFatEntry *out, int max);
/* Stat one path; "/" names the root directory.  Does not walk a file's
 * cluster chain (open does), so a corrupt file is still stat-able. */
int cfs_fat_stat(CfsFat *f, const char *path, CfsFatEntry *out);

/* Create one directory, including its "." and ".." records.  Paths may be
 * nested; the parents must already exist.  Returns 0 or -1 with errno
 * (EEXIST, ENOENT, ENOTDIR, ENOSPC, ENAMETOOLONG, EINVAL). */
int cfs_fat_mkdir(CfsFat *f, const char *path);

/* Delete a file, or an empty directory.  The chain is validated before the
 * entry is touched, so a damaged chain leaves the entry in place and fails
 * with EIO instead of leaking half of it.  The short entry and its LFN
 * records are marked 0xE5 and the chain returns to the free pool.
 * Returns 0 or -1 (ENOENT, ENOTEMPTY, EIO, EROFS). */
int cfs_fat_unlink(CfsFat *f, const char *path);

/* ─── Whole-file helpers ────────────────────────────────────── */
/* Read at most bufsz bytes of path into buf; *out_size receives the number
 * of bytes read (which may be less than the file size).  A directory is
 * EISDIR.  Returns 0 or -1. */
int cfs_fat_read_file(CfsFat *f, const char *path, void *buf, size_t bufsz,
                      size_t *out_size);
/* Create (or truncate) path and write size bytes.  On ENOSPC the file is
 * left with the bytes that did land and the error is reported.  Returns 0
 * or -1. */
int cfs_fat_write_file(CfsFat *f, const char *path, const void *buf, size_t size);

/* ─── File handles ──────────────────────────────────────────── */
typedef struct CfsFatFile CfsFatFile;

/* flags is a combination of CFS_FAT_CREATE and CFS_FAT_TRUNC (0 opens an
 * existing file).  Opening validates the whole cluster chain — loops and
 * out-of-range links fail with EIO here rather than during a read — and
 * checks that the size fits the chain.  A directory is EISDIR; a missing
 * file without CFS_FAT_CREATE is ENOENT; create/truncate on a read-only
 * volume is EROFS. */
int cfs_fat_file_open(CfsFat *f, const char *path, int flags, CfsFatFile **out);
/* Read up to size bytes at offset; returns the count (0 at/past EOF) or -1
 * with EIO for a broken chain.  Writes extend the file, zero-filling a gap
 * left by an offset past EOF.  Metadata (size, first cluster, write time)
 * reaches the directory entry on cfs_fat_file_close()/sync(). */
ssize_t cfs_fat_file_read(CfsFatFile *fh, void *buf, size_t size, uint64_t offset);
ssize_t cfs_fat_file_write(CfsFatFile *fh, const void *buf, size_t size, uint64_t offset);
uint64_t cfs_fat_file_size(CfsFatFile *fh);
int cfs_fat_file_sync(CfsFatFile *fh);   /* commit dirent + FAT cache */
int cfs_fat_file_close(CfsFatFile *fh);

#ifdef __cplusplus
}
#endif
#endif /* CFS_FAT_H */
