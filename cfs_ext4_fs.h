/* cfs_ext4_fs.h — read-only ext2/3/4 filesystem driver on a device range.
 *
 * The formatter (cfs_mkfs_ext4.c) and the installer (cfs_ext4_install.c)
 * create ext4 filesystems; this header is the reader for what they, the
 * host's mke2fs, or a real installation put inside a container.  Every
 * access goes through cfs_block_read() on the range (base, size), so the
 * filesystem may start at any offset — a whole disk, a partition of one,
 * or an image written into a container — and its block size is taken from
 * the superblock (1024, 2048, 4096, ... up to 65536).
 *
 * What is supported
 *   - ext2, ext3 and ext4 superblocks and 32- or 64-byte group descriptors
 *     (the descriptor width follows s_desc_size / the 64bit feature).
 *   - Inode sizes of 128..block_size; the 64bit feature's i_size_high,
 *     i_blocks_high and uid/gid high halves.
 *   - Extent-mapped inodes: inline extents, extent trees of any depth
 *     (bounded by ext4's own depth limit), and uninitialised extents
 *     (reads of those return zeros).
 *   - Classic block-mapped inodes (ext2/ext3): 12 direct blocks, single,
 *     double and triple indirect.
 *   - Sparse files: a logical block with no mapping reads as zeros.
 *   - Linear directories, including directories whose inode has the htree
 *     flag.  An indexed directory is *not* searched through its hash
 *     index: every block of the directory is scanned linearly.  That is
 *     slower, and it is why the reader works on both linear and indexed
 *     directories without a hash implementation.  Index-node blocks
 *     ("dx_node") have a leading fake dirent that spans the block, so the
 *     same linear scan skips them safely.
 *   - Fast symlinks (target inline in i_block) and block-mapped symlinks.
 *
 * What is not supported (open() refuses the whole filesystem only for the
 * feature bits that would make every read wrong):
 *   - journal recovery: a filesystem with the RECOVER incompat bit set is
 *     refused with EIO, because reading the journal's pending state as if
 *     it were the current one would silently return stale data.
 *   - encrypted inodes (ENCRYPT incompat), compressed inodes (COMPRESSION)
 *     and inline data: refused with ENOTSUP; the payload cannot be decoded
 *     without the key/format, and inline data is not in the extent mapping
 *     this reader implements.
 *   - meta_bg group descriptor placement: refused with ENOTSUP.  The
 *     descriptor table is assumed to be the primary copy after the
 *     superblock, which is what mkfs and the installer produce.
 *   - block numbers above 32 bits: the 64bit feature is parsed and the
 *     high halves are honoured, but an image whose block count or whose
 *     mapped block does not fit in 32 bits is refused with EOVERFLOW.
 *     The containers this library serves are far smaller.
 *   - any other incompatible feature bit: an unknown bit is refused with
 *     ENOTSUP rather than guessed at, because an incompat bit by definition
 *     changes what the on-disk bytes mean.
 *   - writes of any kind.  This is a reader: no inode, bitmap, directory,
 *     superblock or checksum is ever written, so a damaged filesystem is
 *     reported, never repaired.
 *
 * Corruption handling: structural inconsistencies (bad superblock,
 * out-of-range group descriptor, extent or indirect block, bad directory
 * rec_len, truncated inode table) fail with -1 and errno EIO (or EINVAL
 * for an argument or a superblock that cannot describe a filesystem).
 * Loops are impossible by construction: directory depth is bounded by the
 * path parser, extent depth by ext4's limit, and each directory block is
 * walked with rec_len validated before it is used.
 *
 * Concurrency: one handle per filesystem, one thread, like the rest of the
 * block layer.  The handle borrows the CFS*; it must be closed before the
 * container is closed.  It does not take ownership of the container.
 * Directory blocks are cached per handle (up to four directories, 4 MiB
 * each), because stat/ls/read by path otherwise re-read the same directory
 * blocks for every component lookup.  The cache is read-only and is never
 * written back.
 */
#ifndef CFS_EXT4_FS_H
#define CFS_EXT4_FS_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* CFS is declared the same way in cfs.h; a repeated typedef of one struct
 * type is legal in C11 and lets either header be included first. */
typedef struct CFS CFS;

typedef struct CfsExt4 CfsExt4;

/* Directory entry file_type values (the on-disk EXT4_FT_* values). */
#define CFS_EXT4_FT_UNKNOWN  0
#define CFS_EXT4_FT_REG_FILE 1
#define CFS_EXT4_FT_DIR      2
#define CFS_EXT4_FT_CHRDEV   3
#define CFS_EXT4_FT_BLKDEV   4
#define CFS_EXT4_FT_FIFO     5
#define CFS_EXT4_FT_SOCK     6
#define CFS_EXT4_FT_SYMLINK  7

/* One entry returned by cfs_ext4_ls().  name is NUL-terminated; ext4 names
 * are at most 255 bytes.  "." and ".." are never returned. */
typedef struct {
    char     name[256];
    uint32_t ino;
    uint8_t  file_type;   /* CFS_EXT4_FT_*; derived from the inode when the
                           * filesystem does not store the type in the entry */
} CfsExt4Dirent;

/* Metadata for cfs_ext4_stat().  mode is the full on-disk i_mode (type bits
 * included), so S_ISREG/S_ISDIR/S_ISLNK from <sys/stat.h> apply.  size is in
 * bytes (for a regular file the high 32 bits are included), blocks is in
 * 512-byte units as ext4 stores it, and mtime is POSIX seconds (the 32-bit
 * seconds field; the extra epoch/nanosecond bits are not reported). */
typedef struct {
    uint32_t ino;
    uint16_t mode;
    uint32_t uid, gid;
    uint64_t size;
    uint64_t blocks;
    uint64_t mtime;
    uint8_t  is_dir;
    uint8_t  is_reg;
    uint8_t  is_symlink;
} CfsExt4Stat;

/* ─── Open / close ─────────────────────────────────────────────
 * Parse and validate the superblock and the group descriptor table of the
 * filesystem at (base, size) inside `c`.  `size` is the byte length of the
 * filesystem range (a partition's size, not the whole device).
 *
 * Returns NULL with errno set:
 *   EINVAL   not an ext2/3/4 filesystem, or geometry that cannot be right
 *            (bad magic, block size, inode size, group count, table range);
 *   EIO      superblock/descriptor table unreadable, or the filesystem is
 *            marked as needing recovery / not clean;
 *   ENOTSUP  an unsupported incompatible feature (see above);
 *   EOVERFLOW a block number that does not fit the supported 32-bit range;
 *   ENOMEM   allocation failure.
 * The handle borrows `c`; close it with cfs_ext4_close() before cfs_close(). */
CfsExt4 *cfs_ext4_open(CFS *c, uint64_t base, uint64_t size);
void     cfs_ext4_close(CfsExt4 *fs);

/* ─── Paths ─────────────────────────────────────────────────────
 * Paths are absolute (a leading '/' is optional) and use '/' as separator.
 * Empty components and "." are ignored; ".." is resolved by reading the
 * current directory's own ".." entry, so ".." at the root stays at the
 * root.  Symlinks are not followed while resolving a path: a symlink in an
 * intermediate component returns ENOTDIR.  Component and total path length
 * are bounded (255 and 4095 bytes); a longer one fails with ENAMETOOLONG.
 */

/* List a directory.  At most max_entries are written; the return value is
 * the number written (0..max_entries), or -1 with errno:
 *   ENOENT / ENOTDIR / EACCES-free (there are no permissions in this
 *   reader) / EINVAL / EIO (corrupt directory block or rec_len).
 * Entries beyond max_entries are silently not returned; call with a larger
 * buffer (or repeatedly after a larger allocation) to see them all.  A
 * non-directory path fails with ENOTDIR. */
int cfs_ext4_ls(CfsExt4 *fs, const char *path,
                CfsExt4Dirent *out, int max_entries);

/* Stat a path (the object itself; a symlink is not followed). */
int cfs_ext4_stat(CfsExt4 *fs, const char *path, CfsExt4Stat *out);

/* ─── File data ─────────────────────────────────────────────────
 * read_file() copies up to `cap` bytes of a regular file at offset 0 and
 * stores the number copied in *out_len (which may be NULL).  It returns the
 * number copied, or -1.  A file larger than cap is read short — check
 * cfs_ext4_stat() first if you need all of it.  Reading a directory or
 * symlink this way fails with EINVAL; use cfs_ext4_readlink() for links.
 *
 * read_range() copies up to `len` bytes starting at byte `off`; it returns
 * the number copied, which is short when the range runs past EOF and 0 when
 * off is at or past EOF.  Sparse holes and uninitialised extents read as
 * zeros.  -1 with errno on error. */
ssize_t cfs_ext4_read_file(CfsExt4 *fs, const char *path,
                           void *buf, size_t cap, size_t *out_len);
ssize_t cfs_ext4_read_range(CfsExt4 *fs, const char *path,
                            uint64_t off, void *buf, size_t len);

/* Read a symlink target.  Copies at most cap-1 bytes, NUL-terminates, and
 * returns the number of bytes copied (like readlink(2) when the buffer is
 * short, this is less than the target length).  errno EINVAL when the path
 * is not a symlink or cap is 0, EIO when the stored target is inconsistent
 * with the inode size. */
ssize_t cfs_ext4_readlink(CfsExt4 *fs, const char *path,
                          char *buf, size_t cap);

#ifdef __cplusplus
}
#endif
#endif /* CFS_EXT4_FS_H */
