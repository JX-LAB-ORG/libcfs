/* cfs_iso9660.h — minimal ISO9660 reader (used by cfs-tool install).
 * Parses the primary volume descriptor, walks directory extents
 * recursively, merges multi-extent files, strips ";N" version suffixes.
 * Rock Ridge (SUSP) entries NM/PX/TF/SL are parsed when present, including
 * CE continuation areas; without them the ISO base fields are used.  Rock
 * Ridge is only in effect when the root directory carries an SP entry, and
 * hostile images are bounded: the directory walk has a depth limit and a
 * visited-extent check, and CE continuation parsing has a per-image budget.
 * Records that would install a duplicate name, an invalid ISO identifier or
 * an empty/oversized symlink are skipped. */

#ifndef CFS_ISO9660_H
#define CFS_ISO9660_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    char     path[512];    /* "/dir/sub/file.txt" (Rock Ridge name if any) */
    uint64_t offset;       /* byte offset in the ISO image */
    uint64_t size;
    uint8_t  is_dir;
    uint8_t  is_symlink;   /* Rock Ridge SL entry (or a symlink PX mode) */
    uint32_t mtime;        /* POSIX seconds, UTC (RR TF, else ISO date) */
    uint16_t mode;         /* RR PX mode incl. type bits; else 0755/0644 */
    uint32_t uid;          /* RR PX; 0 if absent */
    uint32_t gid;          /* RR PX; 0 if absent */
    char     symlink[4096];/* link target when is_symlink, else "" (an ext4
                            * symlink lives in one 4KB block at most) */
} IsoEntry;

typedef struct IsoFs IsoFs;

/* Parse img[0..sz).  Returns NULL if the image is not a valid ISO9660
 * volume (bad PVD, out-of-range extents, broken directory chain). */
IsoFs *iso9660_open(const uint8_t *img, size_t sz);

int   iso9660_nfiles(const IsoFs *fs);
/* Fill *out with entry i (0 <= i < iso9660_nfiles).  Returns 0 or -1. */
int   iso9660_get(const IsoFs *fs, int i, IsoEntry *out);
void  iso9660_close(IsoFs *fs);

/* Volume modification time (POSIX seconds, UTC) from the primary volume
 * descriptor; 0 if absent or unparsable.  Stable for a given image. */
uint32_t iso9660_volume_time(const IsoFs *fs);

/* The root directory's own Rock Ridge metadata (mode bits, mtime, uid, gid),
 * so an installer can give the installed root the ISO's values instead of
 * the formatter's defaults.  Returns -1 when the image has no Rock Ridge. */
int iso9660_root_meta(const IsoFs *fs, uint16_t *mode, uint32_t *mtime,
                      uint32_t *uid, uint32_t *gid);

#endif
