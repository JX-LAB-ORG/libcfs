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

/* ── El Torito boot catalog (ECMA-119 boot record + El Torito 1.0) ──────
 *
 * The parser finds the boot record volume descriptor (type 0, id
 * "EL TORITO SPECIFICATION") and reads the catalog it points at.  It is
 * read-only and independent of the Rock Ridge/file walk: a malformed
 * catalog only affects the boot API, never iso9660_open().
 *
 * Platform IDs are the spec's values.  Note that 0xAA is the low byte of
 * the required 0x55AA validation signature, not a platform ID. */
#define ISO_BOOT_PLATFORM_X86  0x00u   /* 80x86 BIOS */
#define ISO_BOOT_PLATFORM_PPC  0x01u   /* PowerPC */
#define ISO_BOOT_PLATFORM_MAC  0x02u   /* Macintosh */
#define ISO_BOOT_PLATFORM_EFI  0xEFu   /* (U)EFI */

/* Media types (catalog entry byte 1). */
#define ISO_BOOT_MEDIA_NOEMUL  0x00u   /* no emulation */
#define ISO_BOOT_MEDIA_FLOPPY 0x01u    /* 1.2 MB / 1.44 MB / 2.88 MB: 1-3 */
#define ISO_BOOT_MEDIA_HD     0x04u    /* hard-disk emulation */

typedef struct {
    uint8_t  platform;      /* platform ID of the entry's section */
    uint8_t  bootable;      /* boot indicator == 0x88 */
    uint8_t  media_type;    /* ISO_BOOT_MEDIA_* */
    uint8_t  system_type;   /* partition type for hard-disk emulation */
    uint16_t load_segment;  /* raw load segment; 0 means 0x07C0 per spec */
    uint16_t sector_count;  /* image length in 512-byte sectors */
    uint32_t image_lba;     /* logical block address (2048-byte units) */
    uint64_t image_offset;  /* image_lba * 2048: byte offset in the ISO */
    uint64_t image_size;    /* sector_count * 512 */
    int      section;       /* 0 = initial/default entry, 1..N = section */
} IsoBootEntry;

/* Number of usable boot entries.  Returns 0 when the image has no El Torito
 * boot record, and -1 when it has one whose catalog is malformed or lies
 * outside the image (bad validation entry/signature/checksum, truncated
 * catalog, ...).  Entries whose image range is outside the image are
 * skipped; they are not counted. */
int iso9660_boot_count(const IsoFs *fs);

/* Fill *out with boot entry i (0 <= i < iso9660_boot_count()).  Returns 0
 * or -1 (also when the catalog was malformed). */
int iso9660_boot_entry(const IsoFs *fs, int i, IsoBootEntry *out);

/* The catalog's LBA from the boot record descriptor.  Returns 0 (and sets
 * *lba) when a boot record exists, -1 when the image has none.  This works
 * even when the catalog itself is malformed, so a caller can report where
 * the bad pointer led. */
int iso9660_boot_catalog_lba(const IsoFs *fs, uint32_t *lba);

/* Bytes of boot entry i.  *data points into the image buffer passed to
 * iso9660_open() and is valid as long as fs is; len == image_size.  Returns
 * 0 or -1.  Either output pointer may be NULL. */
int iso9660_boot_image(const IsoFs *fs, int i,
                       const uint8_t **data, size_t *len);

/* Human-readable platform name ("x86 BIOS", "PowerPC", "Mac", "EFI",
 * "unknown"); never NULL. */
const char *iso9660_boot_platform_name(uint8_t platform);

#endif
