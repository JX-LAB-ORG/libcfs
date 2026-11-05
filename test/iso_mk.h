/* iso_mk.h — build a complete, spec-valid ISO9660 image in memory.
 * Used by tests to exercise the ISO9660 reader (cfs_iso9660.c) and the
 * ext4 installer without external mkisofs tooling. */
#ifndef ISO_MK_H
#define ISO_MK_H

#include <stdint.h>
#include <stddef.h>

/* One file to place in the ISO.  Directories are implied by path.
 *
 * The trailing fields request Rock Ridge (SUSP) entries; when any entry
 * sets one of them the whole image is written with RR (PX/TF on every
 * record, NM on every named record, SP on the root "." record).  Zero
 * means "not requested / use the builder's default". */
typedef struct {
    const char  *path;         /* "dir/sub/file.txt" (no leading /) */
    const uint8_t *data;
    size_t      len;
    int         multiextent;   /* 1 = split into 2 extents (flags 0x80) */
    uint16_t    mode;          /* full mode incl. type bits, e.g. 0100750 */
    uint32_t    uid;
    uint32_t    gid;
    uint32_t    mtime;         /* RR TF modify time (POSIX seconds) */
    const char  *link;         /* symlink target; NULL = regular file */
    const char  *rr_name;      /* NM name; NULL = basename of path */
    int         ce_name;       /* split the NM name into a CE continuation */
    int         is_dir;        /* entry describes a directory (path = dir);
                                * no file is created, mode/uid/gid/mtime are
                                * applied to the implied directory */
} IsoMkEntry;

/* Build a full ISO9660 image: Boot Record + PVD + L/M path tables +
 * root + sub directories + files (2048B sectors).  Returns malloc'd
 * buffer (caller frees) and sets *out_sz, or NULL on error. */
uint8_t *iso_mk_build(const IsoMkEntry *entries, int n,
                      const char *vol_id, size_t *out_sz);

/* One El Torito boot image to attach to an image built by iso_mk_build().
 * image_len is the image's byte length; the catalog's sector count is in
 * 512-byte units, so it must be a multiple of 512 and at most 0xFFFF
 * sectors (just under 32MiB).  platform is an El Torito platform id
 * (0x00 x86 BIOS, 0xEF EFI, ...); the first entry becomes the catalog's
 * initial/default entry and gives the validation entry its platform. */
typedef struct {
    const uint8_t *image;
    size_t         image_len;
    uint8_t        platform;
} IsoMkBoot;

/* Append an El Torito boot catalog (validation entry + initial entry, then
 * one section per remaining image) and the boot images themselves to an
 * image returned by iso_mk_build().  The catalog goes in the first free
 * 2048-byte sector after the built volume; each image starts on a sector
 * boundary.  The PVD's volume-space size and the boot record's catalog LBA
 * are updated.  Returns the (possibly reallocated) image and updates *sz;
 * on failure returns NULL and leaves *img untouched (realloc semantics —
 * the caller still owns the original buffer). */
uint8_t *iso_mk_add_el_torito(uint8_t *img, size_t *sz,
                              const IsoMkBoot *boots, int n);

#endif
