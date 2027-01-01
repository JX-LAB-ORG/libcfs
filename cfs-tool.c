#define _GNU_SOURCE
#include "cfs.h"
#include "cfs_part.h"            /* table geometry: 1MiB start, GPT last usable */
#include "cfs_iso9660.h"         /* the ISO volume date, for a reproducible install */
#include "cfs_format.h"          /* CFS_VERSION: the on-disk container format */
#include "cpenc.h"   /* CPENC_VERSION, for --version */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef CFS_WITH_FUSE
int cfs_fuse_main(int argc, char *argv[]);
#endif

/* Container paths are stored without a leading slash — the FUSE layer strips
 * it on the way in — but on the command line everyone types one.  ls already
 * accepted both, which made the other commands silently not finding
 * "/a.txt" read like a missing file rather than a path form. */
static const char *cpath(const char *p) {
    while (p && *p == '/') p++;
    return p ? p : "";
}

static FILE *usage_fp = NULL;
#define CFS_TOOL_COPYRIGHT "Copyright (C) 2026 JX-LAB-ORG"
#define CFS_TOOL_LICENSE   "GPL-3.0-only (with section 7(b) attribution; see NOTICE)"
#define CFS_TOOL_WEBSITE   "https://jing-xiu.net"
#define CFS_TOOL_DOCS      "https://jing-xiu.net/support/docs/libcfs"
#define CFS_TOOL_SUPPORT   "https://jing-xiu.net/support"
#define CFS_TOOL_SOURCE    "https://github.com/JX-LAB-ORG/libcfs"
static void print_legal(FILE *f) {
    fprintf(f,
        "%s\n"
        "License: %s\n"
        "Web:     %s\n"
        "Docs:    %s\n"
        "Support: %s\n"
        "Source:  %s\n",
        CFS_TOOL_COPYRIGHT, CFS_TOOL_LICENSE, CFS_TOOL_WEBSITE,
        CFS_TOOL_DOCS, CFS_TOOL_SUPPORT, CFS_TOOL_SOURCE);
}
static void usage(const char *prog) {    FILE *f = usage_fp ? usage_fp : stderr; fprintf(f,
        "Usage: %s <command> [args...]\n"
        "       %s --help | --version\n"
        "\n"
        "Commands:\n"
        "  mount  <cfs>        [mount_pt]   Mount .cfs and spawn shell\n"
#ifdef CFS_WITH_FUSE
        "  fuse   <cfs>        [mount_pt]   Mount .cfs through FUSE (libfuse3)\n"
#endif
        "  pack   <dir>        <out.cfs>    Pack directory into .cfs [--raw]\n"
        "  unpack <cfs>        <path> <out> Extract one file from .cfs\n"
        "  mkfs   <type> <size> <cfs> [-p <n>] [-g] [--disk ssd|hdd|usb|sd]\n"
        "                                  Format .cfs as ext4/fat32/exfat/swap\n"
        "                                  -p <n>: create <n> partitions, format\n"
        "                                          partition <n>\n"
        "                                  -g:     GPT partition table (with -p)\n"
        "  disktype <cfs> [ssd|hdd|usb|sd]  Query/declare the drive identity\n"
        "  install <iso> <size> <cfs> --live [--persistent <size>] [--mbr]\n"
        "                                  Live-media layout (GPT by default):\n"
        "                                  system partition (ISO tree, read-only)\n"
        "                                  + optional persistent partition\n"
        "  install <iso> <size> <cfs> -p <n> [-g]\n"
        "                                  n equal Linux (0x83) partitions;\n"
        "                                  install into partition n\n"
        "  install <iso> <size> <cfs> --bare\n"
        "                                  Whole device, no partition table\n"
        "                                  (not a disk layout; tests only)\n"
        "  install <iso> <size> <cfs> --uefi [--esp <size>] [--esp-raw]\n"
        "                                  UEFI disk: an EFI system partition\n"
        "                                  (FAT32, from the ISO's El Torito EFI\n"
        "                                  image; 64MiB default) + ext4 system\n"
        "                                  partition.  --iso-part adds a third\n"
        "                                  partition holding the ISO verbatim,\n"
        "                                  so the stock loader boots the live\n"
        "                                  system; --root <size> sets the system\n"
        "                                  partition size.  --raw: no compression.\n"
        "                                  (--live/-p/--bare also take --raw.)\n"
        "  ls     <cfs>        [dir]        List contents\n"
        "  cat    <cfs>        <path>       Print file to stdout\n"
        "  stat   <cfs>        [path]       Show stats or file info\n"
        "  verify <cfs>        [--deep]     Self-check container structures\n"
        "                                  (superblock, inode/block tables, dedup\n"
        "                                  refs, @store accounting); --deep also\n"
        "                                  decodes every block and re-reads every\n"
        "                                  file through the library\n"
        "  mkdir  <cfs>        <path>       Create directory\n"
        "  rm     <cfs>        <path>       Remove file\n"
        "  mv     <cfs>        <old> <new>  Rename file\n"
        "  symlink <cfs>       <target> <lnk> Create symlink\n"
        "  trunc  <cfs>        <path> <size> Truncate file\n"
        "  compact <cfs>                    Reclaim orphaned blocks\n"
        "  dedup  <cfs>        [--stats] [--dry] [--no-compact] [--gc]\n"
        "                                  Content-addressed merge (dedup);\n"
        "                                  compacts at the end unless --no-compact;\n"
        "                                  --gc reclaims once past the thresholds\n"
        "                                  --stats: print merge statistics\n"
        "                                  --dry:   stats only, do not merge\n"
        "  partlabel <cfs> <mbr|gpt|none> [--force]\n"
        "                                  Create/remove partition table\n"
        "  partadd  <cfs> <type> <start> <end> [--boot] [--guid <GUID>]\n"
        "                                  Add partition (start/end: sectors,\n"
        "                                  or bytes with K/M/G suffix; end incl.)\n"
        "                                  types: linux fat32 fat16 efi swap ntfs 0xNN\n"
        "  partdel  <cfs> <n>              Delete partition\n"
        "  parttype <cfs> <n> <type> [--boot|--no-boot]\n"
        "                                  Change partition type/boot flag\n"
        "  partlist <cfs>                  Print partition table\n"
        "  partwrite <cfs> <n> <src>       Write file into partition\n"
        "  partread <cfs> <n> <out> [--offset N] [--len N]\n"
        "                                  Read a partition back\n"
        "  partattr <cfs> <n> [--set HEX|--clear HEX]\n"
        "                                  Show or change GPT attribute bits\n"
        "  flash init <cfs> <tag> --type nor|nand|mcu --size 16M\n"
        "                                  Create a flash medium\n"
        "                                  [--page N --erase N --sector N\n"
        "                                   --erased 0xFF] [--xip]\n"
        "  flash info <cfs> <tag>          Show medium geometry and state\n"
        "  flash read <cfs> <tag> <out> [--offset N] [--len N]\n"
        "                                  Extract medium bytes to <out>\n"
        "  flash write <cfs> <tag> <image> [--offset N] [--erase] [--verify]\n"
        "                                  Program <image> page by page\n"
        "  flash erase <cfs> <tag> [--offset N] [--len N]\n"
        "                                  Erase whole blocks (default: whole\n"
        "                                  medium)\n"
        "  flash bad <cfs> <tag> [--list] [--mark N|--clear N]\n"
        "                                  Count/list/mark bad erase blocks\n"
        "\n",
        prog, prog);
    print_legal(f);
}

/* ── partition helpers ─────────────────────────────────────────── */
/* bare integer = 512B sectors; K/M/G suffix = bytes */
static int parse_extent(const char *s, uint64_t *out, int *sector_mode) {
    char *end;
    uint64_t v = strtoull(s, &end, 0);
    if (end == s) return -1;
    if (*end == 0) { *out = v * 512; *sector_mode = 1; }
    else if (*end == 'K' || *end == 'k') { *out = v * 1024; *sector_mode = 0; }
    else if (*end == 'M' || *end == 'm') { *out = v * 1048576; *sector_mode = 0; }
    else if (*end == 'G' || *end == 'g') { *out = v * 1073741824; *sector_mode = 0; }
    else return -1;
    return 0;
}

static int parse_type(const char *s, uint8_t *out) {
    if (!strcmp(s, "linux")) *out = 0x83;
    else if (!strcmp(s, "fat32")) *out = 0x0C;
    else if (!strcmp(s, "fat16")) *out = 0x06;
    else if (!strcmp(s, "efi"))   *out = 0xEF;
    else if (!strcmp(s, "swap"))  *out = 0x82;
    else if (!strcmp(s, "ntfs"))  *out = 0x07;
    else if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        char *end; long v = strtol(s, &end, 16);
        if (*end || v < 0 || v > 255) return -1;
        *out = (uint8_t)v;
    } else return -1;
    return 0;
}

static void fmt_size(char *buf, size_t n, uint64_t v) {
    if (v >= (1ULL << 30)) snprintf(buf, n, "%.1fG", v / 1073741824.0);
    else if (v >= (1ULL << 20)) snprintf(buf, n, "%.1fM", v / 1048576.0);
    else if (v >= 1024) snprintf(buf, n, "%.1fK", v / 1024.0);
    else snprintf(buf, n, "%llu", (unsigned long long)v);
}

/* ── flash helpers ─────────────────────────────────────────────── */
/* A bare number is BYTES for a flash medium.  parse_extent() above reads a
 * bare number as 512-byte sectors, which is the right convention for a
 * partition table and the wrong one for a device geometry: "--size 1024"
 * must mean 1 KiB, not 512 KiB. */
static int parse_flash_size(const char *s, uint64_t *out) {
    if (!s) return -1;
    const char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' ||
           *p == '\v' || *p == '\f') p++;
    /* strtoull skips leading whitespace and accepts a sign, so testing s[0]
     * missed " -1" (wraps to UINT64_MAX) and " +1".  Look at the first
     * character strtoull will actually parse. */
    if (!*p || *p == '-' || *p == '+') return -1;
    char *end;
    errno = 0;
    /* Base 10 unless the literal is explicitly hexadecimal.  Base 0 would
     * turn a leading zero into octal, so "--offset 04096" would silently
     * mean 2118 bytes — and a flash offset is exactly where being wrong is
     * invisible. */
    int base = (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) ? 16 : 10;
    unsigned long long v = strtoull(p, &end, base);
    if (end == p || errno == ERANGE) return -1;
    uint64_t mul = 1;
    if (*end == 'K' || *end == 'k') { mul = 1024ULL; end++; }
    else if (*end == 'M' || *end == 'm') { mul = 1048576ULL; end++; }
    else if (*end == 'G' || *end == 'g') { mul = 1073741824ULL; end++; }
    if (*end) return -1;
    if (v > UINT64_MAX / mul) return -1;
    *out = (uint64_t)v * mul;
    return 0;
}

/* "@flash.<tag>"; a tag that already carries the prefix is left alone, so the
 * CLI and the library agree on what a name means. */
static int flash_path(const char *tag, char *buf, size_t n) {
    int r;
    if (!strncmp(tag, CFS_FLASH_PREFIX, strlen(CFS_FLASH_PREFIX)))
        r = snprintf(buf, n, "%s", tag);
    else
        r = snprintf(buf, n, "%s%s", CFS_FLASH_PREFIX, tag);
    return (r >= 0 && (size_t)r < n) ? 0 : -1;
}

/* Count bad erase blocks, optionally listing them.  cfs_flash_is_bad() takes
 * a byte offset and maps it to its block, so calling it once per block start
 * is the whole scan the v1 API allows. */
static uint64_t flash_bad_scan(CfsFlash *f, uint64_t size, uint32_t erase,
                               int list) {
    uint64_t blocks = size / erase, count = 0;
    for (uint64_t i = 0; i < blocks; i++) {
        if (cfs_flash_is_bad(f, i * erase) != 1) continue;
        count++;
        if (list)
            printf("  bad block %llu (offset %llu)\n",
                   (unsigned long long)i, (unsigned long long)(i * erase));
    }
    return count;
}

static const char *flash_media_name(int media) {
    switch (media) {
    case CFS_FLASH_NOR:  return "nor";
    case CFS_FLASH_NAND: return "nand";
    case CFS_FLASH_EMMC: return "emmc";
    case CFS_FLASH_MCU:  return "mcu";
    default:             return "unknown";
    }
}

/* Program an image one page at a time without ever crossing a page.  NOR and
 * MCU accept a partial page inside the erased region.  NAND programs whole
 * pages only, so a partial page is rewritten from its start with the bytes
 * already there for everything the image does not cover — on an erased page
 * those are the erased byte whatever it is, and on a page that is not erased
 * the library refuses the write (EIO), which is the real device's answer. */
static int flash_program(CfsFlash *f, uint64_t off, const uint8_t *buf,
                         size_t len, uint32_t page, int whole_pages,
                         uint64_t *fail_off, int *fail_err) {
    uint64_t pos = 0;
    while (pos < len) {
        uint64_t abs = off + pos;
        uint64_t head = abs % page;
        size_t room = (size_t)(page - head);
        size_t n = len - pos < room ? len - pos : room;

        if (!whole_pages || (head == 0 && n == page)) {
            ssize_t w = cfs_flash_write(f, abs, buf + pos, n);
            if (w == (ssize_t)n) { pos += n; continue; }
            *fail_off = abs; *fail_err = errno;
            return -1;
        }

        uint8_t *pb = malloc(page);
        if (!pb) { *fail_off = abs; *fail_err = ENOMEM; return -1; }
        if (cfs_flash_read(f, abs - head, pb, page) != (ssize_t)page) {
            int re = errno;
            free(pb);
            *fail_off = abs; *fail_err = re;
            return -1;
        }
        memcpy(pb + head, buf + pos, n);
        ssize_t w = cfs_flash_write(f, abs - head, pb, page);
        int e = errno;
        free(pb);
        if (w == (ssize_t)page) { pos += n; continue; }
        *fail_off = abs - head; *fail_err = e;
        return -1;
    }
    return 0;
}

/* ── ESP from the El Torito EFI image ────────────────────────────
 * The EFI entry is a small FAT volume carrying the firmware's loader.  A real
 * installer creates an ESP and copies those files into it, so the ESP can be
 * any size and hold more than the image did; copying the image bytes leaves a
 * volume sized by the ISO.  This reads the image with cfs_fat (FAT12 is
 * read-only, which is all this needs) and writes the tree into a fresh FAT32
 * volume of the requested size.  Returns 0 on success; on failure the image
 * bytes are already at the partition start, which is the fallback layout. */
typedef struct {
    char     path[768];
    uint8_t  is_dir;
    uint8_t *data;
    size_t   len;
} EspEnt;

static int esp_walk(CfsFat *f, const char *dir, EspEnt **arr, int *n, int *cap) {
    CfsFatEntry ents[128];
    int k = cfs_fat_ls(f, dir, ents, 128);
    if (k < 0) return -1;
    for (int i = 0; i < k; i++) {
        if (!strcmp(ents[i].name, ".") || !strcmp(ents[i].name, "..")) continue;
        char p[768];
        size_t dl = strlen(dir), nl = strlen(ents[i].name);
        if (dl + 1 + nl >= sizeof(p)) return -1;
        memcpy(p, dir, dl);
        p[dl] = '/';
        memcpy(p + dl + 1, ents[i].name, nl + 1);
        if (*n == *cap) {
            int nc = *cap ? *cap * 2 : 32;
            EspEnt *na = realloc(*arr, (size_t)nc * sizeof(*na));
            if (!na) return -1;
            *arr = na; *cap = nc;
        }
        EspEnt *e = &(*arr)[(*n)++];
        memset(e, 0, sizeof(*e));
        snprintf(e->path, sizeof e->path, "%s", p);
        e->is_dir = ents[i].is_dir;
        if (e->is_dir) {
            if (esp_walk(f, p, arr, n, cap) != 0) return -1;
        } else {
            size_t sz = (size_t)ents[i].size, got = 0;
            e->data = malloc(sz ? sz : 1);
            if (!e->data) return -1;
            if (cfs_fat_read_file(f, p, e->data, sz, &got) != 0 || got != sz) return -1;
            e->len = sz;
        }
    }
    return 0;
}

static int esp_build_from_image(CFS *c, const uint8_t *img, size_t len,
                                uint64_t base, uint64_t size,
                                uint32_t vol_time) {
    /* Stage the image where the ESP will be so the driver can read it. */
    if (cfs_block_write(c, img, len, (off_t)base) != 0) return -1;
    CfsFat *r = cfs_fat_open(c, base, len, 0);
    if (!r) return -1;
    EspEnt *ents = NULL;
    int n = 0, cap = 0;
    int rc = esp_walk(r, "", &ents, &n, &cap);
    cfs_fat_close(r);
    if (rc != 0 || n == 0) { rc = -1; goto out; }

    if (cfs_mkfs_fat32_at_time(c, base, size, vol_time) != 0) { rc = -1; goto out; }
    CfsFat *w = cfs_fat_open(c, base, size, 1);
    if (!w) { rc = -1; goto out; }
    /* Directory entries take the same fixed date as the volume: without
     * this, two installs of one ISO differ in the ESP's file timestamps. */
    cfs_fat_set_fixed_time(w, vol_time);
    rc = 0;
    for (int i = 0; i < n && rc == 0; i++) {
        int r2 = ents[i].is_dir
                 ? cfs_fat_mkdir(w, ents[i].path)
                 : cfs_fat_write_file(w, ents[i].path, ents[i].data, ents[i].len);
        if (r2 != 0) rc = -1;
    }
    if (cfs_fat_close(w) != 0) rc = -1;
out:
    for (int i = 0; i < n; i++) free(ents[i].data);
    free(ents);
    return rc;
}

/* ── install layouts ──────────────────────────────────────────── */
#define LIVE_ALIGN (1ULL << 20)
/* Smallest system partition live_layout accepts: below this the ext4 image
 * has no room to be worth writing.  Named because the diagnostic derives the
 * minimum disk size from it instead of restating a number. */
#define LIVE_SYS_MIN (4ULL << 20)

static void install_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s install <iso> <size> <out.cfs> --live [--persistent <size>] [--mbr] [--raw]\n"
        "       %s install <iso> <size> <out.cfs> -p <n> [-g] [--raw]\n"
        "       %s install <iso> <size> <out.cfs> --bare [--raw]\n"
        "  size:  disk size, e.g. 1G (the ISO must fit)\n"
        "  --uefi: make the disk UEFI-bootable: an EFI system partition\n"
        "          first (FAT32, type 0xEF, GPT EFI GUID) holding the files\n"
        "          from the ISO's El Torito EFI image; the system partition\n"
        "          then holds the ISO tree.  --esp <size> overrides the 64MB\n"
        "          default; --esp-raw writes the EFI image verbatim instead\n"
        "          of building a FAT32 ESP from its files.  --iso-part adds a\n"
        "          partition holding the ISO image itself: the ISO's GRUB\n"
        "          finds its root by the ISO9660 label, so this is what\n"
        "          makes the disk boot the live system.\n"
        "          --uefi --live marks the system partition read-only.\n"
        "  --live: live-media layout, GPT by default:\n"
        "          partition 1 = system, ext4 with the ISO tree, marked\n"
        "                        read-only via GPT attribute bit 60\n"
        "          --persistent <size>: also create, at the end of the disk,\n"
        "                        partition 2 = Linux persistent (ext4); the\n"
        "                        size is rounded up to a whole MiB\n"
        "          --mbr: use MBR instead of GPT (MBR cannot express a\n"
        "                 read-only partition; the layout is not marked)\n"
        "  -p <n>: create <n> equal Linux (0x83) partitions and install into\n"
        "          partition <n>; -g builds a GPT instead of an MBR\n"
        "  --bare: format the whole device, no partition table.  This is not a\n"
        "          disk layout; it exists for tests and stand-alone filesystems.\n"
        "  No layout flag is an error: choose --live, --uefi, -p <n>, or --bare.\n",
        prog, prog, prog);
}

/* Layout for `install --live`.  Everything is a MiB multiple so every
 * partition start is 1MiB-aligned; the system partition comes first and the
 * persistent one last, leaving no free space between them.
 *
 *   | GPT (1MiB) | system, ext4 + ISO tree | persistent, ext4 (optional) | backup GPT |
 *
 * Errors: -1 disk too small for GPT, -2 unusable --persistent size,
 * -3 persistent partition leaves too little for the system, -4 the ISO does
 * not fit the system partition, -5 --persistent size overflows the MiB
 * rounding (and so would wrap to 0 and look usable). */
static int live_layout(uint64_t disk_sz, uint64_t iso_sz, uint64_t root_sz,
                       int has_root, uint64_t persist_sz,
                       int has_persist, uint64_t *sys_start, uint64_t *sys_sz,
                       uint64_t *per_start, uint64_t *per_sz) {
    uint64_t sectors = disk_sz / MBR_SECTOR_SIZE;
    if (sectors < GPT_FIRST_USABLE + GPT_LAST_USABLE_RESERVE) return -1;
    uint64_t usable_end = (sectors - GPT_LAST_USABLE_RESERVE) * MBR_SECTOR_SIZE;
    usable_end &= ~(LIVE_ALIGN - 1);            /* keep starts MiB-aligned */
    uint64_t start = LIVE_ALIGN;                /* LBA 2048 */
    if (usable_end <= start) return -1;

    uint64_t per = 0, per_off = usable_end;
    if (has_persist) {
        if (persist_sz == 0) return -2;
        /* Rounding up must not wrap: UINT64_MAX would become 0, pass the
         * room check below, and only fail after the output exists. */
        if (persist_sz > UINT64_MAX - (LIVE_ALIGN - 1)) return -5;
        per = (persist_sz + LIVE_ALIGN - 1) & ~(LIVE_ALIGN - 1);
        if (per >= usable_end - start) return -3;
        per_off = usable_end - per;
    }
    uint64_t sys = per_off - start;
    /* --root sizes the system partition explicitly; without it the system
     * takes everything between the table start and the persistent
     * partition, which is the "the whole disk is /" install. */
    if (has_root) {
        if (root_sz == 0) return -2;
        if (root_sz > UINT64_MAX - (LIVE_ALIGN - 1)) return -5;
        sys = (root_sz + LIVE_ALIGN - 1) & ~(LIVE_ALIGN - 1);
        if (sys > per_off - start) return -3;
    }
    /* Publish the geometry first so the caller's error message names the
     * size that actually failed, not the previous value. */
    *sys_start = start;
    *sys_sz = sys;
    if (has_persist) { *per_start = per_off; *per_sz = per; }

    if (sys < LIVE_SYS_MIN) return has_persist ? -3 : -1;
    if (sys < iso_sz) return -4;
    return 0;
}

/* Smallest disk live_layout() accepts, derived from its own constants: the
 * last usable byte (after the GPT tail reserve, rounded down to a MiB) must
 * leave a start-aligned system partition of at least LIVE_SYS_MIN, plus the
 * persistent partition when one was asked for.  Duplicating the number in the
 * diagnostic is how "min 8MB" survived next to a real minimum of 5,260,288
 * bytes. */
static uint64_t live_min_disk(int has_persist) {
    uint64_t need = LIVE_ALIGN + LIVE_SYS_MIN + (has_persist ? LIVE_ALIGN : 0);
    uint64_t usable_sectors = need / MBR_SECTOR_SIZE;   /* need is MiB-aligned */
    return (usable_sectors + GPT_LAST_USABLE_RESERVE) * MBR_SECTOR_SIZE;
}

/* Build a fresh table with `n` equal-sized partitions and return partition
 * `n` in *sel.  mkfs/install -p used to take the number and ignore it: the
 * table always got one partition from 1MiB to the end, and with -g that
 * partition covered the backup GPT.  Partition 1 keeps the old geometry
 * exactly; partition n only exists if n partitions were asked for. */
static int create_partitions(CFS *c, int kind, int n, uint64_t disk_sz,
                             uint8_t mbr_type, CfsPartition *sel) {
    if (n < 1) return -1;
    if (cfs_part_label(c, kind) != 0) return -1;

    uint64_t sectors = disk_sz / MBR_SECTOR_SIZE;
    uint64_t first = MBR_FIRST_USABLE;                 /* LBA 2048 = 1MiB */
    uint64_t last;                                     /* inclusive */
    if (sectors <= first) return -1;
    if (kind == CFS_PART_GPT) {
        /* Stop before the backup entries/header at the tail. */
        if (sectors <= GPT_FIRST_USABLE + GPT_LAST_USABLE_RESERVE) return -1;
        last = sectors - GPT_LAST_USABLE_RESERVE;
    } else {
        last = sectors - 1;
    }
    if (last < first) return -1;

    uint64_t total = last - first + 1;                 /* sectors */
    if (total < (uint64_t)n) return -1;
    /* Every partition after the first starts on a 1MiB boundary: the equal
     * slices are rounded down to whole MiB (the last one takes the rest) so
     * `install -p 2` no longer emits "partition start not 1MB-aligned". */
    uint64_t slice = (total / (uint64_t)n) & ~(uint64_t)(LIVE_ALIGN / MBR_SECTOR_SIZE - 1);
    if (slice == 0) return -1;

    for (int i = 0; i < n; i++) {
        uint64_t s = first + (uint64_t)i * slice;
        uint64_t cnt = (i == n - 1) ? (last - s + 1) : slice;
        /* The partition says what will live on it.  Typing a FAT32 image
         * "Linux" is what made a correctly formatted ESP invisible to UEFI
         * and a FAT SD card invisible to udev. */
        int rc = cfs_part_add(c, s * MBR_SECTOR_SIZE, cnt * MBR_SECTOR_SIZE,
                              mbr_type, NULL, 0);
        if (rc < 0) return rc;
    }
    return cfs_part_get(c, n, sel);
}

static void delete_all_parts(CFS *c) {
    while (cfs_part_count(c) > 0) {
        int done = 0;
        for (int i = 1; i <= 128 && !done; i++) {
            CfsPartition p;
            if (cfs_part_get(c, i, &p) == 0) { cfs_part_del(c, i); done = 1; }
        }
        if (!done) break;
    }
}

/* Recursively pack a directory */
static int pack_dir(CFS *c, const char *dir, const char *prefix) {
    char cmd[4096], line[4096];
    /* Use find to recursively list all files */
    snprintf(cmd, sizeof(cmd),
             "cd \"%s\" && find . \\( -type f -o -type d -o -type l \\) 2>/dev/null", dir);

    FILE *fp = popen(cmd, "r");
    if (!fp) return -1;

    int count = 0;
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n') line[len - 1] = 0;
        if (line[0] == '.' && line[1] == '/') memmove(line, line + 2, len - 1);
        if (line[0] == 0 || !strcmp(line, ".")) continue;

        char local[8192], vpath[4096];
        snprintf(local, sizeof(local), "%s/%s", dir, line);
        if (prefix[0])
            snprintf(vpath, sizeof(vpath), "%s/%s", prefix, line);
        else
            snprintf(vpath, sizeof(vpath), "%s", line);

        struct stat st;
        if (lstat(local, &st) != 0) { fprintf(stderr, "skip %s\n", local); continue; }

        if (S_ISDIR(st.st_mode)) {
            /* Create directory entry */
            int rc = cfs_mkdir(c, vpath);
            if (rc != 0) fprintf(stderr, "warn: cfs_mkdir(%s) -> %d\n", vpath, rc);
            else fprintf(stderr, "  d %s\n", vpath);
        } else if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t tl = readlink(local, target, sizeof(target) - 1);
            if (tl > 0) {
                target[tl] = 0;
                int rc = cfs_symlink(c, target, vpath);
                if (rc != 0) fprintf(stderr, "warn: cfs_symlink(%s) -> %d\n", vpath, rc);
                else fprintf(stderr, "  l %s -> %s\n", vpath, target);
            }
        } else if (S_ISREG(st.st_mode)) {
            /* Pack file */
            int rc = cfs_pack(c, vpath, local);
            if (rc != 0) fprintf(stderr, "err: cfs_pack(%s) -> %d\n", vpath, rc);
            else { fprintf(stderr, "  f %s (%lld B)\n", vpath, (long long)st.st_size); count++; }
        }
    }
    pclose(fp);
    return count;
}

int main(int argc, char *argv[]) {
    if (argc < 2) { usage(argv[0]); return 1; }

    const char *cmd = argv[1];

    /* Two versions matter and they are not the same number: the tool can be
     * upgraded without the on-disk format moving, and a bug report that
     * names only one of them is ambiguous. */
    if (!strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        usage_fp = stdout;
        usage(argv[0]);
        return 0;
    }
    if (!strcmp(cmd, "--version") || !strcmp(cmd, "-V")) {
        printf("cfs-tool %s (container format %d, block codec %d)\n",
               CFS_TOOL_VERSION, CFS_VERSION, CPENC_VERSION);
        print_legal(stdout);
        return 0;
    }

    if (!strcmp(cmd, "fuse")) {
#ifdef CFS_WITH_FUSE
        if (argc < 3) { usage(argv[0]); return 1; }
        char **fargv = malloc((size_t)argc * sizeof(*fargv));
        if (!fargv) { perror("malloc"); return 1; }
        fargv[0] = argv[0];
        for (int i = 2; i < argc; i++) fargv[i - 1] = argv[i];
        int rc = cfs_fuse_main(argc - 1, fargv);
        free(fargv);
        return rc;
#else
        fprintf(stderr, "cfs-tool: FUSE support is not built into this binary\n");
        return 1;
#endif
    }

    if (!strcmp(cmd, "pack")) {
        if (argc < 4) { usage(argv[0]); return 1; }
        const char *dir = argv[2], *out = argv[3];
        int raw = 0;
        for (int i = 4; i < argc; i++) if (!strcmp(argv[i], "--raw")) raw = 1;

        unlink(out);
        CFS *c = cfs_create(out);
        if (!c) { fprintf(stderr, "cfs_create(%s) failed\n", out); return 1; }
        /* Import the whole tree as one bulk write: @store then reaches disk in
         * a few large compressed slabs instead of one small slab per file,
         * which is what lets near-identical files share compression too. */
        if (cfs_set_batch(c, 1) != 0) { fprintf(stderr, "pack: batch mode failed\n"); cfs_close(c); unlink(out); return 1; }
        if (raw && cfs_set_raw(c) != 0) { fprintf(stderr, "pack: set raw failed\n"); cfs_close(c); unlink(out); return 1; }

        int n = pack_dir(c, dir, "");
        if (n < 0) { cfs_close(c); unlink(out); return 1; }

        cfs_finalise(c);
        CfsStats st; cfs_stats(c, &st);
        printf("Packed %u files. %llu → %llu bytes (%.2fx)\n",
               st.file_count,
               (unsigned long long)st.total_orig_size,
               (unsigned long long)st.total_compressed_size,
               st.compress_ratio);
        cfs_close(c);
        return 0;
    }

    /* There is deliberately no generic `write` subcommand.  A container is a
     * disk: its contents come from mkfs/install/pack or through the mount,
     * and `write <cfs> <path> <src>` was a second, unverified way in that
     * bypassed the block layer (it called cfs_write directly, so a write to
     * @block there produced a file-shaped entry the device could not read).
     * Flash is the one medium that needs a raw byte-level writer, and it has
     * its own `flash write` with erase/program rules. */

    if (!strcmp(cmd, "unpack")) {
        if (argc < 5) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }
        int rc = cfs_unpack(c, cpath(argv[3]), argv[4]);
        cfs_close(c);
        if (rc) { fprintf(stderr, "unpack failed\n"); return 1; }
        return 0;
    }

    if (!strcmp(cmd, "ls")) {
        if (argc < 3) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }
        const char *dir = argc > 3 ? argv[3] : "";

        CfsDirEntry ents[256];
        int n = cfs_ls(c, dir, ents, 256);
        if (n < 0) { fprintf(stderr, "ls failed\n"); cfs_close(c); return 1; }

        for (int i = 0; i < n; i++)
            printf("%c %-40s %10llu\n",
                   ents[i].is_dir ? 'd' : '-',
                   ents[i].name,
                   (unsigned long long)ents[i].size);
        cfs_close(c);
        return 0;
    }

    if (!strcmp(cmd, "cat")) {
        if (argc < 4) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }

        size_t sz;
        void *data = cfs_read_all(c, cpath(argv[3]), &sz);
        if (!data) { fprintf(stderr, "%s: not found\n", argv[3]); cfs_close(c); return 1; }

        fwrite(data, 1, sz, stdout);
        free(data);
        cfs_close(c);
        return 0;
    }

    if (!strcmp(cmd, "stat")) {
        if (argc < 3) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }

        if (argc > 3) {
            CfsStat st;
            if (cfs_stat(c, cpath(argv[3]), &st) == 0)
                printf("%s: size=%llu mtime=%llu mode=%u blocks=%u\n",
                       argv[3],
                       (unsigned long long)st.size,
                       (unsigned long long)st.mtime,
                       (unsigned)st.mode,
                       (unsigned)st.block_count);
            else
                fprintf(stderr, "%s: not found\n", argv[3]);
        } else {
            CfsStats st; cfs_stats(c, &st);
            printf("files=%u orig=%llu comp=%llu ratio=%.2fx\n",
                   st.file_count,
                   (unsigned long long)st.total_orig_size,
                   (unsigned long long)st.total_compressed_size,
                   st.compress_ratio);
        }
        cfs_close(c);
        return 0;
    }

    if (!strcmp(cmd, "verify")) {
        if (argc < 3) { usage(argv[0]); return 1; }
        unsigned vf = 0;
        for (int i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "--deep")) vf |= CFS_VERIFY_DEEP;
            else { fprintf(stderr, "verify: unknown option '%s'\n", argv[i]); return 1; }
        }
        /* Unlike the other commands this one does not go through cfs_open():
         * a container cfs_open() rejects is the one most worth verifying. */
        int rc = cfs_verify(argv[2], vf, stdout);
        if (rc < 0) { perror(argv[2]); return 1; }
        return rc ? 1 : 0;
    }

    if (!strcmp(cmd, "mkdir")) {
        if (argc < 4) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        int rc = cfs_mkdir(c, cpath(argv[3]));
        if (rc) fprintf(stderr, "mkdir %s failed (errno=%d)\n", argv[3], errno);
        cfs_close(c);
        return rc ? 1 : 0;
    }

    if (!strcmp(cmd, "rm")) {
        if (argc < 4) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        /* A medium is not a file: its extent sits in the container's byte
         * space and its inode is the only way to find it.  Decide by the
         * entry's mode, not by the name — an ordinary file may legitimately
         * be called "@flash.notes", and cfs_unlink() refuses real media
         * anyway. */
        CfsStat st;
        if (cfs_stat(c, cpath(argv[3]), &st) == 0 && st.mode == 4) {
            fprintf(stderr, "rm: %s is a flash medium, not a file; a medium cannot be removed\n",
                    argv[3]);
            cfs_close(c);
            return 1;
        }
        int rc = cfs_unlink(c, cpath(argv[3]));
        if (rc) fprintf(stderr, "rm %s failed (errno=%d)\n", argv[3], errno);
        cfs_close(c);
        return rc ? 1 : 0;
    }

    if (!strcmp(cmd, "mv")) {
        if (argc < 5) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        int rc = cfs_rename(c, cpath(argv[3]), cpath(argv[4]));
        if (rc) fprintf(stderr, "mv %s %s failed (errno=%d)\n", argv[3], argv[4], errno);
        cfs_close(c);
        return rc ? 1 : 0;
    }

    if (!strcmp(cmd, "symlink")) {
        if (argc < 5) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        int rc = cfs_symlink(c, argv[3], cpath(argv[4]));
        if (rc) fprintf(stderr, "symlink failed (errno=%d)\n", errno);
        cfs_close(c);
        return rc ? 1 : 0;
    }

    if (!strcmp(cmd, "trunc")) {
        if (argc < 5) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        uint64_t sz = strtoull(argv[4], NULL, 0);
        int rc = cfs_truncate(c, cpath(argv[3]), sz);
        if (rc) fprintf(stderr, "trunc failed (errno=%d)\n", errno);
        cfs_close(c);
        return rc ? 1 : 0;
    }

    if (!strcmp(cmd, "mount")) {
        if (argc < 3) { usage(argv[0]); return 1; }
        const char *cfs_file = argv[2];
        const char *mount_pt = argc > 3 ? argv[3] : argv[2];

        /* Verify cfs file exists and is valid */
        CFS *c = cfs_open(cfs_file, CFS_RDONLY);
        if (!c) { perror(cfs_file); return 1; }
        cfs_close(c);

        /* Find preload .so next to cfs-tool binary */
        char preload[1024];
        if (argv[0][0] == '/') {
            char *slash = strrchr(argv[0], '/');
            if (slash) {
                size_t dlen = (size_t)(slash - argv[0]);
                memcpy(preload, argv[0], dlen);
                preload[dlen] = 0;
            } else strcpy(preload, ".");
        } else strcpy(preload, ".");

        /* Ensure mount point exists */
        mkdir(mount_pt, 0755);

        /* Spawn shell with LD_PRELOAD.  The environment is inherited, not
         * replaced: a shell started with only these three variables has no
         * PATH, HOME or TERM, so `cd ~`, `ls` from a profile and every
         * interactive habit break for no reason the user can see.  Only the
         * three variables this feature owns are overridden. */
        char env_preload[2048], env_mount[1024], env_file[1024];
        snprintf(env_preload, sizeof(env_preload), "LD_PRELOAD=%s/cfs_preload.so", preload);
        snprintf(env_mount, sizeof(env_mount), "CFS_MOUNT=%s", mount_pt);
        snprintf(env_file, sizeof(env_file), "CFS_FILE=%s", cfs_file);
        size_t en = 0;
        while (environ[en]) en++;
        char **envp = calloc(en + 4, sizeof(char *));
        if (!envp) { perror("calloc"); return 1; }
        size_t eo = 0;
        for (size_t i = 0; i < en; i++) {
            const char *e = environ[i];
            if (!strncmp(e, "CFS_MOUNT=", 10) || !strncmp(e, "CFS_FILE=", 9) ||
                !strncmp(e, "CFS_MOUNT_TREE=", 15) || !strncmp(e, "LD_PRELOAD=", 11))
                continue;
            envp[eo++] = environ[i];
        }
        envp[eo++] = env_preload;
        envp[eo++] = env_mount;
        envp[eo++] = env_file;
        envp[eo]   = NULL;

        printf("cfs: mounting %s at %s\n", cfs_file, mount_pt);
        printf("cfs: type 'exit' to unmount\n\n");

        const char *shell = getenv("SHELL");
        if (!shell || !shell[0]) shell = "/bin/sh";
        char *argv_shell[] = {(char*)shell, NULL};
        execve(shell, argv_shell, envp);
        perror("execve");
        return 1;
    }

    if (!strcmp(cmd, "mkfs")) {
        /* cfs-tool mkfs <fstype> <size> <out.cfs> [-p <n>] [-g]
         * Self-contained: writes fs structures directly, no external tools. */
        if (argc < 5) {
            fprintf(stderr, "Usage: %s mkfs <fstype> <size> <out.cfs> [-p <n>] [-g]\n", argv[0]);
            fprintf(stderr, "  fstype: ext4 | fat32 | exfat | swap\n");
            fprintf(stderr, "  size:   100M, 1G, 10G, etc.\n");
            fprintf(stderr, "  -p <n>: create <n> partitions, format partition <n>\n");
            fprintf(stderr, "  -g:     use GPT instead of MBR (with -p)\n");
            return 1;
        }
        const char *fstype = argv[2], *size_str = argv[3], *out = argv[4];
        int part = 0, part_req = 0, gpt = 0, raw = 0;
        const char *disk_kind = NULL;
        for (int i = 5; i < argc; i++) {
            if (!strcmp(argv[i], "-p") && i + 1 < argc) { part = atoi(argv[++i]); part_req = 1; }
            else if (!strcmp(argv[i], "-g")) gpt = 1;
            else if (!strcmp(argv[i], "--raw")) raw = 1;
            else if (!strcmp(argv[i], "--disk") && i + 1 < argc) disk_kind = argv[++i];
            else {
                fprintf(stderr, "mkfs: unknown option '%s'\n", argv[i]);
                return 1;
            }
        }
        if (gpt && !part_req) {
            fprintf(stderr, "mkfs: -g needs -p <n> (the table is built with the partitions)\n");
            return 1;
        }
        if (part_req && part < 1) {
            fprintf(stderr, "mkfs: -p needs a partition number >= 1\n");
            return 1;
        }

        int is_ext4 = !strcmp(fstype, "ext4");
        int is_fat32 = !strcmp(fstype, "fat32");
        int is_exfat = !strcmp(fstype, "exfat");
        int is_swap = !strcmp(fstype, "swap");
        if (!is_ext4 && !is_fat32 && !is_exfat && !is_swap) {
            fprintf(stderr, "mkfs: only ext4/fat32/exfat/swap are supported\n");
            return 1;
        }

        uint64_t disk_sz = 0;
        if (parse_flash_size(size_str, &disk_sz) != 0) {
            /* strtod used to accept "inf", "100Mjunk" and short arguments;
             * the shared parser rejects trailing characters, signs and
             * overflow. */
            fprintf(stderr, "mkfs: bad size '%s' (bytes, or K/M/G suffix)\n",
                    size_str);
            return 1;
        }
        if (disk_sz > (1ULL << 44)) {
            fprintf(stderr, "mkfs: size %s is beyond what a container can address\n",
                    size_str);
            return 1;
        }
        if (disk_sz < 262144) { fprintf(stderr, "mkfs: size too small (min 256KB)\n"); return 1; }
        if (part_req && disk_sz < 2ULL * 1024 * 1024) {
            fprintf(stderr, "mkfs: -p requires at least 2MB (1MB partition start)\n");
            return 1;
        }

        unlink(out);
        CFS *c = cfs_create(out);
        if (!c) { perror(out); return 1; }
        if (raw && cfs_set_raw(c) != 0) { fprintf(stderr, "mkfs: set raw failed\n"); cfs_close(c); unlink(out); return 1; }
        if (disk_kind) {
            /* The image declares what kind of drive it is; the hook and
             * device models report it to the guest. */
            int k = !strcmp(disk_kind, "ssd") ? CFS_DISK_SSD :
                    !strcmp(disk_kind, "hdd") ? CFS_DISK_HDD :
                    !strcmp(disk_kind, "usb") ? CFS_DISK_USB :
                    !strcmp(disk_kind, "sd")  ? CFS_DISK_SD : -1;
            if (k < 0 || cfs_disk_set(c, k) != 0) {
                fprintf(stderr, "mkfs: bad --disk '%s' (ssd|hdd|usb|sd)\n", disk_kind);
                cfs_close(c); unlink(out); return 1;
            }
        }

        int rc;
        cfs_block_resize(c, disk_sz);
        if (part_req) {
            int kind = gpt ? CFS_PART_GPT : CFS_PART_MBR;
            uint8_t ptype = MBR_TYPE_LINUX;
            if (is_fat32)      ptype = MBR_TYPE_FAT32;
            else if (is_exfat) ptype = MBR_TYPE_NTFS;   /* 0x07 = HPFS/NTFS/exFAT */
            else if (!is_ext4) ptype = MBR_TYPE_SWAP;
            CfsPartition p;
            int ar = create_partitions(c, kind, part, disk_sz, ptype, &p);
            if (ar != 0) {
                fprintf(stderr, "mkfs: partition setup failed (%d)\n", ar);
                cfs_close(c); unlink(out); return 1;
            }
            if (is_ext4) rc = cfs_mkfs_ext4_at(c, p.start, p.size);
            else if (is_fat32) rc = cfs_mkfs_fat32_at(c, p.start, p.size);
            else if (is_exfat) rc = cfs_mkfs_exfat_at(c, p.start, p.size);
            else rc = cfs_mkfs_swap_at(c, p.start, p.size);
        } else {
            if (is_ext4) rc = cfs_mkfs_ext4(c, disk_sz);
            else if (is_fat32) rc = cfs_mkfs_fat32(c, disk_sz);
            else if (is_exfat) rc = cfs_mkfs_exfat(c, disk_sz);
            else rc = cfs_mkfs_swap(c, disk_sz);
        }
        cfs_finalise(c);
        cfs_close(c);

        if (rc != 0) { fprintf(stderr, "mkfs: %s init failed\n", fstype); unlink(out); return 1; }

        printf("cfs: %llu MB %s filesystem written to %s\n",
               (unsigned long long)(disk_sz >> 20), fstype, out);
        if (!part)
            printf("     mount with: cfs_block_hook.so + mount -t %s /dev/vda /mnt\n",
                   is_ext4 ? "ext4" : (is_fat32 ? "vfat" : (is_exfat ? "exfat" : "swap")));
        else
            printf("     partition table: %s, fs on partition %d\n", gpt ? "gpt" : "mbr", part);
        return 0;
    }

    if (!strcmp(cmd, "install")) {
        /* cfs-tool install <iso> <size> <out.cfs> --live [--persistent <size>]
         *                [--mbr] [--raw]
         *                    GPT live media: system partition (ext4, ISO
         *                    tree, GPT read-only attr) + optional persistent
         *                    partition.
         * cfs-tool install <iso> <size> <out.cfs> -p <n> [-g] [--raw]
         *                    n equal Linux partitions, install into n.
         * cfs-tool install <iso> <size> <out.cfs> --bare [--raw]
         *                    mkfs on the whole device, no table (tests).
         * A layout is mandatory: "format the bare device" used to be the
         * silent default, which produced something that is not a disk. */
        if (argc < 5) { install_usage(argv[0]); return 1; }
        const char *iso_path = argv[2], *size_str = argv[3], *out = argv[4];
        int part = 0, part_req = 0, gpt = 0, raw = 0;
        int live = 0, bare = 0, mbr = 0, persist_req = 0;
        int uefi = 0, esp_req = 0, root_req = 0, esp_raw = 0, iso_part = 0;
        uint64_t persist_sz = 0, esp_sz = 0, root_sz = 0;
        for (int i = 5; i < argc; i++) {
            if (!strcmp(argv[i], "-p") && i + 1 < argc) { part = atoi(argv[++i]); part_req = 1; }
            else if (!strcmp(argv[i], "--live")) live = 1;
            else if (!strcmp(argv[i], "--uefi")) uefi = 1;
            else if (!strcmp(argv[i], "--esp-raw")) esp_raw = 1;
            else if (!strcmp(argv[i], "--iso-part")) iso_part = 1;
            else if (!strcmp(argv[i], "--root")) {
                if (i + 1 >= argc) { fprintf(stderr, "install: --root needs a size\n"); return 1; }
                if (parse_flash_size(argv[++i], &root_sz) != 0) {
                    fprintf(stderr, "install: bad --root size '%s' (bytes, or K/M/G suffix)\n", argv[i]);
                    return 1;
                }
                root_req = 1;
            }
            else if (!strcmp(argv[i], "--esp")) {
                if (i + 1 >= argc) { fprintf(stderr, "install: --esp needs a size\n"); return 1; }
                if (parse_flash_size(argv[++i], &esp_sz) != 0) {
                    fprintf(stderr, "install: bad --esp size '%s' (bytes, or K/M/G suffix)\n", argv[i]);
                    return 1;
                }
                esp_req = 1;
            }
            else if (!strcmp(argv[i], "--bare")) bare = 1;
            else if (!strcmp(argv[i], "--mbr")) mbr = 1;
            else if (!strcmp(argv[i], "-g")) gpt = 1;
            else if (!strcmp(argv[i], "--raw")) raw = 1;
            else if (!strcmp(argv[i], "--persistent")) {
                if (i + 1 >= argc) { fprintf(stderr, "install: --persistent needs a size\n"); return 1; }
                if (parse_flash_size(argv[++i], &persist_sz) != 0) {
                    fprintf(stderr, "install: bad --persistent size '%s' (bytes, or K/M/G suffix)\n", argv[i]);
                    return 1;
                }
                persist_req = 1;
            }
            else {
                fprintf(stderr, "install: unknown option '%s'\n", argv[i]);
                install_usage(argv[0]);
                return 1;
            }
        }
        if (root_req && !uefi && !live) {
            fprintf(stderr, "install: --root applies to --live and --uefi only\n");
            return 1;
        }
        if (esp_raw && !uefi) {
            fprintf(stderr, "install: --esp-raw only makes sense with --uefi\n");
            return 1;
        }
        if (gpt && (bare || (!part_req && !uefi && !live))) {
            fprintf(stderr, "install: -g applies to -p (and is the default for --live/--uefi)\n");
            return 1;
        }
        if (uefi && (part_req || bare)) {
            fprintf(stderr, "install: --uefi builds its own layout; drop -p/--bare\n");
            return 1;
        }
        if (esp_req && !uefi) {
            fprintf(stderr, "install: --esp only makes sense with --uefi\n");
            return 1;
        }
        if (iso_part && !uefi) {
            fprintf(stderr, "install: --iso-part only makes sense with --uefi\n");
            return 1;
        }
        if (part_req && part < 1) {
            fprintf(stderr, "install: -p needs a partition number >= 1\n");
            return 1;
        }
        if (part_req + live + bare > 1) {
            fprintf(stderr, "install: choose exactly one of --live, -p <n>, --bare\n");
            return 1;
        }
        if (!part_req && !live && !bare && !uefi) {
            fprintf(stderr, "install: refusing to format the bare device: that is not a disk layout.\n");
            fprintf(stderr, "install: pass --live, -p <n>, or --bare (tests/stand-alone filesystem).\n");
            install_usage(argv[0]);
            return 1;
        }
        if (persist_req && !live) {
            fprintf(stderr, "install: --persistent only makes sense with --live\n");
            return 1;
        }
        if (gpt && mbr) {
            fprintf(stderr, "install: -g and --mbr contradict each other\n");
            return 1;
        }
        if (live && !mbr) gpt = 1;      /* live media is GPT unless told otherwise */

        uint64_t disk_sz = 0;
        if (parse_flash_size(size_str, &disk_sz) != 0) {
            fprintf(stderr, "install: bad size '%s' (bytes, or K/M/G suffix)\n", size_str);
            return 1;
        }
        if (disk_sz < 2ULL * 1024 * 1024) { fprintf(stderr, "install: size too small (min 2MB)\n"); return 1; }

        /* read ISO into memory */
        FILE *f = fopen(iso_path, "rb");
        if (!f) { perror(iso_path); return 1; }
        fseek(f, 0, SEEK_END);
        long isz = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (isz < 17 * 2048) { fprintf(stderr, "install: %s too small to be an ISO\n", iso_path); fclose(f); return 1; }
        uint8_t *iso = malloc((size_t)isz);
        if (!iso) { fclose(f); return 1; }
        if (fread(iso, 1, (size_t)isz, f) != (size_t)isz) { fprintf(stderr, "install: read %s failed\n", iso_path); free(iso); fclose(f); return 1; }
        fclose(f);

        /* The ISO's volume date is the timestamp for everything the install
         * derives: the ext4 filesystem, the ESP's FAT volume id and the
         * container's own creation time.  Installing one ISO twice must
         * produce identical bytes, and a wall-clock timestamp would make
         * even two back-to-back runs differ. */
        uint32_t iso_time = 0;
        {
            IsoFs *vf = iso9660_open(iso, (size_t)isz);
            if (vf) { iso_time = iso9660_volume_time(vf); iso9660_close(vf); }
        }

        /* Work out the live layout before creating the output: a size error
         * must not leave a half-built image behind. */
        uint64_t sys_start = 0, sys_sz = disk_sz, per_start = 0, per_sz = 0;
        uint64_t esp_start = 0, esp_len = 0, iso_start = 0, iso_len = 0;
        const uint8_t *efi_img = NULL;
        size_t efi_len = 0;
        if (uefi) {
            /* The ISO's El Torito EFI entry is a FAT disk image holding the
             * loader (Alpine: EFI/BOOT/BOOTX64.EFI, 1.44MB of FAT12).  A real
             * installer puts that on the ESP, so we lay out an ESP first and
             * write the image into it; the rest of the disk is the system. */
            IsoFs *bfs = iso9660_open(iso, (size_t)isz);
            if (!bfs) {
                fprintf(stderr, "install: %s is not a readable ISO9660 image\n", iso_path);
                free(iso); return 1;
            }
            int nb = iso9660_boot_count(bfs), found = -1;
            for (int i = 0; i < nb; i++) {
                IsoBootEntry be;
                if (iso9660_boot_entry(bfs, i, &be) == 0 &&
                    be.platform == ISO_BOOT_PLATFORM_EFI) { found = i; break; }
            }
            if (found < 0 || iso9660_boot_image(bfs, found, &efi_img, &efi_len) != 0) {
                fprintf(stderr, "install: %s carries no El Torito EFI boot image; cannot build an ESP\n",
                        iso_path);
                iso9660_close(bfs); free(iso); return 1;
            }
            iso9660_close(bfs);            /* efi_img points into `iso`, still ours */

            /* 64MiB by default: a FAT32 ESP needs at least 33MiB, and this
             * leaves room for a second loader later. */
            uint64_t want = esp_req ? esp_sz : (64ULL << 20);
            uint64_t need = (efi_len + LIVE_ALIGN - 1) & ~(LIVE_ALIGN - 1);
            if (want < need) want = need;
            esp_len = (want + LIVE_ALIGN - 1) & ~(LIVE_ALIGN - 1);
            esp_start = LIVE_ALIGN;        /* LBA 2048, where the table starts */

            uint64_t usable_end = (disk_sz / MBR_SECTOR_SIZE - GPT_LAST_USABLE_RESERVE)
                                  * MBR_SECTOR_SIZE;
            /* The tail partitions (ISO, persistent) start here; rounding the
             * end to a MiB boundary keeps their starts aligned too. */
            usable_end &= ~(uint64_t)(LIVE_ALIGN - 1);
            uint64_t per = 0;
            if (persist_req) {
                if (persist_sz == 0) {
                    fprintf(stderr, "install: --persistent needs a non-zero size\n");
                    free(iso); return 1;
                }
                if (persist_sz > UINT64_MAX - (LIVE_ALIGN - 1)) {
                    fprintf(stderr, "install: --persistent size is too large\n");
                    free(iso); return 1;
                }
                per = (persist_sz + LIVE_ALIGN - 1) & ~(LIVE_ALIGN - 1);
            }
            /* Compare before subtracting: a --persistent size larger than the
             * space left would underflow the unsigned difference and read as
             * "plenty of room", deferring the failure to cfs_part_add with a
             * misleading message. */
            if (esp_start + esp_len >= usable_end ||
                per > usable_end - esp_start - esp_len ||
                usable_end - esp_start - esp_len - per < (4ULL << 20)) {
                fprintf(stderr, "install: no room for a %llu MB ESP plus a system partition%s on a %llu MB disk\n",
                        (unsigned long long)(esp_len >> 20),
                        persist_req ? " and the requested persistent partition" : "",
                        (unsigned long long)(disk_sz >> 20));
                free(iso); return 1;
            }
            sys_start = esp_start + esp_len;
            uint64_t isop = 0;
            if (iso_part) {
                isop = ((uint64_t)isz + LIVE_ALIGN - 1) & ~(LIVE_ALIGN - 1);
                if (isop > usable_end - per - sys_start - (4ULL << 20)) {
                    fprintf(stderr, "install: no room for the ISO partition (%llu MB) on this disk\n",
                            (unsigned long long)(isop >> 20));
                    free(iso); return 1;
                }
            }
            if (root_req) {
                if (root_sz == 0 || root_sz > UINT64_MAX - (LIVE_ALIGN - 1)) {
                    fprintf(stderr, "install: bad --root size\n");
                    free(iso); return 1;
                }
                sys_sz = (root_sz + LIVE_ALIGN - 1) & ~(LIVE_ALIGN - 1);
                if (sys_sz > usable_end - per - isop - sys_start) {
                    fprintf(stderr, "install: --root %llu MB does not fit next to the ESP and persistent partition\n",
                            (unsigned long long)(root_sz >> 20));
                    free(iso); return 1;
                }
            } else {
                sys_sz = usable_end - per - isop - sys_start;
            }
            if (iso_part) { iso_start = sys_start + sys_sz; iso_len = isop; }
            per_start = usable_end - per;
            per_sz = per;
            if (sys_sz < (uint64_t)isz) {
                fprintf(stderr, "install: ISO (%zu B) does not fit the %llu MB system partition\n",
                        isz, (unsigned long long)(sys_sz >> 20));
                free(iso); return 1;
            }
        } else if (live) {
            int lr = live_layout(disk_sz, (uint64_t)isz, root_sz, root_req,
                                 persist_sz, persist_req,
                                 &sys_start, &sys_sz, &per_start, &per_sz);
            if (lr != 0) {
                if (lr == -2)
                    fprintf(stderr, "install: --persistent needs a non-zero size\n");
                else if (lr == -5)
                    fprintf(stderr, "install: --persistent size %llu B is too large (MiB rounding would overflow)\n",
                            (unsigned long long)persist_sz);
                else if (lr == -3)
                    fprintf(stderr, "install: --persistent %llu MB leaves no room for the system partition on a %llu MB disk\n",
                            (unsigned long long)(persist_sz >> 20), (unsigned long long)(disk_sz >> 20));
                else if (lr == -4)
                    fprintf(stderr, "install: ISO (%zu B) does not fit the %llu MB system partition\n",
                            isz, (unsigned long long)(sys_sz >> 20));
                else {
                    char minsz[16];
                    uint64_t min_disk = live_min_disk(persist_req);
                    fmt_size(minsz, sizeof(minsz), min_disk);
                    fprintf(stderr, "install: disk too small for a %s live layout (min %llu bytes / %s)\n",
                            mbr ? "MBR" : "GPT", (unsigned long long)min_disk, minsz);
                }
                free(iso); return 1;
            }
        }

        /* Build into a temporary path in the same directory and rename it on
         * success.  A SIGKILL then cannot leave a half-installed image under
         * the requested name, and a failed install does not destroy an
         * existing container at that path either. */
        size_t olen = strlen(out);
        char *tmpout = malloc(olen + 32);
        if (!tmpout) { free(iso); return 1; }
        snprintf(tmpout, olen + 32, "%s.tmp.%ld", out, (long)getpid());
        unlink(tmpout);
        CFS *c = cfs_create_at(tmpout, iso_time);
        if (!c) {
            fprintf(stderr, "install: cannot create %s: %s\n", out, strerror(errno));
            free(tmpout); free(iso); return 1;
        }
        if (raw && cfs_set_raw(c) != 0) { fprintf(stderr, "install: set raw failed\n"); cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1; }
        cfs_block_resize(c, disk_sz);

        int rc, sys_idx = 0, per_idx = 0, esp_idx = 0;
        uint64_t base = 0, fsize = disk_sz;
        if (uefi || live) {
            int kind = mbr ? CFS_PART_MBR : CFS_PART_GPT;
            if (cfs_part_label(c, kind) != 0) {
                fprintf(stderr, "install: could not create the %s partition table\n", mbr ? "MBR" : "GPT");
                cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1;
            }
            if (uefi) {
                /* EFI system partition: FAT, typed as such (the GPT GUID
                 * follows from the MBR type byte), so firmware finds it. */
                esp_idx = cfs_part_add(c, esp_start, esp_len, MBR_TYPE_EFI, NULL, 0);
                if (esp_idx < 1) {
                    fprintf(stderr, "install: ESP setup failed (%d)\n", esp_idx);
                    cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1;
                }
            }
            /* The read-only attribute goes into the same save that creates
             * the system partition, so there is no window in which a valid
             * table describes a system partition without it. */
            /* Read-only only for a live medium: an installed system must be
             * writable. */
            sys_idx = cfs_part_add_attrs(c, sys_start, sys_sz, MBR_TYPE_LINUX,
                                         NULL, 0,
                                         (live && !mbr) ? GPT_ATTR_READ_ONLY : 0);
            if (sys_idx < 1) {
                fprintf(stderr, "install: system partition setup failed (%d)\n", sys_idx);
                cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1;
            }
            if (iso_part) {
                int ip = cfs_part_add(c, iso_start, iso_len, MBR_TYPE_LINUX, NULL, 0);
                if (ip < 1) {
                    fprintf(stderr, "install: ISO partition setup failed (%d)\n", ip);
                    cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1;
                }
            }
            if (persist_req) {
                per_idx = cfs_part_add(c, per_start, per_sz, MBR_TYPE_LINUX, NULL, 0);
                if (per_idx < 1) {
                    fprintf(stderr, "install: persistent partition setup failed (%d)\n", per_idx);
                    cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1;
                }
            }
            base = sys_start; fsize = sys_sz;
        } else if (part_req) {
            int kind = gpt ? CFS_PART_GPT : CFS_PART_MBR;
            CfsPartition p;
            int ar = create_partitions(c, kind, part, disk_sz, MBR_TYPE_LINUX, &p);
            if (ar != 0) {
                fprintf(stderr, "install: partition setup failed (%d)\n", ar);
                cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1;
            }
            base = p.start; fsize = p.size;
        }
        if ((uint64_t)isz > fsize) {
            fprintf(stderr, "install: ISO (%zu B) does not fit filesystem (%llu B)\n", isz, (unsigned long long)fsize);
            cfs_close(c); unlink(tmpout); free(tmpout); free(iso); return 1;
        }

        rc = cfs_mkfs_ext4_install(c, base, fsize, iso, (size_t)isz);
        if (rc == 0 && uefi) {
            /* Preferred: a real FAT32 ESP holding the image's files (the way
             * an installer does it).  A volume below the FAT32 minimum, or an
             * image we cannot parse, falls back to writing the ISO's EFI
             * image verbatim — that image is itself a valid FAT volume, so
             * the ESP still boots. */
            int built = 0;
            if (!esp_raw && esp_len >= (33ULL << 20))
                built = esp_build_from_image(c, efi_img, efi_len, esp_start,
                                             esp_len, iso_time) == 0;
            if (built) {
                printf("cfs: ESP %llu MB, FAT32, populated from the ISO's EFI image\n",
                       (unsigned long long)(esp_len >> 20));
            } else {
                if (cfs_block_write(c, efi_img, efi_len, (off_t)esp_start) != 0) {
                    fprintf(stderr, "install: writing the EFI image into the ESP failed\n");
                    rc = -1;
                } else {
                    printf("cfs: ESP %llu MB holding the ISO's EFI image verbatim\n",
                           (unsigned long long)(esp_len >> 20));
                }
            }
        }
        if (rc == 0 && iso_part) {
            /* The ISO's own GRUB finds its root by the ISO9660 label, so the
             * medium has to exist on the disk as a filesystem GRUB can see:
             * the ISO bytes in a partition.  This is what makes the disk a
             * bootable live medium. */
            if (cfs_block_write(c, iso, (size_t)isz, (off_t)iso_start) != 0) {
                fprintf(stderr, "install: writing the ISO into its partition failed\n");
                rc = -1;
            } else {
                printf("cfs: ISO image in partition at %llu MB (live boot uses it)\n",
                       (unsigned long long)(iso_start >> 20));
            }
        }
        if (rc == 0 && persist_req) {
            /* The persistent partition is formatted from the same inputs, so
             * it takes the same fixed timestamp: installing one ISO twice
             * must produce identical images. */
            uint32_t vt = 0;
            IsoFs *vf = iso9660_open(iso, (size_t)isz);
            if (vf) { vt = iso9660_volume_time(vf); iso9660_close(vf); }
            rc = cfs_mkfs_ext4_at_time(c, per_start, per_sz, vt);
        }
        cfs_finalise(c);
        cfs_close(c);
        free(iso);
        if (rc != 0) { fprintf(stderr, "install: failed (%d)\n", rc); unlink(tmpout); free(tmpout); return 1; }
        if (rename(tmpout, out) != 0) {
            fprintf(stderr, "install: cannot rename %s to %s: %s\n", tmpout, out, strerror(errno));
            unlink(tmpout); free(tmpout); return 1;
        }
        free(tmpout);

        if (live) {
            printf("cfs: live layout on %s (%llu MB disk, %s)\n", out,
                   (unsigned long long)(disk_sz >> 20), mbr ? "mbr" : "gpt");
            printf("     partition %d: system, ext4 + ISO tree, %llu MB%s\n",
                   sys_idx, (unsigned long long)(sys_sz >> 20),
                   mbr ? "" : ", read-only (GPT attribute bit 60)");
            if (persist_req)
                printf("     partition %d: persistent, ext4, %llu MB\n",
                       per_idx, (unsigned long long)(per_sz >> 20));
            if (mbr)
                fprintf(stderr, "install: warning: MBR has no read-only attribute; the system partition is not marked read-only\n");
            printf("     no bootloader was written (El Torito/GRUB/extlinux is a separate step)\n");
        } else {
            char where[40] = "";
            if (part_req) snprintf(where, sizeof(where), ", partition %d", part);
            printf("cfs: ISO %s installed on %s (%llu MB disk%s)\n", iso_path, out,
                   (unsigned long long)(disk_sz >> 20), where);
            if (bare)
                fprintf(stderr, "install: warning: --bare wrote no partition table; this is not a bootable disk layout\n");
        }
        return 0;
    }

    if (!strcmp(cmd, "partlabel")) {
        if (argc < 4) { fprintf(stderr, "Usage: %s partlabel <cfs> <mbr|gpt|none> [--force]\n", argv[0]); return 1; }
        const char *cfs_path = argv[2], *kind_s = argv[3];
        int force = 0;
        for (int i = 4; i < argc; i++) if (!strcmp(argv[i], "--force")) force = 1;

        int kind;
        if (!strcmp(kind_s, "mbr")) kind = CFS_PART_MBR;
        else if (!strcmp(kind_s, "gpt")) kind = CFS_PART_GPT;
        else if (!strcmp(kind_s, "none")) kind = CFS_PART_NONE;
        else { fprintf(stderr, "partlabel: kind must be mbr|gpt|none\n"); return 1; }

        CFS *c = cfs_open(cfs_path, CFS_RDWR);
        if (!c) { perror(cfs_path); return 1; }
        if (force && kind != CFS_PART_NONE) delete_all_parts(c);
        int rc = cfs_part_label(c, kind);
        cfs_close(c);
        if (rc != 0) {
            fprintf(stderr, "partlabel: failed (existing non-empty table? use --force)\n");
            return 1;
        }
        printf("partlabel: %s\n", kind_s);
        return 0;
    }

    if (!strcmp(cmd, "partadd")) {
        if (argc < 6) {
            fprintf(stderr, "Usage: %s partadd <cfs> <type> <start> <end> [--boot] [--guid <GUID>]\n", argv[0]);
            return 1;
        }
        const char *cfs_path = argv[2], *type_s = argv[3];
        uint8_t t;
        if (parse_type(type_s, &t) != 0) { fprintf(stderr, "partadd: bad type '%s'\n", type_s); return 1; }
        uint64_t start, end;
        int sm0, sm1;
        if (parse_extent(argv[4], &start, &sm0) != 0 ||
            parse_extent(argv[5], &end, &sm1) != 0) {
            fprintf(stderr, "partadd: bad start/end (sectors or K/M/G bytes)\n"); return 1;
        }
        if (end < start) { fprintf(stderr, "partadd: end < start\n"); return 1; }
        /* parse_extent hands back bytes in both modes; the unit of the *end*
         * decides whether the range is inclusive (sectors) or a byte
         * boundary (K/M/G, exclusive).  The old code used the start's mode
         * and added a byte, so the documented `partadd ... 1M 32M` always
         * failed the alignment check and sector ranges grew by one byte. */
        uint64_t size = sm1 ? (end - start) + 512 : (end - start);

        int boot = 0;
        const char *guid = NULL;
        for (int i = 6; i < argc; i++) {
            if (!strcmp(argv[i], "--boot")) boot = 1;
            else if (!strcmp(argv[i], "--guid") && i + 1 < argc) guid = argv[++i];
            else { fprintf(stderr, "partadd: unknown option '%s'\n", argv[i]); return 1; }
        }

        CFS *c = cfs_open(cfs_path, CFS_RDWR);
        if (!c) { perror(cfs_path); return 1; }
        int rc = cfs_part_add(c, start, size, t, guid, boot);
        cfs_close(c);
        if (rc < 0) {
            const char *msg = rc == -2 ? "no partition table (run partlabel first)" :
                              rc == -3 ? "misaligned or zero size" :
                              rc == -4 ? "out of disk" :
                              rc == -5 ? "no free entries" :
                              rc == -6 ? "overlaps existing partition" :
                              rc == -7 ? "bad GUID" :
                              rc == -8 ? "covers the partition table" :
                              rc == -9 ? "outside the MBR 32-bit sector range" : "failed";
            fprintf(stderr, "partadd: %s\n", msg);
            return 1;
        }
        printf("partadd: partition %d\n", rc);
        return 0;
    }

    if (!strcmp(cmd, "partdel")) {
        if (argc < 4) { fprintf(stderr, "Usage: %s partdel <cfs> <n>\n", argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        int rc = cfs_part_del(c, atoi(argv[3]));
        cfs_close(c);
        if (rc != 0) { fprintf(stderr, "partdel: failed\n"); return 1; }
        printf("partdel: ok\n");
        return 0;
    }

    if (!strcmp(cmd, "parttype")) {
        if (argc < 5) {
            fprintf(stderr, "Usage: %s parttype <cfs> <n> <type> [--boot|--no-boot]\n", argv[0]);
            return 1;
        }
        uint8_t t;
        if (parse_type(argv[4], &t) != 0) { fprintf(stderr, "parttype: bad type\n"); return 1; }
        int boot = -1;
        for (int i = 5; i < argc; i++) {
            if (!strcmp(argv[i], "--boot")) boot = 1;
            else if (!strcmp(argv[i], "--no-boot")) boot = 0;
            else { fprintf(stderr, "parttype: unknown option '%s'\n", argv[i]); return 1; }
        }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        int rc = cfs_part_type(c, atoi(argv[3]), t, NULL, boot);
        cfs_close(c);
        if (rc != 0) { fprintf(stderr, "parttype: failed\n"); return 1; }
        printf("parttype: ok\n");
        return 0;
    }

    if (!strcmp(cmd, "partlist") || !strcmp(cmd, "partprint")) {
        if (argc < 3) { fprintf(stderr, "Usage: %s partlist <cfs>\n", argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }
        int n = cfs_part_count(c);
        uint64_t dsz = cfs_block_size(c);
        if (n < 0) { cfs_close(c); return 1; }
        /* The table type comes from the table itself (part_load verified the
         * GPT header signature and CRCs at LBA1), not from whichever
         * partition happens to be numbered 1: after `partdel 1` that entry is
         * gone while the disk is still GPT. */
        int kind = cfs_part_table_kind(c);
        if (kind < 0) { cfs_close(c); return 1; }
        printf("Disk: %s   size=%llu  (%llu sectors x 512B)\n", argv[2],
               (unsigned long long)dsz, (unsigned long long)(dsz / 512));
        printf("Partition table: %s\n",
               kind == CFS_PART_GPT ? "gpt" :
               kind == CFS_PART_MBR ? "mbr" : "none");
        if (n == 0) {
            cfs_close(c);
            return 0;
        }
        printf("#  Start    End     Sectors   Size  Type   Flags\n");
        for (int i = 1; i <= 128; i++) {
            CfsPartition p;
            if (cfs_part_get(c, i, &p) != 0) continue;
            uint64_t s0 = p.start / 512, s1 = (p.start + p.size) / 512 - 1;
            char sz[16]; fmt_size(sz, sizeof(sz), p.size);
            uint64_t attrs = 0;
            int ro = p.is_gpt && cfs_part_attr_get(c, i, &attrs) == 0 &&
                     (attrs & GPT_ATTR_READ_ONLY);
            char flags[16] = "";
            if (p.bootable) strcat(flags, "*");
            if (ro) { if (flags[0]) strcat(flags, ","); strcat(flags, "ro"); }
            printf("%d  %-8llu %-7llu %-8llu %-5s %-7s %s\n",
                   p.index, (unsigned long long)s0, (unsigned long long)s1,
                   (unsigned long long)(p.size / 512), sz, p.type_str, flags);
        }
        cfs_close(c);
        return 0;
    }

    if (!strcmp(cmd, "partread")) {
        /* cfs-tool partread <cfs> <n> <out> [--offset N] [--len N]
         *
         * The mirror of partwrite: read a partition back without exporting
         * the whole device and slicing it with dd.  Defaults to the whole
         * partition. */
        if (argc < 5) { fprintf(stderr, "Usage: %s partread <cfs> <n> <out> [--offset N] [--len N]\n", argv[0]); return 1; }
        uint64_t poff = 0, plen = 0;
        int have_len = 0;
        for (int i = 5; i < argc; i++) {
            if (!strcmp(argv[i], "--offset") && i + 1 < argc) {
                if (parse_flash_size(argv[++i], &poff) != 0) { fprintf(stderr, "partread: bad --offset\n"); return 1; }
            } else if (!strcmp(argv[i], "--len") && i + 1 < argc) {
                if (parse_flash_size(argv[++i], &plen) != 0) { fprintf(stderr, "partread: bad --len\n"); return 1; }
                have_len = 1;
            } else {
                fprintf(stderr, "partread: unknown option '%s'\n", argv[i]);
                return 1;
            }
        }
        CFS *c = cfs_open(argv[2], CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }
        int idx = atoi(argv[3]);
        CfsPartition p;
        if (cfs_part_get(c, idx, &p) != 0) {
            fprintf(stderr, "partread: no such partition %d\n", idx);
            cfs_close(c); return 1;
        }
        if (poff >= p.size) { fprintf(stderr, "partread: offset past the partition\n"); cfs_close(c); return 1; }
        if (!have_len || plen > p.size - poff) plen = p.size - poff;
        FILE *o = fopen(argv[4], "wb");
        if (!o) { perror(argv[4]); cfs_close(c); return 1; }
        uint8_t *buf = malloc(1024 * 1024);
        int rc = 0;
        if (!buf) rc = 1;
        for (uint64_t done = 0; !rc && done < plen; ) {
            size_t want = (size_t)((plen - done) < (1u << 20) ? (plen - done) : (1u << 20));
            if (cfs_part_read(c, idx, buf, want, (off_t)(poff + done)) != (ssize_t)want) {
                fprintf(stderr, "partread: read failed at %llu\n", (unsigned long long)done);
                rc = 1;
                break;
            }
            if (fwrite(buf, 1, want, o) != want) { perror(argv[4]); rc = 1; break; }
            done += want;
        }
        free(buf);
        if (fclose(o) != 0) rc = 1;
        cfs_close(c);
        if (rc == 0) printf("partread: %llu bytes <- partition %d\n", (unsigned long long)plen, idx);
        return rc;
    }

    if (!strcmp(cmd, "partattr")) {
        /* cfs-tool partattr <cfs> <n> [--set <hex>|--clear <hex>] [--json]
         *
         * GPT attribute bits (bit 60 = read-only, bit 2 = legacy bootable).
         * install --live sets the read-only bit; without this command nothing
         * else could read or clear it. */
        if (argc < 4) { fprintf(stderr, "Usage: %s partattr <cfs> <n> [--set HEX|--clear HEX]\n", argv[0]); return 1; }
        int idx = atoi(argv[3]);
        int set = 0, clear = 0;
        uint64_t bits = 0;
        for (int i = 4; i < argc; i++) {
            if (!strcmp(argv[i], "--set") && i + 1 < argc) {
                if (parse_flash_size(argv[++i], &bits) != 0) { fprintf(stderr, "partattr: bad --set\n"); return 1; }
                set = 1;
            } else if (!strcmp(argv[i], "--clear") && i + 1 < argc) {
                if (parse_flash_size(argv[++i], &bits) != 0) { fprintf(stderr, "partattr: bad --clear\n"); return 1; }
                clear = 1;
            } else {
                fprintf(stderr, "partattr: unknown option '%s'\n", argv[i]);
                return 1;
            }
        }
        if (set && clear) {
            fprintf(stderr, "partattr: give --set or --clear, not both\n");
            return 1;
        }
        if ((set || clear) && (bits & 4ULL)) {
            /* cfs_part_attr_set masks bit 2 out: the legacy bootable flag is
             * the MBR/active-bit model and lives in parttype. */
            fprintf(stderr, "partattr: bit 2 is the bootable flag; use parttype --boot/--no-boot\n");
            return 1;
        }
        CFS *c = cfs_open(argv[2], (set || clear) ? CFS_RDWR : CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }
        CfsPartition p;
        if (cfs_part_get(c, idx, &p) != 0) {
            fprintf(stderr, "partattr: no such partition %d\n", idx);
            cfs_close(c); return 1;
        }
        if (set || clear) {
            /* cfs_part_attr_set takes a set mask and a clear mask. */
            int r = cfs_part_attr_set(c, idx, set ? bits : 0, clear ? bits : 0);
            if (r != 0) {
                fprintf(stderr, "partattr: set/clear failed (%d)\n", r);
                cfs_close(c); return 1;
            }
            if (cfs_part_get(c, idx, &p) != 0) { cfs_close(c); return 1; }
        }
        printf("partition %d: attrs=0x%llx%s%s\n", idx,
               (unsigned long long)p.attrs,
               (p.attrs & (1ULL << 60)) ? " ro" : "",
               (p.bootable) ? " boot" : "");
        cfs_close(c);
        return 0;
    }

    if (!strcmp(cmd, "partwrite")) {
        if (argc < 5) { fprintf(stderr, "Usage: %s partwrite <cfs> <n> <src>\n", argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        int idx = atoi(argv[3]);
        CfsPartition p;
        if (cfs_part_get(c, idx, &p) != 0) {
            fprintf(stderr, "partwrite: no such partition %d\n", idx);
            cfs_close(c); return 1;
        }
        FILE *f = fopen(argv[4], "rb");
        if (!f) { perror(argv[4]); cfs_close(c); return 1; }
        uint8_t *buf = malloc(64 * 1024 * 1024);
        if (!buf) { fclose(f); cfs_close(c); return 1; }
        size_t total = 0, got;
        while ((got = fread(buf, 1, 64 * 1024 * 1024, f)) > 0) {
            if (cfs_part_write(c, idx, buf, got, (off_t)total) != 0) {
                fprintf(stderr, "partwrite: write failed at %zu (past partition end?)\n", total);
                free(buf); fclose(f); cfs_close(c); return 1;
            }
            total += got;
            if (total >= p.size) break;
        }
        free(buf); fclose(f); cfs_close(c);
        printf("partwrite: %zu bytes -> partition %d\n", total, idx);
        return 0;
    }

    if (!strcmp(cmd, "compact")) {
        if (argc < 3) { usage(argv[0]); return 1; }
        CFS *c = cfs_open(argv[2], CFS_RDWR);
        if (!c) { perror(argv[2]); return 1; }
        int rc = cfs_compact(c);
        if (rc) {
            int e = errno;
            if (e == EOPNOTSUPP)
                fprintf(stderr, "compact refused: the container holds a "
                        "@flash medium created with --xip, whose extent must "
                        "not move\n");
            else
                fprintf(stderr, "compact failed%s%s\n", e ? ": " : "",
                        e ? strerror(e) : "");
        } else printf("compact ok\n");
        cfs_close(c);
        return rc ? 1 : 0;
    }

    if (!strcmp(cmd, "dedup")) {
        /* cfs-tool dedup <cfs> [--stats] [--dry]
         * Merge plain files into the shared @store (content-addressed dedup).
         * --dry reads stats only; a real merge needs the container RDWR. */
        if (argc < 3) { usage(argv[0]); return 1; }
        const char *cfs_path = argv[2];
        int show_stats = 0, dry = 0, no_compact = 0, gc = 0;
        for (int i = 3; i < argc; i++) {
            if (!strcmp(argv[i], "--stats")) show_stats = 1;
            else if (!strcmp(argv[i], "--dry")) dry = 1;
            else if (!strcmp(argv[i], "--no-compact")) no_compact = 1;
            else if (!strcmp(argv[i], "--gc")) gc = 1;
            else { fprintf(stderr, "dedup: unknown option '%s'\n", argv[i]); return 1; }
        }

        CFS *c = cfs_open(cfs_path, dry ? CFS_RDONLY : CFS_RDWR);
        if (!c) { perror(cfs_path); return 1; }

        if (gc && !dry) {
            CfsDedupGcStats gs;
            if (cfs_dedup_gc(c, &gs) != 0) {
                fprintf(stderr, "dedup: gc failed\n");
                cfs_close(c);
                return 1;
            }
            printf("dedup --gc: refrag=%u dead=%llu store %llu -> %llu\n",
                   gs.refrag_files, (unsigned long long)gs.dead_bytes,
                   (unsigned long long)gs.store_before, (unsigned long long)gs.store_after);
            if (gs.store_after == 0)
                printf("  (below the maintenance thresholds — nothing reclaimed)\n");
            cfs_close(c);
            return 0;
        }

        if (!dry) {
            int rc = cfs_dedup_merge(c);
            if (rc) {
                fprintf(stderr, "dedup: merge failed (%d)\n", rc);
                cfs_close(c);
                return 1;
            }
        }

        CfsDedupStats ds;
        if (cfs_dedup_stats(c, &ds) != 0) {
            fprintf(stderr, "dedup: stats failed\n");
            cfs_close(c);
            return 1;
        }

        printf("%s: merged=%u skipped=%u logical=%llu store=%llu\n",
               dry ? "dedup (dry run)" : "dedup",
               ds.merged_files, ds.skipped,
               (unsigned long long)ds.logical_bytes,
               (unsigned long long)ds.store_bytes);

        if (show_stats || dry) {
            double ratio = ds.store_bytes > 0
                ? (double)ds.logical_bytes / (double)ds.store_bytes : 1.0;
            printf("  merged files:    %u\n", ds.merged_files);
            printf("  skipped:         %u\n", ds.skipped);
            printf("  logical bytes:   %llu\n", (unsigned long long)ds.logical_bytes);
            printf("  store bytes:     %llu\n", (unsigned long long)ds.store_bytes);
            printf("  table bytes:     %llu\n", (unsigned long long)ds.table_bytes);
            printf("  effective ratio: %.2fx\n", ratio);
        }

        /* A merge moves every file's bytes into @store and leaves the old
         * content blocks orphaned, so the container roughly doubles until a
         * compact reclaims them.  Do it here unless asked not to. */
        if (!dry && !no_compact) {
            struct stat sb;
            long long before = stat(cfs_path, &sb) == 0 ? (long long)sb.st_size : -1;
            if (cfs_compact(c) != 0) {
                fprintf(stderr, "dedup: compact failed — run 'cfs-tool compact' to reclaim orphans\n");
            } else if (before >= 0 && stat(cfs_path, &sb) == 0) {
                printf("  compacted:       %lld -> %lld bytes\n", before, (long long)sb.st_size);
            }
        } else if (!dry) {
            printf("  note: orphaned content blocks remain — run 'cfs-tool compact'\n");
        }
        cfs_close(c);
        return 0;
    }

    if (!strcmp(cmd, "disktype")) {
        /* cfs-tool disktype <cfs> [ssd|hdd|usb|sd] — query or declare the
         * drive identity the container carries. */
        if (argc < 3) { usage(argv[0]); return 1; }
        if (argc > 4) { fprintf(stderr, "disktype: too many arguments\n"); return 1; }
        CFS *c = cfs_open(argv[2], argc > 3 ? CFS_RDWR : CFS_RDONLY);
        if (!c) { perror(argv[2]); return 1; }
        if (argc > 3) {
            const char *k = argv[3];
            int kind = !strcmp(k, "ssd") ? CFS_DISK_SSD :
                       !strcmp(k, "hdd") ? CFS_DISK_HDD :
                       !strcmp(k, "usb") ? CFS_DISK_USB :
                       !strcmp(k, "sd")  ? CFS_DISK_SD : -1;
            if (kind < 0 || cfs_disk_set(c, kind) != 0) {
                fprintf(stderr, "disktype: bad kind '%s' (ssd|hdd|usb|sd)\n", k);
                cfs_close(c); return 1;
            }
        }
        CfsDiskAttrs a;
        if (cfs_disk_get(c, &a) != 0) { cfs_close(c); return 1; }
        printf("%s: kind=%s removable=%d rotational=%d model=\"%s\"\n", argv[2],
               a.kind == CFS_DISK_SSD ? "ssd" : a.kind == CFS_DISK_HDD ? "hdd" :
               a.kind == CFS_DISK_USB ? "usb" : "sd",
               a.removable, a.rotational, a.model);
        cfs_close(c);
        return 0;
    }

    if (!strcmp(cmd, "flash")) {
        /* cfs-tool flash <init|info|read|write|erase|bad> <cfs> <tag> ...
         * `tag` is the short name; the library adds "@flash.". */
        if (argc < 4) { usage(argv[0]); return 1; }
        const char *sub = argv[2];
        const char *cfs_path = argv[3];
        const char *tag = argc > 4 ? argv[4] : NULL;
        char tagdisp[300];
        const char *tagname = tag ? tag : "";
        if (tag && flash_path(tag, tagdisp, sizeof tagdisp) == 0)
            tagname = tagdisp;

        if (!strcmp(sub, "init")) {
            if (argc < 5) { usage(argv[0]); return 1; }
            const char *type = NULL;
            uint64_t size = 0, page = 0, erase = 0, sector = 0, erased = 0;
            int have_size = 0, have_page = 0, have_erase = 0, have_sector = 0,
                have_erased = 0, xip = 0;
            for (int i = 5; i < argc; i++) {
                if (!strcmp(argv[i], "--type") && i + 1 < argc) type = argv[++i];
                else if (!strcmp(argv[i], "--size") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &size) != 0) {
                        fprintf(stderr, "flash init: bad --size '%s' (bytes, or K/M/G suffix)\n", argv[i]);
                        return 1;
                    }
                    have_size = 1;
                } else if (!strcmp(argv[i], "--page") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &page) != 0 || page > UINT32_MAX) {
                        fprintf(stderr, "flash init: bad --page '%s'\n", argv[i]);
                        return 1;
                    }
                    have_page = 1;
                } else if (!strcmp(argv[i], "--erase") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &erase) != 0 || erase > UINT32_MAX) {
                        fprintf(stderr, "flash init: bad --erase '%s'\n", argv[i]);
                        return 1;
                    }
                    have_erase = 1;
                } else if (!strcmp(argv[i], "--sector") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &sector) != 0 || sector > UINT32_MAX) {
                        fprintf(stderr, "flash init: bad --sector '%s'\n", argv[i]);
                        return 1;
                    }
                    have_sector = 1;
                } else if (!strcmp(argv[i], "--erased") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &erased) != 0 || erased > 255) {
                        fprintf(stderr, "flash init: bad --erased '%s' (v1 supports 0xFF only)\n", argv[i]);
                        return 1;
                    }
                    have_erased = 1;
                } else if (!strcmp(argv[i], "--xip")) {
                    xip = 1;
                } else {
                    fprintf(stderr, "flash init: unknown option '%s'\n", argv[i]);
                    return 1;
                }
            }
            if (!type) {
                fprintf(stderr, "flash init: --type is required (nor|nand|mcu)\n");
                return 1;
            }
            if (!have_size) {
                fprintf(stderr, "flash init: --size is required\n");
                return 1;
            }

            CfsFlashGeom g;
            unsigned flags = 0;
            if (cfs_flash_profile(type, &g, &flags) != 0) {
                fprintf(stderr, "flash init: unknown type '%s' (nor|nand|mcu; "
                        "managed media such as emmc/sd are reserved and not "
                        "implemented)\n", type);
                return 1;
            }
            g.size = size;
            if (have_page)   g.page = (uint32_t)page;
            if (have_erase)  g.erase = (uint32_t)erase;
            if (have_sector) g.sector = (uint32_t)sector;
            if (have_erased) {
                /* Programming only clears bits, which is the all-ones erased
                 * state; a 0x00 medium would need the inverse rule. */
                if (erased != 0xFF) {
                    fprintf(stderr, "flash init: --erased must be 0xFF (v1 programs by clearing bits)\n");
                    return 1;
                }
                g.erased_byte = (int)erased;
            }
            /* write_gran follows the page on raw media and the sector on a
             * managed one, also when an explicit --page/--sector overrides
             * the profile. */
            g.write_gran = (flags & CFS_FLASH_F_MANAGED) ? g.sector : g.page;
            if (xip) flags |= CFS_FLASH_F_XIP;

            /* A container that does not exist yet is created first, like
             * mkfs.  An existing one is opened; a failed open is reported,
             * never replaced (cfs_create() truncates). */
            struct stat sb;
            /* lstat, not stat: a dangling symlink exists as a path and
             * must not be replaced by a container, nor unlinked on failure. */
            int exists = lstat(cfs_path, &sb) == 0;
            if (!exists && errno != ENOENT) { perror(cfs_path); return 1; }
            CFS *c;
            if (exists) {
                errno = 0;
                c = cfs_open(cfs_path, CFS_RDWR);
                if (!c) {
                    int oe = errno;
                    fprintf(stderr, "flash init: cannot open %s%s%s\n", cfs_path,
                            oe ? ": " : "", oe ? strerror(oe) : " (invalid or corrupt container)");
                    return 1;
                }
            } else {
                c = cfs_create(cfs_path);
                if (!c) {
                    fprintf(stderr, "flash init: cannot create %s: %s\n", cfs_path, strerror(errno));
                    return 1;
                }
            }
            int rc = cfs_flash_create(c, tag, &g, flags);
            int cerr = errno;
            cfs_close(c);
            if (rc != 0) {
                /* If this command created the container, do not leave an
                 * empty file behind after the create failed.  An existing
                 * container is never touched. */
                if (!exists) unlink(cfs_path);
                if (cerr == EEXIST)
                    fprintf(stderr, "flash init: %s already exists\n", tagname);
                else if (cerr == EOPNOTSUPP)
                    fprintf(stderr, "flash init: managed media (%s) are not supported by this container version\n", type);
                else if (cerr == ENOSPC)
                    fprintf(stderr, "flash init: no room for %llu bytes (%s) in %s\n",
                            (unsigned long long)g.size, type, cfs_path);
                else if (cerr == EINVAL)
                    fprintf(stderr, "flash init: invalid geometry (page/sector/erase must be powers of two, erase >= page and a multiple of it, size a multiple of erase and of the host page size)\n");
                else
                    fprintf(stderr, "flash init: create failed: %s (errno=%d)\n", strerror(cerr), cerr);
                return 1;
            }

            char hs[32];
            fmt_size(hs, sizeof hs, g.size);
            printf("flash init: %s created\n", tagname);
            printf("  type:       %s\n", type);
            printf("  size:       %llu bytes (%s)\n", (unsigned long long)g.size, hs);
            printf("  sector:     %u\n", g.sector);
            printf("  page:       %u\n", g.page);
            printf("  erase:      %u\n", g.erase);
            printf("  write_gran: %u\n", g.write_gran);
            printf("  erased:     0x%02X\n", (unsigned)g.erased_byte);
            printf("  flags:      %s%s\n",
                   (flags & CFS_FLASH_F_MANAGED) ? "managed" : "raw",
                   (flags & CFS_FLASH_F_XIP) ? ",xip" : "");
            return 0;
        }

        if (!strcmp(sub, "info")) {
            if (argc < 5) { usage(argv[0]); return 1; }
            CFS *c = cfs_open(cfs_path, CFS_RDONLY);
            if (!c) { perror(cfs_path); return 1; }
            CfsFlash *f = cfs_flash_open(c, tag, 0);
            if (!f) {
                fprintf(stderr, "flash info: %s: %s (errno=%d)\n", tagname, strerror(errno), errno);
                cfs_close(c);
                return 1;
            }
            uint64_t size = 0;
            uint32_t sector = 0, erase = 0, wgran = 0;
            int media = -1, erased = -1;
            unsigned flags = 0;
            uint64_t ecount = 0;
            uint32_t bad_n = 0;
            if (cfs_flash_geometry(f, &size, &sector, &erase, &wgran) != 0 ||
                cfs_flash_info(f, &media, &erased, &flags, &ecount, &bad_n) != 0) {
                fprintf(stderr, "flash info: geometry unreadable\n");
                cfs_flash_close(f); cfs_close(c);
                return 1;
            }
            char hs[32];
            fmt_size(hs, sizeof hs, size);
            printf("%s\n", tagname);
            printf("  size:       %llu bytes (%s)\n", (unsigned long long)size, hs);
            printf("  media:      %s\n", flash_media_name(media));
            printf("  sector:     %u\n", sector);
            /* cfs_flash_info() has no page field; on raw media the programming
             * page is exactly write_gran (see cfs_flash.h). */
            printf("  page:       %u%s\n", wgran,
                   (flags & CFS_FLASH_F_MANAGED) ? " (not exposed; write_gran shown)"
                                                 : " (raw media: page == write_gran)");
            printf("  erase:      %u\n", erase);
            printf("  write_gran: %u\n", wgran);
            printf("  erased:     0x%02X\n", (unsigned)erased);
            printf("  flags:      %s%s%s\n",
                   (flags & CFS_FLASH_F_XIP) ? "xip" : "no-xip",
                   (flags & CFS_FLASH_F_MANAGED) ? ",managed" : ",raw",
                   (flags & CFS_FLASH_F_BADTAB) ? ",badtab" : "");
            printf("  erase count:%llu\n", (unsigned long long)ecount);
            printf("  bad blocks: %u of %llu erase blocks\n",
                   bad_n, (unsigned long long)(size / erase));
            CfsStat st;
            if (cfs_stat(c, tagname, &st) == 0)
                printf("  stat:       mode=%u size=%llu block_count=%u\n",
                       (unsigned)st.mode, (unsigned long long)st.size,
                       (unsigned)st.block_count);
            cfs_flash_close(f);
            cfs_close(c);
            return 0;
        }

        if (!strcmp(sub, "read")) {
            if (argc < 6) { usage(argv[0]); return 1; }
            const char *out = argv[5];
            uint64_t off = 0, len = 0;
            int have_len = 0;
            for (int i = 6; i < argc; i++) {
                if (!strcmp(argv[i], "--offset") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &off) != 0) {
                        fprintf(stderr, "flash read: bad --offset '%s'\n", argv[i]);
                        return 1;
                    }
                } else if (!strcmp(argv[i], "--len") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &len) != 0) {
                        fprintf(stderr, "flash read: bad --len '%s'\n", argv[i]);
                        return 1;
                    }
                    have_len = 1;
                } else {
                    fprintf(stderr, "flash read: unknown option '%s'\n", argv[i]);
                    return 1;
                }
            }

            CFS *c = cfs_open(cfs_path, CFS_RDONLY);
            if (!c) { perror(cfs_path); return 1; }
            CfsFlash *f = cfs_flash_open(c, tag, 0);
            if (!f) {
                fprintf(stderr, "flash read: %s: %s (errno=%d)\n", tagname, strerror(errno), errno);
                cfs_close(c);
                return 1;
            }
            uint64_t size = 0;
            uint32_t sector = 0, erase = 0, wgran = 0;
            cfs_flash_geometry(f, &size, &sector, &erase, &wgran);
            if (off > size) {
                fprintf(stderr, "flash read: offset %llu is past the end (%llu bytes)\n",
                        (unsigned long long)off, (unsigned long long)size);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (!have_len) len = size - off;
            else if (len > size - off) {
                fprintf(stderr, "flash read: length %llu exceeds the remaining %llu bytes\n",
                        (unsigned long long)len, (unsigned long long)(size - off));
                cfs_flash_close(f); cfs_close(c); return 1;
            }

            uint8_t *buf = malloc(len ? (size_t)len : 1);
            if (!buf) {
                fprintf(stderr, "flash read: out of memory for %llu bytes\n",
                        (unsigned long long)len);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (len && cfs_flash_read(f, off, buf, (size_t)len) != (ssize_t)len) {
                fprintf(stderr, "flash read: %llu bytes at %llu failed: %s (errno=%d)\n",
                        (unsigned long long)len, (unsigned long long)off,
                        strerror(errno), errno);
                free(buf); cfs_flash_close(f); cfs_close(c); return 1;
            }
            /* "wb" truncates.  If the output is the container itself, that
             * destroys the superblock and every table while the command
             * would still report success, so refuse up front. */
            {
                struct stat so, sc;
                if (stat(out, &so) == 0 && stat(cfs_path, &sc) == 0 &&
                    so.st_dev == sc.st_dev && so.st_ino == sc.st_ino) {
                    fprintf(stderr, "flash read: refusing to overwrite the container itself\n");
                    free(buf); cfs_flash_close(f); cfs_close(c); return 1;
                }
            }
            FILE *of = fopen(out, "wb");
            if (!of) {
                perror(out);
                free(buf); cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (len && fwrite(buf, 1, (size_t)len, of) != (size_t)len) {
                fprintf(stderr, "flash read: writing %s failed: %s\n", out, strerror(errno));
                fclose(of); free(buf); cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (fclose(of) != 0) {
                fprintf(stderr, "flash read: closing %s failed: %s\n", out, strerror(errno));
                free(buf); cfs_flash_close(f); cfs_close(c); return 1;
            }
            printf("flash read: %llu bytes from %s at %llu -> %s\n",
                   (unsigned long long)len, tagname,
                   (unsigned long long)off, out);
            free(buf);
            cfs_flash_close(f);
            cfs_close(c);
            return 0;
        }

        if (!strcmp(sub, "write")) {
            if (argc < 6) { usage(argv[0]); return 1; }
            const char *image = argv[5];
            uint64_t off = 0;
            int do_erase = 0, do_verify = 0;
            for (int i = 6; i < argc; i++) {
                if (!strcmp(argv[i], "--offset") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &off) != 0) {
                        fprintf(stderr, "flash write: bad --offset '%s'\n", argv[i]);
                        return 1;
                    }
                } else if (!strcmp(argv[i], "--erase")) {
                    do_erase = 1;
                } else if (!strcmp(argv[i], "--verify")) {
                    do_verify = 1;
                } else {
                    fprintf(stderr, "flash write: unknown option '%s'\n", argv[i]);
                    return 1;
                }
            }

            CFS *c = cfs_open(cfs_path, CFS_RDWR);
            if (!c) { perror(cfs_path); return 1; }
            CfsFlash *f = cfs_flash_open(c, tag, 1);
            if (!f) {
                fprintf(stderr, "flash write: %s: %s (errno=%d)\n", tagname, strerror(errno), errno);
                cfs_close(c);
                return 1;
            }
            uint64_t size = 0;
            uint32_t sector = 0, erase = 0, wgran = 0;
            int media = -1;
            cfs_flash_geometry(f, &size, &sector, &erase, &wgran);
            cfs_flash_info(f, &media, NULL, NULL, NULL, NULL);
            if (off > size) {
                fprintf(stderr, "flash write: offset %llu is past the end (%llu bytes)\n",
                        (unsigned long long)off, (unsigned long long)size);
                cfs_flash_close(f); cfs_close(c); return 1;
            }

            struct stat sb;
            if (stat(image, &sb) != 0) {
                perror(image);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (!S_ISREG(sb.st_mode)) {
                fprintf(stderr, "flash write: %s is not a regular file\n", image);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            uint64_t want = (uint64_t)sb.st_size;
            if (want > size - off) {
                fprintf(stderr, "flash write: %s is %llu bytes; only %llu fit at offset %llu (medium %llu)\n",
                        image, (unsigned long long)want,
                        (unsigned long long)(size - off),
                        (unsigned long long)off, (unsigned long long)size);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            FILE *in = fopen(image, "rb");
            if (!in) {
                perror(image);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            uint8_t *buf = malloc(want ? (size_t)want : 1);
            if (!buf) {
                fprintf(stderr, "flash write: out of memory for %llu bytes\n",
                        (unsigned long long)want);
                fclose(in); cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (want && fread(buf, 1, (size_t)want, in) != (size_t)want) {
                fprintf(stderr, "flash write: reading %s failed\n", image);
                fclose(in); free(buf); cfs_flash_close(f); cfs_close(c); return 1;
            }
            fclose(in);

            if (do_erase && want) {
                uint64_t eoff = off & ~((uint64_t)erase - 1);
                uint64_t eend = (off + want + erase - 1) & ~((uint64_t)erase - 1);
                if (eend > size) eend = size;
                if (cfs_flash_erase(f, eoff, (size_t)(eend - eoff)) != 0) {
                    fprintf(stderr, "flash write: erase of %llu bytes at %llu failed: %s (errno=%d)\n",
                            (unsigned long long)(eend - eoff), (unsigned long long)eoff,
                            strerror(errno), errno);
                    free(buf); cfs_flash_close(f); cfs_close(c); return 1;
                }
                printf("flash write: erased %llu bytes at %llu\n",
                       (unsigned long long)(eend - eoff), (unsigned long long)eoff);
            }

            if (want) {
                uint64_t fail_off = 0;
                int fail_err = 0;
                if (flash_program(f, off, buf, (size_t)want, wgran,
                                  media == CFS_FLASH_NAND,
                                  &fail_off, &fail_err) != 0) {
                    fprintf(stderr, "flash write: program failed at medium offset %llu",
                            (unsigned long long)fail_off);
                    if (fail_off >= off)
                        fprintf(stderr, " (image offset %llu)",
                                (unsigned long long)(fail_off - off));
                    fprintf(stderr, ": %s (errno=%d)\n",
                            strerror(fail_err), fail_err);
                    fprintf(stderr, "  (a target page that is not erased, or bits going 0->1, needs --erase first)\n");
                    free(buf); cfs_flash_close(f); cfs_close(c); return 1;
                }
            }
            if (cfs_flash_flush(f) != 0) {
                fprintf(stderr, "flash write: flush failed: %s (errno=%d)\n",
                        strerror(errno), errno);
                free(buf); cfs_flash_close(f); cfs_close(c); return 1;
            }
            printf("flash write: %llu bytes -> %s at %llu\n",
                   (unsigned long long)want, tagname, (unsigned long long)off);

            if (do_verify) {
                size_t chunk = 1u << 20;
                uint8_t *rb = malloc(chunk);
                if (!rb) {
                    fprintf(stderr, "flash write: out of memory for verify\n");
                    free(buf); cfs_flash_close(f); cfs_close(c); return 1;
                }
                uint64_t done = 0;
                int vrc = 0;
                while (done < want) {
                    size_t n = want - done < chunk ? (size_t)(want - done) : chunk;
                    if (cfs_flash_read(f, off + done, rb, n) != (ssize_t)n) {
                        fprintf(stderr, "flash write: verify read at %llu failed: %s (errno=%d)\n",
                                (unsigned long long)(off + done), strerror(errno), errno);
                        vrc = 1;
                        break;
                    }
                    for (size_t k = 0; k < n; k++) {
                        if (rb[k] != buf[done + k]) {
                            fprintf(stderr, "flash write: verify mismatch at medium offset %llu (image offset %llu): wrote 0x%02X, read 0x%02X\n",
                                    (unsigned long long)(off + done + k),
                                    (unsigned long long)(done + k),
                                    buf[done + k], rb[k]);
                            vrc = 1;
                            break;
                        }
                    }
                    if (vrc) break;
                    done += n;
                }
                free(rb);
                if (vrc) { free(buf); cfs_flash_close(f); cfs_close(c); return 1; }
                printf("flash write: verified %llu bytes\n", (unsigned long long)want);
            }
            free(buf);
            cfs_flash_close(f);
            cfs_close(c);
            return 0;
        }

        if (!strcmp(sub, "erase")) {
            if (argc < 5) { usage(argv[0]); return 1; }
            uint64_t off = 0, len = 0;
            int have_len = 0;
            for (int i = 5; i < argc; i++) {
                if (!strcmp(argv[i], "--offset") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &off) != 0) {
                        fprintf(stderr, "flash erase: bad --offset '%s'\n", argv[i]);
                        return 1;
                    }
                } else if (!strcmp(argv[i], "--len") && i + 1 < argc) {
                    if (parse_flash_size(argv[++i], &len) != 0) {
                        fprintf(stderr, "flash erase: bad --len '%s'\n", argv[i]);
                        return 1;
                    }
                    have_len = 1;
                } else {
                    fprintf(stderr, "flash erase: unknown option '%s'\n", argv[i]);
                    return 1;
                }
            }

            CFS *c = cfs_open(cfs_path, CFS_RDWR);
            if (!c) { perror(cfs_path); return 1; }
            CfsFlash *f = cfs_flash_open(c, tag, 1);
            if (!f) {
                fprintf(stderr, "flash erase: %s: %s (errno=%d)\n", tagname, strerror(errno), errno);
                cfs_close(c);
                return 1;
            }
            uint64_t size = 0;
            uint32_t sector = 0, erase = 0, wgran = 0;
            cfs_flash_geometry(f, &size, &sector, &erase, &wgran);
            if (off > size) {
                fprintf(stderr, "flash erase: offset %llu is past the end (%llu bytes)\n",
                        (unsigned long long)off, (unsigned long long)size);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (!have_len) len = size - off;
            if (!len) {
                fprintf(stderr, "flash erase: length is zero (nothing to erase)\n");
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (len > size - off) {
                fprintf(stderr, "flash erase: length %llu exceeds the remaining %llu bytes\n",
                        (unsigned long long)len, (unsigned long long)(size - off));
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if ((off % erase) || (len % erase)) {
                /* Suggest the range that covers what was asked: start at the
                 * containing block, end at the end of the last covered one. */
                uint64_t s_off = off - (off % erase);
                uint64_t end = off + len;
                uint64_t rem = end % erase;
                uint64_t s_end = rem ? end + (erase - rem) : end;
                if (s_end > size) s_end = size;
                uint64_t s_len = s_end - s_off;
                fprintf(stderr, "flash erase: offset %llu and length %llu must both be multiples of the erase block size %u\n",
                        (unsigned long long)off, (unsigned long long)len, erase);
                if (off % erase)
                    fprintf(stderr, "  offset is not erase-aligned; containing block starts at %llu\n",
                            (unsigned long long)s_off);
                if (len % erase)
                    fprintf(stderr, "  length is not a whole number of erase blocks\n");
                fprintf(stderr, "  suggestion: --offset %llu --len %llu\n",
                        (unsigned long long)s_off, (unsigned long long)s_len);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (cfs_flash_erase(f, off, (size_t)len) != 0) {
                fprintf(stderr, "flash erase: %llu bytes at %llu failed: %s (errno=%d)%s\n",
                        (unsigned long long)len, (unsigned long long)off,
                        strerror(errno), errno,
                        errno == EIO ? " [touches a bad erase block]" : "");
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            if (cfs_flash_flush(f) != 0) {
                fprintf(stderr, "flash erase: flush failed: %s (errno=%d)\n",
                        strerror(errno), errno);
                cfs_flash_close(f); cfs_close(c); return 1;
            }
            printf("flash erase: %llu bytes at %llu (%llu erase blocks) on %s\n",
                   (unsigned long long)len, (unsigned long long)off,
                   (unsigned long long)(len / erase), tagname);
            cfs_flash_close(f);
            cfs_close(c);
            return 0;
        }

        if (!strcmp(sub, "bad")) {
            if (argc < 5) { usage(argv[0]); return 1; }
            int list = 0, have_mark = 0, have_clear = 0;
            uint32_t mark = 0, clear = 0;
            for (int i = 5; i < argc; i++) {
                if (!strcmp(argv[i], "--list")) { list = 1; continue; }
                if (!strcmp(argv[i], "--mark") || !strcmp(argv[i], "--clear")) {
                    int is_mark = !strcmp(argv[i], "--mark");
                    if (i + 1 >= argc) {
                        fprintf(stderr, "flash bad: %s needs an erase-block index\n", argv[i]);
                        return 1;
                    }
                    char *end = NULL;
                    errno = 0;
                    int base = (argv[i + 1][0] == '0' &&
                                (argv[i + 1][1] == 'x' || argv[i + 1][1] == 'X'))
                               ? 16 : 10;
                    unsigned long long v = strtoull(argv[++i], &end, base);
                    if (errno || !end || *end || v > 0xFFFFFFFFULL) {
                        fprintf(stderr, "flash bad: bad block index '%s'\n", argv[i]);
                        return 1;
                    }
                    if (is_mark) { mark = (uint32_t)v; have_mark = 1; }
                    else { clear = (uint32_t)v; have_clear = 1; }
                    continue;
                }
                fprintf(stderr, "flash bad: unknown option '%s'\n", argv[i]);
                return 1;
            }
            if (have_mark && have_clear) {
                fprintf(stderr, "flash bad: --mark and --clear are mutually exclusive\n");
                return 1;
            }
            int wr = have_mark || have_clear;
            CFS *c = cfs_open(cfs_path, wr ? CFS_RDWR : CFS_RDONLY);
            if (!c) { perror(cfs_path); return 1; }
            CfsFlash *f = cfs_flash_open(c, tag, wr);
            if (!f) {
                fprintf(stderr, "flash bad: %s: %s (errno=%d)\n", tagname, strerror(errno), errno);
                cfs_close(c);
                return 1;
            }
            if (wr) {
                int rc = have_mark ? cfs_flash_bad_set(f, mark, 1)
                                   : cfs_flash_bad_set(f, clear, 0);
                if (rc != 0) {
                    int e = errno;
                    fprintf(stderr, "flash bad: cannot %s block %u: %s\n",
                            have_mark ? "mark" : "clear",
                            have_mark ? mark : clear, strerror(e));
                    cfs_flash_close(f);
                    cfs_close(c);
                    return 1;
                }
                if (cfs_flash_flush(f) != 0) {
                    int e = errno;
                    fprintf(stderr, "flash bad: flush failed: %s\n", strerror(e));
                    cfs_flash_close(f);
                    cfs_close(c);
                    return 1;
                }
            }
            uint64_t size = 0;
            uint32_t sector = 0, erase = 0, wgran = 0;
            cfs_flash_geometry(f, &size, &sector, &erase, &wgran);
            uint64_t bad = flash_bad_scan(f, size, erase, list);
            printf("flash bad: %llu of %llu erase blocks are bad on %s\n",
                   (unsigned long long)bad, (unsigned long long)(size / erase), tagname);
            if (!bad) printf("  (none recorded)\n");
            cfs_flash_close(f);
            cfs_close(c);
            return 0;
        }

        fprintf(stderr, "flash: unknown command '%s' (init|info|read|write|erase|bad)\n", sub);
        usage(argv[0]);
        return 1;
    }

    usage(argv[0]);
    return 1;
}
