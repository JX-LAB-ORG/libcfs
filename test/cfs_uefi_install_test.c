/* cfs_uefi_install_test.c — the UEFI install forms of `cfs-tool install`.
 *
 * Until this suite existed, --uefi/--esp/--esp-raw/--root/--iso-part had no
 * automated coverage at all: the only install tests drove the library entry
 * point (cfs_mkfs_ext4_install) or the --live/-p/--bare CLI forms.  This
 * suite builds a synthetic ISO9660 volume with a real El Torito EFI boot
 * image (iso_mk.c + iso_mk_add_el_torito), runs the actual CLI, and then
 * re-reads the result with parsers that do not share code with the writer:
 *
 *   - GPT and the protective MBR are decoded here from raw LBA bytes,
 *     including both header CRCs and the entry-array CRC, plus the backup
 *     header/array at the tail.
 *   - The FAT32 ESP is checked through cfs_fat.h (our reader) and its BPB
 *     is also decoded independently (FAT32 signature, geometry, backup boot
 *     sector, FSInfo signatures).
 *   - The system ext4 tree is walked by test/ext2_read.c (an independent
 *     read-only walker) and cross-checked through cfs_ext4_fs.h.
 *   - The ISO partition is compared byte for byte with the source image and
 *     its PVD volume label is parsed from the partition bytes.
 *
 * Cases:
 *   u1  --uefi                     ESP(EFI GUID, FAT32) + system ext4
 *   u2  --uefi --live              same, system carries GPT attribute bit 60
 *   u3  --uefi --esp-raw           ESP holds the EFI image verbatim
 *   u4  --uefi --esp 40M --root 16M  sizes honoured, rest unallocated
 *   u5  --uefi --esp 2M            below the FAT32 minimum: documented fallback
 *   u6  --uefi --iso-part          ESP + system + ISO partition; label readable
 *   u7  --live --uefi --iso-part   the live-boot disk; read-only system; ISO
 *                                  bytes/label
 *   u8  two --live --uefi --iso-part installs are byte-identical
 *   f1..fN flag misuse (invalid combinations, missing values, bad sizes,
 *          missing EFI entry, no room, ISO larger than the system partition)
 *
 * Environment: TMPDIR (scratch directory, see scratch.h), CFS_TOOL (path to
 * the built cfs-tool; defaults to ./cfs-tool).
 *
 * Out of scope: booting the produced disk in QEMU/OVMF (covered by hand in
 * the project's release checklist) and real-ISO installs (the synthetic
 * volume exercises the same parser paths deterministically).
 */

#define _POSIX_C_SOURCE 200809L
#include "iso_mk.h"
#include "scratch.h"
#include "ext2_read.h"
#include "../cfs.h"
#include "../cfs_part.h"        /* GPT_ATTR_READ_ONLY */
#include "../cfs_fat.h"
#include "../cfs_ext4_fs.h"
#include "../cfs_iso9660.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>

static int checks, failures;
#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } \
} while (0)

#define MiB (1024ULL * 1024ULL)
#define DISK_SZ (96ULL * MiB)       /* 96MiB: > 64MiB default ESP + 4MiB min */
#define ESP_DEF (64ULL * MiB)
#define USABLE_END (95ULL * MiB)    /* (sectors-34)*512 rounded down to MiB */

/* GPT GUIDs as they appear in the on-disk byte order. */
static const uint8_t GUID_EFI[16] =
    { 0x28,0x73,0x2A,0xC1, 0x1F,0xF8, 0xD2,0x11, 0xBA,0x4B, 0x00,0xA0,0xC9,0x3E,0xC9,0x3B };
static const uint8_t GUID_LINUX[16] =
    { 0xAF,0x3D,0xC6,0x0F, 0x83,0x84, 0x72,0x47, 0x8E,0x79, 0x3D,0x69,0xD8,0x47,0x7D,0xE4 };
#define GUID_EFI_TEXT   "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
#define GUID_LINUX_TEXT "0FC63DAF-8483-4772-8E79-3D69D8477DE4"

/* ── little-endian readers ─────────────────────────────────────── */
static uint16_t le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t le64(const uint8_t *p) {
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* ── deterministic content ─────────────────────────────────────── */
static uint8_t *mk_content(size_t len, uint32_t seed) {
    uint8_t *p = malloc(len ? len : 1);
    if (!p) { perror("malloc"); exit(2); }
    uint64_t s = 0x9E3779B97F4A7C15ull ^ seed;
    for (size_t i = 0; i < len; i++) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        p[i] = (uint8_t)(s >> 33);
    }
    return p;
}

/* ── the EFI boot image: a hand-built 1.44MB FAT12 volume ──────── */
#define EFI_SECTORS 2880
#define EFI_BPS     512
#define EFI_RSVD    1
#define EFI_NFATS   2
#define EFI_ROOTENTS 224
#define EFI_FATSZ   9
#define EFI_ROOTSECS ((EFI_ROOTENTS * 32 + EFI_BPS - 1) / EFI_BPS)
#define EFI_DATASEC (EFI_RSVD + EFI_NFATS * EFI_FATSZ + EFI_ROOTSECS)
#define EFI_CLUSTERS (EFI_SECTORS - EFI_DATASEC)

static uint8_t *efi_boot_data;          /* EFI/BOOT/BOOTX64.EFI payload */
static size_t   efi_boot_len;
static uint8_t *efi_startup_data;      /* EFI/BOOT/STARTUP.NSH payload */
static size_t   efi_startup_len;
static uint8_t *efi_image;             /* the whole FAT12 volume */
static size_t   efi_image_len;

static void fat12_set(uint8_t *fat, uint32_t n, uint16_t v) {
    uint32_t off = n + (n >> 1);
    if (n & 1) {
        fat[off] = (uint8_t)((fat[off] & 0x0F) | ((v & 0x0F) << 4));
        fat[off + 1] = (uint8_t)(v >> 4);
    } else {
        fat[off] = (uint8_t)(v & 0xFF);
        fat[off + 1] = (uint8_t)((fat[off + 1] & 0xF0) | ((v >> 8) & 0x0F));
    }
}

static void fat_dirent(uint8_t *e, const uint8_t name[11], uint8_t attr,
                       uint32_t cluster, uint32_t size) {
    memset(e, 0, 32);
    memcpy(e, name, 11);
    e[11] = attr;
    /* fixed DOS date/time: 2024-01-02 03:04:06 */
    uint16_t date = (uint16_t)(((2024 - 1980) << 9) | (1 << 5) | 2);
    uint16_t tm = (uint16_t)((3 << 11) | (4 << 5) | (6 / 2));
    put16(e + 14, tm); put16(e + 16, date); put16(e + 18, date);
    put16(e + 20, (uint16_t)(cluster >> 16));
    put16(e + 22, tm); put16(e + 24, date);
    put16(e + 26, (uint16_t)cluster);
    put32(e + 28, size);
}

/* Build a 1.44MB FAT12 image holding EFI/BOOT/BOOTX64.EFI and
 * EFI/BOOT/STARTUP.NSH.  Clusters: 2 = EFI/, 3 = BOOT/, then the loader's
 * chain, then startup.nsh.  Both FAT copies are identical. */
static uint8_t *make_efi_image(size_t *out_len) {
    size_t loader_clusters = (efi_boot_len + EFI_BPS - 1) / EFI_BPS;
    uint32_t loader_first = 4;
    uint32_t loader_last = loader_first + (uint32_t)loader_clusters - 1;
    uint32_t startup_cluster = loader_last + 1;
    if (startup_cluster >= (uint32_t)EFI_CLUSTERS + 2) return NULL;

    uint8_t *img = calloc(1, (size_t)EFI_SECTORS * EFI_BPS);
    if (!img) return NULL;

    uint8_t *bs = img;
    bs[0] = 0xEB; bs[1] = 0x3C; bs[2] = 0x90;
    memcpy(bs + 3, "CFS-UEFI", 8);
    put16(bs + 0x0B, EFI_BPS);
    bs[0x0D] = 1;                          /* sectors per cluster */
    put16(bs + 0x0E, EFI_RSVD);
    bs[0x10] = EFI_NFATS;
    put16(bs + 0x11, EFI_ROOTENTS);
    put16(bs + 0x13, EFI_SECTORS);
    bs[0x15] = 0xF0;
    put16(bs + 0x16, EFI_FATSZ);
    put16(bs + 0x18, 18);
    put16(bs + 0x1A, 2);
    put32(bs + 0x1C, 0);
    put32(bs + 0x20, 0);
    bs[0x24] = 0x00;                       /* drive */
    bs[0x25] = 0;
    bs[0x26] = 0x29;
    put32(bs + 0x27, 0x12345678u);         /* fixed volume id */
    memcpy(bs + 0x2B, "CFS-EFI    ", 11);
    memcpy(bs + 0x36, "FAT12   ", 8);
    bs[510] = 0x55; bs[511] = 0xAA;

    uint8_t *fat = img + (size_t)EFI_RSVD * EFI_BPS;
    /* FAT[0]'s low byte is the media descriptor and must match the BPB's
     * 0xF0; fsck.fat tolerates a mismatch but mtools refuses the volume
     * ("Bad media types f8/f0"). */
    fat12_set(fat, 0, 0x0FF0);
    fat12_set(fat, 1, 0x0FFF);
    fat12_set(fat, 2, 0x0FFF);             /* EFI/ */
    fat12_set(fat, 3, 0x0FFF);             /* BOOT/ */
    for (uint32_t c = loader_first; c < loader_last; c++)
        fat12_set(fat, c, (uint16_t)(c + 1));
    fat12_set(fat, loader_last, 0x0FFF);
    fat12_set(fat, startup_cluster, 0x0FFF);
    memcpy(img + (size_t)(EFI_RSVD + EFI_FATSZ) * EFI_BPS, fat,
           (size_t)EFI_FATSZ * EFI_BPS);   /* second FAT copy */

    static const uint8_t n_boot[11]    = {'B','O','O','T','X','6','4',' ','E','F','I'};
    static const uint8_t n_start[11]   = {'S','T','A','R','T','U','P',' ','N','S','H'};
    static const uint8_t n_efi[11]     = {'E','F','I',' ',' ',' ',' ',' ',' ',' ',' '};
    static const uint8_t n_dir[11]     = {'B','O','O','T',' ',' ',' ',' ',' ',' ',' '};
    static const uint8_t n_label[11]   = {'C','F','S','-','E','F','I',' ',' ',' ',' '};
    static const uint8_t n_dot[11]     = {'.',' ',' ',' ',' ',' ',' ',' ',' ',' ',' '};
    static const uint8_t n_dotdot[11]  = {'.','.',' ',' ',' ',' ',' ',' ',' ',' ',' '};

    uint8_t *root = img + (size_t)(EFI_RSVD + EFI_NFATS * EFI_FATSZ) * EFI_BPS;
    fat_dirent(root, n_label, 0x08, 0, 0);
    fat_dirent(root + 32, n_efi, 0x10, 2, 0);

    uint8_t *efi_dir = img + (size_t)EFI_DATASEC * EFI_BPS;      /* cluster 2 */
    fat_dirent(efi_dir, n_dot, 0x10, 2, 0);
    fat_dirent(efi_dir + 32, n_dotdot, 0x10, 0, 0);
    fat_dirent(efi_dir + 64, n_dir, 0x10, 3, 0);

    uint8_t *boot_dir = efi_dir + EFI_BPS;                       /* cluster 3 */
    fat_dirent(boot_dir, n_dot, 0x10, 3, 0);
    fat_dirent(boot_dir + 32, n_dotdot, 0x10, 2, 0);
    fat_dirent(boot_dir + 64, n_boot, 0x20, loader_first,
               (uint32_t)efi_boot_len);
    fat_dirent(boot_dir + 96, n_start, 0x20, startup_cluster,
               (uint32_t)efi_startup_len);

    uint8_t *data = efi_dir + (size_t)(loader_first - 2) * EFI_BPS;
    memcpy(data, efi_boot_data, efi_boot_len);
    memcpy(efi_dir + (size_t)(startup_cluster - 2) * EFI_BPS,
           efi_startup_data, efi_startup_len);

    *out_len = (size_t)EFI_SECTORS * EFI_BPS;
    return img;
}

/* ── the ISO: file tree + an El Torito EFI entry ───────────────── */
#define NISO 7
static const char *iso_leaf[NISO] = {
    "boot/kernel.bin", "etc/hello.txt", "readme.md", "empty.bin",
    "a/b/one.bin", "a/c/two.bin", "a/d/three.bin",
};
static const char *iso_expect[NISO] = {       /* 8.3 paths the reader sees */
    "/BOOT/KERNEL.BIN", "/ETC/HELLO.TXT", "/README.MD", "/EMPTY.BIN",
    "/A/B/ONE.BIN", "/A/C/TWO.BIN", "/A/D/THREE.BIN",
};
static uint8_t *iso_data[NISO];
static size_t   iso_size[NISO];

static void init_payloads(void) {
    iso_data[0] = mk_content(300000, 1);
    iso_data[1] = mk_content(4000, 2);
    iso_data[2] = mk_content(100, 3);
    iso_data[3] = mk_content(0, 4);
    iso_data[4] = mk_content(200, 5);
    iso_data[5] = mk_content(300, 6);
    iso_data[6] = mk_content(400, 7);
    static const size_t sz[NISO] = { 300000, 4000, 100, 0, 200, 300, 400 };
    memcpy(iso_size, sz, sizeof sz);

    efi_boot_data = mk_content(200000, 101);
    efi_boot_len = 200000;
    efi_startup_data = mk_content(64, 102);
    efi_startup_len = 64;
    efi_image = make_efi_image(&efi_image_len);
    if (!efi_image) { fprintf(stderr, "cannot build the EFI image\n"); exit(2); }
}

static uint8_t *build_iso(size_t *out_sz, int with_efi) {
    IsoMkEntry e[NISO];
    memset(e, 0, sizeof e);
    for (int i = 0; i < NISO; i++) {
        e[i].path = iso_leaf[i];
        e[i].data = iso_data[i];
        e[i].len = iso_size[i];
    }
    uint8_t *img = iso_mk_build(e, NISO, "CFSUEFI", out_sz);
    if (img && with_efi) {
        IsoMkBoot b = { efi_image, efi_image_len, ISO_BOOT_PLATFORM_EFI };
        img = iso_mk_add_el_torito(img, out_sz, &b, 1);
    }
    return img;
}

/* Long-lived scratch paths get their own buffer: scratch_path() returns a
 * small ring, and a test that keeps several names across calls would
 * otherwise have an earlier one overwritten under it. */
static void scratch_make(char *buf, size_t n, const char *name) {
    snprintf(buf, n, "%s/%s", scratch_dir(), name);
}

static int write_host(const char *path, const void *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); return -1; }
    size_t n = fwrite(buf, 1, len, f);
    int rc = (n == len) ? 0 : -1;
    if (fclose(f) != 0) rc = -1;
    return rc;
}

static uint8_t *read_host(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc((size_t)sz ? (size_t)sz : 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(buf); return NULL; }
    *out_len = (size_t)sz;
    return buf;
}

/* ── running the real CLI ──────────────────────────────────────── */
static char last_output[16384];

static const char *tool_path(void) {
    const char *t = getenv("CFS_TOOL");
    return (t && *t) ? t : "./cfs-tool";
}

/* Run `<tool> <args> 2>&1`; return the exit status (-1 if it did not exit). */
static int run_tool(const char *args) {
    char cmd[4096];
    snprintf(cmd, sizeof cmd, "'%s' %s 2>&1", tool_path(), args);
    FILE *p = popen(cmd, "r");
    if (!p) { perror("popen"); return -1; }
    size_t n = 0;
    int c;
    while ((c = fgetc(p)) != EOF && n + 1 < sizeof last_output)
        last_output[n++] = (char)c;
    last_output[n] = 0;
    int st = pclose(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int tool_install(const char *iso, const char *size, const char *out,
                        const char *flags) {
    char args[2048];
    snprintf(args, sizeof args, "install '%s' %s '%s' %s", iso, size, out, flags);
    return run_tool(args);
}

/* ── independent CRC32 (IEEE 802.3, reflected) ─────────────────── */
static uint32_t crc32_ieee(const uint8_t *p, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1)));
    }
    return crc ^ 0xFFFFFFFFu;
}

static void guid_text(const uint8_t g[16], char out[37]) {
    snprintf(out, 37,
             "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6],
             g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

/* ── independent GPT parser ────────────────────────────────────── */
typedef struct {
    /* Owned copy: the caller's header buffer is a local, and check_layout()
     * uses this after parse_gpt() returns. */
    uint8_t  entries[128 * 128];
    uint64_t disk_sectors;
} Gpt;

static const uint8_t *gpt_entry(const Gpt *g, int slot) {
    return g->entries + (size_t)slot * 128;
}
static int gpt_used(const Gpt *g, int slot) {
    static const uint8_t zero[16] = {0};
    return memcmp(gpt_entry(g, slot), zero, 16) != 0;
}

static int name16_eq(const uint8_t name[72], const char *want) {
    size_t n = strlen(want);
    if (n > 36) return 0;
    for (size_t i = 0; i < n; i++) {
        if (name[2 * i] != (uint8_t)want[i] || name[2 * i + 1] != 0) return 0;
    }
    return name[2 * n] == 0 && name[2 * n + 1] == 0;
}

/* Decode and verify the protective MBR, the primary GPT (header + entry
 * array CRCs) and the backup copy at the tail.  Returns 1 on success. */
static int parse_gpt(CFS *c, Gpt *g, const char *tag) {
    uint64_t disk_sz = cfs_block_size(c);
    CHECK(disk_sz % 512 == 0 && disk_sz >= 67 * 512,
          "%s: disk size %llu", tag, (unsigned long long)disk_sz);
    if (disk_sz % 512 || disk_sz < 67 * 512) return 0;
    uint8_t head[34 * 512], tail[33 * 512];
    uint64_t real_nsec = cfs_block_size(c) / 512;
    if (cfs_block_read(c, head, sizeof head, 0) != (ssize_t)sizeof head ||
        cfs_block_read(c, tail, sizeof tail,
                       (off_t)(disk_sz - sizeof tail)) != (ssize_t)sizeof tail) {
        CHECK(0, "%s: read GPT regions", tag);
        return 0;
    }

    /* Protective MBR: exactly one type-0xEE entry covering LBA1..last. */
    CHECK(head[510] == 0x55 && head[511] == 0xAA, "%s: MBR signature", tag);
    const uint8_t *pe = head + 446;
    CHECK(pe[4] == 0xEE, "%s: MBR type %02x != EE", tag, pe[4]);
    CHECK(pe[0] == 0, "%s: protective MBR boot flag set", tag);
    CHECK(le32(pe + 8) == 1, "%s: protective MBR start LBA %u",
          tag, le32(pe + 8));
    uint32_t psz = le32(pe + 12);
    uint32_t expect_psz = (uint32_t)(real_nsec - 1);
    CHECK(psz == expect_psz, "%s: protective MBR sectors %u != %u",
          tag, psz, expect_psz);
    for (int i = 1; i < 4; i++) {
        static const uint8_t zero[16] = {0};
        CHECK(memcmp(head + 446 + i * 16, zero, 16) == 0,
              "%s: MBR slot %d is not empty", tag, i + 1);
    }

    /* Primary header at LBA1. */
    const uint8_t *h = head + 512;
    CHECK(memcmp(h, "EFI PART", 8) == 0, "%s: GPT signature", tag);
    CHECK(le32(h + 8) == 0x00010000u, "%s: GPT revision %08x", tag, le32(h + 8));
    CHECK(le32(h + 12) == 92, "%s: GPT header size %u", tag, le32(h + 12));
    uint8_t hb[92];
    memcpy(hb, h, sizeof hb);
    uint32_t hcrc = le32(h + 16);
    memset(hb + 16, 0, 4);
    CHECK(crc32_ieee(hb, sizeof hb) == hcrc, "%s: primary header CRC", tag);
    CHECK(le64(h + 24) == 1, "%s: header my_lba %llu", tag,
          (unsigned long long)le64(h + 24));
    CHECK(le64(h + 32) == real_nsec - 1, "%s: backup_lba %llu", tag,
          (unsigned long long)le64(h + 32));
    CHECK(le64(h + 40) == 34, "%s: first usable %llu", tag,
          (unsigned long long)le64(h + 40));
    CHECK(le64(h + 48) == real_nsec - 34, "%s: last usable %llu", tag,
          (unsigned long long)le64(h + 48));
    CHECK(le64(h + 72) == 2, "%s: entries_lba %llu", tag,
          (unsigned long long)le64(h + 72));
    CHECK(le32(h + 80) == 128 && le32(h + 84) == 128,
          "%s: entry array %u x %u", tag, le32(h + 80), le32(h + 84));
    static const uint8_t zero16[16] = {0};
    CHECK(memcmp(h + 56, zero16, 16) != 0, "%s: disk GUID is zero", tag);
    const uint8_t *entries = head + 2 * 512;
    CHECK(crc32_ieee(entries, 128 * 128) == le32(h + 88),
          "%s: primary entry-array CRC", tag);

    /* Backup header at the last LBA and its entry array before it. */
    const uint8_t *bh = tail + 32 * 512;
    CHECK(memcmp(bh, "EFI PART", 8) == 0, "%s: backup GPT signature", tag);
    memcpy(hb, bh, sizeof hb);
    uint32_t bhcrc = le32(bh + 16);
    memset(hb + 16, 0, 4);
    CHECK(crc32_ieee(hb, sizeof hb) == bhcrc, "%s: backup header CRC", tag);
    CHECK(le64(bh + 24) == real_nsec - 1, "%s: backup my_lba %llu", tag,
          (unsigned long long)le64(bh + 24));
    CHECK(le64(bh + 32) == 1, "%s: backup alternate_lba %llu", tag,
          (unsigned long long)le64(bh + 32));
    CHECK(le64(bh + 72) == real_nsec - 33, "%s: backup entries_lba %llu", tag,
          (unsigned long long)le64(bh + 72));
    CHECK(memcmp(tail, entries, 128 * 128) == 0,
          "%s: backup entry array differs from the primary", tag);
    CHECK(crc32_ieee(tail, 128 * 128) == le32(bh + 88),
          "%s: backup entry-array CRC", tag);

    memcpy(g->entries, entries, sizeof g->entries);
    g->disk_sectors = real_nsec;
    return 1;
}

/* One expected partition. */
typedef struct {
    const uint8_t *type;
    const char    *type_text;
    uint64_t       start, size, attrs;
    const char    *name;
} PartWant;

typedef struct {
    int      n;
    PartWant p[4];
} LayoutWant;

static void check_layout(CFS *c, const LayoutWant *w, const char *tag) {
    Gpt g;
    if (!parse_gpt(c, &g, tag)) return;
    int used = 0;
    for (int i = 0; i < 128; i++) if (gpt_used(&g, i)) used++;
    CHECK(used == w->n, "%s: %d partitions, want %d", tag, used, w->n);
    for (int i = 0; i < w->n; i++) {
        const uint8_t *e = gpt_entry(&g, i);
        char gt[37];
        guid_text(e, gt);
        CHECK(gpt_used(&g, i), "%s: partition %d absent", tag, i + 1);
        CHECK(memcmp(e, w->p[i].type, 16) == 0,
              "%s: partition %d type %s != %s", tag, i + 1, gt,
              w->p[i].type_text);
        CHECK(!strcmp(gt, w->p[i].type_text),
              "%s: partition %d GUID text %s != %s", tag, i + 1, gt,
              w->p[i].type_text);
        uint64_t fl = le64(e + 32), ll = le64(e + 40);
        CHECK(fl * 512 == w->p[i].start,
              "%s: partition %d start %llu != %llu", tag, i + 1,
              (unsigned long long)(fl * 512),
              (unsigned long long)w->p[i].start);
        CHECK(ll >= fl && (ll - fl + 1) * 512 == w->p[i].size,
              "%s: partition %d size %llu != %llu", tag, i + 1,
              (unsigned long long)((ll - fl + 1) * 512),
              (unsigned long long)w->p[i].size);
        CHECK(le64(e + 48) == w->p[i].attrs,
              "%s: partition %d attrs %llx != %llx", tag, i + 1,
              (unsigned long long)le64(e + 48),
              (unsigned long long)w->p[i].attrs);
        CHECK(name16_eq(e + 56, w->p[i].name),
              "%s: partition %d name is not \"%s\"", tag, i + 1, w->p[i].name);
        static const uint8_t z[16] = {0};
        CHECK(memcmp(e + 16, z, 16) != 0,
              "%s: partition %d unique GUID is zero", tag, i + 1);
    }
    for (int i = w->n; i < 128; i++)
        CHECK(!gpt_used(&g, i), "%s: unexpected partition in slot %d",
              tag, i + 1);
}

/* ── ESP checks ────────────────────────────────────────────────── */
static uint8_t *read_block(CFS *c, uint64_t off, uint64_t len, const char *tag) {
    uint8_t *buf = malloc(len ? (size_t)len : 1);
    if (!buf) { CHECK(0, "%s: malloc(%llu)", tag, (unsigned long long)len); return NULL; }
    if (cfs_block_read(c, buf, (size_t)len, (off_t)off) != (ssize_t)len) {
        CHECK(0, "%s: block read @%llu+%llu", tag,
              (unsigned long long)off, (unsigned long long)len);
        free(buf);
        return NULL;
    }
    return buf;
}

/* Independent look at the FAT boot sector: this does not use cfs_fat. */
static void check_fat_bpb(CFS *c, uint64_t base, uint64_t size, int want32,
                          const char *tag) {
    uint8_t bs[512];
    if (cfs_block_read(c, bs, sizeof bs, (off_t)base) != (ssize_t)sizeof bs) {
        CHECK(0, "%s: read FAT boot sector", tag);
        return;
    }
    CHECK(le16(bs + 0x1FE) == 0xAA55, "%s: FAT boot signature", tag);
    CHECK(le16(bs + 0x0B) == 512, "%s: bytes/sector %u", tag, le16(bs + 0x0B));
    uint8_t spc = bs[0x0D];
    CHECK(spc && !(spc & (spc - 1)), "%s: sectors/cluster %u", tag, spc);
    CHECK(le16(bs + 0x0E) >= 1, "%s: reserved sectors", tag);
    CHECK(bs[0x10] == 2, "%s: number of FATs %u", tag, bs[0x10]);
    uint32_t total = le16(bs + 0x13) ? le16(bs + 0x13) : le32(bs + 0x20);
    CHECK((uint64_t)total * 512 <= size,
          "%s: BPB total %u sectors exceeds the partition", tag, total);
    if (want32) {
        CHECK(le16(bs + 0x11) == 0, "%s: FAT32 root entry count %u",
              tag, le16(bs + 0x11));
        CHECK(le16(bs + 0x16) == 0, "%s: FAT32 fat_sz16 %u",
              tag, le16(bs + 0x16));
        CHECK(le32(bs + 0x24) != 0, "%s: FAT32 fat_sz32 is zero", tag);
        CHECK(!memcmp(bs + 0x52, "FAT32   ", 8), "%s: FAT32 type string", tag);
        CHECK((uint64_t)total * 512 == size,
              "%s: FAT32 volume %llu B != partition %llu B", tag,
              (unsigned long long)total * 512,
              (unsigned long long)size);
        CHECK(le32(bs + 0x2C) == 2, "%s: root cluster %u",
              tag, le32(bs + 0x2C));
        /* FSInfo: lead/struct/trail signatures and a sane free count. */
        uint8_t fi[512];
        uint16_t fsinfo = le16(bs + 0x30);
        if (fsinfo && cfs_block_read(c, fi, sizeof fi,
                                     (off_t)(base + (uint64_t)fsinfo * 512))
                          == (ssize_t)sizeof fi) {
            CHECK(le32(fi) == 0x41615252u, "%s: FSInfo lead signature", tag);
            CHECK(le32(fi + 484) == 0x61417272u, "%s: FSInfo signature", tag);
            CHECK(le32(fi + 508) == 0xAA550000u, "%s: FSInfo trail", tag);
            CHECK(le32(fi + 488) != 0xFFFFFFFFu, "%s: FSInfo free count", tag);
        } else {
            CHECK(0, "%s: read FSInfo", tag);
        }
        /* The backup boot sector must be a copy of sector 0. */
        uint16_t backup = le16(bs + 0x32);
        if (backup) {
            uint8_t bb[512];
            if (cfs_block_read(c, bb, sizeof bb,
                               (off_t)(base + (uint64_t)backup * 512))
                    == (ssize_t)sizeof bb)
                CHECK(memcmp(bb, bs, sizeof bs) == 0,
                      "%s: backup boot sector differs", tag);
            else
                CHECK(0, "%s: read backup boot sector", tag);
        }
    } else {
        CHECK(le16(bs + 0x11) != 0 && le16(bs + 0x16) != 0,
              "%s: not a FAT12/16 BPB", tag);
        CHECK(!memcmp(bs + 0x36, "FAT12   ", 8),
              "%s: expected the 1.44MB FAT12 EFI image", tag);
        CHECK((uint64_t)total * 512 <= size,
              "%s: FAT12/16 volume does not fit the partition", tag);
    }
}

/* Verify the ESP contents through cfs_fat: the loader and startup.nsh must
 * be byte-identical to the El Torito image's files, and the directory shape
 * must be EFI/BOOT. */
static void check_esp_files(CFS *c, uint64_t base, uint64_t size,
                            const char *tag) {
    CfsFat *f = cfs_fat_open(c, base, size, 0);
    CHECK(f != NULL, "%s: cfs_fat_open ESP", tag);
    if (!f) return;
    CfsFatEntry e;
    CHECK(cfs_fat_stat(f, "/EFI/BOOT/BOOTX64.EFI", &e) == 0 && !e.is_dir &&
          e.size == efi_boot_len,
          "%s: stat /EFI/BOOT/BOOTX64.EFI (size %llu != %zu)", tag,
          (unsigned long long)e.size, efi_boot_len);
    CHECK(cfs_fat_stat(f, "/EFI/BOOT/STARTUP.NSH", &e) == 0 && !e.is_dir &&
          e.size == efi_startup_len,
          "%s: stat /EFI/BOOT/STARTUP.NSH", tag);
    uint8_t *back = malloc(efi_boot_len ? efi_boot_len : 1);
    size_t got = 0;
    if (!back) { CHECK(0, "%s: malloc", tag); cfs_fat_close(f); return; }
    CHECK(cfs_fat_read_file(f, "/EFI/BOOT/BOOTX64.EFI", back, efi_boot_len,
                            &got) == 0 && got == efi_boot_len &&
          memcmp(back, efi_boot_data, efi_boot_len) == 0,
          "%s: BOOTX64.EFI differs from the El Torito image", tag);
    free(back);
    back = malloc(efi_startup_len ? efi_startup_len : 1);
    got = 0;
    if (back) {
        CHECK(cfs_fat_read_file(f, "/EFI/BOOT/STARTUP.NSH", back,
                                efi_startup_len, &got) == 0 &&
              got == efi_startup_len &&
              memcmp(back, efi_startup_data, efi_startup_len) == 0,
              "%s: STARTUP.NSH differs from the El Torito image", tag);
        free(back);
    }
    CfsFatEntry ls[16];
    int n = cfs_fat_ls(f, "/EFI/BOOT", ls, 16);
    CHECK(n == 2, "%s: /EFI/BOOT has %d entries, want 2", tag, n);
    CHECK(cfs_fat_close(f) == 0, "%s: cfs_fat_close", tag);
}

/* ── ext4 checks ───────────────────────────────────────────────── */
typedef struct {
    const char *path;
    const uint8_t *data;
    size_t len;
    int found;
} ExpFile;

typedef struct { ExpFile *f; int n; } TreeCtx;

static int tree_cb(const E2Entry *e, const uint8_t *data, void *ctx) {
    TreeCtx *x = ctx;
    if (e->is_dir) return 0;
    for (int i = 0; i < x->n; i++) {
        if (strcmp(e->path, x->f[i].path)) continue;
        x->f[i].found++;
        CHECK(e->size == x->f[i].len, "%s: size %llu != %zu", e->path,
              (unsigned long long)e->size, x->f[i].len);
        if (x->f[i].len)
            CHECK(memcmp(data, x->f[i].data, x->f[i].len) == 0,
                  "%s: content mismatch", e->path);
        return 0;
    }
    CHECK(0, "unexpected ext4 entry %s", e->path);
    return 0;
}

static void check_system_ext4(CFS *c, uint64_t base, uint64_t size,
                              const char *tag) {
    uint8_t *img = read_block(c, base, size, tag);
    if (!img) return;
    ExpFile exp[NISO];
    for (int i = 0; i < NISO; i++) {
        exp[i].path = iso_expect[i];
        exp[i].data = iso_data[i];
        exp[i].len = iso_size[i];
        exp[i].found = 0;
    }
    TreeCtx x = { exp, NISO };
    int rc = ext2_walk(img, (size_t)size, tree_cb, &x);
    CHECK(rc == 0, "%s: ext2_walk rc=%d", tag, rc);
    for (int i = 0; i < NISO; i++)
        CHECK(exp[i].found == 1, "%s: %s found %d times", tag,
              iso_expect[i], exp[i].found);
    free(img);

    /* Cross-check through the library reader the project ships. */
    CfsExt4 *fs = cfs_ext4_open(c, base, size);
    CHECK(fs != NULL, "%s: cfs_ext4_open", tag);
    if (!fs) return;
    CfsExt4Stat st;
    CHECK(cfs_ext4_stat(fs, "/", &st) == 0 && st.is_dir,
          "%s: ext4 root", tag);
    CHECK(cfs_ext4_stat(fs, "/BOOT/KERNEL.BIN", &st) == 0 && st.is_reg &&
          st.size == iso_size[0], "%s: ext4 stat kernel", tag);
    uint8_t *buf = malloc(iso_size[0]);
    size_t got = 0;
    if (buf) {
        CHECK(cfs_ext4_read_file(fs, "/BOOT/KERNEL.BIN", buf, iso_size[0],
                                 &got) == (ssize_t)iso_size[0] &&
              got == iso_size[0] && memcmp(buf, iso_data[0], iso_size[0]) == 0,
              "%s: ext4 read kernel", tag);
        free(buf);
    }
    CHECK(cfs_ext4_stat(fs, "/EMPTY.BIN", &st) == 0 && st.size == 0,
          "%s: ext4 empty file", tag);
    cfs_ext4_close(fs);
}

/* ── ISO partition checks ──────────────────────────────────────── */
static void check_iso_part(CFS *c, uint64_t start, uint64_t size,
                           const uint8_t *iso, size_t isz, const char *tag) {
    uint8_t *part = read_block(c, start, size, tag);
    if (!part) return;
    CHECK(memcmp(part, iso, isz) == 0,
          "%s: ISO bytes are not at the partition start", tag);
    uint64_t nz = 0;
    for (uint64_t i = isz; i < size; i++) nz += part[i] != 0;
    CHECK(nz == 0, "%s: %llu non-zero bytes after the ISO image", tag,
          (unsigned long long)nz);

    /* PVD volume identifier, decoded here rather than through iso9660. */
    const uint8_t *pvd = part + 16 * 2048;
    CHECK(pvd[0] == 1 && !memcmp(pvd + 1, "CD001", 5) && pvd[6] == 1,
          "%s: no ISO9660 PVD at sector 16", tag);
    char vol[33];
    memcpy(vol, pvd + 40, 32);
    vol[32] = 0;
    for (int i = 31; i >= 0 && vol[i] == ' '; i--) vol[i] = 0;
    CHECK(!strcmp(vol, "CFSUEFI"),
          "%s: ISO volume label \"%s\" != \"CFSUEFI\"", tag, vol);

    /* The whole ISO must be readable through the library's reader. */
    IsoFs *fs = iso9660_open(part, isz);
    CHECK(fs != NULL, "%s: iso9660_open on the partition", tag);
    if (fs) {
        CHECK(iso9660_boot_count(fs) == 1,
              "%s: ISO partition boot count %d", tag, iso9660_boot_count(fs));
        IsoBootEntry be;
        memset(&be, 0, sizeof be);
        CHECK(iso9660_boot_entry(fs, 0, &be) == 0 &&
              be.platform == ISO_BOOT_PLATFORM_EFI && be.bootable,
              "%s: EFI boot entry (platform %u bootable %u)", tag,
              be.platform, be.bootable);
        const uint8_t *bd = NULL;
        size_t bl = 0;
        CHECK(iso9660_boot_image(fs, 0, &bd, &bl) == 0 && bl == efi_image_len &&
              memcmp(bd, efi_image, efi_image_len) == 0,
              "%s: ISO partition boot image differs", tag);
        iso9660_close(fs);
    }
    free(part);
}

/* ── per-install container verification ────────────────────────── */
static CFS *open_container(const char *path, const char *tag) {
    CFS *c = cfs_open(path, CFS_RDONLY);
    CHECK(c != NULL, "%s: open %s (%s)", tag, path, strerror(errno));
    return c;
}

static void check_common_layout(CFS *c, const LayoutWant *w,
                                const uint8_t *iso, size_t isz,
                                int esp_raw, const char *tag) {
    check_layout(c, w, tag);
    uint64_t esp_start = w->p[0].start, esp_size = w->p[0].size;
    uint64_t sys_start = w->p[1].start, sys_size = w->p[1].size;
    if (esp_raw) {
        /* The ESP holds the EFI image verbatim: byte-identical at its start,
         * zero after it, and still a readable FAT volume. */
        uint8_t *esp = read_block(c, esp_start, efi_image_len, tag);
        if (esp) {
            CHECK(memcmp(esp, efi_image, efi_image_len) == 0,
                  "%s: ESP verbatim image differs", tag);
            free(esp);
        }
        uint8_t *tail = read_block(c, esp_start + efi_image_len,
                                   4096, tag);
        if (tail) {
            uint64_t nz = 0;
            for (int i = 0; i < 4096; i++) nz += tail[i] != 0;
            CHECK(nz == 0, "%s: %llu bytes after the verbatim image", tag,
                  (unsigned long long)nz);
            free(tail);
        }
        check_fat_bpb(c, esp_start, esp_size, 0, tag);
    } else {
        check_fat_bpb(c, esp_start, esp_size, 1, tag);
    }
    check_esp_files(c, esp_start, esp_size, tag);
    check_system_ext4(c, sys_start, sys_size, tag);
    if (w->n >= 3) {
        check_iso_part(c, w->p[2].start, w->p[2].size, iso, isz, tag);
    }
}

/* Two installs of one ISO must be byte-identical containers. */
static void check_deterministic(const char *iso, size_t isz, const char *tag) {
    const char *a = scratch_path("uefi_det_a.cfs");
    const char *b = scratch_path("uefi_det_b.cfs");
    unlink(a); unlink(b);
    CHECK(tool_install(iso, "96M", a, "--live --uefi --iso-part") == 0,
          "%s: first install (output: %s)", tag, last_output);
    CHECK(tool_install(iso, "96M", b, "--live --uefi --iso-part") == 0,
          "%s: second install (output: %s)", tag, last_output);
    size_t la = 0, lb = 0;
    uint8_t *ia = read_host(a, &la);
    uint8_t *ib = read_host(b, &lb);
    CHECK(ia && ib, "%s: read the two containers", tag);
    if (ia && ib) {
        CHECK(la == lb, "%s: container sizes differ (%zu != %zu)", tag, la, lb);
        if (la == lb) {
            size_t diff = 0, first = 0;
            for (size_t i = 0; i < la; i++)
                if (ia[i] != ib[i]) { if (!diff) first = i; diff++; }
            CHECK(diff == 0, "%s: %zu bytes differ (first at offset %zu)",
                  tag, diff, first);
            if (diff) {
                size_t lo = first > 64 ? first - 64 : 0;
                printf("  first difference around offset %zu:\n", first);
                for (size_t i = lo; i < first + 64 && i < la; i++)
                    printf("%s%02x", (i == first) ? " [" : " ", ia[i]);
                printf(" ]\n  vs\n");
                for (size_t i = lo; i < first + 64 && i < la; i++)
                    printf("%s%02x", (i == first) ? " [" : " ", ib[i]);
                printf(" ]\n");
            }
        }
    }
    free(ia); free(ib);
    unlink(a); unlink(b);
}

/* ── case drivers ──────────────────────────────────────────────── */
int main(void) {
    init_payloads();
    CHECK(efi_image != NULL, "build the EFI FAT12 image");

    size_t isz = 0;
    uint8_t *iso = build_iso(&isz, 1);
    CHECK(iso != NULL, "build the ISO with an El Torito EFI entry");
    if (!iso) return 1;
    char isopath[600];
    scratch_make(isopath, sizeof isopath, "uefi_src.iso");
    CHECK(write_host(isopath, iso, isz) == 0, "write the synthetic ISO");
    printf("ISO: %zu bytes, El Torito EFI image %zu bytes\n", isz, efi_image_len);
    CHECK(isz > MiB && isz <= 2 * MiB, "ISO size %zu is not in (1MiB, 2MiB]", isz);
    const uint64_t isop = (isz + MiB - 1) & ~(MiB - 1);

    /* The EFI fixture must itself be readable before it is fed to the
     * installer; otherwise a broken fixture would silently select the
     * verbatim fallback and the FAT32 path would never be tested. */
    {
        char p[600];
        scratch_make(p, sizeof p, "uefi_probe.cfs");
        unlink(p);
        CFS *c = cfs_create(p);
        CHECK(c != NULL, "EFI fixture: create probe container");
        if (c) {
            CHECK(cfs_block_resize(c, efi_image_len) == 0,
                  "EFI fixture: size the probe device");
            CHECK(cfs_block_write(c, efi_image, efi_image_len, 0) == 0,
                  "EFI fixture: stage the image");
            CfsFat *f = cfs_fat_open(c, 0, efi_image_len, 0);
            CHECK(f != NULL, "EFI fixture: cfs_fat_open (FAT12)");
            if (f) {
                uint8_t back[64];
                size_t got = 0;
                CHECK(cfs_fat_read_file(f, "/EFI/BOOT/STARTUP.NSH", back,
                                        sizeof back, &got) == 0 &&
                      got == efi_startup_len &&
                      memcmp(back, efi_startup_data, got) == 0,
                      "EFI fixture: read STARTUP.NSH");
                cfs_fat_close(f);
            }
            cfs_close(c);
        }
        unlink(p);
    }

    /* u1: --uefi, default 64MiB FAT32 ESP + 30MiB system partition. */
    {
        char out[600];
        scratch_make(out, sizeof out, "uefi_u1.cfs");
        unlink(out);
        int rc = tool_install(isopath, "96M", out, "--uefi");
        CHECK(rc == 0, "u1: install rc=%d (output: %s)", rc, last_output);
        CHECK(strstr(last_output, "FAT32, populated from the ISO's EFI image"),
              "u1: expected the FAT32 ESP message, got: %s", last_output);
        CFS *c = open_container(out, "u1");
        if (c) {
            LayoutWant w = { 2, {
                { GUID_EFI, GUID_EFI_TEXT, 1 * MiB, ESP_DEF, 0, "cfs-part1" },
                { GUID_LINUX, GUID_LINUX_TEXT, 65 * MiB, 30 * MiB, 0, "cfs-part2" },
            }};
            check_common_layout(c, &w, iso, isz, 0, "u1");
            cfs_close(c);
        }
        unlink(out);
    }

    /* u2: --uefi --live: the system partition must carry GPT attribute
     * bit 60 (read-only); with --uefi alone (u1) it must not. */
    {
        char out[600];
        scratch_make(out, sizeof out, "uefi_u2.cfs");
        unlink(out);
        int rc = tool_install(isopath, "96M", out, "--uefi --live");
        CHECK(rc == 0, "u2: install rc=%d (output: %s)", rc, last_output);
        CHECK(strstr(last_output, "read-only (GPT attribute bit 60)"),
              "u2: expected the read-only message, got: %s", last_output);
        CFS *c = open_container(out, "u2");
        if (c) {
            LayoutWant w = { 2, {
                { GUID_EFI, GUID_EFI_TEXT, 1 * MiB, ESP_DEF, 0, "cfs-part1" },
                { GUID_LINUX, GUID_LINUX_TEXT, 65 * MiB, 30 * MiB,
                  GPT_ATTR_READ_ONLY, "cfs-part2" },
            }};
            check_common_layout(c, &w, iso, isz, 0, "u2");
            cfs_close(c);
        }
        unlink(out);
    }

    /* u3: --uefi --esp-raw: the EFI image is written verbatim into the
     * 64MiB ESP partition, and is still a readable FAT volume. */
    {
        char out[600];
        scratch_make(out, sizeof out, "uefi_u3.cfs");
        unlink(out);
        int rc = tool_install(isopath, "96M", out, "--uefi --esp-raw");
        CHECK(rc == 0, "u3: install rc=%d (output: %s)", rc, last_output);
        CHECK(strstr(last_output, "verbatim"),
              "u3: expected the verbatim message, got: %s", last_output);
        CFS *c = open_container(out, "u3");
        if (c) {
            LayoutWant w = { 2, {
                { GUID_EFI, GUID_EFI_TEXT, 1 * MiB, ESP_DEF, 0, "cfs-part1" },
                { GUID_LINUX, GUID_LINUX_TEXT, 65 * MiB, 30 * MiB, 0, "cfs-part2" },
            }};
            check_common_layout(c, &w, iso, isz, 1, "u3");
            cfs_close(c);
        }
        unlink(out);
    }

    /* u4: --esp 40M --root 16M: both sizes are honoured (rounded up to a
     * MiB) and the space between the system partition and the GPT tail is
     * left unallocated. */
    {
        char out[600];
        scratch_make(out, sizeof out, "uefi_u4.cfs");
        unlink(out);
        int rc = tool_install(isopath, "96M", out, "--uefi --esp 40M --root 16M");
        CHECK(rc == 0, "u4: install rc=%d (output: %s)", rc, last_output);
        CHECK(strstr(last_output, "ESP 40 MB"), "u4: expected a 40MB ESP: %s",
              last_output);
        CFS *c = open_container(out, "u4");
        if (c) {
            LayoutWant w = { 2, {
                { GUID_EFI, GUID_EFI_TEXT, 1 * MiB, 40 * MiB, 0, "cfs-part1" },
                { GUID_LINUX, GUID_LINUX_TEXT, 41 * MiB, 16 * MiB, 0, "cfs-part2" },
            }};
            check_common_layout(c, &w, iso, isz, 0, "u4");
            cfs_close(c);
        }
        unlink(out);
    }

    /* u5: --esp 2M is below the FAT32 minimum (33MiB), so the documented
     * fallback writes the EFI image verbatim and the system partition takes
     * the rest. */
    {
        char out[600];
        scratch_make(out, sizeof out, "uefi_u5.cfs");
        unlink(out);
        int rc = tool_install(isopath, "96M", out, "--uefi --esp 2M");
        CHECK(rc == 0, "u5: install rc=%d (output: %s)", rc, last_output);
        CHECK(strstr(last_output, "verbatim"),
              "u5: expected the small-ESP fallback: %s", last_output);
        CFS *c = open_container(out, "u5");
        if (c) {
            LayoutWant w = { 2, {
                { GUID_EFI, GUID_EFI_TEXT, 1 * MiB, 2 * MiB, 0, "cfs-part1" },
                { GUID_LINUX, GUID_LINUX_TEXT, 3 * MiB, 92 * MiB, 0, "cfs-part2" },
            }};
            check_common_layout(c, &w, iso, isz, 1, "u5");
            cfs_close(c);
        }
        unlink(out);
    }

    /* u6: --uefi --iso-part: ESP(1) -> system(2) -> ISO(3), with the ISO
     * image byte-identical at partition 3 and its volume label readable. */
    {
        char out[600];
        scratch_make(out, sizeof out, "uefi_u6.cfs");
        unlink(out);
        int rc = tool_install(isopath, "96M", out, "--uefi --iso-part");
        CHECK(rc == 0, "u6: install rc=%d (output: %s)", rc, last_output);
        CHECK(strstr(last_output, "ISO image in partition at 93 MB"),
              "u6: expected the ISO partition message: %s", last_output);
        CHECK(isop == 2 * MiB, "u6: test assumed a 2MiB ISO partition, got %llu",
              (unsigned long long)isop);
        CFS *c = open_container(out, "u6");
        if (c) {
            LayoutWant w = { 3, {
                { GUID_EFI, GUID_EFI_TEXT, 1 * MiB, ESP_DEF, 0, "cfs-part1" },
                { GUID_LINUX, GUID_LINUX_TEXT, 65 * MiB, USABLE_END - 65 * MiB - isop,
                  0, "cfs-part2" },
                { GUID_LINUX, GUID_LINUX_TEXT, USABLE_END - isop, isop, 0,
                  "cfs-part3" },
            }};
            check_common_layout(c, &w, iso, isz, 0, "u6");
            cfs_close(c);
        }
        unlink(out);
    }

    /* u7: --live --uefi --iso-part, the live-boot disk.  ESP(1, writable),
     * system(2, GPT read-only bit 60), ISO(3).  This is the combination the
     * live medium ships with, and the one that must be reproducible. */
    {
        char out[600];
        scratch_make(out, sizeof out, "uefi_u7.cfs");
        unlink(out);
        int rc = tool_install(isopath, "96M", out,
                              "--live --uefi --iso-part");
        CHECK(rc == 0, "u7: install rc=%d (output: %s)", rc, last_output);
        CHECK(strstr(last_output, "read-only (GPT attribute bit 60)"),
              "u7: system partition must be marked read-only: %s", last_output);
        CFS *c = open_container(out, "u7");
        if (c) {
            LayoutWant w = { 3, {
                { GUID_EFI, GUID_EFI_TEXT, 1 * MiB, ESP_DEF, 0, "cfs-part1" },
                { GUID_LINUX, GUID_LINUX_TEXT, 65 * MiB, USABLE_END - 65 * MiB - isop,
                  GPT_ATTR_READ_ONLY, "cfs-part2" },
                { GUID_LINUX, GUID_LINUX_TEXT, USABLE_END - isop, isop, 0,
                  "cfs-part3" },
            }};
            check_common_layout(c, &w, iso, isz, 0, "u7");
            cfs_close(c);
        }
        unlink(out);
    }

    /* u8: two --live --uefi --iso-part installs are byte-identical. */
    check_deterministic(isopath, isz, "u8");

    /* ── f: flag misuse.  Each must exit non-zero and say why. ───── */
    {
        char out[600], tiny[600];
        scratch_make(out, sizeof out, "uefi_bad.cfs");
        scratch_make(tiny, sizeof tiny, "uefi_tiny.bin");
        uint8_t junk[100] = {0};
        CHECK(write_host(tiny, junk, sizeof junk) == 0, "f: write tiny ISO");

        struct { const char *flags; const char *want; } bad[] = {
            { "", "refusing to format the bare device" },
            { "--esp 64M", "--esp only makes sense with --uefi" },
            { "--esp-raw", "--esp-raw only makes sense with --uefi" },
            { "--iso-part", "--iso-part only makes sense with --uefi" },
            { "--root 8M", "--root applies to --live and --uefi only" },
            { "--uefi -p 1", "--uefi builds its own layout" },
            { "--uefi --bare", "--uefi builds its own layout" },
            { "-p 1 -g --mbr", "-g and --mbr contradict each other" },
            { "--bare --persistent 8M", "--persistent only makes sense with --live" },
            { "--uefi --persistent 8M", "--persistent only makes sense with --live" },
            { "-g --bare", "-g applies to -p" },
            { "--uefi --esp", "--esp needs a size" },
            { "--uefi --root", "--root needs a size" },
            { "--uefi --esp 12Q", "bad --esp size" },
            { "--uefi --root 12Q", "bad --root size" },
            { "--uefi --root 0", "bad --root size" },
            { "--uefi --root 1M", "does not fit" },
            { "--uefi --esp 90M --iso-part", "no room for the ISO partition" },
            { "--uefi", "no room for a 64 MB ESP" },   /* 8M disk below */
        };
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            unlink(out);
            int rc = (i + 1 == sizeof bad / sizeof bad[0])
                     ? tool_install(isopath, "8M", out, bad[i].flags)
                     : tool_install(isopath, "96M", out, bad[i].flags);
            CHECK(rc != 0, "f%d: \"%s\" accepted (rc=0)", (int)i + 1, bad[i].flags);
            CHECK(strstr(last_output, bad[i].want) != NULL,
                  "f%d: \"%s\" did not report \"%s\"; got: %s", (int)i + 1,
                  bad[i].flags, bad[i].want, last_output);
            CHECK(access(out, F_OK) != 0,
                  "f%d: \"%s\" left an output container behind", (int)i + 1,
                  bad[i].flags);
        }

        /* Missing input file. */
        unlink(out);
        char nosuch[600];
        scratch_make(nosuch, sizeof nosuch, "uefi_no_such.iso");
        int rc = tool_install(nosuch, "96M", out, "--uefi");
        CHECK(rc != 0, "f: missing ISO accepted");
        unlink(out);

        /* A file too small to be an ISO. */
        rc = tool_install(tiny, "96M", out, "--uefi");
        CHECK(rc != 0, "f: tiny file accepted as an ISO");
        CHECK(strstr(last_output, "too small to be an ISO") != NULL,
              "f: tiny ISO diagnostic: %s", last_output);
        unlink(out);

        /* A valid ISO with no El Torito EFI entry. */
        size_t plain_sz = 0;
        uint8_t *plain = build_iso(&plain_sz, 0);
        char plainpath[600];
        scratch_make(plainpath, sizeof plainpath, "uefi_plain.iso");
        CHECK(plain && write_host(plainpath, plain, plain_sz) == 0,
              "f: write the no-EFI ISO");
        if (plain) {
            rc = tool_install(plainpath, "96M", out, "--uefi");
            CHECK(rc != 0, "f: ISO without an EFI boot image accepted");
            CHECK(strstr(last_output, "carries no El Torito EFI boot image"),
                  "f: no-EFI diagnostic: %s", last_output);
            unlink(out);
        }
        free(plain);

        /* An output that cannot be created is reported, not ignored. */
        rc = tool_install(isopath, "96M", "/proc/uefi_no_such_dir/out.cfs",
                          "--uefi");
        CHECK(rc != 0, "f: unwritable output accepted");
        unlink(out);
        unlink(tiny);
        unlink(plainpath);
    }

    unlink(isopath);
    free(iso);
    free(efi_image);
    free(efi_boot_data);
    free(efi_startup_data);
    for (int i = 0; i < NISO; i++) free(iso_data[i]);
    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
