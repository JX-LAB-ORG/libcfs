/* cfs_el_torito_test.c — El Torito boot catalog parsing.
 *
 * Synthetic images (all built here, a few sectors each) cover:
 *   t1  one x86 BIOS entry; no-boot-record image
 *   t2  separate sections: EFI (0x91, more follows) and Mac (0x90, last)
 *   t3  invalid validation entry: bad 0x55AA signature, bad header id,
 *       bad checksum, catalog LBA 0
 *   t4  bounds: catalog LBA outside the image, entry image outside the
 *       image, declared length past the end, catalog/validation truncated
 *   t5  section header with a bogus count, a zero-count section, and an
 *       unknown header byte — parsing must stop/continue without hanging
 *   t6  randomized catalogs behind a valid validation entry: never crash
 *   t7  the real Alpine ISO (argv[1], $ALPINE_ISO or /data/home/alpine.iso)
 *       when present; prints what the catalog says and checks the known
 *       values for alpine-standard-3.20.3 x86_64.
 */

#define _POSIX_C_SOURCE 200809L
#include "../cfs_iso9660.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define SECT      2048u
#define PVD_SEC   16u
#define BOOT_SEC  17u
#define TERM_SEC  18u
#define ROOT_SEC  19u

/* Catalog locations used by the tests. */
#define CAT_LBA   20u
#define IMG0_LBA  21u

static int checks, failures;

#define CHECK(cond, ...) do { \
    checks++; \
    if (!(cond)) { failures++; printf("FAIL: " __VA_ARGS__); printf("\n"); } \
} while (0)

/* ── little helpers ─────────────────────────────────────────── */
static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put_both16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void put_both32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;         p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);  p[7] = (uint8_t)v;
}

/* Write a 34-byte ISO9660 directory record. */
static void put_dir_rec(uint8_t *r, uint32_t ext, uint32_t size,
                        uint8_t namelen, uint8_t name) {
    memset(r, 0, 34);
    r[0] = 34; r[1] = 0;
    put_both32(r + 2, ext);
    put_both32(r + 10, size);
    r[25] = 0x02;                       /* directory */
    put_both16(r + 28, 1);              /* volume sequence number */
    r[32] = namelen;
    r[33] = name;
}

/* Small but valid ISO9660 volume: PVD (16), optional boot record (17),
 * terminator (18), root directory (19).  Everything else stays zero, so
 * callers place the catalog/image extents themselves. */
static uint8_t *mk_iso(size_t nsect, int with_boot_record) {
    uint8_t *img = calloc(nsect, SECT);
    if (!img) { perror("calloc"); exit(2); }

    uint8_t *pvd = img + PVD_SEC * SECT;
    pvd[0] = 1;
    memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 1;
    put_both16(pvd + 120, 1);           /* volume set size */
    put_both16(pvd + 124, 1);           /* volume sequence number */
    put_both16(pvd + 128, SECT);        /* logical block size */
    put_both32(pvd + 80, (uint32_t)nsect);
    put_dir_rec(pvd + 156, ROOT_SEC, SECT, 1, 0);

    if (with_boot_record) {
        uint8_t *b = img + BOOT_SEC * SECT;
        b[0] = 0;
        memcpy(b + 1, "CD001", 5);
        b[6] = 1;
        memcpy(b + 7, "EL TORITO SPECIFICATION", 23);
        /* catalog LBA intentionally left 0; each test sets it */
    }

    uint8_t *t = img + TERM_SEC * SECT;
    t[0] = 255;
    memcpy(t + 1, "CD001", 5);
    t[6] = 1;

    uint8_t *d = img + ROOT_SEC * SECT;
    put_dir_rec(d, ROOT_SEC, SECT, 1, 0);        /* "." */
    put_dir_rec(d + 34, ROOT_SEC, SECT, 1, 1);   /* ".." */
    return img;
}

static void set_catalog_lba(uint8_t *img, uint32_t lba) {
    put_le32(img + BOOT_SEC * SECT + 0x47, lba);
}

/* Validation entry with platform and a correct checksum. */
static void cat_validation(uint8_t *v, uint8_t platform) {
    memset(v, 0, 32);
    v[0] = 1;
    v[1] = platform;
    memcpy(v + 4, "CFS TEST CATALOG", 16);
    v[30] = 0x55;
    v[31] = 0xAA;
    uint32_t sum = 0;
    for (int i = 0; i < 32; i += 2)
        sum += (uint32_t)v[i] | ((uint32_t)v[i + 1] << 8);
    put_le16(v + 28, (uint16_t)(0u - (sum & 0xFFFFu)));
}

static void cat_entry(uint8_t *e, uint8_t ind, uint8_t media, uint16_t seg,
                      uint16_t sectors, uint32_t rba) {
    memset(e, 0, 32);
    e[0] = ind;
    e[1] = media;
    put_le16(e + 2, seg);
    put_le16(e + 6, sectors);
    put_le32(e + 8, rba);
}

static void cat_section(uint8_t *h, uint8_t ind, uint8_t platform,
                        uint16_t count) {
    memset(h, 0, 32);
    h[0] = ind;
    h[1] = platform;
    put_le16(h + 2, count);
}

/* Open helper: reports a failed open as a test failure instead of
 * dereferencing NULL. */
static IsoFs *open_iso(const uint8_t *img, size_t sz, const char *what) {
    IsoFs *fs = iso9660_open(img, sz);
    CHECK(fs != NULL, "%s: iso9660_open", what);
    return fs;
}

/* ── t1: one BIOS entry + a non-El-Torito image ─────────────── */
static void t1_one_bios(void) {
    size_t nsect = 25;                  /* catalog 20, image 21..24 */
    uint8_t *img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);

    uint8_t *cat = img + CAT_LBA * SECT;
    cat_validation(cat, ISO_BOOT_PLATFORM_X86);
    cat_entry(cat + 32, 0x88, ISO_BOOT_MEDIA_NOEMUL, 0x7C0, 4, IMG0_LBA);

    IsoFs *fs = open_iso(img, nsect * SECT, "one-bios");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == 1, "one-bios: count %d",
              iso9660_boot_count(fs));
        IsoBootEntry e;
        CHECK(iso9660_boot_entry(fs, 0, &e) == 0, "one-bios: entry 0");
        CHECK(e.platform == ISO_BOOT_PLATFORM_X86, "one-bios: platform %u",
              e.platform);
        CHECK(e.bootable == 1, "one-bios: boot indicator");
        CHECK(e.media_type == ISO_BOOT_MEDIA_NOEMUL, "one-bios: media");
        CHECK(e.load_segment == 0x7C0, "one-bios: load segment 0x%x",
              e.load_segment);
        CHECK(e.sector_count == 4, "one-bios: sector count %u",
              e.sector_count);
        CHECK(e.image_lba == IMG0_LBA, "one-bios: lba %u", e.image_lba);
        CHECK(e.image_offset == (uint64_t)IMG0_LBA * SECT,
              "one-bios: offset 0x%llx", (unsigned long long)e.image_offset);
        CHECK(e.image_size == 4 * 512, "one-bios: size %llu",
              (unsigned long long)e.image_size);
        CHECK(e.section == 0, "one-bios: section %d", e.section);
        CHECK(iso9660_boot_entry(fs, 1, &e) == -1, "one-bios: entry 1");
        CHECK(iso9660_boot_entry(fs, -1, &e) == -1, "one-bios: entry -1");

        uint32_t clba = 0;
        CHECK(iso9660_boot_catalog_lba(fs, &clba) == 0 && clba == CAT_LBA,
              "one-bios: catalog lba %u", clba);

        const uint8_t *data = NULL;
        size_t len = 0;
        CHECK(iso9660_boot_image(fs, 0, &data, &len) == 0,
              "one-bios: image");
        CHECK(data == img + IMG0_LBA * SECT, "one-bios: image pointer");
        CHECK(len == 4 * 512, "one-bios: image len %zu", len);
        CHECK(iso9660_boot_image(fs, 1, &data, &len) == -1,
              "one-bios: image 1");
        CHECK(strcmp(iso9660_boot_platform_name(e.platform), "x86 BIOS") == 0,
              "one-bios: platform name");
        iso9660_close(fs);
    }
    free(img);

    /* No boot record at all: 0 entries, not an error. */
    img = mk_iso(20, 0);
    fs = open_iso(img, 20 * SECT, "no-boot");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == 0, "no-boot: count %d",
              iso9660_boot_count(fs));
        uint32_t clba = 123;
        CHECK(iso9660_boot_catalog_lba(fs, &clba) == -1, "no-boot: lba");
        CHECK(clba == 123, "no-boot: lba untouched");
        iso9660_close(fs);
    }
    free(img);
}

/* ── t2: BIOS default + EFI section + Mac section ───────────── */
static void t2_sections(void) {
    size_t nsect = 24;                  /* images at 21, 22, 23 */
    uint8_t *img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);

    uint8_t *cat = img + CAT_LBA * SECT;
    cat_validation(cat, ISO_BOOT_PLATFORM_X86);
    cat_entry(cat + 32, 0x88, ISO_BOOT_MEDIA_NOEMUL, 0, 1, 21);
    /* offset 64: another section follows (0x91), EFI, one entry */
    cat_section(cat + 64, 0x91, ISO_BOOT_PLATFORM_EFI, 1);
    cat_entry(cat + 96, 0x88, ISO_BOOT_MEDIA_NOEMUL, 0, 2, 22);
    /* offset 128: last section (0x90), Mac, one entry */
    cat_section(cat + 128, 0x90, ISO_BOOT_PLATFORM_MAC, 1);
    cat_entry(cat + 160, 0x88, ISO_BOOT_MEDIA_NOEMUL, 0, 1, 23);

    IsoFs *fs = open_iso(img, nsect * SECT, "sections");
    if (fs) {
        int n = iso9660_boot_count(fs);
        CHECK(n == 3, "sections: count %d", n);
        IsoBootEntry e;
        if (n == 3) {
            CHECK(iso9660_boot_entry(fs, 0, &e) == 0, "sections: 0");
            CHECK(e.platform == ISO_BOOT_PLATFORM_X86 && e.section == 0 &&
                  e.image_lba == 21 && e.image_size == 512,
                  "sections: entry 0 platform=%u sec=%d lba=%u size=%llu",
                  e.platform, e.section, e.image_lba,
                  (unsigned long long)e.image_size);

            CHECK(iso9660_boot_entry(fs, 1, &e) == 0, "sections: 1");
            CHECK(e.platform == ISO_BOOT_PLATFORM_EFI && e.section == 1 &&
                  e.image_lba == 22 && e.image_size == 1024,
                  "sections: entry 1 platform=%u sec=%d lba=%u size=%llu",
                  e.platform, e.section, e.image_lba,
                  (unsigned long long)e.image_size);
            CHECK(strcmp(iso9660_boot_platform_name(e.platform), "EFI") == 0,
                  "sections: EFI name");

            CHECK(iso9660_boot_entry(fs, 2, &e) == 0, "sections: 2");
            CHECK(e.platform == ISO_BOOT_PLATFORM_MAC && e.section == 2 &&
                  e.image_lba == 23 && e.image_size == 512,
                  "sections: entry 2 platform=%u sec=%d lba=%u size=%llu",
                  e.platform, e.section, e.image_lba,
                  (unsigned long long)e.image_size);
            CHECK(strcmp(iso9660_boot_platform_name(e.platform), "Mac") == 0,
                  "sections: Mac name");

            const uint8_t *data = NULL;
            size_t len = 0;
            CHECK(iso9660_boot_image(fs, 1, &data, &len) == 0 &&
                  data == img + 22 * SECT && len == 1024,
                  "sections: EFI image range");
        }
        iso9660_close(fs);
    }
    free(img);
}

/* ── t3: invalid validation entries ─────────────────────────── */
static void t3_bad_validation(void) {
    size_t nsect = 25;

    /* 3a: 0x55AA signature broken. */
    uint8_t *img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    uint8_t *cat = img + CAT_LBA * SECT;
    cat_validation(cat, ISO_BOOT_PLATFORM_X86);
    cat_entry(cat + 32, 0x88, 0, 0, 1, IMG0_LBA);
    cat[31] = 0xAB;
    IsoFs *fs = open_iso(img, nsect * SECT, "bad-sig");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == -1, "bad-sig: count %d",
              iso9660_boot_count(fs));
        IsoBootEntry e;
        CHECK(iso9660_boot_entry(fs, 0, &e) == -1, "bad-sig: entry");
        const uint8_t *d = NULL; size_t l = 0;
        CHECK(iso9660_boot_image(fs, 0, &d, &l) == -1, "bad-sig: image");
        uint32_t clba = 0;
        CHECK(iso9660_boot_catalog_lba(fs, &clba) == 0 && clba == CAT_LBA,
              "bad-sig: catalog lba still reported");
        iso9660_close(fs);
    }
    free(img);

    /* 3b: header id != 1. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    cat[0] = 2;
    fs = open_iso(img, nsect * SECT, "bad-header");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == -1, "bad-header: count %d",
              iso9660_boot_count(fs));
        iso9660_close(fs);
    }
    free(img);

    /* 3c: checksum wrong (flip a word in the ID string after computing). */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    cat[5] ^= 0xFF;
    fs = open_iso(img, nsect * SECT, "bad-sum");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == -1, "bad-sum: count %d",
              iso9660_boot_count(fs));
        iso9660_close(fs);
    }
    free(img);

    /* 3d: catalog LBA 0 (a boot record whose pointer was never written). */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, 0);
    fs = open_iso(img, nsect * SECT, "lba-0");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == -1, "lba-0: count %d",
              iso9660_boot_count(fs));
        uint32_t clba = 123;
        CHECK(iso9660_boot_catalog_lba(fs, &clba) == 0 && clba == 0,
              "lba-0: catalog lba %u", clba);
        iso9660_close(fs);
    }
    free(img);
}

/* ── t4: bounds ─────────────────────────────────────────────── */
static void t4_bounds(void) {
    size_t nsect = 25;
    uint8_t *img;
    IsoFs *fs;
    IsoBootEntry e;
    uint32_t clba;

    /* 4a: catalog LBA outside the image. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, (uint32_t)nsect + 100);
    fs = open_iso(img, nsect * SECT, "cat-outside");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == -1, "cat-outside: count %d",
              iso9660_boot_count(fs));
        CHECK(iso9660_boot_catalog_lba(fs, &clba) == 0 &&
              clba == (uint32_t)nsect + 100,
              "cat-outside: lba %u", clba);
        iso9660_close(fs);
    }
    free(img);

    /* 4b: entry image LBA outside the image. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    uint8_t *cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    cat_entry(cat + 32, 0x88, 0, 0, 1, (uint32_t)nsect + 5);
    fs = open_iso(img, nsect * SECT, "img-outside");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == 0, "img-outside: count %d",
              iso9660_boot_count(fs));
        CHECK(iso9660_boot_entry(fs, 0, &e) == -1, "img-outside: entry");
        iso9660_close(fs);
    }
    free(img);

    /* 4c: image starts inside but its declared length runs past the end. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    cat_entry(cat + 32, 0x88, 0, 0, 100, (uint32_t)nsect - 1);
    fs = open_iso(img, nsect * SECT, "img-too-long");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == 0, "img-too-long: count %d",
              iso9660_boot_count(fs));
        iso9660_close(fs);
    }
    free(img);

    /* 4d: image ends mid-validation-entry. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    fs = open_iso(img, CAT_LBA * SECT + 16, "trunc-validation");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == -1, "trunc-validation: count %d",
              iso9660_boot_count(fs));
        iso9660_close(fs);
    }
    free(img);

    /* 4e: validation complete but the mandatory initial entry is missing. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    fs = open_iso(img, CAT_LBA * SECT + 32, "trunc-initial");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == -1, "trunc-initial: count %d",
              iso9660_boot_count(fs));
        iso9660_close(fs);
    }
    free(img);

    /* 4f: a catalog with a valid validation entry but no usable entry is
     * the "zero entries, no error" case: see 4b above. */
}

/* ── t5: bogus / zero / unknown section headers ─────────────── */
static void t5_sections(void) {
    size_t nsect = 25;
    uint8_t *img;
    IsoFs *fs;
    IsoBootEntry e;

    /* 5a: count larger than the catalog sector can hold. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    uint8_t *cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    cat_entry(cat + 32, 0x88, 0, 0, 1, IMG0_LBA);
    cat_section(cat + 64, 0x90, ISO_BOOT_PLATFORM_EFI, 0xFFFF);
    fs = open_iso(img, nsect * SECT, "bogus-count");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == 1, "bogus-count: count %d",
              iso9660_boot_count(fs));
        CHECK(iso9660_boot_entry(fs, 0, &e) == 0, "bogus-count: initial kept");
        iso9660_close(fs);
    }
    free(img);

    /* 5b: zero-count section (0x91) followed by a normal final section. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    cat_entry(cat + 32, 0x88, 0, 0, 1, IMG0_LBA);
    cat_section(cat + 64, 0x91, ISO_BOOT_PLATFORM_EFI, 0);
    cat_section(cat + 96, 0x90, ISO_BOOT_PLATFORM_MAC, 1);
    cat_entry(cat + 128, 0x88, 0, 0, 1, IMG0_LBA);
    fs = open_iso(img, nsect * SECT, "zero-count");
    if (fs) {
        int n = iso9660_boot_count(fs);
        CHECK(n == 2, "zero-count: count %d", n);
        if (n == 2) {
            CHECK(iso9660_boot_entry(fs, 1, &e) == 0 &&
                  e.platform == ISO_BOOT_PLATFORM_MAC && e.section == 2,
                  "zero-count: entry 1 platform=%u section=%d",
                  e.platform, e.section);
        }
        iso9660_close(fs);
    }
    free(img);

    /* 5c: unknown header byte: stop, keep the initial entry. */
    img = mk_iso(nsect, 1);
    set_catalog_lba(img, CAT_LBA);
    cat = img + CAT_LBA * SECT;
    cat_validation(cat, 0);
    cat_entry(cat + 32, 0x88, 0, 0, 1, IMG0_LBA);
    cat_section(cat + 64, 0x42, 0, 1);
    cat_entry(cat + 96, 0x88, 0, 0, 1, IMG0_LBA);
    fs = open_iso(img, nsect * SECT, "unknown-header");
    if (fs) {
        CHECK(iso9660_boot_count(fs) == 1, "unknown-header: count %d",
              iso9660_boot_count(fs));
        iso9660_close(fs);
    }
    free(img);
}

/* ── t6: randomized catalogs behind a valid validation entry ── */
static uint32_t rng_state;
static uint32_t rng(void) {
    uint32_t x = rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return rng_state = x;
}

static void t6_random(void) {
    size_t nsect = 24;
    for (uint32_t seed = 1; seed <= 200; seed++) {
        uint8_t *img = mk_iso(nsect, 1);
        set_catalog_lba(img, CAT_LBA);
        uint8_t *cat = img + CAT_LBA * SECT;
        cat_validation(cat, (uint8_t)(seed & 0xFF));
        /* Randomize the initial entry and everything after it. */
        rng_state = seed * 2654435761u + 1u;
        for (size_t i = 32; i < SECT; i++)
            cat[i] = (uint8_t)rng();

        IsoFs *fs = iso9660_open(img, nsect * SECT);
        CHECK(fs != NULL, "random seed %u: open", seed);
        if (fs) {
            int n = iso9660_boot_count(fs);
            CHECK(n >= -1 && n <= 62, "random seed %u: count %d", seed, n);
            for (int i = 0; i < n; i++) {
                IsoBootEntry e;
                CHECK(iso9660_boot_entry(fs, i, &e) == 0,
                      "random seed %u: entry %d", seed, i);
                CHECK(e.image_offset <= nsect * SECT,
                      "random seed %u: entry %d offset", seed, i);
                CHECK(e.image_size <= nsect * SECT - e.image_offset,
                      "random seed %u: entry %d size", seed, i);
                const uint8_t *d = NULL;
                size_t l = 0;
                CHECK(iso9660_boot_image(fs, i, &d, &l) == 0,
                      "random seed %u: image %d", seed, i);
            }
            iso9660_close(fs);
        }
        free(img);
    }
}

/* ── t7: the real Alpine ISO ────────────────────────────────── */
static void test_real_iso(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("SKIP: real ISO %s not available\n", path);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        printf("SKIP: real ISO %s: stat failed\n", path);
        close(fd);
        return;
    }
    void *map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        printf("SKIP: real ISO %s: mmap failed\n", path);
        return;
    }

    printf("real ISO: %s (%llu bytes)\n", path,
           (unsigned long long)st.st_size);
    IsoFs *fs = open_iso(map, (size_t)st.st_size, "real ISO");
    if (fs) {
        uint32_t clba = 0;
        if (iso9660_boot_catalog_lba(fs, &clba) == 0)
            printf("  boot catalog LBA: %u (offset %llu)\n", clba,
                   (unsigned long long)clba * SECT);
        else
            printf("  no El Torito boot record\n");

        int n = iso9660_boot_count(fs);
        printf("  boot entries: %d\n", n);
        CHECK(n >= 0, "real ISO: malformed boot catalog");
        for (int i = 0; i < n; i++) {
            IsoBootEntry e;
            if (iso9660_boot_entry(fs, i, &e) != 0) {
                CHECK(0, "real ISO: entry %d unreadable", i);
                continue;
            }
            printf("  [%d] platform=%s (0x%02X) bootable=%s media=%u "
                   "seg=0x%04X sectors=%u lba=%u size=%llu section=%d\n",
                   i, iso9660_boot_platform_name(e.platform), e.platform,
                   e.bootable ? "yes" : "no", e.media_type,
                   e.load_segment, e.sector_count, e.image_lba,
                   (unsigned long long)e.image_size, e.section);
            const uint8_t *d = NULL;
            size_t l = 0;
            CHECK(iso9660_boot_image(fs, i, &d, &l) == 0,
                  "real ISO: image %d", i);
            if (d && l >= 8)
                printf("      first bytes: %02X %02X %02X %02X "
                       "%02X %02X %02X %02X\n",
                       d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
        }

        /* Known alpine-standard-3.20.3 x86_64 media (219,152,384 bytes).
         * Values cross-checked against xorriso -report_el_torito. */
        if (st.st_size == 219152384) {
            CHECK(clba == 55, "alpine: expected catalog LBA 55, got %u", clba);
            CHECK(n == 2, "alpine: expected 2 boot entries, got %d", n);
            if (n == 2) {
                IsoBootEntry a, b;
                CHECK(iso9660_boot_entry(fs, 0, &a) == 0 &&
                      a.platform == ISO_BOOT_PLATFORM_X86 && a.bootable &&
                      a.media_type == ISO_BOOT_MEDIA_NOEMUL &&
                      a.sector_count == 4 && a.image_lba == 56 &&
                      a.image_size == 2048,
                      "alpine: BIOS entry %u/%d/%u/%u/%llu",
                      a.platform, a.bootable, a.media_type, a.sector_count,
                      (unsigned long long)a.image_size);
                CHECK(iso9660_boot_entry(fs, 1, &b) == 0 &&
                      b.platform == ISO_BOOT_PLATFORM_EFI && b.bootable &&
                      b.media_type == ISO_BOOT_MEDIA_NOEMUL &&
                      b.sector_count == 2880 && b.image_lba == 77 &&
                      b.image_size == 1474560,
                      "alpine: EFI entry %u/%d/%u/%u/%llu",
                      b.platform, b.bootable, b.media_type, b.sector_count,
                      (unsigned long long)b.image_size);
            }
        }
        iso9660_close(fs);
    }
    munmap(map, (size_t)st.st_size);
}

int main(int argc, char **argv) {
    t1_one_bios();
    t2_sections();
    t3_bad_validation();
    t4_bounds();
    t5_sections();
    t6_random();

    const char *path = argc > 1 ? argv[1]
                     : getenv("ALPINE_ISO") ? getenv("ALPINE_ISO")
                     : "/data/home/alpine.iso";
    test_real_iso(path);

    printf("%d checks, %d failure(s)\n", checks, failures);
    return failures ? 1 : 0;
}
