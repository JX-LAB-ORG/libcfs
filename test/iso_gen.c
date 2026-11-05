/* iso_gen <out.iso> — write a small spec-valid ISO for the fsck test.
 * Reuses the same builder the install test feeds to the installer. */
#include "iso_mk.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <out.iso>\n", argv[0]); return 1; }
    static uint8_t big[300000], txt[4000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)(i * 7 + 3);
    for (size_t i = 0; i < sizeof txt; i++) txt[i] = (uint8_t)("hello iso world\n"[i % 16]);
    IsoMkEntry e[6] = {
        { .path = "boot/kernel.bin", .data = big, .len = sizeof big },
        { .path = "etc/hello.txt", .data = txt, .len = sizeof txt },
        { .path = "readme.md", .data = txt, .len = 100 },
        /* A directory that is not the root and has subdirectories of its
         * own: the installer used to raise a parent's link count twice per
         * child, and only parents below the root showed it (e2fsck: "ref
         * count is 8, should be 5").  Without a second-level directory the
         * fsck acceptance could not see the defect. */
        { .path = "a/b/one.bin", .data = txt, .len = 200 },
        { .path = "a/c/two.bin", .data = txt, .len = 300 },
        { .path = "a/d/three.bin", .data = txt, .len = 400 },
    };
    size_t sz = 0;
    uint8_t *iso = iso_mk_build(e, 6, "FW", &sz);
    if (!iso) return 1;
    FILE *f = fopen(argv[1], "wb");
    if (!f) { free(iso); return 1; }
    size_t wr = fwrite(iso, 1, sz, f);
    fclose(f);
    free(iso);
    return wr == sz ? 0 : 1;
}
