/* fuzz_cfs.c — libFuzzer target for the container parser.
 *
 * The decoder fuzzer covers one block.  This covers everything above it: a
 * container written by anyone, opened by cfs_open(), walked, read and
 * self-checked.  The contract is the same shape — malformed input is
 * rejected, never trusted — but the attack surface is much wider: the
 * superblock, the inode table, every block table, the reference tables, the
 * partition cache and the block device.
 *
 * Buffers that the library fills are placed against PROT_NONE guard pages,
 * because AddressSanitizer cannot run here (PRoot's address-space emulation
 * rejects its shadow map).  cfs_verify() gets the same bytes and is expected
 * to survive them too: it is the tool that will be pointed at a damaged
 * container first.
 */
#define _GNU_SOURCE
#include "../cfs.h"
#include "scratch.h"
#include "../cfs_format.h"
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

#define PG 4096u
#define TMP scratch_path("fuzz_cfs.cfs")
#define MAX_READ (64u << 10)   /* deep decode has its own target */

static uint8_t *guard_buf(size_t len, size_t *map_len, void **map_base) {
    size_t pages = (len + PG - 1) / PG;
    if (pages == 0) pages = 1;
    size_t total = (pages + 2) * PG;
    uint8_t *base = mmap(NULL, total, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return NULL;
    mprotect(base, PG, PROT_NONE);
    mprotect(base + (pages + 1) * PG, PG, PROT_NONE);
    *map_len = total;
    *map_base = base;
    return base + PG + pages * PG - len;
}

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    if (n < CFS_SB_SIZE || n > (4u << 20)) return 0;

    int fd = open(TMP, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return 0;
    if (write(fd, d, n) != (ssize_t)n) { close(fd); return 0; }
    close(fd);

    /* Read-only walk: whatever opens, we list, stat and read. */
    CFS *c = cfs_open(TMP, CFS_RDONLY);
    if (c) {
        CfsDirEntry ents[64];
        int ne = cfs_ls(c, "/", ents, 64);
        for (int i = 0; i < ne && i < 64; i++) {
            char path[300];
            snprintf(path, sizeof(path), "/%s", ents[i].name);
            CfsStat st;
            if (cfs_stat(c, path, &st) != 0) continue;
            if (st.mode != CFS_MODE_FILE && st.mode != CFS_MODE_DEDUP) continue;
            size_t want = st.size < MAX_READ ? (size_t)st.size : MAX_READ;
            if (!want) continue;
            size_t ml; void *mb;
            uint8_t *buf = guard_buf(want, &ml, &mb);
            if (!buf) continue;
            cfs_read(c, path, buf, want, 0);
            munmap(mb, ml);
        }
        /* the device layer and the block hook go through these */
        (void)cfs_block_size(c);
        CfsDiskAttrs da; (void)cfs_disk_get(c, &da);

        /* Partition table: MBR and GPT parsing is our own code, fed by the
         * same untrusted bytes as everything else.  cfs_part_count caches
         * the parse; get/read walk it, and a GPT entry array is a much
         * richer structure to get wrong than a 16-byte MBR row. */
        int np = cfs_part_count(c);
        for (int i = 1; i <= np && i <= 8; i++) {
            CfsPartition pp;
            if (cfs_part_get(c, i, &pp) != 0) continue;
            size_t ml2; void *mb2;
            uint8_t *pb = guard_buf(4096, &ml2, &mb2);
            if (!pb) continue;
            cfs_part_read(c, i, pb, 4096, 0);
            munmap(mb2, ml2);
        }
        cfs_close(c);
    }

    /* Write phase: the same bytes, now driven through the writers.  Reads
     * only parse; the writers build on what they parsed and then move data,
     * and that is the shape of the bug that set a block's orig_size before
     * its write landed.  A malformed container reaches these paths as a
     * matter of course here. */
    CFS *w = cfs_open(TMP, CFS_RDWR);
    if (w) {
        size_t plen = n > 4096 ? 4096 : n;
        const uint8_t *pl = d + (n - plen);
        uint32_t seed = 0;
        memcpy(&seed, d, 4);

        cfs_mkdir(w, "/fz");
        cfs_write(w, "/fz/a", pl, plen);
        cfs_truncate(w, "/fz/a", plen / 2);
        cfs_rename(w, "/fz/a", "/fz/b");
        cfs_unlink(w, "/fz/b");
        cfs_mkdir(w, "/fz/sub");

        /* Device write at an offset derived from the input, when the
         * container actually has a device of non-zero size. */
        /* Only on a small device: a write into an 8MB block pays a real
         * decompress+recompress, which belongs to the codec target and
         * not to this one. */
        /* Editing an existing table drives the write side of the same
         * parser: delete an entry, add one back at an offset the input
         * chooses, then let verify walk whatever came out. */
        int npw = cfs_part_count(w);
        if (npw > 0 && npw < 8) {
            cfs_part_del(w, npw);
            cfs_part_add(w, (uint64_t)(seed % (8u << 20)) + (1u << 20),
                         1u << 20, 0x83, NULL, 0);
        }

        uint64_t bsz = cfs_block_size(w);
        if (bsz && bsz <= (2u << 20)) {
            size_t bl = plen < 4096 ? plen : 4096;
            /* keep the write inside the first 16MB: a far write has to
             * materialise the zero gap, and compressing that is real work
             * that tells the fuzzer nothing about the structure. */
            uint64_t span = bsz < (16u << 20) ? bsz : (16u << 20);
            off_t off = (off_t)(seed % span);
            cfs_block_write(w, pl, bl, off);
        }
        cfs_close(w);
    }

    /* The self-check has to survive the same bytes: it is what gets pointed
     * at a damaged container first, and it parses independently of cfs.c. */
    FILE *nul = fopen("/dev/null", "w");
    if (nul) { cfs_verify(TMP, 0, nul);   /* structure only: the decoder is fuzzed separately */ fclose(nul); }
    else cfs_verify(TMP, 0, stderr);

    unlink(TMP);
    return 0;
}
