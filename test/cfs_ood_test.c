#include "cfs.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return (*s = x);
}

static void fill_compressible(uint8_t *buf, size_t len, uint64_t seed) {
    /* Realistic semi-structured compressible payload (logs/code/tables mix) */
    static const char dict[] =
        "2026-12-10 INFO cfs_ood domain_commit epoch=0042 block=0008 status=ok "
        "page_idx=1024 crc32=0xdeadbeef ratio=0.31 latency_us=14\n";
    size_t dlen = sizeof(dict) - 1;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = (uint8_t)dict[(i + seed * 37) % dlen];
        if ((i & 63) == 0) c ^= (uint8_t)(seed + (i >> 6));
        buf[i] = c;
    }
}

static void test_correctness(void) {
    const char *path = "/tmp/cfs_ood_correct.cfs";
    unlink(path);

    const size_t DEV_SZ = 32u << 20; /* 32MB = 4 x 8MB domains */
    uint8_t *ref = calloc(1, DEV_SZ);
    assert(ref != NULL);

    CFS *c = cfs_create(path);
    assert(c != NULL);
    assert(cfs_block_resize(c, DEV_SZ) == 0);

    /* Tight 2MB hot budget forces frequent background OOD harvests while writing */
    assert(cfs_ood_enable(c, 4, 2u << 20) == 0);

    uint64_t rng = 0x123456789abcdefULL;
    uint8_t page[16384];
    uint8_t rbuf[16384];

    /* 1. 1200 mixed writes: 4KB aligned, hot coalesced, unaligned partial, cross-domain */
    for (int i = 0; i < 1200; i++) {
        size_t wlen;
        size_t off;
        int mode = i % 4;
        if (mode == 0) {
            /* Aligned 4KB across 4 domains */
            wlen = 4096;
            off = (xorshift64(&rng) % (DEV_SZ / 4096)) * 4096;
        } else if (mode == 1) {
            /* Hot coalesced overwrites on first 64 pages */
            wlen = 4096;
            off = (xorshift64(&rng) % 64) * 4096;
        } else if (mode == 2) {
            /* Sub-4KB unaligned partial write */
            wlen = 137 + (xorshift64(&rng) % 1500);
            off = xorshift64(&rng) % (DEV_SZ - wlen);
        } else {
            /* Cross-8MB-domain boundary write */
            wlen = 8192 + (xorshift64(&rng) % 4096);
            size_t dom = 1 + (xorshift64(&rng) % 3);
            off = dom * (8u << 20) - 2048;
        }
        fill_compressible(page, wlen, (uint64_t)i + 1);
        assert(cfs_block_write(c, page, wlen, (off_t)off) == 0);
        memcpy(ref + off, page, wlen);

        /* Immediate read-your-own-writes check while workers run concurrently */
        if (i % 10 == 0) {
            ssize_t nr = cfs_block_read(c, rbuf, wlen, (off_t)off);
            assert(nr == (ssize_t)wlen);
            assert(memcmp(rbuf, ref + off, wlen) == 0);
        }
    }

    assert(cfs_ood_flush(c) == 0);

    CfsOodStats st;
    assert(cfs_ood_stats(c, &st) == 0);
    printf("[Correctness] hot_writes=%llu coalesced=%llu read_hits=%llu "
           "dispatched=%llu committed=%llu epochs=%llu in=%llu out=%llu\n",
           (unsigned long long)st.hot_writes,
           (unsigned long long)st.hot_coalesced,
           (unsigned long long)st.hot_read_hits,
           (unsigned long long)st.domains_dispatched,
           (unsigned long long)st.domains_committed,
           (unsigned long long)st.commit_epochs,
           (unsigned long long)st.bytes_compressed_in,
           (unsigned long long)st.bytes_compressed_out);
    assert(st.domains_committed >= 4);
    assert(st.hot_bytes_current == 0);

    cfs_close(c);

    /* Reopen from disk and verify every single byte of all 32MB */
    CFS *c2 = cfs_open(path, CFS_RDONLY);
    assert(c2 != NULL);
    assert(cfs_block_size(c2) == DEV_SZ);
    uint8_t *check = malloc(DEV_SZ);
    assert(check != NULL);
    ssize_t nr = cfs_block_read(c2, check, DEV_SZ, 0);
    assert(nr == (ssize_t)DEV_SZ);
    assert(memcmp(check, ref, DEV_SZ) == 0);
    cfs_close(c2);

    /* Deep independent container verification */
    int verr = cfs_verify(path, CFS_VERIFY_DEEP, stderr);
    assert(verr == 0);
    printf("[Correctness] PASS: 32MB byte-exact match + cfs_verify(DEEP) == 0\n");

    free(check);
    free(ref);
    unlink(path);
}

static void bench_random_4k(void) {
    const char *p_sync = "/tmp/cfs_bench_sync.cfs";
    const char *p_ood  = "/tmp/cfs_bench_ood.cfs";
    unlink(p_sync);
    unlink(p_ood);

    const size_t DEV_SZ = 32u << 20; /* 32MB compressed disk (4 domains) */
    uint8_t *init_buf = malloc(DEV_SZ);
    assert(init_buf != NULL);
    fill_compressible(init_buf, DEV_SZ, 7);

    /* Pre-populate both containers identically */
    for (int k = 0; k < 2; k++) {
        CFS *c = cfs_create(k == 0 ? p_sync : p_ood);
        assert(c != NULL);
        assert(cfs_block_resize(c, DEV_SZ) == 0);
        assert(cfs_block_write(c, init_buf, DEV_SZ, 0) == 0);
        cfs_close(c);
    }
    free(init_buf);

    /* Generate identical sequence of 64 random 4KB writes across all 4 domains */
    const int NWR = 64;
    size_t offs[64];
    uint8_t *pages = malloc((size_t)NWR * 4096);
    uint64_t rng = 0xfeedfacecafebeefULL;
    for (int i = 0; i < NWR; i++) {
        offs[i] = (xorshift64(&rng) % (DEV_SZ / 4096)) * 4096;
        fill_compressible(pages + (size_t)i * 4096, 4096, (uint64_t)(i + 100));
    }

    /* 1. Sync baseline */
    CFS *cs = cfs_open(p_sync, CFS_RDWR);
    assert(cs != NULL);
    double t0 = now_ms();
    for (int i = 0; i < NWR; i++) {
        assert(cfs_block_write(cs, pages + (size_t)i * 4096, 4096, (off_t)offs[i]) == 0);
    }
    double t_sync = now_ms() - t0;
    cfs_close(cs);

    /* 2. OOD (4 workers, 16MB hot budget) */
    CFS *co = cfs_open(p_ood, CFS_RDWR);
    assert(co != NULL);
    assert(cfs_ood_enable(co, 4, 16u << 20) == 0);
    double t1 = now_ms();
    for (int i = 0; i < NWR; i++) {
        assert(cfs_block_write(co, pages + (size_t)i * 4096, 4096, (off_t)offs[i]) == 0);
    }
    double t_ood_front = now_ms() - t1;
    assert(cfs_ood_flush(co) == 0);
    double t_ood_total = now_ms() - t1;
    CfsOodStats st;
    cfs_ood_stats(co, &st);
    cfs_close(co);

    /* Verify both containers end up byte-for-byte identical */
    uint8_t *b1 = malloc(DEV_SZ), *b2 = malloc(DEV_SZ);
    CFS *r1 = cfs_open(p_sync, CFS_RDONLY);
    CFS *r2 = cfs_open(p_ood, CFS_RDONLY);
    assert(cfs_block_read(r1, b1, DEV_SZ, 0) == (ssize_t)DEV_SZ);
    assert(cfs_block_read(r2, b2, DEV_SZ, 0) == (ssize_t)DEV_SZ);
    assert(memcmp(b1, b2, DEV_SZ) == 0);
    cfs_close(r1);
    cfs_close(r2);
    free(b1); free(b2); free(pages);

    printf("[Bench 64x4KB random writes on 32MB compressed disk]\n");
    printf("  Sync baseline          : %8.2f ms (%.2f ms/write)\n", t_sync, t_sync / NWR);
    printf("  OOD front-path (write) : %8.2f ms (%.4f ms/write)\n", t_ood_front, t_ood_front / NWR);
    printf("  OOD total (incl flush) : %8.2f ms (%.1fx faster end-to-end, epochs=%llu)\n",
           t_ood_total, t_sync / t_ood_total, (unsigned long long)st.commit_epochs);

    unlink(p_sync);
    unlink(p_ood);
}

int main(void) {
    test_correctness();
    bench_random_4k();
    return 0;
}
