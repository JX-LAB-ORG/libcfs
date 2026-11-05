/* vblk_probe — probe the virtual block device (run under cfs_block_hook.so)
 * usage: vblk_probe <dev> size64|ssz|getsize|rdev|rrpart
 *        vblk_probe <dev> read <off> <len>     (hex bytes)
 *        vblk_probe <dev> preadv <off> <len>   (hex bytes, two iovecs)
 *        vblk_probe <dev> write <off> <len>    (ok | fail:<errno>)
 *        vblk_probe <dev> pwritev <off> <len>  (ok | fail:<errno>)
 *        vblk_probe <dev> lock                  (ok:unlocked | ...) */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <unistd.h>
#include <linux/fs.h>
#include <linux/hdreg.h>
#include <sys/uio.h>
#include <dlfcn.h>

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *dev = argv[1];
    const char *cmd = argv[2];

    if (!strcmp(cmd, "size64") || !strcmp(cmd, "ssz") || !strcmp(cmd, "getsize") ||
        !strcmp(cmd, "rrpart")) {
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        if (!strcmp(cmd, "size64")) {
            uint64_t sz;
            if (ioctl(fd, BLKGETSIZE64, &sz)) { printf("ioctl-fail\n"); return 0; }
            printf("%llu\n", (unsigned long long)sz);
        } else if (!strcmp(cmd, "ssz")) {
            int ssz;
            if (ioctl(fd, BLKSSZGET, &ssz)) { printf("ioctl-fail\n"); return 0; }
            printf("%d\n", ssz);
        } else if (!strcmp(cmd, "getsize")) {
            unsigned long sz;
            if (ioctl(fd, BLKGETSIZE, &sz)) { printf("ioctl-fail\n"); return 0; }
            printf("%lu\n", sz);
        } else {
            printf("%s\n", ioctl(fd, BLKRRPART) ? "fail" : "ok");
        }
        return 0;
    }
    if (!strcmp(cmd, "rdev")) {
        struct stat st;
        if (stat(dev, &st)) { printf("stat-fail\n"); return 0; }
        printf("%u:%u\n", major(st.st_rdev), minor(st.st_rdev));
        return 0;
    }
    /* readlink(path, buf, 0) must be EINVAL, not an n-1 underflow. */
    if (!strcmp(cmd, "readlink0")) {
        char b[8];
        errno = 0;
        ssize_t r = readlink(dev, b, 0);
        printf("%zd:%d\n", r, errno);
        return 0;
    }
    /* dup2() of a device fd onto a number the hook cannot track (below its
     * slot floor or past its table) must fail with EBADF, not write out of
     * bounds.  The read afterwards proves the table still works. */
    if (!strcmp(cmd, "dup2") && argc >= 4) {
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        int nf = atoi(argv[3]);
        errno = 0;
        int r = dup2(fd, nf);
        printf("%d:%d\n", r, errno);
        char c;                 /* the device fd must still work afterwards */
        (void)pread(fd, &c, 1, 0);
        return 0;
    }
    if (!strcmp(cmd, "read") && argc >= 5) {
        unsigned long off = strtoul(argv[3], 0, 0);
        unsigned long len = strtoul(argv[4], 0, 0);
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        uint8_t *b = malloc(len);
        ssize_t n = pread(fd, b, len, (off_t)off);
        if (n != (ssize_t)len) { printf("read-fail:%zd\n", n); return 0; }
        for (size_t i = 0; i < len; i++) printf("%02x", b[i]);
        printf("\n");
        return 0;
    }
    /* QEMU's block layer reaches the device through preadv(), not pread();
     * a hook that misses the vector entry points passes every scalar probe
     * and still fails every QEMU request. */
    if (!strcmp(cmd, "preadv") && argc >= 5) {
        unsigned long off = strtoul(argv[3], 0, 0);
        unsigned long len = strtoul(argv[4], 0, 0);
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        uint8_t *b = malloc(len ? len : 1);
        struct iovec iov[2];
        size_t half = len / 2;
        iov[0].iov_base = b;        iov[0].iov_len = half;
        iov[1].iov_base = b + half; iov[1].iov_len = len - half;
        ssize_t n = preadv(fd, iov, 2, (off_t)off);
        if (n != (ssize_t)len) { printf("read-fail:%zd\n", n); return 0; }
        for (size_t i = 0; i < len; i++) printf("%02x", b[i]);
        printf("\n");
        return 0;
    }
    if ((!strcmp(cmd, "write") || !strcmp(cmd, "writerand")) && argc >= 5) {
        unsigned long off = strtoul(argv[3], 0, 0);
        unsigned long len = strtoul(argv[4], 0, 0);
        int fd = open(dev, O_RDWR);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        uint8_t *b = malloc(len);
        if (!b) { printf("alloc-fail\n"); return 0; }
        if (!strcmp(cmd, "write")) {
            memset(b, 0xA5, len);            /* compressible: capacity tests */
        } else {
            uint64_t s = 0x9E3779B97F4A7C15ull;   /* incompressible: quota tests */
            for (unsigned long i = 0; i < len; i++) {
                s ^= s << 13; s ^= s >> 7; s ^= s << 17;
                b[i] = (uint8_t)(s >> 33);
            }
        }
        ssize_t n = pwrite(fd, b, len, (off_t)off);
        free(b);
        if (n == (ssize_t)len) { printf("ok\n"); return 0; }
        const char *nm = errno == ENOSPC ? "ENOSPC" : errno == EIO ? "EIO"
                       : errno == EINVAL ? "EINVAL" : "other";
        printf("fail:%s:%d\n", nm, errno);
        return 0;
    }
    /* Save/verify/restore so the probe leaves the container byte-identical. */
    if (!strcmp(cmd, "pwritev") && argc >= 5) {
        unsigned long off = strtoul(argv[3], 0, 0);
        unsigned long len = strtoul(argv[4], 0, 0);
        int fd = open(dev, O_RDWR);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        uint8_t *old = malloc(len ? len : 1), *b = malloc(len ? len : 1);
        uint8_t *rb = malloc(len ? len : 1);
        if (!old || !b || !rb) { printf("alloc-fail\n"); return 0; }
        if (pread(fd, old, len, (off_t)off) != (ssize_t)len) {
            printf("save-fail\n"); return 0;
        }
        memset(b, 0x5A, len);
        struct iovec iov[2];
        size_t half = len / 2;
        iov[0].iov_base = b;        iov[0].iov_len = half;
        iov[1].iov_base = b + half; iov[1].iov_len = len - half;
        ssize_t n = pwritev(fd, iov, 2, (off_t)off);
        int ok = n == (ssize_t)len &&
                 pread(fd, rb, len, (off_t)off) == (ssize_t)len &&
                 !memcmp(rb, b, len);
        /* restore regardless, so a failure does not poison later checks */
        (void)pwrite(fd, old, len, (off_t)off);
        if (ok) { printf("ok\n"); return 0; }
        const char *nm = errno == ENOSPC ? "ENOSPC" : errno == EIO ? "EIO"
                       : errno == EINVAL ? "EINVAL" : "other";
        printf("fail:%s:%d:%zd\n", nm, errno, n);
        return 0;
    }
    /* QEMU takes an OFD write lock on the raw device before opening it.  A
     * real block device grants it; F_GETLK afterwards must say "unlocked"
     * (the metadata lock is not another process's byte-range lock). */
    if (!strcmp(cmd, "lock")) {
        int fd = open(dev, O_RDWR);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        struct flock fl;
        memset(&fl, 0, sizeof(fl));
        fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_start = 0; fl.l_len = 0;
        errno = 0;
        int r1 = fcntl(fd, F_OFD_SETLK, &fl);
        int e1 = errno;
        struct flock got;
        memset(&got, 0, sizeof(got));
        got.l_type = F_WRLCK; got.l_whence = SEEK_SET;
        int r2 = fcntl(fd, F_OFD_GETLK, &got);
        /* QEMU calls the 64-bit-off_t entry point.  Resolve it at runtime so
         * this probe also links against libcs that do not export fcntl64;
         * when it is absent there is nothing to test. */
        int (*fc64)(int, int, ...) = (int (*)(int, int, ...))
                                     dlsym(RTLD_DEFAULT, "fcntl64");
        int r3 = 0, e3 = 0;
        if (fc64) { errno = 0; r3 = fc64(fd, F_OFD_SETLK, &fl); e3 = errno; }
        printf("%s:%s:%d:%d:%d\n",
               (r1 == 0 && r3 == 0) ? "ok" : "set-fail",
               (r2 == 0 && got.l_type == F_UNLCK) ? "unlocked" : "locked",
               e1, e3, r2);
        return 0;
    }
    if (!strcmp(cmd, "geo") || !strcmp(cmd, "ident") || !strcmp(cmd, "iomin") ||
        !strcmp(cmd, "ioopt") || !strcmp(cmd, "alignoff") || !strcmp(cmd, "discard")) {
        int fd = open(dev, O_RDWR);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        if (!strcmp(cmd, "geo")) {
            struct hd_geometry g;
            if (ioctl(fd, HDIO_GETGEO, &g)) { printf("ioctl-fail\n"); return 0; }
            printf("%u:%u:%u:%lu\n", g.heads, g.sectors, g.cylinders, g.start);
        } else if (!strcmp(cmd, "ident")) {
            unsigned char id[512];
            if (ioctl(fd, HDIO_GET_IDENTITY, id)) { printf("ioctl-fail\n"); return 0; }
            char model[41]; memcpy(model, id + 54, 40); model[40] = 0;
            char *e = model + 39; while (e >= model && *e == ' ') *e-- = 0;
            printf("%s\n", model);
        } else if (!strcmp(cmd, "iomin")) {
            unsigned int v;
            if (ioctl(fd, BLKIOMIN, &v)) { printf("ioctl-fail\n"); return 0; }
            printf("%u\n", v);
        } else if (!strcmp(cmd, "ioopt")) {
            unsigned int v;
            if (ioctl(fd, BLKIOOPT, &v)) { printf("ioctl-fail\n"); return 0; }
            printf("%u\n", v);
        } else if (!strcmp(cmd, "alignoff")) {
            int v;
            if (ioctl(fd, BLKALIGNOFF, &v)) { printf("ioctl-fail\n"); return 0; }
            printf("%d\n", v);
        } else {
            unsigned long off = strtoul(argv[3], 0, 0);
            unsigned long len = strtoul(argv[4], 0, 0);
            uint64_t rng[2] = { off, len };
            if (ioctl(fd, BLKDISCARD, rng)) { printf("ioctl-fail\n"); return 0; }
            printf("ok\n");
        }
        return 0;
    }
    if (!strcmp(cmd, "stalecheck") && argc >= 5) {
        /* single-process stale-cache + BLKRRPART scenario:
         * prime the partition cache, wait for an external partadd to land,
         * the new partition must be invisible, then BLKRRPART must reveal it. */
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        /* Tell the caller the device is held, so the external writer it is
         * about to start cannot race us: a fixed sleep on the writer's side
         * guessed how long this process takes to open, and on a loaded
         * machine the guess loses — the writer grabbed the lock first and
         * this open failed, which the test could only report as "open-fail"
         * rather than the refusal it was checking for. */
        const char *ready = getenv("CFS_PROBE_READY");
        if (ready) {
            int rf = open(ready, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (rf >= 0) close(rf);
        }
        uint64_t sz;
        if (ioctl(fd, BLKGETSIZE64, &sz)) { printf("ioctl-fail\n"); return 0; }
        usleep(900 * 1000);
        int fd3 = open(argv[4], O_RDONLY);
        int stale = (fd3 < 0);
        if (fd3 >= 0) close(fd3);
        if (ioctl(fd, BLKRRPART) != 0) { printf("rrpart-fail\n"); return 0; }
        fd3 = open(argv[4], O_RDONLY);
        if (fd3 < 0) { printf("still-fail\n"); return 0; }
        uint64_t s3;
        if (ioctl(fd3, BLKGETSIZE64, &s3)) { printf("ioctl2-fail\n"); return 0; }
        close(fd3);
        printf("%s:%llu\n", stale ? "stale" : "visible", (unsigned long long)s3);
        return 0;
    }
    return 2;
}
