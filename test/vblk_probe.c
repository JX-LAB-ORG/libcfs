/* vblk_probe — probe the virtual block device (run under cfs_block_hook.so)
 * usage: vblk_probe <dev> size64|ssz|getsize|rdev|rrpart
 *        vblk_probe <dev> read <off> <len>     (hex bytes)
 *        vblk_probe <dev> preadv <off> <len>   (hex bytes, two iovecs)
 *        vblk_probe <dev> write <off> <len>    (ok | fail:<errno>)
 *        vblk_probe <dev> pwritev <off> <len>  (ok | fail:<errno>)
 *        vblk_probe <dev> lock                  (ok:unlocked | ...)
 *        vblk_probe <dev> dup2 <newfd>          (ok | fail:<errno>)
 *        vblk_probe <dev> dup2v <target>        (ok | fail | mismatch)
 *        vblk_probe <dev> realdup2              (ok | fail)
 *        vblk_probe <dev> fdcollide             (ok | fail)
 *        vblk_probe <dev> reuse                 (ok | fail)
 *        vblk_probe <dev> fcntl_dup <0|1|2>     (ok | fail:<errno> | mismatch)
 *        vblk_probe <dev> stat64|fstat64|fstatat|fstatat64|fstatatrel
 *        vblk_probe <dev> openatrel             (ok | fail)
 *        vblk_probe <dev> stat64path|statpath|fstatatpath <file>
 *        vblk_probe <dev> mt [threads] [iters]  (ok | fail:<errno>) */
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
#include <pthread.h>

struct mt_job {
    const char *dev;
    int tid;
    int iters;
    int fail;
    int err;
};

/* Concurrent preadv/pwritev on /dev/vda.  Each thread owns a 256 KiB slice
 * inside the unused tail (52 MiB onward) of the 64 MiB container, so data
 * integrity is checkable independently while all threads hit the shared
 * cfs handle and fd table. */
static void *mt_worker(void *vp) {
    struct mt_job *j = vp;
    int fd = open(j->dev, O_RDWR);
    if (fd < 0) { j->fail = 1; j->err = errno; return NULL; }
    const unsigned long long base = 52ULL * 1024 * 1024;
    const unsigned long long slice = 256ULL * 1024;
    unsigned long long offbase = base + (unsigned long long)j->tid * slice;
    uint8_t *w = malloc(4096), *r = malloc(4096);
    if (!w || !r) {
        j->fail = 1; j->err = ENOMEM;
        free(w); free(r); close(fd);
        return NULL;
    }
    for (int it = 0; it < j->iters && !j->fail; it++) {
        unsigned long long off = offbase + (unsigned long long)(it & 63) * 4096ULL;
        for (int i = 0; i < 4096; i++)
            w[i] = (uint8_t)(j->tid * 131 + it * 17 + i * 7 + 3);
        struct iovec wi[2];
        wi[0].iov_base = w;        wi[0].iov_len = 1500;
        wi[1].iov_base = w + 1500; wi[1].iov_len = 4096 - 1500;
        ssize_t nw = pwritev(fd, wi, 2, (off_t)off);
        if (nw != 4096) { j->fail = 1; j->err = nw < 0 ? errno : EIO; break; }
        memset(r, 0, 4096);
        struct iovec ri[3];
        ri[0].iov_base = r;        ri[0].iov_len = 1000;
        ri[1].iov_base = r + 1000; ri[1].iov_len = 2000;
        ri[2].iov_base = r + 3000; ri[2].iov_len = 1096;
        ssize_t nr = preadv(fd, ri, 3, (off_t)off);
        if (nr != 4096 || memcmp(w, r, 4096) != 0) {
            j->fail = 1; j->err = nr < 0 ? errno : EIO; break;
        }
        if ((it & 15) == 0) {
            int dfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
            if (dfd < 0) { j->fail = 1; j->err = errno; break; }
            uint8_t tmp[64];
            if (pread(dfd, tmp, sizeof tmp, (off_t)off) != (ssize_t)sizeof tmp ||
                memcmp(tmp, w, sizeof tmp) != 0) {
                j->fail = 1; j->err = EIO;
            }
            close(dfd);
        }
    }
    free(w); free(r); close(fd);
    return NULL;
}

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
    /* dup2() of a device fd onto any valid descriptor number must succeed,
     * and the duplicate must behave as the same block device.  A target past
     * RLIMIT_NOFILE still fails with EBADF. */
    if (!strcmp(cmd, "dup2") && argc >= 4) {
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        int nf = atoi(argv[3]);
        errno = 0;
        int r = dup2(fd, nf);
        if (r < 0) { int e = errno; close(fd); printf("fail:%d\n", e); return 0; }
        uint8_t a[64], b[64];
        ssize_t n1 = pread(fd, a, sizeof a, 0);
        ssize_t n2 = pread(nf, b, sizeof b, 0);
        uint64_t sz = 0;
        int iok = (ioctl(nf, BLKGETSIZE64, &sz) == 0 && sz > 0);
        struct stat st;
        int sok = (fstat(nf, &st) == 0 && S_ISBLK(st.st_mode));
        int ok = (r == nf && n1 == (ssize_t)sizeof a && n2 == n1 &&
                  memcmp(a, b, sizeof a) == 0 && iok && sok);
        if (nf != fd) close(nf);
        close(fd);
        printf("%s\n", ok ? "ok" : "mismatch");
        return 0;
    }
    /* Virtual dup2() onto low numbers (0/1/2) and arbitrary ones (20), then
     * restore the target (the restore itself is a real dup2 over a virtual
     * fd, which must drop the virtual slot). */
    if (!strcmp(cmd, "dup2v") && argc >= 4) {
        int target = atoi(argv[3]);
        int saved = dup(target);
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { if (saved >= 0) close(saved); printf("open-fail\n"); return 0; }
        errno = 0;
        int r = dup2(fd, target);
        int e = errno;
        int ok = (r == target);
        if (ok) {
            uint8_t a[64], b[64];
            ssize_t n1 = pread(target, a, sizeof a, 0);
            ssize_t n2 = pread(fd, b, sizeof b, 0);
            uint64_t sz = 0;
            struct stat st;
            ok = n1 == (ssize_t)sizeof a && n2 == n1 &&
                 memcmp(a, b, sizeof a) == 0 &&
                 ioctl(target, BLKGETSIZE64, &sz) == 0 && sz > 0 &&
                 fstat(target, &st) == 0 && S_ISBLK(st.st_mode);
        }
        if (saved >= 0) { (void)dup2(saved, target); close(saved); }
        else if (r == target) close(target);
        close(fd);
        printf("%s\n", ok ? "ok" : (e ? "fail" : "mismatch"));
        return 0;
    }
    /* Normal dup2(real_fd, 0/1/2/20) must succeed and must not be
     * intercepted as the virtual block device. */
    if (!strcmp(cmd, "realdup2")) {
        char path[256];
        const char *tmp = getenv("TMPDIR");
        snprintf(path, sizeof path, "%s/vblk_realdup2.XXXXXX",
                 (tmp && *tmp) ? tmp : "/tmp");
        int tfd = mkstemp(path);
        if (tfd < 0) { printf("mkstemp-fail\n"); return 0; }
        unlink(path);
        const char msg[] = "REALDATA";
        size_t ml = strlen(msg);
        if (write(tfd, msg, ml) != (ssize_t)ml) {
            close(tfd); printf("write-fail\n"); return 0;
        }
        int tgts[4] = {0, 1, 2, 20};
        int saved[4];
        for (int k = 0; k < 4; k++) saved[k] = dup(tgts[k]);
        int ok = 1;
        for (int k = 0; k < 4 && ok; k++) {
            int t = tgts[k];
            if (dup2(tfd, t) != t) { ok = 0; break; }
            char b[16];
            memset(b, 0, sizeof b);
            ssize_t n = pread(t, b, ml, 0);
            struct stat st;
            if (n != (ssize_t)ml || memcmp(b, msg, ml) != 0 ||
                fstat(t, &st) != 0 || !S_ISREG(st.st_mode)) ok = 0;
            uint64_t sz = 0;
            if (ioctl(t, BLKGETSIZE64, &sz) == 0) ok = 0;
        }
        /* Restore targets 1/2 before any printf. */
        for (int k = 3; k >= 0; k--) {
            int t = tgts[k];
            if (saved[k] >= 0) { (void)dup2(saved[k], t); close(saved[k]); }
            else close(t);
        }
        close(tfd);
        printf("%s\n", ok ? "ok" : "fail");
        return 0;
    }
    /* Virtual fd at 10, then a real file over 10, then real fds 11..15:
     * only genuine virtual placeholders may be intercepted. */
    if (!strcmp(cmd, "fdcollide")) {
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        int rv = dup2(fd, 10);
        uint8_t devbuf[64];
        ssize_t nd = (rv == 10) ? pread(10, devbuf, sizeof devbuf, 0) : -1;
        char path[256];
        snprintf(path, sizeof path, "/tmp/vblk_fdcollide.%d", (int)getpid());
        int rfd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0600);
        if (rfd < 0) { close(fd); printf("open-real-fail\n"); return 0; }
        const char msg[] = "REAL_FD_NOT_BLOCK";
        size_t ml = strlen(msg);
        (void)write(rfd, msg, ml);
        int rv2 = dup2(rfd, 10);
        char rb[64];
        memset(rb, 0, sizeof rb);
        ssize_t nr = (rv2 == 10) ? pread(10, rb, ml, 0) : -1;
        struct stat st;
        int sok = (fstat(10, &st) == 0 && S_ISREG(st.st_mode));
        uint64_t sz = 0;
        int ioc = ioctl(10, BLKGETSIZE64, &sz);
        int ok = (rv == 10 && nd == (ssize_t)sizeof devbuf && rv2 == 10 &&
                  nr == (ssize_t)ml && memcmp(rb, msg, ml) == 0 &&
                  sok && ioc != 0);
        for (int f = 11; f <= 15 && ok; f++) {
            if (dup2(rfd, f) != f) { ok = 0; break; }
            char b[64];
            memset(b, 0, sizeof b);
            struct stat s2;
            if (pread(f, b, ml, 0) != (ssize_t)ml ||
                memcmp(b, msg, ml) != 0 ||
                fstat(f, &s2) != 0 || !S_ISREG(s2.st_mode)) ok = 0;
            close(f);
        }
        uint8_t orig[64];
        if (pread(fd, orig, sizeof orig, 0) != (ssize_t)sizeof orig) ok = 0;
        close(10);
        close(rfd);
        close(fd);
        unlink(path);
        printf("%s\n", ok ? "ok" : "fail");
        return 0;
    }
    /* Closing a virtual fd must release the kernel placeholder so the same
     * number becomes a normal reusable real fd. */
    if (!strcmp(cmd, "reuse")) {
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        int fdnum = fd;
        close(fd);
        char path[256];
        snprintf(path, sizeof path, "/tmp/vblk_reuse.%d", (int)getpid());
        int tfd = open(path, O_RDWR|O_CREAT|O_TRUNC, 0600);
        if (tfd < 0) { printf("open-real-fail\n"); return 0; }
        const char msg[] = "reuse";
        (void)write(tfd, msg, 5);
        char b[8];
        memset(b, 0, sizeof b);
        struct stat st;
        uint64_t sz = 0;
        int ok = (tfd == fdnum) &&
                 pread(tfd, b, 5, 0) == 5 && memcmp(b, msg, 5) == 0 &&
                 fstat(tfd, &st) == 0 && S_ISREG(st.st_mode) &&
                 ioctl(tfd, BLKGETSIZE64, &sz) != 0;
        close(tfd);
        unlink(path);
        printf("%s\n", ok ? "ok" : "fail");
        return 0;
    }
    /* F_DUPFD / F_DUPFD_CLOEXEC on a virtual fd, plus F_GETFD/F_SETFD. */
    if (!strcmp(cmd, "fcntl_dup") && argc >= 4) {
        int mode = atoi(argv[3]);
        int oflags = (mode == 2) ? (O_RDONLY | O_CLOEXEC) : O_RDONLY;
        int fd = open(dev, oflags);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        int ok = 1;
        if (mode == 2) {
            int g = fcntl(fd, F_GETFD);
            if (g < 0 || !(g & FD_CLOEXEC)) ok = 0;
            if (fcntl(fd, F_SETFD, 0) != 0) ok = 0;
            g = fcntl(fd, F_GETFD);
            if (g < 0 || (g & FD_CLOEXEC)) ok = 0;
            if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) ok = 0;
            g = fcntl(fd, F_GETFD);
            if (g < 0 || !(g & FD_CLOEXEC)) ok = 0;
        } else {
            int c = (mode == 1) ? F_DUPFD_CLOEXEC : F_DUPFD;
            errno = 0;
            int nf = fcntl(fd, c, 40);
            if (nf < 0) { int e = errno; close(fd); printf("fail:%d\n", e); return 0; }
            if (nf < 40) ok = 0;
            uint8_t a[64], b[64];
            ssize_t n1 = pread(fd, a, sizeof a, 0);
            ssize_t n2 = pread(nf, b, sizeof b, 0);
            if (n1 != (ssize_t)sizeof a || n2 != n1 || memcmp(a, b, sizeof a)) ok = 0;
            int g = fcntl(nf, F_GETFD);
            int want = (mode == 1) ? FD_CLOEXEC : 0;
            if (g < 0 || (g & FD_CLOEXEC) != want) ok = 0;
            if (fcntl(nf, F_SETFD, want ? 0 : FD_CLOEXEC) != 0) ok = 0;
            g = fcntl(nf, F_GETFD);
            if (g < 0 || (g & FD_CLOEXEC) != (want ? 0 : FD_CLOEXEC)) ok = 0;
            close(nf);
        }
        close(fd);
        printf("%s\n", ok ? "ok" : "mismatch");
        return 0;
    }
#if defined(__GLIBC__)
    if (!strcmp(cmd, "stat64")) {
        struct stat64 st;
        if (stat64(dev, &st) != 0 || !S_ISBLK(st.st_mode)) { printf("fail\n"); return 0; }
        printf("%llu\n", (unsigned long long)st.st_size);
        return 0;
    }
    if (!strcmp(cmd, "fstat64")) {
        int fd = open(dev, O_RDONLY);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        struct stat64 st;
        int r = fstat64(fd, &st);
        close(fd);
        if (r != 0 || !S_ISBLK(st.st_mode)) { printf("fail\n"); return 0; }
        printf("%llu\n", (unsigned long long)st.st_size);
        return 0;
    }
    if (!strcmp(cmd, "fstatat64")) {
        struct stat64 st;
        if (fstatat64(AT_FDCWD, dev, &st, 0) != 0 || !S_ISBLK(st.st_mode)) {
            printf("fail\n"); return 0;
        }
        printf("%llu\n", (unsigned long long)st.st_size);
        return 0;
    }
#endif
    if (!strcmp(cmd, "fstatat")) {
        struct stat st;
        if (fstatat(AT_FDCWD, dev, &st, 0) != 0 || !S_ISBLK(st.st_mode)) {
            printf("fail\n"); return 0;
        }
        printf("%llu\n", (unsigned long long)st.st_size);
        return 0;
    }
    /* fstatat relative to a directory fd (resolved through /proc/self/fd). */
    if (!strcmp(cmd, "fstatatrel")) {
        const char *slash = strrchr(dev, '/');
        if (!slash) { printf("fail\n"); return 0; }
        size_t dl = (size_t)(slash - dev);
        char dir[512];
        if (dl >= sizeof dir) { printf("fail\n"); return 0; }
        memcpy(dir, dev, dl); dir[dl] = 0;
        if (dl == 0) strcpy(dir, "/");
        int dfd = open(dir, O_RDONLY | O_DIRECTORY);
        if (dfd < 0) { printf("dir-fail\n"); return 0; }
        struct stat st;
        int r = fstatat(dfd, slash + 1, &st, 0);
        close(dfd);
        if (r != 0 || !S_ISBLK(st.st_mode)) { printf("fail\n"); return 0; }
        printf("%llu\n", (unsigned long long)st.st_size);
        return 0;
    }
    if (!strcmp(cmd, "openatrel")) {
        const char *slash = strrchr(dev, '/');
        if (!slash) { printf("fail\n"); return 0; }
        size_t dl = (size_t)(slash - dev);
        char dir[512];
        if (dl >= sizeof dir) { printf("fail\n"); return 0; }
        memcpy(dir, dev, dl); dir[dl] = 0;
        if (dl == 0) strcpy(dir, "/");
        int dfd = open(dir, O_RDONLY | O_DIRECTORY);
        if (dfd < 0) { printf("dir-fail\n"); return 0; }
        int fd = openat(dfd, slash + 1, O_RDONLY);
        close(dfd);
        if (fd < 0) { printf("open-fail\n"); return 0; }
        uint8_t b[64];
        ssize_t n = pread(fd, b, sizeof b, 0);
        uint64_t sz = 0;
        int iok = (ioctl(fd, BLKGETSIZE64, &sz) == 0 && sz > 0);
        close(fd);
        printf("%s\n", (n == (ssize_t)sizeof b && iok) ? "ok" : "fail");
        return 0;
    }
    if ((!strcmp(cmd, "stat64path") || !strcmp(cmd, "fstatatpath") ||
         !strcmp(cmd, "statpath")) && argc >= 4) {
        const char *path = argv[3];
        struct stat s;
        unsigned long long sz = 0;
        int r;
        if (!strcmp(cmd, "fstatatpath")) {
            r = fstatat(AT_FDCWD, path, &s, 0);
            sz = (unsigned long long)s.st_size;
        } else if (!strcmp(cmd, "statpath")) {
            r = stat(path, &s);
            sz = (unsigned long long)s.st_size;
        } else {
#if defined(__GLIBC__)
            struct stat64 s64;
            r = stat64(path, &s64);
            sz = (unsigned long long)s64.st_size;
#else
            r = -1; errno = ENOSYS;
#endif
        }
        if (r != 0) { printf("fail:%d\n", errno); return 0; }
        printf("%llu\n", sz);
        return 0;
    }
    /* Concurrent preadv()/pwritev() from several pthreads. */
    if (!strcmp(cmd, "mt")) {
        int nthreads = argc >= 4 ? atoi(argv[3]) : 8;
        int iters = argc >= 5 ? atoi(argv[4]) : 64;
        if (nthreads < 1) nthreads = 1;
        if (nthreads > 8) nthreads = 8;
        if (iters < 1) iters = 1;
        if (iters > 1000) iters = 1000;
        struct mt_job jobs[8];
        pthread_t th[8];
        int created[8] = {0};
        for (int i = 0; i < nthreads; i++) {
            jobs[i].dev = dev; jobs[i].tid = i; jobs[i].iters = iters;
            jobs[i].fail = 0; jobs[i].err = 0;
            if (pthread_create(&th[i], NULL, mt_worker, &jobs[i]) == 0)
                created[i] = 1;
            else {
                jobs[i].fail = 1; jobs[i].err = EAGAIN;
            }
        }
        for (int i = 0; i < nthreads; i++)
            if (created[i]) pthread_join(th[i], NULL);
        int ok = 1, firsterr = 0;
        for (int i = 0; i < nthreads; i++)
            if (jobs[i].fail) {
                ok = 0;
                if (!firsterr) firsterr = jobs[i].err ? jobs[i].err : EIO;
            }
        if (ok) printf("ok\n");
        else printf("fail:%d\n", firsterr ? firsterr : EIO);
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
