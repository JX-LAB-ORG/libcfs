/* cfs_block_hook.c — LD_PRELOAD: virtual block device
 *
 * Virtual descriptors are backed by a real kernel fd placeholder (an open
 * /dev/null).  The kernel-assigned number of that placeholder is the
 * virtual descriptor's identity, so it can never collide with a real file
 * descriptor belonging to QEMU or the host program. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <linux/fs.h>
#include <linux/hdreg.h>
#include <limits.h>
#include <stdarg.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <pthread.h>
#include <stddef.h>

/* ── cfs types ──────────────────────────────────────────────── */
#define CFS_RDONLY 0x01
#define CFS_RDWR   0x02
#define CFS_RAW    0x08   /* store data uncompressed */
#define CFS_ENOSPC (-28)  /* mirrors cfs.h: write past the device capacity */
struct _cfs; typedef struct _cfs CFS;
typedef struct {
    int      index;
    uint64_t start;
    uint64_t size;
    int      is_gpt;
    uint8_t  mbr_type;
    int      bootable;
    char     type_str[40];
    char     guid[37];
    char     uguid[37];  /* mirror of CfsPartition: keep byte-for-byte in
                          * step with cfs.h (a short copy overruns the
                          * caller's stack) */
    char     name[37];
    uint64_t attrs;
} CfsPartition;
extern CFS     *cfs_open(const char *p, int f);
extern void     cfs_close(CFS *c);
extern ssize_t  cfs_block_read(CFS *c, void *b, size_t s, off_t o);
extern int      cfs_block_write(CFS *c, const void *b, size_t s, off_t o);
extern ssize_t  cfs_block_write_some(CFS *c, const void *b, size_t s, off_t o);
extern uint64_t cfs_block_size(CFS *c);
extern int      cfs_part_count(CFS *c);
extern int      cfs_part_get(CFS *c, int idx, CfsPartition *out);
extern void     cfs_part_invalidate(CFS *c);
typedef struct {              /* mirrors CfsDiskAttrs in cfs.h */
    int  kind;
    int  removable;
    int  rotational;
    char model[24];
} CfsDiskAttrs;
extern int      cfs_disk_get(CFS *c, CfsDiskAttrs *out);

/* ── Debug output (off unless CFS_BLOCK_DEBUG is non-empty and != "0") ── */
static int blk_debug = -1;
static int blk_debug_enabled(void) {
    int v = __atomic_load_n(&blk_debug, __ATOMIC_RELAXED);
    if (v < 0) {
        const char *e = getenv("CFS_BLOCK_DEBUG");
        v = (e && e[0] && strcmp(e, "0") != 0) ? 1 : 0;
        __atomic_store_n(&blk_debug, v, __ATOMIC_RELAXED);
    }
    return v;
}
/* Use a raw write(2); this may run while blk_lock is held and must not
 * re-enter any of the interposed stdio entry points. */
static void blk_dbg(const char *fmt, ...) {
    char buf[512];
    int n = snprintf(buf, sizeof buf, "[cfs-block] ");
    if (n <= 0 || (size_t)n >= sizeof buf) return;
    size_t used = (size_t)n;
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(buf + used, sizeof buf - used, fmt, ap);
    va_end(ap);
    if (m > 0) {
        size_t add = (size_t)m;
        if (add > sizeof buf - used - 1) add = sizeof buf - used - 1;
        used += add;
    }
    if (used < sizeof buf - 1) buf[used++] = '\n';
    ssize_t r = syscall(SYS_write, STDERR_FILENO, buf, used);
    (void)r;
}
#define _DBG(...) do { if (blk_debug_enabled()) blk_dbg(__VA_ARGS__); } while (0)

/* ── State ──────────────────────────────────────────────────── */
static char blk_dev[256], blk_file[512];
static char blk_base[256];      /* CFS_BLOCK_DEV with trailing digits stripped */
static CFS *blk_cfs;
static int blk_parts = 0;       /* CFS_BLOCK_PARTS=1 exposes /dev/vdaN */
static int blk_ssz = 512;       /* CFS_SECTOR_SIZE=512|4096 */

/* Virtual-fd table: open-addressed hash keyed by the real kernel fd number
 * of the placeholder.  Dynamic, so no fixed fd window is assumed. */
#define BLK_HT_EMPTY (-1)
#define BLK_HT_TOMB  (-2)
typedef struct {
    int           key;       /* fd >= 0 active; BLK_HT_EMPTY; BLK_HT_TOMB */
    unsigned char fd_flags;  /* FD_CLOEXEC or 0 */
    off_t         pos;
    int           part;      /* 0 = whole disk, N = partition */
    uint64_t      pstart;    /* partition start in disk bytes */
    uint64_t      psize;     /* partition size in bytes */
} BlkFd;
static BlkFd *blk_ht;
static size_t blk_ht_cap;    /* power of two, or 0 */
static size_t blk_ht_used;   /* active entries */
static size_t blk_ht_fill;   /* active + tombstones */

/* Recursive because cfs_block_read/write reach the container through libc
 * pread/pwrite/lseek, which re-enter this hook on the same thread. */
static pthread_mutex_t blk_lock;
static pthread_once_t blk_lock_once = PTHREAD_ONCE_INIT;
static void blk_lock_init(void) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&blk_lock, &a);
    pthread_mutexattr_destroy(&a);
}
static void blk_lock_get(void) {
    pthread_once(&blk_lock_once, blk_lock_init);
    pthread_mutex_lock(&blk_lock);
}
static void blk_lock_put(void) {
    pthread_mutex_unlock(&blk_lock);
}

static inline size_t blk_fd_hash(int fd, size_t mask) {
    return ((size_t)(uint32_t)fd * (size_t)2654435761u) & mask;
}

static int blk_ht_rehash_locked(size_t newcap) {
    BlkFd *nt = malloc(newcap * sizeof(*nt));
    if (!nt) { errno = ENOMEM; return -1; }
    for (size_t i = 0; i < newcap; i++) nt[i].key = BLK_HT_EMPTY;
    size_t mask = newcap - 1;
    for (size_t i = 0; i < blk_ht_cap; i++) {
        BlkFd *s = &blk_ht[i];
        if (s->key < 0) continue;
        size_t j = blk_fd_hash(s->key, mask);
        while (nt[j].key != BLK_HT_EMPTY) j = (j + 1) & mask;
        nt[j] = *s;
    }
    free(blk_ht);
    blk_ht = nt;
    blk_ht_cap = newcap;
    blk_ht_fill = blk_ht_used;
    return 0;
}

static int blk_ht_reserve_locked(size_t extra) {
    size_t need = blk_ht_used + extra;
    if (blk_ht_cap >= 32 && need * 2 < blk_ht_cap &&
        blk_ht_fill + extra < blk_ht_cap)
        return 0;
    size_t nc = blk_ht_cap ? blk_ht_cap : 32;
    if (nc < 32) nc = 32;
    while (need * 2 >= nc) nc <<= 1;
    return blk_ht_rehash_locked(nc);
}

/* Caller must hold blk_lock.  Returned pointer is valid until the lock is
 * released (insert may rehash). */
static BlkFd *blk_fd_get_locked(int fd) {
    if (fd < 0 || !blk_ht || !blk_ht_cap) return NULL;
    size_t mask = blk_ht_cap - 1;
    size_t i = blk_fd_hash(fd, mask);
    for (size_t n = 0; n < blk_ht_cap; n++) {
        BlkFd *s = &blk_ht[i];
        if (s->key == BLK_HT_EMPTY) return NULL;
        if (s->key == fd) return s;
        i = (i + 1) & mask;
    }
    return NULL;
}

/* Caller must hold blk_lock.  Copies *src (safe even if src points into the
 * table and a rehash moves it) into the slot for fd. */
static int blk_fd_set_locked(int fd, const BlkFd *src) {
    if (fd < 0) { errno = EBADF; return -1; }
    BlkFd val = *src;
    if (blk_ht_cap) {
        size_t mask = blk_ht_cap - 1;
        size_t i = blk_fd_hash(fd, mask);
        for (size_t n = 0; n < blk_ht_cap; n++) {
            BlkFd *s = &blk_ht[i];
            if (s->key == BLK_HT_EMPTY) break;
            if (s->key == fd) { *s = val; s->key = fd; return 0; }
            i = (i + 1) & mask;
        }
    }
    if (blk_ht_reserve_locked(1) != 0) return -1;
    size_t mask = blk_ht_cap - 1;
    size_t i = blk_fd_hash(fd, mask);
    size_t tomb = SIZE_MAX;
    for (size_t n = 0; n < blk_ht_cap; n++) {
        BlkFd *s = &blk_ht[i];
        if (s->key == fd) { *s = val; s->key = fd; return 0; }
        if (s->key == BLK_HT_TOMB) {
            if (tomb == SIZE_MAX) tomb = i;
        } else if (s->key == BLK_HT_EMPTY) {
            if (tomb == SIZE_MAX) tomb = i;
            break;
        }
        i = (i + 1) & mask;
    }
    if (tomb == SIZE_MAX) { errno = ENOMEM; return -1; }
    int was_empty = (blk_ht[tomb].key == BLK_HT_EMPTY);
    blk_ht[tomb] = val;
    blk_ht[tomb].key = fd;
    blk_ht_used++;
    if (was_empty) blk_ht_fill++;
    return 0;
}

static int blk_fd_delete_locked(int fd) {
    BlkFd *s = blk_fd_get_locked(fd);
    if (!s) return -1;
    s->key = BLK_HT_TOMB;
    blk_ht_used--;
    return 0;
}

/* ── Real libc pointers ─────────────────────────────────────── */
static int     (*_o)(const char*,int,...);
static int     (*_o64)(const char*,int,...);
static int     (*_oa)(int,const char*,int,...);
static int     (*_oa64)(int,const char*,int,...);
static ssize_t (*_r)(int,void*,size_t);
static ssize_t (*_w)(int,const void*,size_t);
static ssize_t (*_pr)(int,void*,size_t,off_t);
static ssize_t (*_pw)(int,const void*,size_t,off_t);
static ssize_t (*_pv)(int,const struct iovec*,int,off_t);
static ssize_t (*_pwv)(int,const struct iovec*,int,off_t);
static ssize_t (*_pv2)(int,const struct iovec*,int,off_t,int);
static ssize_t (*_pwv2)(int,const struct iovec*,int,off_t,int);
static int     (*_c)(int);
static off_t   (*_ls)(int,off_t,int);
#if defined(__GLIBC__)
static int     (*_io)(int,unsigned long,...);
#else
static int     (*_io)(int,int,...);
#endif
static int     (*_fs)(int,struct stat*);
static int     (*_st)(const char*,struct stat*);
static int     (*_lst)(const char*,struct stat*);
static int     (*_fstatat)(int,const char*,struct stat*,int);
#if defined(__GLIBC__)
static int     (*_stat64)(const char*,struct stat64*);
static int     (*_lst64)(const char*,struct stat64*);
static int     (*_fstat64)(int,struct stat64*);
static int     (*_fstatat64)(int,const char*,struct stat64*,int);
#endif
static int     (*_ac)(const char*,int);
static int     (*_fc)(int,int,...);
static int     (*_fc64)(int,int,...);
static int     (*_du)(int);
static int     (*_d2)(int,int);
static int     (*_sy)(int);
static int     (*_dsy)(int);
static int     (*_fa)(int,int,off_t,off_t);
static int     (*_sfs)(const char*,struct statfs*);
static int     (*_fsfs)(int,struct statfs*);
static void *  (*_mm)(void*,size_t,int,int,int,off_t);
static int     (*_mu)(void*,size_t);
static ssize_t (*_rl)(const char*,char*,size_t);
static char *  (*_rp)(const char*,char*);

static pthread_once_t blk_real_once = PTHREAD_ONCE_INIT;
#define LOAD(p,fn) do { p = (__typeof__(p))dlsym(RTLD_NEXT, fn); } while (0)
static void blk_real_init(void) {
    LOAD(_o, "open");
    LOAD(_o64, "open64");
    LOAD(_oa, "openat");
    LOAD(_oa64, "openat64");
    LOAD(_r, "read");
    LOAD(_w, "write");
    LOAD(_pr, "pread");
    LOAD(_pw, "pwrite");
    LOAD(_pv, "preadv");
    LOAD(_pwv, "pwritev");
    LOAD(_pv2, "preadv2");
    LOAD(_pwv2, "pwritev2");
    LOAD(_c, "close");
    LOAD(_ls, "lseek");
    LOAD(_io, "ioctl");
    LOAD(_fs, "fstat");
    LOAD(_st, "stat");
    LOAD(_lst, "lstat");
    LOAD(_fstatat, "fstatat");
#if defined(__GLIBC__)
    LOAD(_stat64, "stat64");
    LOAD(_lst64, "lstat64");
    LOAD(_fstat64, "fstat64");
    LOAD(_fstatat64, "fstatat64");
#endif
    LOAD(_ac, "access");
    LOAD(_fc, "fcntl");
    LOAD(_fc64, "fcntl64");
    LOAD(_du, "dup");
    LOAD(_d2, "dup2");
    LOAD(_sy, "fsync");
    LOAD(_dsy, "fdatasync");
    LOAD(_fa, "fallocate");
    LOAD(_sfs, "statfs");
    LOAD(_fsfs, "fstatfs");
    LOAD(_mm, "mmap");
    LOAD(_mu, "munmap");
    LOAD(_rl, "readlink");
    LOAD(_rp, "realpath");
}
static void blk_load_real(void) {
    pthread_once(&blk_real_once, blk_real_init);
}

static int blk_open_placeholder(int cloexec) {
    int flags = O_RDONLY | (cloexec ? O_CLOEXEC : 0);
    if (_o) return _o("/dev/null", flags);
    return (int)syscall(SYS_openat, AT_FDCWD, "/dev/null", flags, 0);
}

/* Resolve a path: 1 = ours (whole disk or partition), 0 = not ours,
 * -1 = syntactically ours but partition lookup failed (ENOENT).
 * Caller holds blk_lock. */
static int blk_resolve(const char *p, int *part, uint64_t *pstart, uint64_t *psize) {
    if (!p || !blk_cfs || !blk_dev[0]) return 0;
    if (!strcmp(p, blk_dev)) {
        *part = 0; *pstart = 0; *psize = cfs_block_size(blk_cfs);
        return 1;
    }
    if (!blk_parts) return 0;
    size_t bl = strlen(blk_base);
    if (strncmp(p, blk_base, bl) != 0) return 0;
    if (!isdigit((unsigned char)p[bl])) return 0;
    int n = atoi(p + bl);
    if (n <= 0) return 0;
    CfsPartition cp;
    if (cfs_part_get(blk_cfs, n, &cp) != 0) { errno = ENOENT; return -1; }
    *part = n; *pstart = cp.start; *psize = cp.size;
    return 1;
}

/* Like blk_resolve(), but paths relative to dirfd are resolved through
 * /proc/self/fd/<dirfd>.  *resolved is pointed at `full` when a join
 * happened.  Caller holds blk_lock. */
static int blk_resolve_at(int dirfd, const char *p, char *full, size_t fullsz,
                          int *part, uint64_t *pstart, uint64_t *psize,
                          const char **resolved) {
    if (resolved) *resolved = p;
    if (!p) return 0;
    if (p[0] == '/' || dirfd == AT_FDCWD)
        return blk_resolve(p, part, pstart, psize);
    if (!full || fullsz < 2) return 0;
    char proc[64];
    int pn = snprintf(proc, sizeof proc, "/proc/self/fd/%d", dirfd);
    if (pn <= 0 || (size_t)pn >= sizeof proc) return 0;
    ssize_t n = syscall(SYS_readlinkat, AT_FDCWD, proc, full, fullsz - 1);
    if (n <= 0 || (size_t)n >= fullsz - 1) return 0;
    full[n] = '\0';
    if (full[0] != '/') return 0;
    size_t bl = (size_t)n;
    size_t pl = strlen(p);
    if (bl + 1 + pl + 1 > fullsz) return 0;
    full[bl++] = '/';
    memcpy(full + bl, p, pl + 1);
    if (resolved) *resolved = full;
    return blk_resolve(full, part, pstart, psize);
}

/* The drive's own sysfs attributes, served for whoever reads the exact
 * paths (lsblk-style directory enumeration belongs to a real device model,
 * not to a preload shim).  Writes the value into out; returns 1 on match.
 * Caller holds blk_lock. */
static int blk_sysfs_content(const char *p, char *out, size_t outsz) {
    if (!p || !blk_cfs || !blk_dev[0]) return 0;
    const char *base = strrchr(blk_dev, '/');
    base = base ? base + 1 : blk_dev;
    char prefix[360], path[400];
    int pn = snprintf(prefix, sizeof prefix, "/sys/block/%s/", base);
    if (pn <= 0 || (size_t)pn >= sizeof prefix) return 0;
    if (strncmp(p, prefix, (size_t)pn) != 0) return 0;
    snprintf(path, sizeof path, "/sys/block/%s/queue/rotational", base);
    if (!strcmp(p, path)) {
        CfsDiskAttrs a;
        if (cfs_disk_get(blk_cfs, &a) != 0) return 0;
        snprintf(out, outsz, "%d\n", a.rotational);
        return 1;
    }
    snprintf(path, sizeof path, "/sys/block/%s/removable", base);
    if (!strcmp(p, path)) {
        CfsDiskAttrs a;
        if (cfs_disk_get(blk_cfs, &a) != 0) return 0;
        snprintf(out, outsz, "%d\n", a.removable);
        return 1;
    }
    snprintf(path, sizeof path, "/sys/block/%s/size", base);
    if (!strcmp(p, path)) {
        snprintf(out, outsz, "%llu\n",
                 (unsigned long long)(cfs_block_size(blk_cfs) / 512));
        return 1;
    }
    return 0;
}

__attribute__((constructor)) static void _init(void) {
    blk_load_real();
    (void)blk_debug_enabled();
    const char *dev = getenv("CFS_BLOCK_DEV"), *file = getenv("CFS_BLOCK_FILE");
    if (!dev || !file) return;
    blk_lock_get();
    strncpy(blk_dev, dev, 255); blk_dev[255] = 0;
    strncpy(blk_file, file, 511); blk_file[511] = 0;
    const char *ps = getenv("CFS_BLOCK_PARTS");
    const char *sz = getenv("CFS_SECTOR_SIZE");
    if (ps && !strcmp(ps, "1")) blk_parts = 1;
    if (sz) { int v = atoi(sz); if (v == 4096) blk_ssz = 4096; }
    /* Partition aliases need a base name without trailing digits */
    strncpy(blk_base, blk_dev, sizeof(blk_base) - 1); blk_base[sizeof(blk_base) - 1] = 0;
    size_t bbl = strlen(blk_base);
    while (bbl > 0 && isdigit((unsigned char)blk_base[bbl - 1])) bbl--;
    if (bbl < strlen(blk_base)) { blk_base[bbl] = 0; blk_parts = 0; }  /* dev ends in digit: no aliases */
    blk_cfs = cfs_open(blk_file, CFS_RDWR | CFS_RAW);
    blk_lock_put();
    _DBG("init dev=%s cfs=%p sz=%llu parts=%d ssz=%d", blk_dev, (void*)blk_cfs,
         (unsigned long long)(blk_cfs ? cfs_block_size(blk_cfs) : 0), blk_parts, blk_ssz);
}
__attribute__((destructor)) static void _fin(void) {
    blk_load_real();
    blk_lock_get();
    if (blk_ht) {
        for (size_t i = 0; i < blk_ht_cap; i++)
            if (blk_ht[i].key >= 0) {
                if (_c) _c(blk_ht[i].key);
                blk_ht[i].key = BLK_HT_EMPTY;
            }
        free(blk_ht);
        blk_ht = NULL;
        blk_ht_cap = blk_ht_used = blk_ht_fill = 0;
    }
    if (blk_cfs) { cfs_close(blk_cfs); blk_cfs = NULL; }
    blk_lock_put();
}

/* ═══════════════════════════════════════════════════════════════
   open family
   ═══════════════════════════════════════════════════════════════ */
static int blk_need_mode(int flags) {
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) return 1;
#endif
    return (flags & O_CREAT) != 0;
}

static int blk_memfd_from_str(const char *s) {
    int fd = (int)syscall(SYS_memfd_create, "cfs-sysfs", 0);
    if (fd < 0) return -1;
    size_t n = strlen(s);
    ssize_t w = _w(fd, s, n);
    if (w != (ssize_t)n) { int e = errno; _c(fd); errno = e ? e : EIO; return -1; }
    if (_ls(fd, 0, SEEK_SET) != 0) { int e = errno; _c(fd); errno = e; return -1; }
    return fd;
}

/* Returns a virtual fd (>= 0), or -1.  On -1, *deleg is set when the
 * caller must fall through to the real open/openat. */
static int blk_try_open(int dirfd, const char *p, int flags, int *deleg) {
    *deleg = 0;
    char full[PATH_MAX];
    const char *rp = p;
    int part = 0; uint64_t pstart = 0, psize = 0;
    blk_lock_get();
    int r = blk_resolve_at(dirfd, p, full, sizeof full, &part, &pstart, &psize, &rp);
    if (r < 0) {
        int e = errno ? errno : ENOENT;
        blk_lock_put();
        errno = e;
        return -1;
    }
    if (r == 0) {
        char sc[64];
        if (blk_sysfs_content(rp, sc, sizeof sc)) {
            int mfd = blk_memfd_from_str(sc);
            int e = errno;
            blk_lock_put();
            if (mfd < 0) { errno = e ? e : EIO; return -1; }
            _DBG("OPEN %s -> memfd %d (%s)", rp, mfd, sc);
            return mfd;
        }
        blk_lock_put();
        *deleg = 1;
        return -1;
    }
    int fd = blk_open_placeholder(flags & O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        blk_lock_put();
        errno = e;
        return -1;
    }
    BlkFd nb;
    memset(&nb, 0, sizeof nb);
    nb.key = fd;
    nb.fd_flags = (flags & O_CLOEXEC) ? FD_CLOEXEC : 0;
    nb.part = part;
    nb.pstart = pstart;
    nb.psize = psize;
    if (blk_fd_set_locked(fd, &nb) != 0) {
        int e = errno ? errno : ENOMEM;
        _c(fd);
        blk_lock_put();
        errno = e;
        return -1;
    }
    blk_lock_put();
    _DBG("OPEN %s flags=0x%x → fd=%d part=%d", rp, flags, fd, part);
    return fd;
}

int open(const char *p, int flags, ...) {
    blk_load_real();
    mode_t m = 0;
    if (blk_need_mode(flags)) {
        va_list ap; va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap);
    }
    int deleg = 0;
    int fd = blk_try_open(AT_FDCWD, p, flags, &deleg);
    if (fd >= 0 || !deleg) return fd;
    return _o ? _o(p, flags, m) : (errno = ENOSYS, -1);
}
int open64(const char *p, int flags, ...) {
    blk_load_real();
    mode_t m = 0;
    if (blk_need_mode(flags)) {
        va_list ap; va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap);
    }
    int deleg = 0;
    int fd = blk_try_open(AT_FDCWD, p, flags, &deleg);
    if (fd >= 0 || !deleg) return fd;
    if (_o64) return _o64(p, flags, m);
    return _o ? _o(p, flags, m) : (errno = ENOSYS, -1);
}
int openat(int d, const char *p, int flags, ...) {
    blk_load_real();
    mode_t m = 0;
    if (blk_need_mode(flags)) {
        va_list ap; va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap);
    }
    int deleg = 0;
    int fd = blk_try_open(d, p, flags, &deleg);
    if (fd >= 0 || !deleg) return fd;
    return _oa ? _oa(d, p, flags, m) : (errno = ENOSYS, -1);
}
int openat64(int d, const char *p, int flags, ...) {
    blk_load_real();
    mode_t m = 0;
    if (blk_need_mode(flags)) {
        va_list ap; va_start(ap, flags); m = va_arg(ap, mode_t); va_end(ap);
    }
    int deleg = 0;
    int fd = blk_try_open(d, p, flags, &deleg);
    if (fd >= 0 || !deleg) return fd;
    if (_oa64) return _oa64(d, p, flags, m);
    return _oa ? _oa(d, p, flags, m) : (errno = ENOSYS, -1);
}
int __open_2(const char *p, int f) { return open(p, f, 0); }
int creat(const char *p, mode_t m) { return open(p, O_CREAT|O_WRONLY|O_TRUNC, m); }

/* ═══════════════════════════════════════════════════════════════
   read / pread
   ═══════════════════════════════════════════════════════════════ */
/* A partition device is bounded by its own size, not by the disk's.  Every
 * partition I/O goes through this clamp: without it, a read at offset ==
 * psize returns the neighbouring partition's bytes and a write there writes
 * into it.  The whole-disk fd is left alone — cfs_block_write already
 * refuses past its declared capacity with ENOSPC, and that promise (and its
 * errno) is what the guest sees. */
static size_t blk_clamp(const BlkFd *bf, uint64_t pos, size_t n) {
    if (!bf->part) return n;
    if (pos >= bf->psize) return 0;
    uint64_t left = bf->psize - pos;
    return (uint64_t)n > left ? (size_t)left : n;
}

/* A write past the device capacity — or past the container's physical quota
 * — is a full disk, not an I/O error.  The return code is the direct signal;
 * errno is the backstop for the paths that collapse it into -1 (the dedup
 * append does, and it sets errno on the way out). */
static void blk_wfail(void) { errno = (errno == ENOSPC) ? ENOSPC : EIO; }

/* Scalar locked helpers: callers hold blk_lock and pass a resolved slot. */
static ssize_t blk_pread_locked(int fd, BlkFd *bf, void *buf, size_t n, off_t off) {
    if (off < 0) { errno = EINVAL; return -1; }
    if (n == 0) return 0;
    size_t want = blk_clamp(bf, (uint64_t)off, n);
    if (want == 0) {
        _DBG("PREAD fd=%d off=%lld → 0 (eof)", fd, (long long)off);
        return 0;
    }
    ssize_t nr = cfs_block_read(blk_cfs, buf, want, (off_t)(bf->pstart + (uint64_t)off));
    _DBG("PREAD fd=%d off=%lld n=%zu → %zd", fd, (long long)off, want, nr);
    return nr;
}
static ssize_t blk_pwrite_locked(int fd, BlkFd *bf, const void *buf, size_t n, off_t off) {
    if (off < 0) { errno = EINVAL; return -1; }
    if (n == 0) return 0;
    size_t want = blk_clamp(bf, (uint64_t)off, n);
    _DBG("PWRITE fd=%d off=%lld n=%zu (clamped %zu)", fd, (long long)off, n, want);
    if (want == 0) return 0;
    ssize_t got = cfs_block_write_some(blk_cfs, buf, want, (off_t)(bf->pstart + (uint64_t)off));
    if (got < 0) { blk_wfail(); return -1; }
    return got;
}

ssize_t read(int fd, void *buf, size_t n) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _r(fd, buf, n); }
    if (n == 0) { blk_lock_put(); return 0; }
    off_t start = bf->pos;
    size_t want = blk_clamp(bf, (uint64_t)start, n);
    if (want == 0) {
        blk_lock_put();
        _DBG("READ fd=%d n=%zu off=%lld → 0 (eof)", fd, n, (long long)start);
        return 0;
    }
    ssize_t nr = cfs_block_read(blk_cfs, buf, want, (off_t)(bf->pstart + (uint64_t)start));
    if (nr > 0) bf->pos += nr;
    int e = errno;
    blk_lock_put();
    if (nr < 0) errno = e;
    _DBG("READ fd=%d n=%zu off=%lld → %zd", fd, want, (long long)start, nr);
    return nr;
}
ssize_t pread(int fd, void *buf, size_t n, off_t off) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _pr(fd, buf, n, off); }
    ssize_t nr = blk_pread_locked(fd, bf, buf, n, off);
    int e = errno;
    blk_lock_put();
    if (nr < 0) errno = e;
    return nr;
}
ssize_t pread64(int fd, void *b, size_t n, off_t o) { return pread(fd, b, n, o); }

/* ═══════════════════════════════════════════════════════════════
   write / pwrite
   ═══════════════════════════════════════════════════════════════ */
ssize_t write(int fd, const void *buf, size_t n) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _w(fd, buf, n); }
    if (n == 0) { blk_lock_put(); return 0; }
    off_t start = bf->pos;
    size_t want = blk_clamp(bf, (uint64_t)start, n);
    _DBG("WRITE fd=%d n=%zu off=%lld (clamped %zu)", fd, n, (long long)start, want);
    if (want == 0) { blk_lock_put(); return 0; }
    ssize_t got = cfs_block_write_some(blk_cfs, buf, want,
                                       (off_t)(bf->pstart + (uint64_t)start));
    if (got < 0) {
        blk_wfail();
        int e = errno;
        blk_lock_put();
        errno = e;
        return -1;
    }
    bf->pos += got;
    blk_lock_put();
    return got;
}
ssize_t pwrite(int fd, const void *buf, size_t n, off_t off) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _pw(fd, buf, n, off); }
    ssize_t got = blk_pwrite_locked(fd, bf, buf, n, off);
    int e = errno;
    blk_lock_put();
    if (got < 0) errno = e;
    return got;
}
ssize_t pwrite64(int fd, const void *b, size_t n, off_t o) { return pwrite(fd, b, n, o); }

/* ── vector I/O ───────────────────────────────────────────────────
 * These are separate libc entry points: interposing pread()/pwrite() does
 * not cover a caller that reaches the kernel through preadv()/pwritev().
 * QEMU's block layer is exactly such a caller (qemu_preadv/qemu_pwritev),
 * so a device that only implements the scalar forms opens and sizes itself
 * but every actual request fails.  Serve each iovec through the locked
 * scalar helpers so offsets, partition clamping and short-write accounting
 * stay in one place. */
static ssize_t blk_preadv_locked(int fd, BlkFd *bf, const struct iovec *iov,
                                 int iovcnt, off_t off) {
    if (off < 0 || iovcnt < 0 || iovcnt > IOV_MAX) { errno = EINVAL; return -1; }
    ssize_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (!iov[i].iov_len) continue;
        ssize_t n = blk_pread_locked(fd, bf, iov[i].iov_base, iov[i].iov_len, off + total);
        if (n < 0) return total ? total : -1;
        total += n;
        if ((size_t)n < iov[i].iov_len) break;
    }
    return total;
}
static ssize_t blk_pwritev_locked(int fd, BlkFd *bf, const struct iovec *iov,
                                  int iovcnt, off_t off) {
    if (off < 0 || iovcnt < 0 || iovcnt > IOV_MAX) { errno = EINVAL; return -1; }
    ssize_t total = 0;
    for (int i = 0; i < iovcnt; i++) {
        if (!iov[i].iov_len) continue;
        ssize_t n = blk_pwrite_locked(fd, bf, iov[i].iov_base, iov[i].iov_len, off + total);
        if (n < 0) return total ? total : -1;
        total += n;
        if ((size_t)n < iov[i].iov_len) break;
    }
    return total;
}
ssize_t preadv(int fd, const struct iovec *iov, int iovcnt, off_t off) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _pv(fd, iov, iovcnt, off); }
    ssize_t n = blk_preadv_locked(fd, bf, iov, iovcnt, off);
    int e = errno;
    blk_lock_put();
    if (n < 0) errno = e;
    return n;
}
ssize_t preadv64(int fd, const struct iovec *iov, int iovcnt, off_t off) {
    return preadv(fd, iov, iovcnt, off);
}
ssize_t pwritev(int fd, const struct iovec *iov, int iovcnt, off_t off) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _pwv(fd, iov, iovcnt, off); }
    ssize_t n = blk_pwritev_locked(fd, bf, iov, iovcnt, off);
    int e = errno;
    blk_lock_put();
    if (n < 0) errno = e;
    return n;
}
ssize_t pwritev64(int fd, const struct iovec *iov, int iovcnt, off_t off) {
    return pwritev(fd, iov, iovcnt, off);
}
ssize_t preadv2(int fd, const struct iovec *iov, int iovcnt, off_t off,
                int flags) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _pv2(fd, iov, iovcnt, off, flags); }
    ssize_t n = blk_preadv_locked(fd, bf, iov, iovcnt, off);
    int e = errno;
    blk_lock_put();
    if (n < 0) errno = e;
    return n;
}
ssize_t pwritev2(int fd, const struct iovec *iov, int iovcnt, off_t off,
                 int flags) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _pwv2(fd, iov, iovcnt, off, flags); }
    ssize_t n = blk_pwritev_locked(fd, bf, iov, iovcnt, off);
    int e = errno;
    blk_lock_put();
    if (n < 0) errno = e;
    return n;
}

/* ═══════════════════════════════════════════════════════════════
   close / lseek
   ═══════════════════════════════════════════════════════════════ */
int close(int fd) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _c(fd); }
    blk_fd_delete_locked(fd);
    int r = _c(fd);              /* release the real placeholder */
    int e = errno;
    blk_lock_put();
    if (r < 0) errno = e;
    _DBG("CLOSE fd=%d", fd);
    return r;
}
off_t lseek(int fd, off_t off, int whence) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _ls(fd, off, whence); }
    uint64_t sz = bf->part ? bf->psize : cfs_block_size(blk_cfs);
    off_t np;
    switch (whence) {
    case SEEK_SET: np = off; break;
    case SEEK_CUR: np = bf->pos + off; break;
    case SEEK_END: np = (off_t)sz + off; break;
    default: blk_lock_put(); errno = EINVAL; return (off_t)-1;
    }
    if (np < 0) { blk_lock_put(); errno = EINVAL; return (off_t)-1; }
    bf->pos = np;
    blk_lock_put();
    _DBG("LSEEK fd=%d off=%lld whence=%d → %lld (sz=%llu)", fd,
         (long long)off, whence, (long long)np, (unsigned long long)sz);
    return np;
}
off_t lseek64(int fd, off_t o, int w) { return lseek(fd, o, w); }

/* ═══════════════════════════════════════════════════════════════
   ioctl
   ═══════════════════════════════════════════════════════════════ */
/* glibc declares the request as unsigned long, musl as int — match whichever
 * this is, or the definition conflicts with the header's prototype. */
#if defined(__GLIBC__)
int ioctl(int fd, unsigned long req, ...) {
#else
int ioctl(int fd, int req, ...) {
#endif
    blk_load_real();
    va_list ap; va_start(ap, req); void *a = va_arg(ap, void*); va_end(ap);
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _io(fd, req, a); }
    _DBG("IOCTL fd=%d req=0x%x", fd, (unsigned)req);
    int rc = 0;
    uint64_t sz = bf->part ? bf->psize : cfs_block_size(blk_cfs);
    switch ((unsigned)req) {
    case BLKGETSIZE64: *(uint64_t*)a = sz;
        _DBG("  BLKGETSIZE64 = %llu", (unsigned long long)sz); rc = 0; break;
    case BLKSSZGET: *(int*)a = blk_ssz; rc = 0; break;
    case BLKBSZGET: *(int*)a = 4096; rc = 0; break;
    case BLKGETSIZE: *(unsigned long*)a = (unsigned long)(sz / (uint64_t)blk_ssz); rc = 0; break;
    case BLKIOMIN: *(unsigned int*)a = (unsigned int)blk_ssz; rc = 0; break;
    case BLKIOOPT: *(unsigned int*)a = 4096; rc = 0; break;
    case BLKALIGNOFF: *(int*)a = 0; rc = 0; break;
    case 0x125E: /*BLKROGET*/ *(int*)a = 0; rc = 0; break;
    case 0x125F: /*BLKRRPART — drop the parsed partition cache and re-read it
                    from the device on next use.  This used to reopen the
                    container to pick up an external writer's appended
                    blocks, but a container now takes one writer at a time
                    (see cfs_lock), so no external writer can exist and the
                    in-memory table is already current.  The reopen had also
                    become self-defeating: flock conflicts between two
                    descriptors in the same process, so the hook locked
                    itself out of its own container. */
        if (bf->part != 0) { rc = -1; errno = EINVAL; break; }
        cfs_part_invalidate(blk_cfs);
        _DBG("  BLKRRPART: partition cache dropped");
        rc = 0; break;
    case 0x1261: /*BLKFLSBUF*/ rc = 0; break;
    case 0x1277: /*BLKDISCARD — arg is uint64_t range[2] (start, len) bytes;
                    discarded data must read back as zeros */
        {
            uint64_t rng[2];
            memcpy(rng, a, sizeof(rng));
            if (bf->part) {
                if (rng[0] + rng[1] > bf->psize) { rc = -1; errno = EINVAL; break; }
                rng[0] += bf->pstart;
            }
            if (rng[0] + rng[1] > cfs_block_size(blk_cfs)) { rc = -1; errno = EINVAL; break; }
            static uint8_t zbuf[4096];
            uint64_t off = rng[0], left = rng[1];
            rc = 0;
            while (left > 0) {
                size_t n = left > sizeof(zbuf) ? sizeof(zbuf) : (size_t)left;
                if (cfs_block_write(blk_cfs, zbuf, n, (off_t)off) != 0) { rc = -1; errno = EIO; break; }
                off += n; left -= n;
            }
            break;
        }
    case HDIO_GETGEO: {
        struct hd_geometry *g = a;
        uint64_t sectors = sz / 512;
        g->heads = 255;
        g->sectors = 63;
        g->cylinders = (unsigned short)(sectors / (255ULL * 63ULL));
        g->start = (unsigned long)(bf->part ? bf->pstart / 512 : 0);
        rc = 0; break;
    }
    case HDIO_GET_IDENTITY: {
        /* ATA identify block: serial @20, firmware @46, model @54,
         * all space-padded to fixed widths.  The model comes from the
         * container's own disk identity, so an image declared as an SD card
         * reports itself as one. */
        unsigned char *id = a;
        CfsDiskAttrs da;
        const char *model = "CFS VIRTUAL DISK";
        if (blk_cfs && cfs_disk_get(blk_cfs, &da) == 0) model = da.model;
        memset(id, 0, 512);
        memset(id + 20, ' ', 20);
        memcpy(id + 20, "CFS0001", 7);
        memset(id + 46, ' ', 8);
        memcpy(id + 46, "v3.1", 4);
        memset(id + 54, ' ', 40);
        size_t ml = strlen(model);
        if (ml > 40) ml = 40;
        memcpy(id + 54, model, ml);
        rc = 0; break;
    }
    default: errno = ENOTTY; rc = -1; break;
    }
    int e = errno;
    blk_lock_put();
    if (rc < 0) errno = e;
    return rc;
}

/* ═══════════════════════════════════════════════════════════════
   stat / fstat / fstatat and their 64-bit entry points
   ═══════════════════════════════════════════════════════════════ */
static void blk_fill_bdev_stat(struct stat *st, int part, uint64_t psize) {
    memset(st, 0, sizeof(*st));
    st->st_mode    = S_IFBLK | 0660;
    st->st_rdev    = makedev(252, part);
    st->st_size    = (off_t)psize;
    st->st_blksize = 4096;
    st->st_blocks  = (st->st_size + 511) / 512;
}
static void blk_fill_reg_stat(struct stat *st, size_t sz) {
    memset(st, 0, sizeof(*st));
    st->st_mode    = S_IFREG | 0444;
    st->st_size    = (off_t)sz;
    st->st_blksize = 4096;
    st->st_blocks  = 1;
}

/* Returns 1 = filled values (ours), 0 = not ours, -1 = error (errno set).
 * Caller holds blk_lock. */
static int blk_stat_resolve_locked(int dirfd, const char *p, int flags,
                                   int *part, uint64_t *psize,
                                   int *is_reg, size_t *reg_len) {
    (void)flags;
    char full[PATH_MAX];
    const char *rp = p;
    uint64_t pstart = 0;
    int r = blk_resolve_at(dirfd, p, full, sizeof full, part, &pstart, psize, &rp);
    if (r > 0) { *is_reg = 0; return 1; }
    if (r < 0) { if (!errno) errno = ENOENT; return -1; }
    char sc[64];
    if (blk_sysfs_content(rp, sc, sizeof sc)) {
        *is_reg = 1;
        *reg_len = strlen(sc);
        return 1;
    }
    return 0;
}

int fstat(int fd, struct stat *st) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _fs(fd, st); }
    int part = bf->part;
    uint64_t psize = bf->part ? bf->psize : cfs_block_size(blk_cfs);
    blk_lock_put();
    blk_fill_bdev_stat(st, part, psize);
    _DBG("FSTAT fd=%d size=%lld mode=0%o part=%d", fd,
         (long long)st->st_size, st->st_mode, part);
    return 0;
}
int stat(const char *p, struct stat *st) {
    blk_load_real();
    int part = 0, is_reg = 0; uint64_t psize = 0; size_t rsz = 0;
    blk_lock_get();
    int r = blk_stat_resolve_locked(AT_FDCWD, p, 0, &part, &psize, &is_reg, &rsz);
    int e = errno;
    blk_lock_put();
    if (r > 0) {
        if (is_reg) blk_fill_reg_stat(st, rsz);
        else blk_fill_bdev_stat(st, part, psize);
        _DBG("STAT %s size=%lld mode=0%o part=%d", p, (long long)st->st_size,
             st->st_mode, is_reg ? 0 : part);
        return 0;
    }
    if (r < 0) { errno = e; return -1; }
    if (!_st) { errno = ENOSYS; return -1; }
    return _st(p, st);
}
int lstat(const char *p, struct stat *st) {
    blk_load_real();
    int part = 0, is_reg = 0; uint64_t psize = 0; size_t rsz = 0;
    blk_lock_get();
    int r = blk_stat_resolve_locked(AT_FDCWD, p, AT_SYMLINK_NOFOLLOW,
                                    &part, &psize, &is_reg, &rsz);
    int e = errno;
    blk_lock_put();
    if (r > 0) {
        if (is_reg) blk_fill_reg_stat(st, rsz);
        else blk_fill_bdev_stat(st, part, psize);
        return 0;
    }
    if (r < 0) { errno = e; return -1; }
    if (!_lst) { errno = ENOSYS; return -1; }
    return _lst(p, st);
}
int fstatat(int dirfd, const char *p, struct stat *st, int flags) {
    blk_load_real();
    if (p && !p[0] && (flags & AT_EMPTY_PATH)) return fstat(dirfd, st);
    int part = 0, is_reg = 0; uint64_t psize = 0; size_t rsz = 0;
    blk_lock_get();
    int r = blk_stat_resolve_locked(dirfd, p, flags, &part, &psize, &is_reg, &rsz);
    int e = errno;
    blk_lock_put();
    if (r > 0) {
        if (is_reg) blk_fill_reg_stat(st, rsz);
        else blk_fill_bdev_stat(st, part, psize);
        return 0;
    }
    if (r < 0) { errno = e; return -1; }
    if (_fstatat) return _fstatat(dirfd, p, st, flags);
    if (dirfd == AT_FDCWD) {
        if (flags & AT_SYMLINK_NOFOLLOW) return _lst ? _lst(p, st) : (errno = ENOSYS, -1);
        return _st ? _st(p, st) : (errno = ENOSYS, -1);
    }
    errno = ENOSYS;
    return -1;
}

#if defined(__GLIBC__)
static void blk_fill_bdev_stat64(struct stat64 *st, int part, uint64_t psize) {
    memset(st, 0, sizeof(*st));
    st->st_mode    = S_IFBLK | 0660;
    st->st_rdev    = makedev(252, part);
    st->st_size    = (off_t)psize;
    st->st_blksize = 4096;
    st->st_blocks  = (st->st_size + 511) / 512;
}
static void blk_fill_reg_stat64(struct stat64 *st, size_t sz) {
    memset(st, 0, sizeof(*st));
    st->st_mode    = S_IFREG | 0444;
    st->st_size    = (off_t)sz;
    st->st_blksize = 4096;
    st->st_blocks  = 1;
}
static void blk_copy_stat_to64(const struct stat *a, struct stat64 *b) {
    memset(b, 0, sizeof(*b));
    b->st_dev = a->st_dev;
    b->st_ino = a->st_ino;
    b->st_nlink = a->st_nlink;
    b->st_mode = a->st_mode;
    b->st_uid = a->st_uid;
    b->st_gid = a->st_gid;
    b->st_rdev = a->st_rdev;
    b->st_size = a->st_size;
    b->st_blksize = a->st_blksize;
    b->st_blocks = a->st_blocks;
    b->st_atim = a->st_atim;
    b->st_mtim = a->st_mtim;
    b->st_ctim = a->st_ctim;
}
int fstat64(int fd, struct stat64 *st) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) {
        blk_lock_put();
        if (_fstat64) return _fstat64(fd, st);
        struct stat tmp;
        int r = _fs(fd, &tmp);
        if (r == 0) blk_copy_stat_to64(&tmp, st);
        return r;
    }
    int part = bf->part;
    uint64_t psize = bf->part ? bf->psize : cfs_block_size(blk_cfs);
    blk_lock_put();
    blk_fill_bdev_stat64(st, part, psize);
    return 0;
}
int stat64(const char *p, struct stat64 *st) {
    blk_load_real();
    int part = 0, is_reg = 0; uint64_t psize = 0; size_t rsz = 0;
    blk_lock_get();
    int r = blk_stat_resolve_locked(AT_FDCWD, p, 0, &part, &psize, &is_reg, &rsz);
    int e = errno;
    blk_lock_put();
    if (r > 0) {
        if (is_reg) blk_fill_reg_stat64(st, rsz);
        else blk_fill_bdev_stat64(st, part, psize);
        return 0;
    }
    if (r < 0) { errno = e; return -1; }
    if (_stat64) return _stat64(p, st);
    struct stat tmp;
    int rc = _st(p, &tmp);
    if (rc == 0) blk_copy_stat_to64(&tmp, st);
    return rc;
}
int lstat64(const char *p, struct stat64 *st) {
    blk_load_real();
    int part = 0, is_reg = 0; uint64_t psize = 0; size_t rsz = 0;
    blk_lock_get();
    int r = blk_stat_resolve_locked(AT_FDCWD, p, AT_SYMLINK_NOFOLLOW,
                                    &part, &psize, &is_reg, &rsz);
    int e = errno;
    blk_lock_put();
    if (r > 0) {
        if (is_reg) blk_fill_reg_stat64(st, rsz);
        else blk_fill_bdev_stat64(st, part, psize);
        return 0;
    }
    if (r < 0) { errno = e; return -1; }
    if (_lst64) return _lst64(p, st);
    struct stat tmp;
    int rc = _lst(p, &tmp);
    if (rc == 0) blk_copy_stat_to64(&tmp, st);
    return rc;
}
int fstatat64(int dirfd, const char *p, struct stat64 *st, int flags) {
    blk_load_real();
    if (p && !p[0] && (flags & AT_EMPTY_PATH)) return fstat64(dirfd, st);
    int part = 0, is_reg = 0; uint64_t psize = 0; size_t rsz = 0;
    blk_lock_get();
    int r = blk_stat_resolve_locked(dirfd, p, flags, &part, &psize, &is_reg, &rsz);
    int e = errno;
    blk_lock_put();
    if (r > 0) {
        if (is_reg) blk_fill_reg_stat64(st, rsz);
        else blk_fill_bdev_stat64(st, part, psize);
        return 0;
    }
    if (r < 0) { errno = e; return -1; }
    if (_fstatat64) return _fstatat64(dirfd, p, st, flags);
    struct stat tmp;
    int rc = fstatat(dirfd, p, &tmp, flags);
    if (rc == 0) blk_copy_stat_to64(&tmp, st);
    return rc;
}
#endif

int __xstat(int v, const char *p, struct stat *s)   { (void)v; return stat(p, s); }
int __xstat64(int v, const char *p, struct stat *s)  { (void)v; return stat(p, s); }
int __lxstat(int v, const char *p, struct stat *s)   { (void)v; return lstat(p, s); }
int __lxstat64(int v, const char *p, struct stat *s) { (void)v; return lstat(p, s); }
int __fxstat(int v, int fd, struct stat *s)          { (void)v; return fstat(fd, s); }
int __fxstat64(int v, int fd, struct stat *s)        { (void)v; return fstat(fd, s); }
int __fxstatat(int v, int d, const char *p, struct stat *s, int f) {
    (void)v; return fstatat(d, p, s, f);
}
#if defined(__GLIBC__)
int __fxstatat64(int v, int d, const char *p, struct stat64 *s, int f) {
    (void)v; return fstatat64(d, p, s, f);
}
#endif

/* ═══════════════════════════════════════════════════════════════
   access / fcntl / readlink / realpath
   ═══════════════════════════════════════════════════════════════ */
int access(const char *p, int m) {
    blk_load_real();
    int part = 0; uint64_t pstart = 0, psize = 0;
    blk_lock_get();
    int r = blk_resolve(p, &part, &pstart, &psize);
    int e = errno;
    blk_lock_put();
    if (r > 0) { _DBG("ACCESS %s mode=%d → 0", p, m); return 0; }
    if (r < 0) { errno = e ? e : ENOENT; return -1; }
    return _ac ? _ac(p, m) : (errno = ENOSYS, -1);
}

/* Advisory-lock commands: the container already takes an exclusive lock, so a
 * caller's lock succeeds trivially; F_GETLK must report "not locked" rather
 * than echo the caller's request.  QEMU's image locking is the reason this
 * matters: on a raw device it takes an OFD write lock before opening, and a
 * failure there aborts the drive with "Failed to get shared write lock". */
static int blk_real_fcntl_call(int fd, int cmd, long arg, int is64) {
    if (is64 && _fc64) return _fc64(fd, cmd, arg);
    if (_fc) return _fc(fd, cmd, arg);
    return (int)syscall(SYS_fcntl, fd, cmd, arg);
}

static int blk_fcntl_common(int fd, int cmd, long arg, int is64) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) {
        blk_lock_put();
        if (is64 && _fc64) return _fc64(fd, cmd, arg);
        if (_fc) return _fc(fd, cmd, arg);
        errno = ENOSYS;
        return -1;
    }
    int r = 0, e = 0;
    switch (cmd) {
    case F_DUPFD:
    case F_DUPFD_CLOEXEC: {
        BlkFd copy = *bf;
        copy.fd_flags = (cmd == F_DUPFD_CLOEXEC) ? FD_CLOEXEC : 0;
        if (blk_ht_reserve_locked(1) != 0) { r = -1; e = ENOMEM; break; }
        int nfd = blk_real_fcntl_call(fd, cmd, (long)(int)arg, is64);
        if (nfd < 0) { r = -1; e = errno; break; }
        copy.key = nfd;
        if (blk_fd_set_locked(nfd, &copy) != 0) {
            e = errno ? errno : ENOMEM;
            _c(nfd);
            r = -1;
            break;
        }
        _DBG("FCNTL DUP fd=%d cmd=%d → %d", fd, cmd, nfd);
        r = nfd;
        break;
    }
    case F_GETFD:
        r = (int)(bf->fd_flags & FD_CLOEXEC);
        break;
    case F_SETFD: {
        unsigned char nf = ((int)arg & FD_CLOEXEC) ? FD_CLOEXEC : 0;
        int rr = blk_real_fcntl_call(fd, F_SETFD, (long)nf, is64);
        if (rr == 0) bf->fd_flags = nf;
        else e = errno;
        r = rr;
        break;
    }
    case F_GETLK:
    case F_OFD_GETLK: {
        struct flock *fl = (struct flock *)(uintptr_t)arg;
        if (fl) fl->l_type = F_UNLCK;
        r = 0;
        break;
    }
    case F_SETLK:
    case F_SETLKW:
    case F_OFD_SETLK:
    case F_OFD_SETLKW:
        r = 0;
        break;
    case F_GETFL:
        r = O_RDWR;
        break;
    case F_SETFL:
        r = 0;
        break;
    default:
        r = -1;
        e = EINVAL;
        break;
    }
    blk_lock_put();
    if (r < 0 && e) errno = e;
    _DBG("FCNTL%s fd=%d cmd=%d → %d", is64 ? "64" : "", fd, cmd, r);
    return r;
}
int fcntl(int fd, int cmd, ...) {
    va_list ap; va_start(ap, cmd); long arg = va_arg(ap, long); va_end(ap);
    return blk_fcntl_common(fd, cmd, arg, 0);
}
/* glibc can route fcntl() to the 64-bit off_t entry point; a preload that
 * defines only fcntl() then misses the lock commands QEMU sends. */
int fcntl64(int fd, int cmd, ...) {
    va_list ap; va_start(ap, cmd); long arg = va_arg(ap, long); va_end(ap);
    return blk_fcntl_common(fd, cmd, arg, 1);
}
ssize_t readlink(const char *p, char *b, size_t n) {
    blk_load_real();
    int part = 0; uint64_t pstart = 0, psize = 0;
    blk_lock_get();
    int r = blk_resolve(p, &part, &pstart, &psize);
    int e = errno;
    if (r > 0) {
        /* readlink(path, buf, 0) is EINVAL; n - 1 below would wrap to
         * SIZE_MAX and memcpy() the device name over the caller's stack. */
        if (n == 0) { blk_lock_put(); errno = EINVAL; return -1; }
        size_t l = strlen(blk_dev); if (l >= n) l = n - 1;
        memcpy(b, blk_dev, l); b[l] = 0;
        blk_lock_put();
        _DBG("READLINK %s → '%s'", p, b);
        return (ssize_t)l;
    }
    blk_lock_put();
    if (r < 0) { errno = e ? e : ENOENT; return -1; }
    return _rl ? _rl(p, b, n) : (errno = ENOSYS, -1);
}
char *realpath(const char *p, char *r) {
    blk_load_real();
    int part = 0; uint64_t pstart = 0, psize = 0;
    blk_lock_get();
    int rc = blk_resolve(p, &part, &pstart, &psize);
    int e = errno;
    if (rc > 0) {
        char tmp[PATH_MAX];
        strncpy(tmp, blk_dev, sizeof tmp - 1); tmp[sizeof tmp - 1] = 0;
        blk_lock_put();
        _DBG("REALPATH %s → '%s'", p, tmp);
        if (r) { strncpy(r, tmp, PATH_MAX - 1); r[PATH_MAX - 1] = 0; return r; }
        return strdup(tmp);
    }
    blk_lock_put();
    if (rc < 0) { errno = e ? e : ENOENT; return NULL; }
    if (!_rp) { errno = ENOSYS; return NULL; }
    return _rp(p, r);
}

/* ═══════════════════════════════════════════════════════════════
   fd duplication / misc
   ═══════════════════════════════════════════════════════════════ */
int dup(int oldfd) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(oldfd);
    if (!bf) { blk_lock_put(); return _du(oldfd); }
    BlkFd copy = *bf;
    copy.fd_flags = 0;                 /* dup clears FD_CLOEXEC */
    if (blk_ht_reserve_locked(1) != 0) {
        blk_lock_put();
        errno = ENOMEM;
        return -1;
    }
    int fd = _du(oldfd);               /* duplicate the real placeholder */
    if (fd < 0) { int e = errno; blk_lock_put(); errno = e; return -1; }
    copy.key = fd;
    if (blk_fd_set_locked(fd, &copy) != 0) {
        int e = errno ? errno : ENOMEM;
        _c(fd);
        blk_lock_put();
        errno = e;
        return -1;
    }
    blk_lock_put();
    _DBG("DUP %d → %d", oldfd, fd);
    return fd;
}
int dup2(int oldfd, int newfd) {
    blk_load_real();
    blk_lock_get();
    BlkFd *src = blk_fd_get_locked(oldfd);
    if (!src) {
        /* Normal dup2: if newfd is a live virtual slot, a successful dup2
         * replaces its kernel placeholder with the real descriptor, so the
         * virtual entry must be removed. */
        if (!blk_fd_get_locked(newfd)) {
            blk_lock_put();
            return _d2(oldfd, newfd);
        }
        int r = _d2(oldfd, newfd);
        int e = errno;
        if (r >= 0) blk_fd_delete_locked(newfd);
        blk_lock_put();
        if (r < 0) errno = e;
        return r;
    }
    if (oldfd == newfd) { blk_lock_put(); return newfd; }
    BlkFd copy = *src;
    copy.fd_flags = 0;                 /* dup2 clears FD_CLOEXEC */
    if (blk_ht_reserve_locked(1) != 0) {
        blk_lock_put();
        errno = ENOMEM;
        return -1;
    }
    int r = _d2(oldfd, newfd);         /* dup the placeholder onto newfd */
    if (r < 0) { int e = errno; blk_lock_put(); errno = e; return -1; }
    copy.key = newfd;
    if (blk_fd_set_locked(newfd, &copy) != 0) {
        int e = errno ? errno : ENOMEM;
        blk_fd_delete_locked(newfd);
        _c(newfd);
        blk_lock_put();
        errno = e;
        return -1;
    }
    blk_lock_put();
    _DBG("DUP2 %d %d", oldfd, newfd);
    return newfd;
}
int fsync(int fd) {
    blk_load_real();
    blk_lock_get();
    int virt = blk_fd_get_locked(fd) != NULL;
    blk_lock_put();
    if (virt) return 0;
    return _sy ? _sy(fd) : (errno = ENOSYS, -1);
}
int fdatasync(int fd) {
    blk_load_real();
    blk_lock_get();
    int virt = blk_fd_get_locked(fd) != NULL;
    blk_lock_put();
    if (virt) return 0;
    if (_dsy) return _dsy(fd);
    if (_sy) return _sy(fd);
    errno = ENOSYS;
    return -1;
}
void sync(void) {}
int fallocate(int fd, int mode, off_t o, off_t l) {
    blk_load_real();
    blk_lock_get();
    int virt = blk_fd_get_locked(fd) != NULL;
    blk_lock_put();
    if (!virt) return _fa ? _fa(fd, mode, o, l) : (errno = ENOSYS, -1);
    _DBG("FALLOCATE fd=%d off=%lld len=%lld → 0", fd, (long long)o, (long long)l);
    return 0;
}
int statfs(const char *p, struct statfs *s) {
    blk_load_real();
    int part = 0; uint64_t pstart = 0, psize = 0;
    blk_lock_get();
    int r = blk_resolve(p, &part, &pstart, &psize);
    int e = errno;
    if (r > 0) {
        memset(s, 0, sizeof(*s)); s->f_type = 0xEF53; s->f_bsize = 4096;
        s->f_blocks = psize >> 12; s->f_bfree = s->f_blocks / 2;
        s->f_bavail = s->f_blocks / 2; s->f_files = 1 << 20; s->f_ffree = 1 << 19; s->f_namelen = 255;
        blk_lock_put();
        return 0;
    }
    blk_lock_put();
    if (r < 0) { errno = e ? e : ENOENT; return -1; }
    return _sfs ? _sfs(p, s) : (errno = ENOSYS, -1);
}
int fstatfs(int fd, struct statfs *s) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) { blk_lock_put(); return _fsfs ? _fsfs(fd, s) : (errno = ENOSYS, -1); }
    uint64_t psize = bf->part ? bf->psize : cfs_block_size(blk_cfs);
    blk_lock_put();
    memset(s, 0, sizeof(*s)); s->f_type = 0xEF53; s->f_bsize = 4096;
    s->f_blocks = psize >> 12;
    s->f_bfree = s->f_blocks / 2;
    s->f_bavail = s->f_blocks / 2; s->f_files = 1 << 20; s->f_ffree = 1 << 19; s->f_namelen = 255;
    return 0;
}
void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off) {
    blk_load_real();
    blk_lock_get();
    BlkFd *bf = blk_fd_get_locked(fd);
    if (!bf) {
        blk_lock_put();
        return _mm ? _mm(addr, len, prot, flags, fd, off)
                   : (errno = ENOSYS, MAP_FAILED);
    }
    void *p = (void*)syscall(SYS_mmap, addr, len, PROT_READ|PROT_WRITE,
                             MAP_ANONYMOUS|MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED) {
        int e = errno;
        blk_lock_put();
        errno = e;
        return p;
    }
    /* Same boundary as read(2): the anonymous mapping is already zeroed, so
     * only the in-partition prefix is filled. */
    size_t want = blk_clamp(bf, (uint64_t)off, len);
    if (want) cfs_block_read(blk_cfs, p, want, (off_t)(bf->pstart + (uint64_t)off));
    blk_lock_put();
    if (!(prot & PROT_WRITE)) syscall(SYS_mprotect, p, len, prot);
    return p;
}
int munmap(void *addr, size_t len) {
    blk_load_real();
    if (!_mu) { errno = ENOSYS; return -1; }
    return _mu(addr, len);
}
