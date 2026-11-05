/* preload_probe — exercise the LD_PRELOAD hook through ordinary libc calls,
 * in one process.  Shell redirection cannot be used for this: bash's dup2 of
 * a virtual fd only updates the preload table, so the kernel fd a child
 * inherits is the real stdout (see the README's mount-path notes).
 *
 *   usage: preload_probe write PATH TEXT          O_CREAT|O_TRUNC write
 *          preload_probe append PATH TEXT         O_APPEND write (must exist)
 *          preload_probe append-pos PATH          print the O_APPEND offset
 *          preload_probe write-keep PATH TEXT     O_WRONLY write, no truncate
 *          preload_probe open-missing PATH        O_RDONLY, print "open:-1:ENOENT"
 *          preload_probe write-missing PATH TEXT  O_WRONLY without O_CREAT
 *          preload_probe exit-dirty PATH TEXT     write, exit without close
 *          preload_probe close-fail PATH TEXT     write, report the close result
 *          preload_probe read  PATH               print the byte count
 *          preload_probe stat  PATH               print size and mtime
 *
 * Every failure prints a single "op:rc:errno" line so a shell test can
 * assert on both the call and errno without parsing strerror text. */
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>

static int fail(const char *op) {
    printf("%s:-1:%d\n", op, errno);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s write|append|append-pos|write-keep|"
                "open-missing|write-missing|exit-dirty|close-fail|read|stat "
                "PATH [TEXT]\n", argv[0]);
        return 2;
    }

    if (!strcmp(argv[1], "write")) {
        if (argc < 4) return 2;
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return fail("open");
        size_t n = strlen(argv[3]);
        if (write(fd, argv[3], n) != (ssize_t)n) { close(fd); return fail("write"); }
        if (close(fd) != 0) return fail("close");
        return 0;
    }
    if (!strcmp(argv[1], "append")) {
        if (argc < 4) return 2;
        int fd = open(argv[2], O_WRONLY | O_APPEND);
        if (fd < 0) return fail("open");
        size_t n = strlen(argv[3]);
        if (write(fd, argv[3], n) != (ssize_t)n) { close(fd); return fail("write"); }
        if (close(fd) != 0) return fail("close");
        return 0;
    }
    if (!strcmp(argv[1], "append-pos")) {
        int fd = open(argv[2], O_WRONLY | O_APPEND);
        if (fd < 0) return fail("open");
        off_t pos = lseek(fd, 0, SEEK_CUR);
        close(fd);
        if (pos < 0) return fail("lseek");
        printf("%lld\n", (long long)pos);
        return 0;
    }
    if (!strcmp(argv[1], "write-keep")) {
        if (argc < 4) return 2;
        int fd = open(argv[2], O_WRONLY);          /* no O_TRUNC */
        if (fd < 0) return fail("open");
        size_t n = strlen(argv[3]);
        if (write(fd, argv[3], n) != (ssize_t)n) { close(fd); return fail("write"); }
        if (close(fd) != 0) return fail("close");
        return 0;
    }
    if (!strcmp(argv[1], "open-missing")) {
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) return fail("open");
        close(fd);
        printf("open:%d\n", fd);
        return 0;
    }
    if (!strcmp(argv[1], "write-missing")) {
        if (argc < 4) return 2;
        int fd = open(argv[2], O_WRONLY);          /* no O_CREAT */
        if (fd < 0) return fail("open");
        close(fd);
        printf("open:%d\n", fd);
        return 0;
    }
    if (!strcmp(argv[1], "exit-dirty")) {
        if (argc < 4) return 2;
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return fail("open");
        size_t n = strlen(argv[3]);
        if (write(fd, argv[3], n) != (ssize_t)n) return fail("write");
        /* Deliberately no close(): the hook's destructor has to flush. */
        return 0;
    }
    if (!strcmp(argv[1], "close-fail")) {
        if (argc < 4) return 2;
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return fail("open");
        size_t n = strlen(argv[3]);
        if (write(fd, argv[3], n) != (ssize_t)n) { close(fd); return fail("write"); }
        errno = 0;
        int rc = close(fd);
        printf("close:%d:%d\n", rc, rc == 0 ? 0 : errno);
        return rc == 0 ? 0 : 1;
    }
    if (!strcmp(argv[1], "read")) {
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) return fail("open");
        char b[65536]; ssize_t n; size_t total = 0;
        while ((n = read(fd, b, sizeof b)) > 0) total += (size_t)n;
        close(fd);
        printf("%zu\n", total);
        return 0;
    }
    if (!strcmp(argv[1], "stat")) {
        struct stat st;
        if (stat(argv[2], &st) != 0) return fail("stat");
        printf("%llu %llu\n", (unsigned long long)st.st_size,
               (unsigned long long)st.st_mtime);
        return 0;
    }
    return 2;
}
