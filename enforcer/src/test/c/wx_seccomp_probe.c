/*
 * Zero-JVM seccomp W^X probe.
 *
 * Reads a raw classic BPF program (`struct sock_filter[]` in host endianness)
 * from the file given as argv[1], installs it via prctl(PR_SET_NO_NEW_PRIVS)
 * and seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog), and verifies that:
 *   1. Anonymous PROT_READ|PROT_WRITE mmap() succeeds (W^X non-exec allowed).
 *   2. Anonymous PROT_READ|PROT_WRITE|PROT_EXEC mmap() fails with EPERM.
 *   3. Anonymous PROT_READ|PROT_EXEC mmap() fails with EPERM (strict W^X).
 *   4. mprotect(..., PROT_READ|PROT_EXEC) fails with EPERM.
 *   5. personality(READ_IMPLIES_EXEC) fails with EPERM.
 *
 * Lives outside enforcer/native/ so confinedLaneFingerprint stays untouched.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef READ_IMPLIES_EXEC
#define READ_IMPLIES_EXEC 0x0400000UL
#endif

static int fail(const char *msg, int err) {
    fprintf(stderr, "wx_seccomp_probe FAIL: %s (errno=%d)\n", msg, err);
    return 1;
}

static struct sock_filter *read_filter(const char *path, size_t *out_count) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fail("open filter file", errno);
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        fail("fstat filter file", err);
        return NULL;
    }
    if (st.st_size <= 0 || (st.st_size % (off_t)sizeof(struct sock_filter)) != 0) {
        close(fd);
        fail("filter size is not a positive multiple of sizeof(struct sock_filter)", EINVAL);
        return NULL;
    }
    size_t size = (size_t)st.st_size;
    size_t count = size / sizeof(struct sock_filter);
    if (count > BPF_MAXINSNS) {
        close(fd);
        fail("filter exceeds BPF_MAXINSNS", E2BIG);
        return NULL;
    }
    struct sock_filter *insns = (struct sock_filter *)malloc(size);
    if (!insns) {
        close(fd);
        fail("malloc filter buffer", ENOMEM);
        return NULL;
    }
    size_t read_total = 0;
    while (read_total < size) {
        ssize_t n = read(fd, ((uint8_t *)insns) + read_total, size - read_total);
        if (n < 0) {
            if (errno == EINTR) continue;
            int err = errno;
            free(insns);
            close(fd);
            fail("read filter file", err);
            return NULL;
        }
        if (n == 0) {
            free(insns);
            close(fd);
            fail("unexpected EOF reading filter file", EIO);
            return NULL;
        }
        read_total += (size_t)n;
    }
    close(fd);
    *out_count = count;
    return insns;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <raw-sock-filter.bin>\n", argv[0]);
        return 2;
    }
    size_t count = 0;
    struct sock_filter *insns = read_filter(argv[1], &count);
    if (!insns) return 1;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        int err = errno;
        free(insns);
        return fail("prctl(PR_SET_NO_NEW_PRIVS)", err);
    }

    struct sock_fprog prog = {
        .len = (unsigned short)count,
        .filter = insns,
    };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
        int err = errno;
        free(insns);
        return fail("seccomp(SECCOMP_SET_MODE_FILTER)", err);
    }
    free(insns);

    /* 1. Non-exec RW mapping must succeed. */
    void *rw = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rw == MAP_FAILED) {
        return fail("mmap(PROT_READ|PROT_WRITE) should succeed", errno);
    }

    /* 2. RWX anonymous mapping must fail with EPERM. */
    void *rwx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rwx != MAP_FAILED || errno != EPERM) {
        return fail("mmap(PROT_READ|PROT_WRITE|PROT_EXEC) did not fail with EPERM", errno);
    }

    /* 3. RX anonymous mapping must fail with EPERM under strict W^X. */
    void *rx = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rx != MAP_FAILED || errno != EPERM) {
        return fail("mmap(PROT_READ|PROT_EXEC) did not fail with EPERM", errno);
    }

    /* 4. mprotect to RX must fail with EPERM. */
    if (mprotect(rw, 4096, PROT_READ | PROT_EXEC) == 0 || errno != EPERM) {
        return fail("mprotect(PROT_READ|PROT_EXEC) did not fail with EPERM", errno);
    }

    /* 5. personality(READ_IMPLIES_EXEC) must fail with EPERM. */
    long pers = syscall(SYS_personality, READ_IMPLIES_EXEC);
    if (pers != -1L || errno != EPERM) {
        return fail("personality(READ_IMPLIES_EXEC) did not fail with EPERM", errno);
    }

    munmap(rw, 4096);
    printf("wx_seccomp_probe OK\n");
    return 0;
}
