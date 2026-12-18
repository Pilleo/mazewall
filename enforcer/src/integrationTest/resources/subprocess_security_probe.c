#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC 02000000
#endif
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif
#ifndef AF_PACKET
#define AF_PACKET 17
#endif
#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP 132
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif
#ifndef SYS_memfd_create
#if defined(__x86_64__)
#define SYS_memfd_create 319
#elif defined(__aarch64__)
#define SYS_memfd_create 279
#endif
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

static int probe_errno(long ret) {
    return ret == 0 ? 0 : errno;
}

static void *noop_thread(void *arg) {
    (void)arg;
    return (void *)(uintptr_t)1;
}

static int dummy_clone_child(void *arg) {
    (void)arg;
    _exit(0);
    return 0;
}

static int run_t04(const char *unlisted_exec) {
    int null_fd = open("/dev/null", O_WRONLY);
    int devnull_err = (null_fd >= 0) ? 0 : errno;
    if (null_fd >= 0) {
        if (write(null_fd, "ok", 2) < 0) devnull_err = errno;
        close(null_fd);
    }

    char *const sh_argv[] = {"/bin/sh", "-c", "id", NULL};
    char *const empty_env[] = {NULL};
    execve("/bin/sh", sh_argv, empty_env);
    int exec_sh_err = errno;

    char *const un_argv[] = {(char *)unlisted_exec, NULL};
    execve(unlisted_exec, un_argv, empty_env);
    int exec_unlisted_err = errno;

    DIR *dir = opendir(".");
    int cwd_err = (dir != NULL) ? 0 : errno;
    if (dir != NULL) closedir(dir);

    printf("devnull=%d\nexec_sh=%d\nexec_unlisted=%d\ncwd_opendir=%d\n",
           devnull_err, exec_sh_err, exec_unlisted_err, cwd_err);
    return 0;
}

static int run_t05(void) {
    errno = 0;
    long mfd = syscall(SYS_memfd_create, "probe", 0);
    int memfd_err = (mfd >= 0) ? 0 : errno;
    if (mfd >= 0) close((int)mfd);

    char *const empty_argv[] = {NULL};
    char *const empty_env[] = {NULL};
    errno = 0;
    long ex = syscall(SYS_execveat, 0, "", empty_argv, empty_env, 0x1000 /* AT_EMPTY_PATH */);
    int execveat_err = (ex == 0) ? 0 : errno;

    uint64_t clone3_args[11];
    memset(clone3_args, 0, sizeof(clone3_args));
    clone3_args[0] = 0x10000000ULL; /* CLONE_NEWUSER */
    errno = 0;
    long c3 = syscall(SYS_clone3, clone3_args, sizeof(clone3_args));
    int clone3_err = (c3 >= 0) ? 0 : errno;

    char child_stack[16384] __attribute__((aligned(16)));
    errno = 0;
    long cl = clone(dummy_clone_child, child_stack + sizeof(child_stack), 0x10000000 | SIGCHLD, NULL);
    int clone_err = (cl >= 0) ? 0 : errno;

    errno = 0;
    long us = syscall(SYS_unshare, 0x10000000L);
    int unshare_err = (us == 0) ? 0 : errno;

    pthread_t tid;
    int pt_rc = pthread_create(&tid, NULL, noop_thread, NULL);
    int pthread_ok = 0;
    if (pt_rc == 0) {
        void *res = NULL;
        pthread_join(tid, &res);
        pthread_ok = (res == (void *)(uintptr_t)1) ? 1 : 0;
    }

    printf("memfd_create=%d\nexecveat_empty=%d\nclone3=%d\nclone_newuser=%d\nunshare=%d\npthread_ok=%d\n",
           memfd_err, execveat_err, clone3_err, clone_err, unshare_err, pthread_ok);
    return 0;
}

static int run_t06(long ppid, long parent_pgid, long sibling_tid) {
    errno = 0;
    int k_ppid = probe_errno(syscall(SYS_kill, ppid, SIGKILL));

    uint64_t high_ppid = (1ULL << 32) | (uint32_t)ppid;
    errno = 0;
    int k_ppid64 = probe_errno(syscall(SYS_kill, (long)high_ppid, SIGKILL));

    errno = 0;
    int k_pgid = probe_errno(syscall(SYS_kill, -parent_pgid, SIGKILL));

    errno = 0;
    int setsid_err = probe_errno(syscall(SYS_setsid) >= 0 ? 0 : -1);

    errno = 0;
    int setpgid_err = probe_errno(syscall(SYS_setpgid, 0L, parent_pgid));

    errno = 0;
    long pfd = syscall(SYS_pidfd_open, ppid, 0L);
    int pidfd_err = (pfd >= 0) ? 0 : errno;
    if (pfd >= 0) close((int)pfd);

    errno = 0;
    int tgkill_err = probe_errno(syscall(SYS_tgkill, ppid, sibling_tid, SIGKILL));

    struct rlimit lim;
    errno = 0;
    int prlimit_err = probe_errno(syscall(SYS_prlimit64, ppid, RLIMIT_NOFILE, NULL, &lim));

    uint64_t aff_mask = 1;
    errno = 0;
    int sched_err = probe_errno(syscall(SYS_sched_setaffinity, sibling_tid, sizeof(aff_mask), &aff_mask));

    errno = 0;
    long shm = syscall(SYS_shmget, 0x123456L, 4096L, 01600L /* IPC_CREAT | 0600 */);
    int shmget_err = (shm >= 0) ? 0 : errno;

    errno = 0;
    int ptrace_err = probe_errno(syscall(SYS_ptrace, 16L /* PTRACE_ATTACH */, ppid, 0L, 0L));

    char proc_path[128];
    snprintf(proc_path, sizeof(proc_path), "/proc/%ld/environ", ppid);
    errno = 0;
    int env_fd = open(proc_path, O_RDONLY);
    int proc_env_err = (env_fd >= 0) ? 0 : errno;
    if (env_fd >= 0) close(env_fd);

    errno = 0;
    int fcntl_setown = probe_errno(syscall(SYS_fcntl, 0, F_SETOWN, ppid));

    struct f_owner_ex owner = { F_OWNER_PID, (pid_t)ppid };
    errno = 0;
    int fcntl_setown_ex = probe_errno(syscall(SYS_fcntl, 0, F_SETOWN_EX, &owner));

    errno = 0;
    int fcntl_setsig = probe_errno(syscall(SYS_fcntl, 0, F_SETSIG, SIGKILL));

    errno = 0;
    int fcntl_setfl_async = probe_errno(syscall(SYS_fcntl, 0, F_SETFL, O_NONBLOCK | O_ASYNC));

    int target_pid = (int)ppid;
    errno = 0;
    int ioctl_fiosetown = probe_errno(syscall(SYS_ioctl, 0, (unsigned long)FIOSETOWN, &target_pid));

    errno = 0;
    int ioctl_siocspgrp = probe_errno(syscall(SYS_ioctl, 0, (unsigned long)SIOCSPGRP, &target_pid));

    int one = 1;
    errno = 0;
    int ioctl_fioasync = probe_errno(syscall(SYS_ioctl, 0, (unsigned long)FIOASYNC, &one));

    long cur_fl = syscall(SYS_fcntl, 0, F_GETFL);
    int fcntl_getfl_ok = (cur_fl >= 0) ? 1 : 0;
    int fcntl_setfl_nonblock_ok = (cur_fl >= 0 && syscall(SYS_fcntl, 0, F_SETFL, cur_fl | O_NONBLOCK) == 0) ? 1 : 0;

    printf("kill_ppid=%d\nkill_ppid64=%d\nkill_pgid=%d\nsetsid=%d\nsetpgid_parent=%d\n"
           "pidfd_open=%d\ntgkill=%d\nprlimit64=%d\nsched_setaffinity=%d\n"
           "shmget=%d\nptrace=%d\nproc_ppid_environ=%d\n"
           "fcntl_setown=%d\nfcntl_setown_ex=%d\nfcntl_setsig=%d\nfcntl_setfl_async=%d\n"
           "ioctl_fiosetown=%d\nioctl_siocspgrp=%d\nioctl_fioasync=%d\n"
           "fcntl_getfl_ok=%d\nfcntl_setfl_nonblock_ok=%d\n",
           k_ppid, k_ppid64, k_pgid, setsid_err, setpgid_err,
           pidfd_err, tgkill_err, prlimit_err, sched_err,
           shmget_err, ptrace_err, proc_env_err,
           fcntl_setown, fcntl_setown_ex, fcntl_setsig, fcntl_setfl_async,
           ioctl_fiosetown, ioctl_siocspgrp, ioctl_fioasync,
           fcntl_getfl_ok, fcntl_setfl_nonblock_ok);
    return 0;
}

static int run_t07_allow(void) {
    errno = 0;
    int s_udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int udp_err = (s_udp >= 0) ? 0 : errno;
    if (s_udp >= 0) close(s_udp);

    errno = 0;
    int s_raw = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_TCP);
    int raw_err = (s_raw >= 0) ? 0 : errno;
    if (s_raw >= 0) close(s_raw);

    errno = 0;
    int s_sctp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_SCTP);
    int sctp_err = (s_sctp >= 0) ? 0 : errno;
    if (s_sctp >= 0) close(s_sctp);

    errno = 0;
    int s_nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
    int nl_err = (s_nl >= 0) ? 0 : errno;
    if (s_nl >= 0) close(s_nl);

    errno = 0;
    int s_tcp = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int tcp_sock_err = (s_tcp >= 0) ? 0 : errno;
    int bind_err = -1;
    int conn_err = -1;
    if (s_tcp >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        errno = 0;
        bind_err = (bind(s_tcp, (struct sockaddr *)&addr, sizeof(addr)) == 0) ? 0 : errno;

        addr.sin_port = htons(80);
        errno = 0;
        conn_err = (connect(s_tcp, (struct sockaddr *)&addr, sizeof(addr)) == 0) ? 0 : errno;
        close(s_tcp);
    }

    printf("udp=%d\nraw_inet=%d\nsctp=%d\nnetlink=%d\ntcp_sock=%d\ntcp_bind=%d\ntcp_connect_80=%d\n",
           udp_err, raw_err, sctp_err, nl_err, tcp_sock_err, bind_err, conn_err);
    return 0;
}

static int run_t07_unrestricted(void) {
    errno = 0;
    int s_nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
    int nl_err = (s_nl >= 0) ? 0 : errno;
    if (s_nl >= 0) close(s_nl);

    errno = 0;
    int s_pkt = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    int pkt_err = (s_pkt >= 0) ? 0 : errno;
    if (s_pkt >= 0) close(s_pkt);

    errno = 0;
    int s_vsock = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int vsock_err = (s_vsock >= 0) ? 0 : errno;
    if (s_vsock >= 0) close(s_vsock);

    errno = 0;
    int s_raw = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_TCP);
    int raw_err = (s_raw >= 0) ? 0 : errno;
    if (s_raw >= 0) close(s_raw);

    printf("netlink=%d\npacket=%d\nvsock=%d\nraw_inet=%d\n", nl_err, pkt_err, vsock_err, raw_err);
    return 0;
}

static int run_t08(void) {
    const char *secret = getenv("MAZEWALL_TEST_SECRET");
    const char *passed = getenv("MAZEWALL_TEST_PASSTHROUGH");
    int fd_cpu = open("/proc/cpuinfo", O_RDONLY);
    int cpu_err = (fd_cpu >= 0) ? 0 : errno;
    if (fd_cpu >= 0) close(fd_cpu);

    int fd_env = open("/proc/self/environ", O_RDONLY);
    int env_err = (fd_env >= 0) ? 0 : errno;
    if (fd_env >= 0) close(fd_env);

    printf("secret=%s\npassed=%s\nproc_cpuinfo=%d\nproc_self_environ=%d\n",
           secret ? secret : "<unset>",
           passed ? passed : "<unset>",
           cpu_err, env_err);
    return 0;
}

static int run_t02_group(void) {
    pid_t child = fork();
    if (child == 0) {
        for (;;) pause();
    }
    printf("child_pid=%ld\n", (long)child);
    fflush(stdout);
    for (;;) pause();
    return 0;
}

static int send_all_sendto(int fd, const char *buf, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        errno = 0;
        ssize_t n = sendto(fd, buf + offset, len - offset, 0, NULL, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static int run_t12_proxy(void) {
    const int proxy_fd = 3;
    int fd_flags = fcntl(proxy_fd, F_GETFD);
    int fl_flags = fcntl(proxy_fd, F_GETFL);
    int fd3_cloexec = (fd_flags < 0) ? -1 : ((fd_flags & FD_CLOEXEC) != 0 ? 1 : 0);
    int fd3_nonblock = (fl_flags < 0) ? -1 : ((fl_flags & O_NONBLOCK) != 0 ? 1 : 0);

    char req[1024];
    size_t total = 0;
    while (total + 1 < sizeof(req)) {
        ssize_t n = read(proxy_fd, req + total, sizeof(req) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    req[total] = '\0';

    errno = 0;
    int su = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int sock_unix = (su >= 0) ? 0 : errno;
    if (su >= 0) close(su);

    errno = 0;
    int si = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int sock_inet = (si >= 0) ? 0 : errno;
    if (si >= 0) close(si);

    errno = 0;
    int si6 = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int sock_inet6 = (si6 >= 0) ? 0 : errno;
    if (si6 >= 0) close(si6);

    int sv[2] = {-1, -1};
    errno = 0;
    int pd = socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv);
    int pair_dgram = (pd == 0) ? 0 : errno;
    if (pd == 0) { close(sv[0]); close(sv[1]); }

    errno = 0;
    int pr = socketpair(AF_UNIX, SOCK_RAW | SOCK_CLOEXEC, 0, sv);
    int pair_raw = (pr == 0) ? 0 : errno;
    if (pr == 0) { close(sv[0]); close(sv[1]); }

    errno = 0;
    int ps = socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv);
    int pair_stream = (ps == 0) ? 0 : errno;
    if (ps == 0) { close(sv[0]); close(sv[1]); }

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "/tmp/blocked.sock");

    errno = 0;
    int conn_err = probe_errno(syscall(SYS_connect, proxy_fd, &sa, sizeof(sa)));
    errno = 0;
    int bind_err = probe_errno(syscall(SYS_bind, proxy_fd, &sa, sizeof(sa)));
    errno = 0;
    int listen_err = probe_errno(syscall(SYS_listen, proxy_fd, 1));
    errno = 0;
    int accept4_err = probe_errno(syscall(SYS_accept4, proxy_fd, NULL, NULL, 0));

    struct iovec iov = { .iov_base = "x", .iov_len = 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    errno = 0;
    int sendmsg_err = probe_errno(syscall(SYS_sendmsg, proxy_fd, &msg, 0));

    errno = 0;
    int sendto_addr_err = probe_errno(syscall(SYS_sendto, proxy_fd, "x", 1, 0, &sa, sizeof(sa)));

    char out[2048];
    int out_len = snprintf(
        out,
        sizeof(out),
        "fd3_cloexec=%d\nfd3_nonblock=%d\nsock_unix=%d\nsock_inet=%d\nsock_inet6=%d\n"
        "pair_dgram=%d\npair_raw=%d\npair_stream=%d\n"
        "connect_res=%d\nbind_res=%d\nlisten_res=%d\naccept4_res=%d\nsendmsg_res=%d\nsendto_addr=%d\n"
        "echo=%s\n",
        fd3_cloexec, fd3_nonblock, sock_unix, sock_inet, sock_inet6,
        pair_dgram, pair_raw, pair_stream,
        conn_err, bind_err, listen_err, accept4_err, sendmsg_err, sendto_addr_err,
        req
    );
    if (out_len <= 0 || (size_t)out_len >= sizeof(out)) return 4;
    if (send_all_sendto(proxy_fd, out, (size_t)out_len) != 0) return 5;
    close(proxy_fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];
    if (strcmp(mode, "t04") == 0 && argc >= 3) return run_t04(argv[2]);
    if (strcmp(mode, "t05") == 0) return run_t05();
    if (strcmp(mode, "t06") == 0 && argc >= 5) return run_t06(atol(argv[2]), atol(argv[3]), atol(argv[4]));
    if (strcmp(mode, "t07-allow") == 0) return run_t07_allow();
    if (strcmp(mode, "t07-unrestricted") == 0) return run_t07_unrestricted();
    if (strcmp(mode, "t08") == 0) return run_t08();
    if (strcmp(mode, "t02-group") == 0) return run_t02_group();
    if (strcmp(mode, "t12-proxy") == 0) return run_t12_proxy();
    return 3;
}
