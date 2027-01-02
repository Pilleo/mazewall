#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdio.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/memfd.h>
#include <linux/openat2.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include "live_stack_context_abi.h"
#include "live_stack_match_abi.h"

#define SIZE(type) printf("size." #type "=%zu\n", sizeof(struct type))
#define OFFSET(type, member) printf("offset." #type "." #member "=%zu\n", offsetof(struct type, member))
#define ALIGN(type) printf("align." #type "=%zu\n", _Alignof(struct type))
#define TYPE_SIZE(type) printf("size." #type "=%zu\n", sizeof(type))
#define TYPE_OFFSET(type, member) printf("offset." #type "." #member "=%zu\n", offsetof(type, member))
#define TYPE_ALIGN(type) printf("align." #type "=%zu\n", _Alignof(type))
#define CONST(name) printf("const." #name "=%ld\n", (long)(name))
#define RECORD(type) SIZE(type); ALIGN(type)
#define HEADER(type) OFFSET(type, abi_version); OFFSET(type, struct_bytes); OFFSET(type, status); OFFSET(type, reason)
#define IDENTITIES(type) OFFSET(type, process_cookie); OFFSET(type, process_start_ticks); OFFSET(type, installation_id); OFFSET(type, worker_id); OFFSET(type, task_id); OFFSET(type, code_generation); OFFSET(type, invocation_id)

int main(void) {
    printf("flag.O_PATH=%d\n", O_PATH);
    printf("flag.O_NOFOLLOW=%d\n", O_NOFOLLOW);
    printf("flag.O_DIRECTORY=%d\n", O_DIRECTORY);
    printf("flag.O_CLOEXEC=%d\n", O_CLOEXEC);
    printf("flag.O_NONBLOCK=%d\n", O_NONBLOCK);
    printf("flag.O_CREAT=%d\n", O_CREAT);
    printf("flag.O_TRUNC=%d\n", O_TRUNC);
    printf("flag.O_APPEND=%d\n", O_APPEND);
    printf("flag.O_RDONLY=%d\n", O_RDONLY);
    printf("flag.O_WRONLY=%d\n", O_WRONLY);
    printf("flag.O_RDWR=%d\n", O_RDWR);
    printf("flag.O_ACCMODE=%d\n", O_ACCMODE);
    printf("flag.O_DIRECT=%d\n", O_DIRECT);
    printf("flag.O_LARGEFILE=%d\n", O_LARGEFILE);
#ifdef O_TMPFILE
    printf("flag.O_TMPFILE=%d\n", O_TMPFILE);
#endif
    CONST(RESOLVE_BENEATH);
    CONST(RESOLVE_IN_ROOT);
    CONST(S_IFREG);
    CONST(S_IFDIR);
    CONST(S_IFLNK);
#ifdef __NR_open
    CONST(__NR_open);
#endif
#ifdef __NR_openat
    CONST(__NR_openat);
#endif
#ifdef __NR_openat2
    CONST(__NR_openat2);
#endif
#ifdef __NR_access
    CONST(__NR_access);
#endif
#ifdef __NR_faccessat
    CONST(__NR_faccessat);
#endif
#ifdef __NR_faccessat2
    CONST(__NR_faccessat2);
#endif
#ifdef __NR_newfstatat
    CONST(__NR_newfstatat);
#endif
#ifdef __NR_statx
    CONST(__NR_statx);
#endif
#ifdef __NR_recvmsg
    CONST(__NR_recvmsg);
#endif
#ifdef __NR_readv
    CONST(__NR_readv);
#endif
#ifdef __NR_writev
    CONST(__NR_writev);
#endif
#ifdef __NR_preadv
    CONST(__NR_preadv);
#endif
#ifdef __NR_pwritev
    CONST(__NR_pwritev);
#endif
#ifdef __NR_preadv2
    CONST(__NR_preadv2);
#endif
#ifdef __NR_pwritev2
    CONST(__NR_pwritev2);
#endif
#ifdef __NR_futex_waitv
    CONST(__NR_futex_waitv);
#endif
#ifdef __NR_clock_nanosleep
    CONST(__NR_clock_nanosleep);
#endif
#ifdef __NR_poll
    CONST(__NR_poll);
#endif
#ifdef __NR_ppoll
    CONST(__NR_ppoll);
#endif
#ifdef __NR_select
    CONST(__NR_select);
#endif
#ifdef __NR_pselect6
    CONST(__NR_pselect6);
#endif
#ifdef __NR_epoll_wait
    CONST(__NR_epoll_wait);
#endif
#ifdef __NR_epoll_pwait
    CONST(__NR_epoll_pwait);
#endif
#ifdef __NR_epoll_pwait2
    CONST(__NR_epoll_pwait2);
#endif
#ifdef __NR_getdents64
    CONST(__NR_getdents64);
#endif
#ifdef __NR_fallocate
    CONST(__NR_fallocate);
#endif
#ifdef __NR_copy_file_range
    CONST(__NR_copy_file_range);
#endif
#ifdef __NR_sendfile
    CONST(__NR_sendfile);
#endif
#ifdef __NR_fsync
    CONST(__NR_fsync);
#endif
#ifdef __NR_fdatasync
    CONST(__NR_fdatasync);
#endif
#ifdef __NR_lseek
    CONST(__NR_lseek);
#endif
#ifdef __NR_rename
    CONST(__NR_rename);
#endif
#ifdef __NR_renameat
    CONST(__NR_renameat);
#endif
#ifdef __NR_renameat2
    CONST(__NR_renameat2);
#endif
#ifdef __NR_unlink
    CONST(__NR_unlink);
#endif
#ifdef __NR_unlinkat
    CONST(__NR_unlinkat);
#endif
#ifdef __NR_mkdir
    CONST(__NR_mkdir);
#endif
#ifdef __NR_mkdirat
    CONST(__NR_mkdirat);
#endif
#ifdef __NR_symlink
    CONST(__NR_symlink);
#endif
#ifdef __NR_symlinkat
    CONST(__NR_symlinkat);
#endif
#ifdef __NR_readlink
    CONST(__NR_readlink);
#endif
#ifdef __NR_readlinkat
    CONST(__NR_readlinkat);
#endif
#ifdef __NR_chmod
    CONST(__NR_chmod);
#endif
#ifdef __NR_fchmod
    CONST(__NR_fchmod);
#endif
#ifdef __NR_fchmodat
    CONST(__NR_fchmodat);
#endif
#ifdef __NR_chown
    CONST(__NR_chown);
#endif
#ifdef __NR_lchown
    CONST(__NR_lchown);
#endif
#ifdef __NR_fchown
    CONST(__NR_fchown);
#endif
#ifdef __NR_fchownat
    CONST(__NR_fchownat);
#endif
#ifdef __NR_utime
    CONST(__NR_utime);
#endif
#ifdef __NR_utimes
    CONST(__NR_utimes);
#endif
#ifdef __NR_utimensat
    CONST(__NR_utimensat);
#endif
    CONST(S_IFIFO);
    CONST(S_IFCHR);
    CONST(S_IFBLK);
    CONST(AF_INET);
    CONST(AF_INET6);
    CONST(SOCK_DGRAM);
    CONST(SOCK_RAW);
    CONST(POLLIN);
    CONST(POLLERR);
    CONST(POLLHUP);
    CONST(POLLNVAL);
    CONST(O_EXCL);
    CONST(O_NOCTTY);
    CONST(O_DSYNC);
    CONST(O_NOATIME);
    CONST(O_SYNC);
#ifdef __NR_fork
    CONST(__NR_fork);
#endif
#ifdef __NR_vfork
    CONST(__NR_vfork);
#endif
#ifdef __NR_clone
    CONST(__NR_clone);
#endif
#ifdef __NR_clone3
    CONST(__NR_clone3);
#endif
#ifdef __NR_execve
    CONST(__NR_execve);
#endif
#ifdef __NR_execveat
    CONST(__NR_execveat);
#endif
#ifdef __NR_socket
    CONST(__NR_socket);
#endif
#ifdef __NR_connect
    CONST(__NR_connect);
#endif
#ifdef __NR_bind
    CONST(__NR_bind);
#endif
#ifdef __NR_listen
    CONST(__NR_listen);
#endif
#ifdef __NR_accept
    CONST(__NR_accept);
#endif
#ifdef __NR_accept4
    CONST(__NR_accept4);
#endif
#ifdef __NR_sendto
    CONST(__NR_sendto);
#endif
#ifdef __NR_sendmsg
    CONST(__NR_sendmsg);
#endif
#ifdef __NR_sendmmsg
    CONST(__NR_sendmmsg);
#endif
#ifdef __NR_recvmmsg
    CONST(__NR_recvmmsg);
#endif
#ifdef __NR_seccomp
    CONST(__NR_seccomp);
#endif
#ifdef __NR_prctl
    CONST(__NR_prctl);
#endif
#ifdef __NR_pidfd_open
    CONST(__NR_pidfd_open);
#endif
#ifdef __NR_pidfd_getfd
    CONST(__NR_pidfd_getfd);
#endif
#ifdef __NR_pidfd_send_signal
    CONST(__NR_pidfd_send_signal);
#endif
#ifdef __NR_kill
    CONST(__NR_kill);
#endif
#ifdef __NR_tgkill
    CONST(__NR_tgkill);
#endif
#ifdef __NR_tkill
    CONST(__NR_tkill);
#endif
#ifdef __NR_fstat
    CONST(__NR_fstat);
#endif
#ifdef __NR_io_uring_setup
    CONST(__NR_io_uring_setup);
#endif
#ifdef __NR_io_uring_enter
    CONST(__NR_io_uring_enter);
#endif
#ifdef __NR_io_uring_register
    CONST(__NR_io_uring_register);
#endif
#ifdef __NR_landlock_create_ruleset
    CONST(__NR_landlock_create_ruleset);
#endif
#ifdef __NR_landlock_add_rule
    CONST(__NR_landlock_add_rule);
#endif
#ifdef __NR_landlock_restrict_self
    CONST(__NR_landlock_restrict_self);
#endif
#ifdef __NR_ptrace
    CONST(__NR_ptrace);
#endif
#ifdef __NR_process_vm_readv
    CONST(__NR_process_vm_readv);
#endif
#ifdef __NR_process_vm_writev
    CONST(__NR_process_vm_writev);
#endif
#ifdef __NR_memfd_create
    CONST(__NR_memfd_create);
#endif
#ifdef __NR_splice
    CONST(__NR_splice);
#endif
#ifdef __NR_tee
    CONST(__NR_tee);
#endif
#ifdef __NR_vmsplice
    CONST(__NR_vmsplice);
#endif
#ifdef __NR_pipe2
    CONST(__NR_pipe2);
#endif
#ifdef __NR_bpf
    CONST(__NR_bpf);
#endif
    SIZE(sock_filter); OFFSET(sock_filter, code); OFFSET(sock_filter, jt); OFFSET(sock_filter, jf); OFFSET(sock_filter, k);
    SIZE(sock_fprog); OFFSET(sock_fprog, len); OFFSET(sock_fprog, filter);
    SIZE(seccomp_data); OFFSET(seccomp_data, nr); OFFSET(seccomp_data, arch); OFFSET(seccomp_data, args);
    SIZE(seccomp_notif); OFFSET(seccomp_notif, id); OFFSET(seccomp_notif, pid); OFFSET(seccomp_notif, flags); OFFSET(seccomp_notif, data);
    SIZE(seccomp_notif_resp); OFFSET(seccomp_notif_resp, id); OFFSET(seccomp_notif_resp, val); OFFSET(seccomp_notif_resp, error); OFFSET(seccomp_notif_resp, flags);
    SIZE(seccomp_notif_addfd); OFFSET(seccomp_notif_addfd, id); OFFSET(seccomp_notif_addfd, flags); OFFSET(seccomp_notif_addfd, srcfd); OFFSET(seccomp_notif_addfd, newfd); OFFSET(seccomp_notif_addfd, newfd_flags);
    SIZE(iovec); OFFSET(iovec, iov_base); OFFSET(iovec, iov_len);
    SIZE(msghdr); OFFSET(msghdr, msg_name); OFFSET(msghdr, msg_namelen); OFFSET(msghdr, msg_iov); OFFSET(msghdr, msg_iovlen); OFFSET(msghdr, msg_control); OFFSET(msghdr, msg_controllen); OFFSET(msghdr, msg_flags);
    SIZE(cmsghdr); OFFSET(cmsghdr, cmsg_len); OFFSET(cmsghdr, cmsg_level); OFFSET(cmsghdr, cmsg_type);
    SIZE(sockaddr_un); OFFSET(sockaddr_un, sun_family); OFFSET(sockaddr_un, sun_path);
    SIZE(pollfd); OFFSET(pollfd, fd); OFFSET(pollfd, events); OFFSET(pollfd, revents);
    SIZE(timespec); OFFSET(timespec, tv_sec); OFFSET(timespec, tv_nsec);
    SIZE(ucred); OFFSET(ucred, pid); OFFSET(ucred, uid); OFFSET(ucred, gid);
    SIZE(landlock_ruleset_attr); OFFSET(landlock_ruleset_attr, handled_access_fs);
#ifdef LANDLOCK_ACCESS_NET_BIND_TCP
    OFFSET(landlock_ruleset_attr, handled_access_net);
#endif
#ifdef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
    OFFSET(landlock_ruleset_attr, scoped);
#endif
    SIZE(landlock_path_beneath_attr); OFFSET(landlock_path_beneath_attr, allowed_access); OFFSET(landlock_path_beneath_attr, parent_fd);
#ifdef LANDLOCK_ACCESS_NET_BIND_TCP
    SIZE(landlock_net_port_attr); OFFSET(landlock_net_port_attr, allowed_access); OFFSET(landlock_net_port_attr, port);
#endif
    SIZE(open_how); OFFSET(open_how, flags); OFFSET(open_how, mode); OFFSET(open_how, resolve);
    TYPE_SIZE(siginfo_t); TYPE_ALIGN(siginfo_t);
    TYPE_OFFSET(siginfo_t, si_signo); TYPE_OFFSET(siginfo_t, si_errno); TYPE_OFFSET(siginfo_t, si_code);
    TYPE_OFFSET(siginfo_t, si_pid); TYPE_OFFSET(siginfo_t, si_uid); TYPE_OFFSET(siginfo_t, si_status);
    SIZE(epoll_event); ALIGN(epoll_event); OFFSET(epoll_event, events); OFFSET(epoll_event, data);
    TYPE_SIZE(posix_spawnattr_t); TYPE_ALIGN(posix_spawnattr_t);
    TYPE_SIZE(posix_spawn_file_actions_t); TYPE_ALIGN(posix_spawn_file_actions_t);
    TYPE_SIZE(sigset_t); TYPE_ALIGN(sigset_t);
    CONST(POSIX_SPAWN_RESETIDS); CONST(POSIX_SPAWN_SETPGROUP); CONST(POSIX_SPAWN_SETSIGDEF);
    CONST(POSIX_SPAWN_SETSIGMASK); CONST(POSIX_SPAWN_USEVFORK); CONST(POSIX_SPAWN_SETSID);
    CONST(EPOLL_CLOEXEC); CONST(EPOLL_CTL_ADD); CONST(EPOLL_CTL_DEL); CONST(EPOLL_CTL_MOD);
    CONST(EPOLLIN); CONST(EPOLLOUT); CONST(EPOLLERR); CONST(EPOLLHUP); CONST(EPOLLRDHUP); CONST(EPOLLONESHOT);
    CONST(P_PID); CONST(P_PGID); CONST(P_PIDFD); CONST(WEXITED); CONST(WNOHANG);
    CONST(CLD_EXITED); CONST(CLD_KILLED); CONST(CLD_DUMPED);
    CONST(SIGPIPE); CONST(EPIPE); CONST(ECHILD); CONST(EEXIST);
    CONST(ECONNRESET); CONST(ENOTCONN); CONST(ESHUTDOWN); CONST(ECONNREFUSED); CONST(EALREADY); CONST(EINPROGRESS);
    CONST(SHUT_RD); CONST(SHUT_WR); CONST(SHUT_RDWR);
    CONST(EFD_NONBLOCK); CONST(EFD_CLOEXEC);
    CONST(SOL_SOCKET); CONST(SO_TYPE); CONST(SO_PROTOCOL); CONST(SO_DOMAIN);
    CONST(PR_GET_DUMPABLE); CONST(PR_SET_DUMPABLE);
    CONST(MSG_PEEK); CONST(MSG_DONTWAIT); CONST(MSG_EOR); CONST(MSG_NOSIGNAL); CONST(SCM_RIGHTS);
    CONST(RESOLVE_NO_SYMLINKS);
    CONST(F_GETFD); CONST(F_SETFD); CONST(F_GETFL); CONST(F_SETFL);
    CONST(F_SETOWN); CONST(F_SETSIG); CONST(F_SETOWN_EX); CONST(F_SETLEASE); CONST(F_NOTIFY);
    CONST(O_ASYNC); CONST(RLIMIT_CORE); CONST(RLIMIT_NOFILE);
    CONST(TCGETS); CONST(FIONREAD); CONST(FIONBIO); CONST(FIOCLEX);
    CONST(FIOASYNC); CONST(FIOSETOWN); CONST(SIOCSPGRP);
    CONST(AF_UNSPEC); CONST(AF_UNIX); CONST(AF_NETLINK); CONST(SOCK_STREAM); CONST(SOCK_SEQPACKET);
    CONST(SOCK_NONBLOCK); CONST(SOCK_CLOEXEC);
    CONST(IPPROTO_TCP); CONST(IPPROTO_UDP); CONST(IPPROTO_SCTP);
    CONST(TCP_INFO); CONST(SO_COOKIE);
    CONST(ENOTSOCK); CONST(ENOPROTOOPT);
    CONST(S_IFMT); CONST(S_IFSOCK);
    SIZE(tcp_info);
    OFFSET(tcp_info, tcpi_state);
    OFFSET(tcp_info, tcpi_notsent_bytes);
    OFFSET(tcp_info, tcpi_bytes_sent);
    OFFSET(tcp_info, tcpi_bytes_retrans);
    SIZE(stat);
    OFFSET(stat, st_dev);
    OFFSET(stat, st_ino);
    OFFSET(stat, st_mode);
    OFFSET(stat, st_uid);
    OFFSET(stat, st_size);
    SIZE(statvfs);
    ALIGN(statvfs);
    OFFSET(statvfs, f_flag);
    CONST(ST_RDONLY);
    CONST(ST_NOSUID);
    CONST(ST_NODEV);
    CONST(ST_NOEXEC);
    CONST(PROT_READ);
    CONST(PROT_WRITE);
    CONST(MAP_PRIVATE);
#ifdef MFD_CLOEXEC
    CONST(MFD_CLOEXEC);
#endif
#ifdef MFD_ALLOW_SEALING
    CONST(MFD_ALLOW_SEALING);
#endif
#ifdef MFD_NOEXEC_SEAL
    CONST(MFD_NOEXEC_SEAL);
#endif
#ifdef F_ADD_SEALS
    CONST(F_ADD_SEALS);
#endif
#ifdef F_GET_SEALS
    CONST(F_GET_SEALS);
#endif
#ifdef F_SEAL_SEAL
    CONST(F_SEAL_SEAL);
#endif
#ifdef F_SEAL_SHRINK
    CONST(F_SEAL_SHRINK);
#endif
#ifdef F_SEAL_GROW
    CONST(F_SEAL_GROW);
#endif
#ifdef F_SEAL_WRITE
    CONST(F_SEAL_WRITE);
#endif
#ifdef F_SEAL_FUTURE_WRITE
    CONST(F_SEAL_FUTURE_WRITE);
#endif
#ifdef F_SEAL_EXEC
    CONST(F_SEAL_EXEC);
#endif
    CONST(SECCOMP_IOCTL_NOTIF_ID_VALID);
#ifdef __NR_fchmodat2
    CONST(__NR_fchmodat2);
#endif
#ifdef __NR_mknod
    CONST(__NR_mknod);
#endif
#ifdef __NR_mknodat
    CONST(__NR_mknodat);
#endif
#ifdef __NR_setxattr
    CONST(__NR_setxattr);
#endif
#ifdef __NR_lsetxattr
    CONST(__NR_lsetxattr);
#endif
#ifdef __NR_fsetxattr
    CONST(__NR_fsetxattr);
#endif
#ifdef __NR_removexattr
    CONST(__NR_removexattr);
#endif
#ifdef __NR_lremovexattr
    CONST(__NR_lremovexattr);
#endif
#ifdef __NR_fremovexattr
    CONST(__NR_fremovexattr);
#endif
#ifdef __NR_semget
    CONST(__NR_semget);
#endif
#ifdef __NR_semop
    CONST(__NR_semop);
#endif
#ifdef __NR_semctl
    CONST(__NR_semctl);
#endif
#ifdef __NR_semtimedop
    CONST(__NR_semtimedop);
#endif
#ifdef __NR_msgget
    CONST(__NR_msgget);
#endif
#ifdef __NR_msgsnd
    CONST(__NR_msgsnd);
#endif
#ifdef __NR_msgrcv
    CONST(__NR_msgrcv);
#endif
#ifdef __NR_msgctl
    CONST(__NR_msgctl);
#endif
#ifdef __NR_mq_open
    CONST(__NR_mq_open);
#endif
#ifdef __NR_mq_unlink
    CONST(__NR_mq_unlink);
#endif
#ifdef SECCOMP_FILTER_FLAG_TSYNC
    CONST(SECCOMP_FILTER_FLAG_TSYNC);
#endif
#ifdef SECCOMP_FILTER_FLAG_LOG
    CONST(SECCOMP_FILTER_FLAG_LOG);
#endif
#ifdef PIDFD_THREAD
    CONST(PIDFD_THREAD);
#endif
#ifdef CLONE_INTO_CGROUP
    CONST(CLONE_INTO_CGROUP);
    SIZE(clone_args); ALIGN(clone_args);
    OFFSET(clone_args, flags); OFFSET(clone_args, pidfd); OFFSET(clone_args, child_tid);
    OFFSET(clone_args, parent_tid); OFFSET(clone_args, exit_signal); OFFSET(clone_args, stack);
    OFFSET(clone_args, stack_size); OFFSET(clone_args, tls); OFFSET(clone_args, set_tid);
    OFFSET(clone_args, set_tid_size); OFFSET(clone_args, cgroup);
#endif
    RECORD(mw_live_request_v1);
    OFFSET(mw_live_request_v1, abi_version); OFFSET(mw_live_request_v1, struct_bytes); OFFSET(mw_live_request_v1, operation); OFFSET(mw_live_request_v1, reserved0);
    IDENTITIES(mw_live_request_v1);
    OFFSET(mw_live_request_v1, tgid); OFFSET(mw_live_request_v1, tid); OFFSET(mw_live_request_v1, worker_capacity); OFFSET(mw_live_request_v1, reserved1);
    RECORD(mw_live_frame_v1); OFFSET(mw_live_frame_v1, method_token); OFFSET(mw_live_frame_v1, location);
    RECORD(mw_live_snapshot_v1); HEADER(mw_live_snapshot_v1); IDENTITIES(mw_live_snapshot_v1);
    OFFSET(mw_live_snapshot_v1, parent_invocation_id); OFFSET(mw_live_snapshot_v1, publication_id);
    OFFSET(mw_live_snapshot_v1, tgid); OFFSET(mw_live_snapshot_v1, tid); OFFSET(mw_live_snapshot_v1, binding); OFFSET(mw_live_snapshot_v1, frame_count); OFFSET(mw_live_snapshot_v1, frames);
    printf("stride.mw_live_snapshot_v1.frames=%zu\n", sizeof(((mw_live_snapshot_v1 *)0)->frames[0]));
    RECORD(mw_live_receipt_v1); HEADER(mw_live_receipt_v1); IDENTITIES(mw_live_receipt_v1);
    OFFSET(mw_live_receipt_v1, tgid); OFFSET(mw_live_receipt_v1, tid); OFFSET(mw_live_receipt_v1, worker_capacity); OFFSET(mw_live_receipt_v1, allocated_slots);
    RECORD(mw_live_info_v1); HEADER(mw_live_info_v1);
    OFFSET(mw_live_info_v1, process_cookie); OFFSET(mw_live_info_v1, process_start_ticks);
    OFFSET(mw_live_info_v1, tgid); OFFSET(mw_live_info_v1, arch); OFFSET(mw_live_info_v1, max_workers); OFFSET(mw_live_info_v1, max_classes); OFFSET(mw_live_info_v1, max_methods); OFFSET(mw_live_info_v1, max_frames); OFFSET(mw_live_info_v1, binding_mask); OFFSET(mw_live_info_v1, reserved);
    RECORD(mw_live_match_request_v1);
    OFFSET(mw_live_match_request_v1, request); OFFSET(mw_live_match_request_v1, expected_publication);
    OFFSET(mw_live_match_request_v1, kind); OFFSET(mw_live_match_request_v1, flags_bits); OFFSET(mw_live_match_request_v1, mode_bits); OFFSET(mw_live_match_request_v1, dirfd_bits);
    OFFSET(mw_live_match_request_v1, path_bits); OFFSET(mw_live_match_request_v1, reserved);
    OFFSET(mw_live_match_request_v1, path_sha256);
    RECORD(mw_live_match_result_v1);
    OFFSET(mw_live_match_result_v1, abi_version); OFFSET(mw_live_match_result_v1, struct_bytes);
    OFFSET(mw_live_match_result_v1, status); OFFSET(mw_live_match_result_v1, reserved);
    return 0;
}
