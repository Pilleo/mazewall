// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
// Full-surface x86-64 JVM syscall tracer built on Inspektor Gadget's
// event-buffer and OTel eBPF user-stack APIs.
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <gadget/types.h>
#include <gadget/buffer.h>
#include <gadget/macros.h>
#include <gadget/user_stack_map.h>

// Note: IG's image builder compiles both amd64 and arm64 objects by default.
// On non-x86 targets, handlers fail closed with FLAG_ARG_READ_ERR (-EOPNOTSUPP).

const volatile __u32 target_pid = 0;
GADGET_PARAM(target_pid);
const volatile __u64 target_start_ticks = 0;
GADGET_PARAM(target_start_ticks);
const volatile __u64 target_cgroup_id = 0;
GADGET_PARAM(target_cgroup_id);
const volatile __u32 self_tgid = 0;
GADGET_PARAM(self_tgid);
const volatile __u64 root_cgroup_id = 0;
GADGET_PARAM(root_cgroup_id);
const volatile __u64 self_cgroup_id = 0;
GADGET_PARAM(self_cgroup_id);
const volatile __u64 cooldown_ns = 100000000ULL;
GADGET_PARAM(cooldown_ns);
const volatile __u32 cooldown_burst = 8;
GADGET_PARAM(cooldown_burst);
const volatile bool capture_argv = false;
GADGET_PARAM(capture_argv);

#define EVENT_OPENAT  1
#define EVENT_OPENAT2 2
#define EVENT_CONNECT 3
#define EVENT_BIND    4
#define EVENT_EXEC    5
#define EVENT_UNLINK  7
#define EVENT_RENAME  8
#define EVENT_MKDIR   9

#define SYS_NR_CONNECT   42
#define SYS_NR_BIND      49
#define SYS_NR_CLONE     56
#define SYS_NR_VFORK     58
#define SYS_NR_EXECVE    59
#define SYS_NR_RENAME    82
#define SYS_NR_MKDIR     83
#define SYS_NR_RMDIR     84
#define SYS_NR_UNLINK    87
#define SYS_NR_OPENAT    257
#define SYS_NR_MKDIRAT   258
#define SYS_NR_UNLINKAT  263
#define SYS_NR_RENAMEAT  264
#define SYS_NR_RENAMEAT2 316
#define SYS_NR_EXECVEAT  322
#define SYS_NR_CLONE3    435
#define SYS_NR_OPENAT2   437

#define AF_UNIX  1
#define AF_INET  2
#define AF_INET6 10

#define CLONE_VM          0x00000100ULL
#define CLONE_VFORK       0x00004000ULL
#define CLONE_THREAD      0x00010000ULL
#define CLONE_SPAWN_FLAGS (CLONE_VM | CLONE_VFORK)

#define AT_FDCWD      (-100)
#define AT_EMPTY_PATH 0x1000

#define SPAWN_TTL_NS 5000000000ULL

#define FLAG_PATH_TRUNCATED   (1U << 0)
#define FLAG_ARG_READ_ERR     (1U << 1)
#define FLAG_SPAWN_CORRELATED (1U << 2)
#define FLAG_EXEC_EMPTY_PATH  (1U << 3)
#define FLAG_EXEC_RELATIVE    (1U << 4)
#define FLAG_ABSTRACT_UNIX    (1U << 5)
#define FLAG_ARGV_TRUNCATED   (1U << 6)

#define PATH_MAX_LEN 192
#define ARGV_BUF_LEN 256
#define ARGV_SLOTS   8
#define ARGV_SLOT_SZ 32

struct target_meta {
	__u64 start_ticks;
	__u64 cgroup_id;
	__u32 flags;
	__u32 pad;
};

struct cooldown_key {
	__u64 cgroup_id;
	__u32 syscall_nr;
	__u32 pad;
};

struct cooldown_val {
	__u64 last_ns;
	__s64 tokens;
};

struct spawn_ctx {
	__u32 parent_tgid;
	__u32 parent_tid;
	__u64 cgroup_id;
	__u64 correlation_id;
	__u64 boot_ns;
	struct gadget_user_stack parent_ustack;
};

struct selected_cpu_counts {
	__u64 attempted;
	__u64 submitted;
	__u64 reserve_failed;
	__u64 cooldown_skipped;
	__u64 overflow;
};

struct mw_open_how {
	__u64 flags;
	__u64 mode;
	__u64 resolve;
};

struct mw_clone_args {
	__u64 flags;
};

struct mw_sockaddr_in {
	__u16 sin_family;
	__be16 sin_port;
	__u8 sin_addr[4];
};

struct mw_sockaddr_in6 {
	__u16 sin6_family;
	__be16 sin6_port;
	__u32 sin6_flowinfo;
	__u8 sin6_addr[16];
};

struct event {
	__u64 capture_boot_ns;
	__u64 sequence;
	__u64 process_start_ticks;
	__u64 cgroup_id;
	__u64 parent_correlation_id;
	__u32 cpu;
	__u32 tgid;
	__u32 tid;
	__u32 syscall_nr;
	__u16 event_kind;
	__u16 flags_bits;
	__s32 arg_read_rc;
	__s32 dirfd;
	__s32 new_dirfd;
	__u32 parent_tgid;
	__u32 parent_tid;
	__u64 open_flags;
	__u64 open_resolve;
	__u16 net_family;
	__u16 net_sock_type;
	__u16 net_protocol;
	__u16 net_port_be;
	__u32 net_addrlen;
	__u16 unix_path_len;
	__u16 argv_len;
	__u8 argc_captured;
	__u8 pad0[3];
	__u8 net_addr[16];
	__u8 unix_path[108];
	char path[PATH_MAX_LEN];
	char new_path[PATH_MAX_LEN];
	char argv[ARGV_BUF_LEN];
	struct gadget_user_stack ustack;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct target_meta);
} target_pids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u32);
} target_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct cooldown_key);
	__type(value, struct cooldown_val);
} syscall_cooldown SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct spawn_ctx);
} spawn_inflight SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct spawn_ctx);
} spawn_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} sequences SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct selected_cpu_counts);
} selected_counts SEC(".maps");

GADGET_TRACER_MAP(events, 1024 * 512);
GADGET_TRACER(syscalls, events, event);

static __always_inline void selected_inc(struct selected_cpu_counts *counts, __u64 *field)
{
	if (__sync_fetch_and_add(field, 1) == ~0ULL)
		__sync_fetch_and_or(&counts->overflow, 1);
}

static __always_inline __u64 get_leader_start_ticks(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	return BPF_CORE_READ(leader, start_boottime) / 10000000ULL;
}

static __always_inline bool is_allowed_target(__u32 tgid, __u64 cgroup_id, __u64 start_ticks)
{
	if (self_tgid != 0 && tgid == self_tgid)
		return false;
	if (root_cgroup_id != 0 && cgroup_id == root_cgroup_id)
		return false;
	if (self_cgroup_id != 0 && cgroup_id == self_cgroup_id)
		return false;
	if (target_pid != 0) {
		if (tgid != target_pid)
			return false;
		if (target_start_ticks != 0 && start_ticks != target_start_ticks)
			return false;
		return true;
	}
	if (target_cgroup_id != 0)
		return cgroup_id == target_cgroup_id;

	struct target_meta *meta = bpf_map_lookup_elem(&target_pids, &tgid);
	if (meta) {
		if (meta->start_ticks != 0 && meta->start_ticks != start_ticks)
			return false;
		return true;
	}
	__u32 *cg = bpf_map_lookup_elem(&target_cgroups, &cgroup_id);
	return cg != NULL;
}

static __always_inline bool allow_cooldown(__u64 cgroup_id, __u32 syscall_nr, __u64 now_ns)
{
	if (cooldown_burst == 0 || cooldown_ns == 0)
		return true;

	struct cooldown_key key = {
		.cgroup_id = cgroup_id,
		.syscall_nr = syscall_nr,
	};
	struct cooldown_val *val = bpf_map_lookup_elem(&syscall_cooldown, &key);
	if (!val) {
		struct cooldown_val fresh = {
			.last_ns = now_ns,
			.tokens = cooldown_burst > 1 ? (__s64)(cooldown_burst - 1) : 0,
		};
		bpf_map_update_elem(&syscall_cooldown, &key, &fresh, BPF_ANY);
		return true;
	}
	if (now_ns > val->last_ns) {
		__u64 elapsed = now_ns - val->last_ns;
		__u64 refill = elapsed / cooldown_ns;
		if (refill > 0) {
			__s64 cur = val->tokens;
			if (cur < 0)
				cur = 0;
			__u64 next = (__u64)cur + refill;
			val->tokens = (__s64)(next > cooldown_burst ? cooldown_burst : next);
			val->last_ns = now_ns;
		}
	}
	__s64 prev = __sync_fetch_and_add(&val->tokens, -1);
	if (prev <= 0) {
		__sync_fetch_and_add(&val->tokens, 1);
		return false;
	}
	return true;
}

static __always_inline void reset_otel_param(void)
{
	__u32 zero = 0;
	struct generic_param *params = bpf_map_lookup_elem(&otel_generic_params, &zero);
	if (params)
		params->correlation_id = 0;
}

static __always_inline struct event *reserve_common(
	__u32 syscall_nr,
	__u16 event_kind,
	bool bypass_cooldown,
	struct selected_cpu_counts **counts_out)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u32 tid = (__u32)pid_tgid;
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u64 start_ticks = get_leader_start_ticks();

	if (!is_allowed_target(tgid, cgroup_id, start_ticks))
		return NULL;

	__u32 zero = 0;
	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return NULL;
	selected_inc(counts, &counts->attempted);

	__u64 now_ns = bpf_ktime_get_boot_ns();
	if (!bypass_cooldown && !allow_cooldown(cgroup_id, syscall_nr, now_ns)) {
		selected_inc(counts, &counts->cooldown_skipped);
		return NULL;
	}

	__u64 *seq = bpf_map_lookup_elem(&sequences, &zero);
	if (!seq)
		return NULL;
	__u64 occurrence = __sync_fetch_and_add(seq, 1) + 1;

	struct event *ev = gadget_reserve_buf(&events, sizeof(*ev));
	if (!ev) {
		selected_inc(counts, &counts->reserve_failed);
		return NULL;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->capture_boot_ns = now_ns;
	ev->sequence = occurrence;
	ev->process_start_ticks = start_ticks;
	ev->cgroup_id = cgroup_id;
	ev->cpu = bpf_get_smp_processor_id();
	ev->tgid = tgid;
	ev->tid = tid;
	ev->syscall_nr = syscall_nr;
	ev->event_kind = event_kind;
	*counts_out = counts;
	return ev;
}

static __always_inline void finish_event(struct pt_regs *ctx, struct event *ev, struct selected_cpu_counts *counts)
{
	reset_otel_param();
	gadget_get_user_stack_from_kprobe(ctx, &ev->ustack);
	gadget_submit_buf(ctx, &events, ev, sizeof(*ev));
	selected_inc(counts, &counts->submitted);
}

static __always_inline void read_path_into(struct event *ev, char *dst, const char *user_ptr)
{
	if (!user_ptr) {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
		if (!ev->arg_read_rc)
			ev->arg_read_rc = -14; // EFAULT
		return;
	}
	int rc = bpf_probe_read_user_str(dst, PATH_MAX_LEN, user_ptr);
	if (rc < 0) {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
		if (!ev->arg_read_rc)
			ev->arg_read_rc = rc;
		return;
	}
	if (rc == PATH_MAX_LEN)
		ev->flags_bits |= FLAG_PATH_TRUNCATED;
}

static __always_inline void fill_socket_meta(struct event *ev, int fd)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct file **fd_array = BPF_CORE_READ(task, files, fdt, fd);
	if (!fd_array || fd < 0)
		return;
	unsigned int max_fds = BPF_CORE_READ(task, files, fdt, max_fds);
	if ((unsigned int)fd >= max_fds)
		return;
	struct file *file = NULL;
	if (bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]) != 0 || !file)
		return;
	struct socket *sock = (struct socket *)BPF_CORE_READ(file, private_data);
	if (!sock)
		return;
	if (BPF_CORE_READ(sock, file) != file)
		return;
	ev->net_sock_type = BPF_CORE_READ(sock, type);
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (sk)
		ev->net_protocol = BPF_CORE_READ(sk, sk_protocol);
}

static __always_inline int handle_sockaddr(struct pt_regs *ctx, __u32 syscall_nr, __u16 kind)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(syscall_nr, kind, false, &counts);
	if (!ev)
		return 0;

#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 fd = 0;
	const void *addr_ptr = NULL;
	__u64 addrlen = 0;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&fd, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&addr_ptr, sys_regs, si);
	rc |= BPF_CORE_READ_INTO(&addrlen, sys_regs, dx);
	ev->dirfd = (__s32)fd;
	ev->net_addrlen = (__u32)addrlen;
	fill_socket_meta(ev, ev->dirfd);
	if (rc || !addr_ptr || addrlen < 2) {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
		ev->arg_read_rc = rc ? rc : -22;
	} else {
		__u16 family = 0;
		int frc = bpf_probe_read_user(&family, sizeof(family), addr_ptr);
		if (frc < 0) {
			ev->flags_bits |= FLAG_ARG_READ_ERR;
			ev->arg_read_rc = frc;
		} else {
			ev->net_family = family;
			if (family == AF_INET && addrlen >= sizeof(struct mw_sockaddr_in)) {
				struct mw_sockaddr_in sin = {};
				if (bpf_probe_read_user(&sin, sizeof(sin), addr_ptr) == 0) {
					ev->net_port_be = sin.sin_port;
					__builtin_memcpy(ev->net_addr, sin.sin_addr, 4);
				}
			} else if (family == AF_INET6 && addrlen >= sizeof(struct mw_sockaddr_in6)) {
				struct mw_sockaddr_in6 sin6 = {};
				if (bpf_probe_read_user(&sin6, sizeof(sin6), addr_ptr) == 0) {
					ev->net_port_be = sin6.sin6_port;
					__builtin_memcpy(ev->net_addr, sin6.sin6_addr, 16);
				}
			} else if (family == AF_UNIX && addrlen > 2) {
				__u32 copy_len = (__u32)(addrlen - 2);
				if (copy_len > 108)
					copy_len = 108;
				const char *sun_path = (const char *)addr_ptr + 2;
				char first = 0;
				if (bpf_probe_read_user(&first, 1, sun_path) == 0) {
					__u32 ulen = copy_len & 0x7F;
					if (ulen > 108)
						ulen = 108;
					if (first == '\0') {
						ev->flags_bits |= FLAG_ABSTRACT_UNIX;
						if (ulen > 0)
							bpf_probe_read_user(ev->unix_path, ulen, sun_path);
						ev->unix_path_len = (__u16)ulen;
					} else {
						int n = bpf_probe_read_user_str(ev->unix_path, sizeof(ev->unix_path), sun_path);
						if (n > 0)
							ev->unix_path_len = (__u16)(n - 1);
					}
				}
			}
		}
	}
#else
	ev->arg_read_rc = -95;
	ev->flags_bits |= FLAG_ARG_READ_ERR;
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

static __always_inline void read_argv_bounded(struct event *ev, const char *const *argv_ptr)
{
	if (!capture_argv || !argv_ptr)
		return;
	__u8 argc = 0;
	#pragma unroll
	for (int i = 0; i < ARGV_SLOTS; i++) {
		const char *arg = NULL;
		if (bpf_probe_read_user(&arg, sizeof(arg), &argv_ptr[i]) != 0 || !arg)
			break;
		int n = bpf_probe_read_user_str(&ev->argv[i * ARGV_SLOT_SZ], ARGV_SLOT_SZ, arg);
		if (n <= 0)
			break;
		if (n == ARGV_SLOT_SZ)
			ev->flags_bits |= FLAG_ARGV_TRUNCATED;
		argc++;
	}
	if (argc == ARGV_SLOTS) {
		const char *extra = NULL;
		if (bpf_probe_read_user(&extra, sizeof(extra), &argv_ptr[ARGV_SLOTS]) == 0 && extra != NULL)
			ev->flags_bits |= FLAG_ARGV_TRUNCATED;
	}
	ev->argv_len = (__u16)(argc * ARGV_SLOT_SZ);
	ev->argc_captured = argc;
}

static __always_inline void record_spawn_context(struct pt_regs *ctx, __u64 clone_flags)
{
	if ((clone_flags & CLONE_THREAD) != 0)
		return;
	if ((clone_flags & CLONE_SPAWN_FLAGS) != CLONE_SPAWN_FLAGS)
		return;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u32 tid = (__u32)pid_tgid;
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u64 start_ticks = get_leader_start_ticks();
	if (!is_allowed_target(tgid, cgroup_id, start_ticks))
		return;

	__u32 zero = 0;
	struct spawn_ctx *sc = bpf_map_lookup_elem(&spawn_scratch, &zero);
	if (!sc)
		return;
	__builtin_memset(sc, 0, sizeof(*sc));
	reset_otel_param();
	gadget_get_user_stack_from_kprobe(ctx, &sc->parent_ustack);

	sc->parent_tgid = tgid;
	sc->parent_tid = tid;
	sc->cgroup_id = cgroup_id;
	sc->correlation_id = sc->parent_ustack.otel_correlation_id;
	sc->boot_ns = bpf_ktime_get_boot_ns();
	bpf_map_update_elem(&spawn_inflight, &tid, sc, BPF_ANY);
}

SEC("kprobe/__x64_sys_openat")
int capture_openat(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_OPENAT, EVENT_OPENAT, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 dirfd = 0;
	const char *path = NULL;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&dirfd, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&path, sys_regs, si);
	rc |= BPF_CORE_READ_INTO(&ev->open_flags, sys_regs, dx);
	ev->dirfd = (__s32)dirfd;
	if (rc) {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
		ev->arg_read_rc = rc;
	} else {
		read_path_into(ev, ev->path, path);
	}
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_openat2")
int capture_openat2(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_OPENAT2, EVENT_OPENAT2, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 dirfd = 0;
	const char *path = NULL;
	const void *how_ptr = NULL;
	__u64 size = 0;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&dirfd, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&path, sys_regs, si);
	rc |= BPF_CORE_READ_INTO(&how_ptr, sys_regs, dx);
	rc |= BPF_CORE_READ_INTO(&size, sys_regs, r10);
	ev->dirfd = (__s32)dirfd;
	if (rc) {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
		ev->arg_read_rc = rc;
	} else {
		read_path_into(ev, ev->path, path);
		if (!how_ptr || size < sizeof(struct mw_open_how)) {
			ev->flags_bits |= FLAG_ARG_READ_ERR;
			ev->arg_read_rc = -22;
		} else {
			struct mw_open_how how = {};
			int hrc = bpf_probe_read_user(&how, sizeof(how), how_ptr);
			if (hrc == 0) {
				ev->open_flags = how.flags;
				ev->open_resolve = how.resolve;
			} else {
				ev->flags_bits |= FLAG_ARG_READ_ERR;
				ev->arg_read_rc = hrc;
			}
		}
	}
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_unlink")
int capture_unlink(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_UNLINK, EVENT_UNLINK, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	const char *path = NULL;
	ev->dirfd = AT_FDCWD;
	if (BPF_CORE_READ_INTO(&path, sys_regs, di) == 0)
		read_path_into(ev, ev->path, path);
	else
		ev->flags_bits |= FLAG_ARG_READ_ERR;
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_unlinkat")
int capture_unlinkat(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_UNLINKAT, EVENT_UNLINK, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 dirfd = 0;
	const char *path = NULL;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&dirfd, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&path, sys_regs, si);
	rc |= BPF_CORE_READ_INTO(&ev->open_flags, sys_regs, dx);
	ev->dirfd = (__s32)dirfd;
	if (!rc)
		read_path_into(ev, ev->path, path);
	else
		ev->flags_bits |= FLAG_ARG_READ_ERR;
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_rmdir")
int capture_rmdir(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_RMDIR, EVENT_UNLINK, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	const char *path = NULL;
	ev->dirfd = AT_FDCWD;
	if (BPF_CORE_READ_INTO(&path, sys_regs, di) == 0)
		read_path_into(ev, ev->path, path);
	else
		ev->flags_bits |= FLAG_ARG_READ_ERR;
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_mkdir")
int capture_mkdir(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_MKDIR, EVENT_MKDIR, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	const char *path = NULL;
	ev->dirfd = AT_FDCWD;
	if (BPF_CORE_READ_INTO(&path, sys_regs, di) == 0)
		read_path_into(ev, ev->path, path);
	else
		ev->flags_bits |= FLAG_ARG_READ_ERR;
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_mkdirat")
int capture_mkdirat(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_MKDIRAT, EVENT_MKDIR, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 dirfd = 0;
	const char *path = NULL;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&dirfd, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&path, sys_regs, si);
	ev->dirfd = (__s32)dirfd;
	if (!rc)
		read_path_into(ev, ev->path, path);
	else
		ev->flags_bits |= FLAG_ARG_READ_ERR;
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_rename")
int capture_rename(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_RENAME, EVENT_RENAME, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	const char *oldp = NULL;
	const char *newp = NULL;
	ev->dirfd = AT_FDCWD;
	ev->new_dirfd = AT_FDCWD;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&oldp, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&newp, sys_regs, si);
	if (!rc) {
		read_path_into(ev, ev->path, oldp);
		read_path_into(ev, ev->new_path, newp);
	} else {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
	}
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_renameat")
int capture_renameat(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_RENAMEAT, EVENT_RENAME, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 olddir = 0, newdir = 0;
	const char *oldp = NULL, *newp = NULL;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&olddir, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&oldp, sys_regs, si);
	rc |= BPF_CORE_READ_INTO(&newdir, sys_regs, dx);
	rc |= BPF_CORE_READ_INTO(&newp, sys_regs, r10);
	ev->dirfd = (__s32)olddir;
	ev->new_dirfd = (__s32)newdir;
	if (!rc) {
		read_path_into(ev, ev->path, oldp);
		read_path_into(ev, ev->new_path, newp);
	} else {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
	}
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_renameat2")
int capture_renameat2(struct pt_regs *ctx)
{
	struct selected_cpu_counts *counts = NULL;
	struct event *ev = reserve_common(SYS_NR_RENAMEAT2, EVENT_RENAME, false, &counts);
	if (!ev)
		return 0;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 olddir = 0, newdir = 0;
	const char *oldp = NULL, *newp = NULL;
	int rc = 0;
	rc |= BPF_CORE_READ_INTO(&olddir, sys_regs, di);
	rc |= BPF_CORE_READ_INTO(&oldp, sys_regs, si);
	rc |= BPF_CORE_READ_INTO(&newdir, sys_regs, dx);
	rc |= BPF_CORE_READ_INTO(&newp, sys_regs, r10);
	rc |= BPF_CORE_READ_INTO(&ev->open_flags, sys_regs, r8);
	ev->dirfd = (__s32)olddir;
	ev->new_dirfd = (__s32)newdir;
	if (!rc) {
		read_path_into(ev, ev->path, oldp);
		read_path_into(ev, ev->new_path, newp);
	} else {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
	}
#endif
	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_connect")
int capture_connect(struct pt_regs *ctx)
{
	return handle_sockaddr(ctx, SYS_NR_CONNECT, EVENT_CONNECT);
}

SEC("kprobe/__x64_sys_bind")
int capture_bind(struct pt_regs *ctx)
{
	return handle_sockaddr(ctx, SYS_NR_BIND, EVENT_BIND);
}

SEC("kprobe/__x64_sys_clone")
int capture_clone(struct pt_regs *ctx)
{
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 flags = 0;
	if (BPF_CORE_READ_INTO(&flags, sys_regs, di) == 0)
		record_spawn_context(ctx, flags);
#endif
	return 0;
}

SEC("kprobe/__x64_sys_clone3")
int capture_clone3(struct pt_regs *ctx)
{
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	const void *uargs = NULL;
	__u64 size = 0;
	if (BPF_CORE_READ_INTO(&uargs, sys_regs, di) == 0 &&
	    BPF_CORE_READ_INTO(&size, sys_regs, si) == 0 &&
	    uargs && size >= sizeof(struct mw_clone_args)) {
		struct mw_clone_args args = {};
		if (bpf_probe_read_user(&args, sizeof(args), uargs) == 0)
			record_spawn_context(ctx, args.flags);
	}
#endif
	return 0;
}

SEC("kprobe/__x64_sys_vfork")
int capture_vfork(struct pt_regs *ctx)
{
	record_spawn_context(ctx, CLONE_SPAWN_FLAGS);
	return 0;
}

static __always_inline bool path_ends_with_jspawnhelper(const char *path, __u32 prc)
{
	// Match "/lib/jspawnhelper" (17 bytes + trailing NUL = 18 minimum read len).
	if (prc < 18 || prc >= PATH_MAX_LEN)
		return false;
	__u32 off = prc - 18;
	if (off > PATH_MAX_LEN - 18)
		return false;
	const char needle[17] = "/lib/jspawnhelper";
	#pragma unroll
	for (int i = 0; i < 17; i++) {
		if (path[off + i] != needle[i])
			return false;
	}
	return true;
}

static __always_inline bool lookup_spawn_ctx(
	__u32 tgid,
	__u64 cgroup_id,
	__u64 now_ns,
	struct spawn_ctx *out_ctx,
	__u32 *out_key)
{
	struct spawn_ctx *self_sctx = bpf_map_lookup_elem(&spawn_inflight, &tgid);
	if (self_sctx && self_sctx->cgroup_id == cgroup_id &&
	    now_ns >= self_sctx->boot_ns &&
	    (now_ns - self_sctx->boot_ns) <= SPAWN_TTL_NS) {
		*out_ctx = *self_sctx;
		*out_key = tgid;
		return true;
	}
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *rp = BPF_CORE_READ(task, real_parent);
	if (rp) {
		__u32 rp_tid = (__u32)BPF_CORE_READ(rp, pid);
		__u32 rp_tgid = (__u32)BPF_CORE_READ(rp, tgid);
		struct spawn_ctx *pctx = bpf_map_lookup_elem(&spawn_inflight, &rp_tid);
		if (pctx && pctx->parent_tgid == rp_tgid && pctx->cgroup_id == cgroup_id &&
		    now_ns >= pctx->boot_ns &&
		    (now_ns - pctx->boot_ns) <= SPAWN_TTL_NS) {
			*out_ctx = *pctx;
			*out_key = rp_tid;
			return true;
		}
	}
	return false;
}

static __always_inline int handle_exec(struct pt_regs *ctx, __u32 syscall_nr, bool is_execveat)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u32 tid = (__u32)pid_tgid;
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u64 start_ticks = get_leader_start_ticks();
	__u64 now_ns = bpf_ktime_get_boot_ns();

	struct spawn_ctx sctx = {};
	__u32 matched_key = 0;
	bool have_spawn = lookup_spawn_ctx(tgid, cgroup_id, now_ns, &sctx, &matched_key);
	if (!have_spawn && !is_allowed_target(tgid, cgroup_id, start_ticks))
		return 0;

	__u32 zero = 0;
	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return 0;
	selected_inc(counts, &counts->attempted);

	__u64 *seq = bpf_map_lookup_elem(&sequences, &zero);
	if (!seq)
		return 0;
	__u64 occurrence = __sync_fetch_and_add(seq, 1) + 1;

	struct event *ev = gadget_reserve_buf(&events, sizeof(*ev));
	if (!ev) {
		selected_inc(counts, &counts->reserve_failed);
		return 0;
	}
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->capture_boot_ns = now_ns;
	ev->sequence = occurrence;
	ev->process_start_ticks = start_ticks;
	ev->cgroup_id = cgroup_id;
	ev->cpu = bpf_get_smp_processor_id();
	ev->tgid = tgid;
	ev->tid = tid;
	ev->syscall_nr = syscall_nr;
	ev->event_kind = EVENT_EXEC;
	ev->dirfd = AT_FDCWD;

	bool is_jspawn = false;
#if defined(__TARGET_ARCH_x86)
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	const char *path = NULL;
	const char *const *argv_ptr = NULL;
	int rc = 0;
	if (is_execveat) {
		__u64 dirfd = 0;
		rc |= BPF_CORE_READ_INTO(&dirfd, sys_regs, di);
		rc |= BPF_CORE_READ_INTO(&path, sys_regs, si);
		rc |= BPF_CORE_READ_INTO(&argv_ptr, sys_regs, dx);
		rc |= BPF_CORE_READ_INTO(&ev->open_flags, sys_regs, r8);
		ev->dirfd = (__s32)dirfd;
	} else {
		rc |= BPF_CORE_READ_INTO(&path, sys_regs, di);
		rc |= BPF_CORE_READ_INTO(&argv_ptr, sys_regs, si);
	}
	if (!rc && path) {
		int prc = bpf_probe_read_user_str(ev->path, PATH_MAX_LEN, path);
		if (prc < 0) {
			ev->flags_bits |= FLAG_ARG_READ_ERR;
			ev->arg_read_rc = prc;
		} else {
			ev->arg_read_rc = prc;
			if (prc == PATH_MAX_LEN)
				ev->flags_bits |= FLAG_PATH_TRUNCATED;
			is_jspawn = path_ends_with_jspawnhelper(ev->path, (__u32)prc);
			if (is_execveat && (ev->open_flags & AT_EMPTY_PATH) && ev->path[0] == '\0')
				ev->flags_bits |= FLAG_EXEC_EMPTY_PATH;
			else if (ev->path[0] != '\0' && ev->path[0] != '/')
				ev->flags_bits |= FLAG_EXEC_RELATIVE;
		}
		if (!is_jspawn)
			read_argv_bounded(ev, argv_ptr);
	} else {
		ev->flags_bits |= FLAG_ARG_READ_ERR;
		ev->arg_read_rc = rc ? rc : -14;
	}
#else
	ev->flags_bits |= FLAG_ARG_READ_ERR;
	ev->arg_read_rc = -95;
#endif

	if (is_jspawn) {
		if (have_spawn) {
			if (matched_key != tgid)
				bpf_map_delete_elem(&spawn_inflight, &matched_key);
			sctx.boot_ns = now_ns;
			bpf_map_update_elem(&spawn_inflight, &tgid, &sctx, BPF_ANY);
		}
		gadget_discard_buf(ev);
		return 0;
	}

	if (have_spawn) {
		bpf_map_delete_elem(&spawn_inflight, &matched_key);
		ev->parent_tgid = sctx.parent_tgid;
		ev->parent_tid = sctx.parent_tid;
		ev->parent_correlation_id = sctx.correlation_id;
		ev->flags_bits |= FLAG_SPAWN_CORRELATED;
		ev->ustack = sctx.parent_ustack;
		gadget_submit_buf(ctx, &events, ev, sizeof(*ev));
		selected_inc(counts, &counts->submitted);
		return 0;
	}

	finish_event(ctx, ev, counts);
	return 0;
}

SEC("kprobe/__x64_sys_execve")
int capture_execve(struct pt_regs *ctx)
{
	return handle_exec(ctx, SYS_NR_EXECVE, false);
}

SEC("kprobe/__x64_sys_execveat")
int capture_execveat(struct pt_regs *ctx)
{
	return handle_exec(ctx, SYS_NR_EXECVEAT, true);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
