// SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#ifndef __TARGET_ARCH_x86
#error "jvm_enricher.bpf.c requires -D__TARGET_ARCH_x86"
#endif

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u64 cooldown_ns = 100000000ULL;
const volatile __u32 cooldown_burst = 8;
const volatile __u32 self_tgid = 0;
const volatile __u64 root_cgroup_id = 0;
const volatile __u64 self_cgroup_id = 0;
const volatile __u8 capture_argv = 0;
const volatile __u8 include_jspawnhelper = 0;
const volatile __u8 discover_enabled = 0;

#define EVENT_OPENAT           1
#define EVENT_OPENAT2          2
#define EVENT_CONNECT          3
#define EVENT_BIND             4
#define EVENT_EXEC             5
#define EVENT_PROC_EXEC_NOTIFY 6
#define EVENT_UNLINK           7
#define EVENT_RENAME           8
#define EVENT_MKDIR            9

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
#define FLAG_IS_JSPAWNHELPER  (1U << 6)
#define FLAG_ARGV_TRUNCATED   (1U << 7)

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
	__u32 tokens;
	__u32 settled;
};

struct spawn_ctx {
	__u32 parent_tgid;
	__u32 parent_tid;
	__u64 cgroup_id;
	__u64 correlation_id;
	__u64 boot_ns;
	__u8 stage;
	__u8 pad[7];
};

struct selected_cpu_counts {
	__u64 attempted;
	__u64 submitted;
	__u64 reserve_failed;
	__u64 cooldown_skipped;
	__u64 overflow;
};

struct generic_param {
	__u64 correlation_id;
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

struct event_open_payload {
	__s32 dirfd;
	__u32 pad;
	__u64 open_flags;
	__u64 resolve;
	char path[256];
	__u8 reserved[40];
};

struct event_net_payload {
	__u16 family;
	__u16 sock_type;
	__u16 protocol;
	__u16 port_be;
	__u32 addrlen;
	__s32 fd;
	__u8 addr[16];
	__u16 unix_path_len;
	__u16 pad;
	char unix_path[108];
	__u8 reserved[176];
};

struct event_exec_payload {
	__s32 dirfd;
	__u32 exec_flags;
	__u32 parent_tgid;
	__u32 parent_tid;
	char path[256];
	__u16 argv_len;
	__u8 argc_captured;
	__u8 reserved[45];
};

struct event_fs_payload {
	__s32 dirfd;
	__s32 new_dirfd;
	__u32 fs_flags;
	__u32 pad;
	char path[152];
	char new_path[152];
};

struct event {
	__u64 capture_boot_ns;
	__u64 process_start_ticks;
	__u64 cgroup_id;
	__u64 correlation_id;
	__u64 parent_correlation_id;
	__u32 tgid;
	__u32 tid;
	__u32 cpu;
	__u32 syscall_nr;
	__u16 event_kind;
	__u16 flags_bits;
	__s32 arg_read_rc;
	union {
		struct event_open_payload open;
		struct event_net_payload net;
		struct event_exec_payload exec;
		struct event_fs_payload fs;
		__u8 raw[320];
	} payload;
};

#define EXEC_ARGV_SLOTS 8
#define EXEC_ARGV_SLOT_SIZE 128

struct exec_argv_event {
	struct event base;
	char argv_slots[EXEC_ARGV_SLOTS][EXEC_ARGV_SLOT_SIZE];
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
	__type(value, struct event);
} scratch_event SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct exec_argv_event);
} scratch_exec_argv SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct selected_cpu_counts);
} selected_counts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct generic_param);
} otel_generic_params SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} otel_tc_kprobe SEC(".maps");

static __always_inline void selected_inc(struct selected_cpu_counts *counts, __u64 *field)
{
	if (__sync_fetch_and_add(field, 1) == ~0ULL)
		__sync_fetch_and_or(&counts->overflow, 1);
}

static __attribute__((noinline)) int unwind_otel_kprobe(struct pt_regs *ctx)
{
	__u32 key = 0;
	bpf_tail_call(ctx, &otel_tc_kprobe, key);
	return 0;
}

static __always_inline bool match_target_pid(__u32 tgid, __u64 *out_start_ticks, __u64 *out_cgroup_id)
{
	if (tgid == 0 || (self_tgid != 0 && tgid == self_tgid))
		return false;

	struct target_meta *meta = bpf_map_lookup_elem(&target_pids, &tgid);
	if (!meta)
		return false;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	__u64 start_ticks = BPF_CORE_READ(leader, start_boottime) / 10000000ULL;
	if (meta->start_ticks != 0 && start_ticks != meta->start_ticks)
		return false;

	__u64 cgroup_id = bpf_get_current_cgroup_id();
	if (meta->cgroup_id != 0 && cgroup_id != meta->cgroup_id)
		return false;

	*out_start_ticks = start_ticks;
	*out_cgroup_id = cgroup_id;
	return true;
}

static __always_inline int check_and_consume_cooldown(__u64 cgroup_id, __u32 syscall_nr, __u64 now_ns)
{
	if (cooldown_ns == 0 || cooldown_burst == 0)
		return 1;

	struct cooldown_key ckey = {
		.cgroup_id = cgroup_id,
		.syscall_nr = syscall_nr,
	};
	struct cooldown_val *cval = bpf_map_lookup_elem(&syscall_cooldown, &ckey);
	if (!cval) {
		struct cooldown_val init = {
			.last_ns = now_ns,
			.tokens = cooldown_burst > 0 ? cooldown_burst - 1 : 0,
			.settled = 0,
		};
		bpf_map_update_elem(&syscall_cooldown, &ckey, &init, BPF_ANY);
		return 1;
	}

	if (now_ns > cval->last_ns) {
		__u64 elapsed = now_ns - cval->last_ns;
		__u64 refill = elapsed / cooldown_ns;
		if (refill > 0) {
			__u64 next = (__u64)cval->tokens + refill;
			if (next > cooldown_burst)
				next = cooldown_burst;
			cval->tokens = (__u32)next;
			cval->last_ns += refill * cooldown_ns;
			if (cval->last_ns > now_ns)
				cval->last_ns = now_ns;
		}
	}

	if (cval->tokens == 0 && cval->settled == 1)
		return 0;
	if (cval->tokens > 0)
		cval->tokens -= 1;
	return 1;
}

static __always_inline void latch_cooldown_settled(__u64 cid, __u64 cgroup_id, __u32 syscall_nr)
{
	if (cid == 0 || cooldown_ns == 0 || cooldown_burst == 0)
		return;
	struct cooldown_key settle_key = {
		.cgroup_id = cgroup_id,
		.syscall_nr = syscall_nr,
	};
	struct cooldown_val *cval = bpf_map_lookup_elem(&syscall_cooldown, &settle_key);
	if (cval)
		cval->settled = 1;
}

static __always_inline __u64 run_unwind_and_get_cid(struct pt_regs *ctx)
{
	__u32 zero = 0;
	struct generic_param *params = bpf_map_lookup_elem(&otel_generic_params, &zero);
	if (params)
		params->correlation_id = 0;

	unwind_otel_kprobe(ctx);

	params = bpf_map_lookup_elem(&otel_generic_params, &zero);
	return params ? params->correlation_id : 0;
}

static __always_inline int emit_scratch_event(__u64 cid)
{
	__u32 zero = 0;
	struct event *scratch = bpf_map_lookup_elem(&scratch_event, &zero);
	if (!scratch)
		return 0;
	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return 0;

	struct event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev) {
		selected_inc(counts, &counts->reserve_failed);
		return 0;
	}
	__builtin_memcpy(ev, scratch, sizeof(*ev));
	ev->correlation_id = cid;
	bpf_ringbuf_submit(ev, 0);
	selected_inc(counts, &counts->submitted);
	return 0;
}

static __always_inline int handle_open_syscall(struct pt_regs *ctx, __u16 event_kind, __u32 syscall_nr, bool is_openat2)
{
	__u64 start_ticks = 0, cgroup_id = 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (!match_target_pid(tgid, &start_ticks, &cgroup_id))
		return 0;

	__u32 zero = 0;
	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return 0;
	selected_inc(counts, &counts->attempted);

	__u64 now_ns = bpf_ktime_get_boot_ns();
	if (!check_and_consume_cooldown(cgroup_id, syscall_nr, now_ns)) {
		selected_inc(counts, &counts->cooldown_skipped);
		return 0;
	}

	struct event *scratch = bpf_map_lookup_elem(&scratch_event, &zero);
	if (!scratch)
		return 0;
	__builtin_memset(scratch, 0, sizeof(*scratch));

	scratch->capture_boot_ns = now_ns;
	scratch->process_start_ticks = start_ticks;
	scratch->cgroup_id = cgroup_id;
	scratch->tgid = tgid;
	scratch->tid = (__u32)pid_tgid;
	scratch->cpu = bpf_get_smp_processor_id();
	scratch->syscall_nr = syscall_nr;
	scratch->event_kind = event_kind;

	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 dirfd_raw = 0, path_ptr = 0, arg3 = 0, arg4 = 0;
	int reg_rc = 0, tmp_rc = 0;

	tmp_rc = BPF_CORE_READ_INTO(&dirfd_raw, sys_regs, di);
	if (tmp_rc && !reg_rc)
		reg_rc = tmp_rc;
	tmp_rc = BPF_CORE_READ_INTO(&path_ptr, sys_regs, si);
	if (tmp_rc && !reg_rc)
		reg_rc = tmp_rc;
	tmp_rc = BPF_CORE_READ_INTO(&arg3, sys_regs, dx);
	if (tmp_rc && !reg_rc)
		reg_rc = tmp_rc;
	tmp_rc = BPF_CORE_READ_INTO(&arg4, sys_regs, r10);
	if (tmp_rc && !reg_rc)
		reg_rc = tmp_rc;

	scratch->payload.open.dirfd = (__s32)dirfd_raw;
	if (reg_rc) {
		scratch->arg_read_rc = reg_rc;
		scratch->flags_bits |= FLAG_ARG_READ_ERR;
	} else {
		if (is_openat2) {
			if (arg4 < sizeof(struct mw_open_how)) {
				scratch->arg_read_rc = -22;
				scratch->flags_bits |= FLAG_ARG_READ_ERR;
			} else {
				struct mw_open_how how = {};
				int hrc = bpf_probe_read_user(&how, sizeof(how), (const void *)arg3);
				if (hrc < 0) {
					scratch->arg_read_rc = hrc;
					scratch->flags_bits |= FLAG_ARG_READ_ERR;
				} else {
					scratch->payload.open.open_flags = how.flags;
					scratch->payload.open.resolve = how.resolve;
				}
			}
		} else {
			scratch->payload.open.open_flags = arg3;
			scratch->payload.open.resolve = 0;
		}

		long prc = bpf_probe_read_user_str(scratch->payload.open.path, sizeof(scratch->payload.open.path), (const void *)path_ptr);
		if (prc < 0) {
			if (scratch->arg_read_rc == 0)
				scratch->arg_read_rc = (__s32)prc;
			scratch->flags_bits |= FLAG_ARG_READ_ERR;
		} else {
			if (scratch->arg_read_rc == 0)
				scratch->arg_read_rc = (__s32)prc;
			if ((__u32)prc == sizeof(scratch->payload.open.path))
				scratch->flags_bits |= FLAG_PATH_TRUNCATED;
		}
	}

	__u64 cid = run_unwind_and_get_cid(ctx);
	latch_cooldown_settled(cid, cgroup_id, syscall_nr);
	return emit_scratch_event(cid);
}

static __always_inline void read_socket_meta(__s32 fd, struct event_net_payload *net)
{
	if (fd < 0)
		return;
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct files_struct *files = BPF_CORE_READ(task, files);
	if (!files)
		return;
	struct fdtable *fdt = BPF_CORE_READ(files, fdt);
	if (!fdt)
		return;
	__u32 max_fds = BPF_CORE_READ(fdt, max_fds);
	__u32 ufd = (__u32)fd;
	if (ufd >= max_fds)
		return;
	struct file **fd_arr = BPF_CORE_READ(fdt, fd);
	if (!fd_arr)
		return;
	struct file *f = NULL;
	if (bpf_probe_read_kernel(&f, sizeof(f), fd_arr + ufd) != 0 || !f)
		return;
	struct socket *sock = (struct socket *)BPF_CORE_READ(f, private_data);
	if (!sock)
		return;
	if (BPF_CORE_READ(sock, file) != f)
		return;
	net->sock_type = (__u16)BPF_CORE_READ(sock, type);
	struct sock *sk = BPF_CORE_READ(sock, sk);
	if (sk)
		net->protocol = BPF_CORE_READ(sk, sk_protocol);
}

static __always_inline int handle_net_syscall(struct pt_regs *ctx, __u16 event_kind, __u32 syscall_nr)
{
	__u64 start_ticks = 0, cgroup_id = 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (!match_target_pid(tgid, &start_ticks, &cgroup_id))
		return 0;

	__u32 zero = 0;
	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return 0;
	selected_inc(counts, &counts->attempted);

	__u64 now_ns = bpf_ktime_get_boot_ns();
	if (!check_and_consume_cooldown(cgroup_id, syscall_nr, now_ns)) {
		selected_inc(counts, &counts->cooldown_skipped);
		return 0;
	}

	struct event *scratch = bpf_map_lookup_elem(&scratch_event, &zero);
	if (!scratch)
		return 0;
	__builtin_memset(scratch, 0, sizeof(*scratch));

	scratch->capture_boot_ns = now_ns;
	scratch->process_start_ticks = start_ticks;
	scratch->cgroup_id = cgroup_id;
	scratch->tgid = tgid;
	scratch->tid = (__u32)pid_tgid;
	scratch->cpu = bpf_get_smp_processor_id();
	scratch->syscall_nr = syscall_nr;
	scratch->event_kind = event_kind;

	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 fd_raw = 0, uaddr_ptr = 0, addrlen_raw = 0;
	int reg_rc = 0, tmp_rc = 0;
	tmp_rc = BPF_CORE_READ_INTO(&fd_raw, sys_regs, di);
	if (tmp_rc && !reg_rc)
		reg_rc = tmp_rc;
	tmp_rc = BPF_CORE_READ_INTO(&uaddr_ptr, sys_regs, si);
	if (tmp_rc && !reg_rc)
		reg_rc = tmp_rc;
	tmp_rc = BPF_CORE_READ_INTO(&addrlen_raw, sys_regs, dx);
	if (tmp_rc && !reg_rc)
		reg_rc = tmp_rc;

	scratch->payload.net.fd = (__s32)fd_raw;
	scratch->payload.net.addrlen = (__u32)addrlen_raw;

	if (reg_rc) {
		scratch->arg_read_rc = reg_rc;
		scratch->flags_bits |= FLAG_ARG_READ_ERR;
	} else {
		read_socket_meta((__s32)fd_raw, &scratch->payload.net);

		__u32 alen = (__u32)addrlen_raw;
		if (alen >= 2 && uaddr_ptr != 0) {
			__u16 family = 0;
			int frc = bpf_probe_read_user(&family, sizeof(family), (const void *)uaddr_ptr);
			if (frc < 0) {
				scratch->arg_read_rc = frc;
				scratch->flags_bits |= FLAG_ARG_READ_ERR;
			} else {
				scratch->payload.net.family = family;
				if (family == AF_INET && alen >= sizeof(struct mw_sockaddr_in)) {
					struct mw_sockaddr_in sa4 = {};
					int r4 = bpf_probe_read_user(&sa4, sizeof(sa4), (const void *)uaddr_ptr);
					if (r4 < 0) {
						scratch->arg_read_rc = r4;
						scratch->flags_bits |= FLAG_ARG_READ_ERR;
					} else {
						scratch->payload.net.port_be = sa4.sin_port;
						__builtin_memcpy(scratch->payload.net.addr, sa4.sin_addr, 4);
					}
				} else if (family == AF_INET6 && alen >= sizeof(struct mw_sockaddr_in6)) {
					struct mw_sockaddr_in6 sa6 = {};
					int r6 = bpf_probe_read_user(&sa6, sizeof(sa6), (const void *)uaddr_ptr);
					if (r6 < 0) {
						scratch->arg_read_rc = r6;
						scratch->flags_bits |= FLAG_ARG_READ_ERR;
					} else {
						scratch->payload.net.port_be = sa6.sin6_port;
						__builtin_memcpy(scratch->payload.net.addr, sa6.sin6_addr, 16);
					}
				} else if (family == AF_UNIX && alen > 2) {
					__u32 plen = alen - 2;
					if (plen > sizeof(scratch->payload.net.unix_path))
						plen = sizeof(scratch->payload.net.unix_path);
					if (plen > 0 && plen <= sizeof(scratch->payload.net.unix_path)) {
						int ru = bpf_probe_read_user(scratch->payload.net.unix_path, plen, (const void *)(uaddr_ptr + 2));
						if (ru < 0) {
							scratch->arg_read_rc = ru;
							scratch->flags_bits |= FLAG_ARG_READ_ERR;
						} else {
							scratch->payload.net.unix_path_len = (__u16)plen;
							if (scratch->payload.net.unix_path[0] == '\0')
								scratch->flags_bits |= FLAG_ABSTRACT_UNIX;
						}
					}
				}
			}
		}
	}

	__u64 cid = run_unwind_and_get_cid(ctx);
	latch_cooldown_settled(cid, cgroup_id, syscall_nr);
	return emit_scratch_event(cid);
}

static __always_inline int handle_spawn_fork(struct pt_regs *ctx)
{
	__u64 start_ticks = 0, cgroup_id = 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u32 tid = (__u32)pid_tgid;
	if (!match_target_pid(tgid, &start_ticks, &cgroup_id))
		return 0;

	__u64 cid = run_unwind_and_get_cid(ctx);
	if (cid == 0)
		return 0;

	struct spawn_ctx sctx = {
		.parent_tgid = tgid,
		.parent_tid = tid,
		.cgroup_id = cgroup_id,
		.correlation_id = cid,
		.boot_ns = bpf_ktime_get_boot_ns(),
		.stage = 1,
	};
	bpf_map_update_elem(&spawn_inflight, &tid, &sctx, BPF_ANY);
	return 0;
}

static __always_inline bool path_ends_with_jspawnhelper(const char *path, __u32 prc)
{
	// Match "/lib/jspawnhelper" (17 bytes + trailing NUL = 18 minimum read len).
	if (prc < 18 || prc >= 256)
		return false;
	__u32 off = prc - 18;
	if (off > 256 - 18)
		return false;
	const char needle[17] = "/lib/jspawnhelper";
#pragma unroll
	for (int i = 0; i < 17; i++) {
		if (path[off + i] != needle[i])
			return false;
	}
	return true;
}

static __always_inline int handle_exec_syscall(struct pt_regs *ctx, __u32 syscall_nr, bool is_execveat)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u32 tid = (__u32)pid_tgid;
	if (tgid == 0 || (self_tgid != 0 && tgid == self_tgid))
		return 0;

	__u64 cgroup_id = bpf_get_current_cgroup_id();
	__u32 *cg_ref = bpf_map_lookup_elem(&target_cgroups, &cgroup_id);
	struct target_meta *direct_meta = bpf_map_lookup_elem(&target_pids, &tgid);
	if ((!cg_ref || *cg_ref == 0) && !direct_meta)
		return 0;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	__u64 start_ticks = BPF_CORE_READ(leader, start_boottime) / 10000000ULL;
	if (direct_meta && direct_meta->start_ticks != 0 && start_ticks != direct_meta->start_ticks)
		direct_meta = NULL;
	if ((!cg_ref || *cg_ref == 0) && !direct_meta)
		return 0;

	__u64 now_ns = bpf_ktime_get_boot_ns();
	__u32 zero = 0;
	struct event *scratch = bpf_map_lookup_elem(&scratch_event, &zero);
	if (!scratch)
		return 0;
	__builtin_memset(scratch, 0, sizeof(*scratch));

	scratch->capture_boot_ns = now_ns;
	scratch->process_start_ticks = start_ticks;
	scratch->cgroup_id = cgroup_id;
	scratch->tgid = tgid;
	scratch->tid = tid;
	scratch->cpu = bpf_get_smp_processor_id();
	scratch->syscall_nr = syscall_nr;
	scratch->event_kind = EVENT_EXEC;

	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 dirfd_raw = (__u64)(__s64)AT_FDCWD;
	__u64 path_ptr = 0, argv_ptr = 0, flags_raw = 0;
	int reg_rc = 0, tmp_rc = 0;

	if (is_execveat) {
		tmp_rc = BPF_CORE_READ_INTO(&dirfd_raw, sys_regs, di);
		if (tmp_rc && !reg_rc) reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&path_ptr, sys_regs, si);
		if (tmp_rc && !reg_rc) reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&argv_ptr, sys_regs, dx);
		if (tmp_rc && !reg_rc) reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&flags_raw, sys_regs, r8);
		if (tmp_rc && !reg_rc) reg_rc = tmp_rc;
	} else {
		tmp_rc = BPF_CORE_READ_INTO(&path_ptr, sys_regs, di);
		if (tmp_rc && !reg_rc) reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&argv_ptr, sys_regs, si);
		if (tmp_rc && !reg_rc) reg_rc = tmp_rc;
	}

	scratch->payload.exec.dirfd = (__s32)dirfd_raw;
	scratch->payload.exec.exec_flags = (__u32)flags_raw;
	if (is_execveat && (flags_raw & AT_EMPTY_PATH))
		scratch->flags_bits |= FLAG_EXEC_EMPTY_PATH;

	long prc = 0;
	if (reg_rc) {
		scratch->arg_read_rc = reg_rc;
		scratch->flags_bits |= FLAG_ARG_READ_ERR;
	} else {
		prc = bpf_probe_read_user_str(scratch->payload.exec.path, sizeof(scratch->payload.exec.path), (const void *)path_ptr);
		if (prc < 0) {
			scratch->arg_read_rc = (__s32)prc;
			scratch->flags_bits |= FLAG_ARG_READ_ERR;
		} else {
			scratch->arg_read_rc = (__s32)prc;
			if ((__u32)prc == sizeof(scratch->payload.exec.path))
				scratch->flags_bits |= FLAG_PATH_TRUNCATED;
			if (is_execveat && (__s32)dirfd_raw != AT_FDCWD && scratch->payload.exec.path[0] != '/')
				scratch->flags_bits |= FLAG_EXEC_RELATIVE;
		}
	}

	__u32 matched_key = 0;
	struct spawn_ctx sctx_copy = {};
	bool have_spawn = false;

	struct spawn_ctx *self_sctx = bpf_map_lookup_elem(&spawn_inflight, &tgid);
	if (self_sctx && self_sctx->cgroup_id == cgroup_id &&
	    now_ns >= self_sctx->boot_ns && (now_ns - self_sctx->boot_ns) <= SPAWN_TTL_NS) {
		sctx_copy = *self_sctx;
		matched_key = tgid;
		have_spawn = true;
	} else {
		struct task_struct *rp = BPF_CORE_READ(task, real_parent);
		if (rp) {
			__u32 rp_tid = (__u32)BPF_CORE_READ(rp, pid);
			__u32 rp_tgid = (__u32)BPF_CORE_READ(rp, tgid);
			struct spawn_ctx *pctx = bpf_map_lookup_elem(&spawn_inflight, &rp_tid);
			if (pctx && pctx->parent_tgid == rp_tgid && pctx->cgroup_id == cgroup_id &&
			    now_ns >= pctx->boot_ns && (now_ns - pctx->boot_ns) <= SPAWN_TTL_NS) {
				sctx_copy = *pctx;
				matched_key = rp_tid;
				have_spawn = true;
			}
		}
	}

	bool is_jspawn = prc > 0 && path_ends_with_jspawnhelper(scratch->payload.exec.path, (__u32)prc);
	if (is_jspawn) {
		scratch->flags_bits |= FLAG_IS_JSPAWNHELPER;
		if (have_spawn) {
			if (matched_key != tgid)
				bpf_map_delete_elem(&spawn_inflight, &matched_key);
			sctx_copy.stage = 2;
			sctx_copy.boot_ns = now_ns;
			bpf_map_update_elem(&spawn_inflight, &tgid, &sctx_copy, BPF_ANY);
		}
		if (include_jspawnhelper == 0)
			return 0;
	} else if (have_spawn) {
		bpf_map_delete_elem(&spawn_inflight, &matched_key);
	}

	__u64 cid = 0;
	if (have_spawn) {
		scratch->parent_correlation_id = sctx_copy.correlation_id;
		scratch->payload.exec.parent_tgid = sctx_copy.parent_tgid;
		scratch->payload.exec.parent_tid = sctx_copy.parent_tid;
		scratch->flags_bits |= FLAG_SPAWN_CORRELATED;
	} else if (direct_meta != NULL) {
		cid = run_unwind_and_get_cid(ctx);
		scratch = bpf_map_lookup_elem(&scratch_event, &zero);
		if (!scratch)
			return 0;
	} else {
		return 0;
	}

	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return 0;
	selected_inc(counts, &counts->attempted);

	if (capture_argv != 0 && argv_ptr != 0) {
		struct exec_argv_event *ext = bpf_map_lookup_elem(&scratch_exec_argv, &zero);
		if (ext) {
			__u8 argc = 0;
			__u16 total_len = 0;
			bool stopped = false;
#pragma unroll
			for (int i = 0; i < EXEC_ARGV_SLOTS; i++) {
				__builtin_memset(ext->argv_slots[i], 0, EXEC_ARGV_SLOT_SIZE);
				if (!stopped) {
					const char *arg_ptr = NULL;
					if (bpf_probe_read_user(&arg_ptr, sizeof(arg_ptr), (const void *)(argv_ptr + (__u64)i * sizeof(char *))) != 0) {
						scratch->flags_bits |= FLAG_ARGV_TRUNCATED;
						stopped = true;
					} else if (!arg_ptr) {
						stopped = true;
					} else {
						long arc = bpf_probe_read_user_str(ext->argv_slots[i], EXEC_ARGV_SLOT_SIZE, arg_ptr);
						if (arc <= 0) {
							scratch->flags_bits |= FLAG_ARGV_TRUNCATED;
							stopped = true;
						} else {
							argc++;
							total_len += (__u16)arc;
							if ((__u32)arc == EXEC_ARGV_SLOT_SIZE)
								scratch->flags_bits |= FLAG_ARGV_TRUNCATED;
						}
					}
				}
			}
			if (!stopped) {
				const char *extra_ptr = NULL;
				if (bpf_probe_read_user(&extra_ptr, sizeof(extra_ptr), (const void *)(argv_ptr + (__u64)EXEC_ARGV_SLOTS * sizeof(char *))) != 0 || extra_ptr != NULL) {
					scratch->flags_bits |= FLAG_ARGV_TRUNCATED;
				}
			}
			scratch->payload.exec.argc_captured = argc;
			scratch->payload.exec.argv_len = total_len;
			if (argc > 0) {
				struct exec_argv_event *ev_ext = bpf_ringbuf_reserve(&events, sizeof(*ev_ext), 0);
				if (!ev_ext) {
					selected_inc(counts, &counts->reserve_failed);
					return 0;
				}
				__builtin_memcpy(&ev_ext->base, scratch, sizeof(*scratch));
				ev_ext->base.correlation_id = cid;
#pragma unroll
				for (int i = 0; i < EXEC_ARGV_SLOTS; i++) {
					__builtin_memcpy(ev_ext->argv_slots[i], ext->argv_slots[i], EXEC_ARGV_SLOT_SIZE);
				}
				bpf_ringbuf_submit(ev_ext, 0);
				selected_inc(counts, &counts->submitted);
				return 0;
			}
		}
	}

	return emit_scratch_event(cid);
}

static __always_inline int handle_fs_single_path_syscall(struct pt_regs *ctx, __u16 event_kind, __u32 syscall_nr, bool has_dirfd, bool has_flags)
{
	__u64 start_ticks = 0, cgroup_id = 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (!match_target_pid(tgid, &start_ticks, &cgroup_id))
		return 0;

	__u32 zero = 0;
	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return 0;
	selected_inc(counts, &counts->attempted);

	__u64 now_ns = bpf_ktime_get_boot_ns();
	if (!check_and_consume_cooldown(cgroup_id, syscall_nr, now_ns)) {
		selected_inc(counts, &counts->cooldown_skipped);
		return 0;
	}

	struct event *scratch = bpf_map_lookup_elem(&scratch_event, &zero);
	if (!scratch)
		return 0;
	__builtin_memset(scratch, 0, sizeof(*scratch));

	scratch->capture_boot_ns = now_ns;
	scratch->process_start_ticks = start_ticks;
	scratch->cgroup_id = cgroup_id;
	scratch->tgid = tgid;
	scratch->tid = (__u32)pid_tgid;
	scratch->cpu = bpf_get_smp_processor_id();
	scratch->syscall_nr = syscall_nr;
	scratch->event_kind = event_kind;

	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 dirfd_raw = (__u64)(__s64)AT_FDCWD, path_ptr = 0, flags_raw = 0;
	int reg_rc = 0, tmp_rc = 0;
	if (has_dirfd) {
		tmp_rc = BPF_CORE_READ_INTO(&dirfd_raw, sys_regs, di);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&path_ptr, sys_regs, si);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		if (has_flags) {
			tmp_rc = BPF_CORE_READ_INTO(&flags_raw, sys_regs, dx);
			if (tmp_rc && !reg_rc)
				reg_rc = tmp_rc;
		}
	} else {
		tmp_rc = BPF_CORE_READ_INTO(&path_ptr, sys_regs, di);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		if (has_flags) {
			tmp_rc = BPF_CORE_READ_INTO(&flags_raw, sys_regs, si);
			if (tmp_rc && !reg_rc)
				reg_rc = tmp_rc;
		}
	}

	scratch->payload.open.dirfd = (__s32)dirfd_raw;
	scratch->payload.open.open_flags = flags_raw;
	if (reg_rc) {
		scratch->arg_read_rc = reg_rc;
		scratch->flags_bits |= FLAG_ARG_READ_ERR;
	} else {
		long prc = bpf_probe_read_user_str(scratch->payload.open.path, sizeof(scratch->payload.open.path), (const void *)path_ptr);
		if (prc < 0) {
			scratch->arg_read_rc = (__s32)prc;
			scratch->flags_bits |= FLAG_ARG_READ_ERR;
		} else {
			scratch->arg_read_rc = (__s32)prc;
			if ((__u32)prc == sizeof(scratch->payload.open.path))
				scratch->flags_bits |= FLAG_PATH_TRUNCATED;
		}
	}

	__u64 cid = run_unwind_and_get_cid(ctx);
	latch_cooldown_settled(cid, cgroup_id, syscall_nr);
	return emit_scratch_event(cid);
}

static __always_inline int handle_rename_syscall(struct pt_regs *ctx, __u32 syscall_nr, bool has_dirfd, bool has_flags)
{
	__u64 start_ticks = 0, cgroup_id = 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (!match_target_pid(tgid, &start_ticks, &cgroup_id))
		return 0;

	__u32 zero = 0;
	struct selected_cpu_counts *counts = bpf_map_lookup_elem(&selected_counts, &zero);
	if (!counts)
		return 0;
	selected_inc(counts, &counts->attempted);

	__u64 now_ns = bpf_ktime_get_boot_ns();
	if (!check_and_consume_cooldown(cgroup_id, syscall_nr, now_ns)) {
		selected_inc(counts, &counts->cooldown_skipped);
		return 0;
	}

	struct event *scratch = bpf_map_lookup_elem(&scratch_event, &zero);
	if (!scratch)
		return 0;
	__builtin_memset(scratch, 0, sizeof(*scratch));

	scratch->capture_boot_ns = now_ns;
	scratch->process_start_ticks = start_ticks;
	scratch->cgroup_id = cgroup_id;
	scratch->tgid = tgid;
	scratch->tid = (__u32)pid_tgid;
	scratch->cpu = bpf_get_smp_processor_id();
	scratch->syscall_nr = syscall_nr;
	scratch->event_kind = EVENT_RENAME;

	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 old_dirfd = (__u64)(__s64)AT_FDCWD, new_dirfd = (__u64)(__s64)AT_FDCWD;
	__u64 old_path_ptr = 0, new_path_ptr = 0, flags_raw = 0;
	int reg_rc = 0, tmp_rc = 0;
	if (has_dirfd) {
		tmp_rc = BPF_CORE_READ_INTO(&old_dirfd, sys_regs, di);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&old_path_ptr, sys_regs, si);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&new_dirfd, sys_regs, dx);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&new_path_ptr, sys_regs, r10);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		if (has_flags) {
			tmp_rc = BPF_CORE_READ_INTO(&flags_raw, sys_regs, r8);
			if (tmp_rc && !reg_rc)
				reg_rc = tmp_rc;
		}
	} else {
		tmp_rc = BPF_CORE_READ_INTO(&old_path_ptr, sys_regs, di);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
		tmp_rc = BPF_CORE_READ_INTO(&new_path_ptr, sys_regs, si);
		if (tmp_rc && !reg_rc)
			reg_rc = tmp_rc;
	}

	scratch->payload.fs.dirfd = (__s32)old_dirfd;
	scratch->payload.fs.new_dirfd = (__s32)new_dirfd;
	scratch->payload.fs.fs_flags = (__u32)flags_raw;
	if (reg_rc) {
		scratch->arg_read_rc = reg_rc;
		scratch->flags_bits |= FLAG_ARG_READ_ERR;
	} else {
		long prc1 = bpf_probe_read_user_str(scratch->payload.fs.path, sizeof(scratch->payload.fs.path), (const void *)old_path_ptr);
		if (prc1 < 0) {
			scratch->arg_read_rc = (__s32)prc1;
			scratch->flags_bits |= FLAG_ARG_READ_ERR;
		} else {
			scratch->arg_read_rc = (__s32)prc1;
			if ((__u32)prc1 == sizeof(scratch->payload.fs.path))
				scratch->flags_bits |= FLAG_PATH_TRUNCATED;
		}
		long prc2 = bpf_probe_read_user_str(scratch->payload.fs.new_path, sizeof(scratch->payload.fs.new_path), (const void *)new_path_ptr);
		if (prc2 < 0) {
			if (scratch->arg_read_rc == 0)
				scratch->arg_read_rc = (__s32)prc2;
			scratch->flags_bits |= FLAG_ARG_READ_ERR;
		} else if ((__u32)prc2 == sizeof(scratch->payload.fs.new_path)) {
			scratch->flags_bits |= FLAG_PATH_TRUNCATED;
		}
	}

	__u64 cid = run_unwind_and_get_cid(ctx);
	latch_cooldown_settled(cid, cgroup_id, syscall_nr);
	return emit_scratch_event(cid);
}

SEC("kprobe/__x64_sys_openat")
int handle_openat(struct pt_regs *ctx)
{
	return handle_open_syscall(ctx, EVENT_OPENAT, SYS_NR_OPENAT, false);
}

SEC("kprobe/__x64_sys_openat2")
int handle_openat2(struct pt_regs *ctx)
{
	return handle_open_syscall(ctx, EVENT_OPENAT2, SYS_NR_OPENAT2, true);
}

SEC("kprobe/__x64_sys_unlink")
int handle_unlink(struct pt_regs *ctx)
{
	return handle_fs_single_path_syscall(ctx, EVENT_UNLINK, SYS_NR_UNLINK, false, false);
}

SEC("kprobe/__x64_sys_unlinkat")
int handle_unlinkat(struct pt_regs *ctx)
{
	return handle_fs_single_path_syscall(ctx, EVENT_UNLINK, SYS_NR_UNLINKAT, true, true);
}

SEC("kprobe/__x64_sys_rmdir")
int handle_rmdir(struct pt_regs *ctx)
{
	return handle_fs_single_path_syscall(ctx, EVENT_UNLINK, SYS_NR_RMDIR, false, false);
}

SEC("kprobe/__x64_sys_mkdir")
int handle_mkdir(struct pt_regs *ctx)
{
	return handle_fs_single_path_syscall(ctx, EVENT_MKDIR, SYS_NR_MKDIR, false, true);
}

SEC("kprobe/__x64_sys_mkdirat")
int handle_mkdirat(struct pt_regs *ctx)
{
	return handle_fs_single_path_syscall(ctx, EVENT_MKDIR, SYS_NR_MKDIRAT, true, true);
}

SEC("kprobe/__x64_sys_rename")
int handle_rename(struct pt_regs *ctx)
{
	return handle_rename_syscall(ctx, SYS_NR_RENAME, false, false);
}

SEC("kprobe/__x64_sys_renameat")
int handle_renameat(struct pt_regs *ctx)
{
	return handle_rename_syscall(ctx, SYS_NR_RENAMEAT, true, false);
}

SEC("kprobe/__x64_sys_renameat2")
int handle_renameat2(struct pt_regs *ctx)
{
	return handle_rename_syscall(ctx, SYS_NR_RENAMEAT2, true, true);
}

SEC("kprobe/__x64_sys_connect")
int handle_connect(struct pt_regs *ctx)
{
	return handle_net_syscall(ctx, EVENT_CONNECT, SYS_NR_CONNECT);
}

SEC("kprobe/__x64_sys_bind")
int handle_bind(struct pt_regs *ctx)
{
	return handle_net_syscall(ctx, EVENT_BIND, SYS_NR_BIND);
}

static __always_inline bool is_enrolled_tgid(void)
{
	__u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (tgid == 0 || (self_tgid != 0 && tgid == self_tgid))
		return false;
	return bpf_map_lookup_elem(&target_pids, &tgid) != NULL;
}

SEC("kprobe/__x64_sys_clone3")
int handle_clone3(struct pt_regs *ctx)
{
	if (!is_enrolled_tgid())
		return 0;
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 uargs_ptr = 0, size = 0;
	if (BPF_CORE_READ_INTO(&uargs_ptr, sys_regs, di) != 0)
		return 0;
	if (BPF_CORE_READ_INTO(&size, sys_regs, si) != 0)
		return 0;
	if (size < sizeof(struct mw_clone_args) || uargs_ptr == 0)
		return 0;
	struct mw_clone_args cl = {};
	if (bpf_probe_read_user(&cl, sizeof(cl), (const void *)uargs_ptr) != 0)
		return 0;
	if ((cl.flags & CLONE_SPAWN_FLAGS) != CLONE_SPAWN_FLAGS)
		return 0;
	return handle_spawn_fork(ctx);
}

SEC("kprobe/__x64_sys_vfork")
int handle_vfork(struct pt_regs *ctx)
{
	return handle_spawn_fork(ctx);
}

SEC("kprobe/__x64_sys_clone")
int handle_clone(struct pt_regs *ctx)
{
	if (!is_enrolled_tgid())
		return 0;
	struct pt_regs *sys_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
	__u64 flags = 0;
	if (BPF_CORE_READ_INTO(&flags, sys_regs, di) != 0)
		return 0;
	if ((flags & CLONE_SPAWN_FLAGS) != CLONE_SPAWN_FLAGS)
		return 0;
	return handle_spawn_fork(ctx);
}

SEC("kprobe/__x64_sys_execve")
int handle_execve(struct pt_regs *ctx)
{
	return handle_exec_syscall(ctx, SYS_NR_EXECVE, false);
}

SEC("kprobe/__x64_sys_execveat")
int handle_execveat(struct pt_regs *ctx)
{
	return handle_exec_syscall(ctx, SYS_NR_EXECVEAT, true);
}

SEC("tracepoint/sched/sched_process_exec")
int handle_sched_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	if (discover_enabled == 0)
		return 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	if (tgid == 0 || (self_tgid != 0 && tgid == self_tgid))
		return 0;
	__u64 cgroup_id = bpf_get_current_cgroup_id();
	if (cgroup_id == 0 || (root_cgroup_id != 0 && cgroup_id == root_cgroup_id) ||
	    (self_cgroup_id != 0 && cgroup_id == self_cgroup_id))
		return 0;

	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	__u64 start_ticks = BPF_CORE_READ(leader, start_boottime) / 10000000ULL;

	struct event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
	if (!ev)
		return 0;
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->capture_boot_ns = bpf_ktime_get_boot_ns();
	ev->process_start_ticks = start_ticks;
	ev->cgroup_id = cgroup_id;
	ev->tgid = tgid;
	ev->tid = (__u32)pid_tgid;
	ev->cpu = bpf_get_smp_processor_id();
	ev->event_kind = EVENT_PROC_EXEC_NOTIFY;
	bpf_ringbuf_submit(ev, 0);
	return 0;
}
