package dev.mazewall.ffi

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.foreign.MemoryLayout
import kotlin.io.path.Path
import kotlin.io.path.exists

/** Compares the FFM layouts with the C headers installed on the test host. */
class CAbiLayoutOracleTest {
    @Test
    fun `manual layouts match the host C ABI`() {
        val oracle = Path("build", "abi-oracle", "layout-oracle")
        assertTrue(oracle.exists(), "C ABI oracle was not built; run :platform:compileCAbiOracle")
        val process = ProcessBuilder(oracle.toAbsolutePath().toString()).start()
        val actual = process.inputStream.bufferedReader().readLines().associate { line ->
            val (key, value) = line.split("=", limit = 2)
            key to value.toLong()
        }
        assertEquals(0, process.waitFor(), "C ABI oracle failed")

        expectedLayouts().forEach { (key, expected) ->
            assertEquals(expected, actual[key], "C ABI mismatch for $key")
        }
        assertLandlockRulesetPrefix(actual)
        assertSubprocessOracleContracts(actual)
        assertStage5ProfilerOracleConstants(actual)
        assertScopedTcpInfoAndStatPrefix(actual)
        assertMemfdAndSealConstants(actual)
        assertOpenFlagsAndHostSyscalls(actual)
        assertCloneArgsAndCgroupConstants(actual)
    }

    @Test
    fun `all Syscall numbers and host security-sensitive syscalls match system syscall headers`() {
        val arch = Arch.current()
        val hostSyscalls = readHostSyscallMacros()
        assertTrue(hostSyscalls.size >= 250, "Expected at least 250 __NR_* macros from <sys/syscall.h>, got ${hostSyscalls.size}")

        for (syscall in Syscall.entries) {
            val expected = syscall.numberFor(arch)
            if (expected < 0) continue
            val hostVal =
                hostSyscalls[syscall.linuxName]
                    ?: if (syscall == Syscall.FSTATAT) hostSyscalls["fstatat"] else null
            if (hostVal == null && syscall in SyscallGroups.EXTRA_HARDENING_ALL) {
                continue
            }
            assertEquals(expected.toLong(), hostVal?.toLong(), "UAPI mismatch for Syscall.${syscall.name} (${syscall.linuxName}) on ${arch.name}")
        }

        val verifiedExtraCount =
            SyscallGroups.EXTRA_HARDENING_ALL.count { it.numberFor(arch) >= 0 && hostSyscalls.containsKey(it.linuxName) }
        assertTrue(
            verifiedExtraCount >= 25,
            "Expected at least 25 EXTRA_HARDENING_ALL syscalls in <sys/syscall.h> on ${arch.name}, got $verifiedExtraCount",
        )

        assertEquals(
            Syscall.entries.filter { it in SyscallGroups.EXTRA_HARDENING_ALL }.toSet(),
            SyscallGroups.EXTRA_HARDENING_ALL.toSet(),
            "SyscallGroups.EXTRA_HARDENING_ALL must reference valid Syscall constants",
        )

        val knownNames =
            buildSet {
                Syscall.entries.forEach { add(it.linuxName) }
                add("fstatat")
            }
        val unclassified =
            hostSyscalls.keys
                .filter { SECURITY_SENSITIVE_SYSCALL_REGEX.containsMatchIn(it) }
                .filterNot { it in knownNames || it in REVIEWED_UNCLASSIFIED_HOST_SYSCALLS }
                .sorted()
        assertTrue(
            unclassified.isEmpty(),
            "Unclassified host security-sensitive syscalls in <sys/syscall.h> on ${arch.name}: $unclassified",
        )
    }

    private fun readHostSyscallMacros(): Map<String, Int> {
        val process = ProcessBuilder("cc", "-dM", "-E", "-x", "c", "-").start()
        process.outputStream.bufferedWriter().use { writer ->
            writer.write("#include <sys/syscall.h>\n")
        }
        val macroRegex = Regex("""^#define __NR_([a-zA-Z0-9_]+)\s+([0-9]+)$""")
        val macros = LinkedHashMap<String, Int>()
        process.inputStream.bufferedReader().useLines { lines ->
            for (line in lines) {
                val match = macroRegex.matchEntire(line.trim()) ?: continue
                macros[match.groupValues[1]] = match.groupValues[2].toInt()
            }
        }
        assertEquals(0, process.waitFor(), "cc preprocessor failed reading <sys/syscall.h>")
        return macros
    }

    @Test
    fun `arch open flags match Linux x86_64 and aarch64 UAPI bitmasks`() {
        val amd64 = NativeConstants.openFlagsFor(Arch.AMD64)
        assertEquals(0x00004000, amd64.direct)
        assertEquals(0x00008000, amd64.largefile)
        assertEquals(0x00010000, amd64.directory)
        assertEquals(0x00020000, amd64.nofollow)
        assertEquals(0x00410000, amd64.tmpfile)

        val aarch64 = NativeConstants.openFlagsFor(Arch.AARCH64)
        assertEquals(0x00004000, aarch64.directory)
        assertEquals(0x00008000, aarch64.nofollow)
        assertEquals(0x00010000, aarch64.direct)
        assertEquals(0x00020000, aarch64.largefile)
        assertEquals(0x00404000, aarch64.tmpfile)
    }

    private fun assertOpenFlagsAndHostSyscalls(actual: Map<String, Long>) {
        val arch = Arch.current()
        val flags = NativeConstants.openFlagsFor(arch)
        assertEquals(NativeConstants.O_NOFOLLOW.toLong(), actual.getValue("flag.O_NOFOLLOW"))
        assertEquals(flags.nofollow.toLong(), actual.getValue("flag.O_NOFOLLOW"))
        assertEquals(NativeConstants.O_DIRECTORY.toLong(), actual.getValue("flag.O_DIRECTORY"))
        assertEquals(flags.directory.toLong(), actual.getValue("flag.O_DIRECTORY"))
        assertEquals(NativeConstants.O_CLOEXEC.toLong(), actual.getValue("flag.O_CLOEXEC"))
        assertEquals(NativeConstants.O_NONBLOCK, actual.getValue("flag.O_NONBLOCK"))
        assertEquals(NativeConstants.O_CREAT.toLong(), actual.getValue("flag.O_CREAT"))
        assertEquals(NativeConstants.O_TRUNC.toLong(), actual.getValue("flag.O_TRUNC"))
        assertEquals(NativeConstants.O_APPEND.toLong(), actual.getValue("flag.O_APPEND"))
        assertEquals(NativeConstants.O_RDONLY.toLong(), actual.getValue("flag.O_RDONLY"))
        assertEquals(NativeConstants.O_WRONLY.toLong(), actual.getValue("flag.O_WRONLY"))
        assertEquals(NativeConstants.O_RDWR.toLong(), actual.getValue("flag.O_RDWR"))
        assertEquals(NativeConstants.O_ACCMODE.toLong(), actual.getValue("flag.O_ACCMODE"))
        assertEquals(flags.direct.toLong(), actual.getValue("flag.O_DIRECT"))
        // glibc on 64-bit Linux defines userspace O_LARGEFILE as 0, while the kernel ABI passes 0x8000 (x86_64) / 0x20000 (aarch64).
        val hostLargefile = actual.getValue("flag.O_LARGEFILE")
        assertTrue(hostLargefile == 0L || hostLargefile == flags.largefile.toLong(), "Unexpected O_LARGEFILE=$hostLargefile (expected 0 or ${flags.largefile})")
        actual["flag.O_TMPFILE"]?.let { assertEquals(flags.tmpfile.toLong(), it) }
        assertEquals(NativeConstants.RESOLVE_BENEATH, actual.getValue("const.RESOLVE_BENEATH"))
        assertEquals(NativeConstants.RESOLVE_IN_ROOT, actual.getValue("const.RESOLVE_IN_ROOT"))
        assertEquals(NativeConstants.S_IFREG.toLong(), actual.getValue("const.S_IFREG"))
        assertEquals(NativeConstants.S_IFDIR.toLong(), actual.getValue("const.S_IFDIR"))
        assertEquals(NativeConstants.S_IFLNK.toLong(), actual.getValue("const.S_IFLNK"))
        assertEquals(0x1000L, actual.getValue("const.S_IFIFO"))
        assertEquals(0x2000L, actual.getValue("const.S_IFCHR"))
        assertEquals(0x6000L, actual.getValue("const.S_IFBLK"))
        assertEquals(NativeConstants.AF_INET.toLong(), actual.getValue("const.AF_INET"))
        assertEquals(NativeConstants.AF_INET6.toLong(), actual.getValue("const.AF_INET6"))
        assertEquals(NativeConstants.SOCK_DGRAM.toLong(), actual.getValue("const.SOCK_DGRAM"))
        assertEquals(NativeConstants.SOCK_RAW.toLong(), actual.getValue("const.SOCK_RAW"))
        assertEquals(NativeConstants.POLLIN.toLong(), actual.getValue("const.POLLIN"))
        assertEquals(NativeConstants.POLLERR.toLong(), actual.getValue("const.POLLERR"))
        assertEquals(NativeConstants.POLLHUP.toLong(), actual.getValue("const.POLLHUP"))
        assertEquals(NativeConstants.POLLNVAL.toLong(), actual.getValue("const.POLLNVAL"))
        assertEquals(0x80L, actual.getValue("const.O_EXCL"))
        assertEquals(0x100L, actual.getValue("const.O_NOCTTY"))
        assertEquals(0x1000L, actual.getValue("const.O_DSYNC"))
        assertEquals(0x40000L, actual.getValue("const.O_NOATIME"))
        assertEquals(0x100000L + 0x1000L, actual.getValue("const.O_SYNC"))
        assertHostSyscallNumbers(actual, arch)
    }

    private fun assertHostSyscallNumbers(
        actual: Map<String, Long>,
        arch: Arch,
    ) {
        val expectedNrs =
            mapOf(
                "__NR_open" to arch[Syscall.OPEN],
                "__NR_openat" to arch[Syscall.OPENAT],
                "__NR_openat2" to arch[Syscall.OPENAT2],
                "__NR_access" to arch[Syscall.ACCESS],
                "__NR_faccessat" to arch[Syscall.FACCESSAT],
                "__NR_faccessat2" to arch[Syscall.FACCESSAT2],
                "__NR_newfstatat" to arch[Syscall.FSTATAT],
                "__NR_statx" to arch[Syscall.STATX],
                "__NR_recvmsg" to arch[Syscall.RECVMSG],
                "__NR_readv" to arch[Syscall.READV],
                "__NR_writev" to arch[Syscall.WRITEV],
                "__NR_preadv" to arch[Syscall.PREADV],
                "__NR_pwritev" to arch[Syscall.PWRITEV],
                "__NR_preadv2" to arch[Syscall.PREADV2],
                "__NR_pwritev2" to arch[Syscall.PWRITEV2],
                "__NR_futex_waitv" to arch[Syscall.FUTEX_WAITV],
                "__NR_clock_nanosleep" to arch[Syscall.CLOCK_NANOSLEEP],
                "__NR_poll" to arch[Syscall.POLL],
                "__NR_ppoll" to arch[Syscall.PPOLL],
                "__NR_select" to arch[Syscall.SELECT],
                "__NR_pselect6" to arch[Syscall.PSELECT6],
                "__NR_epoll_wait" to arch[Syscall.EPOLL_WAIT],
                "__NR_epoll_pwait" to arch[Syscall.EPOLL_PWAIT],
                "__NR_epoll_pwait2" to arch[Syscall.EPOLL_PWAIT2],
                "__NR_getdents64" to arch[Syscall.GETDENTS64],
                "__NR_fallocate" to arch[Syscall.FALLOCATE],
                "__NR_copy_file_range" to arch[Syscall.COPY_FILE_RANGE],
                "__NR_sendfile" to arch[Syscall.SENDFILE],
                "__NR_fsync" to arch[Syscall.FSYNC],
                "__NR_fdatasync" to arch[Syscall.FDATASYNC],
                "__NR_lseek" to arch[Syscall.LSEEK],
                "__NR_rename" to arch[Syscall.RENAME],
                "__NR_renameat" to arch[Syscall.RENAMEAT],
                "__NR_renameat2" to arch[Syscall.RENAMEAT2],
                "__NR_unlink" to arch[Syscall.UNLINK],
                "__NR_unlinkat" to arch[Syscall.UNLINKAT],
                "__NR_mkdir" to arch[Syscall.MKDIR],
                "__NR_mkdirat" to arch[Syscall.MKDIRAT],
                "__NR_symlink" to arch[Syscall.SYMLINK],
                "__NR_symlinkat" to arch[Syscall.SYMLINKAT],
                "__NR_readlink" to arch[Syscall.READLINK],
                "__NR_readlinkat" to arch[Syscall.READLINKAT],
                "__NR_chmod" to arch[Syscall.CHMOD],
                "__NR_fchmod" to arch[Syscall.FCHMOD],
                "__NR_fchmodat" to arch[Syscall.FCHMODAT],
                "__NR_chown" to arch[Syscall.CHOWN],
                "__NR_lchown" to arch[Syscall.LCHOWN],
                "__NR_fchown" to arch[Syscall.FCHOWN],
                "__NR_fchownat" to arch[Syscall.FCHOWNAT],
                "__NR_utime" to arch[Syscall.UTIME],
                "__NR_utimes" to arch[Syscall.UTIMES],
                "__NR_utimensat" to arch[Syscall.UTIMENSAT],
                "__NR_fork" to arch[Syscall.FORK],
                "__NR_vfork" to arch[Syscall.VFORK],
                "__NR_clone" to arch[Syscall.CLONE],
                "__NR_clone3" to arch[Syscall.CLONE3],
                "__NR_execve" to arch[Syscall.EXECVE],
                "__NR_execveat" to arch[Syscall.EXECVEAT],
                "__NR_socket" to arch[Syscall.SOCKET],
                "__NR_connect" to arch[Syscall.CONNECT],
                "__NR_bind" to arch[Syscall.BIND],
                "__NR_listen" to arch[Syscall.LISTEN],
                "__NR_accept" to arch[Syscall.ACCEPT],
                "__NR_accept4" to arch[Syscall.ACCEPT4],
                "__NR_sendto" to arch[Syscall.SENDTO],
                "__NR_sendmsg" to arch[Syscall.SENDMSG],
                "__NR_sendmmsg" to arch[Syscall.SENDMMSG],
                "__NR_recvmmsg" to arch[Syscall.RECVMMSG],
                "__NR_seccomp" to arch.seccompSyscallNumber,
                "__NR_prctl" to arch[Syscall.PRCTL],
                "__NR_pidfd_open" to arch[Syscall.PIDFD_OPEN],
                "__NR_pidfd_getfd" to arch[Syscall.PIDFD_GETFD],
                "__NR_pidfd_send_signal" to Syscall.PIDFD_SEND_SIGNAL.numberFor(arch),
                "__NR_kill" to arch[Syscall.KILL],
                "__NR_tgkill" to arch[Syscall.TGKILL],
                "__NR_tkill" to arch[Syscall.TKILL],
                "__NR_fstat" to arch[Syscall.FSTAT],
                "__NR_io_uring_setup" to arch[Syscall.IO_URING_SETUP],
                "__NR_io_uring_enter" to arch[Syscall.IO_URING_ENTER],
                "__NR_io_uring_register" to Syscall.IO_URING_REGISTER.numberFor(arch),
                "__NR_landlock_create_ruleset" to NativeConstants.LANDLOCK_CREATE_RULESET_NR.toInt(),
                "__NR_landlock_add_rule" to NativeConstants.LANDLOCK_ADD_RULE_NR.toInt(),
                "__NR_landlock_restrict_self" to NativeConstants.LANDLOCK_RESTRICT_SELF_NR.toInt(),
                "__NR_ptrace" to arch[Syscall.PTRACE],
                "__NR_process_vm_readv" to arch[Syscall.PROCESS_VM_READV],
                "__NR_process_vm_writev" to arch[Syscall.PROCESS_VM_WRITEV],
                "__NR_memfd_create" to arch[Syscall.MEMFD_CREATE],
                "__NR_splice" to arch[Syscall.SPLICE],
                "__NR_tee" to arch[Syscall.TEE],
                "__NR_vmsplice" to arch[Syscall.VMSPLICE],
                "__NR_pipe2" to if (arch == Arch.AMD64) 293 else 59,
                "__NR_bpf" to arch[Syscall.BPF],
            )
        expectedNrs.forEach { (macro, expected) ->
            actual["const.$macro"]?.let { hostVal ->
                assertEquals(expected.toLong(), hostVal, "Linux UAPI syscall mismatch for $macro on ${arch.name}")
            }
        }
        var verifiedExtraSyscalls = 0
        for (entry in SyscallGroups.EXTRA_HARDENING_ALL) {
            val expected = entry.numberFor(arch)
            if (expected < 0) continue
            actual["const.__NR_${entry.linuxName}"]?.let { hostVal ->
                assertEquals(
                    expected.toLong(),
                    hostVal,
                    "Linux UAPI syscall mismatch for __NR_${entry.linuxName} on ${arch.name}",
                )
                verifiedExtraSyscalls++
            }
        }
        val minExpectedExtra = if (arch == Arch.AMD64) 17 else 16
        assertTrue(
            verifiedExtraSyscalls >= minExpectedExtra,
            "Expected at least $minExpectedExtra SyscallGroups.EXTRA_HARDENING_ALL entries verified on ${arch.name}, got $verifiedExtraSyscalls",
        )
    }

    private fun assertScopedTcpInfoAndStatPrefix(actual: Map<String, Long>) {
        val tcpInfoSize = actual.getValue("size.tcp_info")
        assertTrue(
            tcpInfoSize >= Layouts.TCP_INFO_PREFIX_SIZE,
            "host tcp_info ($tcpInfoSize) is smaller than prefix (${Layouts.TCP_INFO_PREFIX_SIZE})",
        )
        assertEquals(Layouts.TCP_INFO_STATE_OFFSET, actual.getValue("offset.tcp_info.tcpi_state"))
        assertEquals(Layouts.TCP_INFO_NOTSENT_BYTES_OFFSET, actual.getValue("offset.tcp_info.tcpi_notsent_bytes"))
        assertEquals(Layouts.TCP_INFO_BYTES_SENT_OFFSET, actual.getValue("offset.tcp_info.tcpi_bytes_sent"))
        assertEquals(Layouts.TCP_INFO_BYTES_RETRANS_OFFSET, actual.getValue("offset.tcp_info.tcpi_bytes_retrans"))
        assertEquals(NativeConstants.IPPROTO_TCP.toLong(), actual.getValue("const.IPPROTO_TCP"))
        assertEquals(NativeConstants.TCP_INFO.toLong(), actual.getValue("const.TCP_INFO"))
        assertEquals(NativeConstants.SO_COOKIE.toLong(), actual.getValue("const.SO_COOKIE"))
        assertEquals(NativeConstants.ENOTSOCK.toLong(), actual.getValue("const.ENOTSOCK"))
        assertEquals(NativeConstants.ENOPROTOOPT.toLong(), actual.getValue("const.ENOPROTOOPT"))
        assertEquals(NativeConstants.S_IFMT.toLong(), actual.getValue("const.S_IFMT"))
        assertEquals(NativeConstants.S_IFSOCK.toLong(), actual.getValue("const.S_IFSOCK"))
        assertEquals(Layouts.STAT_SIZE, actual.getValue("size.stat"))
        assertEquals(Layouts.STAT_DEV_OFFSET, actual.getValue("offset.stat.st_dev"))
        assertEquals(Layouts.STAT_INO_OFFSET, actual.getValue("offset.stat.st_ino"))
        assertEquals(Layouts.STAT_MODE_OFFSET, actual.getValue("offset.stat.st_mode"))
        assertEquals(Layouts.STAT_UID_OFFSET, actual.getValue("offset.stat.st_uid"))
        assertEquals(Layouts.STAT_SIZE_OFFSET, actual.getValue("offset.stat.st_size"))
        assertEquals(Layouts.STATVFS_SIZE, actual.getValue("size.statvfs"))
        assertEquals(Layouts.STATVFS.byteAlignment(), actual.getValue("align.statvfs"))
        assertEquals(Layouts.STATVFS_FLAG_OFFSET, actual.getValue("offset.statvfs.f_flag"))
        assertEquals(NativeConstants.ST_RDONLY, actual.getValue("const.ST_RDONLY"))
        assertEquals(NativeConstants.ST_NOSUID, actual.getValue("const.ST_NOSUID"))
        assertEquals(NativeConstants.ST_NODEV, actual.getValue("const.ST_NODEV"))
        assertEquals(NativeConstants.ST_NOEXEC, actual.getValue("const.ST_NOEXEC"))
        assertEquals(
            28L,
            Layouts.statLayoutFor(Arch.AMD64).byteOffset(MemoryLayout.PathElement.groupElement("st_uid")),
        )
        assertEquals(
            24L,
            Layouts.statLayoutFor(Arch.AARCH64).byteOffset(MemoryLayout.PathElement.groupElement("st_uid")),
        )
        assertEquals(NativeConstants.PROT_READ.toLong(), actual.getValue("const.PROT_READ"))
        assertEquals(NativeConstants.PROT_WRITE.toLong(), actual.getValue("const.PROT_WRITE"))
        assertEquals(NativeConstants.MAP_PRIVATE.toLong(), actual.getValue("const.MAP_PRIVATE"))
    }

    private fun assertCloneArgsAndCgroupConstants(actual: Map<String, Long>) {
        actual["const.CLONE_INTO_CGROUP"]?.let { value ->
            assertEquals(NativeConstants.CLONE_INTO_CGROUP, value, "C ABI mismatch for CLONE_INTO_CGROUP")
        }
        actual["size.clone_args"]?.let { size ->
            assertEquals(Layouts.CLONE_ARGS_SIZE, size, "clone_args size mismatch")
            assertEquals(Layouts.CLONE_ARGS.byteAlignment(), actual.getValue("align.clone_args"))
            assertEquals(Layouts.CLONE_ARGS_FLAGS_OFFSET, actual.getValue("offset.clone_args.flags"))
            assertEquals(Layouts.CLONE_ARGS_PIDFD_OFFSET, actual.getValue("offset.clone_args.pidfd"))
            assertEquals(Layouts.CLONE_ARGS_CHILD_TID_OFFSET, actual.getValue("offset.clone_args.child_tid"))
            assertEquals(Layouts.CLONE_ARGS_PARENT_TID_OFFSET, actual.getValue("offset.clone_args.parent_tid"))
            assertEquals(Layouts.CLONE_ARGS_EXIT_SIGNAL_OFFSET, actual.getValue("offset.clone_args.exit_signal"))
            assertEquals(Layouts.CLONE_ARGS_STACK_OFFSET, actual.getValue("offset.clone_args.stack"))
            assertEquals(Layouts.CLONE_ARGS_STACK_SIZE_OFFSET, actual.getValue("offset.clone_args.stack_size"))
            assertEquals(Layouts.CLONE_ARGS_TLS_OFFSET, actual.getValue("offset.clone_args.tls"))
            assertEquals(Layouts.CLONE_ARGS_SET_TID_OFFSET, actual.getValue("offset.clone_args.set_tid"))
            assertEquals(Layouts.CLONE_ARGS_SET_TID_SIZE_OFFSET, actual.getValue("offset.clone_args.set_tid_size"))
            assertEquals(Layouts.CLONE_ARGS_CGROUP_OFFSET, actual.getValue("offset.clone_args.cgroup"))
        }
    }

    private fun assertMemfdAndSealConstants(actual: Map<String, Long>) {
        val expected =
            mapOf(
                "const.MFD_CLOEXEC" to NativeConstants.MFD_CLOEXEC.toLong(),
                "const.MFD_ALLOW_SEALING" to NativeConstants.MFD_ALLOW_SEALING.toLong(),
                "const.MFD_NOEXEC_SEAL" to NativeConstants.MFD_NOEXEC_SEAL.toLong(),
                "const.F_ADD_SEALS" to NativeConstants.F_ADD_SEALS.toLong(),
                "const.F_GET_SEALS" to NativeConstants.F_GET_SEALS.toLong(),
                "const.F_SEAL_SEAL" to NativeConstants.F_SEAL_SEAL.toLong(),
                "const.F_SEAL_SHRINK" to NativeConstants.F_SEAL_SHRINK.toLong(),
                "const.F_SEAL_GROW" to NativeConstants.F_SEAL_GROW.toLong(),
                "const.F_SEAL_WRITE" to NativeConstants.F_SEAL_WRITE.toLong(),
                "const.F_SEAL_FUTURE_WRITE" to NativeConstants.F_SEAL_FUTURE_WRITE.toLong(),
                "const.F_SEAL_EXEC" to NativeConstants.F_SEAL_EXEC.toLong(),
            )
        expected.forEach { (key, value) ->
            actual[key]?.let { hostValue ->
                assertEquals(value, hostValue, "C ABI mismatch for $key")
            }
        }
    }

    private fun assertStage5ProfilerOracleConstants(actual: Map<String, Long>) {
        assertEquals(NativeConstants.SOL_SOCKET.toLong(), actual.getValue("const.SOL_SOCKET"))
        assertEquals(NativeConstants.SO_TYPE.toLong(), actual.getValue("const.SO_TYPE"))
        assertEquals(NativeConstants.SO_PROTOCOL.toLong(), actual.getValue("const.SO_PROTOCOL"))
        assertEquals(NativeConstants.SO_DOMAIN.toLong(), actual.getValue("const.SO_DOMAIN"))
        assertEquals(NativeConstants.AF_UNSPEC.toLong(), actual.getValue("const.AF_UNSPEC"))
        assertEquals(NativeConstants.AF_UNIX.toLong(), actual.getValue("const.AF_UNIX"))
        assertEquals(NativeConstants.AF_NETLINK.toLong(), actual.getValue("const.AF_NETLINK"))
        assertEquals(NativeConstants.SOCK_STREAM.toLong(), actual.getValue("const.SOCK_STREAM"))
        assertEquals(NativeConstants.SOCK_SEQPACKET.toLong(), actual.getValue("const.SOCK_SEQPACKET"))
        assertEquals(NativeConstants.SOCK_NONBLOCK.toLong(), actual.getValue("const.SOCK_NONBLOCK"))
        assertEquals(NativeConstants.SOCK_CLOEXEC.toLong(), actual.getValue("const.SOCK_CLOEXEC"))
        assertEquals(NativeConstants.SHUT_RD.toLong(), actual.getValue("const.SHUT_RD"))
        assertEquals(NativeConstants.SHUT_WR.toLong(), actual.getValue("const.SHUT_WR"))
        assertEquals(NativeConstants.SHUT_RDWR.toLong(), actual.getValue("const.SHUT_RDWR"))
        assertEquals(NativeConstants.ECONNRESET.toLong(), actual.getValue("const.ECONNRESET"))
        assertEquals(NativeConstants.ENOTCONN.toLong(), actual.getValue("const.ENOTCONN"))
        assertEquals(NativeConstants.ESHUTDOWN.toLong(), actual.getValue("const.ESHUTDOWN"))
        assertEquals(NativeConstants.ECONNREFUSED.toLong(), actual.getValue("const.ECONNREFUSED"))
        assertEquals(NativeConstants.EALREADY.toLong(), actual.getValue("const.EALREADY"))
        assertEquals(NativeConstants.EINPROGRESS.toLong(), actual.getValue("const.EINPROGRESS"))
        assertEquals(NativeConstants.IPPROTO_UDP.toLong(), actual.getValue("const.IPPROTO_UDP"))
        assertEquals(NativeConstants.IPPROTO_SCTP.toLong(), actual.getValue("const.IPPROTO_SCTP"))
        assertEquals(NativeConstants.F_SETOWN.toLong(), actual.getValue("const.F_SETOWN"))
        assertEquals(NativeConstants.F_SETSIG.toLong(), actual.getValue("const.F_SETSIG"))
        assertEquals(NativeConstants.F_SETOWN_EX.toLong(), actual.getValue("const.F_SETOWN_EX"))
        assertEquals(NativeConstants.F_SETLEASE.toLong(), actual.getValue("const.F_SETLEASE"))
        assertEquals(NativeConstants.F_NOTIFY.toLong(), actual.getValue("const.F_NOTIFY"))
        assertEquals(NativeConstants.O_ASYNC.toLong(), actual.getValue("const.O_ASYNC"))
        assertEquals(NativeConstants.RLIMIT_CORE.toLong(), actual.getValue("const.RLIMIT_CORE"))
        assertEquals(NativeConstants.RLIMIT_NOFILE.toLong(), actual.getValue("const.RLIMIT_NOFILE"))
        assertEquals(NativeConstants.TCGETS.toLong(), actual.getValue("const.TCGETS"))
        assertEquals(NativeConstants.FIONREAD.toLong(), actual.getValue("const.FIONREAD"))
        assertEquals(NativeConstants.FIONBIO.toLong(), actual.getValue("const.FIONBIO"))
        assertEquals(NativeConstants.FIOCLEX.toLong(), actual.getValue("const.FIOCLEX"))
        assertEquals(NativeConstants.FIOASYNC.toLong(), actual.getValue("const.FIOASYNC"))
        assertEquals(NativeConstants.FIOSETOWN.toLong(), actual.getValue("const.FIOSETOWN"))
        assertEquals(NativeConstants.SIOCSPGRP.toLong(), actual.getValue("const.SIOCSPGRP"))
        assertEquals(NativeConstants.SECCOMP_IOCTL_NOTIF_ID_VALID, actual.getValue("const.SECCOMP_IOCTL_NOTIF_ID_VALID"))
        actual["const.SECCOMP_FILTER_FLAG_TSYNC"]?.let { tsyncFlag ->
            assertEquals(NativeConstants.SECCOMP_FILTER_FLAG_TSYNC.toLong(), tsyncFlag)
        }
        actual["const.SECCOMP_FILTER_FLAG_LOG"]?.let { logFlag ->
            assertEquals(NativeConstants.SECCOMP_FILTER_FLAG_LOG.toLong(), logFlag)
        }
        actual["const.PIDFD_THREAD"]?.let { pidfdThread ->
            assertEquals(NativeConstants.PIDFD_THREAD.toLong(), pidfdThread)
        }
    }

    private fun assertSubprocessOracleContracts(actual: Map<String, Long>) {
        actual["size.landlock_net_port_attr"]?.let { size ->
            assertEquals(Layouts.LANDLOCK_NET_PORT_ATTR_SIZE, size, "landlock_net_port_attr size mismatch")
            assertEquals(Layouts.LANDLOCK_NET_PORT_ATTR_ACCESS_OFFSET, actual.getValue("offset.landlock_net_port_attr.allowed_access"))
            assertEquals(Layouts.LANDLOCK_NET_PORT_ATTR_PORT_OFFSET, actual.getValue("offset.landlock_net_port_attr.port"))
        }

        val spawnAttrSize = actual.getValue("size.posix_spawnattr_t")
        assertTrue(spawnAttrSize <= Layouts.POSIX_SPAWNATTR_SIZE, "posix_spawnattr_t ($spawnAttrSize) exceeds buffer")
        assertTrue(actual.getValue("align.posix_spawnattr_t") <= Layouts.OPAQUE_BUFFER_ALIGNMENT)

        val fileActionsSize = actual.getValue("size.posix_spawn_file_actions_t")
        assertTrue(fileActionsSize <= Layouts.POSIX_SPAWN_FILE_ACTIONS_SIZE, "posix_spawn_file_actions_t ($fileActionsSize) exceeds buffer")
        assertTrue(actual.getValue("align.posix_spawn_file_actions_t") <= Layouts.OPAQUE_BUFFER_ALIGNMENT)

        val sigsetSize = actual.getValue("size.sigset_t")
        assertTrue(sigsetSize <= Layouts.SIGSET_SIZE, "sigset_t ($sigsetSize) exceeds buffer")
        assertTrue(actual.getValue("align.sigset_t") <= Layouts.OPAQUE_BUFFER_ALIGNMENT)
    }

    private fun assertLandlockRulesetPrefix(actual: Map<String, Long>) {
        val actualSize = actual.getValue("size.landlock_ruleset_attr")
        assertTrue(
            actualSize >= Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE,
            "host Landlock ruleset_attr ($actualSize) is smaller than ABI v1 layout (${Layouts.LANDLOCK_RULESET_ATTR_V1_SIZE})",
        )
        assertEquals(
            Layouts.LANDLOCK_RULESET_ATTR_FS_OFFSET,
            actual.getValue("offset.landlock_ruleset_attr.handled_access_fs"),
            "C ABI mismatch for landlock_ruleset_attr.handled_access_fs",
        )
        actual["offset.landlock_ruleset_attr.handled_access_net"]?.let { offset ->
            assertTrue(
                actualSize >= Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE,
                "host Landlock ruleset_attr ($actualSize) is smaller than ABI v4 layout (${Layouts.LANDLOCK_RULESET_ATTR_V4_SIZE})",
            )
            assertEquals(
                Layouts.LANDLOCK_RULESET_ATTR_NET_OFFSET,
                offset,
                "C ABI mismatch for landlock_ruleset_attr.handled_access_net",
            )
        }
        actual["offset.landlock_ruleset_attr.scoped"]?.let { offset ->
            assertTrue(
                actualSize >= Layouts.LANDLOCK_RULESET_ATTR_SIZE,
                "host Landlock ruleset_attr ($actualSize) is smaller than ABI v6 layout (${Layouts.LANDLOCK_RULESET_ATTR_SIZE})",
            )
            assertEquals(
                Layouts.LANDLOCK_RULESET_ATTR_SCOPED_OFFSET,
                offset,
                "C ABI mismatch for landlock_ruleset_attr.scoped",
            )
        }
    }

    private fun expectedLayouts(): Map<String, Long> =
        mapOf(
        "flag.O_PATH" to NativeConstants.O_PATH.toLong(),
        "size.sock_filter" to Layouts.SOCK_FILTER_SIZE,
        "offset.sock_filter.code" to Layouts.SOCK_FILTER_CODE_OFFSET,
        "offset.sock_filter.jt" to Layouts.SOCK_FILTER_JT_OFFSET,
        "offset.sock_filter.jf" to Layouts.SOCK_FILTER_JF_OFFSET,
        "offset.sock_filter.k" to Layouts.SOCK_FILTER_K_OFFSET,
        "size.sock_fprog" to Layouts.SOCK_FPROG.byteSize(),
        "offset.sock_fprog.len" to Layouts.SOCK_FPROG_LEN_OFFSET,
        "offset.sock_fprog.filter" to Layouts.SOCK_FPROG_FILTER_OFFSET,
        "size.seccomp_data" to Layouts.SECCOMP_DATA.byteSize(),
        "offset.seccomp_data.nr" to Layouts.SECCOMP_DATA_NR_OFFSET,
        "offset.seccomp_data.arch" to Layouts.SECCOMP_DATA_ARCH_OFFSET,
        "offset.seccomp_data.args" to Layouts.SECCOMP_DATA_ARGS_OFFSET,
        "size.seccomp_notif" to Layouts.SECCOMP_NOTIF_SIZE,
        "offset.seccomp_notif.id" to Layouts.SECCOMP_NOTIF_ID_OFFSET,
        "offset.seccomp_notif.pid" to Layouts.SECCOMP_NOTIF_PID_OFFSET,
        "offset.seccomp_notif.flags" to Layouts.SECCOMP_NOTIF_FLAGS_OFFSET,
        "offset.seccomp_notif.data" to Layouts.SECCOMP_NOTIF_DATA_OFFSET,
        "size.seccomp_notif_resp" to Layouts.SECCOMP_NOTIF_RESP_SIZE,
        "offset.seccomp_notif_resp.id" to Layouts.SECCOMP_NOTIF_RESP_ID_OFFSET,
        "offset.seccomp_notif_resp.val" to Layouts.SECCOMP_NOTIF_RESP_VAL_OFFSET,
        "offset.seccomp_notif_resp.error" to Layouts.SECCOMP_NOTIF_RESP_ERROR_OFFSET,
        "offset.seccomp_notif_resp.flags" to Layouts.SECCOMP_NOTIF_RESP_FLAGS_OFFSET,
        "size.seccomp_notif_addfd" to Layouts.SECCOMP_NOTIF_ADDFD.byteSize(),
        "offset.seccomp_notif_addfd.id" to Layouts.SECCOMP_NOTIF_ADDFD_ID_OFFSET,
        "offset.seccomp_notif_addfd.flags" to Layouts.SECCOMP_NOTIF_ADDFD_FLAGS_OFFSET,
        "offset.seccomp_notif_addfd.srcfd" to Layouts.SECCOMP_NOTIF_ADDFD_SRCFD_OFFSET,
        "offset.seccomp_notif_addfd.newfd" to Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_OFFSET,
        "offset.seccomp_notif_addfd.newfd_flags" to Layouts.SECCOMP_NOTIF_ADDFD_NEWFD_FLAGS_OFFSET,
        "size.iovec" to Layouts.IOVEC.byteSize(),
        "offset.iovec.iov_base" to Layouts.IOVEC_BASE_OFFSET,
        "offset.iovec.iov_len" to Layouts.IOVEC_LEN_OFFSET,
        "size.msghdr" to Layouts.MSGHDR.byteSize(),
        "offset.msghdr.msg_name" to Layouts.MSGHDR_NAME_OFFSET,
        "offset.msghdr.msg_namelen" to Layouts.MSGHDR_NAMELEN_OFFSET,
        "offset.msghdr.msg_iov" to Layouts.MSGHDR_IOV_OFFSET,
        "offset.msghdr.msg_iovlen" to Layouts.MSGHDR_IOVLEN_OFFSET,
        "offset.msghdr.msg_control" to Layouts.MSGHDR_CONTROL_OFFSET,
        "offset.msghdr.msg_controllen" to Layouts.MSGHDR_CONTROLLEN_OFFSET,
        "offset.msghdr.msg_flags" to Layouts.MSGHDR_FLAGS_OFFSET,
        "size.cmsghdr" to Layouts.CMSGHDR.byteSize(),
        "offset.cmsghdr.cmsg_len" to Layouts.CMSGHDR_LEN_OFFSET,
        "offset.cmsghdr.cmsg_level" to Layouts.CMSGHDR_LEVEL_OFFSET,
        "offset.cmsghdr.cmsg_type" to Layouts.CMSGHDR_TYPE_OFFSET,
        "size.sockaddr_un" to Layouts.SOCKADDR_UN.byteSize(),
        "offset.sockaddr_un.sun_family" to Layouts.SOCKADDR_UN_FAMILY_OFFSET,
        "offset.sockaddr_un.sun_path" to Layouts.SOCKADDR_UN_PATH_OFFSET,
        "size.pollfd" to Layouts.POLLFD_SIZE,
        "offset.pollfd.fd" to Layouts.POLLFD_FD_OFFSET,
        "offset.pollfd.events" to Layouts.POLLFD_EVENTS_OFFSET,
        "offset.pollfd.revents" to Layouts.POLLFD_REVENTS_OFFSET,
        "size.timespec" to Layouts.TIMESPEC_SIZE,
        "offset.timespec.tv_sec" to Layouts.TIMESPEC_SEC_OFFSET,
        "offset.timespec.tv_nsec" to Layouts.TIMESPEC_NSEC_OFFSET,
        "size.ucred" to Layouts.UCRED_SIZE,
        "offset.ucred.pid" to Layouts.UCRED_PID_OFFSET,
        "offset.ucred.uid" to Layouts.UCRED_UID_OFFSET,
        "offset.ucred.gid" to Layouts.UCRED_GID_OFFSET,
        "size.landlock_path_beneath_attr" to Layouts.LANDLOCK_PATH_BENEATH_ATTR.byteSize(),
        "offset.landlock_path_beneath_attr.allowed_access" to Layouts.LANDLOCK_PATH_BENEATH_ATTR_ACCESS_OFFSET,
        "offset.landlock_path_beneath_attr.parent_fd" to Layouts.LANDLOCK_PATH_BENEATH_ATTR_FD_OFFSET,
        "size.open_how" to Layouts.OPEN_HOW_SIZE,
        "offset.open_how.flags" to Layouts.OPEN_HOW_FLAGS_OFFSET,
        "offset.open_how.mode" to Layouts.OPEN_HOW_MODE_OFFSET,
        "offset.open_how.resolve" to Layouts.OPEN_HOW_RESOLVE_OFFSET,
        "size.siginfo_t" to Layouts.SIGINFO_T_SIZE,
        "align.siginfo_t" to Layouts.SIGINFO_T.byteAlignment(),
        "offset.siginfo_t.si_signo" to Layouts.SIGINFO_T_SI_SIGNO_OFFSET,
        "offset.siginfo_t.si_errno" to Layouts.SIGINFO_T_SI_ERRNO_OFFSET,
        "offset.siginfo_t.si_code" to Layouts.SIGINFO_T_SI_CODE_OFFSET,
        "offset.siginfo_t.si_pid" to Layouts.SIGINFO_T_SI_PID_OFFSET,
        "offset.siginfo_t.si_uid" to Layouts.SIGINFO_T_SI_UID_OFFSET,
        "offset.siginfo_t.si_status" to Layouts.SIGINFO_T_SI_STATUS_OFFSET,
        "size.epoll_event" to Layouts.EPOLL_EVENT_SIZE,
        "align.epoll_event" to Layouts.EPOLL_EVENT.byteAlignment(),
        "offset.epoll_event.events" to Layouts.EPOLL_EVENT_EVENTS_OFFSET,
        "offset.epoll_event.data" to Layouts.EPOLL_EVENT_DATA_OFFSET,
        "const.POSIX_SPAWN_RESETIDS" to NativeConstants.POSIX_SPAWN_RESETIDS.toLong(),
        "const.POSIX_SPAWN_SETPGROUP" to NativeConstants.POSIX_SPAWN_SETPGROUP.toLong(),
        "const.POSIX_SPAWN_SETSIGDEF" to NativeConstants.POSIX_SPAWN_SETSIGDEF.toLong(),
        "const.POSIX_SPAWN_SETSIGMASK" to NativeConstants.POSIX_SPAWN_SETSIGMASK.toLong(),
        "const.POSIX_SPAWN_USEVFORK" to NativeConstants.POSIX_SPAWN_USEVFORK.toLong(),
        "const.POSIX_SPAWN_SETSID" to NativeConstants.POSIX_SPAWN_SETSID.toLong(),
        "const.EPOLL_CLOEXEC" to NativeConstants.EPOLL_CLOEXEC.toLong(),
        "const.EPOLL_CTL_ADD" to NativeConstants.EPOLL_CTL_ADD.toLong(),
        "const.EPOLL_CTL_DEL" to NativeConstants.EPOLL_CTL_DEL.toLong(),
        "const.EPOLL_CTL_MOD" to NativeConstants.EPOLL_CTL_MOD.toLong(),
        "const.EPOLLIN" to NativeConstants.EPOLLIN.toLong(),
        "const.EPOLLOUT" to NativeConstants.EPOLLOUT.toLong(),
        "const.EPOLLERR" to NativeConstants.EPOLLERR.toLong(),
        "const.EPOLLHUP" to NativeConstants.EPOLLHUP.toLong(),
        "const.EPOLLRDHUP" to NativeConstants.EPOLLRDHUP.toLong(),
        "const.EPOLLONESHOT" to NativeConstants.EPOLLONESHOT.toLong(),
        "const.P_PID" to NativeConstants.P_PID.toLong(),
        "const.P_PGID" to NativeConstants.P_PGID.toLong(),
        "const.P_PIDFD" to NativeConstants.P_PIDFD.toLong(),
        "const.WEXITED" to NativeConstants.WEXITED.toLong(),
        "const.WNOHANG" to NativeConstants.WNOHANG.toLong(),
        "const.CLD_EXITED" to NativeConstants.CLD_EXITED.toLong(),
        "const.CLD_KILLED" to NativeConstants.CLD_KILLED.toLong(),
        "const.CLD_DUMPED" to NativeConstants.CLD_DUMPED.toLong(),
        "const.SIGPIPE" to NativeConstants.SIGPIPE.toLong(),
        "const.EPIPE" to NativeConstants.EPIPE.toLong(),
        "const.ECHILD" to NativeConstants.ECHILD.toLong(),
        "const.EEXIST" to NativeConstants.EEXIST.toLong(),
        "const.EFD_NONBLOCK" to NativeConstants.EFD_NONBLOCK.toLong(),
        "const.EFD_CLOEXEC" to NativeConstants.EFD_CLOEXEC.toLong(),
        "const.PR_GET_DUMPABLE" to NativeConstants.PR_GET_DUMPABLE.toLong(),
        "const.PR_SET_DUMPABLE" to NativeConstants.PR_SET_DUMPABLE.toLong(),
        "const.MSG_PEEK" to NativeConstants.MSG_PEEK.toLong(),
        "const.MSG_DONTWAIT" to NativeConstants.MSG_DONTWAIT.toLong(),
        "const.MSG_EOR" to NativeConstants.MSG_EOR.toLong(),
        "const.MSG_NOSIGNAL" to NativeConstants.MSG_NOSIGNAL.toLong(),
        "const.SCM_RIGHTS" to NativeConstants.SCM_RIGHTS.toLong(),
        "const.RESOLVE_NO_SYMLINKS" to NativeConstants.RESOLVE_NO_SYMLINKS,
    )

    companion object {
        private val SECURITY_SENSITIVE_SYSCALL_REGEX =
            Regex(
                "exec|fork|clone|mount|fsopen|fsconfig|fsmount|fspick|open_tree|uring|memfd|ptrace|pidfd|" +
                    "keyctl|add_key|request_key|bpf|module|xattr|mknod|chmod|chown|unlink|rename|link|" +
                    "mkdir|rmdir|symlink|truncate|socket|connect|bind|listen|accept|sendmsg|sendto|" +
                    "sendmmsg|recvmmsg|shmget|shmat|shmctl|semget|semop|semctl|semtimedop|msgget|msgsnd|" +
                    "msgrcv|msgctl|mq_|landlock|seccomp|unshare|setns|chroot|pivot_root|kexec|userfaultfd|" +
                    "perf_event_open|process_vm|kcmp|lsm_|file_setattr|quotactl|open_by_handle",
            )

        private val REVIEWED_UNCLASSIFIED_HOST_SYSCALLS: Set<String> =
            setOf(
                // Read-only xattr / mount / LSM queries
                "getxattr",
                "lgetxattr",
                "fgetxattr",
                "listxattr",
                "llistxattr",
                "flistxattr",
                "getxattrat",
                "listxattrat",
                "statmount",
                "listmount",
                "lsm_get_self_attr",
                "lsm_list_modules",
                // Read-only / detach / obsolete syscalls
                "create_module",
                "query_module",
                "quotactl",
                "shmdt",
                "readlink",
                "readlinkat",
                "fstatat",
                "newfstatat",
                "fsync",
                "fdatasync",
                // Sandbox self-installation primitives tracked via Arch / NativeConstants
                "seccomp",
                "landlock_create_ruleset",
                "landlock_add_rule",
                "landlock_restrict_self",
                // NUMA memory policy binding (matched by bind substring)
                "mbind",
            )
    }
}
