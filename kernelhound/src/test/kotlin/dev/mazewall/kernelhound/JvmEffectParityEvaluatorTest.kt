@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.DescendantProcessRecord
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.FdFlagProbe
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEffectRules
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEffectMeta
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.TestProfilerBpfFilter
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.kernelhound.internal.testing.TestSupervisorDaemonMode
import dev.mazewall.kernelhound.internal.testing.TestSyscallCatalog
import dev.mazewall.kernelhound.internal.testing.TestSyscallCategory
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.kernelhound.internal.testing.ZeroCopyFdMetadata
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.engine.getFdOrThrow
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class JvmEffectParityEvaluatorTest {
    private val javaHome: String = System.getProperty("java.home").trimEnd('/')

    @Test
    fun `forbidDiskWritesOnly allows reads and forbids writes, metadata mutations, links, symlinks, and shared-write mmap`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("disk-writes-only")
                .forbidDiskWritesOnly(true)
                .allowFileBackedMmap(true)
                .allowReadOnlyPathPrefixes("/opt/ro")
                .build()
        assertTrue(spec.forbidDiskWritesOnly)
        assertFalse(spec.forbidDiskIo)

        val appFile = ObservedFdMetadata(4, FdKind.REGULAR_FILE_APP, false, "/data/file.bin", null, 0L, 1L, 40L)
        val tmpFile = ObservedFdMetadata(5, FdKind.REGULAR_FILE_TEMP, false, "/tmp/out.bin", null, 0L, 1L, 50L)
        val jarFile = ObservedFdMetadata(6, FdKind.REGULAR_FILE_CLASSPATH, false, "/opt/app.jar", null, 0L, 1L, 60L)
        val devNull = ObservedFdMetadata(7, FdKind.OTHER, false, "/dev/null", null, 0L, 1L, 70L)
        val dbSock = ObservedFdMetadata(8, FdKind.DB_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 5432), 80L, 1L, 80L)
        val dirMeta = ObservedFdMetadata(9, FdKind.OTHER, false, "/tmp/dir", null, 0L, 1L, 90L)
        val corr = correlation()

        // Clean read-only operations.
        val clean = IoBoundaryEvaluator(spec)
        for (sc in listOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)) {
            clean.evaluateSyscall(obs(sc, corr, path = "/data/read.bin", hasPathWriteIntent = false))
            clean.evaluateSyscall(obs(sc, corr, path = "/opt/ro/read.bin", hasPathWriteIntent = false))
        }
        clean.evaluateSyscall(obs(Syscall.STATX, corr, path = "/data/read.bin"))
        clean.evaluateSyscall(obs(Syscall.FSTATAT, corr, path = "/data/read.bin"))
        clean.evaluateSyscall(obs(Syscall.GETDENTS64, corr, fdMeta = dirMeta))
        for (sc in listOf(Syscall.READ, Syscall.READV, Syscall.PREAD64, Syscall.PREADV, Syscall.PREADV2)) {
            clean.evaluateSyscall(obs(sc, corr, fdMeta = appFile))
        }
        clean.evaluateSyscall(obs(Syscall.MMAP, corr, fdMeta = appFile, path = "/data/read.bin", mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ))
        clean.evaluateSyscall(
            obs(Syscall.MMAP, corr, fdMeta = tmpFile, path = "/tmp/hsperfdata_user/123", mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE),
        )
        clean.evaluateSyscall(obs(Syscall.WRITE, corr, fdMeta = devNull))
        clean.evaluateSyscall(obs(Syscall.WRITE, corr, fdMeta = dbSock))
        clean.evaluateSyscall(obs(Syscall.OPENAT, corr, path = "/dev/null", hasPathWriteIntent = true))
        clean.evaluateSyscall(obs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(appFile, dbSock)))
        assertTrue(clean.violations().isEmpty(), "Expected no violations for read-only/non-disk ops, got: ${clean.violations()}")

        // Forbidden write-intent path operations (including under allowReadOnlyPathPrefixes and classpath JARs).
        val pathWrites =
            listOf(
                obs(Syscall.OPEN, corr, path = "/opt/ro/mut.bin", hasPathWriteIntent = true),
                obs(Syscall.OPENAT, corr, path = "/opt/app.jar", hasPathWriteIntent = true),
                obs(Syscall.OPENAT2, corr, path = "/data/mut.bin", hasPathWriteIntent = true),
                obs(Syscall.OPENAT2, corr, path = null, hasPathWriteIntent = true),
                obs(Syscall.CREAT, corr, path = "/tmp/new.bin"),
                obs(Syscall.UNLINK, corr, path = "/tmp/old.bin"),
                obs(Syscall.UNLINKAT, corr, path = "/tmp/old.bin"),
                obs(Syscall.RENAME, corr, path = "/dev/null", secondaryPath = "/tmp/dst.bin"),
                obs(Syscall.RENAMEAT, corr, path = "/opt/ro/a", secondaryPath = "/opt/ro/b"),
                obs(Syscall.RENAMEAT2, corr, path = "/tmp/a", secondaryPath = "/tmp/b"),
                obs(Syscall.MKDIR, corr, path = "/tmp/dir1"),
                obs(Syscall.MKDIRAT, corr, path = "/tmp/dir2"),
                obs(Syscall.RMDIR, corr, path = "/tmp/dir1"),
                obs(Syscall.TRUNCATE, corr, path = "/tmp/f"),
                obs(Syscall.CHMOD, corr, path = "/tmp/f"),
                obs(Syscall.FCHMODAT, corr, path = "/tmp/f"),
                obs(Syscall.FCHMODAT2, corr, path = "/tmp/f"),
                obs(Syscall.CHOWN, corr, path = "/tmp/f"),
                obs(Syscall.LCHOWN, corr, path = "/tmp/f"),
                obs(Syscall.FCHOWNAT, corr, path = "/tmp/f"),
                obs(Syscall.LINK, corr, path = "/dev/null", secondaryPath = "/tmp/hardlink"),
                obs(Syscall.LINKAT, corr, path = "/opt/ro/src", secondaryPath = "/opt/ro/hl"),
                obs(Syscall.SYMLINK, corr, path = "/tmp/symlink"),
                obs(Syscall.SYMLINKAT, corr, path = "/tmp/symlink2"),
            )
        val pathEval = IoBoundaryEvaluator(spec)
        pathWrites.forEach(pathEval::evaluateSyscall)
        assertEquals(pathWrites.size, pathEval.violations().count { it.rule == ViolationRule.FORBID_DISK_WRITE })

        // Forbidden FD-based write/durability/metadata operations.
        val fdWrites =
            listOf(
                Syscall.WRITE,
                Syscall.WRITEV,
                Syscall.PWRITE64,
                Syscall.PWRITEV,
                Syscall.PWRITEV2,
                Syscall.FTRUNCATE,
                Syscall.FALLOCATE,
                Syscall.FSYNC,
                Syscall.FDATASYNC,
                Syscall.FCHMOD,
                Syscall.FCHOWN,
            )
        val fdEval = IoBoundaryEvaluator(spec)
        for (sc in fdWrites) {
            fdEval.evaluateSyscall(obs(sc, corr, fdMeta = jarFile))
        }
        fdEval.evaluateSyscall(obs(Syscall.COPY_FILE_RANGE, corr, zeroCopyFds = ZeroCopyFdMetadata(appFile, tmpFile)))
        assertEquals(fdWrites.size + 1, fdEval.violations().count { it.rule == ViolationRule.FORBID_DISK_WRITE })

        // MAP_SHARED | PROT_WRITE mmap forbidden even when allowFileBackedMmap = true or under java.home / ro prefix.
        val mmapEval = IoBoundaryEvaluator(spec)
        mmapEval.evaluateSyscall(
            obs(Syscall.MMAP, corr, fdMeta = appFile, path = "/opt/ro/map.bin", mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE),
        )
        mmapEval.evaluateSyscall(
            obs(Syscall.MMAP, corr, fdMeta = appFile, path = "$javaHome/lib/modules", mmapFlags = MAP_SHARED, mmapProt = PROT_WRITE),
        )
        mmapEval.evaluateSyscall(
            obs(Syscall.MMAP, corr, fdMeta = null, path = null, mmapFlags = MAP_SHARED, mmapProt = PROT_WRITE),
        )
        assertEquals(3, mmapEval.violations().count { it.rule == ViolationRule.FORBID_DISK_WRITE })

        // Default allowFileBackedMmap = false is NOT weakened by forbidDiskWritesOnly = true.
        val strictMmapSpec = IoBoundarySpec.builder().forbidDiskWritesOnly(true).build()
        val strictMmapEval = IoBoundaryEvaluator(strictMmapSpec)
        strictMmapEval.evaluateSyscall(
            obs(Syscall.MMAP, corr, fdMeta = appFile, path = "/data/read.bin", mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ),
        )
        assertEquals(listOf(ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP), strictMmapEval.violations().map { it.rule })
    }

    @Test
    fun `forbidProcessExec traps EXECVE and EXECVEAT and ignores when disabled`() {
        val enabledSpec = IoBoundarySpec.builder().forbidProcessExec(true).build()
        val disabledSpec = IoBoundarySpec.builder().build()
        val corr = correlation()

        val enabledEval = IoBoundaryEvaluator(enabledSpec)
        enabledEval.evaluateSyscall(obs(Syscall.EXECVE, corr, path = "/bin/sh"))
        enabledEval.evaluateSyscall(obs(Syscall.EXECVEAT, corr, path = "/usr/bin/env"))
        enabledEval.evaluateSyscall(obs(Syscall.EXECVE, corr, path = null))
        assertEquals(3, enabledEval.violations().count { it.rule == ViolationRule.FORBID_PROCESS_EXEC })
        assertTrue(enabledEval.violations().any { it.detail.contains("/bin/sh") })
        assertTrue(enabledEval.violations().any { it.detail.contains("/usr/bin/env") })
        assertTrue(enabledEval.violations().all { it.rule != ViolationRule.FORBID_DISK_IO })

        val disabledEval = IoBoundaryEvaluator(disabledSpec)
        disabledEval.evaluateSyscall(obs(Syscall.EXECVE, corr, path = "/bin/sh"))
        disabledEval.evaluateSyscall(obs(Syscall.EXECVEAT, corr, path = "/usr/bin/env"))
        assertTrue(disabledEval.violations().isEmpty())
    }

    @Test
    fun `forbidLeakedExecFds scans descriptors gt 2 under InternalSnapshotGuard and fails closed on errors`() {
        val tempDir = Files.createTempDirectory("mazewall-exec-fd-")
        try {
            listOf("0", "1", "2", "5", "7", "9", "42", "not-an-fd").forEach { Files.createFile(tempDir.resolve(it)) }
            val guardActive = AtomicBoolean(true)
            val procFdDir = Path.of("/proc/12345/fd")
            val targets =
                mapOf(
                    "5" to "/tmp/cloexec.log",
                    "7" to "/tmp/leaked.log",
                    "9" to "socket:[999]",
                    "42" to procFdDir.toString(),
                )
            val flags =
                mapOf(
                    "5" to FdFlagProbe.Flags(NativeConstants.FD_CLOEXEC),
                    "7" to FdFlagProbe.Flags(0),
                    "9" to FdFlagProbe.Error(NativeConstants.EACCES),
                    "42" to FdFlagProbe.Flags(0),
                )
            val leaks =
                IoBoundaryEffectRules.scanLeakedExecFds(
                    native = MockNativeEngine(),
                    fdDir = tempDir,
                    readLink = { p -> Path.of(targets[p.fileName.toString()] ?: "/dev/null") },
                    getFdFlags = { fd -> flags[fd.toString()] ?: FdFlagProbe.Flags(0) },
                    selfProcFdDir = procFdDir,
                    guardCheck = {
                        if (!InternalSnapshotGuard.isActive(Thread.currentThread().threadId())) {
                            guardActive.set(false)
                        }
                    },
                )
            assertTrue(guardActive.get(), "Expected InternalSnapshotGuard active while scanning /proc/self/fd")
            assertEquals(listOf(7, 9), leaks.map { it.fd })
            assertTrue(leaks[0].detail.contains("fd=7"))
            assertTrue(leaks[0].detail.contains("/tmp/leaked.log"))
            assertTrue(leaks[0].detail.contains("REGULAR_FILE_TEMP"))
            assertTrue(leaks[1].detail.contains("fd=9"))
            assertTrue(leaks[1].detail.contains("fail-closed"))

            val cleanLeaks =
                IoBoundaryEffectRules.scanLeakedExecFds(
                    native = MockNativeEngine(),
                    fdDir = tempDir,
                    readLink = { p -> Path.of(targets[p.fileName.toString()] ?: "/dev/null") },
                    getFdFlags = { FdFlagProbe.Flags(NativeConstants.FD_CLOEXEC) },
                    selfProcFdDir = procFdDir,
                )
            assertTrue(cleanLeaks.isEmpty(), "Expected clean CLOEXEC scan, got: $cleanLeaks")

            val missingDirLeaks =
                IoBoundaryEffectRules.scanLeakedExecFds(
                    native = MockNativeEngine(),
                    fdDir = Path.of("/tmp/mazewall-missing-exec-fd-99999"),
                    readLink = { throw IOException("unreachable") },
                    getFdFlags = { FdFlagProbe.Flags(0) },
                )
            assertEquals(1, missingDirLeaks.size)
            assertTrue(missingDirLeaks[0].detail.contains("fail-closed"))

            val spec = IoBoundarySpec.builder().forbidLeakedExecFds(true).build()
            val eval = IoBoundaryEvaluator(spec)
            eval.evaluateSyscall(obs(Syscall.EXECVE, correlation(), path = "/bin/true", execFdLeaks = leaks))
            assertEquals(2, eval.violations().count { it.rule == ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC })

            val cleanEval = IoBoundaryEvaluator(spec)
            cleanEval.evaluateSyscall(obs(Syscall.EXECVEAT, correlation(), path = "/bin/true", execFdLeaks = emptyList()))
            assertTrue(cleanEval.violations().isEmpty())
        } finally {
            Files.walk(tempDir).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    @Test
    fun `forbidUnixDomainSockets catches AF_UNIX socket ops and socketpair while honoring dbUnixPrefixes on client ops`() {
        val spec =
            IoBoundarySpec
                .builder()
                .dbUnixPrefixes(listOf("/run/postgresql/"))
                .forbidUnixDomainSockets(true)
                .build()
        val corr = correlation()
        val unixDbMeta = ObservedFdMetadata(10, FdKind.DB_SOCKET, true, "/run/postgresql/.s.PGSQL.5432", NetworkEndpoint("unix:/run/postgresql/.s.PGSQL.5432", null), 10L, 1L, 10L)
        val unixAppMeta = ObservedFdMetadata(11, FdKind.EXTERNAL_NETWORK_SOCKET, true, "/tmp/ipc.sock", NetworkEndpoint("unix:/tmp/ipc.sock", null), 11L, 1L, 11L)
        val unixDnsMeta =
            ObservedFdMetadata(12, FdKind.DNS_SOCKET, true, "/run/systemd/resolve/io.systemd.Resolve", NetworkEndpoint("unix:/run/systemd/resolve/io.systemd.Resolve", null), 12L, 1L, 12L)
        val tcpMeta = ObservedFdMetadata(13, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 8080), 13L, 1L, 13L)

        val eval = IoBoundaryEvaluator(spec)
        // Clean controls: dbUnixPrefixes DB_SOCKET client traffic, TCP traffic, non-UNIX socketpair.
        for (sc in listOf(Syscall.CONNECT, Syscall.SENDTO, Syscall.SENDMSG, Syscall.SENDMMSG)) {
            eval.evaluateSyscall(obs(sc, corr, fdMeta = unixDbMeta, sockDomain = NativeConstants.AF_UNIX, sockaddrFamily = NativeConstants.AF_UNIX))
            eval.evaluateSyscall(obs(sc, corr, fdMeta = tcpMeta, sockDomain = NativeConstants.AF_INET, sockaddrFamily = NativeConstants.AF_INET))
        }
        eval.evaluateSyscall(obs(Syscall.SOCKETPAIR, corr, socketpairDomain = NativeConstants.AF_INET))
        assertTrue(eval.violations().isEmpty(), "Expected clean controls for forbidUnixDomainSockets, got: ${eval.violations()}")

        // Forbidden AF_UNIX operations.
        val forbidden =
            listOf(
                obs(Syscall.CONNECT, corr, fdMeta = unixAppMeta, sockDomain = NativeConstants.AF_UNIX, sockaddrFamily = NativeConstants.AF_UNIX),
                obs(Syscall.BIND, corr, fdMeta = unixDbMeta, sockDomain = NativeConstants.AF_UNIX, sockaddrFamily = NativeConstants.AF_UNIX),
                obs(Syscall.SENDTO, corr, fdMeta = unixDnsMeta, sockDomain = NativeConstants.AF_UNIX),
                obs(Syscall.SENDMSG, corr, fdMeta = null, sockaddrFamily = NativeConstants.AF_UNIX),
                obs(Syscall.SENDMMSG, corr, fdMeta = ObservedFdMetadata(14, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("unix-abstract:deadbeef", null), 14L, 1L, 14L)),
                obs(Syscall.SOCKETPAIR, corr, socketpairDomain = NativeConstants.AF_UNIX),
            )
        forbidden.forEach(eval::evaluateSyscall)
        assertEquals(forbidden.size, eval.violations().count { it.rule == ViolationRule.FORBID_UNIX_DOMAIN_SOCKET })
    }

    @Test
    fun `forbidBindListen and forbidAccept enforce server socket rules on inet and accept syscalls`() {
        val spec =
            IoBoundarySpec
                .builder()
                .forbidBindListen(true)
                .forbidAccept(true)
                .build()
        val corr = correlation()
        val inetMeta = ObservedFdMetadata(10, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 0), 10L, 1L, 10L)
        val inet6Meta = ObservedFdMetadata(11, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("::1", 0), 11L, 1L, 11L)
        val unixMeta = ObservedFdMetadata(12, FdKind.EXTERNAL_NETWORK_SOCKET, true, "/tmp/s", NetworkEndpoint("unix:/tmp/s", null), 12L, 1L, 12L)

        val eval = IoBoundaryEvaluator(spec)
        eval.evaluateSyscall(obs(Syscall.BIND, corr, fdMeta = unixMeta, sockDomain = NativeConstants.AF_UNIX, sockaddrFamily = NativeConstants.AF_UNIX))
        eval.evaluateSyscall(obs(Syscall.LISTEN, corr, fdMeta = unixMeta, sockDomain = NativeConstants.AF_UNIX))
        eval.evaluateSyscall(obs(Syscall.CONNECT, corr, fdMeta = inetMeta, sockDomain = NativeConstants.AF_INET))
        assertTrue(eval.violations().isEmpty())

        eval.evaluateSyscall(obs(Syscall.BIND, corr, fdMeta = inetMeta, sockDomain = NativeConstants.AF_INET, sockaddrFamily = NativeConstants.AF_INET))
        eval.evaluateSyscall(obs(Syscall.BIND, corr, fdMeta = inet6Meta, sockDomain = -1, sockaddrFamily = NativeConstants.AF_INET6))
        eval.evaluateSyscall(obs(Syscall.LISTEN, corr, fdMeta = inetMeta, sockDomain = NativeConstants.AF_INET))
        eval.evaluateSyscall(obs(Syscall.LISTEN, corr, fdMeta = inet6Meta, sockDomain = NativeConstants.AF_INET6))
        eval.evaluateSyscall(obs(Syscall.ACCEPT, corr, fdMeta = inetMeta, sockDomain = NativeConstants.AF_INET))
        eval.evaluateSyscall(obs(Syscall.ACCEPT4, corr, fdMeta = inet6Meta, sockDomain = NativeConstants.AF_INET6))

        assertEquals(4, eval.violations().count { it.rule == ViolationRule.FORBID_NETWORK_BIND_LISTEN })
        assertEquals(2, eval.violations().count { it.rule == ViolationRule.FORBID_NETWORK_ACCEPT })
    }

    @Test
    fun `forbidDatagramSockets catches SOCK_DGRAM inet sends and fails closed on unknown SO_TYPE while allowing TCP and AF_UNIX`() {
        val spec = IoBoundarySpec.builder().forbidDatagramSockets(true).build()
        val corr = correlation()
        val tcpMeta = ObservedFdMetadata(10, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 8080), 10L, 1L, 10L)
        val udpMeta = ObservedFdMetadata(11, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 9000), 11L, 1L, 11L)
        val udp6Meta = ObservedFdMetadata(12, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("::1", 9000), 12L, 1L, 12L)
        val unixMeta = ObservedFdMetadata(13, FdKind.EXTERNAL_NETWORK_SOCKET, true, "/tmp/dgram.sock", NetworkEndpoint("unix:/tmp/dgram.sock", null), 13L, 1L, 13L)

        val eval = IoBoundaryEvaluator(spec)
        for (sc in listOf(Syscall.CONNECT, Syscall.SENDTO, Syscall.SENDMSG, Syscall.SENDMMSG)) {
            eval.evaluateSyscall(obs(sc, corr, fdMeta = tcpMeta, sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_STREAM))
            eval.evaluateSyscall(obs(sc, corr, fdMeta = tcpMeta, sockDomain = NativeConstants.AF_INET6, sockType = NativeConstants.SOCK_STREAM))
            eval.evaluateSyscall(obs(sc, corr, fdMeta = unixMeta, sockDomain = NativeConstants.AF_UNIX, sockType = NativeConstants.SOCK_DGRAM))
        }
        assertTrue(eval.violations().isEmpty(), "Expected TCP and AF_UNIX DGRAM allowed, got: ${eval.violations()}")

        for (sc in listOf(Syscall.CONNECT, Syscall.SENDTO, Syscall.SENDMSG, Syscall.SENDMMSG)) {
            eval.evaluateSyscall(obs(sc, corr, fdMeta = udpMeta, sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_DGRAM))
            eval.evaluateSyscall(obs(sc, corr, fdMeta = udp6Meta, sockDomain = NativeConstants.AF_INET6, sockType = NativeConstants.SOCK_DGRAM))
        }
        // Fail closed when SO_TYPE cannot be read on an AF_INET socket.
        eval.evaluateSyscall(obs(Syscall.SENDTO, corr, fdMeta = udpMeta, sockDomain = NativeConstants.AF_INET, sockType = -1))
        assertEquals(9, eval.violations().count { it.rule == ViolationRule.FORBID_DATAGRAM_SOCKET })
    }

    @Test
    fun `forbidNativeLibraryLoads allows java_home shared objects and non-so files and fails closed on external, relative, traversal, and null`() {
        val spec = IoBoundarySpec.builder().forbidNativeLibraryLoads(true).build()
        val corr = correlation()
        val clean = IoBoundaryEvaluator(spec)
        val allowedPaths =
            listOf(
                "$javaHome/lib/libnio.so",
                "$javaHome/lib/libfoo.so.1.2.3",
                "$javaHome/lib/./libjava.so",
                "/etc/ld.so.cache",
                "/tmp/notes.socket",
                "/tmp/app.so.json",
                "/tmp/config.properties",
            )
        for (sc in listOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)) {
            for (p in allowedPaths) {
                clean.evaluateSyscall(obs(sc, corr, path = p))
            }
        }
        assertTrue(clean.violations().isEmpty(), "Expected allowed paths clean, got: ${clean.violations()}")

        val forbiddenPaths =
            listOf(
                "/tmp/libfoo.so",
                "/tmp/libfoo.so.1",
                "/tmp/libfoo.so.1.2.3",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                "$javaHome-evil/lib/libnio.so",
                "$javaHome/../tmp/libfoo.so",
                "/opt/app/../config.properties",
                "libfoo.so",
                "./libfoo.so",
                "config.properties",
                null,
            )
        val bad = IoBoundaryEvaluator(spec)
        for (sc in listOf(Syscall.OPEN, Syscall.OPENAT, Syscall.OPENAT2)) {
            for (p in forbiddenPaths) {
                bad.evaluateSyscall(obs(sc, corr, path = p))
            }
        }
        assertEquals(
            forbiddenPaths.size * 3,
            bad.violations().count { it.rule == ViolationRule.FORBID_NATIVE_LIBRARY_LOAD },
        )
    }

    @Test
    fun `catalog, BPF filter, daemon forward mask, and ViolationDiagnostics cover all new syscalls and rules`() {
        val expectedExec = listOf(Syscall.EXECVE, Syscall.EXECVEAT)
        val expectedNet = listOf(Syscall.BIND, Syscall.LISTEN, Syscall.ACCEPT, Syscall.ACCEPT4, Syscall.SOCKETPAIR)
        val expectedFs =
            listOf(
                Syscall.CHMOD,
                Syscall.FCHMOD,
                Syscall.FCHMODAT,
                Syscall.FCHMODAT2,
                Syscall.CHOWN,
                Syscall.LCHOWN,
                Syscall.FCHOWN,
                Syscall.FCHOWNAT,
                Syscall.LINK,
                Syscall.LINKAT,
                Syscall.SYMLINK,
                Syscall.SYMLINKAT,
            )
        expectedExec.forEach { assertEquals(TestSyscallCategory.PROCESS_EXEC, TestSyscallCatalog.categoryOf(it)) }
        expectedNet.forEach { assertEquals(TestSyscallCategory.NETWORK_SOCKET, TestSyscallCatalog.categoryOf(it)) }
        expectedFs.forEach { assertEquals(TestSyscallCategory.FILESYSTEM, TestSyscallCatalog.categoryOf(it)) }

        for (arch in Arch.entries) {
            val forwardMask = TestSupervisorDaemonMode.buildForwardRuleMaskByNr(arch)
            val prog = TestProfilerBpfFilter.compile(arch)
            for (sc in expectedExec + expectedNet + expectedFs) {
                val nr = sc.numberFor(arch)
                if (nr < 0) continue
                assertTrue(
                    ((forwardMask[nr] ?: 0) and TestProfilerRuntime.RULE_IO_BOUNDARY) != 0,
                    "Expected $sc (nr=$nr) forwarded under RULE_IO_BOUNDARY on $arch",
                )
            }
            assertTrue(prog.instructions.isNotEmpty())
        }

        val newRules =
            listOf(
                ViolationRule.FORBID_DISK_WRITE,
                ViolationRule.FORBID_PROCESS_EXEC,
                ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC,
                ViolationRule.FORBID_UNIX_DOMAIN_SOCKET,
                ViolationRule.FORBID_NETWORK_BIND_LISTEN,
                ViolationRule.FORBID_NETWORK_ACCEPT,
                ViolationRule.FORBID_DATAGRAM_SOCKET,
                ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
            )
        for (rule in newRules) {
            val hint = ViolationDiagnostics.remediationHint(rule)
            assertTrue(hint.isNotBlank())
            assertTrue(hint.all { it.code in 0x20..0x7E }, "Non-ASCII hint for $rule: $hint")
        }
    }

    @Test
    fun `PayloadMemoryReader decodes new path operands and sockaddr families`() {
        val native = LinuxNative.snapshot()
        val selfTid = Tid(native.process.gettid().value)
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val arch = Arch.current()

        NativeArena.ofConfined().use { arena ->
            val p1Bytes = "/tmp/p1\u0000".toByteArray(StandardCharsets.UTF_8)
            val p2Bytes = "/tmp/p2\u0000".toByteArray(StandardCharsets.UTF_8)
            val p1 = arena.allocate(p1Bytes.size.toLong()).also { ManagedSegment.copy(p1Bytes, 0, it, 0L, p1Bytes.size) }
            val p2 = arena.allocate(p2Bytes.size.toLong()).also { ManagedSegment.copy(p2Bytes, 0, it, 0L, p2Bytes.size) }
            val unixAddrBytes = ByteArray(16)
            ByteBuffer.wrap(unixAddrBytes).order(ByteOrder.nativeOrder()).putShort(0, NativeConstants.AF_UNIX.toShort())
            val unixSeg = arena.allocate(unixAddrBytes.size.toLong()).also { ManagedSegment.copy(unixAddrBytes, 0, it, 0L, unixAddrBytes.size) }
            val inetAddrBytes = ByteArray(16)
            ByteBuffer.wrap(inetAddrBytes).order(ByteOrder.nativeOrder()).putShort(0, NativeConstants.AF_INET.toShort())
            val inetSeg = arena.allocate(inetAddrBytes.size.toLong()).also { ManagedSegment.copy(inetAddrBytes, 0, it, 0L, inetAddrBytes.size) }

            with(arena) {
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.EXECVE, longArrayOf(p1.address(), 0L, 0L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.EXECVEAT, longArrayOf(-100L, p1.address(), 0L, 0L, 0L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.CHMOD, longArrayOf(p1.address(), 0x1A4L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.FCHMODAT, longArrayOf(-100L, p1.address(), 0x1A4L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.FCHMODAT2, longArrayOf(-100L, p1.address(), 0x1A4L, 0L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.CHOWN, longArrayOf(p1.address(), 0L, 0L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.LCHOWN, longArrayOf(p1.address(), 0L, 0L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.FCHOWNAT, longArrayOf(-100L, p1.address(), 0L, 0L, 0L)))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.LINK, longArrayOf(p1.address(), p2.address())))
                assertEquals("/tmp/p2", reader.readSecondaryPathOperand(selfTid, Syscall.LINK, longArrayOf(p1.address(), p2.address())))
                assertEquals("/tmp/p1", reader.readPathOperand(selfTid, Syscall.LINKAT, longArrayOf(-100L, p1.address(), -100L, p2.address(), 0L)))
                assertEquals("/tmp/p2", reader.readSecondaryPathOperand(selfTid, Syscall.LINKAT, longArrayOf(-100L, p1.address(), -100L, p2.address(), 0L)))
                assertEquals("/tmp/p2", reader.readPathOperand(selfTid, Syscall.SYMLINK, longArrayOf(p1.address(), p2.address())))
                assertEquals("/tmp/p1", reader.readSecondaryPathOperand(selfTid, Syscall.SYMLINK, longArrayOf(p1.address(), p2.address())))
                assertEquals("/tmp/p2", reader.readPathOperand(selfTid, Syscall.SYMLINKAT, longArrayOf(p1.address(), -100L, p2.address())))
                assertEquals("/tmp/p1", reader.readSecondaryPathOperand(selfTid, Syscall.SYMLINKAT, longArrayOf(p1.address(), -100L, p2.address())))
                assertEquals(NativeConstants.AF_UNIX, reader.readSockaddrFamily(selfTid, Syscall.BIND, longArrayOf(3L, unixSeg.address(), 16L)))
                assertEquals(NativeConstants.AF_INET, reader.readSockaddrFamily(selfTid, Syscall.BIND, longArrayOf(3L, inetSeg.address(), 16L)))
                assertEquals(NativeConstants.AF_UNIX, reader.readSockaddrFamily(selfTid, Syscall.CONNECT, longArrayOf(3L, unixSeg.address(), 2L)))

                val writeIntentSyscalls =
                    listOf(
                        Syscall.CHMOD,
                        Syscall.FCHMODAT,
                        Syscall.FCHMODAT2,
                        Syscall.CHOWN,
                        Syscall.LCHOWN,
                        Syscall.FCHOWNAT,
                        Syscall.LINK,
                        Syscall.LINKAT,
                        Syscall.SYMLINK,
                        Syscall.SYMLINKAT,
                    )
                for (sc in writeIntentSyscalls) {
                    assertTrue(
                        reader.hasFailClosedPathWriteIntent(selfTid, sc, longArrayOf(-100L, p1.address(), p2.address(), 0L), arch),
                        "Expected write intent for $sc",
                    )
                }
            }
        }
    }

    @Test
    fun `inspectAndEvaluate catches external child EXECVE only when forbidProcessExec is enabled`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val fdTable = FdDescriptorTable(native)
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val startNanos = AtomicLong(System.nanoTime())
        try {
            ActiveTaskRegistry.openScope().use { scope ->
                val spec = IoBoundarySpec
                    .builder()
                    .forbidProcessExec(true)
                    .captureStackTraces(false)
                    .build()
                val eval = IoBoundaryEvaluator(spec)
                val fakeChildPid = 999_999
                val ctx = InspectedNotifContext(1L, fakeChildPid, Syscall.EXECVE, Syscall.EXECVE.numberFor(arch), longArrayOf(0L, 0L, 0L), native, fdTable, reader)
                IoBoundaryEvaluator.inspectAndEvaluate(ctx, scope.scopeId, FdClassifierConfig(), eval, spec, startNanos, afterClose = false)
                eval.onCommit(1L, valid = true)
                assertEquals(listOf(ViolationRule.FORBID_PROCESS_EXEC), eval.violations().map { it.rule })

                val leakedOnlySpec =
                    IoBoundarySpec
                        .builder()
                        .forbidLeakedExecFds(true)
                        .captureStackTraces(false)
                        .build()
                val leakedEval = IoBoundaryEvaluator(leakedOnlySpec)
                IoBoundaryEvaluator.inspectAndEvaluate(ctx, scope.scopeId, FdClassifierConfig(), leakedEval, leakedOnlySpec, startNanos, afterClose = false)
                leakedEval.onCommit(1L, valid = true)
                assertEquals(listOf(ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC), leakedEval.violations().map { it.rule })
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `ExecFdLeakScanner parses child fdinfo octal flags and fails closed on missing, malformed, or unreadable entries`() {
        val procRoot = Files.createTempDirectory("mazewall-child-proc-")
        val fdDir = procRoot.resolve("fd").also(Files::createDirectories)
        val fdinfoDir = procRoot.resolve("fdinfo").also(Files::createDirectories)
        try {
            listOf("0", "1", "2", "5", "7", "8", "9", "10", "11").forEach { Files.createFile(fdDir.resolve(it)) }
            val guardActive = AtomicBoolean(true)
            val targets =
                mapOf(
                    "5" to "/tmp/cloexec.log",
                    "7" to "/tmp/leaked.log",
                    "8" to "/tmp/missing-flags.log",
                    "9" to "/tmp/bad-octal.log",
                    "10" to "/tmp/unreadable.log",
                )
            val fdinfos =
                mapOf(
                    "5" to "pos:\t0\nflags:\t02100000\nmnt_id:\t23\n",
                    "7" to "pos:\t0\nflags:\t0100000\nmnt_id:\t23\n",
                    "8" to "pos:\t0\nmnt_id:\t23\n",
                    "9" to "pos:\t0\nflags:\t0x80000\n",
                    "11" to "pos:\t0\nflags:\t0100000\nmnt_id:\t23\n",
                )
            val leaks =
                dev.mazewall.kernelhound.internal.testing.ExecFdLeakScanner.scanChildExecFds(
                    tid = 4321,
                    fdDir = fdDir,
                    fdinfoDir = fdinfoDir,
                    readLink = { p ->
                        val name = p.fileName.toString()
                        if (name == "11") throw IOException("simulated readlink failure")
                        Path.of(targets[name] ?: "/dev/null")
                    },
                    readFdinfo = { p ->
                        val name = p.fileName.toString()
                        fdinfos[name] ?: throw IOException("simulated EACCES on $name")
                    },
                    guardCheck = {
                        if (!InternalSnapshotGuard.isActive(Thread.currentThread().threadId())) {
                            guardActive.set(false)
                        }
                    },
                )
            assertTrue(guardActive.get(), "Expected InternalSnapshotGuard active during child fdinfo scan")
            assertEquals(listOf(7, 8, 9, 10, 11), leaks.map { it.fd })
            assertTrue(leaks[0].detail.contains("/tmp/leaked.log") && leaks[0].detail.contains("O_CLOEXEC"))
            assertTrue(leaks[1].detail.contains("fail-closed"))
            assertTrue(leaks[2].detail.contains("fail-closed"))
            assertTrue(leaks[3].detail.contains("fail-closed"))
            assertTrue(
                leaks[4].detail.contains("<unreadable-target>") && leaks[4].detail.contains("kind=unknown"),
                "Expected unreadable child fd link target to classify as kind=unknown, got: ${leaks[4].detail}",
            )
            assertEquals(
                0x88000L,
                dev.mazewall.kernelhound.internal.testing.ExecFdLeakScanner
                .parseFdinfoFlagsOctal("flags:\t02100000\n"),
            )
            assertEquals(
                0x8000L,
                dev.mazewall.kernelhound.internal.testing.ExecFdLeakScanner
                .parseFdinfoFlagsOctal("flags:\t0100000\n"),
            )
            assertNull(
                dev.mazewall.kernelhound.internal.testing.ExecFdLeakScanner
                .parseFdinfoFlagsOctal("flags:\t0999\n"),
            )
            assertNull(
                dev.mazewall.kernelhound.internal.testing.ExecFdLeakScanner
                .parseFdinfoFlagsOctal("flags:\t\n"),
            )
        } finally {
            Files.walk(procRoot).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    @Test
    fun `ADR-006 socket rules allow netlink, fail closed on unknown domain, SOCK_RAW, SOCK_SEQPACKET, and unknown SO_TYPE`() {
        val spec =
            IoBoundarySpec
                .builder()
                .forbidUnixDomainSockets(true)
                .forbidBindListen(true)
                .forbidDatagramSockets(true)
                .build()
        val corr = correlation()
        val netlinkMeta = ObservedFdMetadata(10, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("netlink:", null), 10L, 1L, 10L)
        val inetMeta = ObservedFdMetadata(11, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 8080), 11L, 1L, 11L)
        val badHostMeta = ObservedFdMetadata(12, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("999.1.2.3", 8080), 12L, 1L, 12L)
        val hostnameMeta = ObservedFdMetadata(13, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("example.com", 8080), 13L, 1L, 13L)

        val cleanNetlink = IoBoundaryEvaluator(spec)
        cleanNetlink.evaluateSyscall(obs(Syscall.BIND, corr, fdMeta = netlinkMeta))
        cleanNetlink.evaluateSyscall(obs(Syscall.LISTEN, corr, fdMeta = netlinkMeta))
        cleanNetlink.evaluateSyscall(obs(Syscall.SENDTO, corr, fdMeta = netlinkMeta, sockType = NativeConstants.SOCK_RAW))
        cleanNetlink.evaluateSyscall(obs(Syscall.SOCKETPAIR, corr, socketpairDomain = NativeConstants.AF_INET, socketpairType = NativeConstants.SOCK_STREAM))
        assertTrue(cleanNetlink.violations().isEmpty(), "Expected netlink allowed, got: ${cleanNetlink.violations()}")

        val failClosed = IoBoundaryEvaluator(spec)
        failClosed.evaluateSyscall(obs(Syscall.BIND, corr, fdMeta = null, sockDomain = -1, sockaddrFamily = -1))
        failClosed.evaluateSyscall(obs(Syscall.SENDTO, corr, fdMeta = badHostMeta, sockType = NativeConstants.SOCK_STREAM))
        failClosed.evaluateSyscall(obs(Syscall.SENDTO, corr, fdMeta = hostnameMeta, sockType = NativeConstants.SOCK_STREAM))
        failClosed.evaluateSyscall(obs(Syscall.SOCKETPAIR, corr, socketpairDomain = -1))
        failClosed.evaluateSyscall(obs(Syscall.SENDTO, corr, fdMeta = inetMeta, sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_RAW))
        failClosed.evaluateSyscall(obs(Syscall.SENDTO, corr, fdMeta = inetMeta, sockDomain = NativeConstants.AF_INET, sockType = NativeConstants.SOCK_SEQPACKET))
        failClosed.evaluateSyscall(obs(Syscall.SENDTO, corr, fdMeta = inetMeta, sockDomain = NativeConstants.AF_INET, sockType = 99))

        val rules = failClosed.violations().map { it.rule }
        assertTrue(ViolationRule.FORBID_NETWORK_BIND_LISTEN in rules)
        assertTrue(ViolationRule.FORBID_UNIX_DOMAIN_SOCKET in rules)
        // Includes Syscall.BIND with unknown domain (Bug #111), Syscall.SOCKETPAIR with unknown domain, plus the 5 SENDTO fail-closed cases.
        assertEquals(7, rules.count { it == ViolationRule.FORBID_DATAGRAM_SOCKET })
    }

    @Test
    fun `forbidNativeLibraryLoads catches bare dot-so, orphan EXECVE does not trigger ORPHANED_ASYNC_IO, and BIND skips target caching`() {
        val libEval = IoBoundaryEvaluator(IoBoundarySpec.builder().forbidNativeLibraryLoads(true).build())
        val corr = correlation()
        libEval.evaluateSyscall(obs(Syscall.OPENAT, corr, path = "/tmp/.so"))
        libEval.evaluateSyscall(obs(Syscall.OPENAT, corr, path = "/tmp/.so.1"))
        assertEquals(2, libEval.violations().count { it.rule == ViolationRule.FORBID_NATIVE_LIBRARY_LOAD })

        val orphanEval = IoBoundaryEvaluator(IoBoundarySpec.builder().forbidOrphanedAsyncIo(true).build())
        orphanEval.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.EXECVE,
                syscallNumber = Syscall.EXECVE.numberFor(Arch.current()),
                fdMeta = null,
                pathOperand = "/usr/bin/env",
                correlation = corr,
                offsetMillis = 5.0,
                afterScopeClose = true,
                isScopeAffiliated = true,
            ),
        )
        assertTrue(orphanEval.violations().isEmpty(), "EXECVE must not false-positive ORPHANED_ASYNC_IO: ${orphanEval.violations()}")

        val fs =
            object : dev.mazewall.enforcer.api.MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
            }
        val engine = MockNativeEngine(fileSystem = fs)
        fs.onFstat = { _, buf ->
            buf.writeLong(dev.mazewall.ffi.Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(dev.mazewall.ffi.Layouts.STAT_INO_OFFSET, 777L)
            buf.writeInt(dev.mazewall.ffi.Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFSOCK)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.onFcntl = { _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
        engine.networking.onGetsockopt = { _, _, optname, optval, optlen ->
            val v =
                when (optname) {
                    NativeConstants.SO_DOMAIN -> NativeConstants.AF_INET
                    NativeConstants.SO_TYPE -> NativeConstants.SOCK_DGRAM
                    else -> 0
                }
            optval.writeInt(0L, v)
            optlen.writeInt(0L, Int.SIZE_BYTES)
            LinuxNative.SyscallResult.Success(0L)
        }
        val table = FdDescriptorTable(engine)
        val cfg = FdClassifierConfig()
        val bindTarget = NetworkEndpoint("0.0.0.0", 9000)
        val afterBind = table.inspect(15, cfg, connectTarget = bindTarget, cacheObservedTarget = false)
        assertEquals(bindTarget, afterBind?.peer)
        val afterSubsequent = table.inspect(15, cfg, connectTarget = null)
        assertNull(afterSubsequent?.peer, "BIND must not pollute FdDescriptorTable.lastObservedTarget")
    }

    @Test
    fun `isJdkSpawnHelperExec matches only exact trusted EXECVE paths and rejects spoofing, traversal, relative, EXECVEAT, and null`() {
        val tempDir = Files.createTempDirectory("mazewall-jspawn-test-")
        val realLibDir = Files.createDirectory(tempDir.resolve("real-jdk-lib"))
        val realHelper = Files.writeString(realLibDir.resolve("jspawnhelper"), "")
        val linkDir = Files.createSymbolicLink(tempDir.resolve("jdk-link"), realLibDir)
        val normalizedLinkHelper =
            linkDir
                .resolve("jspawnhelper")
                .toAbsolutePath()
                .normalize()
                .toString()
        val realHelperPath = realHelper.toRealPath().toString()
        val trusted = setOf(normalizedLinkHelper, realHelperPath)
        try {
            assertTrue(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, normalizedLinkHelper, trusted))
            assertTrue(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, realHelperPath, trusted))
            assertFalse(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, "/tmp/evil/lib/jspawnhelper", trusted))
            assertFalse(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, "$javaHome-evil/lib/jspawnhelper", trusted))
            assertFalse(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, "$realLibDir/../real-jdk-lib/jspawnhelper", trusted))
            assertFalse(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, "$realLibDir/./jspawnhelper", trusted))
            assertFalse(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, "./jspawnhelper", trusted))
            assertFalse(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVEAT, normalizedLinkHelper, trusted))
            assertFalse(IoBoundaryEffectRules.isJdkSpawnHelperExec(Syscall.EXECVE, null, trusted))
        } finally {
            Files.deleteIfExists(linkDir)
            Files.deleteIfExists(realHelper)
            Files.deleteIfExists(realLibDir)
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun `buildObservation reads execPath for forbidLeakedExecFds and skips scan only for child EXECVE of trusted jspawnhelper`() {
        val native = LinuxNative.snapshot()
        val arch = Arch.current()
        val selfTid = native.process.gettid().value
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val fdTable = FdDescriptorTable(native)
        val failingSelfNative =
            MockNativeEngine().apply {
                onFcntl = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EACCES, -1L) }
            }
        val helperPath =
            Path
                .of(javaHome, "lib", "jspawnhelper")
                .toAbsolutePath()
                .normalize()
                .toString()
        val leakedOnlySpec =
            IoBoundarySpec
                .builder()
                .forbidLeakedExecFds(true)
                .build()
        val execAndLeakSpec =
            IoBoundarySpec
                .builder()
                .forbidProcessExec(true)
                .forbidLeakedExecFds(true)
                .build()
        val corr = correlation()
        val dummyDesc = DescendantProcessRecord(selfTid, 1, 100L, helperPath, "jspawnhelper", emptyList())
        val probeFile = Files.createTempFile("mazewall-obs-non-cloexec-", ".tmp")
        val nonCloexecOwnedFd =
            NativeArena.ofConfined().use { arena ->
                val pBytes = "$probeFile\u0000".toByteArray(StandardCharsets.UTF_8)
                val pSeg = arena.allocate(pBytes.size.toLong()).also { ManagedSegment.copy(pBytes, 0, it, 0L, pBytes.size) }
                val res =
                    native.raw.syscall(
                        arch[Syscall.OPENAT].toLong(),
                        NativeArg.LongArg(-100L),
                        NativeArg.LongArg(pSeg.address()),
                        NativeArg.LongArg(NativeConstants.O_RDONLY.toLong()),
                        NativeArg.LongArg(0L),
                    )
                check(res is LinuxNative.SyscallResult.Success) { "openat failed: $res" }
                res.getFdOrThrow("openat non-cloexec probe")
            }
        val nonCloexecFd = nonCloexecOwnedFd.value

        fun buildExecObs(
            execPath: String,
            syscall: Syscall = Syscall.EXECVE,
            spec: IoBoundarySpec = leakedOnlySpec,
            externalChildExec: Boolean,
            descendant: DescendantProcessRecord? = null,
            useFailingSelfNative: Boolean = false,
        ): IoSyscallObservation =
            NativeArena.ofConfined().use { arena ->
                val bytes = "$execPath\u0000".toByteArray(StandardCharsets.UTF_8)
                val seg = arena.allocate(bytes.size.toLong()).also { ManagedSegment.copy(bytes, 0, it, 0L, bytes.size) }
                val args =
                    if (syscall == Syscall.EXECVEAT) {
                        longArrayOf(-100L, seg.address(), 0L, 0L, 0L, 0L)
                    } else {
                        longArrayOf(seg.address(), 0L, 0L, 0L, 0L, 0L)
                    }
                val ctx =
                    InspectedNotifContext(
                        notifId = 1L,
                        tid = selfTid,
                        syscall = syscall,
                        syscallNumber = syscall.numberFor(arch),
                        args = args,
                        native = if (useFailingSelfNative) failingSelfNative else native,
                        fdTable = fdTable,
                        payloadReader = reader,
                    )
                IoBoundaryEffectRules.buildObservation(
                    IoBoundaryEffectRules.ObservationBuildContext(
                        ctx = ctx,
                        spec = spec,
                        initialCorr = corr,
                        offsetMillis = 0.0,
                        afterClose = false,
                        isAffiliated = true,
                        externalChildExec = externalChildExec,
                        isExec = true,
                        zeroCopyFds = null,
                        fdResult = null,
                        fdMeta = null,
                        captureObservations = false,
                        descendantProcess = descendant,
                    ),
                ) { emptyList() }
            }

        try {
            // Child EXECVE of trusted jspawnhelper reads path and skips Hop-1 FD scan.
            val skippedExt = buildExecObs(helperPath, externalChildExec = true)
            assertEquals(helperPath, skippedExt.pathOperand)
            assertTrue(skippedExt.eventMeta.execFdLeaks.isEmpty(), "Expected jspawnhelper Hop-1 scan skipped, got ${skippedExt.eventMeta.execFdLeaks}")
            val skippedDesc = buildExecObs(helperPath, externalChildExec = false, descendant = dummyDesc)
            assertEquals(helperPath, skippedDesc.pathOperand)
            assertTrue(skippedDesc.eventMeta.execFdLeaks.isEmpty())

            // forbidProcessExec(true) is NEVER exempted for jspawnhelper.
            val forbiddenExecObs = buildExecObs(helperPath, spec = execAndLeakSpec, externalChildExec = true)
            assertTrue(forbiddenExecObs.eventMeta.execFdLeaks.isEmpty())
            val execViolations = IoBoundaryEffectRules.evaluate(forbiddenExecObs, emptyList(), writeLike = false, spec = execAndLeakSpec)
            assertEquals(listOf(ViolationRule.FORBID_PROCESS_EXEC), execViolations.map { it.rule })

            // Child EXECVE of /bin/true and child EXECVEAT of jspawnhelper still scan and catch nonCloexecFd.
            val childTrue = buildExecObs("/bin/true", externalChildExec = true)
            assertEquals("/bin/true", childTrue.pathOperand)
            assertTrue(childTrue.eventMeta.execFdLeaks.any { it.fd == nonCloexecFd }, "Expected /bin/true child EXECVE scanned")
            val childExecveat = buildExecObs(helperPath, syscall = Syscall.EXECVEAT, externalChildExec = true)
            assertEquals(helperPath, childExecveat.pathOperand)
            assertTrue(childExecveat.eventMeta.execFdLeaks.any { it.fd == nonCloexecFd }, "Expected jspawnhelper EXECVEAT scanned")

            // Host in-place EXECVE of jspawnhelper still scans self FDs (fail closed when fcntl returns EACCES).
            val selfExec = buildExecObs(helperPath, externalChildExec = false, useFailingSelfNative = true)
            assertEquals(helperPath, selfExec.pathOperand)
            assertTrue(selfExec.eventMeta.execFdLeaks.isNotEmpty(), "Expected host in-place EXECVE of jspawnhelper still scanned")
        } finally {
            nonCloexecOwnedFd.close(native.fileSystem)
            Files.deleteIfExists(probeFile)
        }
    }

    private fun correlation(): TaskCorrelation =
        TaskCorrelation(
            scopeId = 1L,
            logicalThreadId = 42L,
            threadName = "worker-1",
            isVirtual = false,
            isTaskActive = true,
            stackTrace = listOf(StackTraceElement("com.acme.Svc", "run", "Svc.kt", 12)),
            osThreadName = "worker-1",
        )

    private fun obs(
        syscall: Syscall,
        corr: TaskCorrelation,
        fdMeta: ObservedFdMetadata? = null,
        path: String? = null,
        secondaryPath: String? = null,
        hasPathWriteIntent: Boolean = false,
        mmapFlags: Int = 0,
        mmapProt: Int = 0,
        zeroCopyFds: ZeroCopyFdMetadata? = null,
        sockDomain: Int = -1,
        sockType: Int = -1,
        sockaddrFamily: Int = -1,
        socketpairDomain: Int = -1,
        socketpairType: Int = -1,
        execFdLeaks: List<IoBoundaryEffectRules.ExecFdLeak> = emptyList(),
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = syscall.numberFor(Arch.current()),
            fdMeta = fdMeta ?: zeroCopyFds?.primaryMeta(),
            pathOperand = path,
            correlation = corr,
            offsetMillis = 1.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    tid = 1,
                    hasPathWriteIntent = hasPathWriteIntent,
                    mmapFlags = mmapFlags,
                    mmapProt = mmapProt,
                    secondaryPathOperand = secondaryPath,
                    zeroCopyFds = zeroCopyFds,
                    effectMeta =
                        IoEffectMeta(sockDomain, sockType, sockaddrFamily, socketpairDomain = socketpairDomain, socketpairType = socketpairType, execFdLeaks = execFdLeaks),
                ),
        )

    @Test
    fun `forbidNativeLibraryLoads flags exec file-backed mmap and allowIoUring exempts ring mmap`() {
        val corr = correlation()
        val libEval = IoBoundaryEvaluator(IoBoundarySpec.builder().forbidNativeLibraryLoads(true).build())
        val bad = listOf("/home/u/.cache/JNA/temp/jna1.tmp", "/tmp/ffi1 (deleted)", "/memfd:p (deleted)", "rel.tmp", null, "$javaHome/../tmp/x.tmp")
        bad.forEach { libEval.evaluateSyscall(obs(Syscall.MMAP, corr, path = it, mmapFlags = MAP_PRIVATE, mmapProt = PROT_READ or PROT_EXEC)) }
        listOf("$javaHome/lib/libnio.so" to MAP_PRIVATE, "/tmp/jit" to (MAP_PRIVATE or MAP_ANONYMOUS)).forEach { (p, f) ->
            libEval.evaluateSyscall(obs(Syscall.MMAP, corr, path = p, mmapFlags = f, mmapProt = PROT_READ or PROT_EXEC))
        }
        assertEquals(bad.size, libEval.violations().count { it.rule == ViolationRule.FORBID_NATIVE_LIBRARY_LOAD })
        val ring = ObservedFdMetadata(20, FdKind.OTHER, false, "anon_inode:[io_uring]", null, 0L, 1L, 20L)
        val allowSpec =
            IoBoundarySpec
                .builder()
                .forbidDiskWritesOnly(true)
                .allowIoUring(true)
                .build()
        val allowEval = IoBoundaryEvaluator(allowSpec)
        val denyEval = IoBoundaryEvaluator(IoBoundarySpec.builder().forbidDiskWritesOnly(true).build())
        listOf(allowEval, denyEval).forEach { it.evaluateSyscall(obs(Syscall.MMAP, corr, fdMeta = ring, mmapFlags = MAP_SHARED, mmapProt = PROT_READ or PROT_WRITE)) }
        assertTrue(allowEval.violations().isEmpty(), "Expected clean ring mmap: ${allowEval.violations()}")
        assertEquals(listOf(ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP), denyEval.violations().map { it.rule })
    }

    private companion object {
        private const val MAP_SHARED = 0x1
        private const val MAP_PRIVATE = 0x2
        private const val MAP_ANONYMOUS = 0x20
        private const val PROT_READ = 0x1
        private const val PROT_WRITE = 0x2
        private const val PROT_EXEC = 0x4
    }
}
