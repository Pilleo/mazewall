@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.FaultErrno
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundaryReport
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.StackFrameFilter
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallFault
import dev.mazewall.kernelhound.api.SyscallMatchContext
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.AllowedWritePathGuard
import dev.mazewall.kernelhound.internal.testing.DescriptorKey
import dev.mazewall.kernelhound.internal.testing.FdOriginTracker
import dev.mazewall.kernelhound.internal.testing.IoBoundaryDiskFilter
import dev.mazewall.kernelhound.internal.testing.IoEffectMeta
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.JdkRuntimeMetadataPaths
import dev.mazewall.kernelhound.internal.testing.LeakedThreadInfo
import dev.mazewall.kernelhound.internal.testing.PathEscapeMemoKey
import dev.mazewall.kernelhound.internal.testing.ResolvedFdRole
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierCoordinator
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierInspection
import dev.mazewall.kernelhound.internal.testing.SyscallFaultCoordinator
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.kernelhound.internal.testing.ThreadLeakSnapshot
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

class KernelHoundErgonomicsAndOraclesTest {
    @TempDir
    lateinit var tempDir: Path

    @Test
    fun `read-only symlink guard blocks openat statx and fstatat escapes while honoring AT_SYMLINK_NOFOLLOW and cross-prefix reads`() {
        val roDir = Files.createDirectories(tempDir.resolve("ro"))
        val rwDir = Files.createDirectories(tempDir.resolve("rw"))
        val outsideDir = Files.createDirectories(tempDir.resolve("outside"))
        val secretFile = outsideDir.resolve("secret.txt")
        Files.writeString(secretFile, "secret")
        val rwFile = rwDir.resolve("shared.txt")
        Files.writeString(rwFile, "ok")

        val escapeLink = roDir.resolve("escape.txt")
        Files.createSymbolicLink(escapeLink, secretFile)
        val crossLink = roDir.resolve("to-rw.txt")
        Files.createSymbolicLink(crossLink, rwFile)
        val rwToRoFile = roDir.resolve("ro-data.txt")
        Files.writeString(rwToRoFile, "ro")
        val rwToRoLink = rwDir.resolve("link-to-ro.txt")
        Files.createSymbolicLink(rwToRoLink, rwToRoFile)

        val roReal = roDir.toRealPath().toString()
        val rwReal = rwDir.toRealPath().toString()
        val spec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy.Forbidden(
                        allowedReadOnlyPathPrefixes = setOf(roReal),
                        allowedReadWritePathPrefixes = setOf(rwReal),
                    ),
                ).build()
        val combined = listOf(roReal, rwReal)

        // openat O_RDONLY following symlink to outside secret MUST fail closed
        val openFollowObs =
            obs(
                syscall = Syscall.OPENAT,
                path = escapeLink
                    .toRealPath()
                    .parent
                    .resolve("escape.txt")
                    .toString(),
                openFlags = 0L,
            )
        val openFollowPath = escapeLink.parent
            .toRealPath()
            .resolve("escape.txt")
            .toString()
        val openFollowHit =
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.OPENAT, openFollowPath, openFlags = 0L),
                writeLike = false,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                combinedReadPrefixes = combined,
            )
        assertNotNull(openFollowHit)
        assertTrue(openFollowHit!!.contains("symlink escapes allowed read path prefixes"))

        // openat with O_NOFOLLOW is allowed because leaf symlink is not dereferenced
        assertNull(
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.OPENAT, openFollowPath, openFlags = NativeConstants.O_NOFOLLOW.toLong()),
                writeLike = false,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                combinedReadPrefixes = combined,
            ),
        )
    }

    @Test
    fun `read-only symlink guard checks statx fstatat flags cross-prefix reads and memoization`() {
        val roDir = Files.createDirectories(tempDir.resolve("ro"))
        val rwDir = Files.createDirectories(tempDir.resolve("rw"))
        val outsideDir = Files.createDirectories(tempDir.resolve("outside"))
        val secretFile = outsideDir.resolve("secret.txt")
        Files.writeString(secretFile, "secret")
        val rwFile = rwDir.resolve("shared.txt")
        Files.writeString(rwFile, "ok")

        val escapeLink = roDir.resolve("escape.txt")
        Files.createSymbolicLink(escapeLink, secretFile)
        val crossLink = roDir.resolve("to-rw.txt")
        Files.createSymbolicLink(crossLink, rwFile)
        val rwToRoFile = roDir.resolve("ro-data.txt")
        Files.writeString(rwToRoFile, "ro")
        val rwToRoLink = rwDir.resolve("link-to-ro.txt")
        Files.createSymbolicLink(rwToRoLink, rwToRoFile)

        val roReal = roDir.toRealPath().toString()
        val rwReal = rwDir.toRealPath().toString()
        val spec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy.Forbidden(
                        allowedReadOnlyPathPrefixes = setOf(roReal),
                        allowedReadWritePathPrefixes = setOf(rwReal),
                    ),
                ).build()
        val combined = listOf(roReal, rwReal)
        val openFollowPath = escapeLink.parent
            .toRealPath()
            .resolve("escape.txt")
            .toString()
        val openFollowObs = obs(Syscall.OPENAT, path = openFollowPath, openFlags = 0L)

        // statx without AT_SYMLINK_NOFOLLOW fails; statx WITH AT_SYMLINK_NOFOLLOW succeeds
        assertTrue(
            AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(
                Syscall.STATX,
                longArrayOf(0L, 0L, NativeConstants.AT_SYMLINK_NOFOLLOW.toLong(), 0L, 0L, 0L),
            ),
        )
        assertFalse(
            AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(
                Syscall.STATX,
                longArrayOf(0L, 0L, (NativeConstants.AT_SYMLINK_NOFOLLOW or 0x80000).toLong(), 0L, 0L, 0L),
            ),
        )
        assertTrue(
            AllowedWritePathGuard.hasAtSymlinkNoFollowFlag(
                Syscall.FSTATAT,
                longArrayOf(0L, 0L, 0L, NativeConstants.AT_SYMLINK_NOFOLLOW.toLong(), 0L, 0L),
            ),
        )
        assertNotNull(
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.STATX, openFollowPath, noFollow = false),
                writeLike = false,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                combinedReadPrefixes = combined,
            ),
        )
        assertNull(
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.STATX, openFollowPath, noFollow = true),
                writeLike = false,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                combinedReadPrefixes = combined,
            ),
        )
        assertNull(
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.FSTATAT, openFollowPath, noFollow = true),
                writeLike = false,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                combinedReadPrefixes = combined,
            ),
        )

        // Read-only symlink pointing inside allowedReadWritePathPrefixes is permitted
        val crossPath = crossLink.parent
            .toRealPath()
            .resolve("to-rw.txt")
            .toString()
        assertNull(
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.OPENAT, crossPath, openFlags = 0L),
                writeLike = false,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                combinedReadPrefixes = combined,
            ),
        )

        // Write-intent symlink inside RW pointing into RO MUST still fail closed
        val rwToRoPath = rwToRoLink.parent
            .toRealPath()
            .resolve("link-to-ro.txt")
            .toString()
        assertNotNull(
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.OPENAT, rwToRoPath, openFlags = 1L, writeIntent = true),
                writeLike = true,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                combinedReadPrefixes = combined,
            ),
        )

        // Memoization caches result keyed by (path, isSecondaryPath, readWriteOnly)
        val memo = HashMap<PathEscapeMemoKey, Boolean>()
        val memoHit =
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = openFollowObs.copyWithPath(openFollowPath),
                writeLike = false,
                spec = spec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = listOf(rwReal),
                escapeMemo = memo,
                combinedReadPrefixes = combined,
            )
        assertNotNull(memoHit)
        assertEquals(true, memo[PathEscapeMemoKey(openFollowPath, isSecondaryPath = false, readWriteOnly = false, followLeaf = true)])
    }

    @Test
    fun `FdOriginTracker matches by dev-ino, open path, socket creation fallback, and rejects recycled fd meta`() {
        val tracker = FdOriginTracker()
        val connectStack = listOf(StackTraceElement("com.acme.Client", "openConn", "Client.java", 42))
        val sockMeta =
            ObservedFdMetadata(
                fd = 17,
                kind = FdKind.DB_SOCKET,
                nonBlocking = false,
                path = "socket:[9001]",
                peer = NetworkEndpoint("127.0.0.1", 5432),
                soCookie = 123L,
                device = 8L,
                inode = 9001L,
            )
        val connectObs =
            obs(Syscall.CONNECT, path = null, fdMeta = sockMeta, stack = connectStack)
        tracker.commit(tracker.captureIfNew(connectObs, listOf(ResolvedFdRole(sockMeta, isReadRole = false, isWriteRole = false))))

        val leakedSock = DescriptorKey(fd = 17, dev = 8L, ino = 9001L, linkTarget = "socket:[9001]")
        val recycledMeta =
            ObservedFdMetadata(17, FdKind.REGULAR_FILE_TEMP, false, "/tmp/other", null, 0L, device = 99L, inode = 9999L)
        val violation = tracker.buildLeakViolation(leakedSock, liveMeta = recycledMeta)
        assertEquals(ViolationRule.FD_LEAK_DETECTED, violation.rule)
        assertTrue(violation.detail.startsWith("Descriptor fd=17 (socket:[9001]) remained open after scope closed"))
        assertTrue(violation.detail.contains("kind=DB_SOCKET"))
        assertTrue(violation.detail.contains("peer=127.0.0.1:5432"))
        assertTrue(violation.detail.contains("first seen via connect"))
        // Recycled meta must NOT replace original origin metadata
        assertEquals(FdKind.DB_SOCKET, violation.fdMetadata?.kind)
        assertEquals(connectStack, violation.stackTrace)

        // Open path fallback & skipping /dev/null
        val devNullObs = obs(Syscall.OPENAT, path = "/dev/null", stack = connectStack)
        assertTrue(tracker.captureIfNew(devNullObs, emptyList()).isEmpty())

        val fileStack = listOf(StackTraceElement("com.acme.Files", "leakOpen", "Files.java", 19))
        tracker.commit(tracker.captureIfNew(obs(Syscall.OPENAT, path = "/tmp/a/../leak.dat", stack = fileStack), emptyList()))
        val fileLeak = tracker.buildLeakViolation(DescriptorKey(18, 1L, 2L, "/tmp/leak.dat"), liveMeta = null)
        assertTrue(fileLeak.detail.contains("first seen via openat"))
        assertEquals(fileStack, fileLeak.stackTrace)

        // Socket creation fallback: single vs ambiguous
        val sTracker = FdOriginTracker()
        sTracker.commit(sTracker.captureIfNew(obs(Syscall.SOCKET, path = null, stack = connectStack), emptyList()))
        val singleSock = sTracker.buildLeakViolation(DescriptorKey(20, 8L, 7777L, "socket:[7777]"), liveMeta = null)
        assertTrue(singleSock.detail.contains("first seen via socket"))
        sTracker.commit(sTracker.captureIfNew(obs(Syscall.SOCKET, path = null, stack = fileStack), emptyList()))
        val multiSock = sTracker.buildLeakViolation(DescriptorKey(21, 8L, 7778L, "socket:[7778]"), liveMeta = null)
        assertTrue(multiSock.detail.contains("most recent socket() creator via socket"))
    }

    @Test
    fun `ThreadLeakSnapshot filters housekeeping, honors nonDaemonOnly and excludeRegex, and preserves Timer leaks`() {
        val candidates =
            listOf(
                LeakedThreadInfo(1L, "preexisting", false, Thread.State.RUNNABLE, emptyList()),
                LeakedThreadInfo(2L, "Common-Cleaner", true, Thread.State.TIMED_WAITING, emptyList()),
                LeakedThreadInfo(3L, "mazewall-test-inspector", true, Thread.State.RUNNABLE, emptyList()),
                LeakedThreadInfo(4L, "user-daemon", true, Thread.State.WAITING, emptyList()),
                LeakedThreadInfo(5L, "Timer-0", false, Thread.State.TIMED_WAITING, emptyList()),
                LeakedThreadInfo(6L, "ignored-pool-1", false, Thread.State.WAITING, emptyList()),
            )
        val allLeaks = ThreadLeakSnapshot.filterLeakedThreads(setOf(1L), candidates, nonDaemonOnly = false, excludeRegex = Regex("^ignored-.*"))
        assertEquals(listOf("Timer-0", "user-daemon"), allLeaks.map { it.name })

        val nonDaemonLeaks = ThreadLeakSnapshot.filterLeakedThreads(setOf(1L), candidates, nonDaemonOnly = true, excludeRegex = Regex("^ignored-.*"))
        assertEquals(listOf("Timer-0"), nonDaemonLeaks.map { it.name })

        val hint = ViolationDiagnostics.remediationHint(ViolationRule.THREAD_LEAK_DETECTED)
        assertTrue(hint.isNotBlank())
    }

    @Test
    fun `new SyscallTarget matchers route through RULE_BARRIER_READ and PathOpen masks and match expected syscalls`() {
        val fsyncMatcher = SyscallMatcher.on(SyscallTarget.Fsync(), StackFrameFilter.Matching.of(KernelHoundErgonomicsAndOraclesTest::class.java, "commitWal"))
        val renameMatcher = SyscallMatcher.on(SyscallTarget.Rename(), StackFrameFilter.Matching.of(KernelHoundErgonomicsAndOraclesTest::class.java, "swapFile"))
        val readPortMatcher = SyscallMatcher.on(SyscallTarget.SocketRead(8080), StackFrameFilter.Matching.of(KernelHoundErgonomicsAndOraclesTest::class.java, "readBody"))
        val readAnyMatcher = SyscallMatcher.on(SyscallTarget.SocketRead(), StackFrameFilter.Matching.of(KernelHoundErgonomicsAndOraclesTest::class.java, "readBody"))

        assertEquals(TestProfilerRuntime.RULE_BARRIER_READ, SyscallBarrierCoordinator.ruleMaskFor(readPortMatcher))
        assertEquals(TestProfilerRuntime.RULE_BARRIER_READ, SyscallFaultCoordinator.ruleMaskFor(readPortMatcher))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(readPortMatcher, Syscall.RECVFROM))
        assertFalse(SyscallBarrierCoordinator.shouldInspectSyscall(readPortMatcher, Syscall.WRITE))
        assertTrue(SyscallFaultCoordinator.shouldInspectSyscall(readAnyMatcher, Syscall.READ))
        assertFalse(SyscallFaultCoordinator.shouldInspectSyscall(readAnyMatcher, Syscall.OPENAT))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(fsyncMatcher, Syscall.FDATASYNC))
        assertTrue(SyscallBarrierCoordinator.shouldInspectSyscall(renameMatcher, Syscall.RENAMEAT2))

        val className = KernelHoundErgonomicsAndOraclesTest::class.java.name
        val sockMeta = ObservedFdMetadata(9, FdKind.EXTERNAL_NETWORK_SOCKET, false, "socket:[1]", NetworkEndpoint("127.0.0.1", 8080), 1L, 1L, 1L)
        assertTrue(
            readPortMatcher.matches(
                SyscallMatchContext("recvfrom", false, sockMeta, null, "", false) {
                    listOf(StackTraceElement(className, "readBody", "Test.kt", 1))
                },
            ),
        )
        assertTrue(
            fsyncMatcher.matches(
                SyscallMatchContext("fdatasync", true, null, null, "", false) {
                    listOf(StackTraceElement(className, "commitWal", "Test.kt", 2))
                },
            ),
        )
        assertTrue(
            renameMatcher.matches(
                SyscallMatchContext("renameat2", true, null, "/tmp/a", "", false) {
                    listOf(StackTraceElement(className, "swapFile", "Test.kt", 3))
                },
            ),
        )
        assertTrue(SyscallBarrierInspection.isNearMissCandidate(readPortMatcher, false, sockMeta, null, Syscall.RECVFROM))
        assertTrue(SyscallBarrierInspection.isNearMissCandidate(readAnyMatcher, false, sockMeta, null, Syscall.READ))
        assertFalse(SyscallBarrierInspection.isNearMissCandidate(readPortMatcher, false, sockMeta.copyWithPort(9999), null, Syscall.RECVFROM))
    }

    @Test
    fun `IoBoundarySpec presets Path overloads IoBoundaryReport and JdkRuntimeMetadataPaths enforce strict rules`() {
        val scratch = Files.createDirectories(tempDir.resolve("scratch"))
        val pure = IoBoundarySpec.pureComputation().build()
        val pureNet = pure.networkPolicy as dev.mazewall.kernelhound.api.NetworkPolicy.Restricted
        val pureDisk = pure.diskPolicy as dev.mazewall.kernelhound.api.DiskPolicy.Forbidden
        assertTrue(pureNet.forbidExternalTcp && pureNet.forbidDns)
        assertEquals(dev.mazewall.kernelhound.api.DescendantPolicy.ForbidExec, pure.descendantPolicy)
        assertTrue((pure.threadLeakPolicy as dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid).platformThreads)
        assertFalse(pureDisk.ignoreJdkRuntimeMetadataReads)

        val confined = IoBoundarySpec.confinedScratch(scratch).build()
        assertTrue(confined.forbidOrphanedAsyncIo)
        assertTrue((confined.diskPolicy as dev.mazewall.kernelhound.api.DiskPolicy.Forbidden).allowedReadWritePathPrefixes.contains(scratch.toRealPath().toString()))

        val client =
            IoBoundarySpec
                .clientLifecycle(5432, 6379)
                .threadLeakPolicy(
                    dev.mazewall.kernelhound.api.ThreadLeakPolicy.forbidPlatform(
                        nonDaemonOnly = true,
                        ignoredNamePattern = java.util.regex.Pattern
                            .compile("^bg-.*"),
                    ),
                ).build()
        assertEquals(setOf(5432, 6379), client.networkPolicy.trackedPorts)
        val clientThreads = client.threadLeakPolicy as dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid
        assertTrue(clientThreads.nonDaemonOnly)
        assertNotNull(clientThreads.ignoredNamePattern)

        val unambiguousNull =
            IoBoundarySpec
                .clientLifecycle(5432)
                .threadLeakPolicy(
                    dev.mazewall.kernelhound.api.ThreadLeakPolicy
                    .forbidPlatform(nonDaemonOnly = false, ignoredNamePattern = null),
                ).build()
        val unambiguousThreads = unambiguousNull.threadLeakPolicy as dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid
        assertTrue(unambiguousThreads.platformThreads)
        assertNull(unambiguousThreads.ignoredNamePattern)

        val fakeJavaHome = listOf("/opt/jdk25")
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("/opt/jdk25/conf/net.properties", fakeJavaHome))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("/opt/jdk25/conf/security/policy/unlimited/default_local.policy", fakeJavaHome))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("/opt/jdk25/lib/security/cacerts", fakeJavaHome))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("/opt/jdk25/lib/tzdb.dat", fakeJavaHome))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("/etc/java-25-openjdk/security/java.security", fakeJavaHome))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("/sys/fs/cgroup/user.slice/cpu.max", fakeJavaHome))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("/proc/self/cgroup", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/etc/passwd", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/etc/hosts", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/etc/resolv.conf", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/etc/java-secret", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/etc/java-25-openjdk/../../etc/passwd", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/opt/jdk25/conf//net.properties", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/opt/jdk25/conf/./net.properties", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/proc/self/environ", fakeJavaHome))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("/sys/fs/cgroup/other-file", fakeJavaHome))

        val cpRoot = Files.createDirectories(tempDir.resolve("cp-root"))
        val cpLibs = Files.createDirectories(cpRoot.resolve("libs"))
        val jarA = Files.writeString(cpLibs.resolve("a.jar"), "a")
        val jarB = Files.writeString(cpLibs.resolve("b.jar"), "b")
        Files.writeString(cpLibs.resolve("README.txt"), "not-a-jar")
        val relClasses = Files.createDirectories(cpRoot.resolve("classes"))
        val canonicalCp =
            dev.mazewall.kernelhound.internal.testing.TestSupervisorLauncher.canonicalizeClasspath(
                rawClasspath = "libs/*:classes:missing-dir/*",
                workingDir = cpRoot,
            )
        assertEquals(
            listOf(jarA, jarB, relClasses).joinToString(java.io.File.pathSeparator) { it.toAbsolutePath().normalize().toString() },
            canonicalCp,
        )

        val cleanReport = IoBoundaryReport("clean", 42, emptyList())
        assertTrue(cleanReport.isClean)
        assertFalse(cleanReport.hasRule(ViolationRule.FD_LEAK_DETECTED))
        cleanReport.assertClean()

        val v = ThreadLeakSnapshot.buildLeakViolation(LeakedThreadInfo(7L, "leak", false, Thread.State.RUNNABLE, emptyList()), "dirty")
        val dirtyReport = IoBoundaryReport("dirty", null, listOf(v))
        assertFalse(dirtyReport.isClean)
        assertTrue(dirtyReport.hasRule(ViolationRule.THREAD_LEAK_DETECTED))
        assertEquals(1, dirtyReport.violationsFor(ViolationRule.THREAD_LEAK_DETECTED).size)
        assertThrows<MazewallAssertionError> { dirtyReport.assertClean() }
    }

    @Test
    fun `JdkRuntimeMetadataPaths rejects escaping parent and dangling symlinks while allowing in-tree symlinks`() {
        val jh = Files.createDirectories(tempDir.resolve("jdk"))
        val conf = Files.createDirectories(jh.resolve("conf"))
        val outside = Files.createDirectories(tempDir.resolve("outside"))
        val secret = outside.resolve("secret.properties")
        Files.writeString(secret, "secret")
        val realProp = conf.resolve("real.properties")
        Files.writeString(realProp, "ok")

        val inTreeLink = conf.resolve("in-tree.properties")
        Files.createSymbolicLink(inTreeLink, realProp)
        val escapeLink = conf.resolve("escape.properties")
        Files.createSymbolicLink(escapeLink, secret)
        val danglingLink = conf.resolve("dangling.properties")
        Files.createSymbolicLink(danglingLink, outside.resolve("missing.properties"))
        val escapeParent = conf.resolve("sub")
        Files.createSymbolicLink(escapeParent, outside)

        val roots = listOf(jh.toRealPath().toString())
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead(inTreeLink.toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(escapeLink.toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(danglingLink.toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(escapeParent.resolve("secret.properties").toString(), roots, followLeaf = false))

        // lib/jfr directory and lib/jfr/*.jfc read-only metadata checks (including escaping/dangling symlinks).
        val libDir = Files.createDirectories(jh.resolve("lib"))
        val jfrDir = Files.createDirectories(libDir.resolve("jfr"))
        val defaultJfc = jfrDir.resolve("default.jfc")
        val profileJfc = jfrDir.resolve("profile.jfc")
        Files.writeString(defaultJfc, "<configuration/>")
        Files.writeString(profileJfc, "<configuration/>")
        Files.writeString(jfrDir.resolve("other.txt"), "nope")
        Files.writeString(jfrDir.resolve(".jfc"), "nope")
        val jfrSub = Files.createDirectories(jfrDir.resolve("sub"))
        Files.writeString(jfrSub.resolve("default.jfc"), "nope")
        val outsideJfc = outside.resolve("secret.jfc")
        Files.writeString(outsideJfc, "secret")
        val escapeJfcLink = jfrDir.resolve("escape.jfc")
        Files.createSymbolicLink(escapeJfcLink, outsideJfc)
        val danglingJfcLink = jfrDir.resolve("dangling.jfc")
        Files.createSymbolicLink(danglingJfcLink, outside.resolve("missing.jfc"))

        assertTrue(JdkRuntimeMetadataPaths.isExemptRead(jfrDir.toString(), roots, followLeaf = true))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead("$jfrDir/", roots, followLeaf = false))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead(defaultJfc.toString(), roots, followLeaf = true))
        assertTrue(JdkRuntimeMetadataPaths.isExemptRead(profileJfc.toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(jfrDir.resolve("other.txt").toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(jfrSub.resolve("default.jfc").toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(jfrDir.resolve(".jfc").toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(escapeJfcLink.toString(), roots, followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(danglingJfcLink.toString(), roots, followLeaf = true))

        // Trailing slash forces POSIX directory resolution even when AT_SYMLINK_NOFOLLOW is set.
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("$escapeParent/", roots, followLeaf = false))
        val altJh = Files.createDirectories(tempDir.resolve("jdk-alt"))
        val altLib = Files.createDirectories(altJh.resolve("lib"))
        val altJfrLink = altLib.resolve("jfr")
        Files.createSymbolicLink(altJfrLink, outside)
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead(altJfrLink.toString(), listOf(altJh.toRealPath().toString()), followLeaf = true))
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("$altJfrLink/", listOf(altJh.toRealPath().toString()), followLeaf = false))

        // Verify IoBoundaryDiskFilter rejects a trailing-slash directory symlink escape even when STATX sets AT_SYMLINK_NOFOLLOW.
        val roReal = conf.toRealPath().toString()
        val roSpec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy.Forbidden(
                        allowedReadOnlyPathPrefixes = setOf(roReal),
                        ignoreJdkRuntimeMetadataReads = true,
                    ),
                ).build()
        val trailingSlashHit =
            IoBoundaryDiskFilter.findForbiddenPath(
                obs = obs(Syscall.STATX, "${escapeParent.toAbsolutePath()}/", noFollow = true),
                writeLike = false,
                spec = roSpec,
                allowedReadOnlyPrefixes = listOf(roReal),
                allowedReadWritePrefixes = emptyList(),
                combinedReadPrefixes = listOf(roReal),
            )
        assertNotNull(trailingSlashHit)
        assertFalse(JdkRuntimeMetadataPaths.isExemptRead("$escapeParent/", roots, followLeaf = false))
    }

    private fun obs(
        syscall: Syscall,
        path: String?,
        openFlags: Long? = null,
        noFollow: Boolean = false,
        writeIntent: Boolean = false,
        fdMeta: ObservedFdMetadata? = null,
        stack: List<StackTraceElement> = emptyList(),
    ): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = 0,
            fdMeta = fdMeta,
            pathOperand = path,
            correlation =
                TaskCorrelation(
                    scopeId = 1L,
                    logicalThreadId = 100L,
                    threadName = "worker-1",
                    isVirtual = false,
                    isTaskActive = true,
                    stackTrace = emptyList(),
                    osThreadName = null,
                ),
            offsetMillis = 1.0,
            afterScopeClose = false,
            isScopeAffiliated = true,
            eventMeta =
                IoEventMeta(
                    tid = 10,
                    notifId = 0L,
                    hasPathWriteIntent = writeIntent,
                    stackProvider = { stack },
                    effectMeta =
                        IoEffectMeta(
                            openFlags = openFlags,
                            hasAtSymlinkNoFollowFlag = noFollow,
                        ),
                ),
        )

    @Test
    fun `public spec and report types enforce ThreadLeakPolicy validation and implement value equality`() {
        assertThrows<IllegalArgumentException> {
            dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid(
                platformThreads = false,
                nativeOsThreads = false,
            )
        }
        assertThrows<IllegalArgumentException> {
            dev.mazewall.kernelhound.api.ThreadLeakPolicy.Forbid(
                platformThreads = false,
                nonDaemonOnly = true,
                nativeOsThreads = true,
            )
        }

        val ioA =
            IoBoundarySpec
                .builder()
                .scopeName("eq-io")
                .threadLeakPolicy(
                    dev.mazewall.kernelhound.api.ThreadLeakPolicy.forbidPlatform(
                        nonDaemonOnly = false,
                        ignoredNamePattern = java.util.regex.Pattern
                            .compile("^worker-\\d+$"),
                    ),
                ).build()
        val ioB =
            IoBoundarySpec
                .builder()
                .scopeName("eq-io")
                .threadLeakPolicy(
                    dev.mazewall.kernelhound.api.ThreadLeakPolicy.forbidPlatform(
                        nonDaemonOnly = false,
                        ignoredNamePattern = java.util.regex.Pattern
                            .compile("^worker-\\d+$"),
                    ),
                ).build()
        val ioC =
            IoBoundarySpec
                .builder()
                .scopeName("eq-io-other")
                .build()
        assertEquals(ioA, ioB)
        assertEquals(ioA.hashCode(), ioB.hashCode())
        assertTrue(ioA.toString().contains("eq-io"))
        assertFalse(ioA == ioC)

        val nbA =
            NonBlockingSpec
                .builder()
                .scopeName("eq-nb")
                .threadNamePattern("^ev-\\d+$")
                .excludedThreadNamePattern("^ignore-.*$")
                .build()
        val nbB =
            NonBlockingSpec
                .builder()
                .scopeName("eq-nb")
                .threadNamePattern("^ev-\\d+$")
                .excludedThreadNamePattern("^ignore-.*$")
                .build()
        assertEquals(nbA, nbB)
        assertEquals(nbA.hashCode(), nbB.hashCode())
        assertTrue(nbA.toString().contains("eq-nb"))

        val budgetA = ContentionBudgetSpec
            .builder()
            .scopeName("eq-budget")
            .maxFutexWaits(3L)
            .build()
        val budgetB = ContentionBudgetSpec
            .builder()
            .scopeName("eq-budget")
            .maxFutexWaits(3L)
            .build()
        assertEquals(budgetA, budgetB)
        assertEquals(budgetA.hashCode(), budgetB.hashCode())
        assertTrue(budgetA.toString().contains("eq-budget"))

        val matcher = SyscallMatcher.on(SyscallTarget.SocketWrite(5432))
        val barrierA = SyscallBarrier
            .builder()
            .parties(2)
            .timeout(Duration.ofSeconds(1))
            .matcher(matcher)
            .build()
        val barrierB = SyscallBarrier
            .builder()
            .parties(2)
            .timeout(Duration.ofSeconds(1))
            .matcher(matcher)
            .build()
        assertEquals(barrierA, barrierB)
        assertEquals(barrierA.hashCode(), barrierB.hashCode())
        assertTrue(barrierA.toString().contains("parties=2"))

        val faultA = SyscallFault
            .builder()
            .matcher(matcher)
            .errno(FaultErrno.Standard.EIO)
            .build()
        val faultB = SyscallFault
            .builder()
            .matcher(matcher)
            .errno(FaultErrno.Standard.EIO)
            .build()
        assertEquals(faultA, faultB)
        assertEquals(faultA.hashCode(), faultB.hashCode())
        assertTrue(faultA.toString().contains("EIO"))

        val reportA = IoBoundaryReport<Void?>("eq-report", value = null, violations = emptyList(), isSkipped = true)
        val reportB = IoBoundaryReport<Void?>("eq-report", value = null, violations = emptyList(), isSkipped = true)
        assertEquals(reportA, reportB)
        assertEquals(reportA.hashCode(), reportB.hashCode())
        assertTrue(reportA.toString().contains("eq-report"))
    }

    private fun IoSyscallObservation.copyWithPath(newPath: String): IoSyscallObservation =
        IoSyscallObservation(
            syscall = syscall,
            syscallNumber = syscallNumber,
            fdMeta = fdMeta,
            pathOperand = newPath,
            correlation = correlation,
            offsetMillis = offsetMillis,
            afterScopeClose = afterScopeClose,
            isScopeAffiliated = isScopeAffiliated,
            eventMeta = eventMeta,
        )

    private fun ObservedFdMetadata.copyWithPort(port: Int): ObservedFdMetadata = ObservedFdMetadata(fd, kind, nonBlocking, path, NetworkEndpoint("127.0.0.1", port), soCookie, device, inode)
}
