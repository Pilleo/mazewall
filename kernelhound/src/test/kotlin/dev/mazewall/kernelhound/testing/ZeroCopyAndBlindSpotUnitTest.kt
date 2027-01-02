@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.InternalSnapshotGuard
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.NonBlockingObservation
import dev.mazewall.kernelhound.internal.testing.NonBlockingPurityEvaluator
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.TestSyscallCatalog
import dev.mazewall.kernelhound.internal.testing.TestSyscallCategory
import dev.mazewall.kernelhound.internal.testing.ZeroCopyFdMetadata
import dev.mazewall.kernelhound.internal.testing.ZeroCopyFdOperands
import dev.mazewall.kernelhound.internal.testing.ZeroCopySyscallInspector
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

// @ref: docs/architecture/proposal-testing-profiler.md

class ZeroCopyAndBlindSpotUnitTest {
    @Test
    fun `Syscall and TestSyscallCatalog register exact zero-copy and fs mutation syscalls`() {
        assertEquals(40, Syscall.SENDFILE.numberFor(Arch.AMD64))
        assertEquals(71, Syscall.SENDFILE.numberFor(Arch.AARCH64))
        assertEquals(326, Syscall.COPY_FILE_RANGE.numberFor(Arch.AMD64))
        assertEquals(285, Syscall.COPY_FILE_RANGE.numberFor(Arch.AARCH64))
        assertEquals(285, Syscall.FALLOCATE.numberFor(Arch.AMD64))
        assertEquals(47, Syscall.FALLOCATE.numberFor(Arch.AARCH64))
        assertEquals(217, Syscall.GETDENTS64.numberFor(Arch.AMD64))
        assertEquals(61, Syscall.GETDENTS64.numberFor(Arch.AARCH64))

        val expectedFs =
            listOf(
                Syscall.SENDFILE,
                Syscall.COPY_FILE_RANGE,
                Syscall.SPLICE,
                Syscall.VMSPLICE,
                Syscall.RENAME,
                Syscall.RENAMEAT,
                Syscall.RENAMEAT2,
                Syscall.MKDIR,
                Syscall.MKDIRAT,
                Syscall.RMDIR,
                Syscall.TRUNCATE,
                Syscall.FTRUNCATE,
                Syscall.FALLOCATE,
                Syscall.GETDENTS64,
            )
        for (sc in expectedFs) {
            assertTrue(sc in TestSyscallCatalog.monitored, "Missing $sc from TestSyscallCatalog.monitored")
            assertEquals(TestSyscallCategory.FILESYSTEM, TestSyscallCatalog.categoryOf(sc))
        }
        val expectedWriteLike =
            listOf(
                Syscall.SENDFILE,
                Syscall.COPY_FILE_RANGE,
                Syscall.SPLICE,
                Syscall.VMSPLICE,
                Syscall.FTRUNCATE,
                Syscall.FALLOCATE,
            )
        for (sc in expectedWriteLike) {
            assertTrue(TestSyscallCatalog.isWriteLike(sc), "Expected $sc to be WRITE_LIKE")
        }
        assertFalse(TestSyscallCatalog.isWriteLike(Syscall.GETDENTS64))
    }

    @Test
    fun `ZeroCopySyscallInspector extracts dual-FD operands and deduplicates identical inFd and outFd`() {
        assertEquals(ZeroCopyFdOperands(inFd = 9, outFd = 4), ZeroCopySyscallInspector.fdOperandsFor(Syscall.SENDFILE, longArrayOf(4L, 9L, 0L, 128L)))
        assertEquals(ZeroCopyFdOperands(inFd = 3, outFd = 7), ZeroCopySyscallInspector.fdOperandsFor(Syscall.COPY_FILE_RANGE, longArrayOf(3L, 0L, 7L, 0L, 64L, 0L)))
        assertEquals(ZeroCopyFdOperands(inFd = 5, outFd = 8), ZeroCopySyscallInspector.fdOperandsFor(Syscall.SPLICE, longArrayOf(5L, 0L, 8L, 0L, 64L, 0L)))
        assertEquals(ZeroCopyFdOperands(inFd = null, outFd = 6), ZeroCopySyscallInspector.fdOperandsFor(Syscall.VMSPLICE, longArrayOf(6L, 0L, 1L, 0L)))
        assertEquals(ZeroCopyFdOperands(inFd = null, outFd = null), ZeroCopySyscallInspector.fdOperandsFor(Syscall.SENDFILE, longArrayOf(-1L, -5L, 0L, 8L)))
        assertNull(ZeroCopySyscallInspector.fdOperandsFor(Syscall.READ, longArrayOf(3L, 0L, 8L)))

        val fstatCalls = AtomicInteger(0)
        val fs =
            object : MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val target = "/tmp/same.bin".toByteArray(StandardCharsets.UTF_8)
                    val len = target.size.coerceAtMost(bufsiz.toInt())
                    ManagedSegment.copy(target, 0, buf, 0L, len)
                    return LinuxNative.SyscallResult.Success(len.toLong())
                }
            }
        val engine = MockNativeEngine(fileSystem = fs)
        fs.onFstat = { _, buf ->
            fstatCalls.incrementAndGet()
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, 42L)
            buf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFREG or 0x1A4)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.onFcntl = { _, _, _ -> LinuxNative.SyscallResult.Success(0L) }
        val table = FdDescriptorTable(engine)

        val sameMeta = ZeroCopySyscallInspector.inspectDualFds(Syscall.COPY_FILE_RANGE, longArrayOf(7L, 0L, 7L, 0L, 16L, 0L), table, FdClassifierConfig())
        assertNotNull(sameMeta)
        assertEquals(2, fstatCalls.get(), "Expected exactly one double-fstat pair when inFd == outFd")
        assertEquals(1, sameMeta!!.toRoles().size)
        assertTrue(sameMeta.toRoles()[0].isReadRole)
        assertTrue(sameMeta.toRoles()[0].isWriteRole)

        val skipNeg = ZeroCopySyscallInspector.inspectDualFds(Syscall.SENDFILE, longArrayOf(-1L, 7L, 0L, 16L), table, FdClassifierConfig())
        assertNotNull(skipNeg)
        assertNull(skipNeg!!.outFdMeta)
        assertEquals(7, skipNeg.inFdMeta?.fd)
    }

    @Test
    fun `PayloadMemoryReader reads primary and secondary path operands and marks mutation syscalls write-intent`() {
        val native = LinuxNative.snapshot()
        val selfTid = Tid(native.process.gettid().value)
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val arch = Arch.current()

        NativeArena.ofConfined().use { arena ->
            val oldBytes = "/dev/null\u0000".toByteArray(StandardCharsets.UTF_8)
            val newBytes = "/tmp/moved.bin\u0000".toByteArray(StandardCharsets.UTF_8)
            val oldSeg = arena.allocate(oldBytes.size.toLong()).also { ManagedSegment.copy(oldBytes, 0, it, 0L, oldBytes.size) }
            val newSeg = arena.allocate(newBytes.size.toLong()).also { ManagedSegment.copy(newBytes, 0, it, 0L, newBytes.size) }

            with(arena) {
                val renameArgs = longArrayOf(oldSeg.address(), newSeg.address())
                assertEquals("/dev/null", reader.readPathOperand(selfTid, Syscall.RENAME, renameArgs))
                assertEquals("/tmp/moved.bin", reader.readSecondaryPathOperand(selfTid, Syscall.RENAME, renameArgs))

                val renameAtArgs = longArrayOf(-100L, oldSeg.address(), -100L, newSeg.address(), 0L)
                for (sc in listOf(Syscall.RENAMEAT, Syscall.RENAMEAT2)) {
                    assertEquals("/dev/null", reader.readPathOperand(selfTid, sc, renameAtArgs))
                    assertEquals("/tmp/moved.bin", reader.readSecondaryPathOperand(selfTid, sc, renameAtArgs))
                }

                assertEquals("/tmp/moved.bin", reader.readPathOperand(selfTid, Syscall.MKDIR, longArrayOf(newSeg.address(), 0x1EDL)))
                assertEquals("/tmp/moved.bin", reader.readPathOperand(selfTid, Syscall.MKDIRAT, longArrayOf(-100L, newSeg.address(), 0x1EDL)))
                assertEquals("/tmp/moved.bin", reader.readPathOperand(selfTid, Syscall.RMDIR, longArrayOf(newSeg.address())))
                assertEquals("/tmp/moved.bin", reader.readPathOperand(selfTid, Syscall.TRUNCATE, longArrayOf(newSeg.address(), 0L)))
                assertNull(reader.readSecondaryPathOperand(selfTid, Syscall.MKDIR, longArrayOf(newSeg.address(), 0x1EDL)))

                for (sc in listOf(Syscall.RENAME, Syscall.RENAMEAT, Syscall.RENAMEAT2, Syscall.MKDIR, Syscall.MKDIRAT, Syscall.RMDIR, Syscall.TRUNCATE)) {
                    assertTrue(reader.hasFailClosedPathWriteIntent(selfTid, sc, renameAtArgs, arch), "Expected write intent for $sc")
                    assertTrue(reader.hasPathWriteIntent(selfTid, sc, renameAtArgs, arch), "Expected write intent for $sc")
                }
            }
        }
    }

    @Test
    fun `IoBoundaryEvaluator flags both sides of zero-copy transfers, respects classpath direction, and detects fs mutation syscalls`() {
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("zero-copy-io")
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                        .builder()
                        .trackedPorts(5432)
                        .forbidExternalTcp()
                        .build(),
                ).diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(ignoreClasspathJars = true),
                ).forbidConcurrentFdSharing(true)
                .maxDbRoundtrips(1)
                .build()
        val corr = correlation(101L)
        val appFile = ObservedFdMetadata(4, FdKind.REGULAR_FILE_APP, false, "/data/secret.bin", null, 0L, 1L, 40L)
        val jarFile = ObservedFdMetadata(5, FdKind.REGULAR_FILE_CLASSPATH, false, "/opt/app.jar", null, 0L, 1L, 50L)
        val tmpFile = ObservedFdMetadata(6, FdKind.REGULAR_FILE_TEMP, false, "/tmp/out.bin", null, 0L, 1L, 60L)
        val extSock = ObservedFdMetadata(8, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("93.184.216.34", 443), 80L, 1L, 80L)
        val dbSock = ObservedFdMetadata(9, FdKind.DB_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 5432), 90L, 1L, 90L)
        val dirMeta = ObservedFdMetadata(10, FdKind.OTHER, false, "/tmp/some-dir", null, 0L, 1L, 100L)

        // sendfile(extSock, appFile) trips BOTH FORBID_DISK_IO and FORBID_EXTERNAL_NETWORK
        val bothEval = IoBoundaryEvaluator(spec)
        bothEval.evaluateSyscall(ioObs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(appFile, extSock)))
        val bothRules = bothEval.violations().map { it.rule }.toSet()
        assertEquals(setOf(ViolationRule.FORBID_DISK_IO, ViolationRule.FORBID_EXTERNAL_NETWORK), bothRules)

        // sendfile(extSock, jarFile) ignores read-only source JAR but still catches external socket
        val jarReadEval = IoBoundaryEvaluator(spec)
        jarReadEval.evaluateSyscall(ioObs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(jarFile, extSock)))
        assertEquals(listOf(ViolationRule.FORBID_EXTERNAL_NETWORK), jarReadEval.violations().map { it.rule })

        // copy_file_range(tmpFile, jarFile) flags write destination even under ignoreClasspathJars
        val jarWriteEval = IoBoundaryEvaluator(spec)
        jarWriteEval.evaluateSyscall(ioObs(Syscall.COPY_FILE_RANGE, corr, zeroCopyFds = ZeroCopyFdMetadata(tmpFile, jarFile)))
        assertEquals(listOf(ViolationRule.FORBID_DISK_IO), jarWriteEval.violations().map { it.rule })

        // sendfile(dbSock, appFile) followed by READ completes 1 DB roundtrip; self-splice does not double-count inFlight
        val dbEval = IoBoundaryEvaluator(spec)
        dbEval.evaluateSyscall(ioObs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(jarFile, dbSock), notifId = 1L))
        dbEval.onCommit(1L, valid = true)
        dbEval.evaluateSyscall(ioObs(Syscall.READ, corr, fdMeta = dbSock, notifId = 2L))
        dbEval.onCommit(2L, valid = true)
        assertEquals(1, dbEval.totalDbRoundtrips())
        assertTrue(dbEval.violations().isEmpty(), "Unexpected violations: ${dbEval.violations()}")

        dbEval.evaluateSyscall(ioObs(Syscall.SPLICE, corr, zeroCopyFds = ZeroCopyFdMetadata(dbSock, dbSock), notifId = 3L))
        dbEval.onCommit(3L, valid = true)
        assertTrue(dbEval.violations().isEmpty(), "Self-splice must not false-positive CONCURRENT_FD_SHARING: ${dbEval.violations()}")

        // New FD and path syscalls including GETDENTS64 on S_IFDIR (FdKind.OTHER) and rename secondaryPathOperand
        val fsEval = IoBoundaryEvaluator(spec)
        fsEval.evaluateSyscall(ioObs(Syscall.FTRUNCATE, corr, fdMeta = tmpFile))
        fsEval.evaluateSyscall(ioObs(Syscall.FALLOCATE, corr, fdMeta = tmpFile))
        fsEval.evaluateSyscall(ioObs(Syscall.GETDENTS64, corr, fdMeta = dirMeta))
        fsEval.evaluateSyscall(ioObs(Syscall.RENAME, corr, path = "/dev/null", secondaryPath = "/tmp/moved.bin"))
        fsEval.evaluateSyscall(ioObs(Syscall.RENAMEAT, corr, path = "/dev/null", secondaryPath = "/tmp/moved2.bin"))
        fsEval.evaluateSyscall(ioObs(Syscall.RENAMEAT2, corr, path = "/dev/null", secondaryPath = "/tmp/moved3.bin"))
        fsEval.evaluateSyscall(ioObs(Syscall.MKDIR, corr, path = "/tmp/dir1"))
        fsEval.evaluateSyscall(ioObs(Syscall.MKDIRAT, corr, path = "/tmp/dir2"))
        fsEval.evaluateSyscall(ioObs(Syscall.RMDIR, corr, path = "/tmp/dir1"))
        fsEval.evaluateSyscall(ioObs(Syscall.TRUNCATE, corr, path = "/tmp/file.bin"))
        assertEquals(10, fsEval.violations().count { it.rule == ViolationRule.FORBID_DISK_IO })
    }

    @Test
    fun `NonBlockingPurityEvaluator catches zero-copy transfers, directory listings, and filesystem mutations`() {
        val spec =
            NonBlockingSpec
                .builder()
                .scopeName("zero-copy-nb")
                .ignoreClasspathJars(true)
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val carrier = correlation(202L, threadName = "ForkJoinPool-1-worker-1", osName = "ForkJoinPool-1-")
        val appFile = ObservedFdMetadata(4, FdKind.REGULAR_FILE_APP, false, "/data/secret.bin", null, 0L, 1L, 40L)
        val jarFile = ObservedFdMetadata(5, FdKind.REGULAR_FILE_CLASSPATH, false, "/opt/app.jar", null, 0L, 1L, 50L)
        val tmpFile = ObservedFdMetadata(6, FdKind.REGULAR_FILE_TEMP, false, "/tmp/out.bin", null, 0L, 1L, 60L)
        val blockingSock = ObservedFdMetadata(8, FdKind.EXTERNAL_NETWORK_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 8080), 80L, 1L, 80L)
        val dirMeta = ObservedFdMetadata(10, FdKind.OTHER, false, "/tmp/some-dir", null, 0L, 1L, 100L)

        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.SENDFILE, carrier, zeroCopyFds = ZeroCopyFdMetadata(appFile, blockingSock)))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.SENDFILE, carrier, zeroCopyFds = ZeroCopyFdMetadata(jarFile, blockingSock)))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.COPY_FILE_RANGE, carrier, zeroCopyFds = ZeroCopyFdMetadata(tmpFile, jarFile)))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.GETDENTS64, carrier, fdMeta = dirMeta))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.FTRUNCATE, carrier, fdMeta = tmpFile))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.FALLOCATE, carrier, fdMeta = tmpFile))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.RENAMEAT2, carrier, path = "/dev/null", secondaryPath = "/tmp/dst.bin"))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.MKDIRAT, carrier, path = "/tmp/new-dir"))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.RMDIR, carrier, path = "/tmp/new-dir"))?.first,
        )
        assertEquals(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            evaluator.classifyViolation(nbObs(Syscall.TRUNCATE, carrier, path = "/tmp/file.bin"))?.first,
        )
    }

    @Test
    fun `IoBoundaryEvaluator detects io_uring submission in orphanWindow for affiliated threads only`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val selfTid = native.process.gettid().value
        val arch = Arch.current()
        val fdTable = FdDescriptorTable(native)
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(native))
        val startNanos = AtomicLong(System.nanoTime())
        val closeNanos = AtomicLong(System.nanoTime())
        val enterArgs = longArrayOf(3L, 1L, 0L, 0L)

        try {
            ActiveTaskRegistry.openScope().use { scope ->
                val defaultSpec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("orphan-uring")
                        .forbidOrphanedAsyncIo(true)
                        .captureStackTraces(false)
                        .build()
                val allowedOrphanSpec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("orphan-uring-allowed-ring")
                        .allowIoUring(true)
                        .forbidOrphanedAsyncIo(true)
                        .captureStackTraces(false)
                        .build()
                val bothOffSpec =
                    IoBoundarySpec
                        .builder()
                        .scopeName("orphan-uring-off")
                        .allowIoUring(true)
                        .forbidOrphanedAsyncIo(false)
                        .captureStackTraces(false)
                        .build()

                val defaultEval = IoBoundaryEvaluator(defaultSpec)
                val allowedEval = IoBoundaryEvaluator(allowedOrphanSpec)
                val bothOffEval = IoBoundaryEvaluator(bothOffSpec)
                val ctx = InspectedNotifContext(1L, selfTid, Syscall.IO_URING_ENTER, Syscall.IO_URING_ENTER.numberFor(arch), enterArgs, native, fdTable, reader)

                // Unaffiliated thread after scope close must not trip (run on a separate thread because openScope() affiliates the opener).
                val unaffiliatedFailure =
                    java.util.concurrent.atomic
                        .AtomicReference<Throwable?>()
                val unaffiliatedThread =
                    Thread.ofPlatform().daemon(true).start {
                        try {
                            val otherTid = native.process.gettid().value
                            val otherCtx =
                                InspectedNotifContext(
                                    1L,
                                    otherTid,
                                    Syscall.IO_URING_ENTER,
                                    Syscall.IO_URING_ENTER.numberFor(arch),
                                    enterArgs,
                                    native,
                                    fdTable,
                                    reader,
                                )
                            IoBoundaryEvaluator.inspectAndEvaluate(
                                otherCtx,
                                scope.scopeId,
                                FdClassifierConfig(),
                                defaultEval,
                                defaultSpec,
                                startNanos,
                                afterClose = true,
                                closeNanos = closeNanos,
                            )
                            defaultEval.onCommit(1L, valid = true)
                        } catch (ex: Throwable) {
                            unaffiliatedFailure.set(ex)
                        }
                    }
                unaffiliatedThread.join(2_000L)
                assertTrue(!unaffiliatedThread.isAlive)
                unaffiliatedFailure.get()?.let { throw it }
                assertTrue(defaultEval.violations().isEmpty())

                // Affiliated thread during orphanWindow trips UNOBSERVABLE_IO_URING_BYPASS (default) or ORPHANED_ASYNC_IO (allowIoUring=true).
                ActiveTaskRegistry.enterTask(scope.scopeId).use {
                    IoBoundaryEvaluator.inspectAndEvaluate(ctx, scope.scopeId, FdClassifierConfig(), defaultEval, defaultSpec, startNanos, afterClose = true, closeNanos = closeNanos)
                    defaultEval.onCommit(1L, valid = true)
                    IoBoundaryEvaluator.inspectAndEvaluate(ctx, scope.scopeId, FdClassifierConfig(), allowedEval, allowedOrphanSpec, startNanos, afterClose = true, closeNanos = closeNanos)
                    allowedEval.onCommit(1L, valid = true)
                    IoBoundaryEvaluator.inspectAndEvaluate(ctx, scope.scopeId, FdClassifierConfig(), bothOffEval, bothOffSpec, startNanos, afterClose = true, closeNanos = closeNanos)
                    bothOffEval.onCommit(1L, valid = true)
                }

                assertEquals(1, defaultEval.violations().size)
                assertEquals(ViolationRule.UNOBSERVABLE_IO_URING_BYPASS, defaultEval.violations()[0].rule)
                assertTrue(defaultEval.violations()[0].afterScopeClose)

                assertEquals(1, allowedEval.violations().size)
                assertEquals(ViolationRule.ORPHANED_ASYNC_IO, allowedEval.violations()[0].rule)
                assertTrue(allowedEval.violations()[0].afterScopeClose)

                assertTrue(bothOffEval.violations().isEmpty())
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `scanPreExistingIoUringFds filters anon_inode io_uring targets under InternalSnapshotGuard and ignores IOException`() {
        val tempDir = Files.createTempDirectory("mazewall-fake-proc-fd-")
        try {
            Files.createFile(tempDir.resolve("3"))
            Files.createFile(tempDir.resolve("12"))
            Files.createFile(tempDir.resolve("7"))
            Files.createFile(tempDir.resolve("not-an-fd"))
            val guardWasActive = AtomicBoolean(true)
            val targets =
                mapOf(
                    "3" to "socket:[1234]",
                    "12" to "anon_inode:[io_uring]",
                )
            val found =
                ZeroCopySyscallInspector.scanPreExistingIoUringFds(tempDir) { path ->
                    if (!InternalSnapshotGuard.isActive(Thread.currentThread().threadId())) {
                        guardWasActive.set(false)
                    }
                    val name = path.fileName.toString()
                    val target = targets[name] ?: throw IOException("simulated closed fd $name")
                    Path.of(target)
                }
            assertTrue(guardWasActive.get(), "Expected InternalSnapshotGuard active while scanning /proc/self/fd")
            assertEquals(listOf(12), found)

            val ioEval = IoBoundaryEvaluator(IoBoundarySpec.builder().scopeName("pre-uring-io").build())
            ioEval.recordPreExistingIoUringFds(found)
            assertEquals(listOf(ViolationRule.UNOBSERVABLE_IO_URING_BYPASS), ioEval.violations().map { it.rule })
            assertTrue(ioEval.violations()[0].detail.contains("fd=12"))

            val nbEval = NonBlockingPurityEvaluator(NonBlockingSpec.builder().scopeName("pre-uring-nb").build())
            nbEval.recordPreExistingIoUringFds(found)
            assertEquals(listOf(ViolationRule.UNOBSERVABLE_IO_URING_BYPASS), nbEval.violations().map { it.rule })
        } finally {
            Files.walk(tempDir).use { stream ->
                stream.sorted(Comparator.reverseOrder()).forEach(Files::deleteIfExists)
            }
        }
    }

    @Test
    fun `scanPreExistingIoUringViolations fails closed when directory listing fails`() {
        val missingDir = Path.of("/tmp/mazewall-definitely-missing-proc-fd-99999")
        val found = ZeroCopySyscallInspector.scanPreExistingIoUringViolations(missingDir)
        assertEquals(1, found.size)
        assertEquals(ViolationRule.UNOBSERVABLE_IO_URING_BYPASS, found[0].rule)
        assertEquals("pre-existing-io_uring-scan-failed", found[0].syscallName)
        assertTrue(found[0].detail.contains("fail-closed"))
    }

    @Test
    fun `dup dual-FD DB_SOCKET merges read and write roles, orphan reports secondary path, and NB reports offending inFd`() {
        val corr = correlation(303L, threadName = "ForkJoinPool-1-worker-2", osName = "ForkJoinPool-1-")
        val dupInDb = ObservedFdMetadata(11, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 5432L, 1L, 999L)
        val dupOutDb = ObservedFdMetadata(12, FdKind.DB_SOCKET, false, null, NetworkEndpoint("127.0.0.1", 5432), 5432L, 1L, 999L)
        val dbEval =
            IoBoundaryEvaluator(
                IoBoundarySpec
                    .builder()
                    .scopeName("dup-db")
                    .networkPolicy(
                        dev.mazewall.kernelhound.api.NetworkPolicy
                        .unrestricted(trackedPorts = setOf(5432)),
                    ).forbidConcurrentFdSharing(true)
                    .captureStackTraces(false)
                    .build(),
            )
        // First emit write+read with same fdKey across two distinct FD ints (in=read before out=write).
        dbEval.evaluateSyscall(ioObs(Syscall.SPLICE, corr, zeroCopyFds = ZeroCopyFdMetadata(dupInDb, dupOutDb), notifId = 7L))
        dbEval.onCommit(7L, valid = true)
        dbEval.evaluateSyscall(ioObs(Syscall.READ, corr, fdMeta = dupInDb, notifId = 8L))
        dbEval.onCommit(8L, valid = true)
        assertEquals(1, dbEval.totalDbRoundtrips(), "Merged write+read role on dup() DB_SOCKET must advance to WRITE_PHASE then complete 1 roundtrip")

        // Orphan rename with benign primary path (/dev/null) and app secondary path must report secondary path.
        val orphanEval =
            IoBoundaryEvaluator(
                IoBoundarySpec
                    .builder()
                    .scopeName("orphan-sec")
                    .forbidOrphanedAsyncIo(true)
                    .captureStackTraces(false)
                    .build(),
            )
        orphanEval.evaluateSyscall(
            IoSyscallObservation(
                syscall = Syscall.RENAMEAT2,
                syscallNumber = Syscall.RENAMEAT2.numberFor(Arch.current()),
                fdMeta = null,
                pathOperand = "/dev/null",
                correlation = corr,
                offsetMillis = 2.0,
                afterScopeClose = true,
                isScopeAffiliated = true,
                eventMeta = IoEventMeta(tid = 1, secondaryPathOperand = "/tmp/orphan-dst.bin"),
            ),
        )
        assertEquals(1, orphanEval.violations().size)
        assertTrue(orphanEval.violations()[0].detail.contains("/tmp/orphan-dst.bin"), "Got: ${orphanEval.violations()[0].detail}")

        // NonBlockingPurityEvaluator must attach the offending inFdMeta (not always primary outFdMeta).
        val appIn = ObservedFdMetadata(14, FdKind.REGULAR_FILE_APP, false, "/data/in.bin", null, 0L, 1L, 140L)
        val nbSockOut = ObservedFdMetadata(15, FdKind.EXTERNAL_NETWORK_SOCKET, true, null, NetworkEndpoint("127.0.0.1", 8080), 80L, 1L, 150L)
        val nbEval =
            NonBlockingPurityEvaluator(
                NonBlockingSpec
                    .builder()
                    .scopeName("nb-infd")
                    .captureStackTraces(false)
                    .build(),
            )
        nbEval.evaluateSyscall(nbObs(Syscall.SENDFILE, corr, zeroCopyFds = ZeroCopyFdMetadata(appIn, nbSockOut)))
        assertEquals(1, nbEval.violations().size)
        assertEquals(14, nbEval.violations()[0].fdMetadata?.fd)
    }

    private fun correlation(
        logicalId: Long,
        threadName: String = "t-$logicalId",
        osName: String = "worker-1",
    ): TaskCorrelation =
        TaskCorrelation(
            scopeId = 1L,
            logicalThreadId = logicalId,
            threadName = threadName,
            isVirtual = false,
            isTaskActive = true,
            stackTrace = listOf(StackTraceElement("com.example.Svc", "run", "Svc.kt", 42)),
            osThreadName = osName,
        )

    private fun ioObs(
        syscall: Syscall,
        corr: TaskCorrelation,
        fdMeta: ObservedFdMetadata? = null,
        path: String? = null,
        secondaryPath: String? = null,
        zeroCopyFds: ZeroCopyFdMetadata? = null,
        notifId: Long = 0L,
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
                    notifId = notifId,
                    secondaryPathOperand = secondaryPath,
                    zeroCopyFds = zeroCopyFds,
                ),
        )

    private fun nbObs(
        syscall: Syscall,
        corr: TaskCorrelation,
        fdMeta: ObservedFdMetadata? = null,
        path: String? = null,
        secondaryPath: String? = null,
        zeroCopyFds: ZeroCopyFdMetadata? = null,
    ): NonBlockingObservation =
        NonBlockingObservation(
            syscall = syscall,
            syscallNumber = syscall.numberFor(Arch.current()),
            fdMeta = fdMeta ?: zeroCopyFds?.primaryMeta(),
            pathOperand = path,
            pollHasNonZeroTimeout = false,
            correlation = corr,
            secondaryPathOperand = secondaryPath,
            zeroCopyFds = zeroCopyFds,
        )
}
