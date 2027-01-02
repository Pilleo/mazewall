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
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.kernelhound.api.ContentionBudgetSpec
import dev.mazewall.kernelhound.api.IntThrowingConsumer
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.MazewallAssertionError
import dev.mazewall.kernelhound.api.NonBlockingSpec
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.SyscallTarget
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.ContentionBudgetRunner
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.NonBlockingPurityEvaluator
import dev.mazewall.kernelhound.internal.testing.NotifDecision
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.RuntimeBarrierReleaseSink
import dev.mazewall.kernelhound.internal.testing.SyscallBarrierCoordinator
import dev.mazewall.kernelhound.internal.testing.TestProfilerRuntime
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.LockSupport

class TestProfilerInspectionPipelineTest {
    @Test
    fun `IoBoundaryEvaluator createHandler stages external connect, openat, and post-close orphan violations until commit`() {
        ActiveTaskRegistry.clearForTest()
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FakeFdTableHarness()
        val config = FdClassifierConfig(dbPorts = setOf(5432))
        val spec =
            IoBoundarySpec
                .builder()
                .networkPolicy(
                    dev.mazewall.kernelhound.api.NetworkPolicy
                        .builder()
                        .trackedPorts(5432)
                        .forbidExternalTcp()
                        .build(),
                ).diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(ignoreClasspathJars = true),
                ).forbidOrphanedAsyncIo()
                .captureStackTraces(false)
                .build()
        val evaluator = IoBoundaryEvaluator(spec)
        val afterClose = AtomicBoolean(false)
        val startNanos = AtomicLong(System.nanoTime())

        ActiveTaskRegistry.openScope().use { scope ->
            val handler = IoBoundaryEvaluator.createHandler(scope.scopeId, config, evaluator, spec, startNanos, afterClose)
            NativeArena.ofConfined().use { arena ->
                // External CONNECT target (93.184.216.34:443)
                val extAddr = ipv4Sockaddr(arena, byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34), 443)
                fds.setSocket(fd = 20, ino = 200L, cookie = 2000L, nonBlocking = true, ip = null, port = 0)
                handler.handle(notifCtx(1L, selfTid, Syscall.CONNECT, longArrayOf(20L, extAddr.address(), 16L), fds.table, payloadReader))
                assertTrue(evaluator.violations().isEmpty())
                handler.onCommit(1L, valid = false)
                assertTrue(evaluator.violations().isEmpty())

                handler.handle(notifCtx(2L, selfTid, Syscall.CONNECT, longArrayOf(20L, extAddr.address(), 16L), fds.table, payloadReader))
                handler.onCommit(2L, valid = true)

                // OPENAT on classpath jar (ignored) vs app disk file (flagged)
                val jarPath = cString(arena, "/opt/app/lib/driver.jar")
                val appPath = cString(arena, "/data/orders/export.csv")
                handler.handle(notifCtx(3L, selfTid, Syscall.OPENAT, longArrayOf(-100L, jarPath.address(), 0L), fds.table, payloadReader))
                handler.onCommit(3L, valid = true)
                handler.handle(notifCtx(4L, selfTid, Syscall.OPENAT, longArrayOf(-100L, appPath.address(), 0L), fds.table, payloadReader))
                handler.onCommit(4L, valid = true)

                // Post-close orphan write on affiliated thread
                afterClose.set(true)
                fds.setFile(fd = 21, ino = 210L, path = "/tmp/orphan.bin")
                handler.handle(notifCtx(5L, selfTid, Syscall.WRITE, longArrayOf(21L, appPath.address(), 8L), fds.table, payloadReader))
                handler.onCommit(5L, valid = true)

                // Unaffiliated tid touching untouched FD after close is ignored
                handler.handle(notifCtx(6L, 999_991, Syscall.WRITE, longArrayOf(21L, appPath.address(), 8L), fds.table, payloadReader))
                handler.onCommit(6L, valid = true)
            }
        }
        ActiveTaskRegistry.clearForTest()

        val rules = evaluator.violations().map { it.rule }.toSet()
        assertEquals(
            setOf(
                ViolationRule.FORBID_EXTERNAL_NETWORK,
                ViolationRule.FORBID_DISK_IO,
                ViolationRule.ORPHANED_ASYNC_IO,
            ),
            rules,
        )
    }

    @Test
    fun `NonBlockingPurityEvaluator inspectAndEvaluate decodes poll, ppoll, select, openat, socket, and futex safely`() {
        ActiveTaskRegistry.clearForTest()
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FakeFdTableHarness()
        val config = FdClassifierConfig()
        val spec =
            NonBlockingSpec
                .builder()
                .threadNamePattern(".*")
                .excludedThreadNamePattern("^never-match$")
                .forbidContendedFutex()
                .includeUnboundMatchingThreads()
                .captureStackTraces(false)
                .build()
        val evaluator = NonBlockingPurityEvaluator(spec)
        val startNanos = AtomicLong(System.nanoTime())

        fds.setSelector(fd = 30, ino = 300L)
        fds.setFile(fd = 31, ino = 310L, path = "/tmp/block.dat")
        fds.setSocket(fd = 32, ino = 320L, cookie = 3200L, nonBlocking = false, ip = byteArrayOf(127, 0, 0, 1), port = 5432)

        NativeArena.ofConfined().use { arena ->
            val pollSelector = arena.allocate(Layouts.POLLFD_SIZE, 8L).also { it.writeInt(Layouts.POLLFD_FD_OFFSET, 30) }
            val pollFile = arena.allocate(Layouts.POLLFD_SIZE, 8L).also { it.writeInt(Layouts.POLLFD_FD_OFFSET, 31) }
            val tsZero = arena.allocate(16L, 8L).also {
                it.writeLong(0L, 0L)
                it.writeLong(8L, 0L)
            }
            val tsNonZero = arena.allocate(16L, 8L).also {
                it.writeLong(0L, 0L)
                it.writeLong(8L, 1_000_000L)
            }
            val selectRead = arena.allocate(16L, 8L).also { it.writeLong(0L, 1L shl 31) }
            val openPath = cString(arena, "/data/blocking.txt")

            ActiveTaskRegistry.openScope().use {
                val inspect: (Long, Syscall, LongArray) -> Unit = { id, sc, args ->
                    NonBlockingPurityEvaluator.inspectAndEvaluate(
                        notifCtx(id, selfTid, sc, args, fds.table, payloadReader),
                        config,
                        evaluator,
                        spec,
                        startNanos,
                    )
                }
                // Zero timeout poll & selector ppoll pass
                inspect(1L, Syscall.POLL, longArrayOf(pollFile.address(), 1L, 0L))
                inspect(2L, Syscall.PPOLL, longArrayOf(pollSelector.address(), 1L, tsNonZero.address()))
                inspect(3L, Syscall.SELECT, longArrayOf(32L, selectRead.address(), 0L, 0L, tsZero.address()))
                // Non-zero poll/pselect on regular file flagged
                inspect(4L, Syscall.POLL, longArrayOf(pollFile.address(), 1L, 50L))
                inspect(5L, Syscall.PSELECT6, longArrayOf(32L, selectRead.address(), 0L, 0L, tsNonZero.address()))
                // OPENAT + blocking socket + active futex (empty stack trace, no safepoint walk)
                inspect(6L, Syscall.OPENAT, longArrayOf(-100L, openPath.address(), 0L))
                inspect(7L, Syscall.READ, longArrayOf(32L, 0L, 16L))
                inspect(8L, Syscall.FUTEX, longArrayOf(0L, 0L, 0L))
                for (id in 1L..8L) evaluator.onCommit(id, valid = true)
            }
            // Unbound futex is ignored even with includeUnboundMatchingThreads = true
            NonBlockingPurityEvaluator.inspectAndEvaluate(
                notifCtx(9L, selfTid, Syscall.FUTEX, longArrayOf(0L, 0L, 0L), fds.table, payloadReader),
                config,
                evaluator,
                spec,
                startNanos,
            )
            evaluator.onCommit(9L, valid = true)
        }
        ActiveTaskRegistry.clearForTest()

        val violations = evaluator.violations()
        val rules = violations.map { it.rule }.toSet()
        assertEquals(
            setOf(
                ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
                ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD,
                ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD,
            ),
            rules,
        )
        assertEquals(1, violations.count { it.rule == ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD })
        assertTrue(violations.first { it.rule == ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD }.stackTrace.isEmpty())
    }

    @Test
    fun `SyscallBarrierCoordinator inspectAndDecide and RuntimeBarrierReleaseSink handle payloads, open flags, TLS, and staggered cancel`() {
        val realNative = LinuxNative.snapshot()
        val selfTid = realNative.process.gettid().value
        val payloadReader = PayloadMemoryReader(TraceeMemoryReader.captured(realNative))
        val fds = FakeFdTableHarness()
        val config = FdClassifierConfig(dbPorts = setOf(5432))
        fds.setSocket(fd = 40, ino = 400L, cookie = 4000L, nonBlocking = false, ip = byteArrayOf(127, 0, 0, 1), port = 5432)

        val released = CopyOnWriteArrayList<Long>()
        val sink = RuntimeBarrierReleaseSink { batch -> batch.forEach { released += it } }
        val writeBarrier =
            SyscallBarrier
                .builder()
                .parties(2)
                .timeout(Duration.ofSeconds(2))
                .matcher(SyscallMatcher.on(SyscallTarget.SocketWrite(5432, "UPDATE accounts")))
                .build()
        val writeCoord = SyscallBarrierCoordinator(writeBarrier, sink)
        val writeHandler = SyscallBarrierCoordinator.createHandler(writeBarrier, writeCoord, config, holdTimeoutMs = 500)

        NativeArena.ofConfined().use { arena ->
            val sql = cString(arena, "UPDATE accounts SET bal=10", includeNull = false)
            val tls = byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x10, 0x01, 0x02)
            val tlsSeg = arena.allocate(tls.size.toLong()).also { ManagedSegment.copy(tls, 0, it, 0L, tls.size) }

            assertInstanceOf(
                NotifDecision.Continue::class.java,
                writeHandler.handle(notifCtx(1L, selfTid, Syscall.READ, longArrayOf(40L, 0L, 8L), fds.table, payloadReader)),
            )
            assertInstanceOf(
                NotifDecision.Continue::class.java,
                writeHandler.handle(
                    notifCtx(2L, selfTid, Syscall.WRITE, longArrayOf(40L, tlsSeg.address(), tls.size.toLong()), fds.table, payloadReader),
                ),
            )
            assertInstanceOf(
                NotifDecision.HoldBarrier::class.java,
                writeHandler.handle(
                    notifCtx(3L, selfTid, Syscall.WRITE, longArrayOf(40L, sql.address(), 24L), fds.table, payloadReader),
                ),
            )
            writeHandler.onCommit(3L, valid = true)
            writeCoord.onTimeout()
            assertEquals(true, writeCoord.timeoutExceptionOrNull()?.observedTlsCiphertext)
            assertEquals(listOf(3L), released.toList())

            // Path open write-intent gating
            val pathBarrier =
                SyscallBarrier
                    .builder()
                    .parties(1)
                    .matcher(SyscallMatcher.on(SyscallTarget.FileWrite(pathSubstring = "audit.log")))
                    .build()
            val pathCoord = SyscallBarrierCoordinator(pathBarrier, sink)
            val pathHandler = SyscallBarrierCoordinator.createHandler(pathBarrier, pathCoord, config, holdTimeoutMs = 500)
            val pathSeg = cString(arena, "/tmp/audit.log")
            assertInstanceOf(
                NotifDecision.Continue::class.java,
                pathHandler.handle(notifCtx(4L, selfTid, Syscall.OPENAT, longArrayOf(-100L, pathSeg.address(), 0L), fds.table, payloadReader)),
            )
            assertInstanceOf(
                NotifDecision.HoldBarrier::class.java,
                pathHandler.handle(
                    notifCtx(
                        5L,
                        selfTid,
                        Syscall.OPENAT,
                        longArrayOf(-100L, pathSeg.address(), NativeConstants.O_WRONLY.toLong()),
                        fds.table,
                        payloadReader,
                    ),
                ),
            )
        }

        // Verify RuntimeBarrierReleaseSink staggered FIFO + awaitAndDrain cancellation
        val staggerReleased = CopyOnWriteArrayList<Long>()
        val staggerSink = RuntimeBarrierReleaseSink { batch -> batch.forEach { staggerReleased += it } }
        staggerSink.scheduleStaggered(delayMillis = 0L, notifIds = longArrayOf(10L, 11L, 12L))
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L)
        while (staggerReleased.size < 3 && System.nanoTime() < deadline) {
            LockSupport.parkNanos(2_000_000L)
        }
        assertEquals(listOf(10L, 11L, 12L), staggerReleased.toList())

        val cancelReleased = CopyOnWriteArrayList<Long>()
        val cancelSink = RuntimeBarrierReleaseSink { batch -> batch.forEach { cancelReleased += it } }
        cancelSink.scheduleStaggered(delayMillis = 5_000L, notifIds = longArrayOf(20L, 21L, 22L))
        cancelSink.awaitAndDrain()
        assertEquals(listOf(20L, 21L, 22L), cancelReleased.distinct())
    }

    @Test
    fun `ContentionBudgetRunner executeWithRuntime counts warmup and measured phases, enforces budget, and propagates worker failures`() {
        val modes = CopyOnWriteArrayList<Triple<Int, Boolean, Boolean>>()
        val executions = AtomicInteger(0)
        val passSpec =
            ContentionBudgetSpec
                .builder()
                .scopeName("contention-pass")
                .workers(2)
                .warmupIterations(2)
                .measuredIterations(3)
                .maxFutexWaits(5L)
                .build()
        val result =
            ContentionBudgetRunner.executeWithRuntime(
                spec = passSpec,
                work = IntThrowingConsumer { executions.incrementAndGet() },
                runExclusive = { it() },
                updateMode = { mask, futex, reset -> modes += Triple(mask, futex, reset) },
                queryCounts = { tids -> tids.associateWith { 2L } },
            )
        assertEquals(10, executions.get())
        assertEquals(4L, result.futexWaitCount)
        assertEquals(2, result.perWorkerFutexWaits.size)
        assertTrue(modes.any { it.first == TestProfilerRuntime.RULE_CONTENTION && it.third })
        assertEquals(Triple(0, false, false), modes.last())

        val failSpec =
            ContentionBudgetSpec
                .builder()
                .scopeName("contention-fail")
                .workers(2)
                .warmupIterations(1)
                .measuredIterations(1)
                .maxFutexWaits(1L)
                .build()
        val err =
            assertThrows(MazewallAssertionError::class.java) {
                ContentionBudgetRunner.executeWithRuntime(
                    spec = failSpec,
                    work = IntThrowingConsumer { },
                    runExclusive = { it() },
                    updateMode = { _, _, _ -> },
                    queryCounts = { tids -> tids.associateWith { 3L } },
                )
            }
        assertEquals(listOf(ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED), err.violations.map { it.rule })

        val boom = IllegalStateException("worker-boom")
        val propagated =
            assertThrows(IllegalStateException::class.java) {
                ContentionBudgetRunner.executeWithRuntime(
                    spec = failSpec,
                    work = IntThrowingConsumer { throw boom },
                    runExclusive = { it() },
                    updateMode = { _, _, _ -> },
                    queryCounts = { emptyMap() },
                )
            }
        assertEquals(boom, propagated)
    }

    private fun notifCtx(
        notifId: Long,
        tid: Int,
        syscall: Syscall,
        args: LongArray,
        fdTable: FdDescriptorTable,
        payloadReader: PayloadMemoryReader,
    ): InspectedNotifContext =
        InspectedNotifContext(
            notifId = notifId,
            tid = tid,
            syscall = syscall,
            syscallNumber = syscall.numberFor(Arch.current()),
            args = args,
            native = LinuxNative.snapshot(),
            fdTable = fdTable,
            payloadReader = payloadReader,
        )

    private fun cString(
        arena: NativeArena,
        text: String,
        includeNull: Boolean = true,
    ): ManagedSegment {
        val raw = (if (includeNull) "$text\u0000" else text).toByteArray(StandardCharsets.UTF_8)
        return arena.allocate(raw.size.toLong()).also { ManagedSegment.copy(raw, 0, it, 0L, raw.size) }
    }

    private fun ipv4Sockaddr(
        arena: NativeArena,
        ip: ByteArray,
        port: Int,
    ): ManagedSegment {
        val bytes = ByteArray(16)
        bytes[0] = NativeConstants.AF_INET.toByte()
        bytes[2] = ((port ushr 8) and 0xFF).toByte()
        bytes[3] = (port and 0xFF).toByte()
        System.arraycopy(ip, 0, bytes, 4, 4)
        return arena.allocate(16L).also { ManagedSegment.copy(bytes, 0, it, 0L, bytes.size) }
    }

    private class FakeFdTableHarness {
        private class Entry(
            val mode: Int,
            val ino: Long,
            val flFlags: Int,
            val cookie: Long,
            val domain: Int,
            val sockType: Int,
            val ip: ByteArray?,
            val port: Int,
            val linkTarget: String,
        )

        private val entries = mutableMapOf<Int, Entry>()
        private val fs =
            object : MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> {
                    val pathStr = readNullTerminated(path)
                    val fd = pathStr.substringAfterLast('/').toIntOrNull()
                    val target = entries[fd]?.linkTarget?.toByteArray(StandardCharsets.UTF_8) ?: return LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                    val len = target.size.coerceAtMost(bufsiz.toInt())
                    ManagedSegment.copy(target, 0, buf, 0L, len)
                    return LinuxNative.SyscallResult.Success(len.toLong())
                }
            }
        private val engine = MockNativeEngine(fileSystem = fs)
        val table = FdDescriptorTable(engine, fdDirProvider = { entries.keys.map(Int::toString).toTypedArray() })

        init {
            fs.onFstat = { fd, buf ->
                val e = entries[fd.value]
                if (e == null) {
                    LinuxNative.SyscallResult.Error(NativeConstants.EBADF, -1L)
                } else {
                    buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
                    buf.writeLong(Layouts.STAT_INO_OFFSET, e.ino)
                    buf.writeInt(Layouts.STAT_MODE_OFFSET, e.mode)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
            engine.onFcntl = { fd, cmd, _ ->
                if (cmd == NativeConstants.F_GETFL) {
                    LinuxNative.SyscallResult.Success((entries[fd.value]?.flFlags ?: 0).toLong())
                } else {
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
            engine.networking.onGetsockopt = { fd, level, optname, optval, optlen ->
                val e = entries[fd.value]
                if (e == null || level != NativeConstants.SOL_SOCKET) {
                    LinuxNative.SyscallResult.Error(NativeConstants.ENOPROTOOPT, -1L)
                } else {
                    when (optname) {
                        NativeConstants.SO_COOKIE -> {
                            optval.writeLong(0L, e.cookie)
                            optlen.writeInt(0L, Long.SIZE_BYTES)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        NativeConstants.SO_DOMAIN -> {
                            optval.writeInt(0L, e.domain)
                            optlen.writeInt(0L, Int.SIZE_BYTES)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        NativeConstants.SO_TYPE -> {
                            optval.writeInt(0L, e.sockType)
                            optlen.writeInt(0L, Int.SIZE_BYTES)
                            LinuxNative.SyscallResult.Success(0L)
                        }
                        else -> LinuxNative.SyscallResult.Error(NativeConstants.ENOPROTOOPT, -1L)
                    }
                }
            }
            engine.networking.onGetpeername = { fd, addr, addrlen ->
                val e = entries[fd.value]
                val ip = e?.ip
                if (ip == null) {
                    LinuxNative.SyscallResult.Error(ENOTCONN, -1L)
                } else {
                    addr.writeShort(0L, NativeConstants.AF_INET.toShort())
                    addr.writeShort(2L, java.lang.Short.reverseBytes(e.port.toShort()))
                    ManagedSegment.copy(ip, 0, addr, 4L, 4)
                    addrlen.writeInt(0L, 16)
                    LinuxNative.SyscallResult.Success(0L)
                }
            }
        }

        fun setSocket(
            fd: Int,
            ino: Long,
            cookie: Long,
            nonBlocking: Boolean,
            ip: ByteArray?,
            port: Int,
        ) {
            entries[fd] =
                Entry(
                    mode = NativeConstants.S_IFSOCK or 0x1FF,
                    ino = ino,
                    flFlags = if (nonBlocking) NativeConstants.O_NONBLOCK.toInt() else 0,
                    cookie = cookie,
                    domain = NativeConstants.AF_INET,
                    sockType = NativeConstants.SOCK_STREAM,
                    ip = ip,
                    port = port,
                    linkTarget = "socket:[$ino]",
                )
        }

        fun setFile(
            fd: Int,
            ino: Long,
            path: String,
        ) {
            entries[fd] = Entry(NativeConstants.S_IFREG or 0x1A4, ino, 0, 0L, 0, 0, null, 0, path)
        }

        fun setSelector(
            fd: Int,
            ino: Long,
        ) {
            entries[fd] = Entry(0x1000, ino, 0, 0L, 0, 0, null, 0, "anon_inode:[eventpoll]")
        }

        private fun readNullTerminated(seg: ManagedSegment): String {
            val out = ByteArray(128)
            ManagedSegment.copy(seg, 0L, out, 0, out.size.coerceAtMost(seg.byteSize().toInt()))
            val nul = out.indexOf(0.toByte()).let { if (it < 0) out.size else it }
            return String(out, 0, nul, StandardCharsets.UTF_8)
        }

        private companion object {
            const val ENOTCONN = 107
        }
    }
}
