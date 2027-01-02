@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.testing

import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.MockNativeFileSystem
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.kernelhound.api.FdKind
import dev.mazewall.kernelhound.api.IoBoundarySpec
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.ViolationRule
import dev.mazewall.kernelhound.internal.testing.ActiveTaskRegistry
import dev.mazewall.kernelhound.internal.testing.DescendantProcessInspector
import dev.mazewall.kernelhound.internal.testing.DescendantProcessRecord
import dev.mazewall.kernelhound.internal.testing.FdClassifierConfig
import dev.mazewall.kernelhound.internal.testing.FdDescriptorTable
import dev.mazewall.kernelhound.internal.testing.InspectedNotifContext
import dev.mazewall.kernelhound.internal.testing.IoBoundaryCompanionInspection
import dev.mazewall.kernelhound.internal.testing.IoBoundaryDiskFilter
import dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator
import dev.mazewall.kernelhound.internal.testing.IoEffectMeta
import dev.mazewall.kernelhound.internal.testing.IoEventMeta
import dev.mazewall.kernelhound.internal.testing.IoSyscallObservation
import dev.mazewall.kernelhound.internal.testing.PayloadMemoryReader
import dev.mazewall.kernelhound.internal.testing.TaskCorrelation
import dev.mazewall.kernelhound.internal.testing.ViolationDiagnostics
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
import org.junit.jupiter.api.assertThrows
import java.io.IOException
import java.nio.file.Path
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class DescendantProcessInspectorTest {
    @Test
    fun `parses status Tgid and PPid and stat starttime after last closing paren in weird comm`() {
        val status =
            """
            Name:   my (weird) cmd
            Umask:  0022
            State:  S (sleeping)
            Tgid:   4242
            Ngid:   0
            Pid:    4243
            PPid:   1000
            """.trimIndent()
        val parsedStatus = DescendantProcessInspector.parseProcStatus(status)
        assertNotNull(parsedStatus)
        assertEquals(4242, parsedStatus!!.tgid)
        assertEquals(1000, parsedStatus.ppid)

        val statLine = buildStatLine(pid = 4242, comm = "my (weird) cmd", state = 'S', ppid = 1000, startTimeTicks = 987654321L)
        val parsedStat = DescendantProcessInspector.parseProcStat(statLine)
        assertNotNull(parsedStat)
        assertEquals("my (weird) cmd", parsedStat!!.comm)
        assertEquals('S', parsedStat.state)
        assertEquals(987654321L, parsedStat.startTimeTicks)
    }

    @Test
    fun `affiliates direct child only while scope open, grandchildren transitively, reuses tgid, and excludes host daemon and unrelated`() {
        val files =
            mutableMapOf(
                "/proc/2001/status" to statusText(tgid = 2001, ppid = 1000),
                "/proc/2001/stat" to buildStatLine(2001, "sh", 'S', 1000, 111L),
                "/proc/2002/status" to statusText(tgid = 2001, ppid = 1000), // thread of 2001
                "/proc/3001/status" to statusText(tgid = 3001, ppid = 2001), // grandchild of 1000 via 2001
                "/proc/3001/stat" to buildStatLine(3001, "sleep", 'S', 2001, 222L),
                "/proc/4001/status" to statusText(tgid = 4001, ppid = 1000), // spawned after scope closed
                "/proc/4001/stat" to buildStatLine(4001, "late", 'S', 1000, 333L),
                "/proc/5001/status" to statusText(tgid = 5001, ppid = 999), // unrelated process
                "/proc/5001/stat" to buildStatLine(5001, "other", 'S', 999, 444L),
                "/proc/6001/status" to statusText(tgid = 6001, ppid = 1000), // daemon process
                "/proc/6001/stat" to buildStatLine(6001, "daemon", 'S', 1000, 555L),
                "/proc/1000/status" to statusText(tgid = 1000, ppid = 1), // host JVM itself
                "/proc/1000/stat" to buildStatLine(1000, "java", 'S', 1, 10L),
            )
        val links = mapOf("/proc/2001/exe" to "/bin/sh", "/proc/3001/exe" to "/bin/sleep")
        val stackCalls = AtomicInteger(0)
        val spawnerFrame = StackTraceElement("com.example.App", "spawn", "App.kt", 17)
        val engine = MockNativeEngine()
        val inspector =
            DescendantProcessInspector(
                native = engine,
                fdTable = FdDescriptorTable(engine),
                hostPid = 1000,
                excludedPids = setOf(6001),
                readString = { path -> files[path.toString()] ?: throw IOException("missing $path") },
                readSymbolicLink = { path -> Path.of(links[path.toString()] ?: throw IOException("missing $path")) },
            )

        assertNull(inspector.resolveAffiliation(1000, scopeOpen = true) { listOf(spawnerFrame) })
        assertNull(inspector.resolveAffiliation(6001, scopeOpen = true) { listOf(spawnerFrame) })
        assertNull(inspector.resolveAffiliation(5001, scopeOpen = true) { listOf(spawnerFrame) })
        assertNull(inspector.resolveAffiliation(4001, scopeOpen = false) { listOf(spawnerFrame) })

        val child = inspector.resolveAffiliation(2001, scopeOpen = true) {
            stackCalls.incrementAndGet()
            listOf(spawnerFrame)
        }
        assertNotNull(child)
        assertEquals(2001, child!!.tgid)
        assertEquals(1000, child.parentPid)
        assertEquals(111L, child.startTimeTicks)
        assertEquals("/bin/sh", child.executablePath)
        assertEquals("sh", child.comm)
        assertEquals(listOf(spawnerFrame), child.spawnerStack)
        assertEquals(1, stackCalls.get())

        val childThread = inspector.resolveAffiliation(2002, scopeOpen = false) {
            stackCalls.incrementAndGet()
            emptyList()
        }
        assertEquals(child, childThread)
        assertEquals(1, stackCalls.get(), "Reusing affiliated tgid must not recapture spawner stack")

        // Grandchild discovered during orphan window (scopeOpen = false) still affiliates transitively via parent 2001.
        val grandchild = inspector.resolveAffiliation(3001, scopeOpen = false) {
            stackCalls.incrementAndGet()
            emptyList()
        }
        assertNotNull(grandchild)
        assertEquals(3001, grandchild!!.tgid)
        assertEquals(2001, grandchild.parentPid)
        assertEquals("/bin/sleep", grandchild.executablePath)
        assertEquals(listOf(spawnerFrame), grandchild.spawnerStack)
    }

    @Test
    fun `findLiveOrphans filters zombies, dead, missing, and recycled pids while returning live S R D matches`() {
        val files =
            mutableMapOf(
                "/proc/2001/status" to statusText(2001, 1000),
                "/proc/2001/stat" to buildStatLine(2001, "sleep-s", 'S', 1000, 100L),
                "/proc/2002/status" to statusText(2002, 1000),
                "/proc/2002/stat" to buildStatLine(2002, "run-r", 'R', 1000, 200L),
                "/proc/2003/status" to statusText(2003, 1000),
                "/proc/2003/stat" to buildStatLine(2003, "disk-d", 'D', 1000, 300L),
                "/proc/2004/status" to statusText(2004, 1000),
                "/proc/2004/stat" to buildStatLine(2004, "zombie", 'Z', 1000, 400L),
                "/proc/2005/status" to statusText(2005, 1000),
                "/proc/2005/stat" to buildStatLine(2005, "dead", 'X', 1000, 500L),
                "/proc/2006/status" to statusText(2006, 1000),
                "/proc/2006/stat" to buildStatLine(2006, "recycled", 'S', 1000, 600L),
                "/proc/2007/status" to statusText(2007, 1000),
                "/proc/2007/stat" to buildStatLine(2007, "vanished", 'S', 1000, 700L),
            )
        val engine = MockNativeEngine()
        val inspector =
            DescendantProcessInspector(
                native = engine,
                fdTable = FdDescriptorTable(engine),
                hostPid = 1000,
                readString = { path -> files[path.toString()] ?: throw IOException("missing $path") },
                readSymbolicLink = { path -> throw IOException("no exe $path") },
            )
        for (pid in 2001..2007) {
            assertNotNull(inspector.resolveAffiliation(pid, scopeOpen = true) { emptyList() })
        }

        // Simulate PID recycling on 2006 and process exit on 2007.
        files["/proc/2006/stat"] = buildStatLine(2006, "new-proc", 'S', 1000, 999L)
        files.remove("/proc/2007/stat")

        val orphans = inspector.findLiveOrphans()
        assertEquals(listOf(2001, 2002, 2003), orphans.map { it.tgid })
    }

    @Test
    fun `inspectRemoteFd uses pidfdOpen and pidfdGetFd without polluting host cache and closes both fds even on throw`() {
        val closedFds = mutableListOf<Int>()
        val fs =
            object : MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw AssertionError("inspectRemoteFd must NOT readlink /proc/self/fd")
            }
        val engine = MockNativeEngine(fileSystem = fs)
        engine.process.onPidfdOpen = { pid, flags ->
            assertEquals(2001, pid)
            assertEquals(0, flags)
            LinuxNative.SyscallResult.Success(50L)
        }
        engine.process.onPidfdGetFd = { pidfd, targetFd, flags ->
            assertEquals(50, pidfd.value)
            assertEquals(7, targetFd)
            assertEquals(0, flags)
            LinuxNative.SyscallResult.Success(51L)
        }
        fs.onClose = { fd ->
            closedFds += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        fs.onFstat = { fd, buf ->
            assertEquals(51, fd.value)
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 9L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, 777L)
            buf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFREG or 0x1A4)
            LinuxNative.SyscallResult.Success(0L)
        }
        engine.onFcntl = { fd, cmd, _ ->
            assertEquals(51, fd.value)
            if (cmd == NativeConstants.F_GETFL) {
                LinuxNative.SyscallResult.Success(NativeConstants.O_NONBLOCK)
            } else {
                LinuxNative.SyscallResult.Success(0L)
            }
        }
        val fdTable = FdDescriptorTable(engine)
        val inspector =
            DescendantProcessInspector(
                native = engine,
                fdTable = fdTable,
                hostPid = 1000,
                readString = { throw IOException("unused") },
                readSymbolicLink = { path ->
                    assertEquals("/proc/2001/fd/7", path.toString())
                    Path.of("/tmp/child-output.txt")
                },
            )

        val result = inspector.inspectRemoteFd(tgid = 2001, tid = 2001, targetFd = 7, config = FdClassifierConfig(), connectTarget = null)
        assertNotNull(result)
        assertEquals(7, result!!.fd)
        assertEquals(FdKind.REGULAR_FILE_TEMP, result.kind)
        assertEquals("/tmp/child-output.txt", result.path)
        assertTrue(result.nonBlocking)
        assertEquals(9L, result.device)
        assertEquals(777L, result.inode)
        assertEquals(listOf(51, 50), closedFds)
        assertEquals(0, fdTable.cacheSizeForTest())
        assertEquals(0, fdTable.rememberedTargetCountForTest())

        // Now verify BOTH owned descriptors are closed even if fstat throws.
        closedFds.clear()
        fs.onFstat = { _, _ -> throw IllegalStateException("boom during fstat") }
        assertThrows<IllegalStateException> {
            inspector.inspectRemoteFd(tgid = 2001, tid = 2001, targetFd = 7, config = FdClassifierConfig(), connectTarget = null)
        }
        assertEquals(listOf(51, 50), closedFds)
        assertEquals(0, fdTable.cacheSizeForTest())
    }

    @Test
    fun `inspectRemoteFd falls back to proc fd and fdinfo on EPERM ENOSYS EACCES failing closed on socket semantics`() {
        for (errno in listOf(NativeConstants.EPERM, NativeConstants.ENOSYS, NativeConstants.EACCES)) {
            val closedFds = mutableListOf<Int>()
            val engine = MockNativeEngine()
            engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Error(errno, -1L) }
            engine.fileSystem.onClose = { fd ->
                closedFds += fd.value
                LinuxNative.SyscallResult.Success(0L)
            }
            val fdTable = FdDescriptorTable(engine)
            val inspector =
                DescendantProcessInspector(
                    native = engine,
                    fdTable = fdTable,
                    hostPid = 1000,
                    readString = { path ->
                        assertEquals("/proc/2009/fdinfo/4", path.toString())
                        "pos:\t0\nflags:\t02004002\nmnt_id:\t12\n"
                    },
                    readSymbolicLink = { path ->
                        assertEquals("/proc/2009/fd/4", path.toString())
                        Path.of("socket:[12345]")
                    },
                )
            val result =
                inspector.inspectRemoteFd(
                    tgid = 2009,
                    tid = 2009,
                    targetFd = 4,
                    config = FdClassifierConfig(dbPorts = setOf(5432)),
                    connectTarget = NetworkEndpoint("10.0.0.1", 443),
                )
            assertNotNull(result)
            assertEquals(4, result!!.fd)
            assertEquals(FdKind.EXTERNAL_NETWORK_SOCKET, result.kind)
            assertTrue(result.nonBlocking, "Expected O_NONBLOCK extracted from octal 02004002 for errno=$errno")
            assertEquals(-1, result.domain)
            assertEquals(-1, result.sockType)
            assertEquals(12345L, result.inode)
            assertEquals(0, fdTable.cacheSizeForTest())
            assertTrue(closedFds.isEmpty())
        }

        // Also test pidfdGetFd returning EPERM closes pidfd before falling back.
        val closedFds = mutableListOf<Int>()
        val engine = MockNativeEngine()
        engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Success(60L) }
        engine.process.onPidfdGetFd = { _, _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L) }
        engine.fileSystem.onClose = { fd ->
            closedFds += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        val fdTable = FdDescriptorTable(engine)
        val inspector =
            DescendantProcessInspector(
                native = engine,
                fdTable = fdTable,
                hostPid = 1000,
                readString = { "pos:\t0\nflags:\t0100000\n" },
                readSymbolicLink = { Path.of("/etc/hosts") },
            )
        val fallback = inspector.inspectRemoteFd(2009, 2009, 5, FdClassifierConfig(), null)
        assertNotNull(fallback)
        assertEquals(FdKind.REGULAR_FILE_ETC_RESOLVER, fallback!!.kind)
        assertFalse(fallback.nonBlocking)
        assertEquals(-1, fallback.domain)
        assertEquals(-1, fallback.sockType)
        assertEquals(listOf(60), closedFds)
        assertEquals(0, fdTable.cacheSizeForTest())
    }

    @Test
    fun `isExemptSystemRuntimeRead allows only read-only non-traversing system runtime paths`() {
        val engine = MockNativeEngine()
        val inspector = DescendantProcessInspector(engine, FdDescriptorTable(engine), hostPid = 1000)

        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "/etc/ld.so.cache", isWriteLike = false))
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "/lib/x86_64-linux-gnu/libc.so.6", isWriteLike = false))
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.MMAP, "/lib64/ld-linux-x86-64.so.2", isWriteLike = false))
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.READ, "/usr/lib/locale/locale-archive", isWriteLike = false))
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.STATX, "/usr/lib64/ld-linux-x86-64.so.2", isWriteLike = false))
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "/usr/share/locale/en_US/LC_MESSAGES/a.mo", isWriteLike = false))
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "/usr/share/zoneinfo/UTC", isWriteLike = false))

        assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "/etc/ld.so.cache", isWriteLike = true))
        assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.WRITE, "/usr/lib/x86_64-linux-gnu/libc.so.6", isWriteLike = false))
        assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "/usr/lib/../../home/user/.ssh/id_rsa", isWriteLike = false))
        assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "usr/lib/libc.so.6", isWriteLike = false))
        assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, "/home/user/.ssh/id_rsa", isWriteLike = false))
        assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, null, isWriteLike = false))
    }

    @Test
    fun `DescendantPolicy models descendant options cleanly and ViolationDiagnostics provides ORPHANED_SUBPROCESS hint`() {
        val defaults = IoBoundarySpec.builder().build()
        assertEquals(dev.mazewall.kernelhound.api.DescendantPolicy.Ignore, defaults.descendantPolicy)

        val explicitEnabled =
            IoBoundarySpec
                .builder()
                .descendantPolicy(
                    dev.mazewall.kernelhound.api.DescendantPolicy.InspectDescendants(
                        forbidOrphanedSubprocesses = true,
                        ignoreSystemRuntimeReads = false,
                    ),
                ).build()
        val inspect = explicitEnabled.descendantPolicy as dev.mazewall.kernelhound.api.DescendantPolicy.InspectDescendants
        assertFalse(inspect.ignoreSystemRuntimeReads)
        assertTrue(inspect.forbidOrphanedSubprocesses)

        val hint = ViolationDiagnostics.remediationHint(ViolationRule.ORPHANED_SUBPROCESS)
        assertTrue(hint.isNotBlank())
        assertTrue(hint.all { it.code in 0x20..0x7E }, "Expected pure ASCII hint: $hint")
    }

    @Test
    fun `evaluator attributes descendant violations with synthetic frame and reports live orphans at finalizeScope`() {
        ActiveTaskRegistry.clearForTest()
        val native = LinuxNative.snapshot()
        val selfTid = native.process.gettid()
        val delegate = TraceeMemoryReader.captured(native)
        val selfRedirectingReader =
            object : TraceeMemoryReader {
                context(arena: dev.mazewall.ffi.memory.NativeArena)
                override fun readString(
                    tid: Tid,
                    remoteAddr: Long,
                    maxLen: Int,
                ): String? = delegate.readString(selfTid, remoteAddr, maxLen)

                context(arena: dev.mazewall.ffi.memory.NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = delegate.readBytes(selfTid, remoteAddr, len)

                context(arena: dev.mazewall.ffi.memory.NativeArena)
                override fun resolveLink(
                    tid: Tid,
                    link: String,
                ): String? = delegate.resolveLink(selfTid, link)
            }
        val reader = PayloadMemoryReader(selfRedirectingReader)
        val arch = Arch.current()
        val fdTable = FdDescriptorTable(native)
        val config = FdClassifierConfig()
        val files =
            mapOf(
                "/proc/99901/status" to statusText(tgid = 99901, ppid = 1000),
                "/proc/99901/stat" to buildStatLine(99901, "cat", 'S', 1000, 7777L),
            )
        val inspector =
            DescendantProcessInspector(
                native = native,
                fdTable = fdTable,
                hostPid = 1000,
                readString = { path -> files[path.toString()] ?: throw IOException("missing $path") },
                readSymbolicLink = { Path.of("/bin/cat") },
            )
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("descendant-unit")
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(),
                ).descendantPolicy(
                    dev.mazewall.kernelhound.api.DescendantPolicy
                    .InspectDescendants(forbidOrphanedSubprocesses = true),
                ).build()
        val evaluator = IoBoundaryEvaluator(spec = spec, descendantInspector = inspector)
        val startNanos = AtomicLong(System.nanoTime())
        try {
            ActiveTaskRegistry.openScope().use { scope ->
                dev.mazewall.ffi.memory.NativeArena.ofConfined().use { arena ->
                    val ldCache = arena.allocateFrom("/etc/ld.so.cache")
                    val secret = arena.allocateFrom("/home/user/.ssh/id_rsa")
                    val okCtx =
                        InspectedNotifContext(
                            notifId = 1L,
                            tid = 99901,
                            syscall = Syscall.OPENAT,
                            syscallNumber = Syscall.OPENAT.numberFor(arch),
                            args = longArrayOf(-100L, ldCache.address(), 0L),
                            native = native,
                            fdTable = fdTable,
                            payloadReader = reader,
                        )
                    IoBoundaryEvaluator.inspectAndEvaluate(okCtx, scope.scopeId, config, evaluator, spec, startNanos, afterClose = false)
                    evaluator.onCommit(1L, valid = true)
                    assertTrue(evaluator.violations().isEmpty(), "Expected /etc/ld.so.cache read to be exempt: ${evaluator.violations()}")

                    val badCtx =
                        InspectedNotifContext(
                            notifId = 2L,
                            tid = 99901,
                            syscall = Syscall.OPENAT,
                            syscallNumber = Syscall.OPENAT.numberFor(arch),
                            args = longArrayOf(-100L, secret.address(), 0L),
                            native = native,
                            fdTable = fdTable,
                            payloadReader = reader,
                        )
                    IoBoundaryEvaluator.inspectAndEvaluate(badCtx, scope.scopeId, config, evaluator, spec, startNanos, afterClose = false)
                    evaluator.onCommit(2L, valid = true)
                }
            }
            val diskViolations = evaluator.violations().filter { it.rule == ViolationRule.FORBID_DISK_IO }
            assertEquals(1, diskViolations.size, "Expected 1 FORBID_DISK_IO violation: ${evaluator.violations()}")
            val topFrame = diskViolations.single().stackTrace.first()
            assertEquals("<descendant>", topFrame.className)
            assertEquals("pid=99901 comm=cat", topFrame.methodName)

            evaluator.finalizeScope(tcpBytesDelta = 0L, beforeDescriptors = emptySet(), afterDescriptors = emptySet())
            val orphans = evaluator.violations().filter { it.rule == ViolationRule.ORPHANED_SUBPROCESS }
            assertEquals(1, orphans.size)
            assertEquals(
                "<descendant>",
                orphans
                    .single()
                    .stackTrace
                    .first()
                    .className,
            )
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `parseProcStat accepts line ending right after field 22 with trailing whitespace`() {
        val after =
            buildList {
                add("R") // field 3
                add("1000") // field 4
                repeat(17) { add("0") } // fields 5..21
                add("445566") // field 22 (starttime)
            }.joinToString(" ")
        val parsed = DescendantProcessInspector.parseProcStat("3141 (worker) $after  \n")
        assertNotNull(parsed)
        assertEquals("worker", parsed!!.comm)
        assertEquals('R', parsed.state)
        assertEquals(445566L, parsed.startTimeTicks)
    }

    @Test
    fun `unreadable remote fd fallback fails closed for network, disk io, and disk write rules`() {
        ActiveTaskRegistry.clearForTest()
        val engine = MockNativeEngine()
        engine.process.onPidfdOpen = { _, _ -> LinuxNative.SyscallResult.Error(NativeConstants.EPERM, -1L) }
        val fdTable = FdDescriptorTable(engine)
        val files =
            mapOf(
                "/proc/99902/status" to statusText(tgid = 99902, ppid = 1000),
                "/proc/99902/stat" to buildStatLine(99902, "mystery", 'S', 1000, 8888L),
                "/proc/99902/fdinfo/8" to "pos:\t0\nflags:\t02004002\n",
            )
        val inspector =
            DescendantProcessInspector(
                native = engine,
                fdTable = fdTable,
                hostPid = 1000,
                readString = { path -> files[path.toString()] ?: throw IOException("missing $path") },
                readSymbolicLink = { path -> throw IOException("unreadable link $path") },
            )
        val fdinfoOnly = inspector.inspectRemoteFd(99902, 99902, 8, FdClassifierConfig(), null)
        assertNotNull(fdinfoOnly)
        assertTrue(fdinfoOnly!!.unreadableRemoteFd)
        assertEquals(FdKind.OTHER, fdinfoOnly.kind)
        assertTrue(fdinfoOnly.nonBlocking)
        assertEquals(-1, fdinfoOnly.domain)
        assertEquals(-1, fdinfoOnly.sockType)

        val bothMissing = inspector.inspectRemoteFd(99902, 99902, 9, FdClassifierConfig(), null)
        assertNotNull(bothMissing)
        assertTrue(bothMissing!!.unreadableRemoteFd)
        assertEquals(FdKind.OTHER, bothMissing.kind)
        assertEquals(-1, bothMissing.domain)
        assertEquals(-1, bothMissing.sockType)

        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(engine))
        val arch = Arch.current()
        val startNanos = AtomicLong(System.nanoTime())
        try {
            ActiveTaskRegistry.openScope().use { scope ->
                val netSpec =
                    IoBoundarySpec
                        .builder()
                        .networkPolicy(
                            dev.mazewall.kernelhound.api.NetworkPolicy
                            .builder()
                            .forbidExternalTcp()
                            .build(),
                        ).descendantPolicy(
                            dev.mazewall.kernelhound.api.DescendantPolicy
                            .InspectDescendants(),
                        ).build()
                val netEval = IoBoundaryEvaluator(spec = netSpec, descendantInspector = inspector)
                val readFd9Ctx = InspectedNotifContext(1L, 99902, Syscall.READ, Syscall.READ.numberFor(arch), longArrayOf(9L, 0L, 16L), engine, fdTable, reader)
                IoBoundaryCompanionInspection.inspectAndEvaluate(readFd9Ctx, scope.scopeId, FdClassifierConfig(), netEval, netSpec, startNanos, afterClose = false)
                netEval.onCommit(1L, valid = true)
                assertEquals(listOf(ViolationRule.FORBID_EXTERNAL_NETWORK), netEval.violations().map { it.rule })

                val diskSpec =
                    IoBoundarySpec
                        .builder()
                        .diskPolicy(
                            dev.mazewall.kernelhound.api.DiskPolicy
                            .Forbidden(),
                        ).descendantPolicy(
                            dev.mazewall.kernelhound.api.DescendantPolicy
                            .InspectDescendants(),
                        ).build()
                val diskEval = IoBoundaryEvaluator(spec = diskSpec, descendantInspector = inspector)
                val readFd8Ctx = InspectedNotifContext(2L, 99902, Syscall.READ, Syscall.READ.numberFor(arch), longArrayOf(8L, 0L, 16L), engine, fdTable, reader)
                IoBoundaryCompanionInspection.inspectAndEvaluate(readFd8Ctx, scope.scopeId, FdClassifierConfig(), diskEval, diskSpec, startNanos, afterClose = false)
                diskEval.onCommit(2L, valid = true)
                assertEquals(listOf(ViolationRule.FORBID_DISK_IO), diskEval.violations().map { it.rule })

                val writeOnlySpec =
                    IoBoundarySpec
                        .builder()
                        .diskPolicy(
                            dev.mazewall.kernelhound.api.DiskPolicy
                            .ReadOnly(),
                        ).descendantPolicy(
                            dev.mazewall.kernelhound.api.DescendantPolicy
                            .InspectDescendants(),
                        ).build()
                val writeOnlyEval = IoBoundaryEvaluator(spec = writeOnlySpec, descendantInspector = inspector)
                IoBoundaryCompanionInspection.inspectAndEvaluate(readFd8Ctx, scope.scopeId, FdClassifierConfig(), writeOnlyEval, writeOnlySpec, startNanos, afterClose = false)
                writeOnlyEval.onCommit(2L, valid = true)
                assertTrue(writeOnlyEval.violations().isEmpty(), "Read-only op must not trigger FORBID_DISK_WRITE: ${writeOnlyEval.violations()}")

                val writeFd8Ctx = InspectedNotifContext(3L, 99902, Syscall.WRITE, Syscall.WRITE.numberFor(arch), longArrayOf(8L, 0L, 16L), engine, fdTable, reader)
                IoBoundaryCompanionInspection.inspectAndEvaluate(writeFd8Ctx, scope.scopeId, FdClassifierConfig(), writeOnlyEval, writeOnlySpec, startNanos, afterClose = false)
                writeOnlyEval.onCommit(3L, valid = true)
                assertEquals(listOf(ViolationRule.FORBID_DISK_WRITE), writeOnlyEval.violations().map { it.rule })
                assertEquals(0, fdTable.cacheSizeForTest())
                assertEquals(0, fdTable.rememberedTargetCountForTest())
            }
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `inspectAndEvaluate routes descendant sendfile through inspectRemoteFd without polluting host cache`() {
        ActiveTaskRegistry.clearForTest()
        val openedTargets = mutableListOf<Int>()
        val closedFds = mutableListOf<Int>()
        val nextDup = AtomicInteger(70)
        val fs =
            object : MockNativeFileSystem() {
                override fun readlink(
                    path: ManagedSegment,
                    buf: ManagedSegment,
                    bufsiz: Long,
                ): LinuxNative.SyscallResult<Long, LinuxNative.SyscallHandledState.Unhandled> = throw AssertionError("descendant sendfile must NOT readlink /proc/self/fd")
            }
        val engine = MockNativeEngine(fileSystem = fs)
        engine.process.onPidfdOpen = { pid, _ ->
            assertEquals(99903, pid)
            LinuxNative.SyscallResult.Success(nextDup.getAndIncrement().toLong())
        }
        engine.process.onPidfdGetFd = { _, targetFd, _ ->
            openedTargets += targetFd
            LinuxNative.SyscallResult.Success(nextDup.getAndIncrement().toLong())
        }
        fs.onClose = { fd ->
            closedFds += fd.value
            LinuxNative.SyscallResult.Success(0L)
        }
        fs.onFstat = { _, buf ->
            buf.writeLong(Layouts.STAT_DEV_OFFSET, 1L)
            buf.writeLong(Layouts.STAT_INO_OFFSET, 505L)
            buf.writeInt(Layouts.STAT_MODE_OFFSET, NativeConstants.S_IFREG or 0x1A4)
            LinuxNative.SyscallResult.Success(0L)
        }
        val fdTable = FdDescriptorTable(engine)
        val files =
            mapOf(
                "/proc/99903/status" to statusText(tgid = 99903, ppid = 1000),
                "/proc/99903/stat" to buildStatLine(99903, "copycat", 'S', 1000, 9999L),
            )
        val links =
            mapOf(
                "/proc/99903/fd/4" to "/tmp/in.dat",
                "/proc/99903/fd/5" to "/tmp/out.dat",
            )
        val inspector =
            DescendantProcessInspector(
                native = engine,
                fdTable = fdTable,
                hostPid = 1000,
                readString = { path -> files[path.toString()] ?: throw IOException("missing $path") },
                readSymbolicLink = { path -> Path.of(links[path.toString()] ?: throw IOException("missing $path")) },
            )
        val spec =
            IoBoundarySpec
                .builder()
                .scopeName("descendant-sendfile")
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .ReadOnly(),
                ).descendantPolicy(
                    dev.mazewall.kernelhound.api.DescendantPolicy
                    .InspectDescendants(),
                ).build()
        val evaluator = IoBoundaryEvaluator(spec = spec, descendantInspector = inspector)
        val reader = PayloadMemoryReader(TraceeMemoryReader.captured(engine))
        val arch = Arch.current()
        val startNanos = AtomicLong(System.nanoTime())
        try {
            ActiveTaskRegistry.openScope().use { scope ->
                val ctx =
                    InspectedNotifContext(
                        notifId = 10L,
                        tid = 99903,
                        syscall = Syscall.SENDFILE,
                        syscallNumber = Syscall.SENDFILE.numberFor(arch),
                        args = longArrayOf(5L, 4L, 0L, 128L),
                        native = engine,
                        fdTable = fdTable,
                        payloadReader = reader,
                    )
                IoBoundaryCompanionInspection.inspectAndEvaluate(ctx, scope.scopeId, FdClassifierConfig(), evaluator, spec, startNanos, afterClose = false)
                evaluator.onCommit(10L, valid = true)
            }
            assertEquals(listOf(4, 5), openedTargets)
            assertEquals(4, closedFds.size, "Expected pidfd + dupFd closed for both sendfile operands: $closedFds")
            assertEquals(0, fdTable.cacheSizeForTest())
            assertEquals(0, fdTable.rememberedTargetCountForTest())
            val writes = evaluator.violations().filter { it.rule == ViolationRule.FORBID_DISK_WRITE }
            assertEquals(1, writes.size, "Expected FORBID_DISK_WRITE on /tmp/out.dat: ${evaluator.violations()}")
            assertEquals(
                "<descendant>",
                writes
                    .single()
                    .stackTrace
                    .first()
                    .className,
            )
        } finally {
            ActiveTaskRegistry.clearForTest()
        }
    }

    @Test
    fun `isExemptSystemRuntimeRead allows narrow startup proc reads and blocks sensitive proc paths`() {
        val inspector = DescendantProcessInspector(LinuxNative.snapshot(), FdDescriptorTable(LinuxNative.snapshot()), hostPid = 100)
        val allowedCommon = listOf("/proc/self/fd", "/proc/filesystems", "/proc/self/maps", "/etc/ld.so.preload", "/etc/localtime", "/etc/selinux/config", "/sys/fs/selinux")
        for (path in allowedCommon) {
            assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, path, isWriteLike = false), "Expected exempt read: $path")
            assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, path, isWriteLike = true), "Write must stay forbidden: $path")
        }
        val allowedOwn = listOf("/proc/893/fd", "/proc/893/maps", "/proc/893/mounts", "/proc/893/mountinfo", "/proc/893/stat")
        for (path in allowedOwn) {
            assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, path, isWriteLike = false, descendantTgid = 893), "Expected own proc read: $path")
            assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, path, isWriteLike = false, descendantTgid = 999), "Wrong tgid must stay forbidden: $path")
        }
        val forbidden = listOf("/proc/self/fd/5", "/proc/893/fd/5", "/proc/self/environ", "/proc/893/environ", "/proc/893/cmdline", "/proc/893/mem", "/proc/893/status")
        for (path in forbidden) {
            assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, path, isWriteLike = false, descendantTgid = 893), "Sensitive proc must stay forbidden: $path")
        }
        assertTrue(inspector.isExemptHostChildStatRead(Syscall.OPENAT, "/proc/893/stat", isWriteLike = false))
        assertFalse(inspector.isExemptHostChildStatRead(Syscall.OPENAT, "/proc/893/stat", isWriteLike = true))
        assertFalse(inspector.isExemptHostChildStatRead(Syscall.OPENAT, "/proc/893/environ", isWriteLike = false))
        assertFalse(inspector.isExemptHostChildStatRead(Syscall.OPENAT, "/proc/0/stat", isWriteLike = false))
    }

    @Test
    fun `exempts uutils coreutils locales and evaluates AT_EMPTY_PATH statx against resolved fdMeta`() {
        val inspector = DescendantProcessInspector(LinuxNative.snapshot(), FdDescriptorTable(LinuxNative.snapshot()), hostPid = 100)
        val localeFile = "/usr/share/coreutils/locales/uucore/en-US.ftl"
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, localeFile, isWriteLike = false, descendantTgid = 893))
        assertTrue(inspector.isExemptSystemRuntimeRead(Syscall.STATX, "/usr/share/coreutils/locales/cat", isWriteLike = false, descendantTgid = 893))
        assertFalse(inspector.isExemptSystemRuntimeRead(Syscall.OPENAT, localeFile, isWriteLike = true, descendantTgid = 893))
        val rec = DescendantProcessRecord(tgid = 893, parentPid = 100, startTimeTicks = 1L, executablePath = "/bin/cat", comm = "cat", spawnerStack = emptyList())
        val allowedList = listOf("/tmp/allowed")
        val spec =
            IoBoundarySpec
                .builder()
                .diskPolicy(
                    dev.mazewall.kernelhound.api.DiskPolicy
                    .Forbidden(allowedReadOnlyPathPrefixes = setOf("/tmp/allowed")),
                ).descendantPolicy(
                    dev.mazewall.kernelhound.api.DescendantPolicy
                    .InspectDescendants(),
                ).build()
        val corr = TaskCorrelation(1L, 1L, "t", false, true, emptyList(), "t")
        val obsOf: (ObservedFdMetadata?, Boolean) -> IoSyscallObservation = { meta, unreadable ->
            val fx = IoEffectMeta(hasAtEmptyPathFlag = true, hasUnreadableRemoteFd = unreadable)
            val ev = IoEventMeta(tid = 893, effectMeta = fx, descendantProcess = rec)
            IoSyscallObservation(Syscall.STATX, 332, meta, "", corr, 0.0, false, eventMeta = ev)
        }
        val localeMeta = ObservedFdMetadata(3, FdKind.REGULAR_FILE_APP, false, localeFile, null, 0L, 1L, 1L)
        val secretMeta = ObservedFdMetadata(3, FdKind.REGULAR_FILE_TEMP, false, "/tmp/secret.txt", null, 0L, 1L, 2L)
        val allowedMeta = ObservedFdMetadata(3, FdKind.REGULAR_FILE_TEMP, false, "/tmp/allowed/ok.txt", null, 0L, 1L, 3L)
        val pipeMeta = ObservedFdMetadata(1, FdKind.EVENT_LOOP_SELECTOR, false, "pipe:[1]", null, 0L, 1L, 4L)
        val hitOf: (ObservedFdMetadata?, Boolean) -> String? = { meta, unreadable ->
            IoBoundaryDiskFilter.findDiskIoViolation(obsOf(meta, unreadable), emptyList(), false, spec, allowedList, emptyList())?.first
        }
        assertTrue(IoBoundaryCompanionInspection.isExemptDescendantRuntimeRead(spec, inspector, obsOf(localeMeta, false), emptyList(), writeLike = false))
        assertFalse(IoBoundaryCompanionInspection.isExemptDescendantRuntimeRead(spec, inspector, obsOf(secretMeta, false), emptyList(), writeLike = false))
        assertFalse(IoBoundaryCompanionInspection.isExemptDescendantRuntimeRead(spec, inspector, obsOf(null, false), emptyList(), writeLike = false))
        assertFalse(IoBoundaryCompanionInspection.isExemptDescendantRuntimeRead(spec, inspector, obsOf(localeMeta, true), emptyList(), writeLike = false))
        assertNull(hitOf(allowedMeta, false))
        assertNull(hitOf(pipeMeta, false))
        assertEquals("Disk I/O on /tmp/secret.txt", hitOf(secretMeta, false))
        assertEquals("Disk I/O on <unreadable-path>", hitOf(null, false))
        assertEquals("Disk I/O on $localeFile", hitOf(localeMeta, true))
    }

    private fun statusText(
        tgid: Int,
        ppid: Int,
    ): String =
        """
        Name:   proc
        Tgid:   $tgid
        Pid:    $tgid
        PPid:   $ppid
        """.trimIndent()

    private fun buildStatLine(
        pid: Int,
        comm: String,
        state: Char,
        ppid: Int,
        startTimeTicks: Long,
    ): String {
        val after =
            buildList {
                add(state.toString()) // index 0 (field 3)
                add(ppid.toString()) // index 1 (field 4)
                repeat(17) { add("0") } // indices 2..18 (fields 5..21)
                add(startTimeTicks.toString()) // index 19 (field 22: starttime)
                add("0") // vsize
            }.joinToString(" ")
        return "$pid ($comm) $after"
    }
}
