package dev.mazewall.profiler.internal.engine
import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.platform.NetworkEndpoint
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.lifecycle.Tid
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.*
import dev.mazewall.profiler.api.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.MethodSource
import org.junit.jupiter.params.provider.ValueSource
import java.util.stream.Stream
import kotlin.test.assertIs

class SyscallPathResolverTest {
    @Test
    fun `native CONNECT resolution becomes a typed destination observation`() {
        val address = byteArrayOf(2, 0, 0x1f, 0x90.toByte(), 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readBytes(
                tid: Tid,
                remoteAddr: Long,
                len: Int,
            ): ByteArray {
                assertEquals(Tid(123), tid)
                assertEquals(4096L, remoteAddr)
                assertEquals(16, len)
                return address.copyOf()
            }
        }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val event = makeResolver(reader).resolve(makeRawEvent("CONNECT", listOf(3, 4096, 16)))
                val observation = assertIs<ProfileObservation.Connect>(ProfileObservation.fromSyscallEvent(event))
                assertEquals(NetworkEndpoint("127.0.0.1", 8080), observation.endpoint)
            }
        }
    }

    private val AT_FDCWD_VAL = -100L

    private class RecordingMockReader : ProfilerMemoryReader {
        val readAddresses = mutableListOf<Long>()
        val addressToString = mutableMapOf<Long, String>()
        val linkToPath = mutableMapOf<String, String>()

        context(arena: NativeArena)
        override fun readStringFromProcess(
            tid: Tid,
            remoteAddr: Long,
            maxLen: Int,
        ): String? {
            readAddresses.add(remoteAddr)
            return addressToString[remoteAddr]
        }

        context(arena: NativeArena)
        override fun resolveLink(
            tid: Tid,
            link: String,
        ): String? {
            return linkToPath[link]
        }
    }

    private fun makeResolver(reader: ProfilerMemoryReader) = SyscallPathResolver(reader, SessionEventLedger())

    private fun makeRawEvent(
        name: String,
        args: List<Long>,
    ) = SyscallEvent<SyscallEventState.Raw>(
        tid = Tid(123),
        syscallName = name,
        args = args,
    )

    @Test
    fun `descriptor inspection retains the existing resolved fd path`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                reader.linkToPath["fd/5"] = "/tmp/open-file"
                val resolver = makeResolver(reader)
                for (name in listOf("FSTAT", "FCHMOD", "FCHOWN")) {
                    assertEquals(listOf("/tmp/open-file"), resolver.resolve(makeRawEvent(name, listOf(5L))).paths)
                }
            }
        }
    }

    @Test
    fun `directory lookup cancellation remains cancellation`() {
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? = "relative"

            context(arena: NativeArena)
            override fun resolveLink(
                tid: Tid,
                link: String,
            ): String? = throw java.util.concurrent.CancellationException("cancel directory lookup")
        }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                kotlin.test.assertFailsWith<java.util.concurrent.CancellationException> {
                    makeResolver(reader).resolve(makeRawEvent("OPEN", listOf(100L)))
                }
            }
        }
    }

    @Test
    fun `resolved and opaque outcomes are explicit`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                reader.addressToString[100L] = "/tmp/file"
                val resolver = makeResolver(reader)
                assertEquals(listOf("/tmp/file"), assertIs<PathResolution.Resolved>(resolver.resolve(makeRawEvent("OPEN", listOf(100L))).pathResolution).paths)
                for (name in listOf("UNKNOWN_SYSCALL", "IOCTL", "CONNECT")) {
                    assertEquals(PathResolution.NotApplicable, resolver.resolve(makeRawEvent(name, emptyList())).pathResolution)
                }
            }
        }
    }

    @Test
    fun `missing path operands identify null unreadable and absent registers`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val resolver = makeResolver(RecordingMockReader())
                for (args in listOf(emptyList(), listOf(0L), listOf(999L))) {
                    val result = assertIs<PathResolution.Failed>(resolver.resolve(makeRawEvent("OPEN", args)).pathResolution)
                    assertEquals(listOf(0), result.failures.map { it.operandIndex })
                    assertEquals(PathResolutionFailure.Reason.Missing, result.failures.single().reason)
                }
            }
        }
    }

    @Test
    fun `Yama denial keeps its cause and does not prevent reading the next operand`() {
        val denied = ContainmentViolationException("Yama EPERM reading tracee memory")
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readStringFromProcess(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): String? {
                if (remoteAddr == 100L) throw denied
                return "/tmp/new"
            }
        }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val result = assertIs<PathResolution.Partial>(makeResolver(reader).resolve(makeRawEvent("LINK", listOf(100L, 200L))).pathResolution)
                assertEquals(listOf("/tmp/new"), result.paths)
                val failure = result.failures.single()
                assertEquals(0, failure.operandIndex)
                assertEquals(PathResolutionFailure.Reason.VmReadDenied, failure.reason)
                assertEquals(denied.javaClass.name, failure.cause?.type)
                assertEquals(denied.message, failure.cause?.message)
                assertTrue(failure.detail.contains("123"))
            }
        }
    }

    @Test
    fun `relative path failures retain dirfd and cwd evidence`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                reader.addressToString[100L] = "relative.txt"
                for (dirfd in listOf(-100L, 9L, -2L)) {
                    val result = assertIs<PathResolution.Failed>(makeResolver(reader).resolve(makeRawEvent("OPENAT", listOf(dirfd, 100L))).pathResolution)
                    val failure = result.failures.single()
                    assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, failure.reason)
                    assertTrue(failure.detail.contains("dirfd=$dirfd"))
                    assertTrue(failure.detail.contains("relative.txt"))
                }
            }
        }
    }

    @Test
    fun `two failed operands and partial successes keep operand ordering`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val resolver = makeResolver(reader)
                val event = makeRawEvent("RENAME", listOf(100L, 200L))
                val failed = assertIs<PathResolution.Failed>(resolver.resolve(event).pathResolution)
                assertEquals(listOf(0, 1), failed.failures.map { it.operandIndex })
                reader.addressToString[100L] = "/tmp/old"
                val partial = assertIs<PathResolution.Partial>(resolver.resolve(event).pathResolution)
                assertEquals(listOf("/tmp/old"), partial.paths)
                assertEquals(listOf(1), partial.failures.map { it.operandIndex })
                reader.addressToString[200L] = "/tmp/new"
                assertEquals(listOf("/tmp/old", "/tmp/new"), assertIs<PathResolution.Resolved>(resolver.resolve(event).pathResolution).paths)
            }
        }
    }

    @Test
    fun `reader truncation is typed before normalization and is not a resolved prefix`() {
        val reader = object : ProfilerMemoryReader {
            context(arena: NativeArena)
            override fun readPathString(
                tid: Tid,
                remoteAddr: Long,
                maxLen: Int,
            ): PathStringRead = PathStringRead.Truncated("/short/../prefix", 17)
        }
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val result = assertIs<PathResolution.Failed>(makeResolver(reader).resolve(makeRawEvent("OPEN", listOf(100L))).pathResolution)
                assertTrue(result.paths.isEmpty())
                assertEquals(PathResolutionFailure.Reason.Truncated, result.failures.single().reason)
            }
        }
    }

    @Test
    fun `unresolved first dirfd preserves the second rename operand`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                reader.addressToString[100L] = "old.txt"
                reader.addressToString[200L] = "/tmp/new.txt"
                val event = makeRawEvent("RENAMEAT", listOf(9L, 100L, -100L, 200L))

                assertEquals(listOf("/tmp/new.txt"), makeResolver(reader).resolve(event).paths)
            }
        }
    }

    @Test
    fun `STATX and NEWFSTATAT with AT_EMPTY_PATH and null path resolve as descriptor syscalls`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val resolver = makeResolver(RecordingMockReader())
                val atEmptyPath = NativeConstants.AT_EMPTY_PATH.toLong()

                val statxEvent = makeRawEvent("STATX", listOf(-1L, 0L, atEmptyPath))
                val statxRes = assertIs<PathResolution.Failed>(resolver.resolve(statxEvent).pathResolution)
                assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, statxRes.failures.single().reason)

                val fstatatEvent = makeRawEvent("NEWFSTATAT", listOf(-1L, 0L, 0L, atEmptyPath))
                val fstatatRes = assertIs<PathResolution.Failed>(resolver.resolve(fstatatEvent).pathResolution)
                assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, fstatatRes.failures.single().reason)
            }
        }
    }

    @Test
    fun `missing required register preserves the first link operand`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                reader.addressToString[100L] = "/tmp/old.txt"

                assertEquals(listOf("/tmp/old.txt"), makeResolver(reader).resolve(makeRawEvent("LINK", listOf(100L))).paths)
            }
        }
    }

    @Test
    fun `test resolve SYMLINK and SYMLINKAT resolve linkpath only and support MKNOD and FCHMODAT2`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val targetPtr = 0x1000L
                val linkPtr = 0x2000L
                val newDirFd = 5L

                reader.addressToString[targetPtr] = "../dangling-target.txt"
                reader.addressToString[linkPtr] = "link.txt"
                reader.linkToPath["cwd"] = "/home/user"
                reader.linkToPath["fd/5"] = "/opt/app"

                val symlinkAt = makeRawEvent("SYMLINKAT", listOf(targetPtr, newDirFd, linkPtr))
                assertEquals(listOf("/opt/app/link.txt"), makeResolver(reader).resolve(symlinkAt).paths)

                val symlink = makeRawEvent("SYMLINK", listOf(targetPtr, linkPtr))
                assertEquals(listOf("/home/user/link.txt"), makeResolver(reader).resolve(symlink).paths)

                val mknod = makeRawEvent("MKNOD", listOf(linkPtr, 0L, 0L))
                assertEquals(listOf("/home/user/link.txt"), makeResolver(reader).resolve(mknod).paths)

                val mknodat = makeRawEvent("MKNODAT", listOf(newDirFd, linkPtr, 0L, 0L))
                assertEquals(listOf("/opt/app/link.txt"), makeResolver(reader).resolve(mknodat).paths)

                val fchmodat2 = makeRawEvent("FCHMODAT2", listOf(newDirFd, linkPtr, 0L, 0L))
                assertEquals(listOf("/opt/app/link.txt"), makeResolver(reader).resolve(fchmodat2).paths)
            }
        }
    }

    @Test
    fun `FTRUNCATE UTIMENSAT null EXECVEAT AT_EMPTY_PATH and LinkTarget states resolve cleanly`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                var nextTarget: TraceeMemoryReader.LinkTarget =
                    TraceeMemoryReader.LinkTarget.PathTarget("/opt/bin/tool", deleted = false)
                val emptyPtr = 0x3000L
                val reader =
                    object : ProfilerMemoryReader {
                        context(arena: NativeArena)
                        override fun readStringFromProcess(
                            tid: Tid,
                            remoteAddr: Long,
                            maxLen: Int,
                        ): String? = if (remoteAddr == emptyPtr) "" else "rel.txt"

                        context(arena: NativeArena)
                        override fun resolveLinkResult(
                            tid: Tid,
                            link: String,
                        ): TraceeMemoryReader.LinkTarget = nextTarget
                    }
                val resolver = makeResolver(reader)

                assertEquals(listOf("/opt/bin/tool"), resolver.resolve(makeRawEvent("FTRUNCATE", listOf(5L, 0L))).paths)
                assertEquals(listOf("/opt/bin/tool"), resolver.resolve(makeRawEvent("UTIMENSAT", listOf(5L, 0L, 0L, 0L))).paths)
                val atEmpty = NativeConstants.AT_EMPTY_PATH.toLong()
                assertEquals(
                    listOf("/opt/bin/tool"),
                    resolver.resolve(makeRawEvent("EXECVEAT", listOf(5L, 0L, 0L, 0L, atEmpty))).paths,
                )
                assertEquals(
                    listOf("/opt/bin/tool"),
                    resolver.resolve(makeRawEvent("EXECVEAT", listOf(5L, emptyPtr, 0L, 0L, atEmpty))).paths,
                )

                nextTarget = TraceeMemoryReader.LinkTarget.Truncated
                val truncated = assertIs<PathResolution.Failed>(resolver.resolve(makeRawEvent("OPEN", listOf(99L))).pathResolution)
                assertEquals(PathResolutionFailure.Reason.Truncated, truncated.failures.single().reason)

                nextTarget = TraceeMemoryReader.LinkTarget.PseudoTarget("pipe:[12]")
                assertEquals(PathResolution.NotApplicable, resolver.resolve(makeRawEvent("FTRUNCATE", listOf(5L, 0L))).pathResolution)
                val relPseudo = assertIs<PathResolution.Failed>(resolver.resolve(makeRawEvent("OPENAT", listOf(5L, 99L))).pathResolution)
                assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, relPseudo.failures.single().reason)

                nextTarget = TraceeMemoryReader.LinkTarget.Unreadable
                val unreadable = assertIs<PathResolution.Failed>(resolver.resolve(makeRawEvent("FTRUNCATE", listOf(5L, 0L))).pathResolution)
                assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, unreadable.failures.single().reason)

                nextTarget = TraceeMemoryReader.LinkTarget.PathTarget("/tmp/unlinked-dir", deleted = true)
                val deletedRel = assertIs<PathResolution.Failed>(resolver.resolve(makeRawEvent("OPENAT", listOf(5L, 99L))).pathResolution)
                assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, deletedRel.failures.single().reason)
                val deletedCwd = assertIs<PathResolution.Failed>(resolver.resolve(makeRawEvent("OPENAT", listOf(NativeConstants.AT_FDCWD.toLong(), 99L))).pathResolution)
                assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, deletedCwd.failures.single().reason)
                val deletedFd = assertIs<PathResolution.Failed>(resolver.resolve(makeRawEvent("FTRUNCATE", listOf(5L, 0L))).pathResolution)
                assertEquals(PathResolutionFailure.Reason.DirFdUnresolved, deletedFd.failures.single().reason)
            }
        }
    }

    @ParameterizedTest(name = "socket syscall {0} returns empty paths")
    @ValueSource(strings = ["SENDMSG", "RECVMSG", "CONNECT", "BIND", "SENDTO", "RECVFROM"])
    fun `test resolve returns empty list for socket syscalls`(syscall: String) {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val event = makeRawEvent(syscall, listOf(0x1000L, 0x2000L, 0x3000L))
                val resolved = makeResolver(reader).resolve(event)
                assertTrue(reader.readAddresses.isEmpty(), "No memory read should occur for socket syscall $syscall")
                assertTrue(resolved.paths.isEmpty(), "No paths should be resolved for socket syscall $syscall")
            }
        }
    }

    /**
     * Regression test for argument layout in resolve() loop.
     * Some syscalls like RENAMEAT2 have dirfd/path pairs in (arg0, arg1) and (arg2, arg3).
     */
    @Test
    fun `test resolve RENAMEAT2 correctly resolves both path pairs`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val oldDirFd = 5L
                val oldPathPtr = 0x1000L
                val newDirFd = 6L
                val newPathPtr = 0x2000L

                reader.addressToString[oldPathPtr] = "old.txt"
                reader.addressToString[newPathPtr] = "new.txt"
                reader.linkToPath["fd/5"] = "/dir1"
                reader.linkToPath["fd/6"] = "/dir2"

                // RENAMEAT2(olddirfd, oldpath, newdirfd, newpath, flags)
                val event = makeRawEvent("RENAMEAT2", listOf(oldDirFd, oldPathPtr, newDirFd, newPathPtr, 0L))
                val resolved = makeResolver(reader).resolve(event)

                assertEquals(listOf("/dir1/old.txt", "/dir2/new.txt"), resolved.paths)
            }
        }
    }

    @Test
    fun `test resolve returns empty list for unknown syscalls`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val event = makeRawEvent("UNKNOWN_SYSCALL", listOf(0x1000L, 0x2000L))
                val resolved = makeResolver(reader).resolve(event)
                assertTrue(reader.readAddresses.isEmpty())
                assertTrue(resolved.paths.isEmpty())
            }
        }
    }

    /**
     * Null address (0L) in args[0] must not cause a memory read — the resolver skips it.
     */
    @Test
    fun `null address in OPEN is skipped and produces empty paths`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val event = makeRawEvent("OPEN", listOf(0L))
                val resolved = makeResolver(reader).resolve(event)
                assertTrue(reader.readAddresses.isEmpty(), "Zero address must not be passed to readStringFromProcess")
                assertTrue(resolved.paths.isEmpty())
            }
        }
    }

    private val stubMemoryReader = object : ProfilerMemoryReader {
        context(arena: NativeArena)
        override fun readStringFromProcess(
            tid: Tid,
            remoteAddr: Long,
            maxLen: Int,
        ): String? {
            if (remoteAddr == 100L) return "/etc/passwd"
            if (remoteAddr == 101L) return "relative/path"
            if (remoteAddr == 102L) return "/var/log"
            return null
        }

        context(arena: NativeArena)
        override fun resolveLink(
            tid: Tid,
            link: String,
        ): String? {
            if (link == "cwd") return "/home/user"
            if (link == "fd/5") return "/opt/app"
            return null
        }
    }

    @Test
    fun `yama denied path reads abort resolution instead of publishing a pathless event`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = object : ProfilerMemoryReader {
                    context(arena: NativeArena)
                    override fun readStringFromProcess(
                        tid: Tid,
                        remoteAddr: Long,
                        maxLen: Int,
                    ): String? {
                        throw ContainmentViolationException("Permission denied reading memory from TID ${tid.value}")
                    }

                    context(arena: NativeArena)
                    override fun resolveLink(
                        tid: Tid,
                        link: String,
                    ): String? = null
                }
                val ledger = SessionEventLedger()
                val resolver = SyscallPathResolver(reader, ledger)
                val event = SyscallEvent<SyscallEventState.Raw>(Tid(1), "OPEN", listOf(100L))
                val resolved = resolver.resolve(event)
                assertTrue(resolved.paths.isEmpty())
                assertTrue(
                    ledger.dump().any { event ->
                        event is SessionEvent.VmReadvResolved && !event.success
                    },
                    "Yama-denied path reads must be recorded as failed inspections: ${ledger.dump()}",
                )
            }
        }
    }

    data class StubPathCase(
        val name: String,
        val syscall: String,
        val args: List<Long>,
        val expectedPaths: List<String>,
    ) {
        override fun toString(): String = name
    }

    companion object {
        @JvmStatic
        fun stubPathCases(): Stream<StubPathCase> =
            Stream.of(
            StubPathCase("single string arg (OPEN)", "OPEN", listOf(100L), listOf("/etc/passwd")),
            StubPathCase("dirfd with absolute path (OPENAT)", "OPENAT", listOf(5L, 100L), listOf("/etc/passwd")),
            StubPathCase("dirfd with relative path and AT_FDCWD (OPENAT)", "OPENAT", listOf(-100L, 101L), listOf("/home/user/relative/path")),
            StubPathCase("dirfd with relative path and valid dirfd (OPENAT)", "OPENAT", listOf(5L, 101L), listOf("/opt/app/relative/path")),
            StubPathCase("rename two paths (RENAME)", "RENAME", listOf(100L, 102L), listOf("/etc/passwd", "/var/log")),
            StubPathCase("renameat two dirfd pairs (RENAMEAT)", "RENAMEAT", listOf(5L, 101L, -100L, 101L), listOf("/opt/app/relative/path", "/home/user/relative/path")),
        )
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("stubPathCases")
    fun `test resolve syscall path extraction`(testCase: StubPathCase) {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val resolver = SyscallPathResolver(stubMemoryReader, SessionEventLedger())
                val event = SyscallEvent<SyscallEventState.Raw>(Tid(1), testCase.syscall, testCase.args)
                val resolved = resolver.resolve(event)
                assertEquals(testCase.expectedPaths, resolved.paths)
            }
        }
    }

    @Test
    fun `test resolve absolute path with dots`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val pathPtr = 0x7fff_1000L
                reader.addressToString[pathPtr] = "/home/user/../../etc/passwd"
                val event = makeRawEvent("OPEN", listOf(pathPtr))
                val resolved = makeResolver(reader).resolve(event)
                assertEquals(listOf("/etc/passwd"), resolved.paths)
            }
        }
    }

    @Test
    fun `test resolve relative path with dots`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val dirfd = AT_FDCWD_VAL
                val pathPtr = 0x7fff_1000L
                reader.addressToString[pathPtr] = "./relative/path"
                reader.linkToPath["cwd"] = "/opt/app/."
                val event = makeRawEvent("OPENAT", listOf(dirfd, pathPtr, 0L))
                val resolved = makeResolver(reader).resolve(event)
                assertEquals(listOf("/opt/app/relative/path"), resolved.paths)
            }
        }
    }

    @Test
    fun `test resolve IOCTL returns empty paths and does not read memory`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val reader = RecordingMockReader()
                val event = makeRawEvent("IOCTL", listOf(5L, 0x12345678L, 0x7fff_1000L))
                val resolved = makeResolver(reader).resolve(event)
                assertTrue(reader.readAddresses.isEmpty(), "No memory read should occur for IOCTL")
                assertTrue(resolved.paths.isEmpty(), "No paths should be resolved for IOCTL")
            }
        }
    }

    @ParameterizedTest(name = "normalize \"{0}\" -> \"{1}\"")
    @CsvSource(
        "'', ''",
        "'/', '/'",
        "'.', '.'",
        "'///', '/'",
        "'/a/b/c', '/a/b/c'",
        "'a/b/c', 'a/b/c'",
        "'///a//b///c///', '/a/b/c'",
        "'/a/./b', '/a/b'",
        "'./a/b', 'a/b'",
        "'a/b/.', 'a/b'",
        "'/a/b/../c', '/a/c'",
        "'/../a', '/a'",
        "'/a/../..', '/'",
        "'/a/b/../../..', '/'",
        "'a/b/../c', 'a/c'",
        "'../a', '../a'",
        "'a/../..', '..'",
        "'a/../../..', '../..'",
        "'a/../../../a', '../../a'",
    )
    fun `test PathNormalizerHelper normalizePath`(
        input: String,
        expected: String,
    ) {
        assertEquals(expected, PathNormalizerHelper.normalizePath(input))
    }

    @Test
    fun `test PathNormalizerHelper normalizePath large inputs fallback`() {
        val deepPath = (1..130).joinToString("/") { "a" }
        assertEquals(
            java.nio.file.Paths
            .get(deepPath)
            .normalize()
            .toString(),
                PathNormalizerHelper.normalizePath(deepPath),
        )

        val longPath = "a".repeat(4100)
        assertEquals(
            java.nio.file.Paths
            .get(longPath)
            .normalize()
            .toString(),
                PathNormalizerHelper.normalizePath(longPath),
        )
    }

    @ParameterizedTest(name = "\"{0}\" startsWith \"{1}\" == {2}")
    @CsvSource(
        "'/a/b', '/a/b', true",
        "'/a/b', '/', true",
        "'/a/b/c', '/a/b', true",
        "'/', '/', true",
        "'/a', '/', true",
        "'/a/b-other', '/a/b', false",
        "'/a/b', '/c', false",
        "'a/b', '/a', false",
    )
    fun `test PathNormalizerHelper pathStartsWith`(
        path: String,
        prefix: String,
        expected: Boolean,
    ) {
        assertEquals(expected, PathNormalizerHelper.pathStartsWith(path, prefix))
    }

    @Test
    fun `test resolvePaths overload direct call`() {
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                val resolver = SyscallPathResolver(stubMemoryReader, SessionEventLedger())
                val pathsList = resolver.resolvePaths(Tid(1), "OPEN", listOf(100L))
                assertEquals(listOf("/etc/passwd"), pathsList)

                val pathsArr = resolver.resolvePaths(Tid(1), "OPEN", longArrayOf(100L))
                assertEquals(listOf("/etc/passwd"), pathsArr)
            }
        }
    }
}
