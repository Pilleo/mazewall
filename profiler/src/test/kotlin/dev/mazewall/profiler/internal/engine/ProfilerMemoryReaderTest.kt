package dev.mazewall.profiler.internal.engine

import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.TraceeMemoryReader
import dev.mazewall.platform.engine.NativeSyscallException
import dev.mazewall.platform.lifecycle.Tid
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.concurrent.CancellationException
import java.util.stream.Stream

class ProfilerMemoryReaderTest {
    @Test
    fun `readPathString classifies text missing truncated denied and rethrows cancellation`() {
        val textReader = StubReader(onReadString = { "/tmp/ok" })
        val missingReader = StubReader(onReadString = { null })
        val truncatedReader = StubReader(
            onReadString = { throw TraceeMemoryReader.TruncatedStringException(12, "/tmp/pre", "truncated") },
        )
        val illegalReader = StubReader(onReadString = { throw IllegalStateException("blocked") })
        val syscallReader = StubReader(onReadString = { throw NativeSyscallException(13, -1L, "read denied") })
        val cancel = CancellationException("stopped")
        val cancelReader = StubReader(onReadString = { throw cancel })

        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertEquals(PathStringRead.Text("/tmp/ok"), textReader.readPathString(Tid(1), 0x10L))
                assertEquals(PathStringRead.Missing, missingReader.readPathString(Tid(1), 0x10L))
                assertEquals(PathStringRead.Truncated("/tmp/pre", 12), truncatedReader.readPathString(Tid(1), 0x10L))
                assertTrue(illegalReader.readPathString(Tid(1), 0x10L) is PathStringRead.Denied)
                assertTrue(syscallReader.readPathString(Tid(1), 0x10L) is PathStringRead.Denied)
                val caught = assertThrows<CancellationException> { cancelReader.readPathString(Tid(1), 0x10L) }
                assertSame(cancel, caught)
            }
        }
    }

    @ParameterizedTest
    @MethodSource("executableTargets")
    fun `normalizeExecutableTarget accepts only normalized PathTarget`(
        target: TraceeMemoryReader.LinkTarget,
        expected: String?,
    ) {
        assertEquals(expected, normalizeExecutableTarget(target))
    }

    @Test
    fun `EngineBackedMemoryReader delegates all operations to captured TraceeMemoryReader`() {
        val expectedBytes = byteArrayOf(1, 2, 3)
        val delegate = StubReader(
            onReadString = { "/etc/hosts" },
            onReadBytes = { expectedBytes },
            onResolveLink = { "/usr/bin/env" },
            onResolveLinkResult = { TraceeMemoryReader.LinkTarget.PathTarget("/usr/bin/../bin/java", deleted = false) },
        )
        val reader = EngineBackedMemoryReader(delegate)
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertEquals("/etc/hosts", reader.readString(Tid(7), 0x20L, 64))
                assertArrayEquals(expectedBytes, reader.readBytes(Tid(7), 0x20L, 3))
                assertEquals("/usr/bin/env", reader.resolveLink(Tid(7), "cwd"))
                assertEquals(
                    TraceeMemoryReader.LinkTarget.PathTarget("/usr/bin/../bin/java", deleted = false),
                    reader.resolveLinkResult(Tid(7), "exe"),
                )
                assertEquals("/usr/bin/java", reader.resolveExecutable(Tid(7)))
            }
        }
        val pseudoReader = EngineBackedMemoryReader(
            StubReader(onResolveLinkResult = { TraceeMemoryReader.LinkTarget.PseudoTarget("pipe:[1]") }),
        )
        NativeArena.ofConfined().use { arena ->
            with(arena) {
                assertNull(pseudoReader.resolveExecutable(Tid(7)))
            }
        }
    }

    private class StubReader(
        private val onReadString: () -> String? = { null },
        private val onReadBytes: () -> ByteArray? = { null },
        private val onResolveLink: () -> String? = { null },
        private val onResolveLinkResult: () -> TraceeMemoryReader.LinkTarget = { TraceeMemoryReader.LinkTarget.Unreadable },
    ) : ProfilerMemoryReader {
        context(arena: NativeArena)
        override fun readString(
            tid: Tid,
            remoteAddr: Long,
            maxLen: Int,
        ): String? = onReadString()

        context(arena: NativeArena)
        override fun readBytes(
            tid: Tid,
            remoteAddr: Long,
            len: Int,
        ): ByteArray? = onReadBytes()

        context(arena: NativeArena)
        override fun resolveLink(
            tid: Tid,
            link: String,
        ): String? = onResolveLink()

        context(arena: NativeArena)
        override fun resolveLinkResult(
            tid: Tid,
            link: String,
        ): TraceeMemoryReader.LinkTarget = onResolveLinkResult()
    }

    companion object {
        @JvmStatic
        fun executableTargets(): Stream<Arguments> =
            Stream.of(
                Arguments.of(TraceeMemoryReader.LinkTarget.PathTarget("/usr/bin/../bin/java", deleted = false), "/usr/bin/java"),
                Arguments.of(TraceeMemoryReader.LinkTarget.PseudoTarget("anon_inode:[eventfd]"), null),
                Arguments.of(TraceeMemoryReader.LinkTarget.Truncated, null),
                Arguments.of(TraceeMemoryReader.LinkTarget.Unreadable, null),
            )
    }
}
