package dev.mazewall.profiler.api
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.profiler.api.*
import org.junit.jupiter.api.Test
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertFalse

class ProfilerApiDumpTest {
    @Test
    fun `public profiler API exposes only the supported application facade`() {
        val apiDump = sequenceOf(
            Path.of("api", "profiler.api"),
            Path.of("profiler", "api", "profiler.api"),
        ).firstOrNull(Files::isRegularFile)
            ?.let(Files::readString)
            ?: error("Cannot locate profiler.api")

        listOf(
            "HandshakeSession",
            "NativeIoOperations",
            "java/lang/foreign/MemorySegment",
            "dev/mazewall/profiler/attribution/",
            "dev/mazewall/profiler/ipc/",
            "InvocationReplayMachine",
            "TierERingBufferCollector",
            "dev/mazewall/profiler/engine/",
            "dev/mazewall/profiler/collector/",
            "dev/mazewall/profiler/compiler/",
            "dev/mazewall/profiler/iterative/",
            "dev/mazewall/profiler/strace/",
            "dev/mazewall/profiler/triage/",
            "kotlinx/coroutines/",
        ).forEach { forbiddenSymbol ->
            assertFalse(apiDump.contains(forbiddenSymbol), "profiler.api exposes $forbiddenSymbol")
        }

        assertFalse(
            apiDump.contains("dev/mazewall/profiler/tierE/"),
            "profiler.api exposes a Tier E library type",
        )
    }
}
