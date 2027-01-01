package dev.mazewall.ffi.networking

import dev.mazewall.enforcer.internal.supervisor.SocketHelperMain
import dev.mazewall.enforcer.supervisor.ConfinedFixtureSupport
import dev.mazewall.platform.lifecycle.Pid
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/** Irreversible restrictions run only in an owned disposable helper under the isolated runner. */
class ConfinedHelperProcessIntegrationTest {
    companion object {
        private var digestCacheFile: Path? = null

        @JvmStatic
        @BeforeAll
        fun prepareDigestCache() {
            digestCacheFile = ConfinedFixtureSupport.prepareDigestCache()
        }

        @JvmStatic
        @AfterAll
        fun cleanupDigestCache() {
            ConfinedFixtureSupport.cleanupDigestCache(digestCacheFile)
            digestCacheFile = null
        }
    }

    @Test
    fun `child observation validates isolated timeout before launch`() {
        check(ConfinedHelperProcessFixture.observationTimeout(null) == 120L)
        check(ConfinedHelperProcessFixture.observationTimeout("1") == 1L)
        check(ConfinedHelperProcessFixture.observationTimeout("120") == 120L)
        for (invalid in listOf("0", "121", "-1", "not-a-number", "999999999999999999999999")) {
            check(runCatching { ConfinedHelperProcessFixture.observationTimeout(invalid) }.isFailure)
        }
    }

    @Test
    fun `child observation rejects JVM option environment presence`() {
        for (key in listOf("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")) {
            check(ConfinedHelperProcessFixture.hasInjectedJvmOptions(mapOf(key to "")))
            check(ConfinedHelperProcessFixture.hasInjectedJvmOptions(mapOf(key to "value")))
        }
        check(!ConfinedHelperProcessFixture.hasInjectedJvmOptions(mapOf("UNRELATED" to "value")))
        val keysOnly = object : AbstractMap<String, String>() {
            override val entries: Set<Map.Entry<String, String>> get() = error("values must not be enumerated")

            override fun containsKey(key: String): Boolean = key == "JAVA_TOOL_OPTIONS"
        }
        check(ConfinedHelperProcessFixture.hasInjectedJvmOptions(keysOnly))
    }

    @Test
    fun `child observation parses selected bounded argv only`() {
        val argv = listOf("java", "-cp", "/a:/b", SocketHelperMain::class.java.name).joinToString("\u0000", postfix = "\u0000").toByteArray()
        check(ConfinedHelperProcessFixture.parseObservedArgv(argv).classpath == "/a:/b")
        check(runCatching { ConfinedHelperProcessFixture.parseObservedArgv(argv.dropLast(1).toByteArray()) }.isFailure)
        val agentArgv = listOf("java", "-agentpath:private", "-javaagent:private", "-cp", "/a:/b", SocketHelperMain::class.java.name).joinToString("\u0000", postfix = "\u0000").toByteArray()
        check(ConfinedHelperProcessFixture.parseObservedArgv(agentArgv).let { it.agentpath && it.javaagent && it.main == SocketHelperMain::class.java.name })
        val duplicate = listOf("java", "-cp", "/a", "-cp", "/b", SocketHelperMain::class.java.name).joinToString("\u0000", postfix = "\u0000").toByteArray()
        check(runCatching { ConfinedHelperProcessFixture.parseObservedArgv(duplicate) }.isFailure)
        val maxArgs = listOf("java") + List(252) { "-x" } + listOf("-cp", "/a", SocketHelperMain::class.java.name)
        check(ConfinedHelperProcessFixture.parseObservedArgv(maxArgs.joinToString("\u0000", postfix = "\u0000").toByteArray()).classpath == "/a")
        check(runCatching { ConfinedHelperProcessFixture.parseObservedArgv((maxArgs + "extra").joinToString("\u0000", postfix = "\u0000").toByteArray()) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedArgv(byteArrayOf(0xff.toByte(), 0)) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedArgv(ByteArray(64 * 1024 + 1)) }.isFailure)
    }

    @Test
    fun `child observation validates bounded mapped paths`() {
        val line = "1000-2000 r--p 00000000 00:01 12 /path with space\n"
        check(ConfinedHelperProcessFixture.parseObservedMaps(line.toByteArray()) == listOf("/path with space"))
        check(ConfinedHelperProcessFixture.parseObservedMaps("1000-2000 rw-p 00000000 00:00 0     \n".toByteArray()).isEmpty())
        check(ConfinedHelperProcessFixture.parseObservedMaps("1000-2000 r-xp 00000000 00:00 0 [vdso]\n".toByteArray()).isEmpty())
        check(runCatching { ConfinedHelperProcessFixture.parseObservedMaps("1000-2000 r--p 00000000 00:01 invalid     \n".toByteArray()) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedMaps("1000-2000 r--p 00000000 00:01 12     \n".toByteArray()) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedMaps((line.trimEnd() + " (deleted)\n").toByteArray()) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedMaps("broken\n".toByteArray()) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedMaps(line.dropLast(1).toByteArray()) }.isFailure)
        check(ConfinedHelperProcessFixture.parseObservedMaps(line.repeat(8192).toByteArray()).size == 8192)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedMaps(line.repeat(8193).toByteArray()) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedMaps(ByteArray(1024 * 1024 + 1)) }.isFailure)
    }

    @Test
    fun `child observation enforces elapsed acceptance ceiling`() {
        check(!ConfinedHelperProcessFixture.withinObservationTime(100L, 10_000_000_101L))
        check(ConfinedHelperProcessFixture.withinObservationTime(100L, 10_000_000_100L))
        check(!ConfinedHelperProcessFixture.withinObservationTime(100L, 99L))
        check(ConfinedHelperProcessFixture.withinObservationTime(Long.MAX_VALUE - 5, Long.MIN_VALUE + 4))
    }

    @Test
    fun `child observation parses process incarnation`() {
        val fields = listOf("S") + List(18) { "0" } + "123"
        val stat = ("42 (a ) b) " + fields.joinToString(" ") + "\n").toByteArray()
        check(ConfinedHelperProcessFixture.parseObservedStartTicks(42, stat) == 123L)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedStartTicks(43, stat) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedStartTicks(42, stat.dropLast(1).toByteArray()) }.isFailure)
        check(runCatching { ConfinedHelperProcessFixture.parseObservedStartTicks(42, ByteArray(8 * 1024 + 1)) }.isFailure)
        val overflow = ("42 (a) " + (listOf("S") + List(18) { "0" } + "999999999999999999999999").joinToString(" ") + "\n").toByteArray()
        check(runCatching { ConfinedHelperProcessFixture.parseObservedStartTicks(42, overflow) }.isFailure)
    }

    @Test
    fun `actual owned helper child startup observation`() {
        ConfinedHelperProcessFixture.observationTimeout(System.getProperty("dev.mazewall.isolatedTestTimeoutSeconds"))
        check(!ConfinedHelperProcessFixture.hasInjectedJvmOptions(System.getenv())) { "Injected JVM option environment is present" }
        ConfinedFixtureSupport.runIsolatedMethod(javaClass.name, "verifyObservedAllowed")
    }

    @Test
    fun `mapped support includes read only shared regular files`() {
        ConfinedFixtureSupport.runIsolatedMethod(javaClass.name, "verifySharedMappedSupport")
    }

    private fun verifySharedMappedSupport() {
        val directory = Files.createTempDirectory(Files.createDirectories(Path.of("build/confined-helper-fixtures")), "mapped-support-")
        try {
            verifySharedMappedSupportIn(directory)
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    private fun verifySharedMappedSupportIn(directory: Path) {
        val file = Files.writeString(directory.resolve("mapped-file"), "mapped-support").toRealPath()
        val writable = Files.writeString(directory.resolve("writable-file"), "writable-support").toRealPath()
        FileChannel.open(file).use { channel ->
            val mapping = channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size())
            FileChannel.open(writable, StandardOpenOption.READ, StandardOpenOption.WRITE).use { writableChannel ->
                val writableMapping = writableChannel.map(FileChannel.MapMode.READ_WRITE, 0, writableChannel.size())
                val rows = Files.readAllLines(Path.of("/proc/self/maps"))
                val matches = rows.filter { it.split(Regex(" +"), limit = 6).getOrNull(5) == file.toString() }
                val inode = (Files.getAttribute(file, "unix:ino") as Number).toLong()
                check(
                    matches.any { row ->
                        val fields = row.split(Regex(" +"), limit = 6)
                        fields[1] == "r--s" && fields[4].toLong() == inode
                    },
                ) { "Expected a read-only shared mapping of inode $inode: $matches" }
                val writableRows = rows.filter { it.split(Regex(" +"), limit = 6).getOrNull(5) == writable.toString() }
                val writableInode = (Files.getAttribute(writable, "unix:ino") as Number).toLong()
                check(
                    writableRows.any { row ->
                        val fields = row.split(Regex(" +"), limit = 6)
                        fields[1] == "rw-s" && fields[4].toLong() == writableInode
                    },
                ) { "Expected a writable shared mapping of inode $writableInode: $writableRows" }
                val selected = ConfinedHelperProcessFixture.mappedSupport(rows).map { it.toRealPath() }
                check(writable !in selected) { "Writable shared mapping selected for fixture support: $writableRows" }
                check(file in selected) { "Read-only shared mapping omitted from fixture support: $matches" }
                java.lang.ref.Reference
                    .reachabilityFence(mapping)
                java.lang.ref.Reference
                    .reachabilityFence(writableMapping)
            }
        }
    }

    @ParameterizedTest
    @EnumSource(
        value = ConfinedHelperProcessFixture.Case::class,
        names = ["Allowed", "RuntimeSupport", "WrongRoot", "WrongGeneration", "WrongPurpose", "LegacyOpen3", "LegacyAuthority4"],
    )
    internal fun `real prestarted helper qualifies each control and retires the same child`(case: ConfinedHelperProcessFixture.Case) {
        ConfinedFixtureSupport.runIsolatedMethod(javaClass.name, "verifyCase", case.name)
    }

    private fun verifyCase(case: String) = ConfinedHelperProcessFixture.runCase(case, observeChild = false)

    private fun verifyObservedAllowed() = ConfinedHelperProcessFixture.runCase(ConfinedHelperProcessFixture.Case.Allowed.name, observeChild = true)
}
