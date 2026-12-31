package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalIsolatedLauncherRegistry
import dev.mazewall.portal.internal.PortalIsolatedResourceContract
import org.junit.jupiter.api.Test
import java.nio.file.Path
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalIsolatedLauncherRegistryTest {
    private val digest = "a".repeat(64)
    private val record =
        """
        format=1
        socket=/run/mazewall/portal-launcher.sock
        brokerUid=1000
        brokerGid=1000
        workerUidStart=61297
        workerGidStart=61297
        credentialCount=32
        java=/usr/lib/jvm/java-25/bin/java
        unshare=/usr/bin/unshare
        setpriv=/usr/bin/setpriv
        cgroupRoot=/sys/fs/cgroup/mazewall-portal

        entry=portal-compute|$digest|digest
        classpath=/opt/mazewall/runtime.jar
        classpath=/opt/mazewall/worker.jar
        workerBundle=/opt/mazewall/digest-worker.zip
        maxHeapBytes=67108864
        memoryMaxBytes=134217728
        cpuQuotaMicros=50000
        cpuPeriodMicros=100000
        maxTasks=64
        maxOpenFiles=128
        blockIo=8:0|1048576|none|none|1000
        startupTimeoutMs=30000

        """.trimIndent()

    @Test
    fun `strict registry selects an operator-owned worker definition`() {
        val registry = PortalIsolatedLauncherRegistry.decode(record.toByteArray(Charsets.UTF_8))
        assertEquals(Path.of("/run/mazewall/portal-launcher.sock"), registry.socketPath)
        assertEquals(1000, registry.brokerUid)
        assertEquals(61297, registry.workerUidStart)
        assertEquals(61328, registry.workerUidEndInclusive)
        val entry = registry.requireEntry("portal-compute", digest, "digest")
        assertEquals(
            listOf(Path.of("/opt/mazewall/runtime.jar"), Path.of("/opt/mazewall/worker.jar")),
            entry.classpath,
        )
        assertEquals(67_108_864, entry.maxHeapBytes)
        assertEquals(134_217_728, entry.workerProfile.memoryMaxBytes)
        assertEquals(64, entry.workerProfile.maxTasks)
        assertEquals(128, entry.workerProfile.resources.maxOpenFiles)
        assertEquals(
            1_048_576,
            entry.workerProfile.resources.blockIo
            .single()
            .readBytesPerSecond,
        )
        assertEquals(
            1_000,
            entry.workerProfile.resources.blockIo
            .single()
            .writeOperationsPerSecond,
        )
        assertEquals(PortalIsolatedResourceContract.from(entry.workerProfile).identity, entry.resourceContract.identity)
        assertEquals(record, registry.encode().toString(Charsets.UTF_8))
    }

    @Test
    fun `registry rejects relative executable paths duplicate selectors and command fields`() {
        listOf(
            record.replace("java=/usr/lib", "java=usr/lib"),
            record.replace("entry=portal-compute|", "entry=../portal-compute|"),
            record + record.substringAfter("\n\n"),
            record.replace("maxHeapBytes=67108864", "command=/bin/sh"),
            record.replace("memoryMaxBytes=134217728", "memoryMaxBytes=67108864"),
            record.replace("cpuPeriodMicros=100000", "cpuPeriodMicros=none"),
            record.replace("blockIo=8:0|1048576|none|none|1000", "blockIo=8:0|none|none|none|none"),
            record.replace("workerUidStart=61297", "workerUidStart=0"),
            record.replace("brokerUid=1000", "brokerUid=4294967296"),
            record.replace("brokerGid=1000", "brokerGid=4294967296"),
            record.replace("brokerGid=1000", "brokerGid=4294967295"),
            record.replace("credentialCount=32", "credentialCount=0"),
            record.replace("classpath=/opt/mazewall/runtime.jar", "classpath=relative.jar"),
        ).forEach { invalid ->
            assertFailsWith<IllegalArgumentException>(invalid) {
                PortalIsolatedLauncherRegistry.decode(invalid.toByteArray(Charsets.UTF_8))
            }
        }
    }
}
