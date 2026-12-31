package dev.mazewall.portal

import dev.mazewall.portal.internal.PortalIsolatedLauncherInstallation
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PortalIsolatedLauncherInstallationTest {
    @TempDir
    lateinit var directory: Path

    @Test
    fun `registry file must be owned by the expected operator and not writable through another identity`() {
        val owner = (Files.getAttribute(Path.of("/proc/self"), "unix:uid") as Number).toLong()
        val file = directory.resolve("launcher.conf")
        Files.writeString(file, registryRecord())
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"))
        assertEquals(directory.resolve("launcher.sock"), PortalIsolatedLauncherInstallation.readRegistry(file, owner).socketPath)

        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw----"))
        assertFailsWith<IllegalArgumentException> { PortalIsolatedLauncherInstallation.readRegistry(file, owner) }
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"))
        assertFailsWith<IllegalArgumentException> { PortalIsolatedLauncherInstallation.readRegistry(file, owner + 1) }

        val link = directory.resolve("launcher-link.conf")
        Files.createSymbolicLink(link, file.fileName)
        assertFailsWith<IllegalArgumentException> { PortalIsolatedLauncherInstallation.readRegistry(link, owner) }
    }

    private fun registryRecord(): String =
        """
        format=1
        socket=${directory.resolve("launcher.sock")}
        brokerUid=1000
        brokerGid=1000
        workerUidStart=61297
        workerGidStart=71297
        credentialCount=1
        java=/opt/jdk-25/bin/java
        unshare=/usr/bin/unshare
        setpriv=/usr/bin/setpriv
        cgroupRoot=/sys/fs/cgroup/mazewall-portal

        entry=portal-compute|${"d".repeat(64)}|digest
        classpath=/opt/mazewall/runtime.jar
        workerBundle=/opt/mazewall/digest-worker.zip
        maxHeapBytes=67108864
        memoryMaxBytes=none
        cpuQuotaMicros=none
        cpuPeriodMicros=none
        maxTasks=none
        maxOpenFiles=none
        startupTimeoutMs=30000

        """.trimIndent()
}
