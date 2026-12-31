package dev.mazewall.portal

import dev.mazewall.platform.fd.retireAfter
import dev.mazewall.portal.internal.PortalIsolatedLauncherInstallation
import dev.mazewall.portal.internal.PortalIsolatedLauncherLock
import dev.mazewall.portal.internal.PortalIsolatedLauncherRecovery
import dev.mazewall.portal.internal.PortalIsolatedLauncherRegistry
import dev.mazewall.portal.internal.PortalIsolatedLauncherSocket
import dev.mazewall.portal.spi.AsciiRecordCodec
import dev.mazewall.portal.spi.PosixPathTrust
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.net.StandardProtocolFamily
import java.net.UnixDomainSocketAddress
import java.nio.channels.ServerSocketChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.util.HexFormat
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PortalIsolatedLauncherInstallationAndRecoveryTest {
    private data class Fixture(
        val root: Path,
        val registryPath: Path,
        val socketDir: Path,
        val socketPath: Path,
        val cgroupRoot: Path,
        val javaBin: Path,
        val unshareBin: Path,
        val setprivBin: Path,
        val bundlePath: Path,
        val bundleDigest: String,
        val classpathJar: Path,
        val uid: Long,
        val gid: Long,
        val fsType: String,
    ) {
        fun writeRegistry(
            cgroup: Path? = cgroupRoot,
            workerUidStart: Long = uid,
            workerGidStart: Long = gid,
            digest: String = bundleDigest,
        ): PortalIsolatedLauncherRegistry {
            val bytes = AsciiRecordCodec.encode {
                AsciiRecordCodec.appendField(this, "format", 1)
                AsciiRecordCodec.appendField(this, "socket", socketPath)
                AsciiRecordCodec.appendField(this, "brokerUid", uid)
                AsciiRecordCodec.appendField(this, "brokerGid", gid)
                AsciiRecordCodec.appendField(this, "workerUidStart", workerUidStart)
                AsciiRecordCodec.appendField(this, "workerGidStart", workerGidStart)
                AsciiRecordCodec.appendField(this, "credentialCount", 1)
                AsciiRecordCodec.appendField(this, "java", javaBin)
                AsciiRecordCodec.appendField(this, "unshare", unshareBin)
                AsciiRecordCodec.appendField(this, "setpriv", setprivBin)
                AsciiRecordCodec.appendField(this, "cgroupRoot", cgroup)
                append('\n')
                AsciiRecordCodec.appendField(this, "entry", "default|$digest|group-a")
                AsciiRecordCodec.appendField(this, "classpath", classpathJar)
                AsciiRecordCodec.appendField(this, "workerBundle", bundlePath)
                AsciiRecordCodec.appendField(this, "maxHeapBytes", 64L * 1024L * 1024L)
                AsciiRecordCodec.appendField(this, "memoryMaxBytes", null)
                AsciiRecordCodec.appendField(this, "cpuQuotaMicros", null)
                AsciiRecordCodec.appendField(this, "cpuPeriodMicros", null)
                AsciiRecordCodec.appendField(this, "maxTasks", null)
                AsciiRecordCodec.appendField(this, "maxOpenFiles", null)
                AsciiRecordCodec.appendField(this, "startupTimeoutMs", 5_000L)
            }
            Files.write(registryPath, bytes)
            Files.setPosixFilePermissions(registryPath, PosixFilePermissions.fromString("rw-r--r--"))
            return PortalIsolatedLauncherRegistry.decode(bytes)
        }
    }

    private fun createFixture(tempDir: Path): Fixture {
        val root = tempDir.resolve("launcher").toAbsolutePath().normalize()
        Files.createDirectories(root)
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"))

        val socketDir = root.resolve("run")
        val cgroupRoot = root.resolve("cgroup")
        val binDir = root.resolve("bin")
        val libDir = root.resolve("lib")
        listOf(socketDir, cgroupRoot, binDir, libDir).forEach {
            Files.createDirectory(it)
            Files.setPosixFilePermissions(it, PosixFilePermissions.fromString("rwx------"))
        }

        val javaBin = createFile(binDir.resolve("java"), "java", "rwxr-xr-x")
        val unshareBin = createFile(binDir.resolve("unshare"), "unshare", "rwxr-xr-x")
        val setprivBin = createFile(binDir.resolve("setpriv"), "setpriv", "rwxr-xr-x")
        val classpathJar = createFile(libDir.resolve("worker.jar"), "jar-bytes", "r--r--r--")
        val bundlePath = createFile(libDir.resolve("bundle.zip"), "bundle-bytes", "r--r--r--")
        val bundleDigest = sha256(bundlePath)
        val uid = PosixPathTrust.currentUid()
        val gid = (Files.getAttribute(root, "unix:gid") as Number).toLong()
        val fsType = Files.getFileStore(cgroupRoot).type()

        val fixture = Fixture(
            root = root,
            registryPath = root.resolve("registry.txt"),
            socketDir = socketDir,
            socketPath = socketDir.resolve("launcher.sock"),
            cgroupRoot = cgroupRoot,
            javaBin = javaBin,
            unshareBin = unshareBin,
            setprivBin = setprivBin,
            bundlePath = bundlePath,
            bundleDigest = bundleDigest,
            classpathJar = classpathJar,
            uid = uid,
            gid = gid,
            fsType = fsType,
        )
        fixture.writeRegistry()
        return fixture
    }

    @Test
    fun `loadWithPolicy validates installation creates workers dir and reloads cleanly`(
        @TempDir tempDir: Path,
    ) {
        val f = createFixture(tempDir)
        val loaded = PortalIsolatedLauncherInstallation.loadWithPolicy(
            path = f.registryPath,
            expectedOwnerUid = f.uid,
            expectedCgroupFsType = f.fsType,
            parentStopRoot = f.root.parent,
        )
        val workersDir = f.socketDir.resolve("workers")
        assertTrue(Files.isDirectory(workersDir))
        assertEquals(PosixFilePermissions.fromString("rwx--x--x"), Files.getPosixFilePermissions(workersDir))
        assertEquals(f.socketPath, loaded.socketPath)

        // Reloading with existing properly-moded workers dir succeeds.
        val reloaded = PortalIsolatedLauncherInstallation.loadWithPolicy(
            path = f.registryPath,
            expectedOwnerUid = f.uid,
            expectedCgroupFsType = f.fsType,
            parentStopRoot = f.root.parent,
        )
        assertEquals(f.bundlePath, reloaded.entries.single().workerBundle)
    }

    @Test
    fun `loadWithPolicy fails closed on owner mismatch symlinks permissions digest and cgroup type`(
        @TempDir tempDir: Path,
    ) {
        val f = createFixture(tempDir)

        // Wrong owner UID
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid + 1, f.fsType, f.root.parent)
        }

        // Wrong cgroup fs type
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid, "definitely-not-cgroup2", f.root.parent)
        }

        // Group-writable registry
        Files.setPosixFilePermissions(f.registryPath, PosixFilePermissions.fromString("rw-rw-r--"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid, f.fsType, f.root.parent)
        }
        Files.setPosixFilePermissions(f.registryPath, PosixFilePermissions.fromString("rw-r--r--"))

        // Non-executable java binary
        Files.setPosixFilePermissions(f.javaBin, PosixFilePermissions.fromString("rw-r--r--"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid, f.fsType, f.root.parent)
        }
        Files.setPosixFilePermissions(f.javaBin, PosixFilePermissions.fromString("rwxr-xr-x"))

        // Worker bundle digest mismatch
        f.writeRegistry(digest = "0".repeat(64))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid, f.fsType, f.root.parent)
        }
        f.writeRegistry()

        // Missing cgroupRoot
        f.writeRegistry(cgroup = null)
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid, f.fsType, f.root.parent)
        }
        f.writeRegistry()

        // Symlink registry rejected
        val symlinkRegistry = f.root.resolve("registry-link.txt")
        Files.createSymbolicLink(symlinkRegistry, f.registryPath)
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(symlinkRegistry, f.uid, f.fsType, f.root.parent)
        }

        // Wrong workers dir permissions rejected
        val workersDir = f.socketDir.resolve("workers")
        Files.createDirectory(workersDir)
        Files.setPosixFilePermissions(workersDir, PosixFilePermissions.fromString("rwx------"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid, f.fsType, f.root.parent)
        }

        // Group-writable parent directory rejected
        Files.setPosixFilePermissions(workersDir, PosixFilePermissions.fromString("rwx--x--x"))
        Files.setPosixFilePermissions(f.root, PosixFilePermissions.fromString("rwxrwx---"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherInstallation.loadWithPolicy(f.registryPath, f.uid, f.fsType, f.root.parent)
        }
    }

    @Test
    fun `PortalIsolatedLauncherLock enforces mutual exclusion owner and permissions`(
        @TempDir tempDir: Path,
    ) {
        val f = createFixture(tempDir)
        val lockPath = f.socketDir.resolve("launcher.sock.lock")

        PortalIsolatedLauncherLock.acquire(f.socketPath, f.uid).retireAfter {
            assertTrue(Files.isRegularFile(lockPath))
            assertFailsWith<IllegalStateException> {
                PortalIsolatedLauncherLock.acquire(f.socketPath, f.uid)
            }
        }
        // Re-acquiring after close succeeds.
        PortalIsolatedLauncherLock.acquire(f.socketPath, f.uid).retireAfter { }

        // Wrong owner fails closed.
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherLock.acquire(f.socketPath, f.uid + 1)
        }

        // Group-writable lock fails closed.
        Files.setPosixFilePermissions(lockPath, PosixFilePermissions.fromString("rw-rw----"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherLock.acquire(f.socketPath, f.uid)
        }
    }

    @Test
    fun `PortalIsolatedLauncherSocket cleans stale socket and rejects live or invalid endpoints`(
        @TempDir tempDir: Path,
    ) {
        val f = createFixture(tempDir)

        // Absent socket is a no-op.
        PortalIsolatedLauncherSocket.reconcile(f.socketPath, f.uid, f.gid)

        // Stale unbound Unix socket with mode 0660 is removed.
        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
            server.bind(UnixDomainSocketAddress.of(f.socketPath))
            Files.setPosixFilePermissions(f.socketPath, PosixFilePermissions.fromString("rw-rw----"))
        }
        assertTrue(Files.exists(f.socketPath))
        PortalIsolatedLauncherSocket.reconcile(f.socketPath, f.uid, f.gid)
        assertFalse(Files.exists(f.socketPath))

        // Live socket is rejected.
        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
            server.bind(UnixDomainSocketAddress.of(f.socketPath))
            Files.setPosixFilePermissions(f.socketPath, PosixFilePermissions.fromString("rw-rw----"))
            assertFailsWith<IllegalStateException> {
                PortalIsolatedLauncherSocket.reconcile(f.socketPath, f.uid, f.gid)
            }
        }
        Files.deleteIfExists(f.socketPath)

        // Wrong permissions rejected.
        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
            server.bind(UnixDomainSocketAddress.of(f.socketPath))
            Files.setPosixFilePermissions(f.socketPath, PosixFilePermissions.fromString("rw-------"))
            assertFailsWith<IllegalArgumentException> {
                PortalIsolatedLauncherSocket.reconcile(f.socketPath, f.uid, f.gid)
            }
        }
        Files.deleteIfExists(f.socketPath)

        // Regular file rejected.
        Files.writeString(f.socketPath, "not-a-socket")
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherSocket.reconcile(f.socketPath, f.uid, f.gid)
        }
        Files.deleteIfExists(f.socketPath)

        // Symlink rejected.
        val target = f.root.resolve("target.sock")
        Files.writeString(target, "target")
        Files.createSymbolicLink(f.socketPath, target)
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherSocket.reconcile(f.socketPath, f.uid, f.gid)
        }
    }

    @Test
    fun `reconcileWithPolicy removes empty cgroups and stale worker endpoints and rejects live state`(
        @TempDir tempDir: Path,
    ) {
        val f = createFixture(tempDir)
        val registry = f.writeRegistry()
        val workersDir = f.socketDir.resolve("workers")
        Files.createDirectory(workersDir)
        Files.setPosixFilePermissions(workersDir, PosixFilePermissions.fromString("rwx--x--x"))

        val staleCgroup = f.cgroupRoot.resolve("portal-1-1")
        Files.createDirectory(staleCgroup)
        Files.setPosixFilePermissions(staleCgroup, PosixFilePermissions.fromString("rwx------"))
        Files.writeString(staleCgroup.resolve("cgroup.procs"), "")

        val staleWorkerDir = workersDir.resolve("launch-abc")
        Files.createDirectory(staleWorkerDir)
        Files.setPosixFilePermissions(staleWorkerDir, PosixFilePermissions.fromString("rwx------"))
        val staleWorkerSocket = staleWorkerDir.resolve("worker.sock")
        ServerSocketChannel.open(StandardProtocolFamily.UNIX).use { server ->
            server.bind(UnixDomainSocketAddress.of(staleWorkerSocket))
            Files.setPosixFilePermissions(staleWorkerSocket, PosixFilePermissions.fromString("rw-------"))
        }

        val deleteFakeCgroup: (Path) -> Unit = { dir ->
            Files.deleteIfExists(dir.resolve("cgroup.procs"))
            Files.delete(dir)
        }

        // Busy reserved identity fails closed.
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherRecovery.reconcileWithPolicy(registry, f.uid, { _, _ -> false }, deleteFakeCgroup)
        }
        // Recreate staleCgroup because cgroup cleanup runs before identity check.
        Files.createDirectory(staleCgroup)
        Files.setPosixFilePermissions(staleCgroup, PosixFilePermissions.fromString("rwx------"))
        Files.writeString(staleCgroup.resolve("cgroup.procs"), "")

        // Happy path removes empty cgroup and stale worker dir + socket.
        PortalIsolatedLauncherRecovery.reconcileWithPolicy(registry, f.uid, { _, _ -> true }, deleteFakeCgroup)
        assertFalse(Files.exists(staleCgroup))
        assertFalse(Files.exists(staleWorkerDir))

        // Live cgroup (non-blank cgroup.procs) fails closed.
        Files.createDirectory(staleCgroup)
        Files.setPosixFilePermissions(staleCgroup, PosixFilePermissions.fromString("rwx------"))
        Files.writeString(staleCgroup.resolve("cgroup.procs"), "12345\n")
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherRecovery.reconcileWithPolicy(registry, f.uid, { _, _ -> true }, deleteFakeCgroup)
        }
        Files.deleteIfExists(staleCgroup.resolve("cgroup.procs"))
        Files.deleteIfExists(staleCgroup)

        // Unrecognized cgroup child name fails closed.
        val unknownCgroup = f.cgroupRoot.resolve("other")
        Files.createDirectory(unknownCgroup)
        Files.setPosixFilePermissions(unknownCgroup, PosixFilePermissions.fromString("rwx------"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherRecovery.reconcileWithPolicy(registry, f.uid, { _, _ -> true }, deleteFakeCgroup)
        }
        Files.deleteIfExists(unknownCgroup)

        // Unrecognized worker entry fails closed.
        val unknownWorker = workersDir.resolve("bad-name")
        Files.createDirectory(unknownWorker)
        Files.setPosixFilePermissions(unknownWorker, PosixFilePermissions.fromString("rwx------"))
        assertFailsWith<IllegalArgumentException> {
            PortalIsolatedLauncherRecovery.reconcileWithPolicy(registry, f.uid, { _, _ -> true }, deleteFakeCgroup)
        }
    }

    private fun createFile(
        path: Path,
        content: String,
        permissions: String,
    ): Path {
        Files.writeString(path, content)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions))
        return path
    }

    private fun sha256(path: Path): String = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path)))
}
