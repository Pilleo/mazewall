package dev.mazewall.portal.worker

import dev.mazewall.enforcer.api.PortalWorkerContainment
import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.writeLong
import dev.mazewall.ffi.memory.writeShort
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.NativeArg
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.portal.spi.openGrantedRead
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.lang.ref.Reference
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.concurrent.TimeUnit

class PortalWorkerGrantedFdLockDenialIntegrationTest {
    @Test
    fun `worker flock and fcntl lock and setfl fail with EPERM`(
        @TempDir root: Path,
    ) {
        assumeTrue(System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux"))
        val dataFile = root.resolve("payload.txt")
        Files.writeString(dataFile, "0123456789")

        val javaHome = Path.of(System.getProperty("java.home"))
        val javaBin = javaHome.resolve("bin/java").toString()
        val classpathEntries =
            System
                .getProperty("java.class.path")
                .split(File.pathSeparator)
                .filter(String::isNotBlank)
                .map(Path::of)
                .filter(Files::exists)
        val readOnly = (classpathEntries + listOf(javaHome, root)).map { it.toRealPath() }.toSet()
        val child =
            PreExecLandlockLauncher
                .start(
                    PreExecLandlockLaunchRequest(
                        command =
                            listOf(
                                javaBin,
                                "--enable-native-access=ALL-UNNAMED",
                                "-XX:-UsePerfData",
                                "-XX:-UseContainerSupport",
                                "-cp",
                                System.getProperty("java.class.path"),
                                PortalWorkerGrantedFdLockProbeMain::class.java.name,
                                root.toRealPath().toString(),
                            ),
                        workingDir = root.toRealPath(),
                        readOnlyPaths = readOnly,
                        environment = emptyMap(),
                        redirectErrorStream = true,
                    ),
                ).process
        val output =
            try {
                child.outputStream.close()
                val text = child.inputStream.bufferedReader().use { it.readText() }
                assertTrue(child.waitFor(30, TimeUnit.SECONDS), "lock denial probe timed out:\n$text")
                text
            } finally {
                runCatching { child.outputStream.close() }
                runCatching { child.inputStream.close() }
                runCatching { child.errorStream.close() }
                if (child.isAlive) child.destroyForcibly()
            }
        assertEquals(0, child.exitValue(), output)
        assertTrue(output.lineSequence().any { it == "PORTAL_WORKER_LOCK_DENIAL_OK" }, output)
    }
}

internal object PortalWorkerGrantedFdLockProbeMain {
    private const val LOCK_EX = 2L
    private const val LOCK_NB = 4L
    private const val LOCK_UN = 8L
    private const val F_RDLCK = 0.toShort()
    private const val FLOCK_STRUCT_SIZE = 32L
    private const val FLOCK_TYPE_OFFSET = 0L
    private const val FLOCK_WHENCE_OFFSET = 2L
    private const val FLOCK_START_OFFSET = 8L
    private const val FLOCK_LEN_OFFSET = 16L

    @JvmStatic
    fun main(args: Array<String>) {
        val root = Path.of(args.single())
        openGrantedRead(root, "payload.txt").use { granted ->
            granted.borrow { fd ->
                val flockNr = Arch.current()[Syscall.FLOCK].toLong()

                // Control checks before worker Seccomp installation prove the calls reach the kernel.
                require(
                    LinuxNative.raw.syscall(flockNr, NativeArg.IntArg(fd.value), NativeArg.LongArg(LOCK_EX or LOCK_NB)) is LinuxNative.SyscallResult.Success,
                ) { "pre-containment flock(LOCK_EX) failed" }
                require(
                    LinuxNative.raw.syscall(flockNr, NativeArg.IntArg(fd.value), NativeArg.LongArg(LOCK_UN)) is LinuxNative.SyscallResult.Success,
                ) { "pre-containment flock(LOCK_UN) failed" }
                val origFlags = LinuxNative.raw.fcntl(fd, NativeConstants.F_GETFL, 0L).getOrThrow("pre-containment F_GETFL")
                LinuxNative.raw.fcntl(fd, NativeConstants.F_SETFL, origFlags or NativeConstants.O_NONBLOCK).getOrThrow("pre-containment F_SETFL O_NONBLOCK")
                LinuxNative.raw.fcntl(fd, NativeConstants.F_SETFL, origFlags).getOrThrow("pre-containment F_SETFL restore")

                val receipt = PortalWorkerContainment.installOnPreExecLandlockedDedicatedProcess(null)

                assertEperm("flock(LOCK_EX)") {
                    LinuxNative.raw.syscall(flockNr, NativeArg.IntArg(fd.value), NativeArg.LongArg(LOCK_EX))
                }
                assertEperm("fcntl(F_SETFL, O_NONBLOCK)") {
                    LinuxNative.raw.fcntl(fd, NativeConstants.F_SETFL, NativeConstants.O_NONBLOCK)
                }
                NativeArena.ofConfined().use { arena ->
                    val lock = arena.allocate(FLOCK_STRUCT_SIZE, Long.SIZE_BYTES.toLong())
                    lock.writeShort(FLOCK_TYPE_OFFSET, F_RDLCK)
                    lock.writeShort(FLOCK_WHENCE_OFFSET, 0.toShort())
                    lock.writeLong(FLOCK_START_OFFSET, 0L)
                    lock.writeLong(FLOCK_LEN_OFFSET, 0L)
                    for ((label, cmd) in listOf(
                        "F_SETLK" to NativeConstants.F_SETLK,
                        "F_SETLKW" to NativeConstants.F_SETLKW,
                        "F_OFD_SETLK" to NativeConstants.F_OFD_SETLK,
                        "F_OFD_SETLKW" to NativeConstants.F_OFD_SETLKW,
                    )) {
                        assertEperm("fcntl($label)") {
                            LinuxNative.raw.fcntl(fd, cmd, lock.address())
                        }
                    }
                }
                // Verify JVM coordination and granted-FD reads still work after denying flock and fcntl lock/setfl.
                val buf = ByteArray(10)
                NativeArena.ofConfined().use { arena ->
                    val seg = arena.allocate(10L)
                    val count = LinuxNative.memory.read(fd, seg, 10L).getOrThrow("post-containment read")
                    check(count == 10L) { "expected 10 bytes, got $count" }
                    ManagedSegment.copy(seg, 0, buf, 0, count.toInt())
                }
                check(buf.decodeToString() == "0123456789") { "unexpected payload: ${buf.decodeToString()}" }
                println("PORTAL_WORKER_LOCK_DENIAL_OK")
                System.out.flush()
                Reference.reachabilityFence(receipt)
            }
        }
    }

    private fun assertEperm(
        label: String,
        call: () -> LinuxNative.SyscallResult<Long, *>,
    ) {
        when (val res = call()) {
            is LinuxNative.SyscallResult.Error ->
                check(res.errno == NativeConstants.EPERM) { "$label expected EPERM (${NativeConstants.EPERM}) but got errno=${res.errno}" }
            is LinuxNative.SyscallResult.Success ->
                error("$label unexpectedly succeeded with ${res.value}")
        }
    }
}
