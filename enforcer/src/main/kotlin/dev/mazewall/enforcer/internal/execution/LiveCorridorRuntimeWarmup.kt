@file:OptIn(MazewallExperimental::class)

package dev.mazewall.enforcer.internal.execution

import dev.mazewall.enforcer.api.InstallationEnvironment
import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.platform.engine.LinuxNative
import java.io.FileInputStream
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.lang.management.ManagementFactory
import java.net.StandardProtocolFamily
import java.nio.ByteBuffer
import java.nio.channels.SocketChannel
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.SecureDirectoryStream
import java.nio.file.StandardOpenOption

/**
 * Shared runtime warmup executed by both `LiveCorridorProbeMain` and
 * `LiveCorridorBootstrap.collectRuntimeSupportPaths` so the probe ELF closure
 * and lazy PLT slots (`open0`, `openat0`, `__errno_location`, `JNU_NewObjectByName`)
 * match production bootstrap.
 */
internal object LiveCorridorRuntimeWarmup {
    private val DEV_DIR: Path = Path.of("/dev")
    private val DEV_NULL: Path = Path.of("/dev/null")
    private val RELATIVE_NULL: Path = Path.of("null")
    private val ENOENT_PROBE_PATH: Path = Path.of("/dev/.mazewall-nonexistent-warmup-probe")

    internal fun warmAll() {
        // Trigger open0 via /dev/null.
        Files.newInputStream(DEV_NULL).use { input ->
            input.read()
        }
        // Trigger openat0 via SecureDirectoryStream.newByteChannel on /dev/null.
        Files.newDirectoryStream(DEV_DIR).use { stream ->
            val secure =
                stream as? SecureDirectoryStream<Path>
                    ?: error("Filesystem for /dev does not provide SecureDirectoryStream")
            secure.newByteChannel(RELATIVE_NULL, setOf(StandardOpenOption.READ)).use { channel ->
                channel.read(ByteBuffer.allocate(1))
            }
        }
        // Trigger FileInputStream.open0, FileOutputStream.open0, and RandomAccessFile.open0 on /dev/null.
        FileInputStream(DEV_NULL.toFile()).use { input ->
            input.read()
        }
        FileOutputStream(DEV_NULL.toFile(), false).use { output ->
            output.write(byteArrayOf())
        }
        RandomAccessFile(DEV_NULL.toFile(), "r").use { raf ->
            raf.read()
        }
        // Trigger a guaranteed ENOENT open so lazy error-path PLT slots resolve (__errno_location / JNU_NewObjectByName).
        try {
            Files.newInputStream(ENOENT_PROBE_PATH).close()
        } catch (_: NoSuchFileException) {
            // Expected ENOENT during warmup.
        }
        try {
            FileInputStream(ENOENT_PROBE_PATH.toFile()).use { }
        } catch (_: FileNotFoundException) {
            // Expected ENOENT during warmup (resolves libjava __errno_location lazy PLT slot).
        }
        val _ = LinuxNative.snapshot()
        val _ = InstallationEnvironment.capture()
        val _ = ProcessHandle.current().pid()
        val _ = ManagementFactory.getRuntimeMXBean().inputArguments
        SocketChannel.open(StandardProtocolFamily.UNIX).close()
    }
}
