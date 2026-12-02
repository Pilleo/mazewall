package io.mazewall.portal

import io.mazewall.ffi.NativeConstants
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import java.io.File
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path

/** Observes the strict worker before guest code runs or receives capabilities. */
internal object PortalStartupDescriptors {
    private val descriptors = Path.of("/proc/self/fd")
    private val descriptorInfo = Path.of("/proc/self/fdinfo")
    private const val FIRST_EXTRA_DESCRIPTOR = 3
    private const val ACCESS_MODE_MASK = 3
    private const val FILE_TYPE_MASK = 0xf000
    private const val CHARACTER_DEVICE = 0x2000

    fun check(socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        require(socket.isLiveForIo() && socket.value >= FIRST_EXTRA_DESCRIPTOR) { "strict worker control socket is unavailable" }
        val bootstrapFiles = bootstrapFiles()
        // Close the directory stream before resolving its entries so its own handles cannot be counted.
        val numbers = Files.newDirectoryStream(descriptors).use { entries -> entries.map { it.fileName.toString().toInt() } }
        require(socket.value in numbers) { "strict worker control socket is absent" }
        for (number in numbers) {
            if (number < FIRST_EXTRA_DESCRIPTOR || number == socket.value) continue
            require(checkBootstrapFile(number, bootstrapFiles)) { "strict worker descriptor inventory rejected descriptor $number" }
        }
    }

    private fun bootstrapFiles(): MutableSet<PortalDescriptorIdentity> {
        val runtimeImage = Path.of(System.getProperty("java.home"), "lib", "modules")
        val classpath = System
            .getProperty("java.class.path")
            .split(File.pathSeparatorChar)
            .filter(String::isNotEmpty)
            .map(Path::of)
        val entropy = listOf(Path.of("/dev/random"), Path.of("/dev/urandom")).filter(::isCharacterDevice)
        val files = listOf(runtimeImage) + classpath.filter(Files::isRegularFile) + entropy
        return files.mapTo(mutableSetOf(), PortalDescriptorIdentity::measure)
    }

    private fun isCharacterDevice(path: Path): Boolean =
        try {
            val mode = Files.getAttribute(path, "unix:mode") as Int
            mode and FILE_TYPE_MASK == CHARACTER_DEVICE
        } catch (_: NoSuchFileException) {
            false
        }

    private fun checkBootstrapFile(
        number: Int,
        bootstrapFiles: MutableSet<PortalDescriptorIdentity>,
    ): Boolean {
        val entry = number.toString()
        val identity = try {
            PortalDescriptorIdentity.measure(descriptors.resolve(entry))
        } catch (_: NoSuchFileException) {
            // A closed descriptor has no live resource to authorize. All other errors fail startup.
            return true
        }
        val flags = Files
            .readAllLines(descriptorInfo.resolve(entry))
            .single { it.startsWith("flags:") }
            .substringAfter(':')
            .trim()
            .toInt(8)
        val readOnly = flags and (ACCESS_MODE_MASK or NativeConstants.O_PATH) == NativeConstants.O_RDONLY
        return readOnly && bootstrapFiles.remove(identity)
    }
}
