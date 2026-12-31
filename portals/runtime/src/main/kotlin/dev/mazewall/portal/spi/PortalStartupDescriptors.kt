package dev.mazewall.portal.spi
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.portal.PortalDescriptorIdentity
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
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
    private val SOCKET_LINK = Regex("socket:\\[[0-9]+]")

    fun check(socket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>) {
        require(socket.isLiveForIo() && socket.value >= FIRST_EXTRA_DESCRIPTOR) { "strict worker control socket is unavailable" }
        val combinedPath =
            listOfNotNull(
                System.getProperty("java.class.path"),
                System.getProperty("jdk.module.path"),
            ).filter(String::isNotEmpty)
                .joinToString(File.pathSeparator)
        val bootstrapFiles = bootstrapFiles(combinedPath)
        // Close the directory stream before resolving its entries so its own handles cannot be counted.
        val numbers = Files.newDirectoryStream(descriptors).use { entries -> entries.map { it.fileName.toString().toInt() } }
        require(socket.value in numbers) { "strict worker control socket is absent" }
        for (number in numbers) {
            if (number < FIRST_EXTRA_DESCRIPTOR || number == socket.value) continue
            require(checkBootstrapFile(descriptors, descriptorInfo, number, bootstrapFiles)) {
                "strict worker descriptor inventory rejected descriptor $number"
            }
        }
    }

    fun checkBrokerObserved(
        pid: Long,
        workerClasspath: String,
        workerBundle: Path? = null,
        aotIdentity: PortalDescriptorIdentity? = null,
    ) {
        val fdDir = Path.of("/proc/$pid/fd")
        val fdInfoDir = Path.of("/proc/$pid/fdinfo")
        val bootstrapFiles = bootstrapFiles(workerClasspath, workerBundle, aotIdentity)
        val numbers = Files.newDirectoryStream(fdDir).use { entries -> entries.map { it.fileName.toString().toInt() } }
        var socketCount = 0
        for (number in numbers) {
            if (number < FIRST_EXTRA_DESCRIPTOR) continue
            if (isSocketDescriptor(fdDir.resolve(number.toString()))) {
                socketCount++
                require(socketCount == 1) { "strict worker exposes unexpected additional socket descriptor $number" }
                continue
            }
            require(checkBootstrapFile(fdDir, fdInfoDir, number, bootstrapFiles)) {
                "broker-observed worker descriptor inventory rejected descriptor $number"
            }
        }
        require(socketCount == 1) { "strict worker control socket is absent from procfs" }
    }

    private fun isSocketDescriptor(entry: Path): Boolean =
        try {
            Files.readSymbolicLink(entry).toString().matches(SOCKET_LINK)
        } catch (_: NoSuchFileException) {
            false
        }

    internal fun bootstrapFiles(
        classpathString: String,
        workerBundle: Path? = null,
        aotIdentity: PortalDescriptorIdentity? = null,
    ): MutableSet<PortalDescriptorIdentity> {
        val runtimeImage = Path.of(System.getProperty("java.home"), "lib", "modules")
        val classpath = classpathString
            .split(File.pathSeparatorChar)
            .filter(String::isNotEmpty)
            .map(Path::of)
        val entropy = listOf(Path.of("/dev/random"), Path.of("/dev/urandom")).filter(::isCharacterDevice)
        val bundleFiles = workerBundle?.takeIf { Files.isRegularFile(it, NOFOLLOW_LINKS) }?.let(::listOf).orEmpty()
        val files = listOf(runtimeImage) + classpath.filter { Files.isRegularFile(it, NOFOLLOW_LINKS) } + bundleFiles + entropy
        val identities = files.mapTo(mutableSetOf(), ::measureNoFollow)
        if (aotIdentity != null) {
            identities.add(aotIdentity)
        }
        return identities
    }

    private fun measureNoFollow(path: Path): PortalDescriptorIdentity {
        val attributes = Files.readAttributes(path, "unix:dev,ino", NOFOLLOW_LINKS)
        return PortalDescriptorIdentity(
            (attributes.getValue("dev") as Number).toLong(),
            (attributes.getValue("ino") as Number).toLong(),
        )
    }

    private fun isCharacterDevice(path: Path): Boolean =
        try {
            val mode = Files.getAttribute(path, "unix:mode") as Int
            mode and FILE_TYPE_MASK == CHARACTER_DEVICE
        } catch (_: NoSuchFileException) {
            false
        }

    private fun checkBootstrapFile(
        fdDir: Path,
        fdInfoDir: Path,
        number: Int,
        bootstrapFiles: MutableSet<PortalDescriptorIdentity>,
    ): Boolean {
        val entry = number.toString()
        val identity = try {
            PortalDescriptorIdentity.measure(fdDir.resolve(entry))
        } catch (_: NoSuchFileException) {
            // A closed descriptor has no live resource to authorize. All other errors fail startup.
            return true
        }
        val flags = Files
            .readAllLines(fdInfoDir.resolve(entry))
            .single { it.startsWith("flags:") }
            .substringAfter(':')
            .trim()
            .toInt(8)
        val readOnly = flags and (ACCESS_MODE_MASK or NativeConstants.O_PATH) == NativeConstants.O_RDONLY
        return readOnly && bootstrapFiles.remove(identity)
    }
}
