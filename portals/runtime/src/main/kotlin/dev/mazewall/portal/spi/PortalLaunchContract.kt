package dev.mazewall.portal.spi

import dev.mazewall.platform.lifecycle.MazewallInternal
import dev.mazewall.portal.PortalDescriptorIdentity
import dev.mazewall.portal.PortalLaunchMarker
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.util.Base64

@MazewallInternal
public enum class PortalLaunchPreparationMode(
    public val wireName: String,
) {
    INHERITED("inherited"),
    OPERATOR("operator"),
    STRICT("strict"),
    ISOLATED("isolated"),
}

/** Only declared noncredential marker metadata and resource identities are attested. */
@MazewallInternal
public class PortalLaunchContract internal constructor(
    private val present: Map<PortalLaunchMarker, String>,
    private val absent: Set<PortalLaunchMarker>,
    private val forbidden: Set<PortalDescriptorIdentity>,
    @MazewallInternal
    public val preparationMode: PortalLaunchPreparationMode,
) {
    public val requiresStrictDescriptors: Boolean
        get() = preparationMode in setOf(PortalLaunchPreparationMode.STRICT, PortalLaunchPreparationMode.ISOLATED)

    init {
        require(present.keys.intersect(absent).isEmpty()) { "conflicting marker expectations" }
        require(present.values.all { it.length <= MAX_MARKER_LENGTH && it.all { character -> character in ' '..'~' && character != ':' } }) { "invalid noncredential marker metadata" }
        require(forbidden.size <= MAX_RESOURCES) { "too many forbidden descriptor identities" }
        require(!requiresStrictDescriptors || PortalLaunchMarker.HOST_ONLY !in present) {
            "host-only marker cannot be exported to a strict worker"
        }
    }

    private fun record(): String =
        buildString {
        append("format=$VERSION\npreparation=${preparationMode.wireName}\nstdio=jdk-pipes\nfds=no-startup-transfer\n")
        present.entries.sortedBy { it.key.name }.forEach { (marker, value) -> append("e=${marker.name}:$value\n") }
        absent.sortedBy { it.name }.forEach { append("a=${it.name}\n") }
        forbidden.sortedWith(compareBy({ it.device }, { it.inode })).forEach { append("f=${it.device}:${it.inode}\n") }
    }

    public val identity: String get() = launchDigest(record())

    public fun argument(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(record().toByteArray(Charsets.US_ASCII))

    public fun checkMarkers() {
        checkMarkers(System.getenv(), System.getProperty("java.library.path"))
    }

    internal fun checkMarkers(
        env: Map<String, String>,
        javaLibraryPath: String?,
        verifyPinnedDir: (Path) -> Boolean = ::isBrokerPinnedNativeLibDir,
    ) {
        present.forEach { (marker, expected) -> require(env[marker.environmentName] == expected) { "declared child marker does not match launch contract" } }
        absent.forEach { require(env[it.environmentName] == null) { "declared absent child marker is present" } }
        if (requiresStrictDescriptors) {
            val ldLibraryPath = env[LD_LIBRARY_PATH_ENV]
            val expectedCount =
                if (ldLibraryPath != null && isAllowedBrokerNativeLibraryEnv(ldLibraryPath, javaLibraryPath, verifyPinnedDir)) {
                    present.size + 1
                } else {
                    present.size
                }
            require(env.size == expectedCount) { "strict worker environment contains unexpected entries" }
        }
    }

    public fun checkDescriptors(pid: Long) {
        if (forbidden.isEmpty()) return
        Files.newDirectoryStream(Path.of("/proc/$pid/fd")).use { descriptors ->
            for (path in descriptors) {
                val identity = try {
                    PortalDescriptorIdentity.measure(path)
                } catch (_: java.nio.file.NoSuchFileException) {
                    // A concurrently closed bootstrap descriptor has no live resource to reject.
                    continue
                }
                require(identity !in forbidden) { "forbidden resource is observable in child descriptor table" }
            }
        }
    }

    public fun checkStdio(pid: Long) {
        val targets = (0..2).map { Files.readSymbolicLink(Path.of("/proc/$pid/fd/$it")).toString() }
        require(targets.all { it.matches(Regex("pipe:\\[[0-9]+]")) } && targets[1] == targets[2]) { "actual child stdio does not match required merged JDK pipes" }
    }

    @MazewallInternal
    public companion object {
        public const val VERSION: Int = 2
        public const val MAX_RESOURCES: Int = 32
        public const val MAX_ARGUMENT_BYTES: Int = 16_384
        public const val MAX_MARKER_LENGTH: Int = 128
        private const val LD_LIBRARY_PATH_ENV = "LD_LIBRARY_PATH"
        private const val HEADER_FIELDS = 4
        private const val PREPARATION_FIELD = 1
        private const val STDIO_FIELD = 2
        private const val DESCRIPTORS_FIELD = 3

        public fun fromArgument(argument: String): PortalLaunchContract {
            require(argument.length <= MAX_ARGUMENT_BYTES) { "oversized required launch contract" }
            val lines = Base64
                .getUrlDecoder()
                .decode(argument)
                .toString(Charsets.US_ASCII)
                .split('\n')
            require(
                lines.size >= HEADER_FIELDS && lines[0] == "format=$VERSION" && lines[STDIO_FIELD] == "stdio=jdk-pipes" && lines[DESCRIPTORS_FIELD] == "fds=no-startup-transfer" && lines.last() == "",
            ) {
                "unsupported required launch contract"
            }
            val preparationMode = PortalLaunchPreparationMode.entries.singleOrNull { lines[PREPARATION_FIELD] == "preparation=${it.wireName}" }
                ?: throw IllegalArgumentException("unsupported launch preparation")
            val present = mutableMapOf<PortalLaunchMarker, String>()
            val absent = mutableSetOf<PortalLaunchMarker>()
            val forbidden = mutableSetOf<PortalDescriptorIdentity>()
            for (line in lines.drop(HEADER_FIELDS).dropLast(1)) {
                when {
                    line.startsWith("e=") -> {
                        val fields = line.substring(2).split(':')
                        require(fields.size == 2 && present.put(PortalLaunchMarker.valueOf(fields[0]), fields[1]) == null) { "invalid or duplicate marker expectation" }
                    }
                    line.startsWith("a=") -> require(absent.add(PortalLaunchMarker.valueOf(line.substring(2)))) { "duplicate absent marker expectation" }
                    line.startsWith("f=") -> {
                        val fields = line.substring(2).split(':')
                        require(fields.size == 2 && forbidden.add(PortalDescriptorIdentity(fields[0].toLong(), fields[1].toLong()))) { "invalid or duplicate descriptor identity" }
                    }
                    else -> throw IllegalArgumentException("unknown required launch expectation")
                }
            }
            val contract = PortalLaunchContract(present, absent, forbidden, preparationMode)
            require(contract.argument() == argument) { "noncanonical launch contract" }
            return contract
        }
    }
}

internal fun launchDigest(value: String): String =
    java.util.HexFormat
    .of()
    .formatHex(MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8)))

private fun isAllowedBrokerNativeLibraryEnv(
    ldLibraryPath: String,
    javaLibraryPath: String?,
    verifyPinnedDir: (Path) -> Boolean,
): Boolean {
    val structurallyValid =
        ldLibraryPath.isNotBlank() &&
            ldLibraryPath == javaLibraryPath &&
            File.pathSeparatorChar !in ldLibraryPath &&
            '\u0000' !in ldLibraryPath
    val parsed =
        if (structurallyValid) {
            try {
                Path.of(ldLibraryPath)
            } catch (_: java.nio.file.InvalidPathException) {
                null
            }
        } else {
            null
        }
    return parsed != null && parsed.isAbsolute && parsed.normalize() == parsed && verifyPinnedDir(parsed)
}

private const val PINNED_NATIVE_DIR_MODE = 0b101_000_000

private fun isBrokerPinnedNativeLibDir(dir: Path): Boolean {
    val snapshot = PosixPathTrust.readSnapshot(dir) ?: return false
    val mode = snapshot.mode and PosixPathTrust.FULL_MODE_MASK
    return !snapshot.isSymbolicLink &&
        snapshot.isDirectory &&
        snapshot.uid == PosixPathTrust.currentUid() &&
        mode == PINNED_NATIVE_DIR_MODE
}
