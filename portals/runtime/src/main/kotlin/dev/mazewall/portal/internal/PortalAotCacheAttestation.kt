@file:OptIn(dev.mazewall.platform.lifecycle.MazewallInternal::class)

package dev.mazewall.portal.internal

import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.socket.StrictUtf8
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import dev.mazewall.portal.spi.VerifiedWorkerCache
import java.io.File
import java.nio.charset.CharacterCodingException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.security.MessageDigest
import java.util.HexFormat
import java.util.Locale

/** Pinned metadata for a broker-attested JDK 25 Project Leyden AOT cache file. */
internal data class VerifiedAotCache(
    val path: Path,
    val dev: Long,
    val ino: Long,
    val sha256: String,
)

/** Sidecar attestation binding a `.aot` cache file to a verified worker bundle and JVM build. */
internal data class AotCacheAttestationRecord(
    val bundleSha256: String,
    val javaVmVersion: String,
    val stDev: Long,
    val stIno: Long,
    val aotSha256: String,
)

/**
 * Verifies an optional JDK 25 Leyden `-XX:AOTCache` file and its `<aot>.attest` sidecar
 * before the broker injects `-XX:AOTCache=<realPath>` into a pre-exec worker command line.
 *
 * Fails closed on symlinks, non-regular files, permissions other than `0400`, foreign owner UID,
 * oversized/malformed sidecars, inode/device swap during verification, or mismatched bindings.
 */
internal object PortalAotCacheAttestation {
    const val STRICT_READ_ONLY_MODE: Int = 0b100_000_000 // 0400
    const val FULL_MODE_MASK: Int = 0xFFF
    const val MAX_ATTESTATION_BYTES: Int = 4_096
    const val MAX_AOT_CACHE_BYTES: Long = 512L * 1024L * 1024L
    private const val OCTAL_RADIX = 8
    private const val MODE_OCTAL_WIDTH = 4

    private const val KEY_BUNDLE_SHA256 = "bundleSha256"
    private const val KEY_JAVA_VM_VERSION = "javaVmVersion"
    private const val KEY_ST_DEV = "stDev"
    private const val KEY_ST_INO = "stIno"
    private const val KEY_AOT_SHA256 = "aotSha256"
    private val CONFLICTING_ADDMODS_ENV_VARS = listOf("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS")

    /**
     * Fails closed when `jdk.module.addmods` or JVM option injection env vars carry modules
     * (such as `jdk.internal.vm.ci` on GraalVM 25) that cause Leyden AOT module-graph mismatch
     * and regress cold start relative to baseline.
     */
    fun requireCompatibleModuleAddMods(
        systemProperty: (String) -> String? = System::getProperty,
        env: (String) -> String? = System::getenv,
    ) {
        val addMods = systemProperty("jdk.module.addmods")?.trim().orEmpty()
        if (addMods.contains("jdk.internal.vm.ci")) {
            error("Leyden AOT cache attestation refused: jdk.module.addmods='$addMods' triggers GraalVM module-graph mismatch")
        }
        for (name in CONFLICTING_ADDMODS_ENV_VARS) {
            val value = env(name)?.trim().orEmpty()
            if (value.contains("--add-modules") || value.contains("jdk.module.addmods") || value.contains("jdk.internal.vm.ci")) {
                error("Leyden AOT cache attestation refused: $name specifies conflicting module flags ('$value')")
            }
        }
    }

    private val REQUIRED_KEYS: Set<String> =
        setOf(
            KEY_BUNDLE_SHA256,
            KEY_JAVA_VM_VERSION,
            KEY_ST_DEV,
            KEY_ST_INO,
            KEY_AOT_SHA256,
        )

    private val SHA256_HEX = Regex("^[0-9a-fA-F]{64}$")
    private val CANONICAL_UNSIGNED_LONG = Regex("^(0|[1-9][0-9]*)$")

    fun currentEffectiveUid(): Long {
        val engine = LinuxNative.snapshot()
        val arch = Arch.current()
        return engine.raw.syscall(arch[Syscall.GETEUID].toLong()).getOrThrow("geteuid")
    }

    fun attestationPathFor(aotPath: Path): Path {
        val fileName = requireNotNull(aotPath.fileName) { "AOT cache path must have a file name: $aotPath" }
        return aotPath.resolveSibling("$fileName.attest")
    }

    fun formatAttestation(record: AotCacheAttestationRecord): String =
        buildString {
            appendLine("$KEY_BUNDLE_SHA256=${record.bundleSha256.lowercase(Locale.ROOT)}")
            appendLine("$KEY_JAVA_VM_VERSION=${record.javaVmVersion}")
            appendLine("$KEY_ST_DEV=${record.stDev}")
            appendLine("$KEY_ST_INO=${record.stIno}")
            appendLine("$KEY_AOT_SHA256=${record.aotSha256.lowercase(Locale.ROOT)}")
        }

    fun verifyAndPin(
        aotPath: Path,
        expectedBundleSha256: String,
        expectedJavaVmVersion: String = System.getProperty("java.vm.version").orEmpty(),
        expectedUid: Long = currentEffectiveUid(),
        attestationPath: Path = attestationPathFor(aotPath),
    ): VerifiedAotCache {
        requireCompatibleModuleAddMods()
        require(expectedBundleSha256.matches(SHA256_HEX)) {
            "expected bundleSha256 must be 64 hex characters"
        }
        require(expectedJavaVmVersion.isNotBlank() && '\n' !in expectedJavaVmVersion && '\r' !in expectedJavaVmVersion) {
            "expected java.vm.version must be a non-blank single line"
        }
        val rawAot = aotPath.toAbsolutePath()
        val rawAttest = attestationPath.toAbsolutePath()
        requireNoSymlinkChain(rawAot, "AOT cache")
        requireNoSymlinkChain(rawAttest, "AOT attestation sidecar")
        val normalizedAot = rawAot.normalize()
        val normalizedAttest = rawAttest.normalize()
        requireNoSymlinkChain(normalizedAot, "AOT cache")
        requireNoSymlinkChain(normalizedAttest, "AOT attestation sidecar")

        val aotSnapshot = requireStrictOwnedRegularFile(normalizedAot, expectedUid, "AOT cache")
        val sidecarSnapshot = requireStrictOwnedRegularFile(normalizedAttest, expectedUid, "AOT attestation sidecar")
        val sidecarBytes = readBoundedBytes(normalizedAttest, MAX_ATTESTATION_BYTES, "AOT attestation sidecar")
        val sidecarAfter = requireStrictOwnedRegularFile(normalizedAttest, expectedUid, "AOT attestation sidecar")
        require(sidecarAfter.dev == sidecarSnapshot.dev && sidecarAfter.ino == sidecarSnapshot.ino) {
            "AOT attestation sidecar replaced during verification: $attestationPath"
        }

        val sidecarText =
            try {
                StrictUtf8.decode(sidecarBytes)
            } catch (e: CharacterCodingException) {
                throw IllegalArgumentException("invalid UTF-8 in AOT attestation sidecar", e)
            }
        val record = parseAttestation(sidecarText)
        require(record.bundleSha256.equals(expectedBundleSha256, ignoreCase = true)) {
            "AOT cache bundleSha256 mismatch"
        }
        require(record.javaVmVersion == expectedJavaVmVersion) {
            "AOT cache java.vm.version mismatch: expected '$expectedJavaVmVersion', got '${record.javaVmVersion}'"
        }
        require(record.stDev == aotSnapshot.dev && record.stIno == aotSnapshot.ino) {
            "AOT cache (dev, ino) mismatch against attestation sidecar"
        }

        val actualSha256 = sha256File(normalizedAot)
        val aotAfter = requireStrictOwnedRegularFile(normalizedAot, expectedUid, "AOT cache")
        require(aotAfter.dev == aotSnapshot.dev && aotAfter.ino == aotSnapshot.ino) {
            "AOT cache file replaced during verification: $aotPath"
        }
        require(actualSha256.equals(record.aotSha256, ignoreCase = true)) {
            "AOT cache SHA-256 mismatch against attestation sidecar"
        }

        val realPath = normalizedAot.toRealPath(NOFOLLOW_LINKS)
        requireSafeRealPath(realPath)
        val realSnapshot = requireStrictOwnedRegularFile(realPath, expectedUid, "AOT cache")
        require(realSnapshot.dev == aotSnapshot.dev && realSnapshot.ino == aotSnapshot.ino) {
            "AOT cache realPath (dev, ino) mismatch: $realPath"
        }
        return VerifiedAotCache(
            path = realPath,
            dev = aotSnapshot.dev,
            ino = aotSnapshot.ino,
            sha256 = actualSha256,
        )
    }

    fun verifyPinned(
        verified: VerifiedAotCache,
        expectedUid: Long = currentEffectiveUid(),
    ): Path {
        val raw = verified.path.toAbsolutePath()
        requireNoSymlinkChain(raw, "verified AOT cache")
        val normalized = raw.normalize()
        requireNoSymlinkChain(normalized, "verified AOT cache")
        requireSafeRealPath(normalized)
        val snapshot = requireStrictOwnedRegularFile(normalized, expectedUid, "verified AOT cache")
        require(snapshot.dev == verified.dev && snapshot.ino == verified.ino) {
            "verified AOT cache (dev, ino) changed after attestation: ${verified.path}"
        }
        return normalized
    }

    fun resolveForBundle(
        artifactPath: Path,
        artifactSha256: String,
        guestClasspath: List<Path>,
    ): VerifiedAotCache? {
        val candidateDirs = LinkedHashSet<Path>()
        artifactPath.parent?.let(candidateDirs::add)
        for (jar in guestClasspath) {
            val libDir = jar.parent ?: continue
            if (libDir.fileName?.toString() == "lib") {
                libDir.parent?.let(candidateDirs::add)
            }
        }
        for (dir in candidateDirs) {
            val candidate = dir.resolve("worker.aot")
            if (Files.exists(candidate, NOFOLLOW_LINKS)) {
                return verifyAndPin(candidate, artifactSha256)
            }
        }
        return null
    }

    private fun requireNoSymlinkChain(
        path: Path,
        label: String,
    ) {
        try {
            RawPortalClasspathValidation.requireNoSymlinkChain(path)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("$label must not traverse symbolic links: $path", e)
        }
    }

    private fun requireSafeRealPath(path: Path) {
        val text = path.toString()
        require(
            text.isNotEmpty() &&
                File.pathSeparatorChar !in text &&
                text.none { it == '\u0000' || it == '\r' || it == '\n' || it.isISOControl() },
        ) {
            "AOT cache resolved path contains forbidden characters: $path"
        }
    }

    private data class StrictFileSnapshot(
        val dev: Long,
        val ino: Long,
        val uid: Long,
        val mode: Int,
        val nlink: Int,
        val isRegularFile: Boolean,
        val isSymbolicLink: Boolean,
    )

    private fun requireStrictOwnedRegularFile(
        path: Path,
        expectedUid: Long,
        label: String,
    ): StrictFileSnapshot {
        val attrs =
            Files.readAttributes(
                path,
                "unix:dev,ino,uid,mode,nlink,isRegularFile,isSymbolicLink",
                NOFOLLOW_LINKS,
            )
        val snapshot =
            StrictFileSnapshot(
                dev = (attrs.getValue("dev") as Number).toLong(),
                ino = (attrs.getValue("ino") as Number).toLong(),
                uid = (attrs.getValue("uid") as Number).toLong(),
                mode = (attrs.getValue("mode") as Number).toInt(),
                nlink = (attrs.getValue("nlink") as Number).toInt(),
                isRegularFile = attrs.getValue("isRegularFile") as Boolean,
                isSymbolicLink = attrs.getValue("isSymbolicLink") as Boolean,
            )
        require(!snapshot.isSymbolicLink) { "$label must not be a symbolic link: $path" }
        require(snapshot.isRegularFile) { "$label must be a regular file: $path" }
        require(snapshot.nlink == 1) {
            "$label must not have multiple hardlinks (nlink=${snapshot.nlink}): $path"
        }
        val permissions = snapshot.mode and FULL_MODE_MASK
        require(permissions == STRICT_READ_ONLY_MODE) {
            "$label must have mode 0400 (got ${permissions.toString(OCTAL_RADIX).padStart(MODE_OCTAL_WIDTH, '0')}): $path"
        }
        require(snapshot.uid == expectedUid) {
            "$label must be owned by uid $expectedUid (got ${snapshot.uid}): $path"
        }
        require(VerifiedWorkerCache.isTrustedAncestorChain(path.parent, expectedUid)) {
            "$label parent or ancestor directory is not trusted for uid $expectedUid: $path"
        }
        return snapshot
    }

    private fun parseAttestation(content: String): AotCacheAttestationRecord {
        val entries = LinkedHashMap<String, String>()
        for (rawLine in content.lineSequence()) {
            val line = rawLine.trimEnd('\r')
            if (line.isEmpty()) continue
            val sep = line.indexOf('=')
            require(sep > 0) { "malformed AOT attestation line" }
            val key = line.substring(0, sep)
            val value = line.substring(sep + 1)
            require(key in REQUIRED_KEYS) { "unknown AOT attestation key: $key" }
            require(entries.put(key, value) == null) { "duplicate AOT attestation key: $key" }
        }
        require(entries.keys == REQUIRED_KEYS) { "AOT attestation missing required keys" }
        val bundleSha = entries.getValue(KEY_BUNDLE_SHA256)
        val javaVmVersion = entries.getValue(KEY_JAVA_VM_VERSION)
        val stDevRaw = entries.getValue(KEY_ST_DEV)
        val stInoRaw = entries.getValue(KEY_ST_INO)
        val stDev = stDevRaw.takeIf(CANONICAL_UNSIGNED_LONG::matches)?.toLongOrNull()
        val stIno = stInoRaw.takeIf(CANONICAL_UNSIGNED_LONG::matches)?.toLongOrNull()
        val aotSha = entries.getValue(KEY_AOT_SHA256)
        require(bundleSha.matches(SHA256_HEX)) { "invalid bundleSha256 in AOT attestation" }
        require(javaVmVersion.isNotBlank()) { "blank javaVmVersion in AOT attestation" }
        require(stDev != null && stIno != null) { "invalid stDev/stIno in AOT attestation" }
        require(aotSha.matches(SHA256_HEX)) { "invalid aotSha256 in AOT attestation" }
        return AotCacheAttestationRecord(
            bundleSha256 = bundleSha.lowercase(Locale.ROOT),
            javaVmVersion = javaVmVersion,
            stDev = stDev,
            stIno = stIno,
            aotSha256 = aotSha.lowercase(Locale.ROOT),
        )
    }

    private fun readBoundedBytes(
        path: Path,
        maxBytes: Int,
        label: String,
    ): ByteArray =
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            val bytes = input.readNBytes(maxBytes + 1)
            require(bytes.size <= maxBytes) { "$label exceeds $maxBytes bytes: $path" }
            bytes
        }

    private fun sha256File(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        var totalBytes = 0L
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(8_192)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) {
                    totalBytes += read
                    require(totalBytes <= MAX_AOT_CACHE_BYTES) {
                        "AOT cache exceeds $MAX_AOT_CACHE_BYTES bytes: $path"
                    }
                    digest.update(buffer, 0, read)
                }
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }
}
