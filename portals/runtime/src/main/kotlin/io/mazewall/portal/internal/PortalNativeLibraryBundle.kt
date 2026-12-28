// @ref: docs/architecture/portals.md
package io.mazewall.portal.internal

import io.mazewall.enforcer.api.PathPin
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.subprocess.ElfDynamicDependencyParser
import io.mazewall.platform.subprocess.NoFollowTreeDelete
import io.mazewall.portal.PortalNativeLibraryArtifact
import io.mazewall.portal.PortalNativeLibrarySpec
import io.mazewall.portal.spi.FileIdentity
import io.mazewall.portal.spi.PosixPathTrust
import io.mazewall.portal.spi.RawPortalClasspathValidation
import io.mazewall.portal.spi.VerifiedWorkerCache
import java.lang.module.ModuleDescriptor
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.util.EnumSet
import java.util.zip.ZipFile

internal data class VerifiedAdapterModule(
    val moduleName: String,
    val jarPath: Path,
    val sha256: String,
    val identity: FileIdentity,
) {
    val pathPin: PathPin.Pinned get() = PathPin.Pinned(identity.dev, identity.ino)
}

internal data class StagedNativeLibraryBundle(
    val stagingDir: Path,
    val stagedLibraries: Map<Path, PathPin.Pinned>,
    val adapterModule: VerifiedAdapterModule,
) {
    val readExecutePaths: Set<Path>
        get() = buildSet {
            add(stagingDir)
            addAll(stagedLibraries.keys)
        }
}

/**
 * Verifies and stages opt-in HotSpot native library bundles (`.so` artifacts + explicit non-open
 * named JPMS guest adapter module) into a broker-owned immutable `0500` directory.
 */
internal object PortalNativeLibraryBundle {
    private const val STAGING_DIR_PREFIX = "mazewall-native-"
    private const val MODE_MASK = 0xFFF
    private const val OCTAL_RADIX = 8
    private const val MODE_0500 = 0b101_000_000
    private const val MODE_GROUP_WRITE = 0x010
    private const val MODE_OTHER_WRITE = 0x002
    private const val MODE_SETUID = 0x800
    private const val MODE_SETGID = 0x400
    private const val FORBIDDEN_FILE_MODE_BITS = MODE_GROUP_WRITE or MODE_OTHER_WRITE or MODE_SETUID or MODE_SETGID

    private val OWNER_RX_PERMS: Set<PosixFilePermission> =
        EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE)
    private val OWNER_RWX_PERMS: Set<PosixFilePermission> =
        EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE)

    fun prepareForSpawn(
        context: BrokerSpawnContext,
        attempt: StartupAttempt,
        ep: io.mazewall.platform.socket.PrivateUnixEndpoint?,
    ): StagedNativeLibraryBundle? =
        context.policy.nativeLibrary?.let { spec ->
            check(ep != null && context.preparer.usesPreExecLandlock) {
                "portal native library bundle requires a pre-exec Landlock direct worker"
            }
            verifyAndStage(spec).also { staged ->
                attempt.attachNativeLibDir(staged.stagingDir)
            }
        }

    /**
     * Verifies every `.so` artifact (path trust, SHA-256 TOCTOU bracket, ELF64 `ET_DYN`, `DT_NEEDED`
     * allowlist closure) and the thin named JPMS adapter JAR (SHA-256 + real `module-info.class`),
     * then stages immutable `0500` copies into a broker-owned `0500` directory.
     */
    fun verifyAndStage(
        spec: PortalNativeLibrarySpec,
        expectedUid: Long = PosixPathTrust.currentUid(),
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
    ): StagedNativeLibraryBundle {
        val adapter = verifyAdapterModule(spec, expectedUid)
        val verifiedSources = spec.immutableLibraries.map { verifyLibraryArtifact(it, spec.immutableAllowedDependencies, expectedUid, expectedMachine) }
        val parent = resolveStagingParent(spec, expectedUid)
        val stagingDir = Files.createTempDirectory(parent, STAGING_DIR_PREFIX, PosixPathTrust.privateDirectoryAttributes())
        val realDir =
            ResourceRetirement.runWithFailureRollback(
                action = {
                    val resolved = stagingDir.toRealPath(NOFOLLOW_LINKS)
                    require(resolved != resolved.root) { "native library staging directory must not be filesystem root" }
                    val stagedPins = LinkedHashMap<Path, PathPin.Pinned>(verifiedSources.size)
                    for ((artifact, sourcePath) in verifiedSources) {
                        val dest = resolved.resolve(artifact.name)
                        Files.copy(sourcePath, dest, StandardCopyOption.REPLACE_EXISTING, NOFOLLOW_LINKS)
                        val destSha = PortalNativeImageAttestation.computeSha256(dest)
                        require(PortalNativeImageAttestation.constantTimeHexEquals(destSha, artifact.normalizedSha256)) {
                            "Staged native library SHA-256 mismatch for ${artifact.name}"
                        }
                        Files.setPosixFilePermissions(dest, OWNER_RX_PERMS)
                        val id = PortalNativeImageAttestation.readIdentity(dest)
                        stagedPins[dest] = PathPin.Pinned(id.dev, id.ino)
                    }
                    // Seal staging directory to 0500 (non-writable) once all verified .so files are pinned.
                    Files.setPosixFilePermissions(resolved, OWNER_RX_PERMS)
                    verifyPinnedStagingDir(resolved, expectedUid)
                    StagedNativeLibraryBundle(
                        stagingDir = resolved,
                        stagedLibraries = java.util.Map.copyOf(stagedPins),
                        adapterModule = adapter,
                    )
                },
                rollback = { attempt { deleteStagedDir(stagingDir) } },
            )
        return realDir
    }

    /** Verifies a broker-owned staging directory is non-symlink, owned by [expectedUid], and mode `0500`. */
    fun verifyPinnedStagingDir(
        dir: Path,
        expectedUid: Long = PosixPathTrust.currentUid(),
    ) {
        val snapshot =
            PosixPathTrust.readSnapshot(dir)
                ?: throw IllegalArgumentException("Cannot stat native library staging directory: $dir")
        require(!snapshot.isSymbolicLink && snapshot.isDirectory) {
            "Native library staging directory must be a non-symlink directory: $dir"
        }
        require(snapshot.uid == expectedUid) {
            "Native library staging directory owner (${snapshot.uid}) does not match expected UID ($expectedUid): $dir"
        }
        val mode = snapshot.mode and MODE_MASK
        require(mode == MODE_0500) {
            "Native library staging directory must have exact mode 0500 (non-writable), got 0${mode.toString(OCTAL_RADIX)}: $dir"
        }
    }

    /**
     * Deletes a broker-owned `0500` staging directory safely without following symlinks.
     * Restores `0700` on the directory itself solely so entries can be unlinked before removal.
     */
    fun deleteStagedDir(dir: Path) {
        if (!Files.exists(dir, NOFOLLOW_LINKS)) return
        require(!Files.isSymbolicLink(dir) && Files.isDirectory(dir, NOFOLLOW_LINKS)) {
            "Refusing to delete non-directory or symlink native library staging path: $dir"
        }
        Files.setPosixFilePermissions(dir, OWNER_RWX_PERMS)
        NoFollowTreeDelete.deleteRecursively(dir)
    }

    internal fun verifyAdapterModule(
        spec: PortalNativeLibrarySpec,
        expectedUid: Long = PosixPathTrust.currentUid(),
    ): VerifiedAdapterModule {
        val realJar = verifyRegularTrustedFile(spec.adapterModuleJar, "native adapter module JAR", expectedUid)
        val before = PortalNativeImageAttestation.readIdentity(realJar)
        val actualSha = PortalNativeImageAttestation.computeSha256(realJar)
        val after = PortalNativeImageAttestation.readIdentity(realJar)
        require(before == after) { "Native adapter module JAR changed during verification (TOCTOU): $realJar" }
        require(PortalNativeImageAttestation.constantTimeHexEquals(actualSha, spec.normalizedAdapterModuleSha256)) {
            "Native adapter module JAR SHA-256 mismatch for $realJar: expected ${spec.normalizedAdapterModuleSha256}, got $actualSha"
        }
        verifyExplicitModuleDescriptor(realJar, spec.adapterModuleName)
        return VerifiedAdapterModule(spec.adapterModuleName, realJar, actualSha, before)
    }

    /**
     * Reads `module-info.class` directly from [jarPath] via `ModuleDescriptor.read(...)`,
     * rejecting missing descriptors, automatic modules, open modules, and name mismatches.
     */
    internal fun verifyExplicitModuleDescriptor(
        jarPath: Path,
        expectedModuleName: String,
    ) {
        ZipFile(jarPath.toFile()).use { zip ->
            val entry = zip.getEntry("module-info.class")
                ?: throw IllegalArgumentException(
                    "Native adapter module JAR must contain an explicit module-info.class: $jarPath",
                )
            val descriptor = zip.getInputStream(entry).use { ModuleDescriptor.read(it) }
            require(!descriptor.isAutomatic) {
                "Native adapter module must be an explicit JPMS module, not automatic: $jarPath"
            }
            require(!descriptor.isOpen) {
                "Native adapter module must not be an open module: ${descriptor.name()} ($jarPath)"
            }
            require(descriptor.name() == expectedModuleName) {
                "Native adapter module-info.class name mismatch: expected '$expectedModuleName', got '${descriptor.name()}' ($jarPath)"
            }
        }
    }

    internal fun verifyLibraryArtifact(
        artifact: PortalNativeLibraryArtifact,
        allowedDependencies: Set<String>,
        expectedUid: Long = PosixPathTrust.currentUid(),
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
    ): Pair<PortalNativeLibraryArtifact, Path> {
        val realPath = verifyRegularTrustedFile(artifact.path, "native library ${artifact.name}", expectedUid)
        val before = PortalNativeImageAttestation.readIdentity(realPath)
        val actualSha = PortalNativeImageAttestation.computeSha256(realPath)
        val after = PortalNativeImageAttestation.readIdentity(realPath)
        require(before == after) { "Native library changed during verification (TOCTOU): $realPath" }
        require(PortalNativeImageAttestation.constantTimeHexEquals(actualSha, artifact.normalizedSha256)) {
            "Native library SHA-256 mismatch for ${artifact.name}: expected ${artifact.normalizedSha256}, got $actualSha"
        }
        val elf =
            ElfDynamicDependencyParser.parse(
                elfFile = realPath,
                expectedMachine = expectedMachine,
                allowedTypes = setOf(ElfDynamicDependencyParser.ET_DYN),
            )
        ElfDynamicDependencyParser.verifyAllowedDependencies(realPath, elf, allowedDependencies)
        return artifact to realPath
    }

    private fun verifyRegularTrustedFile(
        path: Path,
        label: String,
        expectedUid: Long,
    ): Path {
        val rawAbsolute = path.toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(rawAbsolute, label)
        val normalized = rawAbsolute.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalized, label)
        val realPath = normalized.toRealPath(NOFOLLOW_LINKS)
        val snapshot =
            PosixPathTrust.readSnapshot(realPath)
                ?: throw IllegalArgumentException("Cannot stat $label: $realPath")
        require(!snapshot.isSymbolicLink && Files.isRegularFile(realPath, NOFOLLOW_LINKS)) {
            "$label must be a regular non-symlink file: $realPath"
        }
        require(snapshot.uid == expectedUid || snapshot.uid == 0L) {
            "$label owner (${snapshot.uid}) is neither current UID ($expectedUid) nor root: $realPath"
        }
        require((snapshot.mode and FORBIDDEN_FILE_MODE_BITS) == 0) {
            "$label has forbidden writable or setuid/setgid mode bits (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
        }
        require(VerifiedWorkerCache.isTrustedAncestorChain(realPath.parent, expectedUid)) {
            "$label has an untrusted ancestor directory chain: ${realPath.parent}"
        }
        return realPath
    }

    private fun resolveStagingParent(
        spec: PortalNativeLibrarySpec,
        expectedUid: Long,
    ): Path {
        val configured = spec.stagingParentDirectory
        val base =
            if (configured != null) {
                configured.toAbsolutePath()
            } else {
                Path.of(System.getProperty("java.io.tmpdir")).resolve("mazewall-portal-native-$expectedUid")
            }
        require(base.normalize() == base) {
            "Native library stagingParentDirectory must not contain relative traversal segments: $base"
        }
        if (configured == null && !Files.exists(base, NOFOLLOW_LINKS)) {
            Files.createDirectories(base, PosixPathTrust.privateDirectoryAttributes())
        }
        require(VerifiedWorkerCache.isTrustedAncestorChain(base, expectedUid)) {
            "Native library stagingParentDirectory has an untrusted ancestor chain: $base"
        }
        return base
    }
}
