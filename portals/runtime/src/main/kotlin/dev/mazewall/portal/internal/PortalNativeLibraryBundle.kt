// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.platform.subprocess.NoFollowTreeDelete
import dev.mazewall.portal.PortalNativeAdapterModule
import dev.mazewall.portal.PortalNativeLibraryArtifact
import dev.mazewall.portal.PortalNativeLibrarySpec
import dev.mazewall.portal.spi.ClasspathTrustContext
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import dev.mazewall.portal.spi.UserPrivateGroupTrust
import java.io.IOException
import java.lang.module.FindException
import java.lang.module.InvalidModuleDescriptorException
import java.lang.module.ModuleDescriptor
import java.lang.module.ModuleFinder
import java.nio.ByteBuffer
import java.nio.channels.SeekableByteChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.util.EnumSet
import java.util.Locale
import java.util.zip.ZipEntry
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
    val adapterModules: List<VerifiedAdapterModule>,
) {
    val adapterModule: VerifiedAdapterModule
        get() = adapterModules.first()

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
    internal const val STAGED_ADAPTER_JAR_NAME = "adapter.jar"
    private const val STAGING_DIR_PREFIX = "mazewall-native-"
    private const val ROOT_MODULE_INFO_ENTRY = "module-info.class"
    private const val META_INF_VERSIONS_PREFIX = "meta-inf/versions/"
    private const val MIN_JPMS_RELEASE = 9
    private const val COPY_BUFFER_BYTES = 8_192
    private const val MODE_MASK = 0xFFF
    private const val OCTAL_RADIX = 8
    private const val MODE_0400 = 0b100_000_000
    private const val MODE_0500 = 0b101_000_000
    private val CANONICAL_VERSIONED_MODULE_INFO = Regex("^META-INF/versions/([1-9][0-9]*)/module-info\\.class$")

    private val OWNER_RX_PERMS: Set<PosixFilePermission> =
        EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_EXECUTE)
    private val OWNER_RWX_PERMS: Set<PosixFilePermission> =
        EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE)

    fun prepareForSpawn(
        context: BrokerSpawnContext,
        attempt: StartupAttempt,
        ep: dev.mazewall.platform.socket.PrivateUnixEndpoint?,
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
     * Stages every `.so` artifact and the thin named JPMS adapter JAR into a broker-owned `0700`
     * staging directory, seals `.so` copies to `0500` and `adapter.jar` to `0400` **before**
     * verifying SHA-256, ELF64 `ET_DYN`/`DT_NEEDED` allowlist, and Multi-Release JAR module
     * descriptors strictly on the sealed copies, then seals the staging directory to `0500`.
     */
    fun verifyAndStage(
        spec: PortalNativeLibrarySpec,
        expectedUid: Long = PosixPathTrust.currentUid(),
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
        trust: ClasspathTrustContext = defaultTrustContext(expectedUid),
    ): StagedNativeLibraryBundle {
        val trustedAdapters =
            spec.adapterModules.map { adapter ->
                adapter to verifyRegularTrustedFile(adapter.jarPath, "native adapter module JAR ${adapter.moduleName}", expectedUid, trust)
            }
        val trustedLibraries =
            spec.libraries.map { artifact ->
                artifact to verifyRegularTrustedFile(artifact.path, "native library ${artifact.name}", expectedUid, trust)
            }
        val parent = PortalCachePaths.defaultNativeStagingParent(spec.stagingParentDirectory, expectedUid)
        val stagingDir = Files.createTempDirectory(parent, STAGING_DIR_PREFIX, PosixPathTrust.privateDirectoryAttributes())
        return ResourceRetirement.runWithFailureRollback(
            action = {
                val resolved = stagingDir.toRealPath(NOFOLLOW_LINKS)
                require(resolved != resolved.root) { "native library staging directory must not be filesystem root" }
                val stagedPins = LinkedHashMap<Path, PathPin.Pinned>(trustedLibraries.size)
                for ((artifact, sourcePath) in trustedLibraries) {
                    val (dest, pin) =
                        stageTrustedLibrary(
                            stagingDir = resolved,
                            artifact = artifact,
                            trustedSource = sourcePath,
                            allowedDependencies = spec.allowedDependencies,
                            expectedUid = expectedUid,
                            expectedMachine = expectedMachine,
                        )
                    stagedPins[dest] = pin
                }
                val stagedAdapters =
                    trustedAdapters.mapIndexed { index, (adapter, sourcePath) ->
                        stageTrustedAdapterModule(
                            stagingDir = resolved,
                            adapter = adapter,
                            trustedSource = sourcePath,
                            stagedFileName = stagedAdapterFileName(index),
                            expectedUid = expectedUid,
                        )
                    }
                // Seal staging directory to 0500 (non-writable) once all verified artifacts are pinned.
                Files.setPosixFilePermissions(resolved, OWNER_RX_PERMS)
                verifyPinnedStagingDir(resolved, expectedUid)
                for (stagedAdapter in stagedAdapters) {
                    verifySealedStagedFile(
                        stagedAdapter.jarPath,
                        expectedUid,
                        MODE_0400,
                        stagedAdapter.identity,
                        "staged native adapter module JAR ${stagedAdapter.moduleName}",
                    )
                }
                for ((dest, pin) in stagedPins) {
                    verifySealedStagedFile(
                        dest,
                        expectedUid,
                        MODE_0500,
                        FileIdentity(pin.device, pin.inode),
                        "staged native library ${dest.fileName}",
                    )
                }
                StagedNativeLibraryBundle(
                    stagingDir = resolved,
                    stagedLibraries = java.util.Map.copyOf(stagedPins),
                    adapterModules = java.util.List.copyOf(stagedAdapters),
                )
            },
            rollback = { attempt { deleteStagedDir(stagingDir) } },
        )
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

    internal fun stageAndVerifyLibrary(
        stagingDir: Path,
        artifact: PortalNativeLibraryArtifact,
        allowedDependencies: Set<String>,
        expectedUid: Long = PosixPathTrust.currentUid(),
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
        trust: ClasspathTrustContext = defaultTrustContext(expectedUid),
    ): Pair<Path, PathPin.Pinned> {
        val trustedSource = verifyRegularTrustedFile(artifact.path, "native library ${artifact.name}", expectedUid, trust)
        return stageTrustedLibrary(stagingDir, artifact, trustedSource, allowedDependencies, expectedUid, expectedMachine)
    }

    internal fun stageAndVerifyAdapterModule(
        stagingDir: Path,
        spec: PortalNativeLibrarySpec,
        expectedUid: Long = PosixPathTrust.currentUid(),
        trust: ClasspathTrustContext = defaultTrustContext(expectedUid),
    ): VerifiedAdapterModule {
        val primary = spec.adapterModules.first()
        val trustedSource = verifyRegularTrustedFile(primary.jarPath, "native adapter module JAR ${primary.moduleName}", expectedUid, trust)
        return stageTrustedAdapterModule(stagingDir, primary, trustedSource, STAGED_ADAPTER_JAR_NAME, expectedUid)
    }

    /**
     * Validates every `module-info.class` entry in [jarPath] (root and all `META-INF/versions/<N>/`
     * entries, rejecting odd casing, path smuggling, duplicates, and malformed descriptors) AND
     * verifies JDK 25 `ModuleFinder.of(jarPath)` resolves a single explicit non-open module
     * matching [expectedModuleName].
     */
    internal fun verifyExplicitModuleDescriptor(
        jarPath: Path,
        expectedModuleName: String,
        displayPath: Path = jarPath,
    ) {
        scanAllZipModuleDescriptors(jarPath, expectedModuleName, displayPath)
        verifyResolvedModuleFinderDescriptor(jarPath, expectedModuleName, displayPath)
    }

    private fun stagedAdapterFileName(index: Int): String = if (index == 0) STAGED_ADAPTER_JAR_NAME else "adapter-$index.jar"

    private fun stageTrustedLibrary(
        stagingDir: Path,
        artifact: PortalNativeLibraryArtifact,
        trustedSource: Path,
        allowedDependencies: Set<String>,
        expectedUid: Long,
        expectedMachine: Int,
    ): Pair<Path, PathPin.Pinned> {
        val dest = stagingDir.resolve(artifact.name)
        require(dest.parent == stagingDir && !Files.exists(dest, NOFOLLOW_LINKS)) {
            "Staged native library destination already exists or escapes staging directory: ${artifact.path}"
        }
        copyRegularFileNoFollow(trustedSource, dest)
        Files.setPosixFilePermissions(dest, OWNER_RX_PERMS)
        val label = "staged native library ${artifact.name}"
        val identity = readVerifiedSealedFileIdentity(dest, expectedUid, MODE_0500, label)
        val actualSha = PortalNativeImageAttestation.computeSha256(dest)
        require(PortalNativeImageAttestation.constantTimeHexEquals(actualSha, artifact.normalizedSha256)) {
            "Native library SHA-256 mismatch for ${artifact.name} (${artifact.path}): expected ${artifact.normalizedSha256}, got $actualSha"
        }
        val elf =
            ElfDynamicDependencyParser.parse(
                elfFile = dest,
                expectedMachine = expectedMachine,
                allowedTypes = setOf(ElfDynamicDependencyParser.ET_DYN),
                displayPath = artifact.path,
            )
        ElfDynamicDependencyParser.verifyAllowedDependencies(artifact.path, elf, allowedDependencies)
        verifySealedStagedFile(dest, expectedUid, MODE_0500, identity, label)
        return dest to PathPin.Pinned(identity.dev, identity.ino)
    }

    private fun stageTrustedAdapterModule(
        stagingDir: Path,
        adapter: PortalNativeAdapterModule,
        trustedSource: Path,
        stagedFileName: String,
        expectedUid: Long,
    ): VerifiedAdapterModule {
        val stagedAdapter = stagingDir.resolve(stagedFileName)
        require(stagedAdapter.parent == stagingDir && !Files.exists(stagedAdapter, NOFOLLOW_LINKS)) {
            "Staged native adapter module JAR destination already exists for ${adapter.jarPath}"
        }
        copyRegularFileNoFollow(trustedSource, stagedAdapter)
        Files.setPosixFilePermissions(stagedAdapter, PosixPathTrust.READ_ONLY_OWNER_FILE_PERMISSIONS)
        val label = "staged native adapter module JAR ${adapter.moduleName}"
        val identity = readVerifiedSealedFileIdentity(stagedAdapter, expectedUid, MODE_0400, label)
        val actualSha = PortalNativeImageAttestation.computeSha256(stagedAdapter)
        require(PortalNativeImageAttestation.constantTimeHexEquals(actualSha, adapter.normalizedSha256)) {
            "Native adapter module JAR SHA-256 mismatch for ${adapter.jarPath}: expected ${adapter.normalizedSha256}, got $actualSha"
        }
        verifyExplicitModuleDescriptor(stagedAdapter, adapter.moduleName, displayPath = adapter.jarPath)
        verifySealedStagedFile(stagedAdapter, expectedUid, MODE_0400, identity, label)
        return VerifiedAdapterModule(adapter.moduleName, stagedAdapter, actualSha, identity)
    }

    private fun copyRegularFileNoFollow(
        source: Path,
        dest: Path,
    ) {
        Files.newInputStream(source, NOFOLLOW_LINKS).use { input ->
            Files
                .newByteChannel(
                    dest,
                    setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, NOFOLLOW_LINKS),
                    PosixPathTrust.privateFileAttributes(),
                ).use { channel ->
                    val buffer = ByteArray(COPY_BUFFER_BYTES)
                    while (true) {
                        val read = input.read(buffer)
                        if (read < 0) break
                        writeFully(channel, buffer, read)
                    }
                }
        }
    }

    private fun writeFully(
        channel: SeekableByteChannel,
        buffer: ByteArray,
        length: Int,
    ) {
        val chunk = ByteBuffer.wrap(buffer, 0, length)
        while (chunk.hasRemaining()) {
            channel.write(chunk)
        }
    }

    private fun readVerifiedSealedFileIdentity(
        path: Path,
        expectedUid: Long,
        expectedMode: Int,
        label: String,
    ): FileIdentity {
        val attrs =
            Files.readAttributes(path, "unix:dev,ino,uid,mode,nlink,isRegularFile,isSymbolicLink", NOFOLLOW_LINKS)
        val isSymlink = attrs.getValue("isSymbolicLink") as Boolean
        val isRegular = attrs.getValue("isRegularFile") as Boolean
        val nlink = (attrs.getValue("nlink") as Number).toInt()
        val mode = (attrs.getValue("mode") as Number).toInt() and MODE_MASK
        val uid = (attrs.getValue("uid") as Number).toLong()
        require(!isSymlink && isRegular) { "$label must be a regular non-symlink file: $path" }
        require(nlink == 1) { "$label must not have multiple hardlinks (nlink=$nlink): $path" }
        require(uid == expectedUid) { "$label owner ($uid) does not match expected UID ($expectedUid): $path" }
        require(mode == expectedMode) {
            "$label must have exact mode 0${expectedMode.toString(OCTAL_RADIX)}, got 0${mode.toString(OCTAL_RADIX)}: $path"
        }
        return FileIdentity(
            dev = (attrs.getValue("dev") as Number).toLong(),
            ino = (attrs.getValue("ino") as Number).toLong(),
        )
    }

    private fun verifySealedStagedFile(
        path: Path,
        expectedUid: Long,
        expectedMode: Int,
        expectedIdentity: FileIdentity,
        label: String,
    ) {
        val current = readVerifiedSealedFileIdentity(path, expectedUid, expectedMode, label)
        require(current == expectedIdentity) {
            "$label identity changed during staging verification (TOCTOU): $path"
        }
    }

    private fun scanAllZipModuleDescriptors(
        jarPath: Path,
        expectedModuleName: String,
        displayPath: Path,
    ) {
        val seenDescriptorPaths = HashSet<String>()
        try {
            ZipFile(jarPath.toFile()).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (!isModuleDescriptorCandidate(entry.name)) continue
                    validateModuleDescriptorEntry(zip, entry, displayPath, expectedModuleName, seenDescriptorPaths)
                }
            }
        } catch (e: IOException) {
            throw IllegalArgumentException("Failed to read native adapter module JAR: $displayPath", e)
        }
        require(seenDescriptorPaths.isNotEmpty()) {
            "Native adapter module JAR must contain an explicit module-info.class: $displayPath"
        }
    }

    private fun isModuleDescriptorCandidate(entryName: String): Boolean {
        val slashNormalized = entryName.replace('\\', '/')
        val lowerTrimmed = slashNormalized.trimStart('/').trimEnd('/').lowercase(Locale.ROOT)
        val collapsed = collapseRelativeSegments(lowerTrimmed)
        return isRootOrVersionedModuleInfo(lowerTrimmed) || isRootOrVersionedModuleInfo(collapsed)
    }

    private fun isRootOrVersionedModuleInfo(normalizedLowerPath: String): Boolean =
        normalizedLowerPath == ROOT_MODULE_INFO_ENTRY ||
            (normalizedLowerPath.startsWith(META_INF_VERSIONS_PREFIX) && normalizedLowerPath.endsWith("/$ROOT_MODULE_INFO_ENTRY"))

    private fun collapseRelativeSegments(path: String): String {
        val stack = ArrayDeque<String>()
        for (segment in path.split('/')) {
            when (segment) {
                "", "." -> Unit
                ".." -> if (stack.isNotEmpty()) stack.removeLast()
                else -> stack.addLast(segment)
            }
        }
        return stack.joinToString("/")
    }

    private fun validateModuleDescriptorEntry(
        zip: ZipFile,
        entry: ZipEntry,
        jarPath: Path,
        expectedModuleName: String,
        seenDescriptorPaths: MutableSet<String>,
    ) {
        val entryName = entry.name
        require(!entry.isDirectory) {
            "Native adapter module JAR must not contain directory module-info entry '$entryName': $jarPath"
        }
        require(isCanonicalModuleDescriptorPath(entryName)) {
            "Native adapter module JAR contains non-canonical module-info entry '$entryName': $jarPath"
        }
        require(seenDescriptorPaths.add(entryName)) {
            "Native adapter module JAR contains duplicate module-info entry '$entryName': $jarPath"
        }
        val descriptor =
            try {
                zip.getInputStream(entry).use { ModuleDescriptor.read(it) }
            } catch (e: InvalidModuleDescriptorException) {
                throw IllegalArgumentException(
                    "Native adapter module JAR contains malformed module-info entry '$entryName': $jarPath",
                    e,
                )
            } catch (e: IOException) {
                throw IllegalArgumentException(
                    "Failed to read module-info entry '$entryName' in native adapter module JAR: $jarPath",
                    e,
                )
            }
        requireValidExplicitDescriptor(descriptor, expectedModuleName, "$entryName in $jarPath")
    }

    private fun isCanonicalModuleDescriptorPath(entryName: String): Boolean =
        entryName == ROOT_MODULE_INFO_ENTRY ||
            CANONICAL_VERSIONED_MODULE_INFO
                .matchEntire(entryName)
                ?.groupValues
                ?.get(1)
                ?.toIntOrNull()
                ?.let { it >= MIN_JPMS_RELEASE } == true

    private fun verifyResolvedModuleFinderDescriptor(
        jarPath: Path,
        expectedModuleName: String,
        displayPath: Path,
    ) {
        val references =
            try {
                ModuleFinder.of(jarPath).findAll()
            } catch (e: FindException) {
                throw IllegalArgumentException(
                    "JDK ModuleFinder failed to resolve native adapter module JAR: $displayPath",
                    e,
                )
            } catch (e: InvalidModuleDescriptorException) {
                throw IllegalArgumentException(
                    "JDK ModuleFinder rejected malformed descriptor in native adapter module JAR: $displayPath",
                    e,
                )
            }
        val reference =
            requireNotNull(references.singleOrNull()) {
                "JDK ModuleFinder did not resolve a single module descriptor for native adapter module JAR " +
                    "(found ${references.size}): $displayPath"
            }
        requireValidExplicitDescriptor(reference.descriptor(), expectedModuleName, "ModuleFinder($displayPath)")
    }

    private fun requireValidExplicitDescriptor(
        descriptor: ModuleDescriptor,
        expectedModuleName: String,
        source: String,
    ) {
        require(!descriptor.isAutomatic) {
            "Native adapter module must be an explicit JPMS module, not automatic: $source"
        }
        require(!descriptor.isOpen) {
            "Native adapter module must not be an open module: ${descriptor.name()} ($source)"
        }
        require(descriptor.name() == expectedModuleName) {
            "Native adapter module-info.class name mismatch: expected '$expectedModuleName', got '${descriptor.name()}' ($source)"
        }
    }

    private fun defaultTrustContext(expectedUid: Long): ClasspathTrustContext =
        if (expectedUid == PosixPathTrust.currentUid()) {
            ClasspathTrustContext.currentProcess()
        } else {
            ClasspathTrustContext(
                currentUid = expectedUid,
                currentGid = -1L,
                isSingleMemberUpg = false,
                hasNoPosixAccessAcl = { false },
            )
        }

    private fun verifyRegularTrustedFile(
        path: Path,
        label: String,
        expectedUid: Long,
        trust: ClasspathTrustContext,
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
        val permissions = snapshot.mode and PosixPathTrust.PERMISSION_MASK
        require((permissions and PosixPathTrust.OTHERS_WRITE_BIT) == 0) {
            "$label must not be world-writable (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
        }
        require((snapshot.mode and PosixPathTrust.SETUID_OR_SETGID_MASK) == 0) {
            "$label must not have setuid or setgid bits set (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
        }
        require(snapshot.uid == expectedUid || snapshot.uid == 0L) {
            "$label owner (${snapshot.uid}) is neither current UID ($expectedUid) nor root: $realPath"
        }
        if ((permissions and PosixPathTrust.GROUP_WRITE_BIT) != 0) {
            require(UserPrivateGroupTrust.isTrustedUpgGroupWritable(realPath, snapshot, trust)) {
                "$label has forbidden group-writable mode bits outside a single-member UPG (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
            }
        }
        require(UserPrivateGroupTrust.isTrustedClasspathAncestorChain(realPath.parent, trust)) {
            "$label has an untrusted ancestor directory chain: ${realPath.parent}"
        }
        return realPath
    }

    internal fun resolveStagingParent(
        spec: PortalNativeLibrarySpec,
        expectedUid: Long,
        tmpDir: Path = Path.of(System.getProperty("java.io.tmpdir")),
    ): Path =
        PortalCachePaths.resolveNativeStagingParent(
            configured = spec.stagingParentDirectory,
            tmpDir = tmpDir,
            expectedUid = expectedUid,
        )
}
