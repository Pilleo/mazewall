// @ref: docs/architecture/portals.md
package dev.mazewall.portal.internal

import dev.mazewall.enforcer.api.PathPin
import dev.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import dev.mazewall.enforcer.api.PreExecLandlockLaunchResult
import dev.mazewall.enforcer.api.PreExecLandlockLauncher
import dev.mazewall.ffi.networking.SeqpacketSocket
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.FdOwnership
import dev.mazewall.platform.fd.FdState
import dev.mazewall.platform.fd.FileDescriptor
import dev.mazewall.platform.fd.FileDescriptorRole
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.fd.close
import dev.mazewall.platform.socket.StrictUtf8
import dev.mazewall.platform.subprocess.ElfDynamicDependencies
import dev.mazewall.platform.subprocess.ElfDynamicDependencyParser
import dev.mazewall.portal.PortalNativeImageSpec
import dev.mazewall.portal.PortalRuntimeLimits
import dev.mazewall.portal.normalizeSha256Digest
import dev.mazewall.portal.spi.ClasspathTrustContext
import dev.mazewall.portal.spi.FileIdentity
import dev.mazewall.portal.spi.PortalNativeImageElfCheck
import dev.mazewall.portal.spi.PosixPathTrust
import dev.mazewall.portal.spi.RawPortalClasspathValidation
import dev.mazewall.portal.spi.UserPrivateGroupTrust
import dev.mazewall.portal.spi.schema.PortalWireSchema
import java.io.IOException
import java.nio.charset.CharacterCodingException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.HexFormat

internal data class VerifiedNativeImage(
    val path: Path,
    val sha256: String,
    val dev: Long,
    val ino: Long,
) {
    val pathPin: PathPin.Pinned get() = PathPin.Pinned(dev, ino)
}

internal data class NativeImageLaunchResult(
    val launch: PreExecLandlockLaunchResult,
    val brokerSocket: FileDescriptor<FileDescriptorRole.UnixSocket, FdState.Open, FdOwnership.Owned>,
    val verifiedBinary: VerifiedNativeImage,
)

internal data class NativeImagePrepareOptions(
    val maxOpenFiles: Int? = null,
    val auditGroup: String = "native-image",
    val expectedSchemaFingerprint: String? = null,
)

/**
 * Attests and launches static GraalVM Native Image portal workers (`PortalNativeWorkerMain`)
 * over an anonymous FD-3 `AF_UNIX` socketpair under inherited pre-exec Landlock (`ProcAccess.NONE`)
 * and strict W^X Seccomp (`allowMmapExec = false`).
 */
internal object PortalNativeImageAttestation {
    private const val EXPECTED_INHERITED_FD = "3"
    private const val MODE_MASK = 0xFFF
    private const val OCTAL_RADIX = 8
    private const val MAX_DIGEST_FILE_BYTES = 4_096
    private val DIGEST_FILE_LINE_REGEX: Regex = Regex("^([0-9a-fA-F]{64})(?: [ *]([^/\\\\\\r\\n\\u0000]+))?$")

    internal val ALLOWED_STANDARD_INTERPRETERS: Set<String> = PortalNativeImageElfCheck.ALLOWED_STANDARD_INTERPRETERS

    internal val BASELINE_NATIVE_IMAGE_DEPENDENCIES: Set<String> = PortalNativeImageElfCheck.BASELINE_NATIVE_IMAGE_DEPENDENCIES

    internal fun readTrustedDigestFile(
        binaryPath: Path,
        digestFile: Path,
        trustContext: ClasspathTrustContext = ClasspathTrustContext.currentProcess(),
    ): String {
        val expectedFileName = validateDigestBinaryPath(binaryPath)
        val realDigest = validateTrustedDigestPath(digestFile, trustContext)
        val before = readIdentity(realDigest)
        val rawBytes = readBoundedFileBytes(realDigest, MAX_DIGEST_FILE_BYTES)
        val after = readIdentity(realDigest)
        require(before == after) {
            "Native image digest file changed during read (TOCTOU): $realDigest"
        }
        val content =
            try {
                StrictUtf8.decode(rawBytes)
            } catch (invalid: CharacterCodingException) {
                throw IllegalArgumentException("Native image digest file is not valid UTF-8: $realDigest", invalid)
            }
        val singleLine =
            when {
                content.endsWith("\r\n") -> content.dropLast(2)
                content.endsWith("\n") -> content.dropLast(1)
                else -> content
            }
        val match =
            DIGEST_FILE_LINE_REGEX.matchEntire(singleLine)
                ?: throw IllegalArgumentException(
                    "Native image digest file must contain a single valid SHA-256 line " +
                        "(64 hex chars or sha256sum basename): $realDigest",
                )
        val rawDigest = match.groupValues[1]
        val declaredFileName = match.groups[2]?.value
        if (declaredFileName != null) {
            require(declaredFileName != "." && declaredFileName != ".." && declaredFileName == expectedFileName) {
                "Native image digest file target '$declaredFileName' does not match binary filename '$expectedFileName': $realDigest"
            }
        }
        return normalizeSha256Digest(rawDigest, "PortalNativeImageSpec.sha256")
    }

    private fun validateDigestBinaryPath(binaryPath: Path): String {
        require(binaryPath.toString().indexOf('\u0000') < 0) {
            "PortalNativeImageSpec.binaryPath must not contain NUL bytes"
        }
        require(binaryPath.isAbsolute) {
            "PortalNativeImageSpec.binaryPath must be an absolute path: $binaryPath"
        }
        RawPortalClasspathValidation.requireNoSymlinkChain(binaryPath, "native image binary")
        val normalizedBinary = binaryPath.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalizedBinary, "native image binary")
        val fileName =
            requireNotNull(normalizedBinary.fileName) {
                "PortalNativeImageSpec.binaryPath must name a file: $binaryPath"
            }.toString()
        require(fileName.isNotEmpty() && fileName != "." && fileName != ".." && '/' !in fileName && '\\' !in fileName) {
            "PortalNativeImageSpec.binaryPath must name a valid file: $binaryPath"
        }
        return fileName
    }

    private fun validateTrustedDigestPath(
        digestFile: Path,
        trustContext: ClasspathTrustContext,
    ): Path {
        require(digestFile.toString().indexOf('\u0000') < 0) {
            "Native image digest file path must not contain NUL bytes"
        }
        require(digestFile.isAbsolute) {
            "Native image digest file must be an absolute path: $digestFile"
        }
        RawPortalClasspathValidation.requireNoSymlinkChain(digestFile, "native image digest file")
        val normalized = digestFile.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalized, "native image digest file")
        val realDigest =
            try {
                normalized.toRealPath(NOFOLLOW_LINKS)
            } catch (ioe: IOException) {
                throw IllegalArgumentException("Cannot resolve native image digest file: $normalized", ioe)
            }
        val snapshot =
            PosixPathTrust.readSnapshot(realDigest)
                ?: throw IllegalArgumentException("Cannot stat native image digest file: $realDigest")
        require(!snapshot.isSymbolicLink && Files.isRegularFile(realDigest, NOFOLLOW_LINKS)) {
            "Native image digest file must be a regular non-symlink file: $realDigest"
        }
        val permissions = snapshot.mode and PosixPathTrust.PERMISSION_MASK
        require((permissions and PosixPathTrust.OTHERS_WRITE_BIT) == 0) {
            "Native image digest file must not be world-writable (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realDigest"
        }
        require((snapshot.mode and PosixPathTrust.SETUID_OR_SETGID_MASK) == 0) {
            "Native image digest file must not have setuid or setgid bits set (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realDigest"
        }
        require(snapshot.uid == trustContext.currentUid || snapshot.uid == PosixPathTrust.ROOT_UID) {
            "Native image digest file owner (${snapshot.uid}) is neither current UID (${trustContext.currentUid}) nor root: $realDigest"
        }
        if ((permissions and PosixPathTrust.GROUP_WRITE_BIT) != 0) {
            require(UserPrivateGroupTrust.isTrustedUpgGroupWritable(realDigest, snapshot, trustContext)) {
                "Native image digest file has forbidden group-writable mode bits outside a single-member UPG " +
                    "(0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realDigest"
            }
        }
        require(UserPrivateGroupTrust.isTrustedClasspathAncestorChain(realDigest.parent, trustContext)) {
            "Native image digest file has an untrusted ancestor directory chain: ${realDigest.parent}"
        }
        return realDigest
    }

    private fun readBoundedFileBytes(
        path: Path,
        maxBytes: Int,
    ): ByteArray {
        val reportedSize = Files.readAttributes(path, BasicFileAttributes::class.java, NOFOLLOW_LINKS).size()
        require(reportedSize <= maxBytes.toLong()) {
            "Native image digest file exceeds $maxBytes bytes ($reportedSize bytes): $path"
        }
        val buffer = ByteArray(maxBytes + 1)
        var total = 0
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            while (total < buffer.size) {
                val read = input.read(buffer, total, buffer.size - total)
                if (read < 0) break
                total += read
            }
        }
        require(total <= maxBytes) {
            "Native image digest file exceeds $maxBytes bytes: $path"
        }
        return if (total == buffer.size) buffer else buffer.copyOf(total)
    }

    fun verifyBinary(
        spec: PortalNativeImageSpec,
        expectedUid: Long = PosixPathTrust.currentUid(),
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
        allowedDependencies: Set<String> = BASELINE_NATIVE_IMAGE_DEPENDENCIES + spec.allowedDependencies,
        trustContext: ClasspathTrustContext = defaultTrustContext(expectedUid),
    ): VerifiedNativeImage {
        val rawAbsolute = spec.binaryPath.toAbsolutePath()
        RawPortalClasspathValidation.requireNoSymlinkChain(rawAbsolute, "native image binary")
        val normalized = rawAbsolute.normalize()
        RawPortalClasspathValidation.requireNoSymlinkChain(normalized, "native image binary")
        val realPath = normalized.toRealPath(NOFOLLOW_LINKS)
        val snapshot =
            PosixPathTrust.readSnapshot(realPath)
                ?: throw IllegalArgumentException("Cannot stat native image binary: $realPath")
        require(!snapshot.isSymbolicLink && Files.isRegularFile(realPath, NOFOLLOW_LINKS)) {
            "Native image binary must be a regular non-symlink file: $realPath"
        }
        val permissions = snapshot.mode and PosixPathTrust.PERMISSION_MASK
        require((permissions and PosixPathTrust.OTHERS_WRITE_BIT) == 0) {
            "Native image binary must not be world-writable (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
        }
        require((snapshot.mode and PosixPathTrust.SETUID_OR_SETGID_MASK) == 0) {
            "Native image binary must not have setuid or setgid bits set (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
        }
        require(snapshot.uid == expectedUid || snapshot.uid == 0L) {
            "Native image binary owner (${snapshot.uid}) is neither current UID ($expectedUid) nor root: $realPath"
        }
        if ((permissions and PosixPathTrust.GROUP_WRITE_BIT) != 0) {
            require(UserPrivateGroupTrust.isTrustedUpgGroupWritable(realPath, snapshot, trustContext)) {
                "Native image binary has forbidden group-writable mode bits outside a single-member UPG " +
                    "(0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
            }
        }
        require(UserPrivateGroupTrust.isTrustedClasspathAncestorChain(realPath.parent, trustContext)) {
            "Native image binary has an untrusted ancestor directory chain: ${realPath.parent}"
        }
        val before = readIdentity(realPath)
        val actualSha = computeSha256(realPath)
        val afterSha = readIdentity(realPath)
        require(before == afterSha) {
            "Native image binary changed during SHA-256 verification (TOCTOU): $realPath"
        }
        require(constantTimeHexEquals(actualSha, spec.normalizedSha256)) {
            "Native image binary SHA-256 mismatch for $realPath: expected ${spec.normalizedSha256}, got $actualSha"
        }
        val elf = ElfDynamicDependencyParser.parse(realPath, expectedMachine = expectedMachine)
        val afterElf = readIdentity(realPath)
        require(before == afterElf) {
            "Native image binary changed during ELF verification (TOCTOU): $realPath"
        }
        verifyElfRuntimeSurface(realPath, elf, allowedDependencies)
        return VerifiedNativeImage(realPath, actualSha, before.dev, before.ino)
    }

    internal fun verifyElfRuntimeSurface(
        elfFile: Path,
        elf: ElfDynamicDependencies,
        allowedDependencies: Set<String> = BASELINE_NATIVE_IMAGE_DEPENDENCIES,
    ) {
        PortalNativeImageElfCheck.verifyElfRuntimeSurface(elfFile, elf, allowedDependencies)
    }

    fun buildCommand(
        binaryPath: Path,
        spec: PortalNativeImageSpec,
        limits: PortalRuntimeLimits,
        landlockCanary: Path?,
        allowScratchWrites: Boolean,
        auditCanary: Path? = null,
        logSeccompDenials: Boolean = false,
        maxOpenFiles: Int? = null,
        expectedSchemaFingerprint: String? = null,
    ): List<String> =
        buildList {
            add(binaryPath.toString())
            add("--inherited-fd")
            add(EXPECTED_INHERITED_FD)
            add("--max-request-bytes")
            add(limits.maxRequestBytes.toString())
            add("--max-response-bytes")
            add(limits.maxResponseBytes.toString())
            add("--max-capabilities")
            add(limits.maxCapabilities.toString())
            add("--idle-timeout-ms")
            add(spec.idleTimeout.toMillis().toString())
            if (landlockCanary != null) {
                add("--landlock-canary")
                add(landlockCanary.toString())
            }
            if (auditCanary != null) {
                add("--audit-canary")
                add(auditCanary.toString())
            }
            if (logSeccompDenials) {
                add("--log-seccomp-denials")
            }
            if (maxOpenFiles != null) {
                require(maxOpenFiles > 0) { "maxOpenFiles must be positive: $maxOpenFiles" }
                add("--max-open-files")
                add(maxOpenFiles.toString())
            }
            if (allowScratchWrites) {
                add("--allow-scratch-writes")
            }
            if (spec.isolatePerCall) {
                add("--isolate-per-call")
            }
            if (expectedSchemaFingerprint != null) {
                require(PortalWireSchema.isValidFingerprint(expectedSchemaFingerprint)) {
                    "expectedSchemaFingerprint must match sha256:<64 lowercase hex>: '$expectedSchemaFingerprint'"
                }
                add("--expected-schema-fingerprint")
                add(expectedSchemaFingerprint)
            }
        }

    fun startNativeWorker(
        spec: PortalNativeImageSpec,
        limits: PortalRuntimeLimits,
        workingDir: Path,
        landlockCanary: Path?,
        scratchDir: Path?,
        logNewExec: Boolean,
        auditCanary: Path? = null,
        logSeccompDenials: Boolean = false,
        maxOpenFiles: Int? = null,
        expectedSchemaFingerprint: String? = null,
    ): NativeImageLaunchResult {
        val verified = verifyBinary(spec)
        val command =
            buildCommand(
                binaryPath = verified.path,
                spec = spec,
                limits = limits,
                landlockCanary = landlockCanary,
                allowScratchWrites = scratchDir != null,
                auditCanary = auditCanary,
                logSeccompDenials = logSeccompDenials,
                maxOpenFiles = maxOpenFiles,
                expectedSchemaFingerprint = expectedSchemaFingerprint,
            )
        val engine = LinuxNative.snapshot()
        val pair = SeqpacketSocket.createStreamPair(engine)
        val brokerFd = pair.first
        val workerFd = pair.second
        val launch =
            ResourceRetirement.runWithRollback(
                action = {
                    PreExecLandlockLauncher.start(
                        PreExecLandlockLaunchRequest(
                            command = command,
                            workingDir = workingDir,
                            readOnlyPaths = setOf(verified.path),
                            readWritePaths = scratchDir?.let(::setOf).orEmpty(),
                            environment = emptyMap(),
                            redirectErrorStream = true,
                            logNewExec = logNewExec,
                            inheritedFd3 = workerFd,
                            pinnedReadOnlyPaths = mapOf(verified.path to verified.pathPin),
                        ),
                    )
                },
                rollback = {
                    if (brokerFd.isLiveForIo()) {
                        brokerFd.close(engine.fileSystem)
                    }
                },
            )
        return NativeImageLaunchResult(launch, brokerFd, verified)
    }

    internal fun computeSha256(path: Path): String {
        val digest = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, NOFOLLOW_LINKS).use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val read = input.read(buf)
                if (read < 0) break
                digest.update(buf, 0, read)
            }
        }
        return HexFormat.of().formatHex(digest.digest())
    }

    internal fun readIdentity(path: Path): FileIdentity {
        val attrs = Files.readAttributes(path, "unix:dev,ino", NOFOLLOW_LINKS)
        return FileIdentity(
            dev = (attrs.getValue("dev") as Number).toLong(),
            ino = (attrs.getValue("ino") as Number).toLong(),
        )
    }

    internal fun constantTimeHexEquals(
        actual: String,
        expected: String,
    ): Boolean = MessageDigest.isEqual(actual.toByteArray(Charsets.US_ASCII), expected.toByteArray(Charsets.US_ASCII))

    internal fun awaitStdoutReady(
        pump: PortalWorkerOutput,
        process: PortalWorkerLaunchHandle,
        deadline: dev.mazewall.platform.lifecycle.Deadline,
        active: () -> Boolean,
    ) {
        val remainingMs = deadline.remainingMillis().coerceAtLeast(1).toLong()
        check(pump.ready.await(remainingMs, java.util.concurrent.TimeUnit.MILLISECONDS)) {
            "native portal worker timed out before emitting READY"
        }
        check(pump.readinessObserved) { "native portal worker exited before emitting READY" }
        check(process.isAlive) { "native portal worker exited during readiness check" }
        check(active()) { "portal worker acquisition cancelled" }
    }

    internal fun prepareLaunch(
        nativeSpec: PortalNativeImageSpec,
        limits: PortalRuntimeLimits,
        endpoint: dev.mazewall.platform.socket.PrivateUnixEndpoint?,
        instanceId: java.util.UUID,
        parentSession: String,
        canaries: WorkerCanaries,
        deadline: dev.mazewall.platform.lifecycle.Deadline,
        active: () -> Boolean,
        options: NativeImagePrepareOptions = NativeImagePrepareOptions(),
    ): PreparedWorkerLaunch {
        val actualEndpoint = checkNotNull(endpoint) { "native image worker requires a broker-owned canary endpoint" }
        val audit = canaries.audit?.let { canary -> AuditRegistration(options.auditGroup, canary) }
        var nativeLaunch: NativeImageLaunchResult? = null
        val launchedProcess =
            dev.mazewall.enforcer.api.ContainmentChildLaunch.startUnfiltered("Portal worker") {
                dev.mazewall.portal.spi
                    .PortalMeasurementBudget(deadline, active)
                    .check()
                startNativeWorker(
                    spec = nativeSpec,
                    limits = limits,
                    workingDir = actualEndpoint.dir,
                    landlockCanary = canaries.landlock,
                    scratchDir = canaries.scratchDir,
                    logNewExec = audit != null,
                    auditCanary = canaries.audit,
                    logSeccompDenials = audit != null,
                    maxOpenFiles = options.maxOpenFiles,
                    expectedSchemaFingerprint = options.expectedSchemaFingerprint,
                ).also { nativeLaunch = it }
                    .launch
                    .process
            }
        val launched = checkNotNull(nativeLaunch) { "native image launch did not return launch metadata" }
        val digest = launched.verifiedBinary.sha256
        val metadata =
            PreExecLaunchMetadata(
                landlockCanary = canaries.landlock,
                policyBaseline =
                    dev.mazewall.portal.spi.PortalWorkerReady.preExecBaselineForAbi(
                        launched.launch.landlockAbi,
                        allowScratchFsWrites = canaries.scratchDir != null,
                    ),
                resolvedClasspath = "",
                workerBundle = null,
            )
        return PreparedWorkerLaunch(
            instanceId = instanceId,
            parentSession = parentSession,
            mode = LaunchMode.NativeImageFd3(DirectPortalWorkerLaunch(launchedProcess), launched.brokerSocket, metadata, audit),
            expectedGeneration = dev.mazewall.portal.spi
                .PortalWorkerGeneration(digest, digest, digest),
        )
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
}
