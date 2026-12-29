// @ref: docs/architecture/portals.md
package io.mazewall.portal.internal

import io.mazewall.enforcer.api.PathPin
import io.mazewall.enforcer.api.PreExecLandlockLaunchRequest
import io.mazewall.enforcer.api.PreExecLandlockLaunchResult
import io.mazewall.enforcer.api.PreExecLandlockLauncher
import io.mazewall.ffi.networking.SeqpacketSocket
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.fd.FdOwnership
import io.mazewall.platform.fd.FdState
import io.mazewall.platform.fd.FileDescriptor
import io.mazewall.platform.fd.FileDescriptorRole
import io.mazewall.platform.fd.ResourceRetirement
import io.mazewall.platform.fd.close
import io.mazewall.platform.subprocess.ElfDynamicDependencies
import io.mazewall.platform.subprocess.ElfDynamicDependencyParser
import io.mazewall.portal.PortalNativeImageSpec
import io.mazewall.portal.PortalRuntimeLimits
import io.mazewall.portal.spi.FileIdentity
import io.mazewall.portal.spi.PosixPathTrust
import io.mazewall.portal.spi.RawPortalClasspathValidation
import io.mazewall.portal.spi.VerifiedWorkerCache
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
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

/**
 * Attests and launches static GraalVM Native Image portal workers (`PortalNativeWorkerMain`)
 * over an anonymous FD-3 `AF_UNIX` socketpair under inherited pre-exec Landlock (`ProcAccess.NONE`)
 * and strict W^X Seccomp (`allowMmapExec = false`).
 */
internal object PortalNativeImageAttestation {
    private const val EXPECTED_INHERITED_FD = "3"
    private const val MODE_GROUP_WRITE = 0x010
    private const val MODE_OTHER_WRITE = 0x002
    private const val MODE_SETUID = 0x800
    private const val MODE_SETGID = 0x400
    private const val MODE_MASK = 0xFFF
    private const val OCTAL_RADIX = 8
    private const val FORBIDDEN_MODE_BITS = MODE_GROUP_WRITE or MODE_OTHER_WRITE or MODE_SETUID or MODE_SETGID

    internal val ALLOWED_STANDARD_INTERPRETERS: Set<String> =
        setOf(
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/ld-linux-aarch64.so.1",
        )

    internal val BASELINE_NATIVE_IMAGE_DEPENDENCIES: Set<String> =
        setOf(
            "libc.so.6",
            "libm.so.6",
            "libpthread.so.0",
            "libdl.so.2",
            "librt.so.1",
            "libz.so.1",
            "libgcc_s.so.1",
            "ld-linux-x86-64.so.2",
            "ld-linux-aarch64.so.1",
        )

    fun verifyBinary(
        spec: PortalNativeImageSpec,
        expectedUid: Long = PosixPathTrust.currentUid(),
        expectedMachine: Int = ElfDynamicDependencyParser.hostMachine(),
        allowedDependencies: Set<String> = BASELINE_NATIVE_IMAGE_DEPENDENCIES,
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
        require(snapshot.uid == expectedUid || snapshot.uid == 0L) {
            "Native image binary owner (${snapshot.uid}) is neither current UID ($expectedUid) nor root: $realPath"
        }
        require((snapshot.mode and FORBIDDEN_MODE_BITS) == 0) {
            "Native image binary has forbidden mode bits (0${(snapshot.mode and MODE_MASK).toString(OCTAL_RADIX)}): $realPath"
        }
        require(VerifiedWorkerCache.isTrustedAncestorChain(realPath.parent, expectedUid)) {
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
        val interpreter = elf.interpreter
        if (interpreter != null) {
            require(interpreter in ALLOWED_STANDARD_INTERPRETERS) {
                "Native image binary $elfFile declares disallowed PT_INTERP interpreter: $interpreter"
            }
        }
        ElfDynamicDependencyParser.verifyAllowedDependencies(elfFile, elf, allowedDependencies)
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
        deadline: io.mazewall.platform.lifecycle.Deadline,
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
        endpoint: io.mazewall.platform.socket.PrivateUnixEndpoint?,
        instanceId: java.util.UUID,
        parentSession: String,
        canaries: WorkerCanaries,
        deadline: io.mazewall.platform.lifecycle.Deadline,
        active: () -> Boolean,
        maxOpenFiles: Int? = null,
        auditGroup: String = "native-image",
    ): PreparedWorkerLaunch {
        val actualEndpoint = checkNotNull(endpoint) { "native image worker requires a broker-owned canary endpoint" }
        val audit = canaries.audit?.let { canary -> AuditRegistration(auditGroup, canary) }
        var nativeLaunch: NativeImageLaunchResult? = null
        val launchedProcess =
            io.mazewall.enforcer.api.ContainmentChildLaunch.startUnfiltered("Portal worker") {
                io.mazewall.portal.spi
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
                    maxOpenFiles = maxOpenFiles,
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
                    io.mazewall.portal.spi.PortalWorkerReady.preExecBaselineForAbi(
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
            expectedGeneration = io.mazewall.portal.spi
                .PortalWorkerGeneration(digest, digest, digest),
        )
    }
}
