package io.mazewall.sbob.runtime

import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.SbobJvmProfile
import io.mazewall.sbob.schema.Sha256
import java.io.File
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Immutable runtime policy governing allowlisted native shared libraries and load cutoffs. */
public data class NativeLibraryGuardPolicy(
    public val allowedSha256: Set<String>,
    public val denyAtStartup: Boolean,
    public val denyAfterStageK1: Boolean,
) {
    public companion object {
        /** Derives a fail-closed [NativeLibraryGuardPolicy] from the verified [SbobJvmProfile]. */
        public fun fromProfile(profile: SbobJvmProfile): NativeLibraryGuardPolicy =
            NativeLibraryGuardPolicy(
                allowedSha256 = profile.nativeLibraries.bundledLoadAllowed
                    .map { it.sha256.lowercase() }
                    .toSet(),
                denyAtStartup = JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in profile.processEffects.absentAndDenied,
                denyAfterStageK1 =
                    JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD in profile.processEffects.steadyStatePostStartupDrop,
            )
    }
}

/**
 * Evaluates and TOCTOU-stages native library load targets against a [NativeLibraryGuardPolicy].
 *
 * Verified arbitrary paths (e.g. extracted JDBC/Netty driver `.so` files in temp directories)
 * are copied once per digest into a private `0700` staging directory with `0500` permissions so a
 * concurrent writer cannot swap the binary after SHA-256 verification and before `dlopen(3)`.
 */
public class NativeLibraryGuardEvaluator(
    public val policy: NativeLibraryGuardPolicy,
    private val javaHome: Path? = defaultJavaHome(),
    private val libraryPathEntries: List<Path> = defaultLibraryPathEntries(),
    private val stagingRootParent: Path? = null,
    private val observeRecorder: SbobObservationRecorder? = null,
) {
    private val steadyState = AtomicBoolean(false)
    private val stagingLock = Any()
    private val stagingDirRef = AtomicReference<Path?>(null)
    private val stagedByDigest = ConcurrentHashMap<String, Path>()

    /** Transitions this evaluator permanently into steady state for Stage K1 cutoff enforcement. */
    public fun markSteadyState() {
        steadyState.set(true)
    }

    /** Returns `true` once [markSteadyState] has engaged the Stage K1 cutoff. */
    public fun isSteadyState(): Boolean = steadyState.get()

    /** Verifies [rawPath] by SHA-256 and returns an immutable `0500` staged path safe for `dlopen`. */
    public fun verifyAndStagePath(rawPath: String): String =
        runObservedOrThrow(rawPath, shaSource = rawPath) {
            verifyAndStagePathStrict(rawPath)
        }

    private fun verifyAndStagePathStrict(rawPath: String): String {
        requireLoadAllowed(rawPath)
        if (rawPath.isBlank() || policy.allowedSha256.isEmpty()) {
            throw SecurityException("Native library path load denied by SBoB policy: '$rawPath'")
        }
        val sourcePath = Path.of(rawPath)
        val bytes = readAndVerifyRegularFile(sourcePath, rawPath)
        val sha = Sha256.hex(bytes)
        if (sha !in policy.allowedSha256) {
            throw SecurityException(
                "Unauthorized native library SHA-256 '$sha' for '$rawPath'",
            )
        }
        val fileName = safeStagedFileName(sourcePath, sha)
        val staged = stagedByDigest.computeIfAbsent(sha) { stageVerifiedBytes(sha, fileName, bytes) }
        return staged.toAbsolutePath().toString()
    }

    /** Verifies [path] by SHA-256 and returns the immutable `0500` staged [Path]. */
    public fun verifyAndStagePath(path: Path): Path = Path.of(verifyAndStagePath(path.toString()))

    /**
     * Verifies a library name passed to `System.loadLibrary`, `Runtime.loadLibrary`, or
     * `SymbolLookup.libraryLookup(String, Arena)`.
     */
    public fun verifyLibraryName(libName: String): String =
        runObservedOrThrow(libName, shaSource = if (libName.contains('/') || libName.contains('\\')) libName else null) {
            verifyLibraryNameStrict(libName)
        }

    private fun verifyLibraryNameStrict(libName: String): String {
        requireLoadAllowed(libName)
        if (libName.isBlank() || libName.contains("..")) {
            throw SecurityException("Invalid native library name: '$libName'")
        }
        val candidates = linkedSetOf(System.mapLibraryName(libName), libName)
        return if (libName.contains('/') || libName.contains('\\')) {
            verifyAndStagePathStrict(libName)
        } else {
            resolveFromLibraryPathOrJdk(libName, candidates)
        }
    }

    private fun runObservedOrThrow(
        target: String,
        shaSource: String?,
        action: () -> String,
    ): String {
        val recorder = observeRecorder ?: return action()
        return try {
            action()
        } catch (ex: SecurityException) {
            val sha = shaSource?.let(::bestEffortSha256)
            val reason = ex.message.orEmpty()
            recorder.recordDeniedNativeLibrary(target, sha, steadyState.get(), reason)
            System.err.println("[SBOB-AGENT OBSERVE_ONLY] Would deny native library '$target': $reason")
            target
        }
    }

    private fun bestEffortSha256(rawPath: String): String? =
        try {
            val path = Path.of(rawPath)
            val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            if (!attrs.isSymbolicLink && attrs.isRegularFile && attrs.size() in 1L..MAX_LIBRARY_BYTES) {
                Sha256.hex(Files.readAllBytes(path))
            } else {
                null
            }
        } catch (_: IOException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }

    private fun requireLoadAllowed(target: String) {
        val reason =
            when {
                policy.denyAtStartup -> "denied by SBoB profile at startup"
                policy.denyAfterStageK1 && steadyState.get() -> "denied after Stage K1 steady-state cutoff"
                else -> null
            }
        if (reason != null) {
            throw SecurityException("Native library loading ($target) is $reason")
        }
    }

    private fun resolveFromLibraryPathOrJdk(
        libName: String,
        candidates: Set<String>,
    ): String {
        val shadow = findFirstExistingCandidate(candidates)
        if (shadow != null) {
            return verifyAndStageShadowCandidate(shadow)
        }
        if (existsInRealJavaHomeLib(candidates)) {
            return libName
        }
        throw SecurityException("Native library '$libName' is not allowlisted by SBoB policy or JDK lib directory")
    }

    private fun findFirstExistingCandidate(candidates: Set<String>): Path? =
        libraryPathEntries
            .asSequence()
            .flatMap { entry -> candidates.asSequence().map { name -> entry.resolve(name) } }
            .firstOrNull { candidate -> Files.exists(candidate, LinkOption.NOFOLLOW_LINKS) }

    private fun verifyAndStageShadowCandidate(candidate: Path): String {
        val bytes = readAndVerifyRegularFile(candidate, candidate.toString())
        val sha = Sha256.hex(bytes)
        if (sha !in policy.allowedSha256) {
            throw SecurityException(
                "Unauthorized native library '$candidate' in java.library.path (sha256=$sha)",
            )
        }
        val fileName = safeStagedFileName(candidate, sha)
        val staged = stagedByDigest.computeIfAbsent(sha) { stageVerifiedBytes(sha, fileName, bytes) }
        return staged.toAbsolutePath().toString()
    }

    private fun existsInRealJavaHomeLib(candidates: Set<String>): Boolean {
        val realJavaHome = resolveRealDirectoryOrNull(javaHome)
        val realJdkLib = realJavaHome?.let { resolveRealDirectoryOrNull(it.resolve("lib")) }
        return realJavaHome != null &&
            realJdkLib != null &&
            candidates.any { candidateName -> isVerifiedJdkLibraryFile(realJdkLib.resolve(candidateName), realJavaHome) }
    }

    private fun isVerifiedJdkLibraryFile(
        candidate: Path,
        realJavaHome: Path,
    ): Boolean =
        try {
            val attrs = Files.readAttributes(candidate, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            !attrs.isSymbolicLink && attrs.isRegularFile && candidate.toRealPath().startsWith(realJavaHome)
        } catch (_: IOException) {
            false
        }

    private fun resolveRealDirectoryOrNull(path: Path?): Path? =
        path?.let {
            try {
                it.toRealPath().takeIf { real -> Files.isDirectory(real, LinkOption.NOFOLLOW_LINKS) }
            } catch (_: IOException) {
                null
            }
        }

    private fun readAndVerifyRegularFile(
        path: Path,
        rawLabel: String,
    ): ByteArray {
        val bytes =
            try {
                val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                validateRegularFileAttributes(attrs, rawLabel)
                Files.readAllBytes(path)
            } catch (ioe: IOException) {
                throw SecurityException("Cannot read native library '$rawLabel': ${ioe.message.orEmpty()}", ioe)
            }
        if (bytes.isEmpty() || bytes.size.toLong() > MAX_LIBRARY_BYTES) {
            throw SecurityException("Native library '$rawLabel' exceeds allowed size bounds")
        }
        return bytes
    }

    private fun validateRegularFileAttributes(
        attrs: BasicFileAttributes,
        rawLabel: String,
    ) {
        if (attrs.isSymbolicLink || !attrs.isRegularFile) {
            throw SecurityException("Native library '$rawLabel' must be a regular non-symlink file")
        }
        if (attrs.size() !in 1L..MAX_LIBRARY_BYTES) {
            throw SecurityException("Native library '$rawLabel' size ${attrs.size()} is outside 1..$MAX_LIBRARY_BYTES bytes")
        }
    }

    private fun safeStagedFileName(
        sourcePath: Path,
        sha: String,
    ): String {
        val candidate = sourcePath.fileName?.toString()
        return if (candidate != null && !candidate.contains("..") && SAFE_STAGED_FILENAME_REGEX.matches(candidate)) {
            candidate
        } else {
            "lib-$sha.so"
        }
    }

    private fun stageVerifiedBytes(
        sha: String,
        fileName: String,
        bytes: ByteArray,
    ): Path {
        val digestDir = createDigestStagingDir(sha)
        val target = digestDir.resolve(fileName)
        val tmp =
            try {
                Files.createTempFile(digestDir, "stage-", ".tmp")
            } catch (ioe: IOException) {
                throw SecurityException("Failed to stage verified native library '$sha': ${ioe.message.orEmpty()}", ioe)
            }
        try {
            Files.write(tmp, bytes)
            applyPosixPermissions(tmp, STAGED_FILE_PERMS)
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (ioe: IOException) {
            Files.deleteIfExists(tmp)
            throw SecurityException("Failed to stage verified native library '$sha': ${ioe.message.orEmpty()}", ioe)
        }
        target.toFile().deleteOnExit()
        return target
    }

    private fun createDigestStagingDir(sha: String): Path {
        val digestDir = getOrCreateStagingDir().resolve("lib-$sha")
        try {
            Files.createDirectories(digestDir)
            applyPosixPermissions(digestDir, STAGING_DIR_PERMS)
            digestDir.toFile().deleteOnExit()
        } catch (ioe: IOException) {
            throw SecurityException("Failed to create staging directory for '$sha': ${ioe.message.orEmpty()}", ioe)
        }
        return digestDir
    }

    private fun getOrCreateStagingDir(): Path {
        stagingDirRef.get()?.let { return it }
        synchronized(stagingLock) {
            stagingDirRef.get()?.let { return it }
            val parent = stagingRootParent
            val created =
                if (parent != null) {
                    Files.createDirectories(parent)
                    createPrivateTempDirectory(parent, "sbob-native-stage-")
                } else {
                    createPrivateTempDirectory(null, "sbob-native-stage-")
                }
            created.toFile().deleteOnExit()
            stagingDirRef.set(created)
            return created
        }
    }

    private fun createPrivateTempDirectory(
        parent: Path?,
        prefix: String,
    ): Path {
        val dir =
            if (isPosixFileSystem()) {
                val attr = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(STAGING_DIR_PERMS))
                if (parent != null) {
                    Files.createTempDirectory(parent, prefix, attr)
                } else {
                    Files.createTempDirectory(prefix, attr)
                }
            } else if (parent != null) {
                Files.createTempDirectory(parent, prefix)
            } else {
                Files.createTempDirectory(prefix)
            }
        applyPosixPermissions(dir, STAGING_DIR_PERMS)
        return dir
    }

    private fun applyPosixPermissions(
        path: Path,
        permissions: String,
    ) {
        if (isPosixFileSystem()) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions))
        }
    }

    private fun isPosixFileSystem(): Boolean = FileSystems.getDefault().supportedFileAttributeViews().contains("posix")

    private companion object {
        const val BYTES_PER_KIB: Long = 1024L
        const val BYTES_PER_MIB: Long = BYTES_PER_KIB * BYTES_PER_KIB
        const val MAX_LIBRARY_MIB: Long = 128L
        const val MAX_LIBRARY_BYTES: Long = MAX_LIBRARY_MIB * BYTES_PER_MIB
        const val STAGING_DIR_PERMS: String = "rwx------"
        const val STAGED_FILE_PERMS: String = "r-x------"
        val SAFE_STAGED_FILENAME_REGEX: Regex = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")

        fun defaultJavaHome(): Path? =
            System
                .getProperty("java.home")
                ?.takeIf { it.isNotBlank() }
                ?.let(Path::of)

        fun defaultLibraryPathEntries(): List<Path> =
            System
                .getProperty("java.library.path")
                ?.split(File.pathSeparator)
                ?.filter { it.isNotBlank() }
                ?.map(Path::of)
                .orEmpty()
    }
}

/**
 * Process-wide, bootstrap-loaded native library load guard installed irreversibly by `SbobAgent.premain`
 * and invoked directly by bytecode-rewritten `System.load*`, `Runtime.load*`, and `SymbolLookup.libraryLookup`
 * call sites while preserving caller sensitivity for `@CallerSensitive` JDK frames.
 */
public object NativeLibraryLoadGuard {
    private val evaluatorRef = AtomicReference<NativeLibraryGuardEvaluator?>(null)

    /** Installs the immutable process-wide guard policy once during `premain`. */
    @JvmStatic
    public fun install(policy: NativeLibraryGuardPolicy) {
        install(policy, observeRecorder = null)
    }

    /** Installs the process-wide guard policy with an optional staging [observeRecorder]. */
    @JvmStatic
    public fun install(
        policy: NativeLibraryGuardPolicy,
        observeRecorder: SbobObservationRecorder?,
    ) {
        check(evaluatorRef.compareAndSet(null, NativeLibraryGuardEvaluator(policy, observeRecorder = observeRecorder))) {
            "NativeLibraryLoadGuard is already installed and cannot be replaced"
        }
    }

    /** Returns `true` when [install] has activated the process-wide guard. */
    @JvmStatic
    public fun isInstalled(): Boolean = evaluatorRef.get() != null

    /** Engages the irreversible Stage K1 steady-state cutoff for post-startup native library loads. */
    @JvmStatic
    public fun markSteadyState() {
        evaluatorRef.get()?.markSteadyState()
    }

    /** Guards a path-based native library load and returns the immutable `0500` staged path. */
    @JvmStatic
    public fun guardPath(path: String): String = evaluatorRef.get()?.verifyAndStagePath(path) ?: path

    /** Guards a [Path]-based native library load and returns the immutable `0500` staged [Path]. */
    @JvmStatic
    public fun guardPath(path: Path): Path = evaluatorRef.get()?.verifyAndStagePath(path) ?: path

    /** Guards a name-based native library load or `SymbolLookup.libraryLookup(String, Arena)` call. */
    @JvmStatic
    public fun guardLibraryName(name: String): String = evaluatorRef.get()?.verifyLibraryName(name) ?: name
}
