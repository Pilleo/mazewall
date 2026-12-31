package dev.mazewall.sbob.runtime

import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.SbobJvmProfile
import dev.mazewall.sbob.schema.Sha256
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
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
                    .map { it.sha256.lowercase(java.util.Locale.ROOT) }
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
    stagingRootParent: Path? = null,
    private val observeRecorder: SbobObservationRecorder? = null,
) {
    private val steadyState = AtomicBoolean(false)
    private val stager = NativeLibraryStager(stagingRootParent)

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
        if (rawPath.isBlank()) {
            denyPathLoad(rawPath)
        }
        val sourcePath = Path.of(rawPath)
        val verifiedJdkPath = verifiedJdkLibraryPathOrNull(sourcePath)
        if (verifiedJdkPath != null) {
            return verifiedJdkPath
        }
        if (policy.allowedSha256.isEmpty()) {
            denyPathLoad(rawPath)
        }
        val bytes = readAndVerifyRegularFile(sourcePath, rawPath)
        val sha = verifyAuthorizedSha(rawPath, bytes)
        val staged = stager.stageIfAbsent(sourcePath, sha, bytes)
        return staged.toAbsolutePath().toString()
    }

    private fun denyPathLoad(rawPath: String): Nothing = throw SecurityException("Native library path load denied by SBoB policy: '$rawPath'")

    private fun verifyAuthorizedSha(
        rawPath: String,
        bytes: ByteArray,
    ): String {
        val sha = Sha256.hex(bytes)
        if (sha !in policy.allowedSha256) {
            throw SecurityException("Unauthorized native library SHA-256 '$sha' for '$rawPath'")
        }
        return sha
    }

    internal fun verifiedJdkLibraryPathOrNull(sourcePath: Path): String? {
        val realJdkLib = resolveRealDirectoryOrNull(javaHome)?.let { resolveRealDirectoryOrNull(it.resolve("lib")) } ?: return null
        return if (isVerifiedJdkLibraryFile(sourcePath, realJdkLib)) {
            sourcePath.toRealPath().toString()
        } else {
            null
        }
    }

    internal fun verifiedJdkLibraryNameOrNull(libName: String): String? {
        if (libName.isBlank() || libName.contains("..") || libName.contains('/') || libName.contains('\\')) {
            return null
        }
        val realJdkLib = resolveRealDirectoryOrNull(javaHome)?.let { resolveRealDirectoryOrNull(it.resolve("lib")) } ?: return null
        val candidates = linkedSetOf(System.mapLibraryName(libName), libName)
        return findVerifiedJdkLibraryPath(candidates, realJdkLib)?.toRealPath()?.toString()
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
        val realJdkLib = resolveRealDirectoryOrNull(javaHome)?.let { resolveRealDirectoryOrNull(it.resolve("lib")) }
        for (entry in libraryPathEntries) {
            val entryIsJdkLib = realJdkLib != null && resolveRealDirectoryOrNull(entry) == realJdkLib
            for (name in candidates) {
                val candidate = entry.resolve(name)
                if (!Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
                    continue
                }
                return if (entryIsJdkLib && isVerifiedJdkLibraryFile(candidate, realJdkLib)) {
                    candidate.toRealPath().toString()
                } else {
                    verifyAndStageShadowCandidate(candidate)
                }
            }
        }
        val jdkPath = findVerifiedJdkLibraryPath(candidates, realJdkLib)
        if (jdkPath != null) {
            return jdkPath.toRealPath().toString()
        }
        throw SecurityException("Native library '$libName' is not allowlisted by SBoB policy or JDK lib directory")
    }

    private fun verifyAndStageShadowCandidate(candidate: Path): String {
        val bytes = readAndVerifyRegularFile(candidate, candidate.toString())
        val sha = Sha256.hex(bytes)
        if (sha !in policy.allowedSha256) {
            throw SecurityException(
                "Unauthorized native library '$candidate' in java.library.path (sha256=$sha)",
            )
        }
        val staged = stager.stageIfAbsent(candidate, sha, bytes)
        return staged.toAbsolutePath().toString()
    }

    private fun findVerifiedJdkLibraryPath(
        candidates: Set<String>,
        realJdkLib: Path?,
    ): Path? {
        if (realJdkLib == null) {
            return null
        }
        return candidates
            .asSequence()
            .map { candidateName -> realJdkLib.resolve(candidateName) }
            .firstOrNull { candidate -> isVerifiedJdkLibraryFile(candidate, realJdkLib) }
    }

    private fun isVerifiedJdkLibraryFile(
        candidate: Path,
        realJdkLib: Path,
    ): Boolean =
        try {
            val attrs = Files.readAttributes(candidate, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
            !attrs.isSymbolicLink && attrs.isRegularFile && candidate.toRealPath().startsWith(realJdkLib)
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
                readBoundedChannel(path, rawLabel)
            } catch (ioe: IOException) {
                throw SecurityException("Cannot read native library '$rawLabel': ${ioe.message.orEmpty()}", ioe)
            }
        if (bytes.isEmpty() || bytes.size.toLong() > MAX_LIBRARY_BYTES) {
            throw SecurityException("Native library '$rawLabel' exceeds allowed size bounds")
        }
        return bytes
    }

    private fun readBoundedChannel(
        path: Path,
        rawLabel: String,
    ): ByteArray =
        java.nio.channels.FileChannel
            .open(path, java.nio.file.StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)
            .use { channel ->
                val size = channel.size()
                if (size !in 1L..MAX_LIBRARY_BYTES) {
                    throw SecurityException("Native library '$rawLabel' size $size is outside 1..$MAX_LIBRARY_BYTES bytes")
                }
                val buf = java.nio.ByteBuffer.allocate(size.toInt())
                while (buf.hasRemaining()) {
                    if (channel.read(buf) < 0) break
                }
                if (buf.hasRemaining()) {
                    throw SecurityException("Native library '$rawLabel' truncated while reading")
                }
                buf.array()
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

    private companion object {
        const val BYTES_PER_KIB: Long = 1024L
        const val BYTES_PER_MIB: Long = BYTES_PER_KIB * BYTES_PER_KIB
        const val MAX_LIBRARY_MIB: Long = 128L
        const val MAX_LIBRARY_BYTES: Long = MAX_LIBRARY_MIB * BYTES_PER_MIB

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
    public fun guardPath(path: String): String = requireEvaluator().verifyAndStagePath(path)

    /** Guards a [Path]-based native library load and returns the immutable `0500` staged [Path]. */
    @JvmStatic
    public fun guardPath(path: Path): Path = requireEvaluator().verifyAndStagePath(path)

    /** Guards a name-based native library load or `SymbolLookup.libraryLookup(String, Arena)` call. */
    @JvmStatic
    public fun guardLibraryName(name: String): String = requireEvaluator().verifyLibraryName(name)

    /**
     * Guards `java.lang.Runtime.load0(Class, String)`. Boot-layer JDK classes remain allowed to
     * load verified non-symlink binaries under `$JAVA_HOME/lib` even after Stage K1; all other
     * callers and paths pass through full policy and SHA-256 verification.
     */
    @JvmStatic
    public fun guardRuntimeLoad(
        fromClass: Class<*>?,
        path: String,
    ): String {
        val evaluator = requireEvaluator()
        if (isBootLayerJdkClass(fromClass) && path.isNotBlank()) {
            evaluator.verifiedJdkLibraryPathOrNull(Path.of(path))?.let { return it }
        }
        return evaluator.verifyAndStagePath(path)
    }

    /**
     * Guards `java.lang.Runtime.loadLibrary0(Class, String)`. Boot-layer JDK classes remain allowed
     * to load verified non-symlink libraries under `$JAVA_HOME/lib` even after Stage K1; all other
     * callers and names pass through full policy and SHA-256 verification.
     */
    @JvmStatic
    public fun guardRuntimeLoadLibrary(
        fromClass: Class<*>?,
        name: String,
    ): String {
        val evaluator = requireEvaluator()
        if (isBootLayerJdkClass(fromClass)) {
            evaluator.verifiedJdkLibraryNameOrNull(name)?.let { return it }
        }
        return evaluator.verifyLibraryName(name)
    }

    private fun requireEvaluator(): NativeLibraryGuardEvaluator =
        evaluatorRef.get()
            ?: throw SecurityException("NativeLibraryLoadGuard is not initialized; native library load denied")

    private fun isBootLayerJdkClass(caller: Class<*>?): Boolean {
        val module = caller?.module ?: return false
        return caller.classLoader == null && module.isNamed && module.layer === ModuleLayer.boot()
    }
}
