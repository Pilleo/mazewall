package io.mazewall.enforcer.api

import io.mazewall.landlock.SystemTlsCertDiscovery
import org.jetbrains.annotations.ApiStatus
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.Objects

/** Single argv token in a [SealedCommandTemplate]: either a fixed [Literal] or a typed [Slot]. */
@ApiStatus.Experimental
@MazewallExperimental
public sealed interface ArgSegment {
    /** Fixed, immutable literal argument string baked into the catalog at seal time. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class Literal(
        public val value: String,
    ) : ArgSegment {
        init {
            require(value.indexOf('\u0000') < 0) { "Literal argument must not contain NUL bytes" }
        }

        override fun equals(other: Any?): Boolean = this === other || (other is Literal && value == other.value)

        override fun hashCode(): Int = value.hashCode()

        override fun toString(): String = "Literal(length=${value.length})"
    }

    /** Runtime-bound typed slot validated inside the sealed helper against [slot]. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class Slot(
        public val slot: ArgSlot,
    ) : ArgSegment {
        override fun equals(other: Any?): Boolean = this === other || (other is Slot && slot == other.slot)

        override fun hashCode(): Int = slot.hashCode()

        override fun toString(): String = "Slot($slot)"
    }
}

@OptIn(MazewallExperimental::class)
internal data class TemplatePolicyConfig(
    val includeSystemLibraries: Boolean,
    val procAccess: ProcAccess,
    val networkPolicy: ProcessNetworkPolicy,
    val degradedPolicy: ProcessDegradedPolicy,
    val denyChildProcessFork: Boolean,
    val maxDuration: Duration,
)

/**
 * Immutable command template registered in a [SealedProcessSpawner] catalog before host Tier 1 lockdown.
 */
@ApiStatus.Experimental
@MazewallExperimental
public class SealedCommandTemplate internal constructor(
    public val executable: Path,
    segments: List<ArgSegment>,
    public val workingDir: Path,
    readOnlyPaths: Set<Path>,
    readWritePaths: Set<Path>,
    extraExecutables: Set<Path>,
    environment: Map<String, String>,
    policy: TemplatePolicyConfig,
    redirects: ProcessRedirects,
) {
    public val segments: List<ArgSegment> = segments.toList()
    public val readOnlyPaths: Set<Path> = readOnlyPaths.toSet()
    public val readWritePaths: Set<Path> = readWritePaths.toSet()
    public val extraExecutables: Set<Path> = extraExecutables.toSet()
    public val environment: Map<String, String> = environment.toMap()
    public val includeSystemLibraries: Boolean = policy.includeSystemLibraries
    public val procAccess: ProcAccess = policy.procAccess
    public val networkPolicy: ProcessNetworkPolicy = policy.networkPolicy
    public val degradedPolicy: ProcessDegradedPolicy = policy.degradedPolicy
    public val denyChildProcessFork: Boolean = policy.denyChildProcessFork
    public val maxDuration: Duration = policy.maxDuration
    public val stdinRedirect: Redirect = redirects.stdinRedirect
    public val stdoutRedirect: Redirect = redirects.stdoutRedirect
    public val stderrRedirect: Redirect = redirects.stderrRedirect
    public val redirectErrorStream: Boolean = redirects.redirectErrorStream
    public val slotNames: Set<String> =
        this.segments.mapNotNullTo(LinkedHashSet()) { (it as? ArgSegment.Slot)?.slot?.name }

    internal fun toHelperCeilingSpec(): ProcessSandboxSpec =
        ProcessSandboxSpec(
            command = listOf(executable.toString()),
            workingDir = workingDir,
            readOnlyPaths = readOnlyPaths,
            readWritePaths = readWritePaths,
            extraExecutables = extraExecutables,
            environment = environment,
            options =
                ProcessPolicyOptions(
                    includeSystemLibraries = includeSystemLibraries,
                    procAccess = procAccess,
                    networkPolicy = networkPolicy,
                    degradedPolicy = degradedPolicy,
                ),
            redirects =
                ProcessRedirects(
                    stdinRedirect = stdinRedirect,
                    stdoutRedirect = stdoutRedirect,
                    stderrRedirect = stderrRedirect,
                    redirectErrorStream = redirectErrorStream,
                ),
        )

    override fun equals(other: Any?): Boolean = this === other || (other is SealedCommandTemplate && matchesCore(other) && matchesOptions(other))

    private fun matchesCore(other: SealedCommandTemplate): Boolean =
        executable == other.executable &&
            segments == other.segments &&
            workingDir == other.workingDir &&
            readOnlyPaths == other.readOnlyPaths &&
            readWritePaths == other.readWritePaths &&
            extraExecutables == other.extraExecutables &&
            environment == other.environment

    private fun matchesOptions(other: SealedCommandTemplate): Boolean =
        includeSystemLibraries == other.includeSystemLibraries &&
            procAccess == other.procAccess &&
            networkPolicy == other.networkPolicy &&
            degradedPolicy == other.degradedPolicy &&
            denyChildProcessFork == other.denyChildProcessFork &&
            maxDuration == other.maxDuration &&
            stdinRedirect == other.stdinRedirect &&
            stdoutRedirect == other.stdoutRedirect &&
            stderrRedirect == other.stderrRedirect &&
            redirectErrorStream == other.redirectErrorStream

    override fun hashCode(): Int =
        Objects.hash(
            executable,
            segments,
            workingDir,
            readOnlyPaths,
            readWritePaths,
            extraExecutables,
            environment,
            includeSystemLibraries,
            procAccess,
            networkPolicy,
            degradedPolicy,
            denyChildProcessFork,
            maxDuration,
            stdinRedirect,
            stdoutRedirect,
            stderrRedirect,
            redirectErrorStream,
        )

    override fun toString(): String =
        "SealedCommandTemplate(" +
            "executable=$executable, " +
            "segmentCount=${segments.size}, " +
            "slots=$slotNames, " +
            "workingDir=$workingDir, " +
            "readOnlyPaths=$readOnlyPaths, " +
            "readWritePaths=$readWritePaths, " +
            "extraExecutables=$extraExecutables, " +
            "environmentKeys=${environment.keys}, " +
            "networkPolicy=$networkPolicy, " +
            "maxDuration=$maxDuration" +
            ")"

    /** Creates a validated [Builder] targeting [executable]. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public companion object {
        @JvmStatic
        public fun builder(executable: Path): Builder = Builder(executable)
    }

    /** Fluent builder constructing immutable [SealedCommandTemplate] instances. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class Builder internal constructor(
        private val executable: Path,
    ) {
        private val segments = mutableListOf<ArgSegment>()
        private var workingDir: Path? = null
        private val readOnlyPaths = LinkedHashSet<Path>()
        private val readWritePaths = LinkedHashSet<Path>()
        private val extraExecutables = LinkedHashSet<Path>()
        private val explicitEnv = LinkedHashMap<String, String>()
        private var includeSystemLibraries: Boolean = true
        private var procAccess: ProcAccess = ProcAccess.NONE
        private var networkPolicy: ProcessNetworkPolicy = ProcessNetworkPolicy.DenyAll
        private var degradedPolicy: ProcessDegradedPolicy = ProcessDegradedPolicy.STRICT
        private var stdinRedirect: Redirect = Redirect.PIPE
        private var stdoutRedirect: Redirect = Redirect.PIPE
        private var stderrRedirect: Redirect = Redirect.PIPE
        private var redirectErrorStream: Boolean = false
        private var maxDuration: Duration = DEFAULT_MAX_DURATION
        private var denyChildProcessFork: Boolean = false

        init {
            validatePath(executable, "executable")
        }

        public fun arg(literal: String): Builder =
            apply {
                segments.add(ArgSegment.Literal(literal))
            }

        public fun args(vararg literals: String): Builder =
            apply {
                literals.forEach { segments.add(ArgSegment.Literal(it)) }
            }

        public fun arg(slot: ArgSlot): Builder =
            apply {
                segments.add(ArgSegment.Slot(slot))
            }

        public fun workingDir(dir: Path): Builder =
            apply {
                validateNonRootPath(dir, "workingDir")
                this.workingDir = dir
            }

        public fun allowReadOnly(vararg paths: Path): Builder =
            apply {
                paths.forEach { path ->
                    validateNonRootPath(path, "readOnlyPath")
                    readOnlyPaths.add(path)
                }
            }

        public fun allowReadWrite(vararg paths: Path): Builder =
            apply {
                paths.forEach { path ->
                    validateNonRootPath(path, "readWritePath")
                    readWritePaths.add(path)
                }
            }

        public fun allowExecutable(vararg binaries: Path): Builder =
            apply {
                binaries.forEach { binary ->
                    validateNonRootPath(binary, "extraExecutable")
                    extraExecutables.add(binary)
                }
            }

        public fun allowSystemTlsCerts(): Builder =
            apply {
                SystemTlsCertDiscovery.discoverTrustPaths().forEach { path ->
                    validateNonRootPath(path, "tlsCertPath")
                    readOnlyPaths.add(path)
                }
            }

        public fun env(
            key: String,
            value: String,
        ): Builder =
            apply {
                validateEnvKey(key)
                requireNoNul(value, "environment value for $key")
                explicitEnv[key] = value
            }

        public fun withoutSystemLibraries(): Builder =
            apply {
                includeSystemLibraries = false
            }

        public fun procAccess(access: ProcAccess): Builder =
            apply {
                this.procAccess = access
            }

        public fun networkPolicy(policy: ProcessNetworkPolicy): Builder =
            apply {
                this.networkPolicy = policy
            }

        public fun degradedPolicy(policy: ProcessDegradedPolicy): Builder =
            apply {
                this.degradedPolicy = policy
            }

        public fun redirectInput(source: Redirect): Builder =
            apply {
                this.stdinRedirect = source
            }

        public fun redirectOutput(destination: Redirect): Builder =
            apply {
                this.stdoutRedirect = destination
            }

        public fun redirectError(destination: Redirect): Builder =
            apply {
                this.stderrRedirect = destination
            }

        public fun redirectErrorStream(merge: Boolean): Builder =
            apply {
                this.redirectErrorStream = merge
            }

        public fun maxDuration(duration: Duration): Builder =
            apply {
                require(!duration.isZero && !duration.isNegative && duration <= MAX_ALLOWED_DURATION) {
                    "maxDuration must be in (0, $MAX_ALLOWED_DURATION]: $duration"
                }
                this.maxDuration = duration
            }

        /**
         * When `true`, blocks child `fork()`, `vfork()`, `clone3()`, and standalone `clone(SIGCHLD)`
         * forks with `EPERM`, while permitting `CLONE_THREAD` and `posix_spawn`'s
         * `CLONE_VM | CLONE_VFORK` transition (with Landlock confining permitted executables).
         */
        public fun denyChildProcessFork(deny: Boolean): Builder =
            apply {
                this.denyChildProcessFork = deny
            }

        public fun build(): SealedCommandTemplate {
            validatePoliciesAndRedirects()
            val canonicalExecutable = canonicalExistingFile(executable, "executable")
            val canonicalExtras = extraExecutables.mapTo(LinkedHashSet()) { canonicalExistingFile(it, "extraExecutable") }
            val canonicalWorkDir = canonicalExistingDir(workingDir ?: defaultWorkingDir(), "workingDir")
            val canonicalRo = readOnlyPaths.mapTo(LinkedHashSet()) { canonicalExistingPath(it, "readOnlyPath") }
            val canonicalRw = readWritePaths.mapTo(LinkedHashSet()) { canonicalExistingPath(it, "readWritePath") }
            val normalizedSegments = validateAndNormalizeSegments(canonicalRo, canonicalRw)
            val env = buildScrubbedEnv()
            return SealedCommandTemplate(
                executable = canonicalExecutable,
                segments = normalizedSegments,
                workingDir = canonicalWorkDir,
                readOnlyPaths = canonicalRo,
                readWritePaths = canonicalRw,
                extraExecutables = canonicalExtras,
                environment = env,
                policy =
                    TemplatePolicyConfig(
                        includeSystemLibraries = includeSystemLibraries,
                        procAccess = procAccess,
                        networkPolicy = networkPolicy,
                        degradedPolicy = degradedPolicy,
                        denyChildProcessFork = denyChildProcessFork,
                        maxDuration = maxDuration,
                    ),
                redirects =
                    ProcessRedirects(
                        stdinRedirect = stdinRedirect,
                        stdoutRedirect = stdoutRedirect,
                        stderrRedirect = stderrRedirect,
                        redirectErrorStream = redirectErrorStream,
                    ),
            )
        }

        private fun validatePoliciesAndRedirects() {
            require(networkPolicy != ProcessNetworkPolicy.Unrestricted) {
                "SealedCommandTemplate forbids ProcessNetworkPolicy.Unrestricted"
            }
            require(networkPolicy !is ProcessNetworkPolicy.PreConnectedProxy.UnixSocket) {
                "SealedCommandTemplate forbids PreConnectedProxy.UnixSocket (use SocketPair instead)"
            }
            require(degradedPolicy == ProcessDegradedPolicy.STRICT) {
                "SealedCommandTemplate requires ProcessDegradedPolicy.STRICT"
            }
            requireAllowedRedirect(stdinRedirect, "stdinRedirect")
            requireAllowedRedirect(stdoutRedirect, "stdoutRedirect")
            requireAllowedRedirect(stderrRedirect, "stderrRedirect")
        }

        private fun validateAndNormalizeSegments(
            canonicalRo: Set<Path>,
            canonicalRw: Set<Path>,
        ): List<ArgSegment> {
            val seenSlotNames = LinkedHashSet<String>()
            return segments.map { segment ->
                if (segment is ArgSegment.Slot) {
                    require(seenSlotNames.add(segment.slot.name)) {
                        "Duplicate ArgSlot name in SealedCommandTemplate: '${segment.slot.name}'"
                    }
                    normalizeSlot(segment.slot, canonicalRo, canonicalRw)
                } else {
                    segment
                }
            }
        }

        private fun normalizeSlot(
            slot: ArgSlot,
            canonicalRo: Set<Path>,
            canonicalRw: Set<Path>,
        ): ArgSegment.Slot {
            if (slot !is ArgSlot.ScopedPath) return ArgSegment.Slot(slot)
            val canonicalRoot = canonicalExistingDir(slot.root, "ScopedPath '${slot.name}' root")
            val covered =
                if (slot.writable) {
                    canonicalRw.any { canonicalRoot.startsWith(it) }
                } else {
                    canonicalRw.any { canonicalRoot.startsWith(it) } || canonicalRo.any { canonicalRoot.startsWith(it) }
                }
            require(covered) {
                val expectedAccess = if (slot.writable) "allowReadWrite" else "allowReadOnly or allowReadWrite"
                "ScopedPath '${slot.name}' root $canonicalRoot is not covered by an explicit $expectedAccess path"
            }
            return ArgSegment.Slot(ArgSlot.ScopedPath(slot.name, canonicalRoot, slot.writable))
        }

        private fun buildScrubbedEnv(): Map<String, String> {
            val merged = LinkedHashMap<String, String>()
            merged["PATH"] = DEFAULT_PATH
            merged["LANG"] = DEFAULT_LANG
            merged["HOME"] = DEFAULT_NONEXISTENT_HOME
            merged["TMPDIR"] = DEFAULT_NONEXISTENT_HOME
            merged.putAll(explicitEnv)
            return merged
        }

        private companion object {
            const val DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
            const val DEFAULT_LANG = "C.UTF-8"
            const val DEFAULT_NONEXISTENT_HOME = "/nonexistent"
            val DEFAULT_MAX_DURATION: Duration = Duration.ofMinutes(5)
            val MAX_ALLOWED_DURATION: Duration = Duration.ofHours(24)
            val ROOT_PATH: Path = Path.of("/")

            val FORBIDDEN_ENV_PREFIXES = listOf("LD_", "PYTHON", "PERL5", "RUBY", "GIT_")
            val FORBIDDEN_ENV_KEYS =
                setOf(
                    "NODE_OPTIONS",
                    "BASH_ENV",
                    "ENV",
                    "CDPATH",
                    "IFS",
                    "JAVA_TOOL_OPTIONS",
                    "_JAVA_OPTIONS",
                    "JDK_JAVA_OPTIONS",
                    "GCONV_PATH",
                    "LOCPATH",
                    "HOSTALIASES",
                    "RESOLV_HOST_CONF",
                    "HOME",
                    "TMPDIR",
                )

            fun defaultWorkingDir(): Path = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize()

            fun validatePath(
                path: Path,
                label: String,
            ) {
                requireNoNul(path.toString(), label)
                require(path.isAbsolute) { "$label must be an absolute path: $path" }
            }

            fun validateNonRootPath(
                path: Path,
                label: String,
            ) {
                validatePath(path, label)
                require(path.normalize() != ROOT_PATH) { "$label cannot be '/': $path" }
            }

            fun canonicalExistingPath(
                path: Path,
                label: String,
            ): Path {
                require(Files.exists(path)) { "$label does not exist: $path" }
                val canonical = path.toRealPath()
                require(canonical != ROOT_PATH) { "$label resolves to '/' which is forbidden" }
                return canonical
            }

            fun canonicalExistingFile(
                path: Path,
                label: String,
            ): Path {
                val canonical = canonicalExistingPath(path, label)
                require(Files.isRegularFile(canonical)) { "$label is not a regular file: $canonical" }
                return canonical
            }

            fun canonicalExistingDir(
                path: Path,
                label: String,
            ): Path {
                val canonical = canonicalExistingPath(path, label)
                require(Files.isDirectory(canonical)) { "$label is not a directory: $canonical" }
                return canonical
            }

            fun validateEnvKey(key: String) {
                require(key.isNotEmpty()) { "environment key must not be empty" }
                require(!key.contains('=')) { "environment key must not contain '=': $key" }
                requireNoNul(key, "environment key")
                val upper = key.uppercase(java.util.Locale.ROOT)
                require(FORBIDDEN_ENV_PREFIXES.none(upper::startsWith) && upper !in FORBIDDEN_ENV_KEYS) {
                    "SealedCommandTemplate forbids security-sensitive environment variable: $key"
                }
            }

            fun requireAllowedRedirect(
                redirect: Redirect,
                label: String,
            ) {
                val allowed = redirect == Redirect.PIPE || redirect == Redirect.DISCARD
                require(allowed) { "$label must be Redirect.PIPE or Redirect.DISCARD (was ${redirect.type()})" }
            }

            fun requireNoNul(
                value: String,
                label: String,
            ) {
                require(value.indexOf('\u0000') < 0) { "$label must not contain NUL bytes" }
            }
        }
    }
}
