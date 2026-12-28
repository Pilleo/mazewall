package io.mazewall.enforcer.api

import io.mazewall.enforcer.subprocess.SubprocessLauncher
import io.mazewall.landlock.SystemTlsCertDiscovery
import org.jetbrains.annotations.ApiStatus
import java.io.IOException
import java.lang.ProcessBuilder.Redirect
import java.nio.file.Files
import java.nio.file.Path

/**
 * Virtual-thread-safe launcher for sandboxed external OS processes (Landlock + Seccomp-BPF + scrubbed env).
 *
 * Unlike in-JVM containment, `MazewallProcess` confines only the spawned child process on an
 * ephemeral unrestricted platform thread and never installs `TSYNC` or process-wide filters onto
 * host JVM worker threads.
 */
@ApiStatus.Experimental
@MazewallExperimental
public object MazewallProcess {
    /** Starts a sandboxed process directly from an immutable [ProcessSandboxSpec]. */
    @JvmStatic
    @Throws(IOException::class)
    public fun start(spec: ProcessSandboxSpec): SandboxedProcess = SubprocessLauncher.start(spec)

    /** Creates a builder targeting [executable] with optional [args]. */
    @JvmStatic
    public fun builder(
        executable: Path,
        vararg args: String,
    ): Builder = Builder(executable, args.toList())

    /** Creates a builder targeting [executable] with argument list [args]. */
    @JvmStatic
    public fun builder(
        executable: Path,
        args: List<String>,
    ): Builder = Builder(executable, args.toList())

    /** Fluent builder constructing validated [ProcessSandboxSpec] instances. */
    @ApiStatus.Experimental
    @MazewallExperimental
    public class Builder internal constructor(
        private val executable: Path,
        args: List<String>,
    ) {
        private val argList: List<String> = args.toList()
        private var workingDir: Path? = null
        private val readOnlyPaths = LinkedHashSet<Path>()
        private val readWritePaths = LinkedHashSet<Path>()
        private val extraExecutables = LinkedHashSet<Path>()
        private val explicitEnv = LinkedHashMap<String, String>()
        private val passThroughKeys = LinkedHashSet<String>()
        private var includeSystemLibraries: Boolean = true
        private var procAccess: ProcAccess = ProcAccess.NONE
        private var networkPolicy: ProcessNetworkPolicy = ProcessNetworkPolicy.DenyAll
        private var degradedPolicy: ProcessDegradedPolicy = ProcessDegradedPolicy.STRICT
        private var denyChildProcessFork: Boolean = false
        private var cgroupLimits: ProcessCgroupLimits? = null
        private var stdinRedirect: Redirect = Redirect.PIPE
        private var stdoutRedirect: Redirect = Redirect.PIPE
        private var stderrRedirect: Redirect = Redirect.PIPE
        private var redirectErrorStream: Boolean = false

        init {
            validatePath(executable, "executable")
            argList.forEachIndexed { index, arg -> requireNoNul(arg, "args[$index]") }
        }

        /**
         * Sets child working directory (defaults to canonical `user.dir` if omitted).
         * Setting `workingDir` changes CWD only (`chdir`); it does NOT implicitly grant
         * Landlock `READ_DIR`, `READ_FILE`, or `WRITE_FILE` on [dir].
         */
        public fun workingDir(dir: Path): Builder =
            apply {
                validatePath(dir, "workingDir")
                this.workingDir = dir
            }

        /** Grants read-only filesystem access to [paths] (file read or directory list+read). */
        public fun allowReadOnly(vararg paths: Path): Builder =
            apply {
                paths.forEach { path ->
                    validatePath(path, "readOnlyPath")
                    readOnlyPaths.add(path)
                }
            }

        /** Grants read-write filesystem access to [paths] (without execute or device creation rights). */
        public fun allowReadWrite(vararg paths: Path): Builder =
            apply {
                paths.forEach { path ->
                    validatePath(path, "readWritePath")
                    readWritePaths.add(path)
                }
            }

        /** Allows executing additional helper binaries explicitly (no shell expansion). */
        public fun allowExecutable(vararg binaries: Path): Builder =
            apply {
                binaries.forEach { binary ->
                    validatePath(binary, "extraExecutable")
                    extraExecutables.add(binary)
                }
            }

        /** Discovers and grants read-only access to host TLS CA certificate stores and symlink targets. */
        public fun allowSystemTlsCerts(): Builder =
            apply {
                SystemTlsCertDiscovery.discoverTrustPaths().forEach { readOnlyPaths.add(it) }
            }

        /** Adds or overrides a scrubbed child environment variable. */
        public fun env(
            key: String,
            value: String,
        ): Builder =
            apply {
                validateEnvKey(key)
                requireNoNul(value, "environment value for $key")
                explicitEnv[key] = value
            }

        /** Copies specified environment variables from the host process when present. */
        public fun passThroughEnv(vararg keys: String): Builder =
            apply {
                keys.forEach { key ->
                    validateEnvKey(key)
                    passThroughKeys.add(key)
                }
            }

        /** Disables default read grants on host `/lib*`, `/usr/lib*`, `/etc/ld.so.cache`, and `PT_INTERP`. */
        public fun withoutSystemLibraries(): Builder =
            apply {
                includeSystemLibraries = false
            }

        /** Configures `/proc` visibility (`ProcAccess.NONE` by default). */
        public fun procAccess(access: ProcAccess): Builder =
            apply {
                this.procAccess = access
            }

        /** Configures network socket/connect/bind policy (`ProcessNetworkPolicy.DenyAll` by default). */
        public fun networkPolicy(policy: ProcessNetworkPolicy): Builder =
            apply {
                this.networkPolicy = policy
            }

        /** Configures behavior when optional kernel/glibc features are absent (`STRICT` by default). */
        public fun degradedPolicy(policy: ProcessDegradedPolicy): Builder =
            apply {
                this.degradedPolicy = policy
            }

        /**
         * When `true`, blocks child process creation (`fork`, `vfork`, `clone3`, non-thread `clone`,
         * and `setpgid`), mediating `posix_spawn`'s single `clone(CLONE_VM | CLONE_VFORK)` (and
         * initial `execve`/`execveat` when no extra executables are configured) via a one-shot
         * ephemeral `SECCOMP_FILTER_FLAG_NEW_LISTENER` closed immediately when `posix_spawn` returns.
         */
        public fun denyChildProcessFork(deny: Boolean = true): Builder =
            apply {
                this.denyChildProcessFork = deny
            }

        /** Configures optional delegated cgroup v2 limits (`pids.max`, `memory.max`, `cgroup.kill`). */
        public fun cgroupLimits(limits: ProcessCgroupLimits): Builder =
            apply {
                this.cgroupLimits = limits
            }

        /** Configures child standard input redirection. */
        public fun redirectInput(source: Redirect): Builder =
            apply {
                this.stdinRedirect = source
            }

        /** Configures child standard output redirection. */
        public fun redirectOutput(destination: Redirect): Builder =
            apply {
                this.stdoutRedirect = destination
            }

        /** Configures child standard error redirection. */
        public fun redirectError(destination: Redirect): Builder =
            apply {
                this.stderrRedirect = destination
            }

        /** Merges child stderr into stdout when `true`. */
        public fun redirectErrorStream(merge: Boolean): Builder =
            apply {
                this.redirectErrorStream = merge
            }

        /** Inherits host stdin, stdout, and stderr descriptors into the child process. */
        public fun inheritIO(): Builder =
            apply {
                this.stdinRedirect = Redirect.INHERIT
                this.stdoutRedirect = Redirect.INHERIT
                this.stderrRedirect = Redirect.INHERIT
            }

        /** Builds an immutable, validated [ProcessSandboxSpec]. */
        public fun buildSpec(): ProcessSandboxSpec =
            buildSpecWithHostEnv(
                hostEnv = System.getenv(),
                defaultWorkingDir = Path.of(System.getProperty("user.dir")).toAbsolutePath().normalize(),
            )

        internal fun buildSpecWithHostEnv(
            hostEnv: Map<String, String>,
            defaultWorkingDir: Path,
        ): ProcessSandboxSpec {
            val resolvedWorkDir = workingDir ?: defaultWorkingDir
            val scratchDir = readWritePaths.firstOrNull { Files.isDirectory(it) } ?: readWritePaths.firstOrNull()
            val scratchHome = scratchDir?.toString() ?: DEFAULT_NONEXISTENT_HOME

            val mergedEnv = LinkedHashMap<String, String>()
            mergedEnv["PATH"] = DEFAULT_PATH
            mergedEnv["LANG"] = DEFAULT_LANG
            mergedEnv["HOME"] = scratchHome
            mergedEnv["TMPDIR"] = scratchHome

            passThroughKeys.forEach { key ->
                val value = hostEnv[key]
                if (value != null) {
                    requireNoNul(value, "host environment value for $key")
                    mergedEnv[key] = value
                }
            }
            mergedEnv.putAll(explicitEnv)

            return ProcessSandboxSpec(
                command = listOf(executable.toString()) + argList,
                workingDir = resolvedWorkDir,
                readOnlyPaths = readOnlyPaths,
                readWritePaths = readWritePaths,
                extraExecutables = extraExecutables,
                environment = mergedEnv,
                options =
                    ProcessPolicyOptions(
                        includeSystemLibraries = includeSystemLibraries,
                        procAccess = procAccess,
                        networkPolicy = networkPolicy,
                        degradedPolicy = degradedPolicy,
                        denyChildProcessFork = denyChildProcessFork,
                        cgroupLimits = cgroupLimits,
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

        /** Builds the specification and launches the sandboxed process immediately. */
        @Throws(IOException::class)
        public fun start(): SandboxedProcess = MazewallProcess.start(buildSpec())

        private companion object {
            const val DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
            const val DEFAULT_LANG = "C.UTF-8"
            const val DEFAULT_NONEXISTENT_HOME = "/nonexistent"

            fun validatePath(
                path: Path,
                label: String,
            ) {
                requireNoNul(path.toString(), label)
                require(path.isAbsolute) { "$label must be an absolute path: $path" }
            }

            fun validateEnvKey(key: String) {
                require(key.isNotEmpty()) { "environment key must not be empty" }
                require(!key.contains('=')) { "environment key must not contain '=': $key" }
                requireNoNul(key, "environment key")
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
