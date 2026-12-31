package dev.mazewall.enforcer.api

import dev.mazewall.landlock.SystemTlsCertDiscovery
import org.jetbrains.annotations.ApiStatus
import java.nio.file.Path

/**
 * Shared fluent base builder for configuring sandboxed external OS processes
 * ([MazewallProcess.Builder] and [SealedCommandTemplate.Builder]).
 */
@ApiStatus.Experimental
@MazewallExperimental
public abstract class ProcessSandboxBuilder<B : ProcessSandboxBuilder<B>> internal constructor() {
    protected var workingDir: Path? = null
    protected val readOnlyPaths: LinkedHashSet<Path> = LinkedHashSet()
    protected val readWritePaths: LinkedHashSet<Path> = LinkedHashSet()
    protected val extraExecutables: LinkedHashSet<Path> = LinkedHashSet()
    protected val explicitEnv: LinkedHashMap<String, String> = LinkedHashMap()
    protected var includeSystemLibraries: Boolean = true
    protected var procAccess: ProcAccess = ProcAccess.NONE
    protected var networkPolicy: ProcessNetworkPolicy = ProcessNetworkPolicy.DenyAll
    protected var denyChildProcessFork: Boolean = false
    protected var redirectErrorStream: Boolean = false

    protected abstract fun self(): B

    /** Sets child working directory (defaults to canonical `user.dir` if omitted). */
    public open fun workingDir(dir: Path): B {
        validatePath(dir, "workingDir")
        this.workingDir = dir
        return self()
    }

    /** Grants read-only filesystem access to [paths] (file read or directory list+read). */
    public open fun allowReadOnly(vararg paths: Path): B {
        paths.forEach { path ->
            validatePath(path, "readOnlyPath")
            readOnlyPaths.add(path)
        }
        return self()
    }

    /** Grants read-write filesystem access to [paths] (without execute or device creation rights). */
    public open fun allowReadWrite(vararg paths: Path): B {
        paths.forEach { path ->
            validatePath(path, "readWritePath")
            readWritePaths.add(path)
        }
        return self()
    }

    /** Allows executing additional helper binaries explicitly (no shell expansion). */
    public open fun allowExecutable(vararg binaries: Path): B {
        binaries.forEach { binary ->
            validatePath(binary, "extraExecutable")
            extraExecutables.add(binary)
        }
        return self()
    }

    /** Discovers and grants read-only access to host TLS CA certificate stores and symlink targets. */
    public open fun allowSystemTlsCerts(): B {
        SystemTlsCertDiscovery.discoverTrustPaths().forEach { path ->
            validatePath(path, "tlsCertPath")
            readOnlyPaths.add(path)
        }
        return self()
    }

    /** Adds or overrides a scrubbed child environment variable. */
    public open fun env(
        key: String,
        value: String,
    ): B {
        validateEnvKey(key)
        requireNoNul(value, "environment value for $key")
        explicitEnv[key] = value
        return self()
    }

    /** Disables default read grants on host `/lib*`, `/usr/lib*`, `/etc/ld.so.cache`, and `PT_INTERP`. */
    public open fun withoutSystemLibraries(): B {
        includeSystemLibraries = false
        return self()
    }

    /** Configures `/proc` visibility (`ProcAccess.NONE` by default). */
    public open fun procAccess(access: ProcAccess): B {
        this.procAccess = access
        return self()
    }

    /** Configures network socket/connect/bind policy (`ProcessNetworkPolicy.DenyAll` by default). */
    public open fun networkPolicy(policy: ProcessNetworkPolicy): B {
        this.networkPolicy = policy
        return self()
    }

    /** Configures whether child process creation (`fork`, `vfork`, `clone3`, standalone `clone`) is denied. */
    public open fun denyChildProcessFork(deny: Boolean): B {
        this.denyChildProcessFork = deny
        return self()
    }

    /** Merges child stderr into stdout when `true`. */
    public open fun redirectErrorStream(merge: Boolean): B {
        this.redirectErrorStream = merge
        return self()
    }

    protected open fun validatePath(
        path: Path,
        label: String,
    ) {
        requireNoNul(path.toString(), label)
        require(path.isAbsolute) { "$label must be an absolute path: $path" }
    }

    protected open fun validateEnvKey(key: String) {
        require(key.isNotEmpty()) { "environment key must not be empty" }
        require(!key.contains('=')) { "environment key must not contain '=': $key" }
        requireNoNul(key, "environment key")
    }

    protected fun requireNoNul(
        value: String,
        label: String,
    ) {
        require(value.indexOf('\u0000') < 0) { "$label must not contain NUL bytes" }
    }
}
