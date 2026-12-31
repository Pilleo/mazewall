package dev.mazewall.portal.spi
import dev.mazewall.platform.lifecycle.MazewallInternal

/**
 * Shared CLI flag constants and strict single-occurrence parsers for `PortalWorkerMain`.
 */
@MazewallInternal
public object PortalWorkerArgs {
    public const val COMPLETE_PROFILE: String = "--complete-profile"
    public const val PRE_EXEC_LANDLOCK: String = "--pre-exec-landlock"
    public const val LANDLOCK_CANARY: String = "--landlock-canary"
    public const val ALLOW_SCRATCH_FS_WRITES: String = "--allow-scratch-fs-writes"
    public const val PARENT_SESSION: String = "--parent-session"
    public const val PARENT_TIMEOUT_MS: String = "--parent-timeout-ms"
    public const val LAUNCH_CONTRACT: String = "--launch-contract"
    public const val REQUIRE_CGROUP: String = "--require-cgroup"
    public const val ISOLATED_LAUNCH_ID: String = "--isolated-launch-id"
    public const val WORKER_GROUP: String = "--worker-group"
    public const val WORKER_BUNDLE: String = "--worker-bundle"
    public const val WORKER_GENERATION: String = "--worker-generation"
    public const val GUEST_CLASSPATH: String = "--guest-classpath"
    public const val AUDIT_CANARY: String = "--audit-canary"
    public const val LOG_SECCOMP_DENIALS: String = "--log-seccomp-denials"
    public const val SECCOMP_ONLY: String = "--seccomp-only"
    public const val DEV_UNCONTAINED_SOCKET: String = "--dev-uncontained-socket"
    public const val WORKER_MAX_OPEN_FILES: String = PortalOpenFileLimit.ARGUMENT
    public const val WORKER_MAX_CONCURRENCY: String = "--worker-max-concurrency"
    public const val WORKER_MAX_HANDLES: String = "--worker-max-handles"

    private const val OPEN_FILE_LIMIT_PREFIX_INDEX = 1

    public fun singleFlag(
        args: Array<String>,
        flag: String,
        duplicateMessage: String = "duplicate $flag flag",
    ): Boolean {
        val count = args.count { it == flag }
        require(count <= 1) { duplicateMessage }
        return count == 1
    }

    public fun optionalValue(
        args: Array<String>,
        flag: String,
        duplicateMessage: String = "duplicate $flag flag",
        missingMessage: String = "missing value for $flag",
    ): String? {
        val count = args.count { it == flag }
        if (count == 0) return null
        require(count == 1) { duplicateMessage }
        val index = args.indexOf(flag)
        return requireNotNull(args.getOrNull(index + 1)) { missingMessage }
    }

    public fun requiredValue(
        args: Array<String>,
        flag: String,
        message: String = "missing or duplicate $flag",
    ): String {
        val index = args.indexOf(flag)
        require(index >= 0 && args.count { it == flag } == 1) { message }
        return requireNotNull(args.getOrNull(index + 1)) { message }
    }

    /** The broker puts the optional open-file cap immediately after the socket path. */
    public fun parsePrefixOpenFileLimit(args: Array<String>): Int? {
        if (args.getOrNull(OPEN_FILE_LIMIT_PREFIX_INDEX) != WORKER_MAX_OPEN_FILES) return null
        require(args.getOrNull(OPEN_FILE_LIMIT_PREFIX_INDEX + 2) != WORKER_MAX_OPEN_FILES) {
            "duplicate worker open-file limit"
        }
        val raw = args.getOrNull(OPEN_FILE_LIMIT_PREFIX_INDEX + 1)
        return raw?.toIntOrNull()?.takeIf { it > 0 && it.toString() == raw }
            ?: throw IllegalArgumentException("invalid required worker open-file limit")
    }

    public fun parseMaxConcurrency(args: Array<String>): Int {
        val raw =
            optionalValue(
                args = args,
                flag = WORKER_MAX_CONCURRENCY,
                duplicateMessage = "duplicate $WORKER_MAX_CONCURRENCY flag",
                missingMessage = "missing value for $WORKER_MAX_CONCURRENCY",
            ) ?: return 1
        val parsed = raw.toIntOrNull()?.takeIf { it in 1..MAX_CONCURRENCY_PER_WORKER && it.toString() == raw }
        return requireNotNull(parsed) { "invalid $WORKER_MAX_CONCURRENCY value: $raw" }
    }

    public fun parseMaxHandles(args: Array<String>): Int {
        val raw =
            optionalValue(
                args = args,
                flag = WORKER_MAX_HANDLES,
                duplicateMessage = "duplicate $WORKER_MAX_HANDLES flag",
                missingMessage = "missing value for $WORKER_MAX_HANDLES",
            ) ?: return DEFAULT_MAX_HANDLES_PER_WORKER
        val parsed = raw.toIntOrNull()?.takeIf { it in 1..MAX_HANDLES_PER_WORKER_LIMIT && it.toString() == raw }
        return requireNotNull(parsed) { "invalid $WORKER_MAX_HANDLES value: $raw" }
    }

    public const val MAX_CONCURRENCY_PER_WORKER: Int = 256
    public const val DEFAULT_MAX_HANDLES_PER_WORKER: Int = 1_024
    public const val MAX_HANDLES_PER_WORKER_LIMIT: Int = 65_536
}
