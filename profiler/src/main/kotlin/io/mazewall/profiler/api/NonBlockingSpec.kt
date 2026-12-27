package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Immutable configuration for [TestProfiler.assertNonBlockingThreads].
 *
 * By default, only threads registered via [TestProfiler.enterTask] or [TestProfiler.wrap] are evaluated.
 * Set [includeUnboundMatchingThreads] to monitor matching OS threads (such as `ForkJoinPool` carriers or
 * event loops) for blocking file/socket/sleep/poll syscalls even without `enterTask()`; contended `futex`
 * checks still require `enterTask()` so idle worker-pool parking does not cause false positives.
 */
@MazewallExperimental
@ApiStatus.Experimental
public class NonBlockingSpec private constructor(
    public val scopeName: String,
    public val threadNameRegex: Regex,
    public val excludedThreadNameRegex: Regex,
    public val ignoreClasspathJars: Boolean,
    public val forbidContendedFutex: Boolean,
    public val includeUnboundMatchingThreads: Boolean,
    public val captureStackTraces: Boolean,
    public val onUnsupportedPlatform: OnUnsupportedPlatform,
) {
    @MazewallExperimental
    @ApiStatus.Experimental
    public class Builder internal constructor() {
        private var scopeName: String = "non-blocking"
        private var threadNameRegex: Regex = DEFAULT_THREAD_NAME_REGEX
        private var excludedThreadNameRegex: Regex = DEFAULT_EXCLUDED_THREAD_NAME_REGEX
        private var ignoreClasspathJars: Boolean = true
        private var forbidContendedFutex: Boolean = false
        private var includeUnboundMatchingThreads: Boolean = false
        private var captureStackTraces: Boolean = true
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX

        public fun scopeName(name: String): Builder =
            apply {
                require(name.isNotBlank()) { "scopeName must not be blank" }
                this.scopeName = name
            }

        public fun threadNameRegex(regex: Regex): Builder = apply { this.threadNameRegex = regex }

        public fun threadNameRegex(pattern: String): Builder = apply { this.threadNameRegex = Regex(pattern) }

        public fun excludedThreadNameRegex(regex: Regex): Builder = apply { this.excludedThreadNameRegex = regex }

        public fun excludedThreadNameRegex(pattern: String): Builder = apply { this.excludedThreadNameRegex = Regex(pattern) }

        @JvmOverloads
        public fun ignoreClasspathJars(enabled: Boolean = true): Builder = apply { this.ignoreClasspathJars = enabled }

        @JvmOverloads
        public fun forbidContendedFutex(enabled: Boolean = true): Builder = apply { this.forbidContendedFutex = enabled }

        @JvmOverloads
        public fun includeUnboundMatchingThreads(enabled: Boolean = true): Builder = apply { this.includeUnboundMatchingThreads = enabled }

        @JvmOverloads
        public fun captureStackTraces(enabled: Boolean = true): Builder = apply { this.captureStackTraces = enabled }

        public fun onUnsupportedPlatform(policy: OnUnsupportedPlatform): Builder = apply { this.onUnsupportedPlatform = policy }

        public fun build(): NonBlockingSpec =
            NonBlockingSpec(
                scopeName = scopeName,
                threadNameRegex = threadNameRegex,
                excludedThreadNameRegex = excludedThreadNameRegex,
                ignoreClasspathJars = ignoreClasspathJars,
                forbidContendedFutex = forbidContendedFutex,
                includeUnboundMatchingThreads = includeUnboundMatchingThreads,
                captureStackTraces = captureStackTraces,
                onUnsupportedPlatform = onUnsupportedPlatform,
            )
    }

    public companion object {
        public val DEFAULT_THREAD_NAME_REGEX: Regex =
            Regex(
                "^(ForkJoinPool-\\d+-worker-\\d+|ForkJoinPool-\\d+-|reactor-http-.*|" +
                    "nioEventLoopGroup-.*|nioEventLoopGro|epollEventLoopGroup-.*|epollEventLoopG|" +
                    "vert\\.x-eventloop.*|vert\\.x-eventloo|DefaultDispatcher-worker-\\d+|DefaultDispatch)$",
            )

        public val DEFAULT_EXCLUDED_THREAD_NAME_REGEX: Regex =
            Regex(
                "^(Read-Poller.*|Write-Poller.*|Poller.*|G1.*|GC Thread.*|ZGC.*|Shenandoah.*|" +
                    "C1 Compiler.*|C2 Compiler.*|VM Thread.*|Service Thread.*|Monitor Deflat.*|JFR.*|" +
                    "Reference Handl.*|Finalizer|Common-Cleaner.*|Signal Dispatch.*|Notification Th.*|Attach Listener.*|mazewall-.*)$",
            )

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
