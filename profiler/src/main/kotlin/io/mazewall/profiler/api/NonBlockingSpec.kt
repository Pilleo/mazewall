package io.mazewall.profiler.api

import io.mazewall.enforcer.api.MazewallExperimental
import org.jetbrains.annotations.ApiStatus

// @ref: docs/architecture/proposal-testing-profiler.md

/** Immutable configuration for [TestProfiler.assertNonBlockingThreads]. */
@MazewallExperimental
@ApiStatus.Experimental
public class NonBlockingSpec private constructor(
    public val scopeName: String,
    public val threadNameRegex: Regex,
    public val excludedThreadNameRegex: Regex,
    public val ignoreClasspathJars: Boolean,
    public val forbidContendedFutex: Boolean,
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
        private var captureStackTraces: Boolean = true
        private var onUnsupportedPlatform: OnUnsupportedPlatform = OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX

        public fun scopeName(name: String): Builder = apply { this.scopeName = name }

        public fun threadNameRegex(regex: Regex): Builder = apply { this.threadNameRegex = regex }

        public fun threadNameRegex(pattern: String): Builder = apply { this.threadNameRegex = Regex(pattern) }

        public fun excludedThreadNameRegex(regex: Regex): Builder = apply { this.excludedThreadNameRegex = regex }

        public fun excludedThreadNameRegex(pattern: String): Builder = apply { this.excludedThreadNameRegex = Regex(pattern) }

        @JvmOverloads
        public fun ignoreClasspathJars(enabled: Boolean = true): Builder = apply { this.ignoreClasspathJars = enabled }

        @JvmOverloads
        public fun forbidContendedFutex(enabled: Boolean = false): Builder = apply { this.forbidContendedFutex = enabled }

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
                captureStackTraces = captureStackTraces,
                onUnsupportedPlatform = onUnsupportedPlatform,
            )
    }

    public companion object {
        public val DEFAULT_THREAD_NAME_REGEX: Regex =
            Regex("^(ForkJoinPool-\\d+-worker-\\d+|reactor-http-.*|nioEventLoopGroup-.*|DefaultDispatcher-worker-\\d+)$")

        public val DEFAULT_EXCLUDED_THREAD_NAME_REGEX: Regex =
            Regex("^(Read-Poller.*|Write-Poller.*|Poller.*|G1.*|ZGC.*|C1 Compiler.*|C2 Compiler.*|VM Thread.*|JFR.*|Reference Handler|Finalizer|Common-Cleaner|mazewall-.*)$")

        @JvmStatic
        public fun builder(): Builder = Builder()
    }
}
