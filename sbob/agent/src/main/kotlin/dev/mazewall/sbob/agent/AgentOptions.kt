package dev.mazewall.sbob.agent

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
import java.io.File
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

/** Kernel enforcement mode for the HotSpot `-javaagent`. */
public enum class KernelMode {
    ENFORCE,
    DRY_RUN,
    OBSERVE,
}

/**
 * Parsed options governing `-javaagent` Stage K0 behavior, mount verification, writable W2 overrides,
 * optional staging observe-mode report output, and fail-closed halt posture.
 */
public data class AgentOptions(
    public val kernelMode: KernelMode = KernelMode.ENFORCE,
    public val requireReadOnlyMountOverride: Boolean? = null,
    public val writableOverridePaths: Set<Path> = emptySet(),
    public val classpathOverride: String? = null,
    public val haltOnFailure: Boolean = true,
    public val observeReportPath: Path? = null,
) {
    private class Builder {
        var kernelMode: KernelMode = KernelMode.ENFORCE
        var requireReadOnlyMountOverride: Boolean? = null
        var writableOverridePaths: Set<Path> = emptySet()
        var classpathOverride: String? = null
        var haltOnFailure: Boolean = true
        var observeReportPath: Path? = null
    }

    public companion object {
        /** Parses comma-separated `-javaagent` arguments with system-property defaults. */
        public fun parse(
            agentArgs: String?,
            systemProperties: Map<String, String> = defaultSystemProperties(),
        ): AgentOptions {
            val builder = Builder()
            applySystemDefaults(builder, systemProperties)
            if (!agentArgs.isNullOrBlank()) {
                for (rawEntry in agentArgs.split(',')) {
                    val token = rawEntry.trim()
                    if (token.isEmpty()) {
                        continue
                    }
                    val eqIdx = token.indexOf('=')
                    if (eqIdx <= 0) {
                        throw invalidConfig("Malformed agent argument '$token'; expected key=value")
                    }
                    val key = token.substring(0, eqIdx).trim()
                    val value = token.substring(eqIdx + 1).trim()
                    applyKeyValue(builder, key, value)
                }
            }
            if (builder.observeReportPath != null && builder.kernelMode != KernelMode.OBSERVE) {
                throw invalidConfig("Agent option 'observeReport' requires kernelMode=observe")
            }
            return AgentOptions(
                kernelMode = builder.kernelMode,
                requireReadOnlyMountOverride = builder.requireReadOnlyMountOverride,
                writableOverridePaths = builder.writableOverridePaths,
                classpathOverride = builder.classpathOverride,
                haltOnFailure = builder.haltOnFailure,
                observeReportPath = builder.observeReportPath,
            )
        }

        private fun applySystemDefaults(
            builder: Builder,
            props: Map<String, String>,
        ) {
            props["sbob.agent.kernelMode"]?.takeIf { it.isNotBlank() }?.let { raw ->
                val mode = parseKernelMode(raw)
                if (mode != KernelMode.ENFORCE) {
                    throw invalidConfig(
                        "System property 'sbob.agent.kernelMode=$raw' cannot downgrade enforcement; " +
                            "pass kernelMode=$raw explicitly in -javaagent arguments",
                    )
                }
                builder.kernelMode = mode
            }
            props["sbob.agent.requireReadOnlyMount"]?.takeIf { it.isNotBlank() }?.let { raw ->
                val requireRo = parseBoolean("sbob.agent.requireReadOnlyMount", raw)
                if (!requireRo) {
                    throw invalidConfig(
                        "System property 'sbob.agent.requireReadOnlyMount=false' cannot downgrade mount verification; " +
                            "pass requireReadOnlyMount=false explicitly in -javaagent arguments",
                    )
                }
                builder.requireReadOnlyMountOverride = true
            }
            rejectIfPresent(
                props,
                "sbob.agent.writablePaths",
                "cannot widen Landlock write allowlist; pass writablePaths explicitly in -javaagent arguments",
            )
            rejectIfPresent(
                props,
                "sbob.agent.observeReport",
                "cannot enable observe report output; pass observeReport explicitly in -javaagent arguments",
            )
        }

        private fun rejectIfPresent(
            props: Map<String, String>,
            key: String,
            reason: String,
        ) {
            if (!props[key].isNullOrBlank()) {
                throw invalidConfig("System property '$key' $reason")
            }
        }

        private fun applyKeyValue(
            builder: Builder,
            key: String,
            value: String,
        ) {
            when (key) {
                "kernelMode" -> builder.kernelMode = parseKernelMode(value)
                "requireReadOnlyMount" -> builder.requireReadOnlyMountOverride = parseBoolean(key, value)
                "writablePaths" -> builder.writableOverridePaths = parsePaths(value)
                "observeReport" -> builder.observeReportPath = parseObserveReportPath(value)
                "classpath" -> {
                    if (value.isBlank()) {
                        throw invalidConfig("Agent option 'classpath' must not be blank")
                    }
                    builder.classpathOverride = value
                }
                "haltOnFailure" -> builder.haltOnFailure = parseBoolean(key, value)
                else -> throw invalidConfig("Unknown SBoB agent option '$key'")
            }
        }

        private fun parseObserveReportPath(raw: String): Path {
            if (raw.isBlank()) {
                throw invalidConfig("Agent option 'observeReport' must not be blank")
            }
            return Path.of(raw).toAbsolutePath().normalize()
        }

        private fun parseKernelMode(raw: String): KernelMode =
            when (raw.lowercase(java.util.Locale.ROOT)) {
                "enforce" -> KernelMode.ENFORCE
                "dry-run", "dry_run" -> KernelMode.DRY_RUN
                "observe" -> KernelMode.OBSERVE
                else -> throw invalidConfig("Invalid kernelMode '$raw'; expected enforce | dry-run | observe")
            }

        private fun parseBoolean(
            key: String,
            raw: String,
        ): Boolean =
            when (raw.lowercase(java.util.Locale.ROOT)) {
                "true" -> true
                "false" -> false
                else -> throw invalidConfig("Invalid boolean for '$key': '$raw'")
            }

        private fun parsePaths(raw: String): Set<Path> {
            val paths =
                raw
                    .split(File.pathSeparator)
                    .map(String::trim)
                    .filter(String::isNotEmpty)
                    .map { Path.of(it).toAbsolutePath().normalize() }
                    .toCollection(linkedSetOf())
            if (paths.isEmpty()) {
                throw invalidConfig("Agent option 'writablePaths' must not be blank")
            }
            return java.util.Collections.unmodifiableSet(paths)
        }

        private fun defaultSystemProperties(): Map<String, String> {
            val props = System.getProperties()
            val result = linkedMapOf<String, String>()
            for (name in props.stringPropertyNames()) {
                props.getProperty(name)?.let { result[name] = it }
            }
            return result
        }

        private fun invalidConfig(message: String): SbobFailureException = SbobFailureException(ExitCode.ERR_INVALID_CONFIGURATION, message)
    }
}
