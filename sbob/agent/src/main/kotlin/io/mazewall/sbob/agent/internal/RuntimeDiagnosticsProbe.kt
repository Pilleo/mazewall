package io.mazewall.sbob.agent.internal

import com.sun.management.HotSpotDiagnosticMXBean
import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.sbob.runtime.KernelCapabilities
import io.mazewall.sbob.runtime.KernelEnforcementBackend
import io.mazewall.sbob.runtime.StartupFlagCheckInput
import java.lang.management.ManagementFactory
import java.nio.file.Path

// @ref: docs/architecture/proposal-sbob-static-generator.md

internal object RuntimeDiagnosticsProbe {
    private val inspectedOptions =
        listOf(
            "HeapDumpOnOutOfMemoryError",
            "HeapDumpPath",
            "ErrorFile",
            "AllocateHeapAt",
        )

    fun captureVmArguments(): List<String> = ManagementFactory.getRuntimeMXBean().inputArguments.toList()

    fun captureStartupInput(
        archiveProperties: Map<String, String> = emptyMap(),
        writableOverridePaths: Set<Path>,
    ): StartupFlagCheckInput =
        StartupFlagCheckInput(
            vmArgs = captureVmArguments(),
            systemProperties = readSystemProperties(),
            archiveProperties = archiveProperties,
            writableOverridePaths = writableOverridePaths,
            diagnosticFlags = readHotSpotDiagnosticFlags(),
        )

    fun readSystemProperties(): Map<String, String> {
        val props = System.getProperties()
        val map = linkedMapOf<String, String>()
        for (name in props.stringPropertyNames()) {
            props.getProperty(name)?.let { map[name] = it }
        }
        return map
    }

    private fun hotSpotDiagnosticBeanOrNull(): HotSpotDiagnosticMXBean? =
        try {
            ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean::class.java)
        } catch (_: IllegalArgumentException) {
            null
        } catch (_: UnsupportedOperationException) {
            null
        }

    fun readHotSpotDiagnosticFlags(): Map<String, String> {
        val bean = hotSpotDiagnosticBeanOrNull() ?: return emptyMap()
        val flags = linkedMapOf<String, String>()
        for (name in inspectedOptions) {
            val value =
                try {
                    bean.getVMOption(name)?.value
                } catch (_: IllegalArgumentException) {
                    null
                }
            if (!value.isNullOrBlank()) {
                flags[name] = value
            }
        }
        return flags
    }
}

/**
 * Non-mutating verification backend used when `-javaagent` runs with `kernelMode=dry-run`
 * or in environments that audit JVM bytecode/flag enforcement without installing Seccomp filters.
 */
internal class DryRunKernelBackend : KernelEnforcementBackend {
    val events: MutableList<String> = mutableListOf()

    override fun probeCapabilities(): KernelCapabilities =
        KernelCapabilities(
            isLinux = true,
            seccompSupported = true,
            seccompTsyncSupported = true,
            landlockSupported = true,
            landlockAbiVersion = DRY_RUN_LANDLOCK_ABI,
            landlockTsyncSupported = true,
        )

    override fun installProcessSeccomp(policy: Policy<PolicyScope.ProcessWideSafe, Uncompiled>) {
        events.add("DRY_RUN:SECCOMP")
    }

    override fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
    ) {
        events.add("DRY_RUN:LANDLOCK:tsync=$tsync")
    }

    override fun applyProcessLandlockWriteAllowlist(
        writablePaths: Set<Path>,
        tsync: Boolean,
        denyExecute: Boolean,
        denyTcpBind: Boolean,
    ) {
        events.add("DRY_RUN:LANDLOCK:tsync=$tsync")
    }

    override fun applyPerTaskIoUringRestriction(allowConnect: Boolean) {
        events.add("DRY_RUN:IO_URING:connect=$allowConnect")
    }

    override fun hasActiveIoUringSqPollThread(): Boolean = false

    private companion object {
        const val DRY_RUN_LANDLOCK_ABI = 8
    }
}
