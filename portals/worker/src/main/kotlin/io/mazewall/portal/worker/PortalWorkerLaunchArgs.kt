package io.mazewall.portal.worker

import io.mazewall.portal.spi.PortalWorkerArgs
import io.mazewall.portal.spi.RuntimePortalProtocol
import java.nio.file.Path

internal object PortalWorkerLaunchArgs {
    fun parseWorkerLaunchPlan(
        args: Array<String>,
        property: (String) -> String? = System::getProperty,
    ): PortalWorkerMain.WorkerLaunchDecision {
        if (args.isEmpty()) return PortalWorkerMain.WorkerLaunchDecision.MissingSocket
        require(PortalWorkerArgs.COMPLETE_PROFILE !in args) {
            "Use :portals:worker:runPortalProfileDiagnostics for standalone --complete-profile launches"
        }
        val maxOpenFiles = PortalWorkerOpenFiles.parse(args)
        val preExec = parsePreExecArgs(args)
        val idleTimeoutMs = parseIdleTimeoutMs(property("io.mazewall.portal.worker.idleTimeoutMs"))
        val rawConfig = RawPortalWorkerBootstrap.parse(args, property("io.mazewall.portal.worker.dispatchers"))
        val guestClasspath = PortalWorkerGuestClasspath.parse(args)
        val runtimeConfig = RuntimePortalWorkerBootstrap.parse(args, property("io.mazewall.portal.worker.dispatchers"), guestClasspath)
        require(guestClasspath.isEmpty() || rawConfig == null) { "raw portal worker cannot be combined with ${PortalWorkerArgs.GUEST_CLASSPATH}" }
        require(rawConfig == null || runtimeConfig == null) { "raw portal worker cannot be combined with runtime portal worker" }
        val parentSession =
            PortalWorkerArgs.optionalValue(args, PortalWorkerArgs.PARENT_SESSION, "duplicate required parent startup session", "missing required parent session")
        val parent = parseParentLaunchOptions(args, parentSession)
        val (group, bundle) = parseGenerationSelectors(args, rawConfig, enforceStrict = parentSession != null && runtimeConfig == null)
        val inheritedFd = PortalWorkerInheritedFd.parse(args)
        if (inheritedFd != null) {
            require(args[0] == "inherited-fd:3") { "Expected socket placeholder 'inherited-fd:3' when --inherited-fd 3 is set" }
        }
        val logSeccompDenials = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.LOG_SECCOMP_DENIALS)
        val devReattachSocket = PortalWorkerDevReattach.parse(args)
        if (devReattachSocket != null) {
            require(preExec is PortalWorkerMain.PreExecMode.Disabled) {
                "${PortalWorkerArgs.DEV_REATTACH_SOCKET} cannot be combined with ${PortalWorkerArgs.PRE_EXEC_LANDLOCK}"
            }
            require(parentSession == null) { "${PortalWorkerArgs.DEV_REATTACH_SOCKET} cannot be combined with ${PortalWorkerArgs.PARENT_SESSION}" }
            require(inheritedFd == null) { "${PortalWorkerArgs.DEV_REATTACH_SOCKET} cannot be combined with --inherited-fd" }
            require(parent.isolatedLaunchId == null) { "${PortalWorkerArgs.DEV_REATTACH_SOCKET} cannot be combined with ${PortalWorkerArgs.ISOLATED_LAUNCH_ID}" }
        }
        val effectiveIdleTimeoutMs =
            io.mazewall.portal.PortalDevReattach.effectiveTimeoutMs(
                configuredTimeoutMs = idleTimeoutMs,
                devReattachActive = devReattachSocket != null,
            )
        return PortalWorkerMain.WorkerLaunchDecision.Ready(
            PortalWorkerMain.WorkerLaunchPlan(
                socketPath = devReattachSocket?.toString() ?: args[0],
                preExec = preExec,
                idleTimeoutMs = effectiveIdleTimeoutMs,
                rawConfig = rawConfig,
                parentSession = parentSession,
                parentTimeoutMs = parent.timeoutMs,
                launchContractArg = parent.launchContractArg,
                requireCgroup = parent.requireCgroup,
                isolatedLaunchId = parent.isolatedLaunchId,
                group = group,
                bundle = bundle,
                expectedGeneration = parent.expectedGeneration,
                auditCanary = parseAuditCanary(args),
                guestClasspath = guestClasspath,
                runtimeConfig = runtimeConfig,
                maxConcurrency = PortalWorkerArgs.parseMaxConcurrency(args),
                inheritedFd = inheritedFd,
                maxOpenFiles = maxOpenFiles,
                logSeccompDenials = logSeccompDenials,
                devReattachSocket = devReattachSocket,
            ),
        )
    }

    fun parseParentLaunchOptions(
        args: Array<String>,
        parentSession: String?,
    ): PortalWorkerStartupAuth.ParentLaunchOptions {
        if (parentSession == null) return PortalWorkerStartupAuth.ParentLaunchOptions(null, null, false, null, null)
        val rawTimeout = PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.PARENT_TIMEOUT_MS, "missing or duplicate parent startup deadline")
        val timeout = requireNotNull(rawTimeout.toLongOrNull()) { "invalid parent startup deadline" }
        require(timeout > 0) { "parent startup deadline must be positive" }
        val launchArg = PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.LAUNCH_CONTRACT, "missing or duplicate required launch contract")
        val isolatedId = PortalWorkerMain.isolatedLaunchId(args)
        val requireCgroup = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.REQUIRE_CGROUP, "duplicate required cgroup selector")
        val expectedGeneration =
            PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.WORKER_GENERATION, "missing or duplicate required worker generation")
        return PortalWorkerStartupAuth.ParentLaunchOptions(timeout, launchArg, requireCgroup, isolatedId, expectedGeneration)
    }

    fun parseGenerationSelectors(
        args: Array<String>,
        rawConfig: RawPortalWorkerConfig?,
        enforceStrict: Boolean,
    ): Pair<String?, Path?> {
        if (!enforceStrict || rawConfig != null) {
            val group = args.indexOf(PortalWorkerArgs.WORKER_GROUP).takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
            return group to null
        }
        require(
            args.count { it == PortalWorkerArgs.WORKER_GROUP } <= 1 &&
                args.count { it == PortalWorkerArgs.WORKER_BUNDLE } <= 1,
        ) { "duplicate worker generation selector" }
        val group = args.indexOf(PortalWorkerArgs.WORKER_GROUP).takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
        require(PortalWorkerArgs.WORKER_GROUP !in args || !group.isNullOrBlank()) { "missing required worker group" }
        val bundle =
            args.indexOf(PortalWorkerArgs.WORKER_BUNDLE).takeIf { it >= 0 }?.let {
                Path.of(requireNotNull(args.getOrNull(it + 1)))
            }
        return group to bundle
    }

    fun verifyWorkerGeneration(
        expectedGeneration: String,
        actual: io.mazewall.portal.spi.PortalWorkerGeneration,
    ) {
        require(expectedGeneration == "${actual.inputs}:${actual.manifests}:${actual.runtime}") {
            "actual worker inputs do not match required launch generation"
        }
    }

    fun parsePreExecArgs(args: Array<String>): PortalWorkerMain.PreExecMode {
        val enabled = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.PRE_EXEC_LANDLOCK)
        val allowScratchFsWrites = PortalWorkerArgs.singleFlag(args, PortalWorkerArgs.ALLOW_SCRATCH_FS_WRITES)
        require(!allowScratchFsWrites || enabled) {
            "${PortalWorkerArgs.ALLOW_SCRATCH_FS_WRITES} requires ${PortalWorkerArgs.PRE_EXEC_LANDLOCK}"
        }
        val rawCanary =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.LANDLOCK_CANARY,
                missingMessage = "missing --landlock-canary path",
            )
        val canary =
            if (rawCanary != null) {
                require(enabled) { "--landlock-canary requires --pre-exec-landlock" }
                require(rawCanary.isNotEmpty() && !rawCanary.startsWith("--")) { "invalid --landlock-canary path" }
                Path.of(rawCanary)
            } else {
                null
            }
        if (enabled) {
            return PortalWorkerMain.PreExecMode.Enabled(canary = canary, allowScratchFsWrites = allowScratchFsWrites)
        }
        return PortalWorkerMain.PreExecMode.Disabled
    }

    fun parseIdleTimeoutMs(raw: String?): Long {
        val timeout = raw?.toLongOrNull() ?: 30_000L
        require(timeout > 0) { "portal worker idle timeout must be positive" }
        return timeout
    }

    fun isolatedLaunchId(args: Array<String>): java.util.UUID? {
        val rawUuid =
            PortalWorkerArgs.optionalValue(
                args = args,
                flag = PortalWorkerArgs.ISOLATED_LAUNCH_ID,
                duplicateMessage = "duplicate isolated launch identity",
                missingMessage = "invalid isolated launch UUID",
            ) ?: return null
        return try {
            java.util.UUID.fromString(rawUuid)
        } catch (invalid: IllegalArgumentException) {
            throw IllegalArgumentException("invalid isolated launch UUID", invalid)
        }
    }

    fun captureRequiredGenerationForPlan(
        plan: PortalWorkerMain.WorkerLaunchPlan,
        classpath: String,
        classLoader: ClassLoader,
        loadManifests: (ClassLoader) -> List<io.mazewall.portal.PortalServiceManifest>,
        captureRaw: (String, RawPortalWorkerConfig, ClassLoader) -> io.mazewall.portal.spi.PortalWorkerGeneration,
        captureStandard: (String, Path?, List<io.mazewall.portal.PortalServiceManifest>) -> io.mazewall.portal.spi.PortalWorkerGeneration,
        readGuestManifests: (String) -> List<io.mazewall.portal.PortalServiceManifest>,
    ): io.mazewall.portal.spi.PortalWorkerGeneration =
        PortalWorkerStartupAuth.captureGenerationCore(
            request =
                PortalWorkerStartupAuth.GenerationRequest(
                    group = plan.group,
                    bundle = plan.bundle,
                    rawConfig = plan.rawConfig,
                    expectedGeneration = requireNotNull(plan.expectedGeneration) { "missing required worker generation" },
                    guestClasspath = plan.guestClasspath,
                ),
            classpath = classpath,
            classLoader = classLoader,
            loadManifests = loadManifests,
            captureRaw = captureRaw,
            captureStandard = captureStandard,
            readGuestManifests = readGuestManifests,
        )

    fun captureRequiredGeneration(
        args: Array<String>,
        group: String?,
        rawConfig: RawPortalWorkerConfig?,
        classpath: String,
        classLoader: ClassLoader,
        loadManifests: (ClassLoader) -> List<io.mazewall.portal.PortalServiceManifest>,
        captureRaw: (String, RawPortalWorkerConfig, ClassLoader) -> io.mazewall.portal.spi.PortalWorkerGeneration,
        captureStandard: (String, Path?, List<io.mazewall.portal.PortalServiceManifest>) -> io.mazewall.portal.spi.PortalWorkerGeneration,
        guestClasspath: List<Path>,
        readGuestManifests: (String) -> List<io.mazewall.portal.PortalServiceManifest>,
    ): io.mazewall.portal.spi.PortalWorkerGeneration {
        val bundle =
            if (rawConfig != null) {
                null
            } else {
                parseGenerationSelectors(args, rawConfig = null, enforceStrict = true).second
            }
        val expectedGeneration =
            PortalWorkerArgs.requiredValue(args, PortalWorkerArgs.WORKER_GENERATION, "missing or duplicate required worker generation")
        return PortalWorkerStartupAuth.captureGenerationCore(
            request = PortalWorkerStartupAuth.GenerationRequest(group, bundle, rawConfig, expectedGeneration, guestClasspath),
            classpath = classpath,
            classLoader = classLoader,
            loadManifests = loadManifests,
            captureRaw = captureRaw,
            captureStandard = captureStandard,
            readGuestManifests = readGuestManifests,
        )
    }

    fun parseAuditCanary(args: Array<String>): Path? =
        PortalWorkerArgs.optionalValue(args, PortalWorkerArgs.AUDIT_CANARY, missingMessage = "missing --audit-canary path")?.let { raw ->
            require(raw.isNotEmpty() && !raw.startsWith("--")) { "invalid --audit-canary path" }
            Path.of(raw)
        }

    fun parseRuntimeTypeAdapters(args: Array<String>): List<String> {
        val adapters = ArrayList<String>()
        val seen = HashSet<String>()
        var index = 0
        while (index < args.size) {
            if (args[index] == RuntimePortalProtocol.RUNTIME_TYPE_ADAPTER_ARG) {
                val value =
                    args.getOrNull(index + 1)?.takeIf { it.isNotEmpty() && !it.startsWith("--") }
                        ?: throw IllegalArgumentException("missing or invalid value for ${RuntimePortalProtocol.RUNTIME_TYPE_ADAPTER_ARG}")
                RuntimePortalProtocol.validateTypeAdapterClassName(value)
                require(adapters.size < RuntimePortalProtocol.MAX_TYPE_ADAPTERS) {
                    "runtime portal type adapter count exceeds ${RuntimePortalProtocol.MAX_TYPE_ADAPTERS}"
                }
                require(seen.add(value)) {
                    "duplicate ${RuntimePortalProtocol.RUNTIME_TYPE_ADAPTER_ARG} class: $value"
                }
                adapters.add(value)
                index += 2
            } else {
                index++
            }
        }
        return java.util.List.copyOf(adapters)
    }
}
