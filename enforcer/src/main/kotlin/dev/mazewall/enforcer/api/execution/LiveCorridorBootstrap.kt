@file:OptIn(MazewallExperimental::class)

package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.Policy
import dev.mazewall.enforcer.api.PolicyState
import dev.mazewall.enforcer.api.ReviewedOperationArtifact
import dev.mazewall.enforcer.internal.execution.HelperSupportLifetime
import dev.mazewall.enforcer.internal.execution.LiveCorridorRuntimeWarmup
import dev.mazewall.enforcer.internal.execution.ReviewedHelperSupport
import dev.mazewall.ffi.enforcer.internal.LiveCorridorPlanResolver
import dev.mazewall.ffi.enforcer.internal.LiveEnrollmentSpec
import dev.mazewall.ffi.enforcer.internal.TrustedHelperSupport
import dev.mazewall.ffi.enforcer.internal.newCheckedRuntimeOwner
import dev.mazewall.ffi.enforcer.internal.prepareOwnedStackScoping
import dev.mazewall.ffi.internal.LiveDeploymentHandle
import dev.mazewall.platform.engine.LiveSetup
import org.jetbrains.annotations.ApiStatus
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.time.Duration

/**
 * Narrow experimental bridge allowing modular (`--module-path`) callers and confined integration tests
 * to bootstrap protected Live Corridor enforcement without accessing unexported internal packages.
 */
@MazewallExperimental
@ApiStatus.Experimental
public class ProtectedLiveOwner internal constructor(
    public val agentArtifact: Path,
    private val handle: LiveDeploymentHandle,
    private val owner: ManagedRuntimeAcquisitionOwner,
) {
    public fun start(
        preparationTimeout: Duration,
        closeTimeout: Duration,
    ): ManagedRuntime = owner.start(preparationTimeout, closeTimeout)

    public fun retire(timeout: Duration): ManagedRuntimeAcquisitionStatus = owner.retire(timeout)

    internal fun pinnedCorridorPlan(): LiveDeploymentHandle.PinnedCorridorPlan? = handle.pinnedCorridorPlan()

    public fun prepareDomain(
        runtime: ManagedRuntime,
        policy: Policy<*, PolicyState.Uncompiled>,
        reviewed: ReviewedOperationArtifact,
        limits: DomainLimits,
        resources: PreparedOperationResources,
        plan: ReviewedLiveCorridorPlan,
    ): InProcessDomain {
        val resolved = LiveCorridorPlanResolver.resolve(plan, resources.implementationClass)
        return prepareDomain(runtime, policy, reviewed, limits, resources, resolved.owners, resolved.methods, resolved.corridors, resolved.corridorAccesses)
    }

    private fun prepareDomain(
        runtime: ManagedRuntime,
        policy: Policy<*, PolicyState.Uncompiled>,
        reviewed: ReviewedOperationArtifact,
        limits: DomainLimits,
        resources: PreparedOperationResources,
        owners: List<Class<*>>,
        methods: List<java.lang.reflect.Executable>,
        corridors: List<List<java.lang.reflect.Executable>>,
        corridorAccesses: List<LiveCorridorAccess>,
    ): InProcessDomain {
        val prepared =
            when (
                val res =
                    prepareOwnedStackScoping(
                        runtime,
                        reviewed,
                        limits,
                        resources,
                        agentArtifact,
                        handle,
                        LiveEnrollmentSpec(owners, methods, corridors, corridorAccesses),
                    )
            ) {
                is LiveSetup.Ready -> res.value
                is LiveSetup.Refused -> error("Live Corridor prepareOwnedStackScoping refused: ${res.failure}")
            }
        return runtime.prepare(policy, limits, prepared)
    }
}

@MazewallExperimental
@ApiStatus.Experimental
public object LiveCorridorBootstrap {
    private const val MAX_SUPPORT_FILES = 64
    private const val MAX_SHA256_FILE_BYTES = 4096
    private val DEFAULT_LIVE_DIR: Path = Path.of("/etc/mazewall/live")

    @JvmStatic
    public fun renderProbeSpec(
        manifest: PinnedArtifactsManifest,
        targetAgent: Path,
        source: String,
        dumpClass: String,
        targetMain: String,
        targetArgs: List<String>,
        witnesses: List<Pair<String, String>>,
        outDir: Path? = null,
        corridorPlanPath: Path? = null,
    ): String {
        manifest.verifyFilesOnDisk()
        require(targetAgent.isAbsolute && Files.isRegularFile(targetAgent)) {
            "targetAgent must be an existing absolute regular file: $targetAgent"
        }
        val targetAgentStr = targetAgent.toString()
        requireNoSpecControlChars(targetAgentStr, "targetAgent")
        if (corridorPlanPath != null) {
            require(corridorPlanPath.isAbsolute && Files.isRegularFile(corridorPlanPath, LinkOption.NOFOLLOW_LINKS)) {
                "corridorPlanPath must be an existing absolute regular file (not a symlink): $corridorPlanPath"
            }
            requireNoSpecControlChars(corridorPlanPath.toString(), "corridorPlanPath")
        }
        require(source.isNotBlank()) { "probe spec source must not be blank" }
        requireNoSpecControlChars(source, "source")
        require(dumpClass.isNotBlank()) { "probe spec dumpClass must not be blank" }
        requireNoSpecControlChars(dumpClass, "dumpClass")
        require(targetMain.isNotBlank()) { "probe spec targetMain must not be blank" }
        requireNoSpecControlChars(targetMain, "targetMain")
        for (arg in targetArgs) {
            requireNoSpecControlChars(arg, "targetArg")
        }
        val knownRoles = (manifest.modulePath + manifest.classPath).mapTo(HashSet()) { it.role }
        for ((cls, role) in witnesses) {
            require(cls.isNotBlank() && role.isNotBlank()) { "probe spec witness class and role must not be blank" }
            requireNoSpecControlChars(cls, "witness class")
            requireNoSpecControlChars(role, "witness role")
            require(role in knownRoles) { "probe spec witness role '$role' for class '$cls' is not in manifest modulePath or classPath" }
        }
        val effectiveOutDir = outDir ?: manifest.liveDir ?: DEFAULT_LIVE_DIR
        val effectiveOutDirStr = effectiveOutDir.toString()
        require(effectiveOutDir.isAbsolute) { "probe spec outDir must be absolute: $effectiveOutDir" }
        requireNoSpecControlChars(effectiveOutDirStr, "outDir")
        return formatProbeSpecBody(
            manifest = manifest,
            effectiveOutDirStr = effectiveOutDirStr,
            targetAgentStr = targetAgentStr,
            corridorPlanPath = corridorPlanPath,
            source = source,
            dumpClass = dumpClass,
            targetMain = targetMain,
            targetArgs = targetArgs,
            witnesses = witnesses,
        )
    }

    private fun formatProbeSpecBody(
        manifest: PinnedArtifactsManifest,
        effectiveOutDirStr: String,
        targetAgentStr: String,
        corridorPlanPath: Path?,
        source: String,
        dumpClass: String,
        targetMain: String,
        targetArgs: List<String>,
        witnesses: List<Pair<String, String>>,
    ): String =
        buildString {
            append("out_dir=").append(effectiveOutDirStr).append('\n')
            val liveDir = manifest.liveDir
            if (liveDir != null) {
                append("live_dir=").append(liveDir).append('\n')
            }
            append("target_agent=").append(targetAgentStr).append('\n')
            if (corridorPlanPath != null) {
                append("corridor_plan=").append(corridorPlanPath).append('\n')
            }
            append("source=").append(source).append('\n')
            append("dump_class=").append(dumpClass).append('\n')
            append("target_main=").append(targetMain).append('\n')
            for (arg in targetArgs) {
                append("target_arg=").append(arg).append('\n')
            }
            for ((index, entry) in manifest.modulePath.withIndex()) {
                append("mp_role=")
                    .append(index)
                    .append(':')
                    .append(entry.role)
                    .append('\n')
            }
            for ((index, entry) in manifest.classPath.withIndex()) {
                append("cp_role=")
                    .append(index)
                    .append(':')
                    .append(entry.role)
                    .append('\n')
            }
            for ((cls, role) in witnesses) {
                append("witness=")
                    .append(cls)
                    .append(':')
                    .append(role)
                    .append('\n')
            }
        }

    @JvmStatic
    public fun loadPinnedReviewedPlan(owner: ProtectedLiveOwner): ReviewedLiveCorridorPlan {
        val pinned =
            owner.pinnedCorridorPlan()
                ?: error("Live Corridor manifest does not pin a corridor_plan artifact")
        return loadPinnedReviewedPlan(pinned.path, pinned.sha256)
    }

    internal fun loadPinnedReviewedPlan(
        planPath: Path,
        expectedSha256: String,
    ): ReviewedLiveCorridorPlan {
        require(planPath.isAbsolute && Files.isRegularFile(planPath, LinkOption.NOFOLLOW_LINKS)) {
            "Pinned corridor plan must be an existing absolute regular file (not a symlink): $planPath"
        }
        require(isLowercaseSha256Hex(expectedSha256)) {
            "Pinned corridor plan SHA-256 must be 64 lowercase hex characters: $expectedSha256"
        }
        val planBytes =
            Files.newInputStream(planPath, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(LiveCorridorPlan.MAX_JSON_BYTES + 1) }
        require(planBytes.size <= LiveCorridorPlan.MAX_JSON_BYTES) {
            "LiveCorridorPlan file exceeds ${LiveCorridorPlan.MAX_JSON_BYTES} bytes: $planPath"
        }
        return LiveCorridorPlan.loadReviewed(String(planBytes, StandardCharsets.UTF_8), expectedSha256)
    }

    @JvmStatic
    public fun loadReviewedPlan(
        planPath: Path,
        expectedSha256File: Path,
    ): ReviewedLiveCorridorPlan {
        require(planPath.isAbsolute && Files.isRegularFile(planPath)) {
            "Corridor plan must be an existing absolute regular file: $planPath"
        }
        require(expectedSha256File.isAbsolute && Files.isRegularFile(expectedSha256File)) {
            "Expected SHA-256 file must be an existing absolute regular file: $expectedSha256File"
        }
        val expectedSha = parseExpectedSha256File(expectedSha256File)
        val planBytes = Files.newInputStream(planPath).use { it.readNBytes(LiveCorridorPlan.MAX_JSON_BYTES + 1) }
        require(planBytes.size <= LiveCorridorPlan.MAX_JSON_BYTES) {
            "LiveCorridorPlan file exceeds ${LiveCorridorPlan.MAX_JSON_BYTES} bytes: $planPath"
        }
        return LiveCorridorPlan.loadReviewed(String(planBytes, StandardCharsets.UTF_8), expectedSha)
    }

    private fun parseExpectedSha256File(path: Path): String {
        val bytes = Files.newInputStream(path).use { it.readNBytes(MAX_SHA256_FILE_BYTES + 1) }
        require(bytes.size <= MAX_SHA256_FILE_BYTES) {
            "Expected SHA-256 file exceeds $MAX_SHA256_FILE_BYTES bytes: $path"
        }
        val raw = String(bytes, StandardCharsets.UTF_8).removeSuffix("\n").removeSuffix("\r")
        require(raw.isNotEmpty() && '\n' !in raw && '\r' !in raw && '\u0000' !in raw) {
            "Expected SHA-256 file must contain a single non-empty line: $path"
        }
        val digest =
            if (raw.length == SHA256_HEX_CHARS) {
                raw
            } else {
                require(raw.length > SHA256_HEX_CHARS + 2 && raw[SHA256_HEX_CHARS] == ' ' && raw[SHA256_HEX_CHARS + 1] == ' ') {
                    "Expected SHA-256 file must be 64-hex or '<64-hex>  <filename>': $path"
                }
                raw.substring(0, SHA256_HEX_CHARS)
            }
        require(isLowercaseSha256Hex(digest)) {
            "Expected SHA-256 digest must be 64 lowercase hex characters: $path"
        }
        return digest
    }

    private fun requireNoSpecControlChars(
        value: String,
        field: String,
    ) {
        require('\u0000' !in value && '\n' !in value && '\r' !in value) {
            "probe spec $field must not contain NUL, CR, or LF"
        }
    }

    @JvmStatic
    public fun collectRuntimeSupportPaths(agent: Path): List<Path> {
        val canonicalAgent = agent.toRealPath()
        // Warm native libraries mapped by SocketHelperMain so /proc/self/maps captures the full runtime closure.
        LiveCorridorRuntimeWarmup.warmAll()

        val codePaths =
            buildList {
                for (prop in listOf("java.class.path", "jdk.module.path")) {
                    val value = System.getProperty(prop) ?: continue
                    value
                        .split(File.pathSeparator)
                        .filter { it.isNotBlank() }
                        .forEach { add(Path.of(it).toRealPath()) }
                }
            }
        val mapped =
            Files.readAllLines(Path.of("/proc/self/maps")).mapNotNull { row ->
                val fields = row.split(Regex(" +"), limit = 6)
                fields
                    .getOrNull(5)
                    ?.takeIf { it.startsWith('/') && !it.endsWith(" (deleted)") && (fields[1].endsWith('p') || (fields[1][1] != 'w' && fields[1].endsWith('s'))) }
                    ?.let(Path::of)
                    ?.takeIf(Files::isRegularFile)
                    ?.toRealPath()
            }
        val cdsArchives =
            listOf("lib/server/classes.jsa", "lib/server/classes_nocoops.jsa").mapNotNull { rel ->
                Path
                    .of(System.getProperty("java.home"), rel)
                    .takeIf(Files::isRegularFile)
                    ?.toRealPath()
            }
        return (codePaths + mapped + cdsArchives + listOf(Path.of(System.getProperty("java.home"), "lib/modules").toRealPath()))
            .filter { it != canonicalAgent }
            .distinct()
            .also { check(it.size in 1..MAX_SUPPORT_FILES) { "unexpected helper support count: ${it.size}" } }
    }

    @JvmStatic
    public fun createProtectedOwner(supportPaths: List<Path>): ProtectedLiveOwner {
        val handle = LiveDeploymentHandle.fromProtectedStartup()
        val agent = handle.agentArtifact
        val reviewedSupport = supportPaths.map { ReviewedHelperSupport(it, sha256File(it)) }
        val owner = newCheckedRuntimeOwner(agent, handle, TrustedHelperSupport.reviewed(reviewedSupport, HelperSupportLifetime.NoWriters))
        return ProtectedLiveOwner(agent, handle, owner)
    }
}
