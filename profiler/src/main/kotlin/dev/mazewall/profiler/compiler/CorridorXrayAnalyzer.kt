@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.UnattributedEventOrigin
import dev.mazewall.profiler.api.UnattributedSyscallEvent
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.file.Path
import java.util.ArrayDeque

private val xrayJson = Json {
    prettyPrint = true
    encodeDefaults = true
}

internal enum class XrayFindingKind {
    DIRECT_APP_IO,
    DEPENDENCY_SHADOW_IO,
    UNPINNED_CLASS_IO,
    JDK_MODULE,
    NATIVE_BYPASS_IO,
    DEGRADED_TELEMETRY,
    VIRTUAL_THREAD_UNATTRIBUTED,
    AUXILIARY_MISMATCH,
    MULTI_CALLSITE_ALIASING,
    PREFLIGHT_INVOKEDYNAMIC_FRONTIER,
    PREFLIGHT_REFLECTION_FRONTIER,
    PREFLIGHT_CLINIT_BLOCKER,
    PREFLIGHT_LEGACY_JAVA_IO_NON_ASCII,
    PREFLIGHT_VIRTUAL_THREAD_ADR003,
}

@Serializable
internal data class XrayFindingDto(
    val kind: String,
    val subject: String,
    val jarChain: List<String> = emptyList(),
    val lineNumbers: List<Int> = emptyList(),
    val detail: String,
)

@Serializable
internal data class XrayReportDto(
    val mode: String,
    val gateTriggered: Boolean,
    val findings: List<XrayFindingDto>,
)

internal data class XrayFinding(
    val kind: XrayFindingKind,
    val subject: String,
    val jarChain: List<String> = emptyList(),
    val lineNumbers: List<Int> = emptyList(),
    val detail: String,
) {
    fun toDto(): XrayFindingDto =
        XrayFindingDto(
            kind = kind.name,
            subject = subject,
            jarChain = jarChain,
            lineNumbers = lineNumbers,
            detail = detail,
        )
}

internal data class XrayGates(
    val failOnNativeBypass: Boolean = false,
    val failOnAliasing: Boolean = false,
)

internal data class XrayReport(
    val mode: String,
    val findings: List<XrayFinding>,
    val gates: XrayGates,
) {
    val gateTriggered: Boolean
        get() =
            (gates.failOnNativeBypass && findings.any { it.kind == XrayFindingKind.NATIVE_BYPASS_IO }) ||
                (gates.failOnAliasing && findings.any { it.kind == XrayFindingKind.MULTI_CALLSITE_ALIASING })

    fun toJson(): String =
        xrayJson.encodeToString(
            XrayReportDto(
                mode = mode,
                gateTriggered = gateTriggered,
                findings = findings.map(XrayFinding::toDto),
            ),
        )

    fun formatText(): String =
        buildString {
            val status = if (gateTriggered) "FAILED" else "OK"
            appendLine("=== CORRIDOR X-RAY ($mode): $status ===")
            val counts = findings.groupingBy { it.kind }.eachCount()
            val summary = XrayFindingKind.entries.mapNotNull { k -> counts[k]?.let { "${k.name}=$it" } }.joinToString(" ")
            appendLine("summary: ${summary.ifEmpty { "none" }}")
            for (finding in findings) {
                val chain = if (finding.jarChain.isNotEmpty()) " jars=${finding.jarChain.joinToString("->")}" else ""
                val lines = if (finding.lineNumbers.isNotEmpty()) " lines=${finding.lineNumbers.joinToString(",")}" else ""
                appendLine("  - ${finding.kind} subject=${finding.subject}$chain$lines detail=${finding.detail}")
            }
        }
}

/**
 * Runtime native-bypass & shadow-dependency auditor plus plan/pre-flight
 * `MULTI_CALLSITE_ALIASING` and static blocker scanner.
 */
internal object CorridorXrayAnalyzer {
    private const val MAX_BFS_NODES = 512
    private const val MAX_BFS_DEPTH = 16

    private val JVM_BOOTSTRAP_PATH_PREFIXES =
        listOf("/proc/", "/sys/", "/dev/", "/etc/ld.so", "/usr/lib/", "/lib/")
    private val JVM_BOOTSTRAP_SUFFIXES =
        listOf(".so", ".jar", ".jmod", ".class")

    private val LEGACY_JAVA_IO_OWNERS =
        setOf("java.io.FileInputStream", "java.io.FileOutputStream", "java.io.RandomAccessFile")

    private val REFLECTION_OWNER_PREFIXES =
        listOf("java.lang.reflect.", "jdk.internal.reflect.", "java.lang.invoke.")

    fun auditProfile(
        document: ProfileDocument,
        pinnedJars: List<PinnedJarSpec>,
        entryOwner: String?,
        explicitAppRoles: Set<String>,
        includeJvmBaseline: Boolean,
        gates: XrayGates = XrayGates(),
        javaHome: Path? = null,
    ): XrayReport {
        val findings = ArrayList<XrayFinding>()
        LiveCorridorClassIndex(pinnedJars, javaHome = javaHome).use { index ->
            val appRoles = resolveAppRoles(entryOwner, explicitAppRoles, index)
            auditCapturedStacks(document, appRoles, index, findings)
            auditUnattributedEvents(document.behavior.unattributedEvents, includeJvmBaseline, findings)
        }
        return XrayReport(mode = "profile", findings = findings, gates = gates)
    }

    fun auditPlan(
        plan: LiveCorridorPlan,
        pinnedJars: List<PinnedJarSpec>,
        gates: XrayGates = XrayGates(),
        javaHome: Path? = null,
    ): XrayReport {
        val findings = ArrayList<XrayFinding>()
        LiveCorridorClassIndex(pinnedJars, javaHome = javaHome).use { index ->
            detectMultiCallsiteAliasing(plan, index, findings)
            runPreflightBfs(plan.entry, index, findings)
        }
        return XrayReport(mode = "plan", findings = findings, gates = gates)
    }

    fun auditPreflightEntry(
        entry: LiveCorridorFrame,
        pinnedJars: List<PinnedJarSpec>,
        gates: XrayGates = XrayGates(),
        javaHome: Path? = null,
    ): XrayReport {
        val findings = ArrayList<XrayFinding>()
        LiveCorridorClassIndex(pinnedJars, javaHome = javaHome).use { index ->
            runPreflightBfs(entry, index, findings)
        }
        return XrayReport(mode = "preflight", findings = findings, gates = gates)
    }

    private fun resolveAppRoles(
        entryOwner: String?,
        explicitAppRoles: Set<String>,
        index: LiveCorridorClassIndex,
    ): Set<String> {
        val roles = LinkedHashSet<String>(explicitAppRoles)
        if (entryOwner != null) {
            val info = (index.lookupIncludingJdkModules(entryOwner) as? ClassLookup.Found)?.info
            if (info?.origin is ClassOrigin.Pinned) {
                roles.add(info.origin.label)
            }
        }
        return roles
    }

    private fun auditCapturedStacks(
        document: ProfileDocument,
        appRoles: Set<String>,
        index: LiveCorridorClassIndex,
        findings: MutableList<XrayFinding>,
    ) {
        val seen = HashSet<Pair<XrayFindingKind, String>>()
        for ((event, traces) in document.behavior.stackProfile) {
            for (trace in traces) {
                val finding = classifyCapturedStack(event.syscallName, trace, appRoles, index)
                if (seen.add(finding.kind to finding.subject)) {
                    findings.add(finding)
                }
            }
        }
    }

    private fun classifyCapturedStack(
        syscallName: String,
        trace: Array<StackTraceElement>,
        appRoles: Set<String>,
        index: LiveCorridorClassIndex,
    ): XrayFinding {
        val jarChain = ArrayList<String>()
        var firstNonJdk: Pair<String, ClassOrigin.Pinned>? = null
        var sawJdkModule: String? = null
        var immediateFinding: XrayFinding? = null
        for (frame in trace) {
            val step = inspectStackFrame(syscallName, frame, jarChain, index)
            if (step is StackFrameStep.Reject) {
                immediateFinding = step.finding
                break
            }
            when (step) {
                StackFrameStep.JavaBase -> Unit
                is StackFrameStep.JdkModule -> if (sawJdkModule == null) sawJdkModule = step.moduleName
                is StackFrameStep.PinnedJar -> {
                    if (jarChain.lastOrNull() != step.origin.label) jarChain.add(step.origin.label)
                    if (firstNonJdk == null) firstNonJdk = "${frame.className}.${frame.methodName}" to step.origin
                }
                is StackFrameStep.Reject -> Unit
            }
        }
        return immediateFinding ?: buildCapturedSummaryFinding(syscallName, jarChain, firstNonJdk, sawJdkModule, appRoles)
    }

    private fun inspectStackFrame(
        syscallName: String,
        frame: StackTraceElement,
        jarChain: List<String>,
        index: LiveCorridorClassIndex,
    ): StackFrameStep {
        val owner = frame.className
        if ('/' in owner || "\$\$Lambda" in owner || "\$Proxy" in owner) {
            return StackFrameStep.Reject(
                XrayFinding(
                    kind = XrayFindingKind.UNPINNED_CLASS_IO,
                    subject = "$syscallName:$owner.${frame.methodName}",
                    jarChain = jarChain,
                    detail = "Hidden, lambda, or proxy frame observed on I/O stack",
                ),
            )
        }
        return when (val lookup = index.lookupIncludingJdkModules(owner)) {
            ClassLookup.Missing ->
                StackFrameStep.Reject(
                    XrayFinding(
                        kind = XrayFindingKind.UNPINNED_CLASS_IO,
                        subject = "$syscallName:$owner.${frame.methodName}",
                        jarChain = jarChain,
                        detail = "Frame class not found in JDK modules or pinned JARs",
                    ),
                )
            is ClassLookup.Ambiguous ->
                StackFrameStep.Reject(
                    XrayFinding(
                        kind = XrayFindingKind.UNPINNED_CLASS_IO,
                        subject = "$syscallName:$owner.${frame.methodName}",
                        jarChain = jarChain,
                        detail = lookup.reason,
                    ),
                )
            is ClassLookup.Found ->
                when (val origin = lookup.info.origin) {
                    ClassOrigin.JavaBase -> StackFrameStep.JavaBase
                    is ClassOrigin.JdkModule -> StackFrameStep.JdkModule(origin.moduleName)
                    is ClassOrigin.Pinned -> StackFrameStep.PinnedJar(origin)
                }
        }
    }

    private fun buildCapturedSummaryFinding(
        syscallName: String,
        jarChain: List<String>,
        firstNonJdk: Pair<String, ClassOrigin.Pinned>?,
        sawJdkModule: String?,
        appRoles: Set<String>,
    ): XrayFinding =
        when {
            firstNonJdk != null && firstNonJdk.second.label !in appRoles ->
                XrayFinding(
                    kind = XrayFindingKind.DEPENDENCY_SHADOW_IO,
                    subject = "$syscallName:${firstNonJdk.first}",
                    jarChain = jarChain,
                    detail = "Dependency JAR '${firstNonJdk.second.label}' performs I/O above syscall sink",
                )
            firstNonJdk != null ->
                XrayFinding(
                    kind = XrayFindingKind.DIRECT_APP_IO,
                    subject = "$syscallName:${firstNonJdk.first}",
                    jarChain = jarChain,
                    detail = "App JAR '${firstNonJdk.second.label}' directly performs I/O",
                )
            sawJdkModule != null ->
                XrayFinding(
                    kind = XrayFindingKind.JDK_MODULE,
                    subject = "$syscallName:jrt:$sawJdkModule",
                    detail = "I/O originated inside non-java.base JDK module $sawJdkModule",
                )
            else ->
                XrayFinding(
                    kind = XrayFindingKind.JDK_MODULE,
                    subject = "$syscallName:java.base",
                    detail = "I/O originated strictly inside java.base",
                )
        }

    private sealed interface StackFrameStep {
        data object JavaBase : StackFrameStep

        data class JdkModule(
            val moduleName: String,
        ) : StackFrameStep

        data class PinnedJar(
            val origin: ClassOrigin.Pinned,
        ) : StackFrameStep

        data class Reject(
            val finding: XrayFinding,
        ) : StackFrameStep
    }

    private fun auditUnattributedEvents(
        events: List<UnattributedSyscallEvent>,
        includeJvmBaseline: Boolean,
        findings: MutableList<XrayFinding>,
    ) {
        val javaHome = System.getProperty("java.home").orEmpty()
        events
            .mapNotNull { classifyUnattributedEvent(it, javaHome, includeJvmBaseline) }
            .forEach(findings::add)
    }

    private fun classifyUnattributedEvent(
        event: UnattributedSyscallEvent,
        javaHome: String,
        includeJvmBaseline: Boolean,
    ): XrayFinding? {
        val subject = "${event.syscallName}:${event.path ?: "<no-path>"}"
        return when (event.origin) {
            UnattributedEventOrigin.UNKNOWN ->
                if (!includeJvmBaseline && isJvmBootstrapNoise(event.path, javaHome)) {
                    null
                } else {
                    XrayFinding(
                        kind = XrayFindingKind.NATIVE_BYPASS_IO,
                        subject = subject,
                        detail = event.reason ?: "Unattributed UNKNOWN-origin syscall (potential native/FFM/JNI bypass)",
                    )
                }
            UnattributedEventOrigin.TORN_OR_UNAVAILABLE ->
                XrayFinding(
                    kind = XrayFindingKind.DEGRADED_TELEMETRY,
                    subject = subject,
                    detail = event.reason ?: "Stack-slot read was torn or unavailable (degraded telemetry, not native bypass)",
                )
            UnattributedEventOrigin.VIRTUAL_THREAD_UNSUPPORTED ->
                XrayFinding(
                    kind = XrayFindingKind.VIRTUAL_THREAD_UNATTRIBUTED,
                    subject = subject,
                    detail = event.reason ?: "Virtual thread syscall unsupported for stack attribution (ADR-003)",
                )
            UnattributedEventOrigin.AUXILIARY_MISMATCH ->
                XrayFinding(
                    kind = XrayFindingKind.AUXILIARY_MISMATCH,
                    subject = subject,
                    detail = event.reason ?: "Auxiliary stack metadata mismatch",
                )
        }
    }

    private fun isJvmBootstrapNoise(
        path: String?,
        javaHome: String,
    ): Boolean =
        !path.isNullOrBlank() &&
            (
                (javaHome.isNotEmpty() && path.startsWith(javaHome)) ||
                    JVM_BOOTSTRAP_PATH_PREFIXES.any { path.startsWith(it) } ||
                    JVM_BOOTSTRAP_SUFFIXES.any { path.endsWith(it) }
            )

    private fun detectMultiCallsiteAliasing(
        plan: LiveCorridorPlan,
        index: LiveCorridorClassIndex,
        findings: MutableList<XrayFinding>,
    ) {
        val reported = HashSet<String>()
        for (corridor in plan.corridors) {
            for (i in 1 until corridor.frames.size) {
                inspectAliasingEdge(corridor.frames[i], corridor.frames[i - 1], index, reported, findings)
            }
        }
    }

    private fun inspectAliasingEdge(
        caller: LiveCorridorFrame,
        callee: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
        reported: MutableSet<String>,
        findings: MutableList<XrayFinding>,
    ) {
        val key = "${formatFrame(caller)}->${formatFrame(callee)}"
        if (key in reported) return
        val callerInfo = (index.lookup(caller.owner) as? ClassLookup.Found)?.info ?: return
        val method = callerInfo.methods.singleOrNull { it.name == caller.name && it.descriptor == caller.descriptor } ?: return
        val matchingSites =
            method.invokes.filter { invoke ->
                invoke.name == callee.name &&
                    invoke.descriptor == callee.descriptor &&
                    (
                        index.isSameOrSupertype(invoke.owner, callee.owner) ||
                            (
                                index.isSameOrSupertype(callee.owner, invoke.owner) &&
                                    !index.declaresMethod(invoke.owner, callee.name, callee.descriptor)
                            )
                    )
            }
        if (matchingSites.size >= 2) {
            reported.add(key)
            val lines = matchingSites.mapNotNull { it.lineNumber }.distinct().sorted()
            findings.add(
                XrayFinding(
                    kind = XrayFindingKind.MULTI_CALLSITE_ALIASING,
                    subject = key,
                    lineNumbers = lines,
                    detail = "Caller has ${matchingSites.size} distinct invoke sites to callee (possible aliasing)",
                ),
            )
        }
    }

    private fun runPreflightBfs(
        entry: LiveCorridorFrame,
        index: LiveCorridorClassIndex,
        findings: MutableList<XrayFinding>,
    ) {
        val visited = HashSet<LiveCorridorFrame>()
        val reported = HashSet<Pair<XrayFindingKind, String>>()
        val queue = ArrayDeque<Pair<LiveCorridorFrame, Int>>()
        queue.add(entry to 0)
        while (queue.isNotEmpty() && visited.size < MAX_BFS_NODES) {
            val (current, depth) = queue.removeFirst()
            if (visited.add(current)) {
                expandPreflightNode(current, depth, index, visited, reported, queue, findings)
            }
        }
    }

    private fun expandPreflightNode(
        current: LiveCorridorFrame,
        depth: Int,
        index: LiveCorridorClassIndex,
        visited: Set<LiveCorridorFrame>,
        reported: MutableSet<Pair<XrayFindingKind, String>>,
        queue: ArrayDeque<Pair<LiveCorridorFrame, Int>>,
        findings: MutableList<XrayFinding>,
    ) {
        val info = (index.lookupIncludingJdkModules(current.owner) as? ClassLookup.Found)?.info ?: return
        if (info.hasStaticInitializer && reported.add(XrayFindingKind.PREFLIGHT_CLINIT_BLOCKER to current.owner)) {
            findings.add(
                XrayFinding(
                    kind = XrayFindingKind.PREFLIGHT_CLINIT_BLOCKER,
                    subject = "${current.owner}#<clinit>()V",
                    detail = "Reachable class has a static initializer (<clinit>)",
                ),
            )
        }
        val method = info.methods.singleOrNull { it.name == current.name && it.descriptor == current.descriptor } ?: return
        if (method.hasInvokeDynamic &&
            reported.add(XrayFindingKind.PREFLIGHT_INVOKEDYNAMIC_FRONTIER to formatFrame(current))
        ) {
            findings.add(
                XrayFinding(
                    kind = XrayFindingKind.PREFLIGHT_INVOKEDYNAMIC_FRONTIER,
                    subject = formatFrame(current),
                    detail = "Opaque frontier: invokedynamic / lambda call site reachable from entry",
                ),
            )
        }
        if (depth >= MAX_BFS_DEPTH) return
        for (invoke in method.invokes) {
            inspectInvokeBlocker(invoke, reported, findings)
            val target = LiveCorridorFrame(invoke.owner, invoke.name, invoke.descriptor)
            if (target !in visited && !isJdkClass(invoke.owner, index)) {
                queue.add(target to (depth + 1))
            }
        }
    }

    private fun inspectInvokeBlocker(
        invoke: OfflineInvokeTarget,
        reported: MutableSet<Pair<XrayFindingKind, String>>,
        findings: MutableList<XrayFinding>,
    ) {
        val targetLabel = "${invoke.owner}#${invoke.name}${invoke.descriptor}"
        val lines = listOfNotNull(invoke.lineNumber)
        when {
            invoke.owner == "java.lang.Thread" && invoke.name == "ofVirtual" -> {
                if (reported.add(XrayFindingKind.PREFLIGHT_VIRTUAL_THREAD_ADR003 to targetLabel)) {
                    findings.add(
                        XrayFinding(
                            kind = XrayFindingKind.PREFLIGHT_VIRTUAL_THREAD_ADR003,
                            subject = targetLabel,
                            lineNumbers = lines,
                            detail = "Virtual thread creation detected (unsupported under Live Corridor per ADR-003)",
                        ),
                    )
                }
            }
            invoke.owner in LEGACY_JAVA_IO_OWNERS && invoke.name == "<init>" -> {
                if (reported.add(XrayFindingKind.PREFLIGHT_LEGACY_JAVA_IO_NON_ASCII to targetLabel)) {
                    findings.add(
                        XrayFinding(
                            kind = XrayFindingKind.PREFLIGHT_LEGACY_JAVA_IO_NON_ASCII,
                            subject = targetLabel,
                            lineNumbers = lines,
                            detail = "Legacy java.io path fails closed with EPERM (NestedOrCallback) on non-ASCII paths on OpenJDK 25",
                        ),
                    )
                }
            }
            isReflectionInvoke(invoke) -> {
                if (reported.add(XrayFindingKind.PREFLIGHT_REFLECTION_FRONTIER to targetLabel)) {
                    findings.add(
                        XrayFinding(
                            kind = XrayFindingKind.PREFLIGHT_REFLECTION_FRONTIER,
                            subject = targetLabel,
                            lineNumbers = lines,
                            detail = "Opaque frontier: reflective or MethodHandle dispatch reachable from entry",
                        ),
                    )
                }
            }
        }
    }

    private fun isReflectionInvoke(invoke: OfflineInvokeTarget): Boolean =
        REFLECTION_OWNER_PREFIXES.any { invoke.owner.startsWith(it) } ||
            (invoke.owner == "java.lang.Class" && (invoke.name == "forName" || invoke.name == "newInstance"))

    private fun isJdkClass(
        owner: String,
        index: LiveCorridorClassIndex,
    ): Boolean {
        val origin = (index.lookupIncludingJdkModules(owner) as? ClassLookup.Found)?.info?.origin ?: return false
        return origin is ClassOrigin.JavaBase || origin is ClassOrigin.JdkModule
    }
}
