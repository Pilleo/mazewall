@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.profiler.compiler

import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.file.Path

private val upgradeJson = Json {
    prettyPrint = true
    encodeDefaults = true
}

internal enum class UpgradeFindingKind(
    val isStructuralFailure: Boolean,
) {
    ARTIFACT_SHA_CHANGED(isStructuralFailure = false),
    BYTECODE_IDENTICAL_JAR_BUMP(isStructuralFailure = false),
    CLASS_MUTATED_RESEED_RECOMMENDED(isStructuralFailure = false),
    EDGE_BROKEN_RESEED_REQUIRED(isStructuralFailure = true),
    LAMBDA_OR_BRIDGE_REGRESSION(isStructuralFailure = true),
    JDK_INTERNAL_DRIFT(isStructuralFailure = true),
}

@Serializable
internal data class UpgradeFindingDto(
    val kind: String,
    val severity: String,
    val target: String,
    val detail: String,
)

@Serializable
internal data class UpgradeReportDto(
    val intact: Boolean,
    val entry: String,
    val corridorCount: Int,
    val targetJdkFeature: Int,
    val findings: List<UpgradeFindingDto>,
)

internal data class UpgradeFinding(
    val kind: UpgradeFindingKind,
    val target: String,
    val detail: String,
) {
    val severity: String
        get() = if (kind.isStructuralFailure) "ERROR" else "INFO"

    fun toDto(): UpgradeFindingDto =
        UpgradeFindingDto(
            kind = kind.name,
            severity = severity,
            target = target,
            detail = detail,
        )
}

internal data class UpgradeCheckReport(
    val entry: LiveCorridorFrame,
    val corridorCount: Int,
    val targetJdkFeature: Int,
    val findings: List<UpgradeFinding>,
) {
    val intact: Boolean
        get() = findings.none { it.kind.isStructuralFailure }

    fun toJson(): String =
        upgradeJson.encodeToString(
            UpgradeReportDto(
                intact = intact,
                entry = formatFrame(entry),
                corridorCount = corridorCount,
                targetJdkFeature = targetJdkFeature,
                findings = findings.map(UpgradeFinding::toDto),
            ),
        )

    fun formatText(): String =
        buildString {
            val status = if (intact) "INTACT" else "BROKEN"
            appendLine("=== CORRIDOR UPGRADE CHECK: $status ===")
            appendLine("entry: ${formatFrame(entry)}")
            appendLine("corridors: $corridorCount")
            appendLine("target_jdk_feature: $targetJdkFeature")
            appendLine("findings (${findings.size}):")
            for (finding in findings) {
                appendLine("  - [${finding.severity}] ${finding.kind} target=${finding.target} detail=${finding.detail}")
            }
        }
}

internal data class UpgradeCheckOptions(
    val plan: LiveCorridorPlan,
    val candidateJars: List<PinnedJarSpec>,
    val oldJars: List<PinnedJarSpec>? = null,
    val javaHome: Path? = null,
    val targetJdkFeature: Int = Runtime.version().feature(),
)

/**
 * Offline compatibility checker for upgrading pinned JARs and/or JDK images
 * against an existing [LiveCorridorPlan]. Performs zero classloading.
 */
internal object CorridorUpgradeChecker {
    private const val SHA_PREVIEW_LENGTH = 12
    private val FORBIDDEN_OWNER_PREFIXES =
        listOf(
            "java.lang.invoke.",
            "java.lang.reflect.",
            "jdk.internal.reflect.",
            "java.lang.foreign.",
            "jdk.internal.foreign.",
            "jdk.internal.loader.",
        )

    private val FORBIDDEN_EXACT_OWNERS = setOf("sun.misc.Unsafe", "jdk.internal.misc.Unsafe")
    private val FORBIDDEN_CLASSLOADER_METHODS = setOf("loadClass", "findClass", "defineClass")
    private val FORBIDDEN_CLASS_METHODS = setOf("forName", "newInstance")

    private val WORKER_TAIL_CLASSES: List<String> =
        (LiveCorridorRoute.entries.map { it.boundaryOwner } + "java.lang.Thread").distinct()

    fun check(options: UpgradeCheckOptions): UpgradeCheckReport {
        val findings = ArrayList<UpgradeFinding>()
        LiveCorridorClassIndex(
            pinnedJars = options.candidateJars,
            javaHome = options.javaHome,
            targetJdkFeature = options.targetJdkFeature,
        ).use { candidateIndex ->
            checkArtifactShaChanges(options.plan, candidateIndex, findings)
            checkWorkerTailClasses(candidateIndex, findings)
            checkEntry(options.plan.entry, candidateIndex, findings)
            for ((index, corridor) in options.plan.corridors.withIndex()) {
                checkCorridor(index + 1, corridor, candidateIndex, findings)
            }
            if (options.oldJars != null) {
                comparePerClassBytecode(options, candidateIndex, findings)
            }
        }
        return UpgradeCheckReport(
            entry = options.plan.entry,
            corridorCount = options.plan.corridors.size,
            targetJdkFeature = options.targetJdkFeature,
            findings = findings,
        )
    }

    private fun checkArtifactShaChanges(
        plan: LiveCorridorPlan,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val actualByLabel = candidateIndex.pinnedArtifacts.associateBy { it.label }
        for (expected in plan.pinnedArtifacts) {
            val actual = actualByLabel[expected.label]
            if (actual == null) {
                findings.add(
                    UpgradeFinding(
                        kind = UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED,
                        target = expected.label,
                        detail = "Pinned JAR label '${expected.label}' missing from candidate artifacts",
                    ),
                )
            } else if (actual.sha256 != expected.sha256) {
                findings.add(
                    UpgradeFinding(
                        kind = UpgradeFindingKind.ARTIFACT_SHA_CHANGED,
                        target = expected.label,
                        detail =
                            "SHA-256 changed ${expected.sha256.take(SHA_PREVIEW_LENGTH)} -> " +
                                "${actual.sha256.take(SHA_PREVIEW_LENGTH)} (re-seal required)",
                    ),
                )
            }
        }
    }

    private fun checkWorkerTailClasses(
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        for (owner in WORKER_TAIL_CLASSES) {
            when (val lookup = candidateIndex.lookup(owner)) {
                is ClassLookup.Found -> {
                    if (lookup.info.origin !is ClassOrigin.JavaBase) {
                        findings.add(
                            UpgradeFinding(
                                kind = UpgradeFindingKind.JDK_INTERNAL_DRIFT,
                                target = owner,
                                detail = "Expected java.base origin, found ${lookup.info.origin.displayLabel}",
                            ),
                        )
                    }
                }
                ClassLookup.Missing ->
                    findings.add(
                        UpgradeFinding(
                            kind = UpgradeFindingKind.JDK_INTERNAL_DRIFT,
                            target = owner,
                            detail = "Worker tail class missing from candidate java.base",
                        ),
                    )
                is ClassLookup.Ambiguous ->
                    findings.add(
                        UpgradeFinding(
                            kind = UpgradeFindingKind.JDK_INTERNAL_DRIFT,
                            target = owner,
                            detail = lookup.reason,
                        ),
                    )
            }
        }
    }

    private fun checkEntry(
        entry: LiveCorridorFrame,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val label = formatFrame(entry)
        val ownerErr = forbiddenOwnerReason(entry.owner)
        if (ownerErr != null) {
            findings.add(UpgradeFinding(UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION, label, ownerErr))
            return
        }
        val info = resolveCandidateClassInfo(entry.owner, label, candidateIndex, findings) ?: return
        validateEntryMethod(entry, label, info, candidateIndex, findings)
    }

    private fun resolveCandidateClassInfo(
        owner: String,
        target: String,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ): OfflineClassInfo? =
        when (val lookup = candidateIndex.lookup(owner)) {
            is ClassLookup.Found -> lookup.info
            ClassLookup.Missing -> {
                findings.add(UpgradeFinding(UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED, target, "Class missing in candidate index"))
                null
            }
            is ClassLookup.Ambiguous -> {
                findings.add(UpgradeFinding(UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED, target, lookup.reason))
                null
            }
        }

    private fun validateEntryMethod(
        entry: LiveCorridorFrame,
        label: String,
        info: OfflineClassInfo,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val methodErr = forbiddenReflectionMethodReason(entry.owner, entry.name, candidateIndex)
        if (methodErr != null) {
            findings.add(UpgradeFinding(UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION, label, methodErr))
            return
        }
        val method = info.methods.singleOrNull { it.name == entry.name && it.descriptor == entry.descriptor }
        when {
            method == null ->
                findings.add(
                    UpgradeFinding(
                        kind =
                            if (info.origin is ClassOrigin.JavaBase) {
                                UpgradeFindingKind.JDK_INTERNAL_DRIFT
                            } else {
                                UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED
                            },
                        target = label,
                        detail = "Entry method not uniquely found in candidate",
                    ),
                )
            method.isAbstract || method.isNative ->
                findings.add(
                    UpgradeFinding(
                        kind = UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED,
                        target = label,
                        detail = "Entry method is abstract or native in candidate",
                    ),
                )
            !method.isBridge && method.isSynthetic ->
                findings.add(
                    UpgradeFinding(
                        kind = UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION,
                        target = label,
                        detail = "Entry method became synthetic non-bridge in candidate",
                    ),
                )
        }
    }

    private fun checkCorridor(
        corridorNumber: Int,
        corridor: LiveCorridorEntry,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val boundary = corridor.frames.first()
        checkBoundaryFrame(corridorNumber, boundary, candidateIndex, findings)
        for (i in 1 until corridor.frames.size) {
            val caller = corridor.frames[i]
            val callee = corridor.frames[i - 1]
            checkCallerFrameAndEdge(corridorNumber, caller, callee, candidateIndex, findings)
        }
    }

    private fun checkBoundaryFrame(
        corridorNumber: Int,
        boundary: LiveCorridorFrame,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val target = "corridor[$corridorNumber]:${formatFrame(boundary)}"
        when (val lookup = candidateIndex.lookup(boundary.owner)) {
            is ClassLookup.Found -> {
                if (lookup.info.origin !is ClassOrigin.JavaBase) {
                    findings.add(
                        UpgradeFinding(
                            kind = UpgradeFindingKind.JDK_INTERNAL_DRIFT,
                            target = target,
                            detail = "Boundary frame origin is ${lookup.info.origin.displayLabel}, expected java.base",
                        ),
                    )
                    return
                }
                val method = lookup.info.methods.singleOrNull { it.name == boundary.name && it.descriptor == boundary.descriptor }
                if (method == null || !method.isNative) {
                    findings.add(
                        UpgradeFinding(
                            kind = UpgradeFindingKind.JDK_INTERNAL_DRIFT,
                            target = target,
                            detail = if (method == null) "Boundary native method missing in java.base" else "Boundary method is no longer native",
                        ),
                    )
                }
            }
            ClassLookup.Missing ->
                findings.add(
                    UpgradeFinding(UpgradeFindingKind.JDK_INTERNAL_DRIFT, target, "Boundary class missing in java.base"),
                )
            is ClassLookup.Ambiguous ->
                findings.add(
                    UpgradeFinding(UpgradeFindingKind.JDK_INTERNAL_DRIFT, target, lookup.reason),
                )
        }
    }

    private fun checkCallerFrameAndEdge(
        corridorNumber: Int,
        caller: LiveCorridorFrame,
        callee: LiveCorridorFrame,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val target = "corridor[$corridorNumber]:${formatFrame(caller)}"
        val ownerErr = forbiddenOwnerReason(caller.owner)
        if (ownerErr != null) {
            findings.add(UpgradeFinding(UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION, target, ownerErr))
            return
        }
        val info = resolveCandidateClassInfo(caller.owner, target, candidateIndex, findings) ?: return
        val methodErr = forbiddenReflectionMethodReason(caller.owner, caller.name, candidateIndex)
        if (methodErr != null) {
            findings.add(UpgradeFinding(UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION, target, methodErr))
            return
        }
        val isJdkFrame = info.origin is ClassOrigin.JavaBase
        val method = info.methods.singleOrNull { it.name == caller.name && it.descriptor == caller.descriptor }
        if (method == null) {
            findings.add(
                UpgradeFinding(
                    kind = if (isJdkFrame) UpgradeFindingKind.JDK_INTERNAL_DRIFT else UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED,
                    target = target,
                    detail = "Frame method not uniquely found in candidate",
                ),
            )
        } else {
            validateFrameModifiersAndEdge(target, isJdkFrame, method, callee, candidateIndex, findings)
        }
    }

    private fun validateFrameModifiersAndEdge(
        target: String,
        isJdkFrame: Boolean,
        method: OfflineMethodInfo,
        callee: LiveCorridorFrame,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val calleeMethod =
            (candidateIndex.lookup(callee.owner) as? ClassLookup.Found)
                ?.info
                ?.methods
                ?.singleOrNull { it.name == callee.name && it.descriptor == callee.descriptor }
        val matchingInvoke =
            method.invokes.any { invoke ->
                invokeMatchesJvms5433(invoke, callee, calleeMethod, candidateIndex)
            }
        when {
            method.isAbstract || method.isNative ->
                findings.add(
                    UpgradeFinding(
                        kind = if (isJdkFrame) UpgradeFindingKind.JDK_INTERNAL_DRIFT else UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED,
                        target = target,
                        detail = "Frame method is abstract or native in candidate",
                    ),
                )
            !method.isBridge && method.isSynthetic ->
                findings.add(
                    UpgradeFinding(
                        kind = UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION,
                        target = target,
                        detail = "Frame method is synthetic non-bridge in candidate",
                    ),
                )
            method.isBridge && (method.hasInvokeDynamic || method.invokes.size != 1 || !matchingInvoke) ->
                findings.add(
                    UpgradeFinding(
                        kind = UpgradeFindingKind.LAMBDA_OR_BRIDGE_REGRESSION,
                        target = target,
                        detail = "Bridge method is no longer single-target to ${formatFrame(callee)}",
                    ),
                )
            !matchingInvoke ->
                findings.add(
                    UpgradeFinding(
                        kind = if (isJdkFrame) UpgradeFindingKind.JDK_INTERNAL_DRIFT else UpgradeFindingKind.EDGE_BROKEN_RESEED_REQUIRED,
                        target = target,
                        detail = "No JVMS §5.4.3.3 compatible invoke edge to ${formatFrame(callee)}",
                    ),
                )
        }
    }

    private fun invokeMatchesJvms5433(
        invoke: OfflineInvokeTarget,
        callee: LiveCorridorFrame,
        calleeMethod: OfflineMethodInfo?,
        index: LiveCorridorClassIndex,
    ): Boolean {
        if (invoke.name != callee.name || invoke.descriptor != callee.descriptor) return false
        if (calleeMethod != null && invoke.isStatic != calleeMethod.isStatic) return false
        val subtypeMatch = index.isSameOrSupertype(invoke.owner, callee.owner)
        val nonOverriddenSupertypeMatch =
            !subtypeMatch &&
                index.isSameOrSupertype(callee.owner, invoke.owner) &&
                !index.declaresMethod(invoke.owner, callee.name, callee.descriptor)
        return subtypeMatch || nonOverriddenSupertypeMatch
    }

    private fun comparePerClassBytecode(
        options: UpgradeCheckOptions,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ) {
        val oldJars = options.oldJars ?: return
        val referencedOwners = collectReferencedOwners(options.plan)
        val mutatedOwners =
            LiveCorridorClassIndex(
                pinnedJars = oldJars,
                javaHome = options.javaHome,
                targetJdkFeature = options.targetJdkFeature,
            ).use { oldIndex ->
                findMutatedClasses(referencedOwners, oldIndex, candidateIndex, findings)
            }
        val jarChanged = findings.any { it.kind == UpgradeFindingKind.ARTIFACT_SHA_CHANGED }
        if (jarChanged && mutatedOwners.isEmpty() && findings.none { it.kind.isStructuralFailure }) {
            findings.add(
                UpgradeFinding(
                    kind = UpgradeFindingKind.BYTECODE_IDENTICAL_JAR_BUMP,
                    target = "plan",
                    detail = "JAR SHA-256 changed, but all referenced corridor classfiles are byte-for-byte identical",
                ),
            )
        }
    }

    private fun collectReferencedOwners(plan: LiveCorridorPlan): Set<String> =
        buildSet {
            add(plan.entry.owner)
            plan.corridors.forEach { corridor -> corridor.frames.forEach { add(it.owner) } }
        }

    private fun findMutatedClasses(
        referencedOwners: Set<String>,
        oldIndex: LiveCorridorClassIndex,
        candidateIndex: LiveCorridorClassIndex,
        findings: MutableList<UpgradeFinding>,
    ): List<String> {
        val mutated = ArrayList<String>()
        for (owner in referencedOwners) {
            val oldInfo = (oldIndex.lookup(owner) as? ClassLookup.Found)?.info
            val newInfo = (candidateIndex.lookup(owner) as? ClassLookup.Found)?.info
            if (oldInfo?.origin is ClassOrigin.Pinned &&
                newInfo?.origin is ClassOrigin.Pinned &&
                oldInfo.classSha256 != newInfo.classSha256
            ) {
                mutated.add(owner)
                findings.add(
                    UpgradeFinding(
                        kind = UpgradeFindingKind.CLASS_MUTATED_RESEED_RECOMMENDED,
                        target = owner,
                        detail =
                            "Classfile SHA-256 changed ${oldInfo.classSha256.take(SHA_PREVIEW_LENGTH)} -> " +
                                "${newInfo.classSha256.take(SHA_PREVIEW_LENGTH)}",
                    ),
                )
            }
        }
        return mutated
    }

    private fun forbiddenOwnerReason(owner: String): String? =
        when {
            '/' in owner || "\$\$Lambda" in owner || "\$Proxy" in owner ->
                "Hidden, lambda, or proxy class forbidden: $owner"
            owner in FORBIDDEN_EXACT_OWNERS || FORBIDDEN_OWNER_PREFIXES.any { owner.startsWith(it) } ->
                "Forbidden frame owner package or class: $owner"
            else -> null
        }

    private fun forbiddenReflectionMethodReason(
        owner: String,
        name: String,
        index: LiveCorridorClassIndex,
    ): String? =
        when {
            name in FORBIDDEN_CLASSLOADER_METHODS && index.isSameOrSupertype("java.lang.ClassLoader", owner) ->
                "ClassLoader method forbidden: $owner.$name"
            owner == "java.lang.Class" && name in FORBIDDEN_CLASS_METHODS ->
                "Reflective Class method forbidden: $owner.$name"
            else -> null
        }
}
