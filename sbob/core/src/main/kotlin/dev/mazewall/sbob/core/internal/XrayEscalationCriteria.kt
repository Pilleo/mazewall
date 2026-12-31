package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-xray-diff.md

/** Shared escalation predicates used by both [dev.mazewall.sbob.core.XrayReportDiffer] and [XrayPolicySnippetGenerator]. */
internal object XrayEscalationCriteria {
    val highImpactEffects: Set<JvmEffect> =
        setOf(
            JvmEffect.JVM_EFFECT_PROCESS_EXEC,
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
            JvmEffect.JVM_EFFECT_NET_BIND_LISTEN,
            JvmEffect.JVM_EFFECT_NET_ACCEPT,
            JvmEffect.JVM_EFFECT_NET_DATAGRAM,
            JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET,
            JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE,
            JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD,
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
            JvmEffect.JVM_EFFECT_IO_URING,
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
        )

    val privilegedRoles: Set<XrayArtifactRole> =
        setOf(
            XrayArtifactRole.JVM_AGENT,
            XrayArtifactRole.ANNOTATION_PROCESSOR,
            XrayArtifactRole.GRADLE_PLUGIN,
            XrayArtifactRole.MAVEN_PLUGIN,
        )

    val escalatingAddedGapCodes: Set<XrayGuaranteeGapCode> =
        setOf(
            XrayGuaranteeGapCode.UNANALYZED_CLASSFILE,
            XrayGuaranteeGapCode.UNANALYZED_ARTIFACT,
            XrayGuaranteeGapCode.ZIP_HYGIENE_FALLBACK,
            XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
            XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN,
            XrayGuaranteeGapCode.DUPLICATE_CLASS_BYTECODE_DIVERGENCE,
            XrayGuaranteeGapCode.UNRESOLVED_IMAGE_JVM_PATH,
        )
}
