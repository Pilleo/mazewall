package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect
import java.lang.classfile.CodeElement
import java.lang.classfile.Opcode
import java.lang.classfile.instruction.ConstantInstruction
import java.lang.classfile.instruction.InvokeInstruction
import java.lang.classfile.instruction.TypeCheckInstruction
import java.util.Locale

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * X-Ray-only classifier that suppresses `JVM_EFFECT_NET_CONNECT_TCP` over-approximation on
 * ambiguous `java.net.URL` read calls when the caller has no concrete network URL evidence.
 *
 * Intentionally NOT used by `SbobGenerator` or `jdk-sink-catalog.tsv` so static RTA ceilings
 * and GraalVM Path B remain sound over-approximations.
 */
internal object XrayUrlSinkClassifier {
    val ambiguousUrlReadSinks: Set<MethodSignature> =
        setOf(
            MethodSignature("java/net/URL", "openConnection", "()Ljava/net/URLConnection;"),
            MethodSignature("java/net/URL", "openStream", "()Ljava/io/InputStream;"),
            MethodSignature("java/net/URL", "getContent", "()Ljava/lang/Object;"),
            MethodSignature("java/net/URL", "getContent", "([Ljava/lang/Class;)Ljava/lang/Object;"),
        )

    private val networkUrlPrefixes =
        listOf("http://", "https://", "ftp://", "ws://", "wss://", "jar:http://", "jar:https://")
    private val exactNetworkSchemes = setOf("http", "https", "ftp")
    private val httpUrlConnTypes = setOf("java/net/HttpURLConnection", "javax/net/ssl/HttpsURLConnection")
    private val urlConnectionWriteOwners =
        setOf(
            "java/net/URLConnection",
            "java/net/HttpURLConnection",
            "javax/net/ssl/HttpsURLConnection",
        )
    private val urlConnectionWriteMethods = setOf("getOutputStream", "setDoOutput")

    fun filterXrayEffects(
        caller: MethodSignature,
        sinkCallee: MethodSignature,
        rawEffects: Set<JvmEffect>,
        hierarchy: HierarchyIndex,
        memo: MutableMap<MethodSignature, Boolean>? = null,
    ): Set<JvmEffect> {
        if (sinkCallee !in ambiguousUrlReadSinks || JvmEffect.JVM_EFFECT_NET_CONNECT_TCP !in rawEffects) {
            return rawEffects
        }
        val hasEvidence =
            memo?.getOrPut(caller) { hasConcreteNetworkEvidence(caller, hierarchy) }
                ?: hasConcreteNetworkEvidence(caller, hierarchy)
        return if (hasEvidence) rawEffects else rawEffects - JvmEffect.JVM_EFFECT_NET_CONNECT_TCP
    }

    private fun hasConcreteNetworkEvidence(
        caller: MethodSignature,
        hierarchy: HierarchyIndex,
    ): Boolean {
        val elements =
            hierarchy
                .findMethod(caller)
                ?.code()
                ?.orElse(null)
                ?.elementList() ?: return false
        val scan = EvidenceScan()
        for (el in elements) {
            scan.inspect(el)
        }
        return scan.hasConcreteEvidence()
    }

    private class EvidenceScan {
        private var hasNetworkPrefix = false
        private var hasExactScheme = false
        private var hasUrlCtor = false
        private var hasHttpCheckcast = false
        private var hasHttpInstanceof = false
        private var hasUrlWriteCall = false

        fun inspect(el: CodeElement) {
            when (el) {
                is ConstantInstruction -> inspectConstant(el)
                is TypeCheckInstruction -> inspectTypeCheck(el)
                is InvokeInstruction -> inspectInvoke(el)
                else -> Unit
            }
        }

        fun hasConcreteEvidence(): Boolean =
            hasNetworkPrefix ||
                (hasExactScheme && hasUrlCtor) ||
                (hasHttpCheckcast && !hasHttpInstanceof) ||
                hasUrlWriteCall

        private fun inspectConstant(el: ConstantInstruction) {
            val raw: Any? = el.constantValue()
            val str = raw as? String ?: return
            if (networkUrlPrefixes.any { str.startsWith(it, ignoreCase = true) }) {
                hasNetworkPrefix = true
            } else if (str.lowercase(Locale.ROOT) in exactNetworkSchemes) {
                hasExactScheme = true
            }
        }

        private fun inspectTypeCheck(el: TypeCheckInstruction) {
            if (el.type().asInternalName() !in httpUrlConnTypes) return
            when (el.opcode()) {
                Opcode.CHECKCAST -> hasHttpCheckcast = true
                Opcode.INSTANCEOF -> hasHttpInstanceof = true
                else -> Unit
            }
        }

        private fun inspectInvoke(el: InvokeInstruction) {
            val owner = el.owner().asInternalName()
            val name = el.name().stringValue()
            if (owner == "java/net/URL" && name == "<init>") {
                hasUrlCtor = true
            } else if (owner in urlConnectionWriteOwners && name in urlConnectionWriteMethods) {
                hasUrlWriteCall = true
            }
        }
    }
}
