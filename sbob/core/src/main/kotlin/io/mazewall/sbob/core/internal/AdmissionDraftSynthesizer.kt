package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.ReconciledObservation
import io.mazewall.sbob.core.SinkSiteReconciliationReport
import io.mazewall.sbob.schema.JvmEffect
import io.mazewall.sbob.schema.RuntimeProfileCodec
import io.mazewall.sbob.schema.RuntimeProfileDocument
import io.mazewall.sbob.schema.RuntimeProfileDocument.ExecCall
import io.mazewall.sbob.schema.RuntimeProfileDocument.Metadata
import io.mazewall.sbob.schema.RuntimeProfileDocument.NetworkNeighbor
import io.mazewall.sbob.schema.RuntimeProfileDocument.OpenCall
import io.mazewall.sbob.schema.RuntimeProfileDocument.Port
import io.mazewall.sbob.schema.RuntimeProfileDocument.Spec
import io.mazewall.sbob.schema.Sha256
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Synthesizes a strictly non-governing SBoB v0.4.0 `admission` fragment draft from
 * reconciled `SCOPED_WITNESS` and `SHARED_ASYNC_WITNESS` observations.
 */
internal object AdmissionDraftSynthesizer {
    private const val ANNOTATION_POLICY_ELIGIBILITY = "sbob.mazewall.io/policy-eligibility"
    private const val ANNOTATION_CANONICAL_SHA = "sbob.mazewall.io/canonical-content-sha256"
    private const val FRAGMENT_CLASS_ADMISSION = "admission"
    private const val PEER_ID_HEX_LENGTH = 16
    private const val MIN_PORT = 1
    private const val MAX_PORT = 65_535

    fun synthesize(
        report: SinkSiteReconciliationReport,
        name: String,
    ): RuntimeProfileDocument {
        require(name.isNotBlank()) { "Admission draft metadata.name must not be blank" }
        val openEffectsByPath = TreeMap<String, MutableSet<JvmEffect>>()
        val execPaths = TreeSet<String>()
        val egressEndpoints = TreeSet<String>()

        for (obs in report.observations) {
            if (!isEligibleWitness(obs)) continue
            collectOpenEffects(obs, openEffectsByPath)
            collectExecPaths(obs, execPaths)
            collectEgressEndpoints(obs, egressEndpoints)
        }

        val opens =
            openEffectsByPath.map { (path, fx) ->
                OpenCall(path = path, flags = openFlagsFor(fx))
            }
        val execs = execPaths.map { path -> ExecCall(path = path) }
        val egress = egressEndpoints.mapNotNull(::toNetworkNeighbor)

        return RuntimeProfileDocument(
            apiVersion = RuntimeProfileDocument.API_VERSION_V1BETA1,
            kind = RuntimeProfileDocument.KIND_RUNTIME_PROFILE,
            subject = RuntimeProfileDocument.SUBJECT_CONTAINER,
            metadata =
                Metadata(
                    name = name,
                    labels =
                        linkedMapOf(
                            RuntimeProfileDocument.LABEL_SUBJECT_TYPE to RuntimeProfileDocument.SUBJECT_CONTAINER,
                            RuntimeProfileDocument.LABEL_FRAGMENT_CLASS to FRAGMENT_CLASS_ADMISSION,
                        ),
                    annotations =
                        linkedMapOf(
                            RuntimeProfileDocument.ANNOTATION_SPEC_VERSION to RuntimeProfileDocument.SBOB_SPEC_VERSION,
                            RuntimeProfileDocument.ANNOTATION_STATUS to "incomplete",
                            RuntimeProfileDocument.ANNOTATION_COMPLETION to "partial",
                            ANNOTATION_POLICY_ELIGIBILITY to "false",
                            ANNOTATION_CANONICAL_SHA to report.canonicalContentSha256,
                        ),
                ),
            spec =
                Spec(
                    execs = execs,
                    opens = opens,
                    egress = egress,
                ),
        )
    }

    fun synthesizeYaml(
        report: SinkSiteReconciliationReport,
        name: String,
    ): String = RuntimeProfileCodec.toYaml(synthesize(report, name))

    private fun isEligibleWitness(obs: ReconciledObservation): Boolean = obs is ReconciledObservation.ScopedWitness || obs is ReconciledObservation.SharedAsyncWitness

    private fun collectOpenEffects(
        obs: ReconciledObservation,
        out: MutableMap<String, MutableSet<JvmEffect>>,
    ) {
        val isRead = JvmEffect.JVM_EFFECT_FS_READ in obs.effects
        val isWrite = JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in obs.effects
        if (!isRead && !isWrite) return
        for (resource in obs.resources) {
            if (!resource.startsWith('/')) continue
            val normalized = normalizeCollapsedPath(resource)
            val fx = out.computeIfAbsent(normalized) { TreeSet(compareBy(JvmEffect::ordinal)) }
            if (isRead) fx.add(JvmEffect.JVM_EFFECT_FS_READ)
            if (isWrite) fx.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    private fun collectExecPaths(
        obs: ReconciledObservation,
        out: MutableSet<String>,
    ) {
        if (JvmEffect.JVM_EFFECT_PROCESS_EXEC !in obs.effects) return
        for (resource in obs.resources) {
            if (resource.startsWith('/')) {
                out.add(normalizeCollapsedPath(resource))
            }
        }
    }

    private fun normalizeCollapsedPath(path: String): String =
        path
            .replace("<num>", "\u22EF")
            .replace("<uuid>", "\u22EF")
            .replace("<hex>", "\u22EF")

    private fun collectEgressEndpoints(
        obs: ReconciledObservation,
        out: MutableSet<String>,
    ) {
        if (JvmEffect.JVM_EFFECT_NET_CONNECT_TCP !in obs.effects) return
        for (resource in obs.resources) {
            if (resource.isNotBlank() && !resource.startsWith('/')) {
                out.add(resource)
            }
        }
    }

    private fun openFlagsFor(fx: Set<JvmEffect>): List<String> {
        val hasRead = JvmEffect.JVM_EFFECT_FS_READ in fx
        val hasWrite = JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE in fx
        return when {
            hasRead && hasWrite -> listOf("O_RDWR")
            hasWrite -> listOf("O_WRONLY")
            else -> listOf("O_RDONLY")
        }
    }

    private fun toNetworkNeighbor(raw: String): NetworkNeighbor? {
        val (host, port) = parseHostPort(raw) ?: return null
        val id = Sha256.hex("tcp|$host|${port ?: "any"}".toByteArray(StandardCharsets.UTF_8)).take(PEER_ID_HEX_LENGTH)
        val ports = if (port != null) listOf(Port(protocol = "TCP", port = port)) else listOf(Port(protocol = "TCP"))
        return if (isIpLiteral(host)) {
            NetworkNeighbor(identifier = id, type = "external", ipAddress = host, ports = ports)
        } else {
            NetworkNeighbor(identifier = id, type = "external", dns = host, ports = ports)
        }
    }

    private fun parseHostPort(raw: String): Pair<String, Int?>? {
        val trimmed = raw.trim()
        return when {
            trimmed.isEmpty() -> null
            trimmed.startsWith('[') -> parseBracketedHostPort(trimmed)
            trimmed.count { it == ':' } == 1 -> parseSingleColonHostPort(trimmed)
            trimmed.count { it == ':' } > 1 -> if (isIpLiteral(trimmed)) trimmed to null else null
            else -> trimmed to null
        }
    }

    private fun parseSingleColonHostPort(trimmed: String): Pair<String, Int?>? {
        val split = trimmed.lastIndexOf(':')
        val host = trimmed.substring(0, split).trim()
        val port = parseValidPort(trimmed.substring(split + 1)) ?: return null
        return if (host.isEmpty()) null else host to port
    }

    private fun parseBracketedHostPort(trimmed: String): Pair<String, Int?>? {
        val close = trimmed.indexOf(']')
        if (close <= 1) return null
        val host = trimmed.substring(1, close).trim()
        if (host.isEmpty() || !isIpLiteral(host)) return null
        val rest = trimmed.substring(close + 1)
        return when {
            rest.isEmpty() -> host to null
            rest.startsWith(':') -> parseValidPort(rest.substring(1))?.let { host to it }
            else -> null
        }
    }

    private fun parseValidPort(raw: String): Int? = raw.trim().toIntOrNull()?.takeIf { it in MIN_PORT..MAX_PORT }

    private fun isIpLiteral(host: String): Boolean {
        val withoutScope = host.substringBefore('%')
        return try {
            InetAddress.ofLiteral(withoutScope)
            true
        } catch (_: IllegalArgumentException) {
            false
        }
    }
}
