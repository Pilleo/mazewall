package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.ReconciledObservation
import dev.mazewall.sbob.core.SinkSiteReconciliationReport
import dev.mazewall.sbob.schema.JvmEffect
import dev.mazewall.sbob.schema.RuntimeProfileCodec
import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.RuntimeProfileDocument.ExecCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Metadata
import dev.mazewall.sbob.schema.RuntimeProfileDocument.NetworkNeighbor
import dev.mazewall.sbob.schema.RuntimeProfileDocument.OpenCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Port
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Spec
import dev.mazewall.sbob.schema.SbobPatternRenderer
import dev.mazewall.sbob.schema.Sha256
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
    private const val ANNOTATION_POLICY_ELIGIBILITY = "sbob.mazewall.dev/policy-eligibility"
    private const val ANNOTATION_CANONICAL_SHA = "sbob.mazewall.dev/canonical-content-sha256"
    private const val FRAGMENT_CLASS_ADMISSION = "admission"
    private const val PEER_ID_HEX_LENGTH = 16
    private const val MIN_PORT = 1
    private const val MAX_PORT = 65_535
    private val adjacentDynamicRegex = Regex("\u22EF{2,}")
    private val whitespaceRegex = Regex("\\s+")

    fun synthesize(
        report: SinkSiteReconciliationReport,
        name: String,
    ): RuntimeProfileDocument {
        require(name.isNotBlank()) { "Admission draft metadata.name must not be blank" }
        val openEffectsByPath = TreeMap<String, MutableSet<JvmEffect>>()
        val execCalls = TreeMap<String, ExecCall>()
        val egressEndpoints = TreeSet<String>()

        for (obs in report.observations) {
            if (!isEligibleWitness(obs)) continue
            collectOpenEffects(obs, openEffectsByPath)
            collectExecCalls(obs, execCalls)
            collectEgressEndpoints(obs, egressEndpoints)
        }

        val opens =
            openEffectsByPath.map { (path, fx) ->
                OpenCall(path = path, flags = openFlagsFor(fx))
            }
        val execs = execCalls.values.toList()
        val egress =
            egressEndpoints
                .mapNotNull(::toNetworkNeighbor)
                .distinctBy { it.identifier }
                .sortedBy { it.identifier.orEmpty() }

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
            val normalized = sanitizeDraftPath(resource) ?: continue
            val fx = out.computeIfAbsent(normalized) { TreeSet(compareBy(JvmEffect::ordinal)) }
            if (isRead) fx.add(JvmEffect.JVM_EFFECT_FS_READ)
            if (isWrite) fx.add(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE)
        }
    }

    private fun collectExecCalls(
        obs: ReconciledObservation,
        out: MutableMap<String, ExecCall>,
    ) {
        if (JvmEffect.JVM_EFFECT_PROCESS_EXEC !in obs.effects) return
        obs.resources.mapNotNull(::parseExecCall).forEach { (key, call) ->
            out.putIfAbsent(key, call)
        }
    }

    private fun parseExecCall(resource: String): Pair<String, ExecCall>? {
        val tokens =
            if (resource.startsWith('/') && resource.none(Char::isISOControl)) {
                resource.trim().split(whitespaceRegex).filter(String::isNotEmpty)
            } else {
                emptyList()
            }
        val path = tokens.firstOrNull()?.let(::sanitizeDraftPath) ?: return null
        val argv =
            tokens
                .drop(1)
                .map { arg -> arg.filterNot(Char::isISOControl) }
                .filter(String::isNotEmpty)
                .ifEmpty { listOf(SbobPatternRenderer.ARGV_WILDCARD) }
        return "$path\u0000${argv.joinToString("\u0000")}" to ExecCall(path = path, args = argv)
    }

    private fun sanitizeDraftPath(raw: String): String? {
        val isUnsafe =
            !raw.startsWith('/') ||
                '*' in raw ||
                raw.any(Char::isISOControl) ||
                raw.split('/').any { seg -> seg == ".." }
        if (isUnsafe) {
            return null
        }
        val normalized = normalizeCollapsedPath(raw)
        return normalized.takeIf { SbobPatternRenderer.ARGV_WILDCARD !in it }
    }

    private fun normalizeCollapsedPath(path: String): String =
        path
            .replace("<num>", SbobPatternRenderer.PATH_DYNAMIC_SEGMENT)
            .replace("<uuid>", SbobPatternRenderer.PATH_DYNAMIC_SEGMENT)
            .replace("<hex>", SbobPatternRenderer.PATH_DYNAMIC_SEGMENT)
            .replace(adjacentDynamicRegex, SbobPatternRenderer.PATH_DYNAMIC_SEGMENT)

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
        val parsed = if (raw.any(Char::isISOControl)) null else parseHostPort(raw)
        val result =
            parsed?.takeIf { (host, _) -> isValidNeighborHost(host) }?.let { (host, port) ->
                val id = Sha256.hex("tcp|$host|${port ?: "any"}".toByteArray(StandardCharsets.UTF_8)).take(PEER_ID_HEX_LENGTH)
                val ports = if (port != null) listOf(Port(protocol = "TCP", port = port)) else listOf(Port(protocol = "TCP"))
                if (isIpLiteral(host)) {
                    NetworkNeighbor(identifier = id, type = "external", ipAddress = host, ports = ports)
                } else {
                    NetworkNeighbor(identifier = id, type = "external", dns = host, ports = ports)
                }
            }
        return result
    }

    private fun isValidNeighborHost(host: String): Boolean =
        host.isNotEmpty() &&
            host != "*" &&
            '*' !in host &&
            '%' !in host &&
            host.none { ch -> ch.isWhitespace() || ch.isISOControl() }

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
        if (host.isEmpty() || '%' in host || !isIpLiteral(host)) return null
        val rest = trimmed.substring(close + 1)
        return when {
            rest.isEmpty() -> host to null
            rest.startsWith(':') -> parseValidPort(rest.substring(1))?.let { host to it }
            else -> null
        }
    }

    private fun parseValidPort(raw: String): Int? = raw.trim().toIntOrNull()?.takeIf { it in MIN_PORT..MAX_PORT }

    private fun isIpLiteral(host: String): Boolean {
        if ('%' in host) {
            return false
        }
        return try {
            InetAddress.ofLiteral(host)
            true
        } catch (_: IllegalArgumentException) {
            false
        }
    }
}
