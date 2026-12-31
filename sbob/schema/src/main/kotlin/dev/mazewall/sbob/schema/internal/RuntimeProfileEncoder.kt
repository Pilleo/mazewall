package dev.mazewall.sbob.schema.internal

import dev.mazewall.sbob.schema.RuntimeProfileDocument
import dev.mazewall.sbob.schema.RuntimeProfileDocument.ContainerSpec
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Endpoint
import dev.mazewall.sbob.schema.RuntimeProfileDocument.ExecCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Metadata
import dev.mazewall.sbob.schema.RuntimeProfileDocument.NetworkNeighbor
import dev.mazewall.sbob.schema.RuntimeProfileDocument.OpenCall
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Port
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Spec
import dev.mazewall.sbob.schema.RuntimeProfileDocument.Subtract
import kotlinx.serialization.json.JsonElement

internal object RuntimeProfileEncoder {
    fun encodeDocumentMap(doc: RuntimeProfileDocument): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["apiVersion"] = doc.apiVersion
        out["kind"] = doc.kind
        out["subject"] = doc.subject
        out["metadata"] = encodeMetadata(doc.metadata)
        out["spec"] = encodeSpec(doc.spec)
        putIfNotNull(out, "status", doc.status?.mapValues { YamlSupport.fromJsonElement(it.value) })
        YamlSupport.mergeExtra(out, doc.extra)
        return out
    }

    private fun encodeMetadata(meta: Metadata): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["name"] = meta.name
        putIfNotNull(out, "namespace", meta.namespace)
        putIfNotEmpty(out, "labels", meta.labels)
        putIfNotEmpty(out, "annotations", meta.annotations)
        YamlSupport.mergeExtra(out, meta.extra)
        return out
    }

    private data class EncodedProfileBody(
        val capabilities: List<String>,
        val execs: List<ExecCall>,
        val opens: List<OpenCall>,
        val syscalls: List<String>,
        val endpoints: List<Endpoint>,
        val ingress: List<NetworkNeighbor>,
        val egress: List<NetworkNeighbor>,
        val seccompProfile: JsonElement?,
        val imageID: String?,
        val imageTag: String?,
        val rulePolicies: Map<String, JsonElement>?,
        val identifiedCallStacks: JsonElement?,
        val subtract: Subtract?,
    )

    private fun putProfileBody(
        out: MutableMap<String, Any?>,
        body: EncodedProfileBody,
    ) {
        putIfNotEmpty(out, "capabilities", body.capabilities)
        putList(out, "execs", body.execs, ::encodeExec)
        putList(out, "opens", body.opens, ::encodeOpen)
        putIfNotEmpty(out, "syscalls", body.syscalls)
        putList(out, "endpoints", body.endpoints, ::encodeEndpoint)
        putList(out, "ingress", body.ingress, ::encodeNeighbor)
        putList(out, "egress", body.egress, ::encodeNeighbor)
        putJson(out, "seccompProfile", body.seccompProfile)
        putIfNotNull(out, "imageID", body.imageID)
        putIfNotNull(out, "imageTag", body.imageTag)
        putJsonMap(out, "rulePolicies", body.rulePolicies)
        putJson(out, "identifiedCallStacks", body.identifiedCallStacks)
        putIfNotNull(out, "subtract", body.subtract?.let(::encodeSubtract))
    }

    private fun encodeSpec(spec: Spec): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        putIfNotEmpty(out, "architectures", spec.architectures)
        putProfileBody(
            out,
            EncodedProfileBody(
                capabilities = spec.capabilities,
                execs = spec.execs,
                opens = spec.opens,
                syscalls = spec.syscalls,
                endpoints = spec.endpoints,
                ingress = spec.ingress,
                egress = spec.egress,
                seccompProfile = spec.seccompProfile,
                imageID = spec.imageID,
                imageTag = spec.imageTag,
                rulePolicies = spec.rulePolicies,
                identifiedCallStacks = spec.identifiedCallStacks,
                subtract = spec.subtract,
            ),
        )
        putIfNotNull(out, "matchLabels", spec.matchLabels)
        putIfNotNull(out, "matchExpressions", spec.matchExpressions?.map(YamlSupport::fromJsonElement))
        putIfNotNull(out, "containers", spec.containers?.map(::encodeContainer))
        putIfNotNull(out, "initContainers", spec.initContainers?.map(::encodeContainer))
        putIfNotNull(out, "ephemeralContainers", spec.ephemeralContainers?.map(::encodeContainer))
        YamlSupport.mergeExtra(out, spec.extra)
        return out
    }

    private fun encodeContainer(spec: ContainerSpec): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["name"] = spec.name
        putProfileBody(
            out,
            EncodedProfileBody(
                capabilities = spec.capabilities,
                execs = spec.execs,
                opens = spec.opens,
                syscalls = spec.syscalls,
                endpoints = spec.endpoints,
                ingress = spec.ingress,
                egress = spec.egress,
                seccompProfile = spec.seccompProfile,
                imageID = spec.imageID,
                imageTag = spec.imageTag,
                rulePolicies = spec.rulePolicies,
                identifiedCallStacks = spec.identifiedCallStacks,
                subtract = spec.subtract,
            ),
        )
        YamlSupport.mergeExtra(out, spec.extra)
        return out
    }

    private fun encodeExec(exec: ExecCall): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["path"] = exec.path
        putIfNotNull(out, "args", exec.args)
        putIfNotEmpty(out, "envs", exec.envs)
        putIfNotNull(out, "argsRequired", exec.argsRequired)
        putIfNotNull(out, "argsRegex", exec.argsRegex)
        YamlSupport.mergeExtra(out, exec.extra)
        return out
    }

    private fun encodeOpen(open: OpenCall): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["path"] = open.path
        putIfNotEmpty(out, "flags", open.flags)
        putIfNotEmpty(out, "processes", open.processes)
        YamlSupport.mergeExtra(out, open.extra)
        return out
    }

    private fun encodeEndpoint(ep: Endpoint): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        out["endpoint"] = ep.endpoint
        putIfNotEmpty(out, "methods", ep.methods)
        putIfNotNull(out, "internal", ep.internal)
        if (ep.direction.isNotEmpty()) {
            out["direction"] = ep.direction
        }
        putJson(out, "headers", ep.headers)
        putJson(out, "extensions", ep.extensions)
        YamlSupport.mergeExtra(out, ep.extra)
        return out
    }

    private fun encodeNeighbor(neighbor: NetworkNeighbor): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        putIfNotNull(out, "identifier", neighbor.identifier)
        putIfNotNull(out, "type", neighbor.type)
        putIfNotNull(out, "dns", neighbor.dns)
        putIfNotEmpty(out, "dnsNames", neighbor.dnsNames)
        putList(out, "ports", neighbor.ports, ::encodePort)
        putJsonMap(out, "podSelector", neighbor.podSelector)
        putJsonMap(out, "namespaceSelector", neighbor.namespaceSelector)
        putIfNotNull(out, "ipAddress", neighbor.ipAddress)
        putIfNotEmpty(out, "ipAddresses", neighbor.ipAddresses)
        putIfNotNull(out, "serviceRefNamespace", neighbor.serviceRefNamespace)
        putIfNotNull(out, "serviceRefName", neighbor.serviceRefName)
        putJsonMap(out, "serviceSelector", neighbor.serviceSelector)
        putIfNotNull(out, "entity", neighbor.entity)
        putJson(out, "extensions", neighbor.extensions)
        YamlSupport.mergeExtra(out, neighbor.extra)
        return out
    }

    private fun encodePort(port: Port): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        putIfNotNull(out, "name", port.name)
        if (port.protocol.isNotEmpty()) {
            out["protocol"] = port.protocol
        }
        putIfNotNull(out, "port", port.port)
        YamlSupport.mergeExtra(out, port.extra)
        return out
    }

    private fun encodeSubtract(subtract: Subtract): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        putIfNotEmpty(out, "capabilities", subtract.capabilities)
        putList(out, "execs", subtract.execs, ::encodeExec)
        putList(out, "opens", subtract.opens, ::encodeOpen)
        putIfNotEmpty(out, "syscalls", subtract.syscalls)
        putList(out, "endpoints", subtract.endpoints, ::encodeEndpoint)
        putList(out, "ingress", subtract.ingress, ::encodeNeighbor)
        putList(out, "egress", subtract.egress, ::encodeNeighbor)
        YamlSupport.mergeExtra(out, subtract.extra)
        return out
    }

    private fun putIfNotNull(
        target: MutableMap<String, Any?>,
        key: String,
        value: Any?,
    ) {
        if (value != null) {
            target[key] = value
        }
    }

    private fun putIfNotEmpty(
        target: MutableMap<String, Any?>,
        key: String,
        list: List<*>,
    ) {
        if (list.isNotEmpty()) {
            target[key] = list
        }
    }

    private fun putIfNotEmpty(
        target: MutableMap<String, Any?>,
        key: String,
        map: Map<*, *>,
    ) {
        if (map.isNotEmpty()) {
            target[key] = map.toMap()
        }
    }

    private fun <T> putList(
        target: MutableMap<String, Any?>,
        key: String,
        items: List<T>,
        mapper: (T) -> Map<String, Any?>,
    ) {
        if (items.isNotEmpty()) {
            target[key] = items.map(mapper)
        }
    }

    private fun putJson(
        target: MutableMap<String, Any?>,
        key: String,
        element: JsonElement?,
    ) {
        if (element != null) {
            target[key] = YamlSupport.fromJsonElement(element)
        }
    }

    private fun putJsonMap(
        target: MutableMap<String, Any?>,
        key: String,
        map: Map<String, JsonElement>?,
    ) {
        if (map != null) {
            target[key] = map.mapValues { YamlSupport.fromJsonElement(it.value) }
        }
    }
}
