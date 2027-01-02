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
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

internal object RuntimeProfileEncoder {
    fun encodeDocumentJson(doc: RuntimeProfileDocument): JsonObject =
        jsonObject {
            put("apiVersion", JsonPrimitive(doc.apiVersion))
            put("kind", JsonPrimitive(doc.kind))
            put("subject", JsonPrimitive(doc.subject))
            put("metadata", encodeMetadataJson(doc.metadata))
            put("spec", encodeSpecJson(doc.spec))
            doc.status?.let { status ->
                put("status", JsonObject(status))
            }
            mergeExtraJson(this, doc.extra)
        }

    private fun encodeMetadataJson(meta: Metadata): JsonObject =
        jsonObject {
            put("name", JsonPrimitive(meta.name))
            meta.namespace?.let { put("namespace", JsonPrimitive(it)) }
            if (meta.labels.isNotEmpty()) put("labels", JsonObject(meta.labels.mapValues { JsonPrimitive(it.value) }))
            if (meta.annotations.isNotEmpty()) put("annotations", JsonObject(meta.annotations.mapValues { JsonPrimitive(it.value) }))
            mergeExtraJson(this, meta.extra)
        }

    private fun putProfileBodyJson(
        out: MutableMap<String, JsonElement>,
        body: EncodedProfileBody,
    ) {
        if (body.capabilities.isNotEmpty()) out["capabilities"] = JsonArray(body.capabilities.map(::JsonPrimitive))
        if (body.execs.isNotEmpty()) out["execs"] = JsonArray(body.execs.map(::encodeExecJson))
        if (body.opens.isNotEmpty()) out["opens"] = JsonArray(body.opens.map(::encodeOpenJson))
        if (body.syscalls.isNotEmpty()) out["syscalls"] = JsonArray(body.syscalls.map(::JsonPrimitive))
        if (body.endpoints.isNotEmpty()) out["endpoints"] = JsonArray(body.endpoints.map(::encodeEndpointJson))
        if (body.ingress.isNotEmpty()) out["ingress"] = JsonArray(body.ingress.map(::encodeNeighborJson))
        if (body.egress.isNotEmpty()) out["egress"] = JsonArray(body.egress.map(::encodeNeighborJson))
        body.seccompProfile?.let { out["seccompProfile"] = it }
        body.imageID?.let { out["imageID"] = JsonPrimitive(it) }
        body.imageTag?.let { out["imageTag"] = JsonPrimitive(it) }
        body.rulePolicies?.let { out["rulePolicies"] = JsonObject(it) }
        body.identifiedCallStacks?.let { out["identifiedCallStacks"] = it }
        body.subtract?.let { out["subtract"] = encodeSubtractJson(it) }
    }

    private fun encodeSpecJson(spec: Spec): JsonObject =
        jsonObject {
            if (spec.architectures.isNotEmpty()) put("architectures", JsonArray(spec.architectures.map(::JsonPrimitive)))
            putProfileBodyJson(
                this,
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
            spec.matchLabels?.let { put("matchLabels", JsonObject(it.mapValues { e -> JsonPrimitive(e.value) })) }
            spec.matchExpressions?.let { put("matchExpressions", JsonArray(it)) }
            spec.containers?.let { put("containers", JsonArray(it.map(::encodeContainerJson))) }
            spec.initContainers?.let { put("initContainers", JsonArray(it.map(::encodeContainerJson))) }
            spec.ephemeralContainers?.let { put("ephemeralContainers", JsonArray(it.map(::encodeContainerJson))) }
            mergeExtraJson(this, spec.extra)
        }

    private fun encodeContainerJson(spec: ContainerSpec): JsonObject =
        jsonObject {
            put("name", JsonPrimitive(spec.name))
            putProfileBodyJson(
                this,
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
            mergeExtraJson(this, spec.extra)
        }

    private fun encodeExecJson(exec: ExecCall): JsonObject =
        jsonObject {
            put("path", JsonPrimitive(exec.path))
            exec.args?.let { put("args", JsonArray(it.map(::JsonPrimitive))) }
            if (exec.envs.isNotEmpty()) put("envs", JsonArray(exec.envs.map(::JsonPrimitive)))
            exec.argsRequired?.let { put("argsRequired", JsonPrimitive(it)) }
            exec.argsRegex?.let { put("argsRegex", JsonPrimitive(it)) }
            mergeExtraJson(this, exec.extra)
        }

    private fun encodeOpenJson(open: OpenCall): JsonObject =
        jsonObject {
            put("path", JsonPrimitive(open.path))
            if (open.flags.isNotEmpty()) put("flags", JsonArray(open.flags.map(::JsonPrimitive)))
            if (open.processes.isNotEmpty()) put("processes", JsonArray(open.processes.map(::JsonPrimitive)))
            mergeExtraJson(this, open.extra)
        }

    private fun encodeEndpointJson(ep: Endpoint): JsonObject =
        jsonObject {
            put("endpoint", JsonPrimitive(ep.endpoint))
            if (ep.methods.isNotEmpty()) put("methods", JsonArray(ep.methods.map(::JsonPrimitive)))
            ep.internal?.let { put("internal", JsonPrimitive(it)) }
            if (ep.direction.isNotEmpty()) put("direction", JsonPrimitive(ep.direction))
            ep.headers?.let { put("headers", it) }
            ep.extensions?.let { put("extensions", it) }
            mergeExtraJson(this, ep.extra)
        }

    private fun encodeNeighborJson(neighbor: NetworkNeighbor): JsonObject =
        jsonObject {
            neighbor.identifier?.let { put("identifier", JsonPrimitive(it)) }
            neighbor.type?.let { put("type", JsonPrimitive(it)) }
            neighbor.dns?.let { put("dns", JsonPrimitive(it)) }
            if (neighbor.dnsNames.isNotEmpty()) put("dnsNames", JsonArray(neighbor.dnsNames.map(::JsonPrimitive)))
            if (neighbor.ports.isNotEmpty()) put("ports", JsonArray(neighbor.ports.map(::encodePortJson)))
            neighbor.podSelector?.let { put("podSelector", JsonObject(it)) }
            neighbor.namespaceSelector?.let { put("namespaceSelector", JsonObject(it)) }
            neighbor.ipAddress?.let { put("ipAddress", JsonPrimitive(it)) }
            if (neighbor.ipAddresses.isNotEmpty()) put("ipAddresses", JsonArray(neighbor.ipAddresses.map(::JsonPrimitive)))
            neighbor.serviceRefNamespace?.let { put("serviceRefNamespace", JsonPrimitive(it)) }
            neighbor.serviceRefName?.let { put("serviceRefName", JsonPrimitive(it)) }
            neighbor.serviceSelector?.let { put("serviceSelector", JsonObject(it)) }
            neighbor.entity?.let { put("entity", JsonPrimitive(it)) }
            neighbor.extensions?.let { put("extensions", it) }
            mergeExtraJson(this, neighbor.extra)
        }

    private fun encodePortJson(port: Port): JsonObject =
        jsonObject {
            port.name?.let { put("name", JsonPrimitive(it)) }
            if (port.protocol.isNotEmpty()) put("protocol", JsonPrimitive(port.protocol))
            port.port?.let { put("port", JsonPrimitive(it)) }
            mergeExtraJson(this, port.extra)
        }

    private fun encodeSubtractJson(subtract: Subtract): JsonObject =
        jsonObject {
            if (subtract.capabilities.isNotEmpty()) put("capabilities", JsonArray(subtract.capabilities.map(::JsonPrimitive)))
            if (subtract.execs.isNotEmpty()) put("execs", JsonArray(subtract.execs.map(::encodeExecJson)))
            if (subtract.opens.isNotEmpty()) put("opens", JsonArray(subtract.opens.map(::encodeOpenJson)))
            if (subtract.syscalls.isNotEmpty()) put("syscalls", JsonArray(subtract.syscalls.map(::JsonPrimitive)))
            if (subtract.endpoints.isNotEmpty()) put("endpoints", JsonArray(subtract.endpoints.map(::encodeEndpointJson)))
            if (subtract.ingress.isNotEmpty()) put("ingress", JsonArray(subtract.ingress.map(::encodeNeighborJson)))
            if (subtract.egress.isNotEmpty()) put("egress", JsonArray(subtract.egress.map(::encodeNeighborJson)))
            mergeExtraJson(this, subtract.extra)
        }

    private fun mergeExtraJson(
        target: MutableMap<String, JsonElement>,
        extra: Map<String, JsonElement>,
    ) {
        for (key in extra.keys.sorted()) {
            target[key] = extra.getValue(key)
        }
    }

    private inline fun jsonObject(block: MutableMap<String, JsonElement>.() -> Unit): JsonObject {
        val map = linkedMapOf<String, JsonElement>()
        map.block()
        return JsonObject(map)
    }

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
