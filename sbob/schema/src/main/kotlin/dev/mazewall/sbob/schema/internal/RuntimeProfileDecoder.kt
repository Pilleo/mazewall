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

internal object RuntimeProfileDecoder {
    private val docKeys = setOf("apiVersion", "kind", "subject", "metadata", "spec", "status")
    private val metadataKeys = setOf("name", "namespace", "labels", "annotations")
    private val execKeys = setOf("path", "args", "envs", "argsRequired", "argsRegex")
    private val openKeys = setOf("path", "flags", "processes")
    private val endpointKeys = setOf("endpoint", "methods", "internal", "direction", "headers", "extensions")
    private val portKeys = setOf("name", "protocol", "port")
    private val neighborKeys =
        setOf(
            "identifier",
            "type",
            "dns",
            "dnsNames",
            "ports",
            "podSelector",
            "namespaceSelector",
            "ipAddress",
            "ipAddresses",
            "serviceRefNamespace",
            "serviceRefName",
            "serviceSelector",
            "entity",
            "extensions",
        )
    private val subtractKeys =
        setOf("capabilities", "execs", "opens", "syscalls", "endpoints", "ingress", "egress")
    private val specKeys =
        setOf(
            "architectures",
            "capabilities",
            "execs",
            "opens",
            "syscalls",
            "endpoints",
            "ingress",
            "egress",
            "seccompProfile",
            "imageID",
            "imageTag",
            "rulePolicies",
            "identifiedCallStacks",
            "subtract",
            "matchLabels",
            "matchExpressions",
            "containers",
            "initContainers",
            "ephemeralContainers",
        )
    private val containerKeys =
        setOf(
            "name",
            "capabilities",
            "execs",
            "opens",
            "syscalls",
            "endpoints",
            "ingress",
            "egress",
            "seccompProfile",
            "imageID",
            "imageTag",
            "rulePolicies",
            "identifiedCallStacks",
            "subtract",
        )

    fun decode(yaml: String): RuntimeProfileDocument {
        val root = YamlSupport.loadRootMap(yaml, "sbob.base.yaml")
        val metadataMap = root.optionalMap("metadata")
            ?: throw invalidConfig("Missing required 'metadata' in RuntimeProfile")
        val specMap = root.optionalMap("spec")
            ?: throw invalidConfig("Missing required 'spec' in RuntimeProfile")
        val statusMap = root.optionalMap("status")?.mapValues { (_, v) -> YamlSupport.toJsonElement(v) }
        return RuntimeProfileDocument(
            apiVersion = root.requireString("apiVersion", "RuntimeProfile"),
            kind = root.requireString("kind", "RuntimeProfile"),
            subject = root.optionalString("subject") ?: RuntimeProfileDocument.SUBJECT_CONTAINER,
            metadata = decodeMetadata(metadataMap),
            spec = decodeSpec(specMap),
            status = statusMap,
            extra = YamlSupport.extractExtra(root, docKeys),
        )
    }

    private fun decodeMetadata(map: Map<String, Any?>): Metadata =
        Metadata(
            name = map.requireString("name", "metadata"),
            namespace = map.optionalString("namespace"),
            labels = map.optionalStringMap("labels"),
            annotations = map.optionalStringMap("annotations"),
            extra = YamlSupport.extractExtra(map, metadataKeys),
        )

    private data class DecodedProfileLists(
        val capabilities: List<String>,
        val execs: List<ExecCall>,
        val opens: List<OpenCall>,
        val syscalls: List<String>,
        val endpoints: List<Endpoint>,
        val ingress: List<NetworkNeighbor>,
        val egress: List<NetworkNeighbor>,
    )

    private fun decodeProfileLists(map: Map<String, Any?>): DecodedProfileLists =
        DecodedProfileLists(
            capabilities = map.optionalStringList("capabilities"),
            execs = map.optionalMapList("execs").map(::decodeExec),
            opens = map.optionalMapList("opens").map(::decodeOpen),
            syscalls = map.optionalStringList("syscalls"),
            endpoints = map.optionalMapList("endpoints").map(::decodeEndpoint),
            ingress = map.optionalMapList("ingress").map(::decodeNeighbor),
            egress = map.optionalMapList("egress").map(::decodeNeighbor),
        )

    private data class DecodedProfileBody(
        val lists: DecodedProfileLists,
        val seccompProfile: JsonElement?,
        val imageID: String?,
        val imageTag: String?,
        val rulePolicies: Map<String, JsonElement>?,
        val identifiedCallStacks: JsonElement?,
        val subtract: Subtract?,
    )

    private fun decodeProfileBody(map: Map<String, Any?>): DecodedProfileBody =
        DecodedProfileBody(
            lists = decodeProfileLists(map),
            seccompProfile = map["seccompProfile"]?.let(YamlSupport::toJsonElement),
            imageID = map.optionalString("imageID"),
            imageTag = map.optionalString("imageTag"),
            rulePolicies = decodeJsonMap(map.optionalMap("rulePolicies")),
            identifiedCallStacks = map["identifiedCallStacks"]?.let(YamlSupport::toJsonElement),
            subtract = map.optionalMap("subtract")?.let(::decodeSubtract),
        )

    private fun decodeSpec(map: Map<String, Any?>): Spec {
        val body = decodeProfileBody(map)
        return Spec(
            architectures = map.optionalStringList("architectures"),
            capabilities = body.lists.capabilities,
            execs = body.lists.execs,
            opens = body.lists.opens,
            syscalls = body.lists.syscalls,
            endpoints = body.lists.endpoints,
            ingress = body.lists.ingress,
            egress = body.lists.egress,
            seccompProfile = body.seccompProfile,
            imageID = body.imageID,
            imageTag = body.imageTag,
            rulePolicies = body.rulePolicies,
            identifiedCallStacks = body.identifiedCallStacks,
            subtract = body.subtract,
            matchLabels = map.optionalMap("matchLabels")?.mapValues { it.value?.toString().orEmpty() },
            matchExpressions = decodeJsonList(map["matchExpressions"]),
            containers = decodeContainerList(map, "containers"),
            initContainers = decodeContainerList(map, "initContainers"),
            ephemeralContainers = decodeContainerList(map, "ephemeralContainers"),
            extra = YamlSupport.extractExtra(map, specKeys),
        )
    }

    private fun decodeContainerList(
        map: Map<String, Any?>,
        key: String,
    ): List<ContainerSpec>? =
        if (!map.containsKey(key)) {
            null
        } else {
            map.optionalMapList(key).map(::decodeContainer)
        }

    private fun decodeContainer(map: Map<String, Any?>): ContainerSpec {
        val body = decodeProfileBody(map)
        return ContainerSpec(
            name = map.requireString("name", "container"),
            capabilities = body.lists.capabilities,
            execs = body.lists.execs,
            opens = body.lists.opens,
            syscalls = body.lists.syscalls,
            endpoints = body.lists.endpoints,
            ingress = body.lists.ingress,
            egress = body.lists.egress,
            seccompProfile = body.seccompProfile,
            imageID = body.imageID,
            imageTag = body.imageTag,
            rulePolicies = body.rulePolicies,
            identifiedCallStacks = body.identifiedCallStacks,
            subtract = body.subtract,
            extra = YamlSupport.extractExtra(map, containerKeys),
        )
    }

    private fun decodeExec(map: Map<String, Any?>): ExecCall =
        ExecCall(
            path = map.requireString("path", "exec"),
            args = if (map.containsKey("args")) map.optionalStringList("args") else null,
            envs = map.optionalStringList("envs"),
            argsRequired = map.optionalBoolean("argsRequired"),
            argsRegex = map.optionalString("argsRegex"),
            extra = YamlSupport.extractExtra(map, execKeys),
        )

    private fun decodeOpen(map: Map<String, Any?>): OpenCall =
        OpenCall(
            path = map.requireString("path", "open"),
            flags = map.optionalStringList("flags"),
            processes = map.optionalStringList("processes"),
            extra = YamlSupport.extractExtra(map, openKeys),
        )

    private fun decodeEndpoint(map: Map<String, Any?>): Endpoint =
        Endpoint(
            endpoint = map.requireString("endpoint", "endpoint"),
            methods = map.optionalStringList("methods"),
            internal = map.optionalBoolean("internal"),
            direction = map.optionalString("direction").orEmpty(),
            headers = map["headers"]?.let(YamlSupport::toJsonElement),
            extensions = map["extensions"]?.let(YamlSupport::toJsonElement),
            extra = YamlSupport.extractExtra(map, endpointKeys),
        )

    private fun decodeNeighbor(map: Map<String, Any?>): NetworkNeighbor =
        NetworkNeighbor(
            identifier = map.optionalString("identifier"),
            type = map.optionalString("type"),
            dns = map.optionalString("dns"),
            dnsNames = map.optionalStringList("dnsNames"),
            ports = map.optionalMapList("ports").map(::decodePort),
            podSelector = decodeJsonMap(map.optionalMap("podSelector")),
            namespaceSelector = decodeJsonMap(map.optionalMap("namespaceSelector")),
            ipAddress = map.optionalString("ipAddress"),
            ipAddresses = map.optionalStringList("ipAddresses"),
            serviceRefNamespace = map.optionalString("serviceRefNamespace"),
            serviceRefName = map.optionalString("serviceRefName"),
            serviceSelector = decodeJsonMap(map.optionalMap("serviceSelector")),
            entity = map.optionalString("entity"),
            extensions = map["extensions"]?.let(YamlSupport::toJsonElement),
            extra = YamlSupport.extractExtra(map, neighborKeys),
        )

    private fun decodePort(map: Map<String, Any?>): Port {
        val rawPort = map["port"]
        val portNum =
            when (rawPort) {
                null -> null
                is Number -> rawPort.toInt()
                else -> throw invalidConfig("Key 'port' in network port must be a number")
            }
        return Port(
            name = map.optionalString("name"),
            protocol = map.optionalString("protocol").orEmpty(),
            port = portNum,
            extra = YamlSupport.extractExtra(map, portKeys),
        )
    }

    private fun decodeSubtract(map: Map<String, Any?>): Subtract {
        val lists = decodeProfileLists(map)
        return Subtract(
            capabilities = lists.capabilities,
            execs = lists.execs,
            opens = lists.opens,
            syscalls = lists.syscalls,
            endpoints = lists.endpoints,
            ingress = lists.ingress,
            egress = lists.egress,
            extra = YamlSupport.extractExtra(map, subtractKeys),
        )
    }

    private fun decodeJsonMap(raw: Map<String, Any?>?): Map<String, JsonElement>? = raw?.mapValues { YamlSupport.toJsonElement(it.value) }

    private fun decodeJsonList(raw: Any?): List<JsonElement>? {
        val list = raw as? List<*> ?: return null
        return list.map { YamlSupport.toJsonElement(it) }
    }
}
