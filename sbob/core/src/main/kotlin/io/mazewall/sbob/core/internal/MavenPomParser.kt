package io.mazewall.sbob.core.internal

import io.mazewall.sbob.schema.ExitCode
import io.mazewall.sbob.schema.SbobFailureException
import org.w3c.dom.Document
import org.w3c.dom.Element
import org.xml.sax.EntityResolver
import org.xml.sax.ErrorHandler
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.SAXParseException
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.StringReader
import java.util.Locale
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilder
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal data class PomExclusion(
    val groupId: String,
    val artifactId: String,
) {
    fun matches(
        targetGroupId: String,
        targetArtifactId: String,
    ): Boolean {
        val groupMatches = groupId == "*" || groupId == targetGroupId
        val artifactMatches = artifactId == "*" || artifactId == targetArtifactId
        return groupMatches && artifactMatches
    }
}

internal data class ResolvedPomDependency(
    val coordinate: GavCoordinate,
    val type: String,
    val scope: String,
    val optional: Boolean,
    val exclusions: Set<PomExclusion>,
)

internal data class EffectivePom(
    val coordinate: GavCoordinate,
    val packaging: String,
    val dependencies: List<ResolvedPomDependency>,
    val skippedOptionalOrProvided: Int,
) {
    val isJarPackaging: Boolean
        get() = packaging in MavenPomParser.JAR_PACKAGINGS
}

/**
 * XXE-hardened Maven POM parser and effective-POM assembler supporting parent inheritance,
 * property interpolation, `dependencyManagement`, BOM imports, and fail-closed range rejection.
 */
internal object MavenPomParser {
    const val MAX_POM_BYTES: Int = 2 * 1024 * 1024
    private const val MAX_PARENT_DEPTH = 12
    private const val MAX_BOM_IMPORTS = 32
    private const val MAX_BOM_DEPTH = 6
    private const val MAX_INTERPOLATION_DEPTH = 10
    private const val NO_TRANSITIVE_HINT = "Re-run with --no-transitive to scan only the root JAR."

    val JAR_PACKAGINGS: Set<String> = setOf("jar", "bundle", "maven-plugin")
    private val SKIPPED_TYPES: Set<String> = setOf("pom", "javadoc", "sources", "test-jar")
    private val FOLLOWED_SCOPES: Set<String> = setOf("", "compile", "runtime")

    private val XML_SECURITY_FEATURES: List<Pair<String, Boolean>> =
        listOf(
            XMLConstants.FEATURE_SECURE_PROCESSING to true,
            "http://apache.org/xml/features/disallow-doctype-decl" to true,
            "http://xml.org/sax/features/external-general-entities" to false,
            "http://xml.org/sax/features/external-parameter-entities" to false,
            "http://apache.org/xml/features/nonvalidating/load-external-dtd" to false,
        )

    private data class RawParentRef(
        val groupId: String,
        val artifactId: String,
        val version: String,
    )

    private data class RawDependency(
        val groupId: String,
        val artifactId: String,
        val version: String,
        val classifier: String?,
        val type: String,
        val scope: String,
        val optionalRaw: String?,
        val exclusions: Set<PomExclusion>,
    )

    private data class RawPom(
        val groupId: String?,
        val artifactId: String,
        val version: String?,
        val packaging: String,
        val parent: RawParentRef?,
        val properties: Map<String, String>,
        val dependencyManagement: List<RawDependency>,
        val dependencies: List<RawDependency>,
    )

    private data class ManagedKey(
        val groupId: String,
        val artifactId: String,
        val type: String,
        val classifier: String,
    )

    private data class ManagedEntry(
        val version: String,
        val type: String,
        val scope: String,
        val optional: Boolean?,
        val exclusions: Set<PomExclusion>,
    )

    private data class PomContext(
        val properties: Map<String, String>,
        val groupId: String,
        val artifactId: String,
        val version: String,
        val parentGroupId: String?,
        val parentArtifactId: String?,
        val parentVersion: String?,
    ) {
        fun lookup(key: String): String? =
            when (key) {
                "project.groupId", "pom.groupId", "groupId" -> groupId
                "project.artifactId", "pom.artifactId", "artifactId" -> artifactId
                "project.version", "pom.version", "version" -> version
                "project.parent.groupId", "pom.parent.groupId" -> parentGroupId
                "project.parent.artifactId", "pom.parent.artifactId" -> parentArtifactId
                "project.parent.version", "pom.parent.version" -> parentVersion
                else -> properties[key]
            }
    }

    private class BomBudget {
        var importsUsed: Int = 0
        val activeBoms: MutableSet<String> = HashSet()
    }

    private data class AssembledPom(
        val rootRaw: RawPom,
        val context: PomContext,
        val managed: Map<ManagedKey, ManagedEntry>,
    )

    private class SkipCounter {
        var optionalOrProvided: Int = 0
    }

    fun parseEffectivePom(
        coordinate: GavCoordinate,
        inheritedExclusions: Set<PomExclusion>,
        fetchPom: (GavCoordinate) -> ByteArray,
    ): EffectivePom {
        val budget = BomBudget()
        val skips = SkipCounter()
        val assembled = assemblePom(coordinate, bomDepth = 0, budget = budget, fetchPom = fetchPom)
        val deps =
            assembled.rootRaw.dependencies.mapNotNull { rawDep ->
                resolveDependency(rawDep, assembled.context, assembled.managed, inheritedExclusions, coordinate, skips)
            }
        return EffectivePom(
            coordinate = coordinate,
            packaging = assembled.rootRaw.packaging,
            dependencies = deps,
            skippedOptionalOrProvided = skips.optionalOrProvided,
        )
    }

    private fun assemblePom(
        coordinate: GavCoordinate,
        bomDepth: Int,
        budget: BomBudget,
        fetchPom: (GavCoordinate) -> ByteArray,
    ): AssembledPom {
        val chain = loadParentChain(coordinate, fetchPom)
        val rootRaw = chain.first()
        val mergedProps = LinkedHashMap<String, String>()
        for (idx in chain.lastIndex downTo 0) {
            mergedProps.putAll(chain[idx].properties)
        }
        val parentRef = rootRaw.parent
        val seedCtx =
            PomContext(
                properties = mergedProps,
                groupId = coordinate.groupId,
                artifactId = rootRaw.artifactId,
                version = coordinate.version,
                parentGroupId = parentRef?.groupId,
                parentArtifactId = parentRef?.artifactId,
                parentVersion = parentRef?.version,
            )
        val rootGroup = rootRaw.groupId ?: parentRef?.groupId ?: coordinate.groupId
        val rootVersion = rootRaw.version ?: parentRef?.version ?: coordinate.version
        val ctx =
            seedCtx.copy(
                groupId = interpolateLenient(rootGroup, seedCtx),
                version = interpolateLenient(rootVersion, seedCtx),
            )
        val managed = LinkedHashMap<ManagedKey, ManagedEntry>()
        for (pom in chain) {
            collectDependencyManagement(pom.dependencyManagement, ctx, managed, bomDepth, budget, fetchPom)
        }
        return AssembledPom(rootRaw = rootRaw, context = ctx, managed = managed)
    }

    private fun loadParentChain(
        coordinate: GavCoordinate,
        fetchPom: (GavCoordinate) -> ByteArray,
    ): List<RawPom> {
        val chain = mutableListOf<RawPom>()
        val visited = HashSet<String>()
        var current: GavCoordinate? = coordinate
        var depth = 0
        while (current != null) {
            if (!visited.add(current.displayCoordinates)) {
                throwInvalidInput("Cyclic Maven <parent> chain detected at ${current.displayCoordinates}. $NO_TRANSITIVE_HINT")
            }
            if (depth > MAX_PARENT_DEPTH) {
                throwInvalidInput("Maven <parent> chain exceeded max depth $MAX_PARENT_DEPTH at ${current.displayCoordinates}. $NO_TRANSITIVE_HINT")
            }
            val bytes = fetchPom(current)
            val raw = parseRawPom(bytes, current)
            chain.add(raw)
            current = raw.parent?.let { parentRef -> parseParentCoordinate(parentRef, current) }
            depth += 1
        }
        return chain
    }

    private fun parseParentCoordinate(
        ref: RawParentRef,
        childCoord: GavCoordinate,
    ): GavCoordinate =
        try {
            GavCoordinate(groupId = ref.groupId, artifactId = ref.artifactId, version = ref.version)
        } catch (ex: SbobFailureException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_INPUT,
                "Invalid <parent> coordinate '${ref.groupId}:${ref.artifactId}:${ref.version}' in ${childCoord.displayCoordinates}. $NO_TRANSITIVE_HINT",
                cause = ex,
            )
        }

    private fun collectDependencyManagement(
        entries: List<RawDependency>,
        ctx: PomContext,
        managed: MutableMap<ManagedKey, ManagedEntry>,
        bomDepth: Int,
        budget: BomBudget,
        fetchPom: (GavCoordinate) -> ByteArray,
    ) {
        for (raw in entries) {
            val g = interpolateLenient(raw.groupId, ctx)
            val a = interpolateLenient(raw.artifactId, ctx)
            val v = interpolateLenient(raw.version, ctx)
            val type = interpolateLenient(raw.type, ctx).lowercase(Locale.ROOT).ifBlank { "jar" }
            val scope = interpolateLenient(raw.scope, ctx).lowercase(Locale.ROOT)
            val classifier = raw.classifier?.let { interpolateLenient(it, ctx) }?.takeIf { it.isNotBlank() }
            if (scope == "import" && type == "pom") {
                importBom(g, a, v, ctx, managed, bomDepth, budget, fetchPom)
            } else {
                val key = ManagedKey(g, a, type, classifier.orEmpty())
                if (key !in managed) {
                    val optional = raw.optionalRaw?.let { interpolateLenient(it, ctx).equals("true", ignoreCase = true) }
                    val exclusions = resolveExclusions(raw.exclusions, ctx)
                    managed[key] = ManagedEntry(version = v, type = type, scope = scope, optional = optional, exclusions = exclusions)
                }
            }
        }
    }

    private fun importBom(
        groupId: String,
        artifactId: String,
        version: String,
        consumerCtx: PomContext,
        targetManaged: MutableMap<ManagedKey, ManagedEntry>,
        bomDepth: Int,
        budget: BomBudget,
        fetchPom: (GavCoordinate) -> ByteArray,
    ) {
        if (bomDepth >= MAX_BOM_DEPTH) {
            throwInvalidInput("BOM import depth exceeded $MAX_BOM_DEPTH for ${consumerCtx.groupId}:${consumerCtx.artifactId}:${consumerCtx.version}. $NO_TRANSITIVE_HINT")
        }
        if (budget.importsUsed >= MAX_BOM_IMPORTS) {
            throwInvalidInput("BOM import count exceeded $MAX_BOM_IMPORTS for ${consumerCtx.groupId}:${consumerCtx.artifactId}:${consumerCtx.version}. $NO_TRANSITIVE_HINT")
        }
        if (hasUnresolvedPlaceholder(groupId) || hasUnresolvedPlaceholder(artifactId) || hasUnresolvedPlaceholder(version)) {
            throwInvalidInput("Unresolved placeholder in BOM import '$groupId:$artifactId:$version'. $NO_TRANSITIVE_HINT")
        }
        if (containsVersionRange(version)) {
            throwInvalidInput("Unsupported version range '$version' in BOM import '$groupId:$artifactId:$version'. $NO_TRANSITIVE_HINT")
        }
        val bomCoord = parseDependencyCoord(groupId, artifactId, version, classifier = null, owner = "${consumerCtx.groupId}:${consumerCtx.artifactId}:${consumerCtx.version}")
        if (!budget.activeBoms.add(bomCoord.displayCoordinates)) {
            throwInvalidInput("Cyclic BOM import detected at ${bomCoord.displayCoordinates}. $NO_TRANSITIVE_HINT")
        }
        budget.importsUsed += 1
        try {
            val bomAssembled = assemblePom(bomCoord, bomDepth = bomDepth + 1, budget = budget, fetchPom = fetchPom)
            for ((k, v) in bomAssembled.managed) {
                targetManaged.putIfAbsent(k, v)
            }
        } finally {
            budget.activeBoms.remove(bomCoord.displayCoordinates)
        }
    }

    private fun resolveDependency(
        raw: RawDependency,
        ctx: PomContext,
        managed: Map<ManagedKey, ManagedEntry>,
        inheritedExclusions: Set<PomExclusion>,
        owner: GavCoordinate,
        skips: SkipCounter,
    ): ResolvedPomDependency? {
        val groupId = interpolateLenient(raw.groupId, ctx)
        val artifactId = interpolateLenient(raw.artifactId, ctx)
        val rawClassifier = raw.classifier?.let { interpolateLenient(it, ctx) }?.takeIf { it.isNotBlank() }
        val rawType = interpolateLenient(raw.type, ctx).lowercase(Locale.ROOT).ifBlank { "jar" }
        val managedEntry = managed[ManagedKey(groupId, artifactId, rawType, rawClassifier.orEmpty())]
        val scope =
            interpolateLenient(raw.scope, ctx)
                .lowercase(Locale.ROOT)
                .ifBlank { managedEntry?.scope.orEmpty() }
        val optional =
            raw.optionalRaw?.let { interpolateLenient(it, ctx).equals("true", ignoreCase = true) }
                ?: managedEntry?.optional
                ?: false
        val version =
            interpolateLenient(raw.version, ctx)
                .ifBlank { managedEntry?.version.orEmpty() }
        val shouldSkip =
            scope !in FOLLOWED_SCOPES ||
                rawType in SKIPPED_TYPES ||
                inheritedExclusions.any { it.matches(groupId, artifactId) }
        return when {
            optional || scope == "provided" -> {
                skips.optionalOrProvided += 1
                null
            }
            shouldSkip -> null
            else -> {
                validateRequiredDependency(groupId, artifactId, version, rawClassifier, owner)
                val coord = parseDependencyCoord(groupId, artifactId, version, rawClassifier, owner.displayCoordinates)
                val mergedExclusions = resolveExclusions(raw.exclusions, ctx) + managedEntry?.exclusions.orEmpty()
                ResolvedPomDependency(
                    coordinate = coord,
                    type = rawType,
                    scope = scope.ifBlank { "compile" },
                    optional = false,
                    exclusions = mergedExclusions,
                )
            }
        }
    }

    private fun validateRequiredDependency(
        groupId: String,
        artifactId: String,
        version: String,
        classifier: String?,
        owner: GavCoordinate,
    ) {
        val fields = listOfNotNull(groupId, artifactId, version, classifier)
        if (fields.any(::hasUnresolvedPlaceholder)) {
            throwInvalidInput(
                "Unresolved placeholder in dependency '$groupId:$artifactId:$version' declared by ${owner.displayCoordinates}. $NO_TRANSITIVE_HINT",
            )
        }
        if (version.isBlank() || containsVersionRange(version)) {
            throwInvalidInput(
                "Missing or range version '$version' for dependency '$groupId:$artifactId' declared by ${owner.displayCoordinates}. $NO_TRANSITIVE_HINT",
            )
        }
    }

    private fun parseDependencyCoord(
        groupId: String,
        artifactId: String,
        version: String,
        classifier: String?,
        owner: String,
    ): GavCoordinate =
        try {
            GavCoordinate(groupId = groupId, artifactId = artifactId, version = version, classifier = classifier)
        } catch (ex: SbobFailureException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_INPUT,
                "Invalid dependency coordinate '$groupId:$artifactId:$version' declared by $owner: ${ex.message.orEmpty()} $NO_TRANSITIVE_HINT",
                cause = ex,
            )
        }

    private fun resolveExclusions(
        raw: Set<PomExclusion>,
        ctx: PomContext,
    ): Set<PomExclusion> =
        raw.mapTo(LinkedHashSet()) { ex ->
            PomExclusion(
                groupId = interpolateLenient(ex.groupId, ctx),
                artifactId = interpolateLenient(ex.artifactId, ctx),
            )
        }

    private fun interpolateLenient(
        input: String,
        ctx: PomContext,
        depth: Int = 0,
        visiting: Set<String> = emptySet(),
    ): String {
        if (!input.contains("\${") || depth >= MAX_INTERPOLATION_DEPTH) return input
        val out = StringBuilder(input.length)
        var idx = 0
        while (idx < input.length) {
            val start = input.indexOf("\${", idx)
            if (start < 0) {
                out.append(input, idx, input.length)
                break
            }
            out.append(input, idx, start)
            idx = appendInterpolatedToken(input, start, out, ctx, depth, visiting)
        }
        return out.toString()
    }

    private fun appendInterpolatedToken(
        input: String,
        start: Int,
        out: StringBuilder,
        ctx: PomContext,
        depth: Int,
        visiting: Set<String>,
    ): Int {
        val end = input.indexOf('}', start + 2)
        if (end < 0) {
            out.append(input, start, input.length)
            return input.length
        }
        val key = input.substring(start + 2, end).trim()
        val resolved = if (key in visiting) null else ctx.lookup(key)
        if (resolved == null) {
            out.append(input, start, end + 1)
        } else {
            out.append(interpolateLenient(resolved, ctx, depth + 1, visiting + key))
        }
        return end + 1
    }

    private fun hasUnresolvedPlaceholder(value: String): Boolean = value.contains("\${")

    private fun containsVersionRange(value: String): Boolean = value.any { ch -> ch == '[' || ch == ']' || ch == '(' || ch == ')' || ch == ',' }

    private fun parseRawPom(
        bytes: ByteArray,
        coordinate: GavCoordinate,
    ): RawPom {
        if (bytes.size > MAX_POM_BYTES) {
            throwInvalidInput("POM for ${coordinate.displayCoordinates} exceeds $MAX_POM_BYTES bytes (${bytes.size}).")
        }
        val document = parseXmlDocument(bytes, coordinate)
        val root = document.documentElement ?: throwInvalidInput("Empty XML root in POM for ${coordinate.displayCoordinates}.")
        val parentEl = firstChildElement(root, "parent")
        val parentRef =
            parentEl?.let { el ->
                val pg = childText(el, "groupId").orEmpty()
                val pa = childText(el, "artifactId").orEmpty()
                val pv = childText(el, "version").orEmpty()
                if (pg.isBlank() || pa.isBlank() || pv.isBlank()) {
                    throwInvalidInput("Incomplete <parent> coordinates in POM for ${coordinate.displayCoordinates}.")
                }
                RawParentRef(pg, pa, pv)
            }
        val props = readProperties(firstChildElement(root, "properties"))
        val dmContainer = firstChildElement(root, "dependencyManagement")
        val dmDeps = readDependencies(dmContainer?.let { firstChildElement(it, "dependencies") })
        val directDeps = readDependencies(firstChildElement(root, "dependencies"))
        val packaging = childText(root, "packaging")?.lowercase(Locale.ROOT)?.ifBlank { "jar" } ?: "jar"
        val artifactId = childText(root, "artifactId").orEmpty().ifBlank { coordinate.artifactId }
        return RawPom(
            groupId = childText(root, "groupId")?.takeIf { it.isNotBlank() },
            artifactId = artifactId,
            version = childText(root, "version")?.takeIf { it.isNotBlank() },
            packaging = packaging,
            parent = parentRef,
            properties = props,
            dependencyManagement = dmDeps,
            dependencies = directDeps,
        )
    }

    private fun readProperties(propsEl: Element?): Map<String, String> {
        if (propsEl == null) return emptyMap()
        val result = LinkedHashMap<String, String>()
        val children = propsEl.childNodes
        for (i in 0 until children.length) {
            val node = children.item(i)
            if (node is Element) {
                result[node.tagName.trim()] = node.textContent.trim()
            }
        }
        return result
    }

    private fun readDependencies(depsEl: Element?): List<RawDependency> {
        if (depsEl == null) return emptyList()
        return directChildElements(depsEl, "dependency").map { depEl ->
            val exclusionsEl = firstChildElement(depEl, "exclusions")
            val exclusions =
                if (exclusionsEl == null) {
                    emptySet()
                } else {
                    directChildElements(exclusionsEl, "exclusion").mapNotNullTo(LinkedHashSet()) { exEl ->
                        val eg = childText(exEl, "groupId").orEmpty()
                        val ea = childText(exEl, "artifactId").orEmpty()
                        if (eg.isNotBlank() && ea.isNotBlank()) PomExclusion(eg, ea) else null
                    }
                }
            RawDependency(
                groupId = childText(depEl, "groupId").orEmpty(),
                artifactId = childText(depEl, "artifactId").orEmpty(),
                version = childText(depEl, "version").orEmpty(),
                classifier = childText(depEl, "classifier")?.takeIf { it.isNotBlank() },
                type = childText(depEl, "type").orEmpty(),
                scope = childText(depEl, "scope").orEmpty(),
                optionalRaw = childText(depEl, "optional")?.takeIf { it.isNotBlank() },
                exclusions = exclusions,
            )
        }
    }

    private fun firstChildElement(
        parent: Element,
        tagName: String,
    ): Element? = directChildElements(parent, tagName).firstOrNull()

    private fun directChildElements(
        parent: Element,
        tagName: String,
    ): List<Element> {
        val nodes = parent.childNodes
        val matched = mutableListOf<Element>()
        for (i in 0 until nodes.length) {
            val item = nodes.item(i)
            if (item is Element && item.tagName == tagName) {
                matched.add(item)
            }
        }
        return matched
    }

    private fun childText(
        parent: Element,
        tagName: String,
    ): String? = firstChildElement(parent, tagName)?.textContent?.trim()

    private fun parseXmlDocument(
        bytes: ByteArray,
        coordinate: GavCoordinate,
    ): Document {
        val builder = createHardenedXmlBuilder()
        return try {
            ByteArrayInputStream(bytes).use { stream -> builder.parse(stream) }
        } catch (ex: SAXException) {
            throwInvalidInput("Unsafe or malformed POM XML for ${coordinate.displayCoordinates}: ${ex.message.orEmpty()}", ex)
        } catch (ex: IOException) {
            throwInvalidInput("Failed reading POM XML for ${coordinate.displayCoordinates}: ${ex.message.orEmpty()}", ex)
        }
    }

    private fun createHardenedXmlBuilder(): DocumentBuilder {
        val factory = DocumentBuilderFactory.newInstance()
        try {
            for ((featureName, enabled) in XML_SECURITY_FEATURES) {
                factory.setFeature(featureName, enabled)
            }
            factory.isNamespaceAware = false
            factory.isValidating = false
            factory.isXIncludeAware = false
            factory.isExpandEntityReferences = false
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "")
            val builder = factory.newDocumentBuilder()
            builder.setEntityResolver(EntityResolver { _, _ -> InputSource(StringReader("")) })
            builder.setErrorHandler(StrictXmlErrorHandler)
            return builder
        } catch (ex: ParserConfigurationException) {
            throwInvalidInput("Unable to configure XXE-hardened XML parser: ${ex.message.orEmpty()}", ex)
        }
    }

    private object StrictXmlErrorHandler : ErrorHandler {
        override fun warning(exception: SAXParseException) {
            // Non-fatal parser warnings are ignored while errors and fatal errors fail closed.
        }

        override fun error(exception: SAXParseException) {
            throw exception
        }

        override fun fatalError(exception: SAXParseException) {
            throw exception
        }
    }

    private fun throwInvalidInput(
        message: String,
        cause: Throwable? = null,
    ): Nothing = throw SbobFailureException(ExitCode.ERR_INVALID_INPUT, message, cause = cause)
}
