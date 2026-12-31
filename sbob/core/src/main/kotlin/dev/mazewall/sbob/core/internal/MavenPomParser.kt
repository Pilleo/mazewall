package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.ExitCode
import dev.mazewall.sbob.schema.SbobFailureException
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
import java.nio.file.Path
import java.util.Locale
import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilder
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

internal data class LocalProjectPom(
    val subjectName: String,
    val dependencies: List<ResolvedPomDependency>,
    val skippedOptionalOrProvided: Int,
)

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

internal const val NO_TRANSITIVE_HINT = "Re-run with --no-transitive to scan only the root JAR."

/**
 * XXE-hardened Maven POM parser and effective-POM assembler supporting parent inheritance,
 * property interpolation, `dependencyManagement`, BOM imports, and fail-closed range rejection.
 */
internal object MavenPomParser {
    const val MAX_POM_BYTES: Int = 2 * 1024 * 1024
    private const val MAX_PARENT_DEPTH = 12
    private const val MAX_BOM_IMPORTS = 32
    private const val MAX_BOM_DEPTH = 6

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

    internal data class RawParentRef(
        val groupId: String,
        val artifactId: String,
        val version: String,
        val relativePath: String? = "../pom.xml",
    )

    internal data class RawDependency(
        val groupId: String,
        val artifactId: String,
        val version: String,
        val classifier: String?,
        val type: String,
        val scope: String,
        val optionalRaw: String?,
        val exclusions: Set<PomExclusion>,
    )

    internal data class RawPom(
        val groupId: String?,
        val artifactId: String,
        val version: String?,
        val packaging: String,
        val parent: RawParentRef?,
        val properties: Map<String, String>,
        val dependencyManagement: List<RawDependency>,
        val dependencies: List<RawDependency>,
    )

    internal data class ChainEntry(
        val coordinate: GavCoordinate,
        val raw: RawPom,
    )

    internal data class ManagedKey(
        val groupId: String,
        val artifactId: String,
        val type: String,
        val classifier: String,
    )

    internal data class ManagedEntry(
        val version: String,
        val type: String,
        val scope: String,
        val optional: Boolean?,
        val exclusions: Set<PomExclusion>,
    )

    private class BomBudget {
        var importsUsed: Int = 0
        val activeBoms: MutableSet<String> = HashSet()
    }

    private data class AssembledPom(
        val rootRaw: RawPom,
        val chain: List<Pair<RawPom, PomContext>>,
        val managed: Map<ManagedKey, ManagedEntry>,
    )

    internal class SkipCounter {
        var optionalOrProvided: Int = 0
    }

    fun parseEffectivePom(
        coordinate: GavCoordinate,
        inheritedExclusions: Set<PomExclusion>,
        fetchPom: (GavCoordinate) -> ByteArray,
    ): EffectivePom {
        val budget = BomBudget()
        budget.activeBoms.add(coordinate.displayCoordinates)
        val skips = SkipCounter()
        val assembled = assemblePom(coordinate, bomDepth = 0, budget = budget, fetchPom = fetchPom)
        val seenKeys = HashSet<ManagedKey>()
        val deps =
            buildList {
                for ((rawPom, pomCtx) in assembled.chain) {
                    for (rawDep in rawPom.dependencies) {
                        resolveDependency(rawDep, pomCtx, assembled.managed, inheritedExclusions, coordinate, skips, seenKeys)?.let(::add)
                    }
                }
            }
        return EffectivePom(
            coordinate = coordinate,
            packaging = assembled.rootRaw.packaging,
            dependencies = deps,
            skippedOptionalOrProvided = skips.optionalOrProvided,
        )
    }

    fun parseLocalProjectPom(
        pomPath: Path,
        fetchRemotePom: (GavCoordinate) -> ByteArray,
    ): LocalProjectPom = LocalMavenPomLoader.parse(pomPath, fetchRemotePom)

    internal fun collectLocalDependencyManagement(
        entries: List<Pair<List<RawDependency>, PomContext>>,
        rootSubject: String,
        fetchRemotePom: (GavCoordinate) -> ByteArray,
    ): Map<ManagedKey, ManagedEntry> {
        val budget = BomBudget()
        budget.activeBoms.add(rootSubject)
        val managed = LinkedHashMap<ManagedKey, ManagedEntry>()
        for ((dmList, ctx) in entries) {
            collectDependencyManagement(dmList, ctx, managed, bomDepth = 0, budget = budget, fetchPom = fetchRemotePom)
        }
        return managed
    }

    internal fun loadRemoteParentChainFromRef(
        initialRef: RawParentRef,
        ownerLabel: String,
        startDepth: Int,
        fetchRemotePom: (GavCoordinate) -> ByteArray,
    ): List<ChainEntry> {
        val chain = mutableListOf<ChainEntry>()
        val visited = HashSet<String>()
        var current: GavCoordinate? = parseParentCoordinateForLabel(initialRef, ownerLabel)
        var depth = startDepth
        while (current != null) {
            if (!visited.add(current.displayCoordinates)) {
                throwInvalidInput("Cyclic Maven <parent> chain detected at ${current.displayCoordinates}. $NO_TRANSITIVE_HINT")
            }
            if (depth > MAX_PARENT_DEPTH) {
                throwInvalidInput("Maven <parent> chain exceeded max depth $MAX_PARENT_DEPTH at ${current.displayCoordinates}. $NO_TRANSITIVE_HINT")
            }
            val raw = parseRawPom(fetchRemotePom(current), current)
            chain.add(ChainEntry(current, raw))
            current = raw.parent?.let { ref -> parseParentCoordinate(ref, current) }
            depth += 1
        }
        return chain
    }

    private fun parseParentCoordinateForLabel(
        ref: RawParentRef,
        ownerLabel: String,
    ): GavCoordinate =
        try {
            GavCoordinate(groupId = ref.groupId, artifactId = ref.artifactId, version = ref.version)
        } catch (ex: SbobFailureException) {
            throw SbobFailureException(
                ExitCode.ERR_INVALID_CONFIGURATION,
                "Invalid remote <parent> coordinate '${ref.groupId}:${ref.artifactId}:${ref.version}' in $ownerLabel: ${ex.message.orEmpty()}",
                cause = ex,
            )
        }

    private fun assemblePom(
        coordinate: GavCoordinate,
        bomDepth: Int,
        budget: BomBudget,
        fetchPom: (GavCoordinate) -> ByteArray,
    ): AssembledPom {
        val chain = loadParentChain(coordinate, fetchPom)
        val rootRaw = chain.first().raw
        val mergedProps = LinkedHashMap<String, String>()
        for (idx in chain.lastIndex downTo 0) {
            mergedProps.putAll(chain[idx].raw.properties)
        }
        val contexts = chain.map { entry -> buildPomContext(entry.coordinate, entry.raw, mergedProps) }
        val managed = LinkedHashMap<ManagedKey, ManagedEntry>()
        for (idx in chain.indices) {
            collectDependencyManagement(chain[idx].raw.dependencyManagement, contexts[idx], managed, bomDepth, budget, fetchPom)
        }
        return AssembledPom(rootRaw = rootRaw, chain = chain.mapIndexed { idx, entry -> entry.raw to contexts[idx] }, managed = managed)
    }

    private fun buildPomContext(
        coordinate: GavCoordinate,
        raw: RawPom,
        mergedProps: Map<String, String>,
    ): PomContext {
        val parentRef = raw.parent
        val seedCtx =
            PomContext(
                properties = mergedProps,
                groupId = coordinate.groupId,
                artifactId = raw.artifactId,
                version = coordinate.version,
                parentGroupId = parentRef?.groupId,
                parentArtifactId = parentRef?.artifactId,
                parentVersion = parentRef?.version,
            )
        val resolvedGroup = PomInterpolator.interpolate(raw.groupId ?: parentRef?.groupId ?: coordinate.groupId, seedCtx)
        val resolvedVersion = PomInterpolator.interpolate(raw.version ?: parentRef?.version ?: coordinate.version, seedCtx)
        return PomContext(
            properties = mergedProps,
            groupId = resolvedGroup,
            artifactId = raw.artifactId,
            version = resolvedVersion,
            parentGroupId = parentRef?.groupId,
            parentArtifactId = parentRef?.artifactId,
            parentVersion = parentRef?.version,
            contextSteps = seedCtx.contextSteps,
        )
    }

    private fun loadParentChain(
        coordinate: GavCoordinate,
        fetchPom: (GavCoordinate) -> ByteArray,
    ): List<ChainEntry> {
        val chain = mutableListOf<ChainEntry>()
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
            chain.add(ChainEntry(current, raw))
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
        val bomImports = mutableListOf<Triple<String, String, String>>()
        for (raw in entries) {
            val g = PomInterpolator.interpolate(raw.groupId, ctx)
            val a = PomInterpolator.interpolate(raw.artifactId, ctx)
            val v = PomInterpolator.interpolate(raw.version, ctx)
            val type = PomInterpolator.interpolate(raw.type, ctx).lowercase(Locale.ROOT).ifBlank { "jar" }
            val scope = PomInterpolator.interpolate(raw.scope, ctx).lowercase(Locale.ROOT)
            val classifier = raw.classifier?.let { PomInterpolator.interpolate(it, ctx) }?.takeIf { it.isNotBlank() }
            if (scope == "import" && type == "pom") {
                bomImports.add(Triple(g, a, v))
            } else {
                val key = ManagedKey(g, a, type, classifier.orEmpty())
                if (key !in managed) {
                    val optional = raw.optionalRaw?.let { PomInterpolator.interpolate(it, ctx).equals("true", ignoreCase = true) }
                    val exclusions = resolveExclusions(raw.exclusions, ctx)
                    managed[key] = ManagedEntry(version = v, type = type, scope = scope, optional = optional, exclusions = exclusions)
                }
            }
        }
        for ((g, a, v) in bomImports) {
            importBom(g, a, v, ctx, managed, bomDepth, budget, fetchPom)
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
        seenKeys: MutableSet<ManagedKey>,
    ): ResolvedPomDependency? {
        val groupId = PomInterpolator.interpolate(raw.groupId, ctx)
        val artifactId = PomInterpolator.interpolate(raw.artifactId, ctx)
        val rawClassifier = raw.classifier?.let { PomInterpolator.interpolate(it, ctx) }?.takeIf { it.isNotBlank() }
        val rawType = PomInterpolator.interpolate(raw.type, ctx).lowercase(Locale.ROOT).ifBlank { "jar" }
        val key = ManagedKey(groupId, artifactId, rawType, rawClassifier.orEmpty())
        if (!seenKeys.add(key)) return null
        val managedEntry = managed[key]
        val scope =
            PomInterpolator
                .interpolate(raw.scope, ctx)
                .lowercase(Locale.ROOT)
                .ifBlank { managedEntry?.scope.orEmpty() }
        val optional =
            raw.optionalRaw?.let { PomInterpolator.interpolate(it, ctx).equals("true", ignoreCase = true) }
                ?: managedEntry?.optional
                ?: false
        val version =
            PomInterpolator
                .interpolate(raw.version, ctx)
                .ifBlank { managedEntry?.version.orEmpty() }
        val excluded = inheritedExclusions.any { it.matches(groupId, artifactId) }
        return when {
            excluded || rawType in SKIPPED_TYPES -> null
            scope == "provided" || (optional && scope in FOLLOWED_SCOPES) -> {
                skips.optionalOrProvided += 1
                null
            }
            scope !in FOLLOWED_SCOPES -> null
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

    internal fun resolveExclusions(
        raw: Set<PomExclusion>,
        ctx: PomContext,
    ): Set<PomExclusion> =
        raw.mapTo(LinkedHashSet()) { ex ->
            PomExclusion(
                groupId = PomInterpolator.interpolate(ex.groupId, ctx),
                artifactId = PomInterpolator.interpolate(ex.artifactId, ctx),
            )
        }

    private fun hasUnresolvedPlaceholder(value: String): Boolean = value.contains("\${")

    private fun containsVersionRange(value: String): Boolean = value.any { ch -> ch == '[' || ch == ']' || ch == '(' || ch == ')' || ch == ',' }

    private fun parseRawPom(
        bytes: ByteArray,
        coordinate: GavCoordinate,
    ): RawPom = parseRawPomXml(bytes, coordinate.displayCoordinates, fallbackArtifactId = coordinate.artifactId)

    internal fun parseRawPomXml(
        bytes: ByteArray,
        label: String,
        fallbackArtifactId: String,
    ): RawPom {
        if (bytes.size > MAX_POM_BYTES) {
            throwInvalidInput("POM for $label exceeds $MAX_POM_BYTES bytes (${bytes.size}).")
        }
        val document = parseXmlDocument(bytes, label)
        val root = document.documentElement ?: throwInvalidInput("Empty XML root in POM for $label.")
        val parentEl = firstChildElement(root, "parent")
        val parentRef =
            parentEl?.let { el ->
                val pg = childText(el, "groupId").orEmpty()
                val pa = childText(el, "artifactId").orEmpty()
                val pv = childText(el, "version").orEmpty()
                if (pg.isBlank() || pa.isBlank() || pv.isBlank()) {
                    throwInvalidInput("Incomplete <parent> coordinates in POM for $label.")
                }
                val relEl = firstChildElement(el, "relativePath")
                val relPath =
                    if (relEl == null) {
                        "../pom.xml"
                    } else {
                        relEl.textContent.trim().takeIf { it.isNotEmpty() }
                    }
                RawParentRef(pg, pa, pv, relPath)
            }
        val props = readProperties(firstChildElement(root, "properties"))
        val dmContainer = firstChildElement(root, "dependencyManagement")
        val dmDeps = readDependencies(dmContainer?.let { firstChildElement(it, "dependencies") })
        val directDeps = readDependencies(firstChildElement(root, "dependencies"))
        val packaging = childText(root, "packaging")?.lowercase(Locale.ROOT)?.ifBlank { "jar" } ?: "jar"
        val artifactId = childText(root, "artifactId").orEmpty().ifBlank { fallbackArtifactId }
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
        label: String,
    ): Document {
        val builder = createHardenedXmlBuilder()
        return try {
            ByteArrayInputStream(bytes).use { stream -> builder.parse(stream) }
        } catch (ex: SAXException) {
            throwInvalidInput("Unsafe or malformed POM XML for $label: ${ex.message.orEmpty()}", ex)
        } catch (ex: IOException) {
            throwInvalidInput("Failed reading POM XML for $label: ${ex.message.orEmpty()}", ex)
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
