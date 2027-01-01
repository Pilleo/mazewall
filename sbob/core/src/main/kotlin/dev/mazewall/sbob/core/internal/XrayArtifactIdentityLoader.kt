package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.core.SnapshotUniverse
import dev.mazewall.sbob.core.UniverseIdentity
import dev.mazewall.sbob.core.UniverseIndex
import dev.mazewall.sbob.core.XrayArtifactRole
import dev.mazewall.sbob.core.XrayGuaranteeGap
import dev.mazewall.sbob.core.XrayGuaranteeGapCode
import dev.mazewall.sbob.core.XrayGuaranteeGapSeverity
import dev.mazewall.sbob.schema.PackagingLayout
import dev.mazewall.sbob.schema.RuntimeKind
import dev.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.lang.classfile.ClassFile
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.TreeMap
import java.util.TreeSet

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Discovers, decomposes, validates, and classifies JVM artifacts (JAR/WAR, nested fat-JAR libs,
 * loose class trees, and staged container image files) without aborting on corrupt third-party items.
 */
internal object XrayArtifactIdentityLoader {
    fun loadLooseClassTrees(
        looseClasses: List<Pair<String, Path>>,
        ctx: XrayArtifactLoader.LoadContext,
    ) {
        if (looseClasses.isEmpty()) return
        val groups = TreeMap<String, TreeMap<String, ByteArray>>()
        val badByRoot = TreeMap<String, MutableList<String>>()
        val cf = ClassFile.of()
        looseClasses.forEach { (loc, file) -> ingestLooseClass(loc, file, cf, ctx, groups, badByRoot) }
        val allRoots = (groups.keys + badByRoot.keys).toSortedSet()
        allRoots.forEach { root -> emitLooseClassUnit(root, groups[root] ?: TreeMap(), badByRoot[root].orEmpty(), ctx) }
    }

    private fun ingestLooseClass(
        loc: String,
        file: Path,
        cf: ClassFile,
        ctx: XrayArtifactLoader.LoadContext,
        groups: MutableMap<String, TreeMap<String, ByteArray>>,
        badByRoot: MutableMap<String, MutableList<String>>,
    ) {
        val fallbackRoot = loc.substringBeforeLast('/', "")
        val bytes = readLooseClassBytesBounded(loc, file, fallbackRoot, ctx, badByRoot) ?: return
        val localErrors = mutableListOf<String>()
        val parsed = XrayClassfileValidator.parseClassBytesOrNull(bytes, cf, ctx.hostJdkFeature, loc, localErrors)
        if (localErrors.isNotEmpty()) {
            badByRoot.computeIfAbsent(fallbackRoot) { mutableListOf() }.addAll(localErrors)
        }
        if (parsed == null) return
        val internal = parsed.thisClass().asInternalName()
        val suffix = "/$internal.class"
        val root =
            when {
                loc.endsWith(suffix, ignoreCase = true) -> loc.dropLast(suffix.length).ifEmpty { "/" }
                loc.equals("$internal.class", ignoreCase = true) -> "."
                else -> fallbackRoot.ifEmpty { "." }
            }
        groups.computeIfAbsent(root) { TreeMap() }[internal] = bytes
    }

    private fun readLooseClassBytesBounded(
        loc: String,
        file: Path,
        fallbackRoot: String,
        ctx: XrayArtifactLoader.LoadContext,
        badByRoot: MutableMap<String, MutableList<String>>,
    ): ByteArray? =
        try {
            val size = Files.size(file)
            when {
                size > ctx.budgets.maxLooseClassBytes -> {
                    badByRoot.computeIfAbsent(fallbackRoot) { mutableListOf() }.add("$loc (exceeds ${ctx.budgets.maxLooseClassBytes} bytes)")
                    null
                }
                size > ctx.budgets.maxTotalUnpackedBytes - ctx.totalUnpackedBytes -> {
                    badByRoot
                        .computeIfAbsent(fallbackRoot) { mutableListOf() }
                        .add("$loc (Aggregate unpacked bytecode budget exceeded: ${ctx.budgets.maxTotalUnpackedBytes} bytes)")
                    null
                }
                else -> {
                    val bytes = Files.readAllBytes(file)
                    val actualSize = bytes.size.toLong()
                    if (actualSize > ctx.budgets.maxTotalUnpackedBytes - ctx.totalUnpackedBytes) {
                        badByRoot
                            .computeIfAbsent(fallbackRoot) { mutableListOf() }
                            .add("$loc (Aggregate unpacked bytecode budget exceeded: ${ctx.budgets.maxTotalUnpackedBytes} bytes)")
                        null
                    } else {
                        ctx.totalUnpackedBytes += actualSize
                        bytes
                    }
                }
            }
        } catch (_: IOException) {
            badByRoot.computeIfAbsent(fallbackRoot) { mutableListOf() }.add("$loc (unreadable)")
            null
        }

    private fun emitLooseClassUnit(
        root: String,
        classMap: TreeMap<String, ByteArray>,
        bad: List<String>,
        ctx: XrayArtifactLoader.LoadContext,
    ) {
        val unitGaps = mutableListOf<XrayGuaranteeGap>()
        val id = "app:$root"
        if (bad.isNotEmpty()) {
            unitGaps.add(
                XrayGuaranteeGap(
                    code = XrayGuaranteeGapCode.UNANALYZED_CLASSFILE,
                    severity = XrayGuaranteeGapSeverity.INCOMPLETE,
                    subject = id,
                    why = "${bad.size} loose classfile(s) under '$root' could not be parsed.",
                    whatCannotBeGuaranteed = "Effects inside unparsed classfiles are missing from this report.",
                    sampleWitnesses = bad.take(XrayArtifactLoader.MAX_SAMPLE_WITNESSES),
                ),
            )
        }
        if (classMap.isEmpty()) {
            ctx.globalGaps.addAll(unitGaps)
            return
        }
        val digest = Sha256.hex(classMap.entries.joinToString("\n") { "${it.key}:${Sha256.hex(it.value)}" }.toByteArray(StandardCharsets.UTF_8))
        val index = UniverseIndex(classMap.keys.toSortedSet(), emptySet(), emptySet(), classMap, emptyMap(), emptyList())
        val identity = UniverseIdentity(RuntimeKind.HOTSPOT_AOT, PackagingLayout.CLASSPATH_DIR, root.substringAfterLast('/').ifEmpty { "classes" }, emptyMap(), digest, digest, false)
        ctx.units.add(
            XrayArtifactLoader.LoadedArtifactUnit(id, null, digest, root, emptyList(), setOf(XrayArtifactRole.APP_ARCHIVE), SnapshotUniverse(identity, index), false, emptyList(), unitGaps),
        )
    }

    fun extractCoordinates(
        entries: Map<String, ByteArray>,
        mainAttrs: Map<String, String>,
        moduleNameFromInfo: String?,
    ): Pair<TreeMap<String, String>, String?> {
        val coords = TreeMap<String, String>()
        entries.forEach { (name, bytes) ->
            if (name.startsWith("META-INF/maven/") && name.endsWith("/pom.properties")) {
                ClasspathCoordinateIndex.parsePomProperties(bytes)?.let { (ga, ver) -> coords[ga] = ver }
            }
        }
        if (coords.isEmpty()) {
            entries.forEach { (name, bytes) ->
                if (name.startsWith("META-INF/maven/") && name.endsWith("/pom.xml")) {
                    ClasspathCoordinateIndex.parsePomXmlCoordinate(name, bytes)?.let { (ga, ver) -> coords[ga] = ver }
                }
            }
        }
        val moduleName =
            mainAttrs["Automatic-Module-Name"]?.trim()?.takeIf { it.isNotEmpty() }
                ?: mainAttrs["Bundle-SymbolicName"]?.substringBefore(';')?.trim()?.takeIf { it.isNotEmpty() }
                ?: moduleNameFromInfo
        return coords to moduleName
    }

    fun detectRoles(
        entries: Map<String, ByteArray>,
        mainAttrs: Map<String, String>,
        coords: Map<String, String>,
        isAppOverride: Boolean,
    ): Set<XrayArtifactRole> {
        val roles = TreeSet<XrayArtifactRole>()
        if (isAppOverride || (coords.size > 1 && !mainAttrs["Main-Class"].isNullOrBlank())) roles.add(XrayArtifactRole.APP_ARCHIVE)
        if (!mainAttrs["Premain-Class"].isNullOrBlank() || !mainAttrs["Agent-Class"].isNullOrBlank() || !mainAttrs["Launcher-Agent-Class"].isNullOrBlank()) {
            roles.add(XrayArtifactRole.JVM_AGENT)
        }
        if (entries.containsKey("META-INF/services/javax.annotation.processing.Processor")) roles.add(XrayArtifactRole.ANNOTATION_PROCESSOR)
        if (entries.keys.any { it.startsWith("META-INF/gradle-plugins/") && it.endsWith(".properties") }) roles.add(XrayArtifactRole.GRADLE_PLUGIN)
        if (entries.containsKey("META-INF/maven/plugin.xml")) roles.add(XrayArtifactRole.MAVEN_PLUGIN)
        if (entries.keys.any { it.startsWith("META-INF/services/") && !it.endsWith("/") }) roles.add(XrayArtifactRole.SERVICE_PROVIDER)
        if (XrayArtifactRole.APP_ARCHIVE !in roles) roles.add(XrayArtifactRole.LIBRARY)
        return roles
    }

    fun normalizeVersionValue(raw: String?): String? = XrayIdentityHeuristics.normalizeVersionValue(raw)

    fun extractFallbackVersion(
        mainAttrs: Map<String, String>,
        moduleVersionFromInfo: String?,
    ): String? = XrayIdentityHeuristics.extractFallbackVersion(mainAttrs, moduleVersionFromInfo)

    fun resolveIdentity(
        location: String,
        coords: TreeMap<String, String>,
        moduleName: String?,
        roles: Set<XrayArtifactRole>,
        unitGaps: MutableList<XrayGuaranteeGap>,
        classNames: Set<String> = emptySet(),
        fallbackVersion: String? = null,
    ): Triple<String, String?, List<String>> =
        when {
            coords.size == 1 &&
                !XrayIdentityHeuristics.isSingleCoordinateEmbeddedShadow(jarStem(location), coords.firstKey(), moduleName, classNames) ->
                Triple(coords.firstKey(), coords.values.first(), emptyList())
            coords.isNotEmpty() -> resolveShadedIdentity(location, coords, moduleName, roles, unitGaps, fallbackVersion)
            moduleName != null -> Triple("module:$moduleName", fallbackVersion, emptyList())
            XrayArtifactRole.APP_ARCHIVE in roles -> Triple("app:$location", null, emptyList())
            else -> resolveFallbackIdentity(location, unitGaps)
        }

    private fun resolveShadedIdentity(
        location: String,
        coords: TreeMap<String, String>,
        moduleName: String?,
        roles: Set<XrayArtifactRole>,
        unitGaps: MutableList<XrayGuaranteeGap>,
        fallbackVersion: String?,
    ): Triple<String, String?, List<String>> {
        val embedded = coords.keys.toList()
        val baseId = moduleName?.let { "module:$it" } ?: if (XrayArtifactRole.APP_ARCHIVE in roles) "app:$location" else "jar:${jarStem(location)}"
        val why =
            if (coords.size == 1) {
                val singleGa = coords.firstKey()
                "Archive contains a single embedded Maven coordinate '$singleGa' (from pom.properties/pom.xml) that disagrees with archive packages/identity (likely shaded JAR with unstripped dependency metadata)."
            } else {
                "Archive contains ${coords.size} distinct Maven pom.properties entries (shaded uber-JAR)."
            }
        unitGaps.add(
            XrayGuaranteeGap(
                XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
                XrayGuaranteeGapSeverity.WARNING,
                baseId,
                why,
                "Capabilities are aggregated across shaded dependencies and cannot be attributed separately per coordinate.",
                embedded.take(XrayArtifactLoader.MAX_SAMPLE_WITNESSES),
            ),
        )
        return Triple(baseId, if (moduleName != null) fallbackVersion else null, embedded)
    }

    private fun resolveFallbackIdentity(
        location: String,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ): Triple<String, String?, List<String>> {
        val fallbackId = "jar:${jarStem(location)}"
        unitGaps.add(
            XrayGuaranteeGap(
                XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
                XrayGuaranteeGapSeverity.WARNING,
                fallbackId,
                "Archive lacks Maven pom.properties/pom.xml, JPMS module-info, and Automatic-Module-Name metadata.",
                "Coordinate-level identity fell back to filename stem.",
            ),
        )
        return Triple(fallbackId, null, emptyList())
    }

    fun finalizeUnits(ctx: XrayArtifactLoader.LoadContext): XrayArtifactLoader.LoadResult {
        val candidates = mutableListOf<Triple<String, XrayArtifactLoader.LoadedArtifactUnit, Int>>()
        ctx.units.groupBy { it.id }.toSortedMap().forEach { (_, group) ->
            if (group.size == 1) {
                val unit = group.first()
                candidates.add(Triple(unit.id, unit, 1))
            } else {
                group.sortedBy { it.location }.forEach { unit ->
                    candidates.add(Triple("${unit.id}@${unit.location}", unit, group.size))
                }
            }
        }
        val usedIds = HashSet<String>()
        val resolved = mutableListOf<XrayArtifactLoader.LoadedArtifactUnit>()
        candidates.sortedWith(compareBy({ it.first }, { it.second.location })).forEach { (desiredId, unit, groupSize) ->
            var finalId = desiredId
            var counter = 2
            while (!usedIds.add(finalId)) {
                finalId = "$desiredId#$counter"
                counter++
            }
            val collided = groupSize > 1 || finalId != unit.id
            val extraGaps =
                if (collided) {
                    listOf(
                        XrayGuaranteeGap(
                            XrayGuaranteeGapCode.DUPLICATE_COORDINATE_IN_SCAN,
                            XrayGuaranteeGapSeverity.WARNING,
                            finalId,
                            "Multiple artifacts resolved to coordinate '${unit.id}'; disambiguated to '$finalId'.",
                            "Classpath shadowing order determines which version executes at runtime.",
                        ),
                    )
                } else {
                    emptyList()
                }
            resolved.add(unit.copy(id = finalId, initialGaps = unit.initialGaps.map { it.copy(subject = finalId) } + extraGaps))
        }
        return XrayArtifactLoader.LoadResult(units = resolved.sortedBy { it.id }, globalGaps = ctx.globalGaps)
    }

    private fun jarStem(location: String): String {
        val file = location.substringAfterLast('/')
        val base =
            when {
                file.endsWith(".jar", ignoreCase = true) -> file.dropLast(".jar".length)
                file.endsWith(".war", ignoreCase = true) -> file.dropLast(".war".length)
                else -> file
            }
        return base.replace(XrayArtifactLoader.trailingVersionRegex, "").ifEmpty { base }
    }
}

private object XrayIdentityHeuristics {
    private const val MIN_GROUP_PREFIX_SEGMENTS = 3
    private const val MIN_CONTIGUOUS_TOKENS = 2
    private const val MIN_DISTINCTIVE_TOKEN_LEN = 4
    private const val MIN_STEM_TOKEN_LEN = 3
    private const val MIN_CLASSES_FOR_ROOT_MISMATCH = 2
    private const val MIN_NON_TLD_ROOT_LEN = 2
    private const val MIN_PACKAGE_SEGMENTS_FOR_ROOT = 2
    private const val MAX_VERSION_LENGTH = 128

    private val relocationSegments = setOf("shaded", "shadow", "repackaged", "relocated")
    private val tldSegments =
        setOf("com", "org", "net", "io", "dev", "gov", "edu", "me", "ch", "de", "uk", "fr", "jp", "nl", "pl", "ru", "au", "ca", "co")
    private val genericStopWords =
        setOf(
            "org",
            "com",
            "net",
            "io",
            "dev",
            "app",
            "java",
            "jvm",
            "api",
            "core",
            "impl",
            "lib",
            "common",
            "commons",
            "client",
            "clients",
            "server",
            "runtime",
            "all",
            "uber",
            "bundle",
            "shaded",
            "shadow",
        )
    private val umbrellaOrgTokens =
        setOf(
            "apache",
            "google",
            "eclipse",
            "github",
            "codehaus",
            "glassfish",
            "fasterxml",
            "jboss",
            "sonatype",
            "springframework",
            "jetbrains",
            "mozilla",
            "oracle",
            "sun",
        )
    private val genericStemTokens =
        genericStopWords +
            umbrellaOrgTokens +
            setOf("http", "json", "util", "utils", "sql", "data", "codec", "driver", "auth", "service", "tls", "ssl", "xml", "log")
    private val placeholderVersions = setOf("unspecified", "unknown", "none", "n/a", "null")
    private val tokenSplitRegex = Regex("[-._]+")
    private val whitespaceSplitRegex = Regex("\\s+")
    private val embeddedVersionTokenRegex = Regex("^[0-9]+(?:\\.[0-9]+)+(?:[.\\-_+][A-Za-z0-9._+-]+)?$")

    fun extractFallbackVersion(
        mainAttrs: Map<String, String>,
        moduleVersionFromInfo: String?,
    ): String? =
        normalizeVersionValue(moduleVersionFromInfo)
            ?: normalizeVersionValue(mainAttrs["Implementation-Version"])
            ?: normalizeVersionValue(mainAttrs["Bundle-Version"])

    fun normalizeVersionValue(raw: String?): String? {
        val trimmed = raw?.trim()
        return when {
            trimmed == null || isRejectedVersion(trimmed) -> null
            trimmed.none { it.isWhitespace() } -> trimmed.takeIf { it.length <= MAX_VERSION_LENGTH }
            else ->
                trimmed
                    .split(whitespaceSplitRegex)
                    .firstOrNull { it.length <= MAX_VERSION_LENGTH && embeddedVersionTokenRegex.matches(it) }
        }
    }

    private fun isRejectedVersion(trimmed: String): Boolean =
        trimmed.isEmpty() ||
            trimmed.any { it.isISOControl() } ||
            trimmed.contains("\${") ||
            (trimmed.length >= 2 && trimmed.startsWith('@') && trimmed.endsWith('@')) ||
            trimmed.lowercase(Locale.ROOT) in placeholderVersions

    private data class CoordContext(
        val groupId: String,
        val artifactId: String,
        val groupSegs: List<String>,
        val groupTokens: List<String>,
        val artifactTokens: List<String>,
        val distinctiveTokens: Set<String>,
        val artifactDistinctiveTokens: Set<String>,
        val coordNonTld: Set<String>,
    )

    private data class ClassScanSummary(
        val unshadedMatchCount: Int,
        val hasRelocatedClasses: Boolean,
        val allNonAbbrevUnrelated: Boolean,
        val coordExactCount: Int,
        val stemOwnNonCoordCount: Int,
    )

    fun isSingleCoordinateEmbeddedShadow(
        stem: String,
        singleGa: String,
        moduleName: String?,
        classNames: Set<String>,
    ): Boolean {
        val ctx = parseCoordContext(singleGa) ?: return false
        if (classNames.isEmpty()) return false
        return evaluateShadowMatch(stem, moduleName, classNames, ctx)
    }

    private fun evaluateShadowMatch(
        stem: String,
        moduleName: String?,
        classNames: Set<String>,
        ctx: CoordContext,
    ): Boolean {
        val distinctiveStemTokens =
            splitTokens(stem)
                .filter { it.length >= MIN_DISTINCTIVE_TOKEN_LEN && it !in genericStemTokens }
                .toSet()
        val scan = scanClassesForShadow(classNames, ctx, distinctiveStemTokens)
        val stemMatches = stemMatchesCoord(stem, ctx)
        val moduleMatches = moduleName != null && moduleMatchesCoord(moduleName, ctx)
        val moduleMismatch = moduleName != null && !moduleMatches && !stemMatches
        val rootMismatch = classNames.size >= MIN_CLASSES_FOR_ROOT_MISMATCH && !stemMatches && scan.allNonAbbrevUnrelated
        val unrelocatedHostShadow =
            !stemMatches &&
                !moduleMatches &&
                scan.coordExactCount > 0 &&
                scan.stemOwnNonCoordCount >= MIN_CLASSES_FOR_ROOT_MISMATCH
        return (scan.unshadedMatchCount == 0 && (scan.hasRelocatedClasses || moduleMismatch || rootMismatch)) ||
            unrelocatedHostShadow
    }

    private fun parseCoordContext(singleGa: String): CoordContext? {
        val colon = singleGa.indexOf(':')
        if (colon <= 0 || colon >= singleGa.lastIndex) return null
        val groupId = singleGa.substring(0, colon)
        val artifactId = singleGa.substring(colon + 1)
        val groupSegs = groupId.lowercase(Locale.ROOT).split('.').filter { it.isNotEmpty() }
        val groupTokens = splitTokens(groupId)
        val artifactTokens = splitTokens(artifactId)
        val allTokens = groupTokens + artifactTokens
        return CoordContext(
            groupId = groupId,
            artifactId = artifactId,
            groupSegs = groupSegs,
            groupTokens = groupTokens,
            artifactTokens = artifactTokens,
            distinctiveTokens =
                allTokens
                    .filter { it.length >= MIN_DISTINCTIVE_TOKEN_LEN && it !in genericStopWords && it !in umbrellaOrgTokens }
                    .toSet(),
            artifactDistinctiveTokens =
                artifactTokens
                    .filter { it.length >= MIN_DISTINCTIVE_TOKEN_LEN && it !in genericStopWords }
                    .toSet(),
            coordNonTld = allTokens.filter { it !in tldSegments }.toSet(),
        )
    }

    private fun scanClassesForShadow(
        classNames: Set<String>,
        ctx: CoordContext,
        distinctiveStemTokens: Set<String>,
    ): ClassScanSummary {
        var unshadedMatchCount = 0
        var hasRelocatedClasses = false
        var allNonAbbrevUnrelated = true
        var coordExactCount = 0
        var stemOwnNonCoordCount = 0
        for (cls in classNames) {
            val pkg = cls.substringBeforeLast('/', "")
            val pkgSegs = if (pkg.isEmpty()) emptyList() else pkg.split('/').map { it.lowercase(Locale.ROOT) }
            val relocated = isRelocatedClass(pkgSegs, ctx.groupSegs, ctx.artifactId)
            if (relocated) hasRelocatedClasses = true
            if (!relocated && matchesCoordUnshaded(pkgSegs, ctx)) unshadedMatchCount++
            if (!hasNonAbbreviatedUnrelatedRoot(pkgSegs, ctx.coordNonTld)) allNonAbbrevUnrelated = false
            val matchesExact = !relocated && matchesCoordExact(pkgSegs, ctx)
            if (matchesExact) {
                coordExactCount++
            } else if (matchesDistinctiveStem(pkgSegs, distinctiveStemTokens)) {
                stemOwnNonCoordCount++
            }
        }
        return ClassScanSummary(unshadedMatchCount, hasRelocatedClasses, allNonAbbrevUnrelated, coordExactCount, stemOwnNonCoordCount)
    }

    private fun isRelocatedClass(
        pkgSegs: List<String>,
        groupSegs: List<String>,
        artifactId: String,
    ): Boolean {
        val relocatedSegs = pkgSegs.filter { it in relocationSegments }
        if (relocatedSegs.isEmpty()) return false
        val lowerArtifact = artifactId.lowercase(Locale.ROOT)
        val ownedRelocation = startsWithSegments(pkgSegs, groupSegs) && relocatedSegs.all { it in lowerArtifact }
        return !ownedRelocation
    }

    private fun matchesCoordUnshaded(
        pkgSegs: List<String>,
        ctx: CoordContext,
    ): Boolean =
        startsWithSegments(pkgSegs, ctx.groupSegs) ||
            (ctx.groupSegs.size >= MIN_GROUP_PREFIX_SEGMENTS && startsWithSegments(pkgSegs, ctx.groupSegs.take(2))) ||
            containsSublist(pkgSegs, ctx.groupTokens) ||
            containsSublist(pkgSegs, ctx.artifactTokens) ||
            pkgSegs.any { seg -> ctx.distinctiveTokens.any { tok -> seg == tok || seg.startsWith(tok) } }

    private fun matchesCoordExact(
        pkgSegs: List<String>,
        ctx: CoordContext,
    ): Boolean =
        startsWithSegments(pkgSegs, ctx.groupSegs) ||
            containsSublist(pkgSegs, ctx.artifactTokens) ||
            pkgSegs.any { seg -> seg in ctx.artifactDistinctiveTokens }

    private fun matchesDistinctiveStem(
        pkgSegs: List<String>,
        distinctiveStemTokens: Set<String>,
    ): Boolean =
        distinctiveStemTokens.isNotEmpty() &&
            pkgSegs.take(MIN_GROUP_PREFIX_SEGMENTS).any { seg -> seg in distinctiveStemTokens }

    private fun hasNonAbbreviatedUnrelatedRoot(
        pkgSegs: List<String>,
        coordNonTld: Set<String>,
    ): Boolean {
        if (pkgSegs.size < MIN_PACKAGE_SEGMENTS_FOR_ROOT) return false
        val firstNonTldIdx = if (pkgSegs[0] in tldSegments) 1 else 0
        if (pkgSegs[firstNonTldIdx].length < MIN_NON_TLD_ROOT_LEN) return false
        return pkgSegs.filter { it !in tldSegments }.none { it in coordNonTld }
    }

    private fun stemMatchesCoord(
        stem: String,
        ctx: CoordContext,
    ): Boolean {
        val normStem = stem.lowercase(Locale.ROOT)
        val normArtifact = ctx.artifactId.lowercase(Locale.ROOT)
        val alnumStem = alnum(normStem)
        val alnumArtifact = alnum(normArtifact)
        val directMatch =
            normStem == normArtifact ||
                normStem.startsWith("$normArtifact-") ||
                normArtifact.startsWith("$normStem-") ||
                (alnumStem.isNotEmpty() && alnumStem == alnumArtifact)
        if (directMatch) return true
        val stemTokens = splitTokens(normStem).filter { it.length >= MIN_STEM_TOKEN_LEN && it !in genericStemTokens }.toSet()
        val coordTokens = (ctx.groupTokens + ctx.artifactTokens).filter { it.length >= MIN_STEM_TOKEN_LEN && it !in genericStemTokens }.toSet()
        return stemTokens.any { it in coordTokens }
    }

    private fun moduleMatchesCoord(
        moduleName: String,
        ctx: CoordContext,
    ): Boolean {
        val lowerMod = moduleName.lowercase(Locale.ROOT)
        val modSegs = lowerMod.split('.').filter { it.isNotEmpty() }
        val modTokens = splitTokens(lowerMod)
        val alnumMod = alnum(lowerMod)
        val alnumArtifact = alnum(ctx.artifactId)
        val joinedArtifact = splitTokens(ctx.artifactId).joinToString("")
        val alnumMatches =
            alnumArtifact.length >= MIN_DISTINCTIVE_TOKEN_LEN &&
                alnumArtifact !in genericStopWords &&
                (alnumMod == alnumArtifact || alnumMod.contains(alnumArtifact))
        val joinedMatches =
            joinedArtifact.isNotEmpty() &&
                joinedArtifact !in genericStopWords &&
                modTokens.joinToString("") == joinedArtifact &&
                ctx.groupId.isNotEmpty()
        return startsWithSegments(modSegs, ctx.groupSegs) ||
            modTokens.any { it in ctx.distinctiveTokens } ||
            alnumMatches ||
            joinedMatches
    }

    private fun startsWithSegments(
        pkgSegs: List<String>,
        prefix: List<String>,
    ): Boolean =
        prefix.isNotEmpty() &&
            pkgSegs.size >= prefix.size &&
            prefix.indices.all { i ->
                val p = prefix[i]
                val s = pkgSegs[i]
                s == p || s == p.replace('-', '_') || s == p.replace("-", "")
            }

    private fun containsSublist(
        haystack: List<String>,
        needle: List<String>,
    ): Boolean {
        if (needle.size < MIN_CONTIGUOUS_TOKENS || haystack.size < needle.size) return false
        return (0..haystack.size - needle.size).any { start ->
            needle.indices.all { offset -> haystack[start + offset] == needle[offset] }
        }
    }

    private fun splitTokens(raw: String): List<String> = raw.lowercase(Locale.ROOT).split(tokenSplitRegex).filter { it.isNotEmpty() }

    private fun alnum(raw: String): String = raw.lowercase(Locale.ROOT).filter { it.isLetterOrDigit() }
}
