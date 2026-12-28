package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.SnapshotUniverse
import io.mazewall.sbob.core.UniverseIdentity
import io.mazewall.sbob.core.UniverseIndex
import io.mazewall.sbob.core.XrayArtifactRole
import io.mazewall.sbob.core.XrayGuaranteeGap
import io.mazewall.sbob.core.XrayGuaranteeGapCode
import io.mazewall.sbob.core.XrayGuaranteeGapSeverity
import io.mazewall.sbob.schema.PackagingLayout
import io.mazewall.sbob.schema.RuntimeKind
import io.mazewall.sbob.schema.Sha256
import java.io.IOException
import java.lang.classfile.ClassFile
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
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

    fun resolveIdentity(
        location: String,
        coords: TreeMap<String, String>,
        moduleName: String?,
        roles: Set<XrayArtifactRole>,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ): Triple<String, String?, List<String>> =
        when {
            coords.size == 1 -> Triple(coords.firstKey(), coords.values.first(), emptyList())
            coords.size > 1 -> resolveShadedIdentity(location, coords, moduleName, roles, unitGaps)
            moduleName != null -> Triple("module:$moduleName", null, emptyList())
            XrayArtifactRole.APP_ARCHIVE in roles -> Triple("app:$location", null, emptyList())
            else -> resolveFallbackIdentity(location, unitGaps)
        }

    private fun resolveShadedIdentity(
        location: String,
        coords: TreeMap<String, String>,
        moduleName: String?,
        roles: Set<XrayArtifactRole>,
        unitGaps: MutableList<XrayGuaranteeGap>,
    ): Triple<String, String?, List<String>> {
        val embedded = coords.keys.toList()
        val baseId = moduleName?.let { "module:$it" } ?: if (XrayArtifactRole.APP_ARCHIVE in roles) "app:$location" else "jar:${jarStem(location)}"
        unitGaps.add(
            XrayGuaranteeGap(
                XrayGuaranteeGapCode.SHADED_OR_UNIDENTIFIED_ARTIFACT,
                XrayGuaranteeGapSeverity.WARNING,
                baseId,
                "Archive contains ${coords.size} distinct Maven pom.properties entries (shaded uber-JAR).",
                "Capabilities are aggregated across shaded dependencies and cannot be attributed separately per coordinate.",
                embedded.take(XrayArtifactLoader.MAX_SAMPLE_WITNESSES),
            ),
        )
        return Triple(baseId, null, embedded)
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
