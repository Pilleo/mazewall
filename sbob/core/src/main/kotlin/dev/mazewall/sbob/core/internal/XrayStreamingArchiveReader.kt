package dev.mazewall.sbob.core.internal

import dev.mazewall.sbob.schema.SbobFailureException
import java.io.IOException
import java.io.InputStream
import java.nio.file.Path
import java.util.TreeMap

// @ref: docs/architecture/proposal-sbob-dependency-xray.md

/**
 * Orchestrates strict disk streaming via [DiskZipHygieneStreamer] and bounded streaming fallback
 * via [XrayZipFallbackReader] for top-level X-Ray archives.
 */
internal object XrayStreamingArchiveReader {
    internal const val SPRING_LOADER_PREFIX = "org.springframework.boot.loader."
    internal const val SPRING_BOOT_CLASSES_HEADER = "Spring-Boot-Classes"
    internal const val SPRING_BOOT_LIB_HEADER = "Spring-Boot-Lib"

    internal sealed interface StrictStreamOutcome {
        data class Success(
            val sha256: String,
        ) : StrictStreamOutcome

        data class IoFailure(
            val message: String,
        ) : StrictStreamOutcome

        data class BudgetExceeded(
            val message: String,
            val isMetadataLimit: Boolean,
        ) : StrictStreamOutcome

        data class HygieneFailure(
            val message: String,
        ) : StrictStreamOutcome
    }

    internal class StreamedArchiveState(
        initialCustomLibPrefix: String? = null,
        initialCustomClassesPrefix: String? = null,
        val skipLoaderClasses: Boolean = false,
        initialMainClass: String? = null,
    ) {
        val partition = XrayStreamingPartition.EntryPartition()
        val nestedJars = TreeMap<String, ByteArray>()
        val deferredMrEntries = mutableListOf<Pair<String, ByteArray>>()
        val seenFallbackClassPaths = mutableListOf<String>()
        var manifestAttrs: Map<String, String> = emptyMap()
        var customLibPrefix: String? = initialCustomLibPrefix
        var customClassesPrefix: String? = initialCustomClassesPrefix
        var effectiveOuterPrefixes: List<String> = listOfNotNull(initialCustomClassesPrefix) + XrayArtifactLoader.outerClassPrefixes
        var hasNestedJars: Boolean = false
        var outerClassPrefix: String? = null
        var isMultiRelease: Boolean = false
        var mainClass: String? = initialMainClass
        var outerUnpackedBytes: Long = 0L
        var nestedBytesTotal: Long = 0L
        var skippedLoaderCount: Int = 0
        var archiveSha256: String = ""
    }

    private data class FallbackPassHints(
        val customLibPrefix: String? = null,
        val customClassesPrefix: String? = null,
        val mainClass: String? = null,
        val skipLoaderClasses: Boolean = false,
    )

    internal fun runStrictDiskStream(
        path: Path,
        location: String,
        remainingBudget: Long,
        ctx: XrayArtifactLoader.LoadContext,
        state: StreamedArchiveState,
    ): StrictStreamOutcome =
        try {
            var sha256 = ""
            val scan =
                DiskZipHygieneStreamer.streamVerifiedEntries(
                    path = path,
                    sourceLabel = location,
                    maxArchiveBytes = ctx.budgets.maxEntryBytes,
                    maxEntryBytes = ctx.budgets.maxEntryBytes,
                    maxTotalUncompressedBytes = remainingBudget,
                    onManifestPreRead = { cdScan, manifestBytes -> configureStateFromManifest(cdScan.entryNames, manifestBytes, state) },
                    onArchiveSha256 = { digest -> sha256 = digest },
                    onEntry = { verified ->
                        if (!verified.entry.name.endsWith('/')) {
                            ingestStrictEntry(verified, remainingBudget, ctx, state)
                        }
                    },
                )
            if (scan.cdOffset < 0L) {
                StrictStreamOutcome.HygieneFailure("Invalid ZIP Central Directory offset")
            } else {
                state.archiveSha256 = sha256
                StrictStreamOutcome.Success(sha256)
            }
        } catch (ex: SbobFailureException) {
            val budgetCause = ex.cause as? ZipHygieneScanner.ArchiveBudgetExceededException
            if (budgetCause != null) {
                StrictStreamOutcome.BudgetExceeded(budgetCause.message.orEmpty(), budgetCause.isMetadataLimit)
            } else {
                StrictStreamOutcome.HygieneFailure(ex.message.orEmpty())
            }
        } catch (ex: IOException) {
            StrictStreamOutcome.IoFailure(ex.message.orEmpty())
        }

    internal fun readFallbackArchive(
        path: Path,
        location: String,
        strictErr: String,
        remainingBudget: Long,
        ctx: XrayArtifactLoader.LoadContext,
    ): StreamedArchiveState? {
        val pass1 = runFallbackStreamPass(path, location, remainingBudget, ctx, FallbackPassHints())
        if (pass1 == null) {
            ctx.globalGaps.add(
                XrayArtifactLoader.unanalyzedArtifactGap(location, "Archive failed strict ZIP hygiene ($strictErr) and bounded fallback parsing failed"),
            )
            return null
        }
        val finalState =
            if (pass1.partition.manifestOversized) {
                addManifestOversizedGap(location, ctx)
                null
            } else {
                resolveFallbackSecondPass(path, location, strictErr, remainingBudget, ctx, pass1)
            }
        return finalState
    }

    private fun resolveFallbackSecondPass(
        path: Path,
        location: String,
        strictErr: String,
        remainingBudget: Long,
        ctx: XrayArtifactLoader.LoadContext,
        pass1: StreamedArchiveState,
    ): StreamedArchiveState? {
        val attrs = XrayClassfileValidator.parseManifestAttrs(pass1.partition.resources[XrayStreamingPartition.MANIFEST_PATH]?.firstOrNull())
        val discoveredLibPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(attrs[SPRING_BOOT_LIB_HEADER])
        val discoveredClassesPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(attrs[SPRING_BOOT_CLASSES_HEADER])
        val discoveredMainClass = attrs["Main-Class"]?.trim()
        val effectiveOuterPrefixes = listOfNotNull(discoveredClassesPrefix) + XrayArtifactLoader.outerClassPrefixes
        val hasNestedHint = pass1.nestedJars.isNotEmpty() || discoveredLibPrefix != null
        val hasOuterClassHint = effectiveOuterPrefixes.any { prefix -> pass1.seenFallbackClassPaths.any { it.startsWith(prefix) } }
        val shouldSkipLoader =
            hasNestedHint &&
                hasOuterClassHint &&
                discoveredMainClass?.startsWith(SPRING_LOADER_PREFIX) == true
        val needsSecondPass =
            (discoveredLibPrefix != null && pass1.customLibPrefix != discoveredLibPrefix) ||
                (discoveredClassesPrefix != null && discoveredClassesPrefix !in XrayArtifactLoader.outerClassPrefixes) ||
                (shouldSkipLoader && pass1.seenFallbackClassPaths.any { UniverseScanner.isNestedLoaderClassPath(it, discoveredMainClass) })
        val finalState =
            if (needsSecondPass) {
                runFallbackStreamPass(path, location, remainingBudget, ctx, FallbackPassHints(discoveredLibPrefix, discoveredClassesPrefix, discoveredMainClass, shouldSkipLoader))
            } else {
                pass1
            }
        return when {
            finalState == null -> {
                ctx.globalGaps.add(
                    XrayArtifactLoader.unanalyzedArtifactGap(
                        location,
                        "Archive failed strict ZIP hygiene ($strictErr) and manifest-guided fallback parsing failed",
                    ),
                )
                null
            }
            finalState.partition.manifestOversized -> {
                addManifestOversizedGap(location, ctx)
                null
            }
            else -> {
                reconcileFallbackState(attrs, discoveredLibPrefix, discoveredClassesPrefix, discoveredMainClass, ctx, finalState)
                finalState
            }
        }
    }

    private fun addManifestOversizedGap(
        location: String,
        ctx: XrayArtifactLoader.LoadContext,
    ) {
        ctx.globalGaps.add(
            XrayArtifactLoader.unanalyzedArtifactGap(
                location,
                "META-INF/MANIFEST.MF exceeds metadata limit (${XrayStreamingPartition.MAX_METADATA_RESOURCE_BYTES} bytes)",
            ),
        )
    }

    private fun configureStateFromManifest(
        entryNames: List<String>,
        manifestBytes: ByteArray?,
        state: StreamedArchiveState,
    ) {
        val attrs = XrayClassfileValidator.parseManifestAttrs(manifestBytes)
        state.manifestAttrs = attrs
        state.customLibPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(attrs[SPRING_BOOT_LIB_HEADER])
        state.customClassesPrefix = XrayManifestClassPathSupport.normalizeManifestDirPrefix(attrs[SPRING_BOOT_CLASSES_HEADER])
        state.effectiveOuterPrefixes = listOfNotNull(state.customClassesPrefix) + XrayArtifactLoader.outerClassPrefixes
        state.isMultiRelease = attrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        state.hasNestedJars = entryNames.any { XrayArtifactLoader.isDirectNestedJar(it, state.customLibPrefix) }
        state.outerClassPrefix =
            if (state.hasNestedJars) {
                state.effectiveOuterPrefixes.firstOrNull { prefix ->
                    entryNames.any { it.startsWith(prefix) && it.endsWith(".class", ignoreCase = true) }
                }
            } else {
                null
            }
        state.mainClass = if (state.hasNestedJars && state.outerClassPrefix == null) null else attrs["Main-Class"]?.trim()
    }

    private fun ingestStrictEntry(
        verified: DiskZipHygieneStreamer.VerifiedZipEntry,
        remainingBudget: Long,
        ctx: XrayArtifactLoader.LoadContext,
        state: StreamedArchiveState,
    ) {
        val rawName = verified.entry.name
        if (state.hasNestedJars && XrayArtifactLoader.isDirectNestedJar(rawName, state.customLibPrefix)) {
            if (verified.entry.uncompressedSize > remainingBudget - state.nestedBytesTotal) {
                ZipHygieneScanner.failBudget("Aggregate uncompressed ZIP size exceeds limit at nested archive '$rawName'")
            }
            val nestedBytes = verified.readAllBytes(remainingBudget - state.nestedBytesTotal)
            state.nestedBytesTotal += nestedBytes.size.toLong()
            state.nestedJars[rawName] = nestedBytes
            return
        }
        state.outerUnpackedBytes += verified.entry.uncompressedSize
        if (shouldSkipSpringLoader(rawName, state)) {
            state.skippedLoaderCount++
            verified.drainAndVerify { _, _ -> }
            return
        }
        val isRootMod = XrayArtifactLoader.isRootModuleInfo(rawName, state.effectiveOuterPrefixes)
        val isClass = rawName.endsWith(".class", ignoreCase = true)
        when {
            isRootMod -> {
                val bytes = verified.readAllBytes(ctx.budgets.maxEntryBytes)
                if (state.partition.rootModuleInfo == null) {
                    state.partition.rootModuleInfo = XrayClassfileValidator.parseModuleInfo(bytes)
                }
            }
            state.isMultiRelease && rawName.startsWith("META-INF/versions/") && isClass ->
                XrayArtifactLoader.handleVersionedClass(
                    rawName,
                    verified.readAllBytes(ctx.budgets.maxEntryBytes),
                    state.effectiveOuterPrefixes,
                    ctx,
                    state.partition,
                )
            isClass && !rawName.startsWith("META-INF/") ->
                XrayStreamingPartition.recordRootClass(
                    rawName,
                    verified.readAllBytes(ctx.budgets.maxEntryBytes),
                    verified.slice,
                    state.effectiveOuterPrefixes,
                    ctx,
                    state.partition,
                )
            else ->
                verified.openStream().use { stream ->
                    XrayStreamingPartition.ingestNonClassStream(rawName, stream, verified.entry.uncompressedSize, state.partition)
                }
        }
    }

    private fun runFallbackStreamPass(
        path: Path,
        location: String,
        remainingBudget: Long,
        ctx: XrayArtifactLoader.LoadContext,
        hints: FallbackPassHints,
    ): StreamedArchiveState? {
        val state =
            StreamedArchiveState(
                initialCustomLibPrefix = hints.customLibPrefix,
                initialCustomClassesPrefix = hints.customClassesPrefix,
                skipLoaderClasses = hints.skipLoaderClasses,
                initialMainClass = hints.mainClass,
            )
        var sha256 = ""
        val ok =
            XrayZipFallbackReader.streamBoundedZipFallback(
                path = path,
                location = location,
                budgets = ctx.budgets,
                maxRemainingAggregateBytes = remainingBudget,
                onArchiveSha256 = { digest -> sha256 = digest },
            ) { rawName, stream, maxBytes ->
                ingestFallbackEntry(rawName, stream, maxBytes, ctx, state)
            }
        state.archiveSha256 = sha256
        return if (ok) state else null
    }

    private fun ingestFallbackEntry(
        rawName: String,
        stream: InputStream,
        maxBytes: Long,
        ctx: XrayArtifactLoader.LoadContext,
        state: StreamedArchiveState,
    ): Long {
        if (XrayArtifactLoader.isDirectNestedJar(rawName, state.customLibPrefix)) {
            val nestedBytes = XrayStreamingPartition.readStreamBounded(stream, maxBytes)
            state.nestedJars[rawName] = nestedBytes
            return nestedBytes.size.toLong()
        }
        if (state.skipLoaderClasses && UniverseScanner.isNestedLoaderClassPath(rawName, state.mainClass.orEmpty())) {
            state.skippedLoaderCount++
            val skipped = drainLoaderStream(stream)
            state.outerUnpackedBytes += skipped
            return skipped
        }
        val isRootMod = XrayArtifactLoader.isRootModuleInfo(rawName, state.effectiveOuterPrefixes)
        val isClass = rawName.endsWith(".class", ignoreCase = true)
        return when {
            isRootMod -> {
                val bytes = XrayStreamingPartition.readStreamBounded(stream, maxBytes)
                if (state.partition.rootModuleInfo == null) state.partition.rootModuleInfo = XrayClassfileValidator.parseModuleInfo(bytes)
                state.outerUnpackedBytes += bytes.size.toLong()
                bytes.size.toLong()
            }
            rawName.startsWith("META-INF/versions/") && isClass -> {
                val bytes = XrayStreamingPartition.readStreamBounded(stream, maxBytes)
                state.deferredMrEntries.add(rawName to bytes)
                state.outerUnpackedBytes += bytes.size.toLong()
                bytes.size.toLong()
            }
            isClass && !rawName.startsWith("META-INF/") -> {
                val bytes = XrayStreamingPartition.readStreamBounded(stream, maxBytes)
                state.seenFallbackClassPaths.add(rawName)
                XrayStreamingPartition.recordRootClass(rawName, bytes, slice = null, state.effectiveOuterPrefixes, ctx, state.partition)
                state.outerUnpackedBytes += bytes.size.toLong()
                bytes.size.toLong()
            }
            else -> {
                val count = XrayStreamingPartition.ingestNonClassStream(rawName, stream, knownSize = -1L, state.partition)
                state.outerUnpackedBytes += count
                count
            }
        }
    }

    private fun drainLoaderStream(stream: InputStream): Long {
        val buf = ByteArray(DiskZipHygieneStreamer.STREAM_BUFFER_BYTES)
        var total = 0L
        while (true) {
            val read = stream.read(buf)
            if (read < 0) return total
            total += read
        }
    }

    private fun reconcileFallbackState(
        attrs: Map<String, String>,
        customLibPrefix: String?,
        customClassesPrefix: String?,
        discoveredMainClass: String?,
        ctx: XrayArtifactLoader.LoadContext,
        state: StreamedArchiveState,
    ) {
        state.manifestAttrs = attrs
        state.customLibPrefix = customLibPrefix
        state.customClassesPrefix = customClassesPrefix
        state.effectiveOuterPrefixes = listOfNotNull(customClassesPrefix) + XrayArtifactLoader.outerClassPrefixes
        state.isMultiRelease = attrs["Multi-Release"]?.equals("true", ignoreCase = true) == true
        state.hasNestedJars = state.nestedJars.isNotEmpty()
        if (state.isMultiRelease) {
            state.deferredMrEntries.forEach { (name, bytes) ->
                XrayArtifactLoader.handleVersionedClass(name, bytes, state.effectiveOuterPrefixes, ctx, state.partition)
            }
        }
        state.deferredMrEntries.clear()
        state.outerClassPrefix =
            if (state.hasNestedJars) {
                state.effectiveOuterPrefixes.firstOrNull { prefix -> state.seenFallbackClassPaths.any { it.startsWith(prefix) } }
            } else {
                null
            }
        state.mainClass =
            if (state.hasNestedJars && state.outerClassPrefix == null && state.skippedLoaderCount == 0) {
                null
            } else {
                discoveredMainClass
            }
    }

    private fun shouldSkipSpringLoader(
        rawName: String,
        state: StreamedArchiveState,
    ): Boolean =
        state.hasNestedJars &&
            state.outerClassPrefix != null &&
            state.mainClass?.startsWith(SPRING_LOADER_PREFIX) == true &&
            UniverseScanner.isNestedLoaderClassPath(rawName, state.mainClass.orEmpty())
}
