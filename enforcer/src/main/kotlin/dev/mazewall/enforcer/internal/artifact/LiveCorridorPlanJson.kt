@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.internal.artifact

import dev.mazewall.enforcer.api.execution.LiveCorridorAccess
import dev.mazewall.enforcer.api.execution.LiveCorridorEntry
import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.LiveCorridorPlan
import dev.mazewall.enforcer.api.execution.LiveCorridorProvenance
import dev.mazewall.enforcer.api.execution.LiveCorridorRoute
import dev.mazewall.enforcer.api.execution.PinnedPlanArtifact

/** Zero-dependency strict canonical JSON codec for [LiveCorridorPlan] v1. */
internal object LiveCorridorPlanJson {
    private val PINNED_REQUIRED_FIELDS = setOf("label", "sha256")
    private val PINNED_OPTIONAL_FIELDS = setOf("canonicalPath")
    private val CORRIDOR_REQUIRED_FIELDS = setOf("route", "frames")
    private val CORRIDOR_OPTIONAL_FIELDS = setOf("access", "pathPrefixes")

    fun encode(plan: LiveCorridorPlan): String =
        buildArtifactJsonObject {
            put("formatVersion", LiveCorridorPlan.FORMAT_VERSION)
            put(
                "provenance",
                buildArtifactJsonObject {
                    put("source", plan.provenance.source)
                    put("policyEligibilityNote", plan.provenance.policyEligibilityNote)
                },
            )
            put("entry", encodeFrame(plan.entry))
            put(
                "pinnedArtifacts",
                ArtifactJson.Arr(
                    plan.pinnedArtifacts
                        .sortedWith(compareBy<PinnedPlanArtifact> { it.sha256 }.thenBy { it.label })
                        .map(::encodePinnedArtifact),
                ),
            )
            put(
                "corridors",
                ArtifactJson.Arr(plan.corridors.map(::encodeCorridor)),
            )
        }.toJson()

    fun decode(document: String): LiveCorridorPlan {
        val root =
            StrictArtifactJson
                .parse(document)
                .fields("formatVersion", "provenance", "entry", "pinnedArtifacts", "corridors")
        require(root.getValue("formatVersion").intValue() == LiveCorridorPlan.FORMAT_VERSION) {
            "Unsupported LiveCorridorPlan formatVersion"
        }
        val provenanceObj = root.getValue("provenance").objectValue().fields("source", "policyEligibilityNote")
        val provenance =
            LiveCorridorProvenance(
                source = provenanceObj.getValue("source").stringValue(),
                policyEligibilityNote = provenanceObj.getValue("policyEligibilityNote").stringValue(),
            )
        val entry = decodeFrame(root.getValue("entry").objectValue())
        val pinnedArtifacts =
            root.getValue("pinnedArtifacts").arrayValue().map { item ->
                decodePinnedArtifact(item.objectValue())
            }
        val corridors =
            root.getValue("corridors").arrayValue().map { item ->
                decodeCorridor(item.objectValue())
            }
        return LiveCorridorPlan(
            provenance = provenance,
            entry = entry,
            pinnedArtifacts = pinnedArtifacts,
            corridors = corridors,
        )
    }

    private fun encodeFrame(frame: LiveCorridorFrame): ArtifactJson.Obj =
        buildArtifactJsonObject {
            put("owner", frame.owner)
            put("name", frame.name)
            put("descriptor", frame.descriptor)
        }

    private fun decodeFrame(obj: ArtifactJson.Obj): LiveCorridorFrame {
        val checked = obj.fields("owner", "name", "descriptor")
        return LiveCorridorFrame(
            owner = checked.getValue("owner").stringValue(),
            name = checked.getValue("name").stringValue(),
            descriptor = checked.getValue("descriptor").stringValue(),
        )
    }

    private fun encodePinnedArtifact(artifact: PinnedPlanArtifact): ArtifactJson.Obj =
        buildArtifactJsonObject {
            put("label", artifact.label)
            put("sha256", artifact.sha256)
            val path = artifact.canonicalPath
            if (path != null) {
                put("canonicalPath", path)
            }
        }

    private fun decodePinnedArtifact(obj: ArtifactJson.Obj): PinnedPlanArtifact {
        val checked = obj.fields(PINNED_REQUIRED_FIELDS, PINNED_OPTIONAL_FIELDS)
        val canonicalPath = checked["canonicalPath"]?.stringValue()
        return PinnedPlanArtifact(
            label = checked.getValue("label").stringValue(),
            sha256 = checked.getValue("sha256").stringValue(),
            canonicalPath = canonicalPath,
        )
    }

    private fun encodeCorridor(corridor: LiveCorridorEntry): ArtifactJson.Obj =
        buildArtifactJsonObject {
            put("route", corridor.route.name)
            if (corridor.access != LiveCorridorAccess.READ) {
                put("access", corridor.access.name)
            }
            if (corridor.pathPrefixes.isNotEmpty()) {
                put("pathPrefixes", ArtifactJson.Arr(corridor.pathPrefixes.sorted().map(ArtifactJson::Str)))
            }
            put("frames", ArtifactJson.Arr(corridor.frames.map(::encodeFrame)))
        }

    private fun decodeCorridor(obj: ArtifactJson.Obj): LiveCorridorEntry {
        val checked = obj.fields(CORRIDOR_REQUIRED_FIELDS, CORRIDOR_OPTIONAL_FIELDS)
        val route = LiveCorridorRoute.valueOf(checked.getValue("route").stringValue())
        val access = checked["access"]?.stringValue()?.let(LiveCorridorAccess::valueOf) ?: LiveCorridorAccess.READ
        val pathPrefixes = checked["pathPrefixes"]?.arrayValue()?.map { it.stringValue() }.orEmpty()
        val frames = checked.getValue("frames").arrayValue().map { item -> decodeFrame(item.objectValue()) }
        return LiveCorridorEntry(route = route, frames = frames, access = access, pathPrefixes = pathPrefixes)
    }
}
