@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.internal.artifact

import dev.mazewall.enforcer.api.execution.LiveCorridorFrame
import dev.mazewall.enforcer.api.execution.PinnedArtifactsManifest
import dev.mazewall.enforcer.api.execution.PinnedManifestEntry
import java.nio.file.Path

/** Zero-dependency strict canonical JSON codec for [PinnedArtifactsManifest] (`mazewall-artifacts/v1`). */
internal object PinnedArtifactsManifestJson {
    private val REQUIRED_FIELDS = setOf("schema", "entry", "class_path")
    private val OPTIONAL_FIELDS = setOf("read_root", "write_root", "module_path", "live_dir", "native_agents")

    fun encode(manifest: PinnedArtifactsManifest): String =
        buildArtifactJsonObject {
            put("schema", manifest.schema)
            put("entry", "${manifest.entry.owner}#${manifest.entry.name}${manifest.entry.descriptor}")
            if (manifest.readRoot != null) {
                put("read_root", manifest.readRoot.toString())
            }
            if (manifest.writeRoot != null) {
                put("write_root", manifest.writeRoot.toString())
            }
            if (manifest.modulePath.isNotEmpty()) {
                put("module_path", ArtifactJson.Arr(manifest.modulePath.map(::encodeEntry)))
            }
            put("class_path", ArtifactJson.Arr(manifest.classPath.map(::encodeEntry)))
            if (manifest.nativeAgents.isNotEmpty()) {
                put("native_agents", ArtifactJson.Arr(manifest.nativeAgents.map(::encodeEntry)))
            }
            if (manifest.liveDir != null) {
                put("live_dir", manifest.liveDir.toString())
            }
        }.toJson()

    fun decode(document: String): PinnedArtifactsManifest {
        val root = StrictArtifactJson.parse(document).fields(REQUIRED_FIELDS, OPTIONAL_FIELDS)
        val schema = root.getValue("schema").stringValue()
        val entry = LiveCorridorFrame.parse(root.getValue("entry").stringValue())
        val readRoot = root["read_root"]?.stringValue()?.let(Path::of)
        val writeRoot = root["write_root"]?.stringValue()?.let(Path::of)
        val modulePath = root["module_path"]?.arrayValue()?.map { decodeEntry(it.objectValue()) }.orEmpty()
        val classPath = root.getValue("class_path").arrayValue().map { decodeEntry(it.objectValue()) }
        val nativeAgents = root["native_agents"]?.arrayValue()?.map { decodeEntry(it.objectValue()) }.orEmpty()
        val liveDir =
            root["live_dir"]?.stringValue()?.let { raw ->
                require(PinnedArtifactsManifest.isValidLiveDirPath(raw)) {
                    "Manifest live_dir does not satisfy live_manifest_probe path rules: $raw"
                }
                Path.of(raw)
            }
        return PinnedArtifactsManifest(
            schema = schema,
            entry = entry,
            readRoot = readRoot,
            modulePath = modulePath,
            classPath = classPath,
            liveDir = liveDir,
            writeRoot = writeRoot,
            nativeAgents = nativeAgents,
        )
    }

    private fun encodeEntry(entry: PinnedManifestEntry): ArtifactJson.Obj =
        buildArtifactJsonObject {
            put("role", entry.role)
            put("path", entry.path.toString())
            put("sha256", entry.sha256)
        }

    private fun decodeEntry(obj: ArtifactJson.Obj): PinnedManifestEntry {
        val checked = obj.fields("role", "path", "sha256")
        return PinnedManifestEntry(
            role = checked.getValue("role").stringValue(),
            path = Path.of(checked.getValue("path").stringValue()),
            sha256 = checked.getValue("sha256").stringValue(),
        )
    }
}
