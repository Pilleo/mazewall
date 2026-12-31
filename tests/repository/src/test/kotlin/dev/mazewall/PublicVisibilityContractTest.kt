package dev.mazewall

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.classfile.Attributes
import java.lang.classfile.ClassFile
import java.lang.classfile.ClassModel
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.extension
import kotlin.io.path.isRegularFile

/**
 * JDK 25 `ClassFile`-based visibility contract test across all discovered production modules.
 *
 * Dynamically derives each module's allowed public packages from its compiled `module-info.class`
 * unqualified `exports` plus its `api/ *.api` binary compatibility snapshots so it stays decoupled
 * from concurrent `module-info.java` edits.
 */
internal class PublicVisibilityContractTest {
    private companion object {
        const val MAZEWALL_INTERNAL_DESC = "Ldev/mazewall/platform/lifecycle/MazewallInternal;"

        /**
         * Ratchet cap on pre-existing ACC_PUBLIC classes (mostly Kotlin `internal` classes and
         * non-exported helpers) residing inside unqualified-exported packages pending JPMS/API
         * cleanup. Lower this toward 0 as modules seal exports; never raise it.
         */
        const val MAX_LEGACY_UNEXPORTED_PUBLIC_CLASSES = 291

        val TOP_LEVEL_INCLUDE_PATTERN = Regex("""^include\("(:[^"]+)"\)""")
        val API_CLASS_PATTERN =
            Regex("""^public\s+(?:final\s+|abstract\s+|interface\s+|annotation\s+|class\s+|enum\s+)+([a-zA-Z0-9_$/]+)\s*(?::|\{|$)""")
        val ANONYMOUS_INNER_PATTERN = Regex("""\$\d+$""")
        val EXCLUDED_PREFIXES = listOf("tests/", "test-support/", "demos/", "integrations/")
        val EXCLUDED_EXACT = setOf("detekt-rules")
    }

    @Test
    fun `every public class in unqualified-exported packages is in api snapshot or annotated MazewallInternal`() {
        val repoRoot = Path.of("").toAbsolutePath().normalize()
        val modules = discoverProductionModules(repoRoot.resolve("settings.gradle.kts"))
        val classFile = ClassFile.of()
        val violations = mutableListOf<String>()
        var modulesWithExports = 0
        var inspectedClasses = 0

        for (module in modules) {
            val moduleDir = repoRoot.resolve(module)
            val unqualifiedExports = readUnqualifiedExports(classFile, moduleDir)
            if (unqualifiedExports.isEmpty()) continue
            val apiClasses = readApiSnapshotClasses(moduleDir)
            if (apiClasses.isEmpty()) continue
            modulesWithExports++
            inspectedClasses += scanModuleClasses(classFile, module, moduleDir, unqualifiedExports, apiClasses, violations)
        }

        assertTrue(modulesWithExports > 0, "Expected at least one production module with module-info unqualified exports and api/*.api")
        assertTrue(inspectedClasses > 0, "Expected PublicVisibilityContractTest to inspect public exported classes")
        assertTrue(
            violations.size <= MAX_LEGACY_UNEXPORTED_PUBLIC_CLASSES,
            "Public classes in unqualified-exported packages exceeded ratchet cap " +
                "(${violations.size} > $MAX_LEGACY_UNEXPORTED_PUBLIC_CLASSES). " +
                "New public classes must be declared in api/*.api or annotated @MazewallInternal:\n  " +
                violations.sorted().joinToString("\n  "),
        )
    }

    private fun scanModuleClasses(
        classFile: ClassFile,
        module: String,
        moduleDir: Path,
        unqualifiedExports: Set<String>,
        apiClasses: Set<String>,
        violations: MutableList<String>,
    ): Int {
        var inspected = 0
        for (lang in listOf("kotlin", "java")) {
            val classesDir = moduleDir.resolve("build/classes/$lang/main")
            if (!Files.isDirectory(classesDir)) continue
            Files.walk(classesDir).use { stream ->
                stream
                    .filter { it.isRegularFile() && it.extension == "class" }
                    .forEach { file ->
                        val model = classFile.parse(file)
                        if (shouldInspect(model, unqualifiedExports)) {
                            inspected++
                            if (!isAllowedPublicClass(model, apiClasses)) {
                                violations += "$module: ${model.thisClass().asInternalName().replace('/', '.')}"
                            }
                        }
                    }
            }
        }
        return inspected
    }

    private fun shouldInspect(
        model: ClassModel,
        unqualifiedExports: Set<String>,
    ): Boolean {
        val internalName = model.thisClass().asInternalName()
        if (internalName == "module-info" || internalName.endsWith("/package-info")) return false
        val flags = model.flags().flagsMask()
        if ((flags and ClassFile.ACC_PUBLIC) == 0 || (flags and ClassFile.ACC_SYNTHETIC) != 0) return false
        if (isCompilerArtifact(internalName)) return false
        val pkg = internalName.substringBeforeLast('/', "")
        return pkg in unqualifiedExports
    }

    private fun isAllowedPublicClass(
        model: ClassModel,
        apiClasses: Set<String>,
    ): Boolean {
        val internalName = model.thisClass().asInternalName()
        return internalName in apiClasses ||
            internalName.substringBefore('$') in apiClasses ||
            hasMazewallInternalAnnotation(model)
    }

    private fun isCompilerArtifact(internalName: String): Boolean =
        "\$inlined$" in internalName ||
            internalName.endsWith("\$DefaultImpls") ||
            ANONYMOUS_INNER_PATTERN.containsMatchIn(internalName)

    private fun discoverProductionModules(settingsFile: Path): List<String> {
        check(Files.isRegularFile(settingsFile)) { "Missing settings.gradle.kts: $settingsFile" }
        return Files
            .readAllLines(settingsFile)
            .mapNotNull { line -> TOP_LEVEL_INCLUDE_PATTERN.find(line.trim())?.groupValues?.get(1) }
            .distinct()
            .map { it.removePrefix(":").replace(':', '/') }
            .filterNot { dirRel -> dirRel in EXCLUDED_EXACT || EXCLUDED_PREFIXES.any(dirRel::startsWith) }
    }

    private fun readUnqualifiedExports(
        classFile: ClassFile,
        moduleDir: Path,
    ): Set<String> {
        val moduleInfo = moduleDir.resolve("build/classes/java/main/module-info.class")
        if (!Files.isRegularFile(moduleInfo)) return emptySet()
        val model = classFile.parse(moduleInfo)
        val moduleAttr = model.findAttribute(Attributes.module()).orElse(null) ?: return emptySet()
        return moduleAttr
            .exports()
            .filter { export -> export.exportsTo().isEmpty() }
            .mapTo(linkedSetOf()) { export -> export.exportedPackage().name().stringValue() }
    }

    private fun readApiSnapshotClasses(moduleDir: Path): Set<String> {
        val apiDir = moduleDir.resolve("api")
        if (!Files.isDirectory(apiDir)) return emptySet()
        val declared = linkedSetOf<String>()
        Files.list(apiDir).use { stream ->
            stream
                .filter { it.isRegularFile() && it.extension == "api" }
                .forEach { apiFile ->
                    for (rawLine in Files.readAllLines(apiFile)) {
                        val line = rawLine.trim()
                        if (!line.startsWith("public ")) continue
                        val match = API_CLASS_PATTERN.find(line) ?: continue
                        declared += match.groupValues[1]
                    }
                }
        }
        return declared
    }

    private fun hasMazewallInternalAnnotation(model: ClassModel): Boolean {
        val runtimeVisible =
            model
                .findAttribute(Attributes.runtimeVisibleAnnotations())
                .map { attr -> attr.annotations().any { it.className().stringValue() == MAZEWALL_INTERNAL_DESC } }
                .orElse(false)
        if (runtimeVisible) return true
        return model
            .findAttribute(Attributes.runtimeInvisibleAnnotations())
            .map { attr -> attr.annotations().any { it.className().stringValue() == MAZEWALL_INTERNAL_DESC } }
            .orElse(false)
    }
}
