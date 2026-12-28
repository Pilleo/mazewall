// @ref: docs/architecture/portals.md
package io.mazewall.portal

import java.nio.file.Path

/**
 * Immutable shared native library (`.so`) artifact declared inside a [PortalNativeLibrarySpec].
 *
 * The broker verifies [sha256] (TOCTOU-bracketed), parses ELF64 `PT_DYNAMIC` -> `DT_NEEDED`
 * directly without external tools, checks every dependency against the spec's allowlist,
 * and stages the verified file into a broker-owned `0500` directory pinned via `(st_dev, st_ino)`.
 */
public data class PortalNativeLibraryArtifact(
    public val name: String,
    public val path: Path,
    public val sha256: String,
) {
    public val normalizedSha256: String = normalizeSha256Digest(sha256, "PortalNativeLibraryArtifact.sha256($name)")

    init {
        require(name.isNotBlank()) { "PortalNativeLibraryArtifact.name must not be blank" }
        require(name.indexOf('\u0000') < 0) { "PortalNativeLibraryArtifact.name must not contain NUL bytes" }
        require('/' !in name && '\\' !in name && name != "." && name != ".." && ".." !in name) {
            "PortalNativeLibraryArtifact.name must be a plain filename without path traversal: $name"
        }
        require(name.endsWith(".so") || name.contains(".so.")) {
            "PortalNativeLibraryArtifact.name must be a shared object filename (*.so*): $name"
        }
        require(path.toString().indexOf('\u0000') < 0) {
            "PortalNativeLibraryArtifact.path must not contain NUL bytes"
        }
        require(path.isAbsolute) {
            "PortalNativeLibraryArtifact.path must be an absolute path: $path"
        }
    }
}

/**
 * Opt-in hardened HotSpot native library bundle for `:portals:*` workers.
 *
 * Security invariants:
 * - Never grants `--enable-native-access=ALL-UNNAMED`; native access is granted exclusively to
 *   `io.mazewall.platform,io.mazewall.enforcer,<adapterModuleName>`.
 * - Only the SHA-256 and `module-info.class` verified explicit non-open adapter module JAR
 *   joins the 5 trusted Mazewall modules on `--module-path`; untrusted guest JARs remain in
 *   the unnamed `--guest-classpath` `URLClassLoader` with zero native access.
 * - `-Djava.library.path=<pinned0500Dir>` is injected strictly **after** `validateWorkerJvmArgs`.
 * - W^X separation is mandatory: `LANDLOCK_ACCESS_FS_EXECUTE` is granted only on the immutable
 *   `0500` pinned directory/files, never on writable `EphemeralDir` scratch directories.
 */
public data class PortalNativeLibrarySpec(
    public val libraries: List<PortalNativeLibraryArtifact>,
    public val allowedDependencies: Set<String>,
    public val adapterModuleName: String,
    public val adapterModuleJar: Path,
    public val adapterModuleSha256: String,
    public val stagingParentDirectory: Path? = null,
) {
    public val immutableLibraries: List<PortalNativeLibraryArtifact> = java.util.List.copyOf(libraries)
    public val immutableAllowedDependencies: Set<String> = java.util.Set.copyOf(allowedDependencies)
    public val normalizedAdapterModuleSha256: String =
        normalizeSha256Digest(adapterModuleSha256, "PortalNativeLibrarySpec.adapterModuleSha256")

    init {
        require(immutableLibraries.isNotEmpty()) {
            "PortalNativeLibrarySpec.libraries must not be empty"
        }
        val names = HashSet<String>(immutableLibraries.size)
        for (lib in immutableLibraries) {
            require(names.add(lib.name)) {
                "Duplicate native library name in PortalNativeLibrarySpec: ${lib.name}"
            }
        }
        for (dep in immutableAllowedDependencies) {
            require(dep.isNotBlank() && dep.indexOf('\u0000') < 0 && '/' !in dep && '\\' !in dep) {
                "Invalid DT_NEEDED allowlist entry in PortalNativeLibrarySpec: '$dep'"
            }
        }
        require(isValidAdapterModuleName(adapterModuleName)) {
            "Invalid or forbidden adapterModuleName in PortalNativeLibrarySpec: '$adapterModuleName'"
        }
        require(adapterModuleJar.toString().indexOf('\u0000') < 0) {
            "PortalNativeLibrarySpec.adapterModuleJar must not contain NUL bytes"
        }
        require(adapterModuleJar.isAbsolute) {
            "PortalNativeLibrarySpec.adapterModuleJar must be an absolute path: $adapterModuleJar"
        }
        require(adapterModuleJar.fileName.toString().endsWith(".jar", ignoreCase = true)) {
            "PortalNativeLibrarySpec.adapterModuleJar must be a .jar file: $adapterModuleJar"
        }
        stagingParentDirectory?.let { parent ->
            require(parent.toString().indexOf('\u0000') < 0) {
                "PortalNativeLibrarySpec.stagingParentDirectory must not contain NUL bytes"
            }
            require(parent.isAbsolute) {
                "PortalNativeLibrarySpec.stagingParentDirectory must be an absolute path: $parent"
            }
        }
    }

    public companion object {
        private val MODULE_NAME_REGEX = Regex("^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*$")
        private val RESERVED_MODULES =
            setOf(
                "ALL-UNNAMED",
                "io.mazewall.platform",
                "io.mazewall.enforcer",
                "io.mazewall.portal.runtime",
                "io.mazewall.portal.worker",
                "kotlin.stdlib",
            )

        internal fun isValidAdapterModuleName(name: String): Boolean = name !in RESERVED_MODULES && MODULE_NAME_REGEX.matches(name)

        /** Creates a fluent builder for [PortalNativeLibrarySpec]. */
        @JvmStatic
        public fun builder(
            adapterModuleName: String,
            adapterModuleJar: Path,
            adapterModuleSha256: String,
        ): Builder = Builder(adapterModuleName, adapterModuleJar, adapterModuleSha256)
    }

    /** Fluent Java/Kotlin builder for [PortalNativeLibrarySpec]. */
    public class Builder internal constructor(
        private val adapterModuleName: String,
        private val adapterModuleJar: Path,
        private val adapterModuleSha256: String,
    ) {
        private var libraries: List<PortalNativeLibraryArtifact> = emptyList()
        private var allowedDependencies: Set<String> = emptySet()
        private var stagingParentDirectory: Path? = null

        public fun libraries(libraries: List<PortalNativeLibraryArtifact>): Builder = apply { this.libraries = java.util.List.copyOf(libraries) }

        public fun addLibrary(artifact: PortalNativeLibraryArtifact): Builder = apply { this.libraries = this.libraries + artifact }

        public fun allowedDependencies(allowedDependencies: Set<String>): Builder = apply { this.allowedDependencies = java.util.Set.copyOf(allowedDependencies) }

        public fun stagingParentDirectory(stagingParentDirectory: Path?): Builder = apply { this.stagingParentDirectory = stagingParentDirectory }

        public fun build(): PortalNativeLibrarySpec =
            PortalNativeLibrarySpec(
                libraries = libraries,
                allowedDependencies = allowedDependencies,
                adapterModuleName = adapterModuleName,
                adapterModuleJar = adapterModuleJar,
                adapterModuleSha256 = adapterModuleSha256,
                stagingParentDirectory = stagingParentDirectory,
            )
    }
}
