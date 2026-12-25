package io.mazewall.ffi.internal

import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarFile

/** Test-only verifier for the legacy 5-role managed.fixture.classpath unit tests. */
internal object ManagedLayoutTestVerifier {
    private val managedRoles = listOf("helper", "enforcer", "kotlin_stdlib", "jetbrains_annotations", "managed_fixture")
    private val baseNativeRoles = listOf("agent", "helper", "java", "release", "modules", "libjvm", "libjava", "libnio", "libc", "loader")

    fun checkManagedLayout(
        identity: LiveStackBootstrap.LiveDeploymentIdentity,
        artifacts: Map<String, LiveStackBootstrap.ArtifactIdentity>,
        classpath: List<String>,
    ) {
        val expected = (baseNativeRoles + managedRoles).toSet()
        if (identity.artifacts().size != expected.size || artifacts.size != expected.size || artifacts.keys != expected) {
            throw UnsupportedOperationException("live deployment: managed role set")
        }
        if (identity.orderedClasspath() != classpath || managedRoles.map { artifacts.getValue(it).canonicalPath() } != classpath) {
            throw UnsupportedOperationException("live deployment: managed classpath order")
        }
        val actualClasspath = System.getProperty("java.class.path").split(File.pathSeparator)
        if (actualClasspath != classpath) {
            throw UnsupportedOperationException("live deployment: actual managed classpath")
        }
        val files = mutableListOf<Path>()
        for (role in managedRoles) {
            val artifact = artifacts.getValue(role)
            if (role in listOf("helper", "enforcer", "managed_fixture")) {
                if (identity.sourceEvidenceId().isBlank() || identity.sourceEvidenceId() != artifact.sourceBuildEvidenceId()) {
                    throw UnsupportedOperationException("live deployment: managed source association")
                }
            } else if (artifact.sourceBuildEvidenceId().isBlank()) {
                throw UnsupportedOperationException("live deployment: managed external evidence")
            }
            val path = Path.of(artifact.canonicalPath())
            if (!path.isAbsolute || path.toRealPath() != path || !Files.isRegularFile(path)) {
                throw UnsupportedOperationException("live deployment: managed canonical file")
            }
            if (files.any { Files.isSameFile(it, path) }) {
                throw UnsupportedOperationException("live deployment: managed file alias")
            }
            files.add(path)
            val actual = ProductionDeploymentVerifier.sha256File(path, -1L, "live deployment: artifact too large")
            if (actual != artifact.sha256() || artifact.buildId() != "sha256:$actual") {
                throw UnsupportedOperationException("live deployment: managed test digest")
            }
            JarFile(path.toFile(), false).use { jar ->
                if (jar.manifest?.mainAttributes?.getValue("Class-Path") != null) {
                    throw UnsupportedOperationException("live deployment: managed manifest classpath")
                }
            }
        }
        val systemLoader = ClassLoader.getSystemClassLoader()
        val witnesses =
            mapOf(
                "helper" to listOf("io.mazewall.ffi.internal.LiveStackBootstrap", "io.mazewall.ffi.internal.RealNativeStackContexts"),
                "enforcer" to listOf("io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap", "io.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt"),
                "kotlin_stdlib" to listOf("kotlin.jvm.internal.Intrinsics"),
                "jetbrains_annotations" to listOf("org.jetbrains.annotations.NotNull"),
                "managed_fixture" to
                    listOf(
                        "io.mazewall.ffi.internal.OwnedStackScopingPackagedFixture",
                        "io.mazewall.ffi.internal.OwnedStackScopingPackagedBridge",
                        "io.mazewall.ffi.internal.OwnedStackScopingPackagedWorkload",
                    ),
            )
        for (role in managedRoles) {
            for (name in witnesses.getValue(role)) {
                val type = Class.forName(name, false, systemLoader)
                val location = type.protectionDomain.codeSource
                if (type.classLoader != systemLoader ||
                    type.module != systemLoader.unnamedModule ||
                    location == null ||
                    Path.of(location.location.toURI()).toRealPath().toString() != artifacts.getValue(role).canonicalPath()
                ) {
                    throw UnsupportedOperationException("live deployment: managed witness origin")
                }
            }
        }
        // Witness lookup succeeded with exact system/unnamed origin above.
    }
}
