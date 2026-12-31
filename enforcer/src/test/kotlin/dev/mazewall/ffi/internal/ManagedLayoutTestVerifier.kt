package dev.mazewall.ffi.internal

import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.util.jar.JarFile

/** Test-only verifier for the legacy 5-role managed.fixture.classpath unit tests. */
internal object ManagedLayoutTestVerifier {
    private val managedRoles = listOf("helper", "enforcer", "kotlin_stdlib", "jetbrains_annotations", "managed_fixture")
    private val ownedRoles = setOf("helper", "enforcer", "managed_fixture")
    private val baseNativeRoles = listOf("agent", "helper", "java", "release", "modules", "libjvm", "libjava", "libnio", "libc", "loader")
    private val witnessesByRole =
        mapOf(
            "helper" to listOf("dev.mazewall.ffi.internal.LiveStackBootstrap", "dev.mazewall.ffi.internal.RealNativeStackContexts"),
            "enforcer" to listOf("dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap", "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt"),
            "kotlin_stdlib" to listOf("kotlin.jvm.internal.Intrinsics"),
            "jetbrains_annotations" to listOf("org.jetbrains.annotations.NotNull"),
            "managed_fixture" to
                listOf(
                    "dev.mazewall.ffi.internal.OwnedStackScopingPackagedFixture",
                    "dev.mazewall.ffi.internal.OwnedStackScopingPackagedBridge",
                    "dev.mazewall.ffi.internal.OwnedStackScopingPackagedWorkload",
                ),
        )

    fun checkManagedLayout(
        identity: LiveStackBootstrap.LiveDeploymentIdentity,
        artifacts: Map<String, LiveStackBootstrap.ArtifactIdentity>,
        classpath: List<String>,
    ) {
        checkRoleSetAndOrder(identity, artifacts, classpath)
        checkArtifactFiles(identity, artifacts)
        checkWitnessOrigins(artifacts)
    }

    private fun checkRoleSetAndOrder(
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
    }

    private fun checkArtifactFiles(
        identity: LiveStackBootstrap.LiveDeploymentIdentity,
        artifacts: Map<String, LiveStackBootstrap.ArtifactIdentity>,
    ) {
        val files = mutableListOf<Path>()
        for (role in managedRoles) {
            val artifact = artifacts.getValue(role)
            checkSourceEvidence(identity, role, artifact)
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
    }

    private fun checkSourceEvidence(
        identity: LiveStackBootstrap.LiveDeploymentIdentity,
        role: String,
        artifact: LiveStackBootstrap.ArtifactIdentity,
    ) {
        if (role in ownedRoles) {
            if (identity.sourceEvidenceId().isBlank() || identity.sourceEvidenceId() != artifact.sourceBuildEvidenceId()) {
                throw UnsupportedOperationException("live deployment: managed source association")
            }
        } else if (artifact.sourceBuildEvidenceId().isBlank()) {
            throw UnsupportedOperationException("live deployment: managed external evidence")
        }
    }

    private fun checkWitnessOrigins(artifacts: Map<String, LiveStackBootstrap.ArtifactIdentity>) {
        val systemLoader = ClassLoader.getSystemClassLoader()
        for (role in managedRoles) {
            val expectedPath = artifacts.getValue(role).canonicalPath()
            for (name in witnessesByRole.getValue(role)) {
                val type = Class.forName(name, false, systemLoader)
                val location = type.protectionDomain.codeSource
                if (type.classLoader != systemLoader ||
                    type.module != systemLoader.unnamedModule ||
                    location == null ||
                    Path.of(location.location.toURI()).toRealPath().toString() != expectedPath
                ) {
                    throw UnsupportedOperationException("live deployment: managed witness origin")
                }
            }
        }
    }
}
