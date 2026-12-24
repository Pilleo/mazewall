// @ref: docs/architecture/proposal-sbob-spec-interop.md

package io.mazewall.sbob.runtime

import io.mazewall.enforcer.api.TcpPortPolicy
import io.mazewall.sbob.schema.RuntimeProfileDocument
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path

class JvmEnricherSbobInteropTest {
    @Test
    fun `jvm-enricher golden SBOB v0_4_0 manifests parse and project cleanly via SbobParser`() {
        val fixturesDir = locateFixturesDir()
        val subjects =
            listOf(
                "container" to "golden-runtime-profile-container.sbob040.yaml",
                "host" to "golden-runtime-profile-host.sbob040.yaml",
            )

        for ((expectedSubject, fileName) in subjects) {
            val yamlPath = fixturesDir.resolve(fileName)
            val yaml = Files.readString(yamlPath, StandardCharsets.UTF_8)
            val doc = SbobParser.parseRuntimeProfile(yaml)
            assertEnvelopeAndZeroExtras(doc, expectedSubject)

            val projection = SbobParser.projectYaml(yaml)
            assertProjectionMatchesGolden(projection)
        }
    }

    private fun assertEnvelopeAndZeroExtras(
        doc: RuntimeProfileDocument,
        expectedSubject: String,
    ) {
        assertEquals(RuntimeProfileDocument.API_VERSION_V1BETA1, doc.apiVersion)
        assertEquals(RuntimeProfileDocument.KIND_RUNTIME_PROFILE, doc.kind)
        assertEquals(expectedSubject, doc.subject)
        assertEquals(expectedSubject, doc.metadata.labels[RuntimeProfileDocument.LABEL_SUBJECT_TYPE])
        assertFalse(RuntimeProfileDocument.ANNOTATION_MANAGED_BY in doc.metadata.annotations)

        assertTrue(doc.extra.isEmpty())
        assertTrue(doc.metadata.extra.isEmpty())
        assertTrue(doc.spec.extra.isEmpty())
        assertTrue(doc.spec.opens.all { it.extra.isEmpty() })
        assertTrue(doc.spec.execs.all { it.extra.isEmpty() })
        assertTrue(doc.spec.egress.all { nb -> nb.extra.isEmpty() && nb.ports.all { it.extra.isEmpty() } })
        assertTrue(doc.spec.ingress.all { nb -> nb.extra.isEmpty() && nb.ports.all { it.extra.isEmpty() } })
    }

    private fun assertProjectionMatchesGolden(projection: SbobProjection) {
        assertFalse(projection.report.isGoverningDocument)
        assertTrue(projection.report.requiresLandlockNetAbi4)

        val entries = projection.report.entries
        assertFalse(entries.any { "Unknown or non-lowercase Linux syscall name" in it.detail })
        assertFalse(entries.any { "matches nothing" in it.detail })

        val definition = projection.policy.definition
        val readPaths = definition.allowedFsReadPaths.map { it.value }.toSet()
        assertTrue("/etc/hosts" in readPaths, "Expected literal /etc/hosts in $readPaths")
        assertTrue("/tmp/soak-work" in readPaths, "Expected widened /tmp/soak-work in $readPaths")
        assertTrue("/tmp/work" in readPaths, "Expected widened /tmp/work in $readPaths")

        val execPaths = definition.allowedFsExecutePaths.map { it.value }.toSet()
        assertTrue(realPathOrSelf("/bin/echo") in execPaths, "Expected /bin/echo (resolved) in $execPaths")
        assertTrue(realPathOrSelf("/usr/bin/git") in execPaths, "Expected /usr/bin/git (resolved) in $execPaths")

        assertEquals(TcpPortPolicy.allow(TCP_HTTPS_PORT, TCP_POSTGRES_PORT), projection.policy.tcpConnectPolicy)
        assertEquals(TcpPortPolicy.allow(TCP_EPHEMERAL_PORT), projection.policy.tcpBindPolicy)
    }

    private fun realPathOrSelf(raw: String): String {
        val path = Path.of(raw)
        return if (Files.exists(path)) path.toRealPath().toString() else raw
    }

    private fun locateFixturesDir(): Path {
        val candidates =
            listOf(
                Path.of("../../profiler/jvm-enricher/internal/merge/testdata"),
                Path.of("../profiler/jvm-enricher/internal/merge/testdata"),
                Path.of("profiler/jvm-enricher/internal/merge/testdata"),
            )
        return candidates.firstOrNull { Files.isDirectory(it) }
            ?: error("Could not locate jvm-enricher merge testdata from cwd=${Path.of("").toAbsolutePath()}")
    }

    private companion object {
        const val TCP_POSTGRES_PORT = 5432
        const val TCP_HTTPS_PORT = 443
        const val TCP_EPHEMERAL_PORT = 0
    }
}
