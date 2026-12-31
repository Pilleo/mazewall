package dev.mazewall.sbob.schema

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SbobBundleManifestTest {
    private fun digest(
        path: String,
        fragmentClass: String,
        seed: String,
    ): SbobBundleManifest.FragmentDigest =
        SbobBundleManifest.FragmentDigest(
            path = path,
            fragmentClass = fragmentClass,
            sha256 = Sha256.hexUtf8(seed),
        )

    @Test
    fun `constructor defaults getters and yaml round trip preserve all fields`() {
        val f1 = digest("fragments/app.yaml", "app", "payload-1")
        val f2 = digest("fragments/net.yaml", "network", "payload-2")
        val root = SbobBundleManifest.computeMerkleRoot(listOf(f1, f2))

        val manifest =
            SbobBundleManifest(
                merkleRoot = root,
                fragments = listOf(f1, f2),
            )

        assertEquals(SbobBundleManifest.API_VERSION, manifest.apiVersion)
        assertEquals(SbobBundleManifest.KIND, manifest.kind)
        assertEquals(root, manifest.merkleRoot)
        assertEquals(listOf(f1, f2), manifest.fragments)
        assertEquals("fragments/app.yaml", manifest.fragments[0].path)
        assertEquals("app", manifest.fragments[0].fragmentClass)
        assertEquals(f1.sha256, manifest.fragments[0].sha256)

        val yaml = manifest.toYaml()
        assertTrue(yaml.contains("apiVersion: ${SbobBundleManifest.API_VERSION}"))
        assertTrue(yaml.contains("kind: ${SbobBundleManifest.KIND}"))

        val decoded = SbobBundleManifest.fromYaml(yaml)
        assertEquals(manifest, decoded)
    }

    @Test
    fun `fromYaml rejects invalid merkleRoot and invalid fragment sha256`() {
        val validRoot = Sha256.hexUtf8("root")
        val badMerkleYaml =
            """
            apiVersion: ${SbobBundleManifest.API_VERSION}
            kind: ${SbobBundleManifest.KIND}
            merkleRoot: not-a-sha256
            fragments: []
            """.trimIndent()
        val merkleEx = assertThrows(SbobFailureException::class.java) {
            SbobBundleManifest.fromYaml(badMerkleYaml)
        }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, merkleEx.exitCode)
        assertTrue(merkleEx.message.orEmpty().contains("merkleRoot"))

        val badFragmentYaml =
            """
            apiVersion: ${SbobBundleManifest.API_VERSION}
            kind: ${SbobBundleManifest.KIND}
            merkleRoot: $validRoot
            fragments:
              - path: fragments/a.yaml
                fragmentClass: app
                sha256: zzzz
            """.trimIndent()
        val fragEx = assertThrows(SbobFailureException::class.java) {
            SbobBundleManifest.fromYaml(badFragmentYaml)
        }
        assertEquals(ExitCode.ERR_INVALID_CONFIGURATION, fragEx.exitCode)
        assertTrue(fragEx.message.orEmpty().contains("sha256"))
    }

    @Test
    fun `computeMerkleRoot handles zero one two and three fragments deterministically`() {
        val fA = digest("a.yaml", "app", "content-a")
        val fB = digest("b.yaml", "net", "content-b")
        val fC = digest("c.yaml", "fs", "content-c")

        assertEquals(Sha256.hexUtf8(""), SbobBundleManifest.computeMerkleRoot(emptyList()))
        assertEquals(fA.sha256, SbobBundleManifest.computeMerkleRoot(listOf(fA)))

        val expectedTwo = Sha256.hexUtf8("${fA.sha256}:${fB.sha256}")
        assertEquals(expectedTwo, SbobBundleManifest.computeMerkleRoot(listOf(fA, fB)))
        assertEquals(expectedTwo, SbobBundleManifest.computeMerkleRoot(listOf(fB, fA)))

        val leftPair = Sha256.hexUtf8("${fA.sha256}:${fB.sha256}")
        val oddDupPair = Sha256.hexUtf8("${fC.sha256}:${fC.sha256}")
        val expectedThree = Sha256.hexUtf8("$leftPair:$oddDupPair")
        assertEquals(expectedThree, SbobBundleManifest.computeMerkleRoot(listOf(fC, fA, fB)))
    }
}
