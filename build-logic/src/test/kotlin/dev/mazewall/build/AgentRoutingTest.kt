package dev.mazewall.build

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class AgentRoutingTest {
    @TempDir
    lateinit var repoRoot: Path

    @Test
    fun `passes when modules are covered, non-root guides are linked, and links and anchors resolve`() {
        writeFile(
            "AGENTS.md",
            """
            # Root guide

            ## Security invariants
            - Fail closed.

            ## Module boundaries
            - [sub/AGENTS.md](sub/AGENTS.md)
            - [docs/guide.md](docs/guide.md#getting-started-mazewall)
            - [external](https://example.com/docs)
            - [local anchor](#security-invariants)
            """.trimIndent() + "\n",
        )
        writeFile(
            "sub/AGENTS.md",
            """
            # Sub guide
            See [Root](../AGENTS.md#security-invariants).
            """.trimIndent() + "\n",
        )
        writeFile(
            "docs/guide.md",
            """
            # Guide
            ### Getting started (`Mazewall`)
            """.trimIndent() + "\n",
        )
        val modules = listOf(AtlasModuleMetadata(":sub:core", "sub/core", null))

        AgentRoutingPolicy.verify(repoRoot, modules)
    }

    @Test
    fun `fails when a published module lacks a covering AGENTS file below repo root`() {
        writeFile("AGENTS.md", "# Root\n")
        val modules = listOf(AtlasModuleMetadata(":unrouted:mod", "unrouted/mod", null))

        val error =
            assertThrows(IllegalStateException::class.java) {
                AgentRoutingPolicy.verify(repoRoot, modules)
            }
        assertTrue(error.message!!.contains(":unrouted:mod"))
        assertTrue(error.message!!.contains("unrouted/mod"))
    }

    @Test
    fun `fails when a non-root AGENTS file is not linked from root AGENTS file`() {
        writeFile("AGENTS.md", "# Root\n")
        writeFile("orphan/AGENTS.md", "# Orphan\n")

        val error =
            assertThrows(IllegalStateException::class.java) {
                AgentRoutingPolicy.verify(repoRoot, emptyList())
            }
        assertTrue(error.message!!.contains("orphan/AGENTS.md"))
        assertTrue(error.message!!.contains("not linked from root AGENTS.md"))
    }

    @Test
    fun `fails on missing link targets and invalid markdown anchors`() {
        writeFile(
            "AGENTS.md",
            """
            # Root
            - [missing](docs/nope.md)
            - [bad anchor](docs/real.md#wrong-heading)
            - [bad self](#nonexistent)
            """.trimIndent() + "\n",
        )
        writeFile("docs/real.md", "# Real\n## Actual heading\n")

        val error =
            assertThrows(IllegalStateException::class.java) {
                AgentRoutingPolicy.verify(repoRoot, emptyList())
            }
        val msg = error.message!!
        assertTrue(msg.contains("docs/nope.md"))
        assertTrue(msg.contains("#wrong-heading"))
        assertTrue(msg.contains("#nonexistent"))
    }

    @Test
    fun `slugifyHeading matches GitHub heading anchor rules`() {
        assertEquals(
            "confining-external-subprocesses-mazewallprocess-experimental",
            AgentRoutingPolicy.slugifyHeading("Confining external subprocesses (`MazewallProcess`, experimental)"),
        )
    }

    private fun writeFile(
        relativePath: String,
        content: String,
    ) {
        val target = repoRoot.resolve(relativePath)
        Files.createDirectories(target.parent)
        Files.writeString(target, content)
    }
}
