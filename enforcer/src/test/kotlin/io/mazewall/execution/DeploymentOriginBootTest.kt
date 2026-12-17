package io.mazewall.enforcer.api.execution

import io.mazewall.platform.lifecycle.UsesProcessDescriptors
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import org.junit.jupiter.api.util.ReadsSystemProperty
import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.assertTrue

@Execution(ExecutionMode.CONCURRENT)
@ReadsSystemProperty
@UsesProcessDescriptors
class DeploymentOriginBootTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `real executable Boot application class uses actual finished outer jar`() {
        val jar = DeploymentPackagingFixture.boot(directory, false)
        assertTrue(DeploymentPackagingFixture.launch(jar, "resolve", jar.toString(), tieredStopAtLevel1 = true).contains("RESOLVED"))
    }

    @Test
    fun `real executable Boot nested library binds outer artifact and selected entry`() {
        val jar = DeploymentPackagingFixture.boot(directory, true)
        assertTrue(DeploymentPackagingFixture.launch(jar, "resolve", jar.toString(), tieredStopAtLevel1 = true).contains("RESOLVED"))
    }

    @Test
    fun `real Boot outer content mutation invalidates snapshot`() {
        val jar = DeploymentPackagingFixture.boot(directory, false)
        assertTrue(DeploymentPackagingFixture.launch(jar, "mutate", jar.toString(), tieredStopAtLevel1 = true).contains("REJECTED_MUTATION"))
    }

    @Test
    fun `real Boot nested library outer replacement with identical bytes rejects`() {
        val jar = DeploymentPackagingFixture.boot(directory, true)
        assertTrue(DeploymentPackagingFixture.launch(jar, "replace", jar.toString(), tieredStopAtLevel1 = true).contains("REJECTED_REPLACEMENT"))
    }

    @Test
    fun `real Boot outer symlink switch rejects`() {
        val jar = DeploymentPackagingFixture.boot(directory, true)
        val alias = Files.createSymbolicLink(directory.resolve("current.jar"), jar)
        assertTrue(DeploymentPackagingFixture.launch(alias, "symlink", alias.toString(), tieredStopAtLevel1 = true).contains("REJECTED_SYMLINK"))
    }

    @Test
    fun `real Boot origins preserve URI escaped deployment path`() {
        val root = Files.createDirectory(directory.resolve("with spaces"))
        val jar = DeploymentPackagingFixture.boot(root, false)
        assertTrue(DeploymentPackagingFixture.launch(jar, "resolve", jar.toString(), tieredStopAtLevel1 = true).contains("RESOLVED"))
    }

    @Test
    fun `real Boot same named executable loader with modified class bytes rejects`() {
        val jar = DeploymentPackagingFixture.boot(directory, false, true)
        assertTrue(DeploymentPackagingFixture.launch(jar, "reject-loader", jar.toString(), tieredStopAtLevel1 = true).contains("REJECTED_LOADER"))
    }

    @Test
    fun `real Boot nested archive traversal entry rejects despite executable selected class`() {
        val jar = DeploymentPackagingFixture.boot(directory, true, nestedMutation = "traversal")
        assertTrue(DeploymentPackagingFixture.launch(jar, "reject-traversal", jar.toString(), tieredStopAtLevel1 = true).contains("REJECTED_ENTRY"))
    }

    @Test
    fun `real Boot duplicate nested class entry rejects despite matching selected bytes`() {
        val jar = DeploymentPackagingFixture.boot(directory, true, nestedMutation = "duplicate")
        assertTrue(DeploymentPackagingFixture.launch(jar, "reject-duplicate", jar.toString(), tieredStopAtLevel1 = true).contains("REJECTED_ENTRY"))
    }

    @Test
    fun `real Boot inherited method from different nested artifact cannot use outer digest alone`() {
        val jar = DeploymentPackagingFixture.boot(directory, false, inherited = true)
        assertTrue(DeploymentPackagingFixture.launch(jar, "reject-member", jar.toString(), tieredStopAtLevel1 = true).contains("REJECTED_MEMBER"))
    }

    @Test
    fun `real Boot central only duplicate resource names reject despite unique local names`() = rejectCentral("central-duplicate")

    @Test
    fun `real Boot central only traversal resource name rejects despite legal local names`() = rejectCentral("central-traversal")

    @Test
    fun `real Boot central local resource name inconsistency rejects`() = rejectCentral("central-name")

    @Test
    fun `real Boot central entries cannot alias another local header offset`() = rejectCentral("central-offset")

    @Test
    fun `real Boot central CRC cannot disagree with valid local content CRC`() = rejectCentral("central-crc")

    @Test
    fun `real Boot central size cannot disagree with local data descriptor`() = rejectCentral("central-size")

    @Test
    fun `real Boot central declared expansion cannot exceed bounded byte budget`() = rejectCentral("central-budget")

    @Test
    fun `real Boot central count cannot hide an additional record`() = rejectCentral("central-count")

    private fun rejectCentral(mutation: String) {
        val jar = DeploymentPackagingFixture.boot(directory, true, nestedMutation = mutation)
        assertTrue(DeploymentPackagingFixture.launch(jar, mutation, jar.toString(), tieredStopAtLevel1 = true).contains("REJECTED_CENTRAL"))
    }
}
