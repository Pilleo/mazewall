@file:OptIn(MazewallExperimental::class)

package demo

import dev.mazewall.enforcer.api.MazewallExperimental
import dev.mazewall.enforcer.api.MazewallProcess
import dev.mazewall.enforcer.api.ProcAccess
import dev.mazewall.enforcer.api.ProcessDegradedPolicy
import dev.mazewall.enforcer.api.ProcessNetworkPolicy
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration

internal data class SubprocessWedgeOutcome(
    val allowedOutput: String,
    val deniedStderr: String,
    val shellOutStderr: String,
    val hostSiblingContent: String,
)

internal fun runSubprocessWedgeDemo(fixtureRoot: Path): SubprocessWedgeOutcome {
    val workspace = Files.createDirectories(fixtureRoot.resolve("workspace"))
    val input = Files.writeString(workspace.resolve("input.txt"), "approved workspace payload")
    val sibling = Files.writeString(fixtureRoot.resolve("sibling.txt"), "host secret")
    val catPath = Path.of("/bin/cat").toRealPath()
    val shPath = Path.of("/bin/sh").toRealPath()

    // 1. Approved read inside the confined workspace succeeds under Landlock + Seccomp + scrubbed env.
    val allowedOutput =
        MazewallProcess
            .builder(catPath, input.toString())
            .allowReadOnly(workspace)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .start()
            .useStreams { proc ->
                val exit = proc.runAndWait(Duration.ofSeconds(5))
                val output = proc.inputStream.readAllBytes().decodeToString().trim()
                check(exit == 0) { "Approved workspace read failed with exit $exit" }
                check(output == "approved workspace payload") { "Unexpected stdout: $output" }
                output
            }

    // 2. Sibling read outside the allowed Landlock workspace fails closed with Permission denied,
    // while the host JVM can still read its own sibling file normally.
    val deniedStderr =
        MazewallProcess
            .builder(catPath, sibling.toString())
            .allowReadOnly(workspace)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .start()
            .useStreams { proc ->
                val exit = proc.runAndWait(Duration.ofSeconds(5))
                val stderr = proc.errorStream.readAllBytes().decodeToString().trim()
                check(exit != 0) { "Sibling read outside workspace unexpectedly succeeded" }
                check(stderr.contains("Permission denied", ignoreCase = true)) {
                    "Expected kernel EACCES Permission denied on sibling read, got stderr: $stderr"
                }
                stderr
            }
    val hostSiblingContent = Files.readString(sibling)
    check(hostSiblingContent == "host secret") { "Host JVM lost access to sibling: $hostSiblingContent" }

    // 3. Unlisted binary / shell-out from inside a confined tool fails closed with EACCES.
    val shellStderr =
        MazewallProcess
            .builder(shPath, "-c", "$catPath $input")
            .allowReadOnly(workspace)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .start()
            .useStreams { proc ->
                val exit = proc.runAndWait(Duration.ofSeconds(5))
                val stderr = proc.errorStream.readAllBytes().decodeToString().trim()
                check(exit != 0) { "Unlisted /bin/cat invocation inside /bin/sh unexpectedly succeeded" }
                stderr
            }

    return SubprocessWedgeOutcome(
        allowedOutput = allowedOutput,
        deniedStderr = deniedStderr,
        shellOutStderr = shellStderr,
        hostSiblingContent = hostSiblingContent,
    )
}

private inline fun <T> dev.mazewall.enforcer.api.SandboxedProcess.useStreams(block: (dev.mazewall.enforcer.api.SandboxedProcess) -> T): T =
    try {
        block(this)
    } finally {
        outputStream.close()
        inputStream.close()
        errorStream.close()
    }

/**
 * Demonstrates confining an external OS binary in-place via [MazewallProcess] without CLONE_NEWUSER
 * or installing any process-wide NO_EXEC filter onto the host JVM.
 */
internal object SubprocessWedgeExample {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isEmpty()) { "Usage: SubprocessWedgeExample (uses private synthetic files only)" }
        DemoFixture.create("subprocess-wedge").use { fixture ->
            val outcome = runSubprocessWedgeDemo(fixture.root)
            println("RESULT: workspace/input.txt = ${outcome.allowedOutput}")
            println("BOUNDARY: child sibling read denied (${outcome.deniedStderr}); host read = ${outcome.hostSiblingContent}")
            println("BOUNDARY: unlisted shell-out binary denied (${outcome.shellOutStderr})")
        }
        println("CLEANUP: child processes reaped, private fixture removed, and host JVM stays unrestricted")
    }
}
