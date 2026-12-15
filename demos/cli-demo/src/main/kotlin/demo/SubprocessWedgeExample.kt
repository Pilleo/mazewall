@file:OptIn(MazewallExperimental::class)

package demo

import io.mazewall.enforcer.api.MazewallExperimental
import io.mazewall.enforcer.api.MazewallProcess
import io.mazewall.enforcer.api.ProcAccess
import io.mazewall.enforcer.api.ProcessDegradedPolicy
import io.mazewall.enforcer.api.ProcessNetworkPolicy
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
    val allowedProc =
        MazewallProcess
            .builder(catPath, input.toString())
            .allowReadOnly(workspace)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .start()
    val allowedExit = allowedProc.runAndWait(Duration.ofSeconds(5))
    val allowedOutput = allowedProc.inputStream.readAllBytes().decodeToString().trim()
    check(allowedExit == 0) { "Approved workspace read failed with exit $allowedExit" }
    check(allowedOutput == "approved workspace payload") { "Unexpected stdout: $allowedOutput" }

    // 2. Sibling read outside the allowed Landlock workspace fails closed with Permission denied,
    // while the host JVM can still read its own sibling file normally.
    val deniedProc =
        MazewallProcess
            .builder(catPath, sibling.toString())
            .allowReadOnly(workspace)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .start()
    val deniedExit = deniedProc.runAndWait(Duration.ofSeconds(5))
    val deniedStderr = deniedProc.errorStream.readAllBytes().decodeToString().trim()
    check(deniedExit != 0) { "Sibling read outside workspace unexpectedly succeeded" }
    check(deniedStderr.contains("Permission denied", ignoreCase = true)) {
        "Expected kernel EACCES Permission denied on sibling read, got stderr: $deniedStderr"
    }
    val hostSiblingContent = Files.readString(sibling)
    check(hostSiblingContent == "host secret") { "Host JVM lost access to sibling: $hostSiblingContent" }

    // 3. Unlisted binary / shell-out from inside a confined tool fails closed with EACCES.
    val shellProc =
        MazewallProcess
            .builder(shPath, "-c", "$catPath $input")
            .allowReadOnly(workspace)
            .networkPolicy(ProcessNetworkPolicy.DenyAll)
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .start()
    val shellExit = shellProc.runAndWait(Duration.ofSeconds(5))
    val shellStderr = shellProc.errorStream.readAllBytes().decodeToString().trim()
    check(shellExit != 0) { "Unlisted /bin/cat invocation inside /bin/sh unexpectedly succeeded" }

    return SubprocessWedgeOutcome(
        allowedOutput = allowedOutput,
        deniedStderr = deniedStderr,
        shellOutStderr = shellStderr,
        hostSiblingContent = hostSiblingContent,
    )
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
