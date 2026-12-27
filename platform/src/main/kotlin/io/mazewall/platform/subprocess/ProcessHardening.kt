package io.mazewall.platform.subprocess

import io.mazewall.platform.engine.NativeEngine
import io.mazewall.platform.lifecycle.MazewallInternal
import io.mazewall.platform.syscall.PrctlCommand

/**
 * Shared process-hardening helpers executed strictly before Seccomp lockdown.
 */
@MazewallInternal
public object ProcessHardening {
    /**
     * Locks `PR_SET_DUMPABLE = 0` and verifies readback via `PR_GET_DUMPABLE`.
     * Prevents same-UID peers from inspecting `/proc/<pid>/fd`, `/mem`, or kernel wchan.
     */
    public fun lockNonDumpable(
        engine: NativeEngine,
        roleLabel: String = "process",
    ) {
        engine.process.prctl(PrctlCommand.SetDumpable(false)).getOrThrow("prctl(PR_SET_DUMPABLE, 0)")
        val dumpable = engine.process.prctl(PrctlCommand.GetDumpable).getOrThrow("prctl(PR_GET_DUMPABLE)")
        check(dumpable == 0L) {
            "PR_GET_DUMPABLE remained $dumpable after PR_SET_DUMPABLE(0) for $roleLabel"
        }
    }
}
