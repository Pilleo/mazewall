package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

internal class ProcFsInspectorTest {
    @Test
    fun `parent pid parsing distinguishes malformed proc data from a real zero`() {
        assertEquals(
            ProcFsInspector.PidObservation.Observed(42),
            ProcFsInspector.parsePpid("99 (worker) S 42 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 12345"),
        )
        assertEquals(ProcFsInspector.PidObservation.Malformed, ProcFsInspector.parsePpid("not a proc stat record"))
    }
}
