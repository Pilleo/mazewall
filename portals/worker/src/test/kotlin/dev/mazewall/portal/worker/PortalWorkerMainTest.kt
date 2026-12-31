package dev.mazewall.portal.worker

import dev.mazewall.platform.syscall.SeccompAction
import dev.mazewall.platform.syscall.Syscall
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class PortalWorkerMainTest {
    @Test
    fun `fixed worker policy uses hardened PortalWorkerSeccompComposer baseline`() {
        val actions = PortalWorkerMain.staticWorkerPolicy().syscallActions
        listOf(
            Syscall.PTRACE,
            Syscall.PROCESS_VM_READV,
            Syscall.PROCESS_VM_WRITEV,
            Syscall.PIDFD_GETFD,
            Syscall.KEYCTL,
            Syscall.PERF_EVENT_OPEN,
            Syscall.EXECVE,
            Syscall.SOCKET,
            Syscall.SHMGET,
            Syscall.SHMAT,
            Syscall.SHMCTL,
            Syscall.UNSHARE,
            Syscall.SETNS,
        ).forEach {
            assertTrue(actions[it] is SeccompAction.ACT_ERRNO, "$it must be denied by the worker policy")
        }
    }

    @Test
    fun `production launcher directs profile calls to diagnostic launcher before connecting`() {
        val failure = assertFailsWith<IllegalArgumentException> {
            PortalWorkerMain.main(arrayOf("/not-a-portal-socket", "--complete-profile", "unused-profile.json"))
        }
        assertTrue(failure.message.orEmpty().contains("runPortalProfileDiagnostics"))
    }
}
