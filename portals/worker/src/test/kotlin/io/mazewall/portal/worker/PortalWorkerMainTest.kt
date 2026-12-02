package io.mazewall.portal.worker

import io.mazewall.platform.syscall.SeccompAction
import io.mazewall.platform.syscall.Syscall
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortalWorkerMainTest {
    @Test
    fun `fixed worker policy denies cross process inspection`() {
        val actions = PortalWorkerMain.staticWorkerPolicy().syscallActions
        listOf(Syscall.PTRACE, Syscall.PROCESS_VM_READV, Syscall.PROCESS_VM_WRITEV, Syscall.PIDFD_GETFD).forEach {
            assertTrue(actions[it] is SeccompAction.ACT_ERRNO, "$it must be denied by the worker policy")
        }
    }

    @Test
    fun `complete profile path is optional`() {
        assertNull(PortalWorkerMain.completeProfilePath(arrayOf("/tmp/sock")))
        val path = PortalWorkerMain.completeProfilePath(arrayOf("/tmp/sock", "--complete-profile", "/tmp/bob.json"))
        assertEquals("/tmp/bob.json", path.toString())
        assertTrue(
            runCatching { PortalWorkerMain.completeProfilePath(arrayOf("/tmp/sock", "--complete-profile")) }
                .exceptionOrNull() is IllegalArgumentException,
        )
    }
}
