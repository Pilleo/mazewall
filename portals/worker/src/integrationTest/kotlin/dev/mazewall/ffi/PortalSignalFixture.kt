package dev.mazewall.ffi

import sun.misc.Signal
import java.lang.foreign.Arena
import java.lang.foreign.FunctionDescriptor
import java.lang.foreign.Linker
import java.lang.foreign.MemoryLayout.PathElement.groupElement
import java.lang.foreign.ValueLayout.JAVA_INT

/** Sends only the handled, harmless window-change signal used by the disposable Portal fixture. */
internal object PortalSignalFixture {
    val signal = Signal("WINCH")
    private val savedState = Linker.Option.captureStateLayout()
    private val errnoOffset = savedState.byteOffset(groupElement("errno"))
    private val send = Linker.nativeLinker().run {
        downcallHandle(
            defaultLookup().find("kill").orElseThrow(),
            FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT),
            Linker.Option.captureCallState("errno"),
        )
    }

    fun sendTo(target: ProcessHandle): Int {
        val pid = Math.toIntExact(target.pid())
        require(pid > 1)
        return Arena.ofConfined().use { arena ->
            val saved = arena.allocate(savedState)
            val result = send.invokeExact(saved, pid, signal.number) as Int
            if (result == 0) 0 else saved.get(JAVA_INT, errnoOffset)
        }
    }
}
