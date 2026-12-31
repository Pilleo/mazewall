package dev.mazewall.platform.lifecycle

import dev.mazewall.*
import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.memory.ManagedSegment
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream

class PrctlCommandTest {
    internal data class PrctlTestCase(
        val name: String,
        val command: PrctlCommand,
        val expectedOption: Int,
        val expectedArg2: NativeArg,
        val expectedArg3: NativeArg = NativeArg.LongArg(0L),
        val expectedArg4: NativeArg = NativeArg.LongArg(0L),
        val expectedArg5: NativeArg = NativeArg.LongArg(0L),
    ) {
        override fun toString(): String = name
    }

    companion object {
        @JvmStatic
        @JvmName("prctlTestCases")
        internal fun prctlTestCases(): Stream<PrctlTestCase> {
            val memArg = NativeArg.MemoryArg(ManagedSegment.NULL)
            return Stream.of(
                PrctlTestCase("SetNoNewPrivs(true)", PrctlCommand.SetNoNewPrivs(true), 38, NativeArg.LongArg(1L)),
                PrctlTestCase("SetNoNewPrivs(false)", PrctlCommand.SetNoNewPrivs(false), 38, NativeArg.LongArg(0L)),
                PrctlTestCase("GetNoNewPrivs", PrctlCommand.GetNoNewPrivs, 39, NativeArg.LongArg(0L)),
                PrctlTestCase("SetSeccomp(2)", PrctlCommand.SetSeccomp(2), 22, NativeArg.LongArg(2L), NativeArg.NullArg),
                PrctlTestCase("GetSeccomp", PrctlCommand.GetSeccomp, 21, NativeArg.LongArg(0L)),
                PrctlTestCase("SetName", PrctlCommand.SetName(memArg), 15, memArg),
                PrctlTestCase("GetName", PrctlCommand.GetName(memArg), 16, memArg),
                PrctlTestCase("SetMm(1)", PrctlCommand.SetMm(1), 25, NativeArg.LongArg(1L)),
                PrctlTestCase("CapAmbient(1, 2)", PrctlCommand.CapAmbient(1, 2), 47, NativeArg.LongArg(1L), NativeArg.LongArg(2L)),
                PrctlTestCase("SetPtracer(1)", PrctlCommand.SetPtracer(1), 0x59616d61, NativeArg.LongArg(1L)),
                PrctlTestCase("SetPdeathsig(9)", PrctlCommand.SetPdeathsig(9), 1, NativeArg.LongArg(9L)),
                PrctlTestCase("GetDumpable", PrctlCommand.GetDumpable, 3, NativeArg.LongArg(0L)),
                PrctlTestCase("SetDumpable(true)", PrctlCommand.SetDumpable(true), 4, NativeArg.LongArg(1L)),
                PrctlTestCase("SetDumpable(false)", PrctlCommand.SetDumpable(false), 4, NativeArg.LongArg(0L)),
            )
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("prctlTestCases")
    internal fun `verify PrctlCommand option and arguments`(testCase: PrctlTestCase) {
        assertEquals(testCase.expectedOption, testCase.command.option, "option should match")
        assertEquals(testCase.expectedArg2, testCase.command.arg2, "arg2 should match")
        assertEquals(testCase.expectedArg3, testCase.command.arg3, "arg3 should match")
        assertEquals(testCase.expectedArg4, testCase.command.arg4, "arg4 should match")
        assertEquals(testCase.expectedArg5, testCase.command.arg5, "arg5 should match")
    }

    @org.junit.jupiter.api.Test
    internal fun `data class commands expose typed constructor properties`() {
        val memArg = NativeArg.MemoryArg(ManagedSegment.NULL)
        assertEquals(true, PrctlCommand.SetNoNewPrivs(true).enabled)
        assertEquals(false, PrctlCommand.SetNoNewPrivs(false).enabled)
        val setSeccomp = PrctlCommand.SetSeccomp(2L, memArg)
        assertEquals(2L, setSeccomp.mode)
        assertEquals(memArg, setSeccomp.filter)
        assertEquals(memArg, PrctlCommand.SetName(memArg).name)
        assertEquals(memArg, PrctlCommand.GetName(memArg).buffer)
        assertEquals(9L, PrctlCommand.SetPdeathsig(9L).signal)
        assertEquals(true, PrctlCommand.SetDumpable(true).enabled)
        assertEquals(false, PrctlCommand.SetDumpable(false).enabled)
        val setMm = PrctlCommand.SetMm(1L, memArg)
        assertEquals(1L, setMm.mmOption)
        assertEquals(memArg, setMm.arg)
        val capAmbient = PrctlCommand.CapAmbient(1L, 2L)
        assertEquals(1L, capAmbient.capOption)
        assertEquals(2L, capAmbient.capability)
        assertEquals(7L, PrctlCommand.SetPtracer(7L).tracerPid)
    }

    @org.junit.jupiter.api.Test
    internal fun `getppid returns parent process identifier`() {
        val ppid = LinuxNative
            .snapshot()
            .process
            .getppid()
            .getOrThrow("getppid")
        val handleParent = ProcessHandle.current().parent().orElse(null)
        org.junit.jupiter.api.Assertions
            .assertTrue(ppid > 0L)
        if (handleParent != null) {
            assertEquals(handleParent.pid(), ppid)
        }
    }
}
