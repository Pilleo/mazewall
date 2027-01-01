package dev.mazewall.ffi

import dev.mazewall.ffi.internal.RealNativeEngine
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.ffi.memory.readInt
import dev.mazewall.ffi.memory.readIntAcquire
import dev.mazewall.ffi.memory.readLongAcquire
import dev.mazewall.ffi.memory.writeInt
import dev.mazewall.ffi.memory.writeIntRelease
import dev.mazewall.ffi.memory.writeLongRelease
import dev.mazewall.platform.syscall.Arch
import dev.mazewall.platform.syscall.Syscall
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.util.Locale
import java.util.concurrent.atomic.AtomicReference

class SeccompNewListenerGateTest {
    private val isLinux: Boolean =
        System.getProperty("os.name").lowercase(Locale.ROOT).contains("linux")

    @Test
    fun `ManagedSegment acquire and release accessors roundtrip Long and Int values`() {
        NativeArena.ofShared().use { arena ->
            val seg = arena.allocate(HANDSHAKE_BYTES, ALIGN_8)
            seg.writeLongRelease(RESULT_OFFSET, Long.MIN_VALUE)
            seg.writeIntRelease(GATE_OFFSET, HANDSHAKE_FUTEX_VAL)

            assertEquals(Long.MIN_VALUE, seg.readLongAcquire(RESULT_OFFSET))
            assertEquals(HANDSHAKE_FUTEX_VAL, seg.readIntAcquire(GATE_OFFSET))

            seg.writeLongRelease(RESULT_OFFSET, 42L)
            seg.writeIntRelease(GATE_OFFSET, 0)

            assertEquals(42L, seg.readLongAcquire(RESULT_OFFSET))
            assertEquals(0, seg.readIntAcquire(GATE_OFFSET))
        }
    }

    @Test
    fun `seccompNewListenerAndWaitGate validates segment size, platform thread, and adoptSeccompListenerFd rejects negative fd`() {
        NativeArena.ofShared().use { arena ->
            val tooSmall = arena.allocate(16L, ALIGN_8)
            assertThrows<IllegalArgumentException> {
                RealNativeEngine.seccompNewListenerAndWaitGate(
                    seccompNr = 0L,
                    mode = 0L,
                    flags = 0L,
                    progAddr = 0L,
                    futexNr = 0L,
                    handshakeSegment = tooSmall,
                    futexWaitOp = HANDSHAKE_FUTEX_OP,
                    futexExpectedVal = HANDSHAKE_FUTEX_VAL.toLong(),
                    futexBitset = HANDSHAKE_FUTEX_BITSET,
                )
            }

            val valid = arena.allocate(HANDSHAKE_BYTES, ALIGN_8)
            val unaligned = arena.allocate(HANDSHAKE_BYTES + 1L, ALIGN_8).asSlice(1L, HANDSHAKE_BYTES)
            assertThrows<IllegalArgumentException> {
                RealNativeEngine.seccompNewListenerAndWaitGate(
                    seccompNr = 0L,
                    mode = 0L,
                    flags = 0L,
                    progAddr = 0L,
                    futexNr = 0L,
                    handshakeSegment = unaligned,
                    futexWaitOp = HANDSHAKE_FUTEX_OP,
                    futexExpectedVal = HANDSHAKE_FUTEX_VAL.toLong(),
                    futexBitset = HANDSHAKE_FUTEX_BITSET,
                )
            }
            val virtualFailure = AtomicReference<Throwable?>(null)
            val vt =
                Thread.ofVirtual().start {
                    try {
                        RealNativeEngine.seccompNewListenerAndWaitGate(
                            seccompNr = 0L,
                            mode = 0L,
                            flags = 0L,
                            progAddr = 0L,
                            futexNr = 0L,
                            handshakeSegment = valid,
                            futexWaitOp = HANDSHAKE_FUTEX_OP,
                            futexExpectedVal = HANDSHAKE_FUTEX_VAL.toLong(),
                            futexBitset = HANDSHAKE_FUTEX_BITSET,
                        )
                    } catch (t: Throwable) {
                        virtualFailure.set(t)
                    }
                }
            vt.join(5_000L)
            assertTrue(virtualFailure.get() is IllegalArgumentException, "Expected IllegalArgumentException on virtual thread, got ${virtualFailure.get()}")
        }

        assertThrows<IllegalArgumentException> {
            RealNativeEngine.adoptSeccompListenerFd(-1)
        }
    }

    @Test
    fun `RealNativeEngine seccompNewListenerAndWaitGate handles error EFAULT and getpid non-blocking futex EAGAIN paths`() {
        assumeTrue(isLinux)
        val arch = Arch.current()
        val seccompNr = arch.seccompSyscallNumber.toLong()
        val getpidNr = arch[Syscall.GETPID].toLong()
        val futexNr = arch[Syscall.FUTEX].toLong()

        NativeArena.ofShared().use { arena ->
            val seg = arena.allocate(HANDSHAKE_BYTES, ALIGN_8)

            // Error branch: NULL bpf prog yields -1 / EFAULT without sleeping on futex.
            seg.writeLongRelease(RESULT_OFFSET, Long.MIN_VALUE)
            seg.writeInt(ERRNO_OFFSET, 0)
            seg.writeIntRelease(GATE_OFFSET, HANDSHAKE_FUTEX_VAL)
            RealNativeEngine.seccompNewListenerAndWaitGate(
                seccompNr = seccompNr,
                mode = NativeConstants.SECCOMP_SET_MODE_FILTER.toLong(),
                flags = NativeConstants.SECCOMP_FILTER_FLAG_NEW_LISTENER,
                progAddr = 0L,
                futexNr = futexNr,
                handshakeSegment = seg,
                futexWaitOp = HANDSHAKE_FUTEX_OP,
                futexExpectedVal = HANDSHAKE_FUTEX_VAL.toLong(),
                futexBitset = HANDSHAKE_FUTEX_BITSET,
            )
            assertEquals(-1L, seg.readLongAcquire(RESULT_OFFSET))
            assertEquals(NativeConstants.EFAULT, seg.readInt(ERRNO_OFFSET))

            // Success + futex(EAGAIN) exit branch: getpid returns pid > 0 and gateWord=0 avoids blocking.
            seg.writeLongRelease(RESULT_OFFSET, Long.MIN_VALUE)
            seg.writeInt(ERRNO_OFFSET, 0)
            seg.writeIntRelease(GATE_OFFSET, 0)
            RealNativeEngine.seccompNewListenerAndWaitGate(
                seccompNr = getpidNr,
                mode = 0L,
                flags = 0L,
                progAddr = 0L,
                futexNr = futexNr,
                handshakeSegment = seg,
                futexWaitOp = HANDSHAKE_FUTEX_OP,
                futexExpectedVal = HANDSHAKE_FUTEX_VAL.toLong(),
                futexBitset = HANDSHAKE_FUTEX_BITSET,
            )
            assertEquals(ProcessHandle.current().pid(), seg.readLongAcquire(RESULT_OFFSET))
            assertEquals(0, seg.readInt(ERRNO_OFFSET))
        }
    }

    @Test
    fun `RealNativeEngine seccompNewListenerAndWaitGate fast path and futex loop contain only allowlisted calls and zero allocations`() {
        val classBytes =
            requireNotNull(RealNativeEngine::class.java.getResourceAsStream("RealNativeEngine.class")) {
                "Could not load RealNativeEngine.class resource"
            }.use { it.readAllBytes() }
        val classModel =
            java.lang.classfile.ClassFile
                .of()
                .parse(classBytes)
        val method =
            classModel.methods().singleOrNull { it.methodName().stringValue() == "seccompNewListenerAndWaitGate" }
                ?: error("Method seccompNewListenerAndWaitGate not found on RealNativeEngine")
        val elements =
            method
                .code()
                .orElseThrow { IllegalStateException("seccompNewListenerAndWaitGate has no Code attribute") }
                .elementList()

        val labelIndex = HashMap<java.lang.classfile.Label, Int>()
        val critElemIndices = mutableListOf<Int>()
        for ((idx, el) in elements.withIndex()) {
            if (el is java.lang.classfile.instruction.LabelTarget) {
                labelIndex[el.label()] = idx
            }
            if (el is java.lang.classfile.instruction.InvokeInstruction &&
                el.owner().asInternalName() == "dev/mazewall/ffi/internal/RawHandshakeSyscallInvoker" &&
                el.name().stringValue() == "criticalSyscall3Raw"
            ) {
                critElemIndices.add(idx)
            }
        }
        assertEquals(2, critElemIndices.size, "Expected carrier fast-path and confined-fallback criticalSyscall3Raw calls, got $critElemIndices")

        val allowedInvokes =
            setOf(
                "dev/mazewall/ffi/internal/RawHandshakeSyscallInvoker.criticalSyscall3Raw",
                "dev/mazewall/ffi/memory/ErrnoSegment.getErrno-impl",
                "dev/mazewall/ffi/memory/ManagedSegmentKt.writeInt",
                "dev/mazewall/ffi/memory/ManagedSegmentKt.writeLongRelease",
                "dev/mazewall/ffi/memory/ErrnoSegment\$Companion\$CarrierErrnoSlot.setInUse:(Z)V",
                "dev/mazewall/ffi/internal/RawHandshakeSyscallInvoker.rawSyscall6",
                "dev/mazewall/ffi/memory/ManagedSegmentKt.readIntAcquire",
            )
        val setInUseKey = "dev/mazewall/ffi/memory/ErrnoSegment\$Companion\$CarrierErrnoSlot.setInUse:(Z)V"
        val criticalKey = "dev/mazewall/ffi/internal/RawHandshakeSyscallInvoker.criticalSyscall3Raw"
        val raw6Key = "dev/mazewall/ffi/internal/RawHandshakeSyscallInvoker.rawSyscall6"

        val visited = BooleanArray(elements.size)
        val worklist = ArrayDeque<Int>()
        worklist.add(critElemIndices[0])
        val reachedInvokes = linkedSetOf<String>()
        val offenders = mutableListOf<String>()

        while (worklist.isNotEmpty()) {
            val idx = worklist.removeFirst()
            if (idx !in elements.indices || visited[idx]) continue
            visited[idx] = true
            checkCfgElement(
                idx = idx,
                el = elements[idx],
                labelIndex = labelIndex,
                allowedInvokes = allowedInvokes,
                reachedInvokes = reachedInvokes,
                offenders = offenders,
                worklist = worklist,
            )
        }

        assertTrue(criticalKey in reachedInvokes, "Normal CFG did not reach $criticalKey (reached=$reachedInvokes)")
        assertTrue(setInUseKey in reachedInvokes, "Normal CFG did not reach $setInUseKey (reached=$reachedInvokes)")
        assertTrue(raw6Key in reachedInvokes, "Normal CFG did not reach $raw6Key (reached=$reachedInvokes)")
        assertTrue(offenders.isEmpty(), "Forbidden safepoint/alloc instructions in seccompNewListenerAndWaitGate normal CFG: $offenders")
    }

    private fun checkCfgElement(
        idx: Int,
        el: java.lang.classfile.CodeElement,
        labelIndex: Map<java.lang.classfile.Label, Int>,
        allowedInvokes: Set<String>,
        reachedInvokes: MutableSet<String>,
        offenders: MutableList<String>,
        worklist: ArrayDeque<Int>,
    ) {
        when (el) {
            is java.lang.classfile.instruction.NewObjectInstruction ->
                offenders.add("elem[$idx]: NEW ${el.className().asInternalName()}")
            is java.lang.classfile.instruction.NewPrimitiveArrayInstruction ->
                offenders.add("elem[$idx]: NEWARRAY ${el.typeKind()}")
            is java.lang.classfile.instruction.NewReferenceArrayInstruction ->
                offenders.add("elem[$idx]: ANEWARRAY ${el.componentType().asInternalName()}")
            is java.lang.classfile.instruction.NewMultiArrayInstruction ->
                offenders.add("elem[$idx]: MULTIANEWARRAY ${el.arrayType().asInternalName()}")
            is java.lang.classfile.instruction.InvokeDynamicInstruction ->
                offenders.add("elem[$idx]: INVOKEDYNAMIC ${el.name().stringValue()}")
            is java.lang.classfile.instruction.MonitorInstruction ->
                offenders.add("elem[$idx]: MONITOR ${el.opcode()}")
            is java.lang.classfile.instruction.ThrowInstruction ->
                offenders.add("elem[$idx]: ATHROW")
            is java.lang.classfile.instruction.InvokeInstruction -> {
                val baseKey = "${el.owner().asInternalName()}.${el.name().stringValue()}"
                val descKey = "$baseKey:${el.type().stringValue()}"
                val matchedKey = if (descKey in allowedInvokes) descKey else baseKey
                if (matchedKey !in allowedInvokes) offenders.add("elem[$idx]: DISALLOWED_INVOKE $descKey") else reachedInvokes.add(matchedKey)
                worklist.add(idx + 1)
            }
            is java.lang.classfile.instruction.BranchInstruction -> {
                worklist.add(labelIndex[el.target()] ?: error("Unresolved branch target label at elem[$idx]"))
                val op = el.opcode()
                if (op != java.lang.classfile.Opcode.GOTO && op != java.lang.classfile.Opcode.GOTO_W) worklist.add(idx + 1)
            }
            is java.lang.classfile.instruction.LookupSwitchInstruction -> {
                worklist.add(labelIndex[el.defaultTarget()] ?: error("Unresolved defaultTarget at elem[$idx]"))
                el.cases().forEach { worklist.add(labelIndex[it.target()] ?: error("Unresolved switch case target at elem[$idx]")) }
            }
            is java.lang.classfile.instruction.TableSwitchInstruction -> {
                worklist.add(labelIndex[el.defaultTarget()] ?: error("Unresolved defaultTarget at elem[$idx]"))
                el.cases().forEach { worklist.add(labelIndex[it.target()] ?: error("Unresolved switch case target at elem[$idx]")) }
            }
            is java.lang.classfile.instruction.ReturnInstruction -> Unit
            else -> worklist.add(idx + 1)
        }
    }

    private companion object {
        private const val HANDSHAKE_BYTES = 24L
        private const val ALIGN_8 = 8L
        private const val RESULT_OFFSET = 0L
        private const val ERRNO_OFFSET = 8L
        private const val GATE_OFFSET = 12L
        private const val HANDSHAKE_FUTEX_OP = 0x89L
        private const val HANDSHAKE_FUTEX_VAL = 0x5A4D_5748
        private const val HANDSHAKE_FUTEX_BITSET = 0x4D57_5453L
    }
}
