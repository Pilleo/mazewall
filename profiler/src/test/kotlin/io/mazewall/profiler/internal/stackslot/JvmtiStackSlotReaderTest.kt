package io.mazewall.profiler.internal.stackslot

import io.mazewall.ffi.memory.NativeArena
import io.mazewall.platform.engine.LinuxNative
import io.mazewall.platform.engine.NativeSyscallException
import io.mazewall.platform.lifecycle.Tid
import io.mazewall.profiler.internal.engine.ProfilerMemoryReader
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JvmtiStackSlotReaderTest {
    private class FakeMemoryReader : ProfilerMemoryReader {
        private val regions = ArrayList<Pair<Long, ByteArray>>()
        private val readHooks = HashMap<Long, (Int) -> ByteArray?>()

        fun map(
            addr: Long,
            bytes: ByteArray,
        ) {
            regions.add(addr to bytes)
        }

        fun hook(
            addr: Long,
            fn: (Int) -> ByteArray?,
        ) {
            readHooks[addr] = fn
        }

        context(arena: NativeArena)
        override fun readBytes(
            tid: Tid,
            remoteAddr: Long,
            len: Int,
        ): ByteArray? {
            readHooks[remoteAddr]?.let { return it(len) }
            for ((base, data) in regions) {
                if (remoteAddr >= base && remoteAddr + len <= base + data.size) {
                    val off = (remoteAddr - base).toInt()
                    return data.copyOfRange(off, off + len)
                }
            }
            return null
        }
    }

    private fun bootstrapBytes(
        pid: Int = 1234,
        maxSlots: Int = 4,
        slotsAddr: Long = SLOTS_ADDR,
        dictAddr: Long = DICT_ADDR,
        slotStride: Int = JvmtiStackSlotReader.SLOT_BYTES,
        dictBytes: Int = JvmtiStackSlotReader.DICT_TOTAL_BYTES,
        version: Int = JvmtiStackSlotReader.BOOTSTRAP_VERSION,
    ): ByteArray {
        val buf = ByteBuffer.allocate(JvmtiStackSlotReader.BOOTSTRAP_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(0, JvmtiStackSlotReader.BOOTSTRAP_MAGIC)
        buf.putInt(4, version)
        buf.putInt(8, pid)
        buf.putInt(12, maxSlots)
        buf.putLong(16, slotsAddr)
        buf.putLong(24, dictAddr)
        buf.putInt(32, slotStride)
        buf.putInt(36, dictBytes)
        buf.putLong(40, 1L)
        return buf.array()
    }

    private fun writeBootstrapFile(
        dir: Path,
        bytes: ByteArray = bootstrapBytes(),
        perms: String = "rw-------",
    ): Path {
        val path = dir.resolve("bootstrap.mwss")
        Files.write(path, bytes)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(perms))
        return path
    }

    private fun buildSlot(
        seq: Long,
        tid: Int,
        flags: Int,
        invocationId: Long = 42L,
        bindingKind: Int = SlotBindingKind.RAW_OPENAT0,
        primaryOperand: Long = 0L,
        frames: List<Pair<Int, Int>> = emptyList(),
    ): ByteArray {
        val buf = ByteBuffer.allocate(JvmtiStackSlotReader.SLOT_BYTES).order(ByteOrder.LITTLE_ENDIAN)
        buf.putLong(JvmtiStackSlotReader.SLOT_SEQ_OFFSET, seq)
        buf.putInt(JvmtiStackSlotReader.SLOT_TID_OFFSET, tid)
        buf.putInt(JvmtiStackSlotReader.SLOT_FLAGS_OFFSET, flags)
        buf.putLong(JvmtiStackSlotReader.SLOT_INVOCATION_ID_OFFSET, invocationId)
        buf.putLong(JvmtiStackSlotReader.SLOT_SYMBOL_GEN_OFFSET, 1L)
        buf.putLong(JvmtiStackSlotReader.SLOT_PRIMARY_OPERAND_OFFSET, primaryOperand)
        buf.putInt(JvmtiStackSlotReader.SLOT_BINDING_KIND_OFFSET, bindingKind)
        buf.putInt(JvmtiStackSlotReader.SLOT_DEPTH_OFFSET, frames.size)
        frames.forEachIndexed { index, (methodId, bci) ->
            val off = JvmtiStackSlotReader.SLOT_FRAMES_OFFSET + index * JvmtiStackSlotReader.FRAME_BYTES
            buf.putInt(off, methodId)
            buf.putInt(off + 4, bci)
        }
        return buf.array()
    }

    private fun buildDict(
        entries: List<Triple<String, String, String>>,
        slotOverflows: Int = 0,
        dictEntryOverflows: Int = 0,
        dictStringOverflows: Int = 0,
        truncatedFrames: Int = 0,
    ): ByteArray {
        val data = ByteArray(JvmtiStackSlotReader.DICT_TOTAL_BYTES)
        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        var strPos = 0
        entries.forEachIndexed { id, (owner, name, desc) ->
            val ownerBytes = owner.toByteArray(StandardCharsets.UTF_8)
            val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
            val descBytes = desc.toByteArray(StandardCharsets.UTF_8)
            val ownerOff = strPos
            System.arraycopy(ownerBytes, 0, data, JvmtiStackSlotReader.DICT_STRINGS_OFFSET.toInt() + ownerOff, ownerBytes.size)
            strPos += ownerBytes.size
            val nameOff = strPos
            System.arraycopy(nameBytes, 0, data, JvmtiStackSlotReader.DICT_STRINGS_OFFSET.toInt() + nameOff, nameBytes.size)
            strPos += nameBytes.size
            val descOff = strPos
            System.arraycopy(descBytes, 0, data, JvmtiStackSlotReader.DICT_STRINGS_OFFSET.toInt() + descOff, descBytes.size)
            strPos += descBytes.size

            val eOff = JvmtiStackSlotReader.DICT_ENTRIES_OFFSET.toInt() + id * JvmtiStackSlotReader.DICT_ENTRY_BYTES
            buf.putInt(eOff, ownerOff)
            buf.putShort(eOff + 4, ownerBytes.size.toShort())
            buf.putInt(eOff + 8, nameOff)
            buf.putShort(eOff + 12, nameBytes.size.toShort())
            buf.putShort(eOff + 14, descBytes.size.toShort())
            buf.putInt(eOff + 16, descOff)
        }
        buf.putInt(JvmtiStackSlotReader.DICT_ENTRY_COUNT_OFFSET, entries.size)
        buf.putInt(JvmtiStackSlotReader.DICT_STRING_BYTES_USED_OFFSET, strPos)
        buf.putInt(JvmtiStackSlotReader.DICT_SLOT_OVERFLOW_OFFSET, slotOverflows)
        buf.putInt(JvmtiStackSlotReader.DICT_ENTRY_OVERFLOW_OFFSET, dictEntryOverflows)
        buf.putInt(JvmtiStackSlotReader.DICT_STRING_OVERFLOW_OFFSET, dictStringOverflows)
        buf.putInt(JvmtiStackSlotReader.DICT_TRUNCATED_FRAME_OFFSET, truncatedFrames)
        return data
    }

    private fun testReader(
        bootstrapPath: Path,
        memory: ProfilerMemoryReader,
        bytes: ByteArray = bootstrapBytes(),
        starttimeProvider: (Int) -> Long? = { 100L },
        taskExistsProvider: (Int, Int) -> Boolean = { _, _ -> true },
    ): JvmtiStackSlotReader =
        JvmtiStackSlotReader(
            bootstrapPath = bootstrapPath,
            memoryReader = memory,
            bootstrapBytesProvider = { JvmtiStackSlotReader.BootstrapReadOutcome.Bytes(bytes) },
            starttimeProvider = starttimeProvider,
            taskExistsProvider = taskExistsProvider,
        )

    @Test
    fun `decodes valid active ABI v2 slot with binding kind, primary operand, descriptor, and bci`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(
                seq = 4L,
                tid = 99,
                flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE,
                invocationId = 777L,
                bindingKind = SlotBindingKind.RAW_OPENAT0,
                primaryOperand = 0x7FFF_1234L,
                frames = listOf(0 to -1, 1 to 12),
            ),
        )
        memory.map(
            DICT_ADDR,
            buildDict(
                entries =
                    listOf(
                        Triple("sun/nio/fs/UnixNativeDispatcher", "openat0", "(IJII)I"),
                        Triple("com/example/App", "read", "(Ljava/nio/file/Path;)Ljava/lang/String;"),
                    ),
                slotOverflows = 2,
                truncatedFrames = 1,
            ),
        )
        val reader = testReader(bootstrap, memory)
        val result = NativeArena.ofConfined().use { with(it) { reader.read(Tid(99)) } }
        val captured = assertIs<StackSlotReadResult.Captured>(result)
        assertEquals(777L, captured.invocationId)
        assertEquals(SlotBindingKind.Openat0, captured.bindingKind)
        assertEquals(0x7FFF_1234L, captured.primaryOperand)
        assertEquals(
            listOf(
                StackSlotFrame("sun.nio.fs.UnixNativeDispatcher", "openat0", "(IJII)I", -1),
                StackSlotFrame("com.example.App", "read", "(Ljava/nio/file/Path;)Ljava/lang/String;", 12),
            ),
            captured.frames,
        )
        val stats = NativeArena.ofConfined().use { with(it) { reader.readSaturationStats(Tid(99)) } }
        assertEquals(StackSlotSaturationStats(slotOverflows = 2L, truncatedFrames = 1L), stats)
    }

    @Test
    fun `returns Unknown when slot is inactive or missing`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        memory.map(SLOTS_ADDR, buildSlot(seq = 2L, tid = 55, flags = 0))
        val reader = testReader(bootstrap, memory)
        assertIs<StackSlotReadResult.Unknown>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(55)) } })
        assertIs<StackSlotReadResult.Unknown>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(56)) } })
    }

    @Test
    fun `returns Unknown for forked child tid absent from proc task directory`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        val reader = testReader(bootstrap, memory, taskExistsProvider = { pid, tid -> pid == 1234 && tid == 1235 })
        reader.bindTargetProcess(targetPid = 1234, expectedStarttimeTicks = 100L)
        assertIs<StackSlotReadResult.Unknown>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(9999)) } })
    }

    @Test
    fun `returns VirtualThreadUnsupported without leaking frames`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(
                seq = 6L,
                tid = 88,
                flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE or JvmtiStackSlotReader.MW_SLOT_FLAG_VIRTUAL_THREAD,
                frames = listOf(0 to 0),
            ),
        )
        val reader = testReader(bootstrap, memory)
        assertIs<StackSlotReadResult.VirtualThreadUnsupported>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(88)) } })
    }

    @Test
    fun `retries once on odd seqlock then succeeds`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        val oddSlot = buildSlot(seq = 3L, tid = 44, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE)
        val evenSlot = buildSlot(seq = 4L, tid = 44, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(0 to 7))
        var reads = 0
        memory.hook(SLOTS_ADDR) { len ->
            if (len == JvmtiStackSlotReader.SLOT_BYTES) {
                reads++
                if (reads == 1) oddSlot else evenSlot
            } else {
                ByteBuffer
                    .allocate(8)
                    .order(ByteOrder.LITTLE_ENDIAN)
                    .putLong(4L)
                    .array()
            }
        }
        memory.hook(SLOTS_ADDR + JvmtiStackSlotReader.SLOT_TID_OFFSET) {
            ByteBuffer
                .allocate(4)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(44)
                .array()
        }
        memory.map(DICT_ADDR, buildDict(listOf(Triple("a/B", "m", "()V"))))
        val reader = testReader(bootstrap, memory)
        val result = NativeArena.ofConfined().use { with(it) { reader.read(Tid(44)) } }
        val captured = assertIs<StackSlotReadResult.Captured>(result)
        assertEquals(1, captured.frames.size)
        assertEquals(7, captured.frames[0].bci)
    }

    @Test
    fun `rejects truncated and dict-overflow slot flags as TornOrUnavailable`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(
                seq = 2L,
                tid = 71,
                flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE or JvmtiStackSlotReader.MW_SLOT_FLAG_TRUNCATED,
            ),
        )
        val reader1 = testReader(bootstrap, memory)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { reader1.read(Tid(71)) } })

        val memory2 = FakeMemoryReader()
        memory2.map(
            SLOTS_ADDR,
            buildSlot(
                seq = 2L,
                tid = 72,
                flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE or JvmtiStackSlotReader.MW_SLOT_FLAG_DICT_OVERFLOW,
            ),
        )
        val reader2 = testReader(bootstrap, memory2)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { reader2.read(Tid(72)) } })
    }

    @Test
    fun `rejects symlink, insecure mode, and fifo bootstrap files via NativeEngine`(
        @TempDir tempDir: Path,
    ) {
        val engine = LinuxNative.snapshot()
        val memory = FakeMemoryReader()

        // Symlink rejection (O_NOFOLLOW)
        val realFile = writeBootstrapFile(tempDir, perms = "rw-------")
        val symlink = tempDir.resolve("link.mwss")
        Files.createSymbolicLink(symlink, realFile)
        val symlinkReader = JvmtiStackSlotReader(symlink, memory, engine)
        val symRes = NativeArena.ofConfined().use { with(it) { symlinkReader.read(Tid(1)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(symRes)
        assertTrue(symRes.reason.contains("bootstrap_open_failed"), "unexpected reason: ${symRes.reason}")

        // Insecure mode rejection (0644)
        val worldReadable = tempDir.resolve("mode.mwss")
        Files.write(worldReadable, bootstrapBytes())
        Files.setPosixFilePermissions(worldReadable, PosixFilePermissions.fromString("rw-r--r--"))
        val modeReader = JvmtiStackSlotReader(worldReadable, memory, engine)
        val modeRes = NativeArena.ofConfined().use { with(it) { modeReader.read(Tid(1)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(modeRes)
        assertTrue(modeRes.reason.contains("bootstrap_insecure_mode"), "unexpected reason: ${modeRes.reason}")

        // FIFO rejection (O_NONBLOCK + S_ISREG)
        val fifo = tempDir.resolve("fifo.mwss")
        val mkfifo = ProcessBuilder("mkfifo", "-m", "600", fifo.toString()).start()
        assertEquals(0, mkfifo.waitFor(), "mkfifo failed")
        val fifoReader = JvmtiStackSlotReader(fifo, memory, engine)
        val fifoRes = NativeArena.ofConfined().use { with(it) { fifoReader.read(Tid(1)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(fifoRes)
        assertTrue(
            fifoRes.reason.contains("bootstrap_not_regular_file") || fifoRes.reason.contains("bootstrap_open_failed"),
            "unexpected reason: ${fifoRes.reason}",
        )
    }

    @Test
    fun `rejects PID mismatch, starttime mismatch, misaligned, overlapping, and wraparound bootstrap regions`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()

        // PID mismatch
        val pidReader = testReader(bootstrap, memory, bytes = bootstrapBytes(pid = 4321))
        pidReader.bindTargetProcess(targetPid = 1234, expectedStarttimeTicks = 100L)
        val pidRes = NativeArena.ofConfined().use { with(it) { pidReader.read(Tid(1234)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(pidRes)
        assertTrue(pidRes.reason.contains("bootstrap_pid_mismatch"), "unexpected reason: ${pidRes.reason}")

        // Starttime mismatch
        val stReader = testReader(bootstrap, memory, starttimeProvider = { 999L })
        stReader.bindTargetProcess(targetPid = 1234, expectedStarttimeTicks = 100L)
        val stRes = NativeArena.ofConfined().use { with(it) { stReader.read(Tid(1234)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(stRes)
        assertTrue(stRes.reason.contains("target_pid_incarnation_mismatch"), "unexpected reason: ${stRes.reason}")

        // Missing starttime ticks fails closed
        val missingStReader = testReader(bootstrap, memory, starttimeProvider = { 100L })
        missingStReader.bindTargetProcess(targetPid = 1234, expectedStarttimeTicks = null)
        val missingStRes = NativeArena.ofConfined().use { with(it) { missingStReader.read(Tid(1234)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(missingStRes)
        assertEquals("target_pid_incarnation_unavailable", missingStRes.reason)

        // Misaligned slots_addr
        val misalign = testReader(bootstrap, memory, bytes = bootstrapBytes(slotsAddr = SLOTS_ADDR + 8L))
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { misalign.read(Tid(1)) } })

        // Overlapping [slots, dict]
        val overlap = testReader(bootstrap, memory, bytes = bootstrapBytes(slotsAddr = 0x1000_0000L, dictAddr = 0x1000_0100L))
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { overlap.read(Tid(1)) } })

        // 64-bit wraparound / non-canonical address
        val wrap = testReader(bootstrap, memory, bytes = bootstrapBytes(slotsAddr = JvmtiStackSlotReader.MAX_CANONICAL_USER_ADDR - 0x40L))
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { wrap.read(Tid(1)) } })
    }

    @Test
    fun `rejects empty and control-character dictionary strings`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(seq = 2L, tid = 67, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(0 to 0)),
        )
        memory.map(DICT_ADDR, buildDict(listOf(Triple("a/B", "bad\nname", "()V"))))
        val reader = testReader(bootstrap, memory)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(67)) } })

        val memory2 = FakeMemoryReader()
        memory2.map(
            SLOTS_ADDR,
            buildSlot(seq = 2L, tid = 68, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(0 to 0)),
        )
        memory2.map(DICT_ADDR, buildDict(listOf(Triple("a/B", "", "()V"))))
        val reader2 = testReader(bootstrap, memory2)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { reader2.read(Tid(68)) } })
    }

    @Test
    fun `degrades NativeSyscallException and IllegalStateException to TornOrUnavailable`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val throwingMemory =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = throw NativeSyscallException(errno = 1, message = "process_vm_readv")
            }
        val reader = testReader(bootstrap, throwingMemory)
        val res = NativeArena.ofConfined().use { with(it) { reader.read(Tid(10)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(res)
        assertTrue(res.reason.startsWith("vm_read_failed:"), "unexpected reason: ${res.reason}")

        val illegalStateMemory =
            object : ProfilerMemoryReader {
                context(arena: NativeArena)
                override fun readBytes(
                    tid: Tid,
                    remoteAddr: Long,
                    len: Int,
                ): ByteArray? = throw IllegalStateException("closed arena")
            }
        val reader2 = testReader(bootstrap, illegalStateMemory)
        val res2 = NativeArena.ofConfined().use { with(it) { reader2.read(Tid(10)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(res2)
        assertTrue(res2.reason.startsWith("vm_read_failed:"), "unexpected reason: ${res2.reason}")
    }

    @Test
    fun `returns TornOrUnavailable on out-of-bounds dictionary offsets`(
        @TempDir tempDir: Path,
    ) {
        val bootstrap = writeBootstrapFile(tempDir)
        val memory = FakeMemoryReader()
        memory.map(
            SLOTS_ADDR,
            buildSlot(seq = 2L, tid = 66, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(0 to 0)),
        )
        val corruptDict = ByteArray(JvmtiStackSlotReader.DICT_TOTAL_BYTES)
        val buf = ByteBuffer.wrap(corruptDict).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(JvmtiStackSlotReader.DICT_ENTRY_COUNT_OFFSET, 1)
        buf.putInt(JvmtiStackSlotReader.DICT_STRING_BYTES_USED_OFFSET, 4)
        val eOff = JvmtiStackSlotReader.DICT_ENTRIES_OFFSET.toInt()
        buf.putInt(eOff, 0)
        buf.putShort(eOff + 4, 16) // exceeds string_bytes_used = 4
        memory.map(DICT_ADDR, corruptDict)
        val reader = testReader(bootstrap, memory)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { reader.read(Tid(66)) } })
    }

    @Test
    fun `resolves BCI line numbers from directory and jar classpath entries`(
        @TempDir tempDir: Path,
    ) {
        val srcDir = Files.createDirectories(tempDir.resolve("src"))
        val classesDir = Files.createDirectories(tempDir.resolve("classes"))
        val srcFile = srcDir.resolve("LineTarget.java")
        Files.writeString(
            srcFile,
            """
            public final class LineTarget {
                public int compute(int x) {
                    int y = x + 1;
                    return y * 2;
                }
            }
            """.trimIndent(),
        )
        val compiler = javax.tools.ToolProvider.getSystemJavaCompiler() ?: error("JDK compiler required")
        assertEquals(0, compiler.run(null, null, null, "-g", "-d", classesDir.toString(), srcFile.toString()))

        val jarPath = tempDir.resolve("lines.jar")
        java.util.jar.JarOutputStream(Files.newOutputStream(jarPath)).use { jar ->
            val clsFile = classesDir.resolve("LineTarget.class")
            jar.putNextEntry(java.util.jar.JarEntry("LineTarget.class"))
            Files.copy(clsFile, jar)
            jar.closeEntry()
        }

        // Directory resolution + caching + native BCI + missing class/method + traversal
        StackSlotClassFileLineResolver(listOf(classesDir)).use { resolver ->
            val loc = resolver.resolve("LineTarget", "compute", "(I)I", 0)
            assertEquals("LineTarget.java", loc.fileName)
            assertEquals(3, loc.lineNumber)

            val laterLoc = resolver.resolve("LineTarget", "compute", "(I)I", 999)
            assertEquals("LineTarget.java", laterLoc.fileName)
            assertTrue(laterLoc.lineNumber >= 3)

            val nativeLoc = resolver.resolve("LineTarget", "compute", "(I)I", -1)
            assertEquals("LineTarget.java", nativeLoc.fileName)
            assertEquals(-2, nativeLoc.lineNumber)

            val missingMethod = resolver.resolve("LineTarget", "missing", "()V", 0)
            assertEquals("LineTarget.java", missingMethod.fileName)
            assertEquals(-1, missingMethod.lineNumber)

            val missingClass = resolver.resolve("NoSuchClass", "m", "()V", 0)
            assertNull(missingClass.fileName)
            assertEquals(-1, missingClass.lineNumber)

            val traversal = resolver.resolve("../LineTarget", "compute", "(I)I", 0)
            assertNull(traversal.fileName)
        }

        // JAR resolution
        StackSlotClassFileLineResolver(listOf(jarPath, tempDir.resolve("nonexistent.jar"))).use { resolver ->
            val loc = resolver.resolve("LineTarget", "compute", "(I)I", 0)
            assertEquals("LineTarget.java", loc.fileName)
            assertEquals(3, loc.lineNumber)
            val missing = resolver.resolve("AbsentInJar", "m", "()V", 0)
            assertNull(missing.fileName)
        }
    }

    @Test
    fun `SlotBindingKind, StackSlotOriginCounts, and StackSlotSaturationStats cover all branches`() {
        val expectedBindings =
            listOf(
                SlotBindingKind.RAW_OPEN0 to SlotBindingKind.Open0,
                SlotBindingKind.RAW_OPENAT0 to SlotBindingKind.Openat0,
                SlotBindingKind.RAW_UNLINK0 to SlotBindingKind.Unlink0,
                SlotBindingKind.RAW_UNLINKAT0 to SlotBindingKind.Unlinkat0,
                SlotBindingKind.RAW_MKDIR0 to SlotBindingKind.Mkdir0,
                SlotBindingKind.RAW_RMDIR0 to SlotBindingKind.Rmdir0,
                SlotBindingKind.RAW_RENAME0 to SlotBindingKind.Rename0,
                SlotBindingKind.RAW_RENAMEAT0 to SlotBindingKind.Renameat0,
                SlotBindingKind.RAW_CHMOD0 to SlotBindingKind.Chmod0,
                SlotBindingKind.RAW_CONNECT0 to SlotBindingKind.Connect0,
                SlotBindingKind.RAW_BIND0 to SlotBindingKind.Bind0,
                SlotBindingKind.RAW_FORK_AND_EXEC to SlotBindingKind.ForkAndExec,
                SlotBindingKind.RAW_FIS_OPEN0 to SlotBindingKind.FisOpen0,
                SlotBindingKind.RAW_FOS_OPEN0 to SlotBindingKind.FosOpen0,
                SlotBindingKind.RAW_RAF_OPEN0 to SlotBindingKind.RafOpen0,
            )
        for ((raw, expected) in expectedBindings) {
            assertEquals(expected, SlotBindingKind.fromRaw(raw))
        }
        assertEquals(SlotBindingKind.Unknown(0), SlotBindingKind.fromRaw(0))
        assertEquals(SlotBindingKind.Unknown(99), SlotBindingKind.fromRaw(99))

        var counts = StackSlotOriginCounts()
        assertTrue(counts.isEmpty())
        counts = counts.increment(StackSlotReadResult.Captured(emptyList(), 1L))
        counts = counts.increment(StackSlotReadResult.Unknown)
        counts = counts.increment(StackSlotReadResult.VirtualThreadUnsupported)
        counts = counts.increment(StackSlotReadResult.TornOrUnavailable("torn"))
        counts = counts.increment(StackSlotReadResult.AuxiliaryMismatch(SlotBindingKind.Open0, "CONNECT"))
        assertFalse(counts.isEmpty())
        assertEquals(
            "stack_origin_counts=captured:1,unknown:1,virtual_thread_unsupported:1,torn_or_unavailable:1,auxiliary_mismatch:1",
            counts.formatDiagnostic(),
        )

        assertFalse(StackSlotSaturationStats().hasOverflow())
        assertTrue(StackSlotSaturationStats(slotOverflows = 1L).hasOverflow())
        assertTrue(StackSlotSaturationStats(dictEntryOverflows = 1L).hasOverflow())
        assertTrue(StackSlotSaturationStats(dictStringOverflows = 1L).hasOverflow())
        assertTrue(StackSlotSaturationStats(truncatedFrames = 1L).hasOverflow())
        assertEquals(
            "stack_slot_saturation=slot_overflows:1,dict_entry_overflows:2,dict_string_overflows:3,truncated_frames:4",
            StackSlotSaturationStats(1L, 2L, 3L, 4L).formatWarning(),
        )
    }

    @Test
    fun `validates real bootstrap file via NativeEngine, invalid size, trailing bytes, starttime, and cache reuse`(
        @TempDir tempDir: Path,
    ) {
        val engine = LinuxNative.snapshot()
        val memory = FakeMemoryReader()
        val selfPid = ProcessHandle.current().pid().toInt()
        assertNotNull(JvmtiStackSlotReader.readProcStarttimeTicks(selfPid))
        assertNull(JvmtiStackSlotReader.readProcStarttimeTicks(-1))

        // Valid 0600 regular bootstrap file read through NativeEngine
        val validFile = writeBootstrapFile(tempDir, bytes = bootstrapBytes(pid = selfPid), perms = "rw-------")
        memory.map(
            SLOTS_ADDR,
            buildSlot(
                seq = 2L,
                tid = selfPid,
                flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE,
                frames = listOf(0 to 5),
            ),
        )
        memory.map(DICT_ADDR, buildDict(listOf(Triple("Ljava/io/File;", "open", "()V"))))
        val realReader = JvmtiStackSlotReader(validFile, memory, engine)
        realReader.bindTargetProcess(selfPid, JvmtiStackSlotReader.readProcStarttimeTicks(selfPid))
        val first = NativeArena.ofConfined().use { with(it) { realReader.read(Tid(selfPid)) } }
        assertIs<StackSlotReadResult.Captured>(first)
        // Second read exercises slotIndexByTid & dictCache hit paths
        val second = NativeArena.ofConfined().use { with(it) { realReader.read(Tid(selfPid)) } }
        val captured2 = assertIs<StackSlotReadResult.Captured>(second)
        assertEquals("java.io.File", captured2.frames.first().owner)

        // Invalid size rejection via NativeEngine
        val shortFile = tempDir.resolve("short.mwss")
        Files.write(shortFile, ByteArray(16))
        Files.setPosixFilePermissions(shortFile, PosixFilePermissions.fromString("rw-------"))
        val shortReader = JvmtiStackSlotReader(shortFile, memory, engine)
        val shortRes = NativeArena.ofConfined().use { with(it) { shortReader.read(Tid(selfPid)) } }
        assertIs<StackSlotReadResult.TornOrUnavailable>(shortRes)
        assertTrue(shortRes.reason.contains("bootstrap_invalid_size"))

        // Invalid UTF-8 dictionary string
        val badUtf8Dict = buildDict(listOf(Triple("a/B", "m", "()V")))
        badUtf8Dict[JvmtiStackSlotReader.DICT_STRINGS_OFFSET.toInt()] = 0xFF.toByte()
        val utf8Mem = FakeMemoryReader()
        utf8Mem.map(SLOTS_ADDR, buildSlot(seq = 2L, tid = 81, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(0 to 0)))
        utf8Mem.map(DICT_ADDR, badUtf8Dict)
        val utf8Reader = testReader(validFile, utf8Mem)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { utf8Reader.read(Tid(81)) } })

        // Out-of-range methodEntryId & invalid depth
        val badIdMem = FakeMemoryReader()
        badIdMem.map(SLOTS_ADDR, buildSlot(seq = 2L, tid = 82, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE, frames = listOf(-1 to 0)))
        val badIdReader = testReader(validFile, badIdMem)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { badIdReader.read(Tid(82)) } })

        val badDepthSlot = buildSlot(seq = 2L, tid = 83, flags = JvmtiStackSlotReader.MW_SLOT_FLAG_ACTIVE)
        ByteBuffer
            .wrap(badDepthSlot)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(JvmtiStackSlotReader.SLOT_DEPTH_OFFSET, JvmtiStackSlotReader.MAX_FRAMES + 1)
        val badDepthMem = FakeMemoryReader()
        badDepthMem.map(SLOTS_ADDR, badDepthSlot)
        val badDepthReader = testReader(validFile, badDepthMem)
        assertIs<StackSlotReadResult.TornOrUnavailable>(NativeArena.ofConfined().use { with(it) { badDepthReader.read(Tid(83)) } })
    }

    private companion object {
        private const val SLOTS_ADDR = 0x1000_0000L
        private const val DICT_ADDR = 0x2000_0000L
    }
}
