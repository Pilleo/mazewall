@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.enforcer.subprocess

import dev.mazewall.enforcer.api.ArgSegment
import dev.mazewall.enforcer.api.ArgSlot
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.ffi.Layouts
import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.readByte
import dev.mazewall.ffi.memory.readLong
import dev.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import java.net.URI
import java.nio.file.Files
import java.nio.file.Path

internal class SealedSpawnerArgValidatorTest {
    @Test
    fun `validates EnumChoice BoundedInt Token and lexical ScopedPath constraints`(
        @TempDir tempDir: Path,
    ) {
        val segments =
            listOf(
                ArgSegment.Literal("cmd"),
                ArgSegment.Slot(ArgSlot.EnumChoice("fmt", setOf("json", "yaml"))),
                ArgSegment.Slot(ArgSlot.BoundedInt("limit", 1, 10)),
                ArgSegment.Slot(ArgSlot.Token("name", "^[A-Za-z0-9_.-]+$", 16)),
                ArgSegment.Slot(ArgSlot.ScopedPath("input", tempDir, writable = false)),
            )
        val ok =
            SealedSpawnerArgValidator.resolveArgvLexical(
                segments,
                mapOf("fmt" to "json", "limit" to "5", "name" to "job_1", "input" to "sub/file.txt"),
            )
        assertEquals(listOf("cmd", "json", "5", "job_1", tempDir.resolve("sub/file.txt").normalize().toString()), ok)

        assertThrows<IllegalArgumentException> {
            SealedSpawnerArgValidator.resolveArgvLexical(segments, mapOf("fmt" to "json"))
        }
        assertThrows<IllegalArgumentException> {
            SealedSpawnerArgValidator.validateNonPathSlot(ArgSlot.EnumChoice("fmt", setOf("json")), "xml")
        }
        for (badInt in listOf("+5", "05", "11", "0", "abc")) {
            assertThrows<IllegalArgumentException> {
                SealedSpawnerArgValidator.validateNonPathSlot(ArgSlot.BoundedInt("limit", 1, 10), badInt)
            }
        }
        for (badToken in listOf("-flag", "@resp", "a/b", "a\\b", "a..b", "a:b", "too-long-token-value", "bad\u0007char")) {
            assertThrows<IllegalArgumentException> {
                SealedSpawnerArgValidator.validateNonPathSlot(ArgSlot.Token("name", "^.*$", 10), badToken)
            }
        }
        for (badRel in listOf("", "/abs", "-opt", "../escape", "sub/../x", "./dot", "a//b", "win\\sep")) {
            assertThrows<IllegalArgumentException> {
                SealedSpawnerArgValidator.validateScopedPathLexical("input", badRel)
            }
        }
    }

    @Test
    fun `kernel openat2 check enforces RESOLVE_BENEATH and RESOLVE_NO_SYMLINKS including writable leaf fallback`(
        @TempDir tempDir: Path,
    ) {
        val engine = MockNativeEngine()
        var nextFd = 30
        val recordedRelatives = mutableListOf<String>()
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success((nextFd++).toLong()) }
        engine.fileSystem.onOpenat2 = { _, relSeg, how, size ->
            assertEquals(Layouts.OPEN_HOW_SIZE, size)
            assertEquals(
                NativeConstants.RESOLVE_BENEATH or NativeConstants.RESOLVE_NO_SYMLINKS,
                how.readLong(Layouts.OPEN_HOW_RESOLVE_OFFSET),
            )
            val rel =
                buildString {
                    var idx = 0L
                    while (true) {
                        val b = relSeg.readByte(idx++)
                        if (b == 0.toByte()) break
                        append(b.toInt().toChar())
                    }
                }
            recordedRelatives.add(rel)
            if (rel == "sub/new.txt") {
                LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
            } else if (rel == "escape") {
                LinuxNative.SyscallResult.Error(NativeConstants.ELOOP, -1L)
            } else {
                LinuxNative.SyscallResult.Success((nextFd++).toLong())
            }
        }

        val roSlot = ArgSlot.ScopedPath("ro", tempDir, writable = false)
        assertEquals(
            tempDir.resolve("ok.txt").toString(),
            SealedSpawnerArgValidator.resolveScopedPathKernel(roSlot, "ok.txt", engine),
        )
        assertThrows<IllegalArgumentException> {
            SealedSpawnerArgValidator.resolveScopedPathKernel(roSlot, "escape", engine)
        }
        assertThrows<IllegalArgumentException> {
            SealedSpawnerArgValidator.resolveScopedPathKernel(roSlot, "sub/new.txt", engine)
        }

        val rwSlot = ArgSlot.ScopedPath("rw", tempDir, writable = true)
        assertEquals(
            tempDir.resolve("sub/new.txt").toString(),
            SealedSpawnerArgValidator.resolveScopedPathKernel(rwSlot, "sub/new.txt", engine),
        )
        val rootRel = tempDir.normalize().toString().removePrefix("/")
        assertEquals(
            listOf(rootRel, "ok.txt", rootRel, "escape", rootRel, "sub/new.txt", rootRel, "sub/new.txt", "sub"),
            recordedRelatives,
        )
    }

    @Test
    fun `kernel openat2 rejects non-directory writable leaf parent on ENOENT`(
        @TempDir tempDir: Path,
    ) {
        val engine = MockNativeEngine()
        var nextFd = 35
        val recordedFlags = mutableMapOf<String, Long>()
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success((nextFd++).toLong()) }
        engine.fileSystem.onOpenat2 = { _, relSeg, how, _ ->
            val rel =
                buildString {
                    var idx = 0L
                    while (true) {
                        val b = relSeg.readByte(idx++)
                        if (b == 0.toByte()) break
                        append(b.toInt().toChar())
                    }
                }
            val flags = how.readLong(Layouts.OPEN_HOW_FLAGS_OFFSET)
            recordedFlags[rel] = flags
            when (rel) {
                "file-parent/new.txt" -> LinuxNative.SyscallResult.Error(NativeConstants.ENOENT, -1L)
                "file-parent" -> {
                    val requireDir = (flags and NativeConstants.O_DIRECTORY.toLong()) != 0L
                    if (requireDir) {
                        LinuxNative.SyscallResult.Error(20, -1L) // ENOTDIR
                    } else {
                        LinuxNative.SyscallResult.Success((nextFd++).toLong())
                    }
                }
                else -> LinuxNative.SyscallResult.Success((nextFd++).toLong())
            }
        }

        val rwSlot = ArgSlot.ScopedPath("rw", tempDir, writable = true)
        assertThrows<IllegalArgumentException> {
            SealedSpawnerArgValidator.resolveScopedPathKernel(rwSlot, "file-parent/new.txt", engine)
        }
        val parentFlags = recordedFlags.getValue("file-parent")
        assertEquals(
            NativeConstants.O_DIRECTORY.toLong(),
            parentFlags and NativeConstants.O_DIRECTORY.toLong(),
        )
    }

    @Test
    fun `kernel openat2 rejects symlinked slot root ancestors`(
        @TempDir tempDir: Path,
    ) {
        val engine = MockNativeEngine()
        var nextFd = 40
        val rootRel = tempDir.normalize().toString().removePrefix("/")
        engine.fileSystem.onOpen = { _, _, _ -> LinuxNative.SyscallResult.Success((nextFd++).toLong()) }
        engine.fileSystem.onOpenat2 = { _, relSeg, _, _ ->
            val rel =
                buildString {
                    var idx = 0L
                    while (true) {
                        val b = relSeg.readByte(idx++)
                        if (b == 0.toByte()) break
                        append(b.toInt().toChar())
                    }
                }
            if (rel == rootRel) {
                LinuxNative.SyscallResult.Error(NativeConstants.ELOOP, -1L)
            } else {
                LinuxNative.SyscallResult.Success((nextFd++).toLong())
            }
        }
        val slot = ArgSlot.ScopedPath("ro", tempDir, writable = false)
        assertThrows<IllegalArgumentException> {
            SealedSpawnerArgValidator.resolveScopedPathKernel(slot, "ok.txt", engine)
        }
    }

    @Test
    fun `SealedSpawnerClasspath resolves minimal closure and rejects directories unless explicitly enabled`(
        @TempDir tempDir: Path,
    ) {
        val fakeJar = Files.writeString(tempDir.resolve("app.jar"), "jar")
        val resolved = SealedSpawnerClasspath.resolve(listOf(fakeJar, fakeJar), allowDirectoryEntries = false)
        assertEquals(listOf(fakeJar.toRealPath()), resolved)

        assertThrows<IllegalArgumentException> {
            SealedSpawnerClasspath.resolve(listOf(tempDir), allowDirectoryEntries = false)
        }
        assertEquals(
            listOf(tempDir.toRealPath()),
            SealedSpawnerClasspath.resolve(listOf(tempDir), allowDirectoryEntries = true),
        )
        assertThrows<IllegalArgumentException> {
            SealedSpawnerClasspath.uriToPath(URI.create("jar:nested:/app.jar!/BOOT-INF/classes/"), "app")
        }
    }
}
