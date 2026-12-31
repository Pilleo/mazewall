package dev.mazewall.ffi.internal

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.LinuxNative
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledOnOs
import org.junit.jupiter.api.condition.OS
import org.junit.jupiter.api.io.TempDir
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.UserDefinedFileAttributeView
import kotlin.test.assertEquals
import kotlin.test.assertFalse

@EnabledOnOs(OS.LINUX)
class ExtendedAttributeTest {
    @TempDir
    lateinit var root: Path

    @Test
    fun `engines without extended attribute capability fail explicitly unsupported`() {
        NativeArena.ofConfined().use { arena ->
            val path = arena.allocateFrom(root.resolve("owned.tmp").toString())
            val name = arena.allocateFrom("system.posix_acl_access")
            val mockFs = dev.mazewall.enforcer.api
                .MockNativeFileSystem()
            val result = mockFs.removeExtendedAttribute(path, name)
            assertEquals(NativeConstants.ENOSYS, (result as LinuxNative.SyscallResult.Error<*>).errno)
            val sizeResult = mockFs.getExtendedAttributeSize(path, name)
            assertEquals(NativeConstants.ENOSYS, (sizeResult as LinuxNative.SyscallResult.Error<*>).errno)
        }
    }

    @Test
    fun `native removal clears attribute and captures absent and missing path errno`() {
        val file = Files.createTempFile(root, "xattr", ".tmp")
        val view = Files.getFileAttributeView(file, UserDefinedFileAttributeView::class.java)
        view.write("mazewall-test", ByteBuffer.wrap(byteArrayOf(1)))
        NativeArena.ofConfined().use { arena ->
            val path = arena.allocateFrom(file.toString())
            val name = arena.allocateFrom("user.mazewall-test")
            assertEquals(
                1L,
                RealNativeEngine.fileSystem.getExtendedAttributeSize(path, name).getOrThrow("get xattr size"),
            )
            assertEquals(0L, RealNativeEngine.fileSystem.removeExtendedAttribute(path, name).getOrThrow("remove xattr"))
            assertFalse(view.list().contains("mazewall-test"))
            assertEquals(
                NativeConstants.ENODATA,
                (RealNativeEngine.fileSystem.getExtendedAttributeSize(path, name) as LinuxNative.SyscallResult.Error<*>).errno,
            )
            assertEquals(
                NativeConstants.ENODATA,
                (RealNativeEngine.fileSystem.removeExtendedAttribute(path, name) as LinuxNative.SyscallResult.Error<*>).errno,
            )
            Files.delete(file)
            assertEquals(
                NativeConstants.ENOENT,
                (RealNativeEngine.fileSystem.getExtendedAttributeSize(path, name) as LinuxNative.SyscallResult.Error<*>).errno,
            )
            assertEquals(
                NativeConstants.ENOENT,
                (RealNativeEngine.fileSystem.removeExtendedAttribute(path, name) as LinuxNative.SyscallResult.Error<*>).errno,
            )
        }
    }
}
