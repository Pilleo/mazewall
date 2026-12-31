package dev.mazewall.testing

import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.ffi.memory.getSystemStrerror
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import org.junit.jupiter.params.provider.ValueSource
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.FileSystemException
import java.util.concurrent.ExecutionException
import kotlin.test.assertFailsWith

class ContainmentDenialTest {
    @ParameterizedTest
    @EnumSource(ContainmentDenial.Scope::class)
    fun `all scopes accept AccessDeniedException and EACCES or EPERM FileSystemException`(scope: ContainmentDenial.Scope) {
        assertTrue(ContainmentDenial.hasPrimaryPermission(AccessDeniedException("denied"), scope))
        val eperm = getSystemStrerror(1)
        val eacces = getSystemStrerror(13)
        assertTrue(ContainmentDenial.hasPrimaryPermission(FileSystemException("/a", null, eperm), scope))
        assertTrue(ContainmentDenial.hasPrimaryPermission(FileSystemException("/a", null, eacces), scope))
        assertFalse(ContainmentDenial.hasPrimaryPermission(FileSystemException("/a", null, "No such file or directory"), scope))
    }

    @Test
    fun `explicit ContainmentViolationException errno short-circuits before wrapped cause`() {
        val wrongErrno = ContainmentViolationException("einval", cause = AccessDeniedException("masked"), errno = 22, syscallNr = 59)
        for (scope in ContainmentDenial.Scope.entries) {
            assertFalse(ContainmentDenial.hasPrimaryPermission(wrongErrno, scope))
        }
        val perm = ContainmentViolationException("eperm", errno = 1, syscallNr = 59)
        val access = ContainmentViolationException("eacces", errno = 13, syscallNr = 59)
        for (scope in ContainmentDenial.Scope.entries) {
            assertTrue(ContainmentDenial.hasPrimaryPermission(perm, scope))
            assertTrue(ContainmentDenial.hasPrimaryPermission(access, scope))
        }
    }

    @Test
    fun `strict filesystem scopes reject arbitrary wrappers and FileNotFoundException without native open0`() {
        val wrapped = IllegalStateException("wrapper", AccessDeniedException("/etc/passwd"))
        assertFalse(ContainmentDenial.hasPrimaryPermission(wrapped, ContainmentDenial.Scope.FILESYSTEM_ONLY))
        assertFalse(ContainmentDenial.hasPrimaryPermission(wrapped, ContainmentDenial.Scope.FILESYSTEM_OR_LAUNCH))
        assertTrue(ContainmentDenial.hasPrimaryPermission(wrapped, ContainmentDenial.Scope.PRIMARY_SYSCALL))

        val syntheticFnfe = FileNotFoundException("/tmp/secret (${getSystemStrerror(13)})")
        for (scope in ContainmentDenial.Scope.entries) {
            assertFalse(ContainmentDenial.hasPrimaryPermission(syntheticFnfe, scope))
        }
    }

    @Test
    fun `launch receipt scope requires exact ProcessBuilder wrapper and native exec error`() {
        val eacces = checkNotNull(getSystemStrerror(13))
        val eperm = checkNotNull(getSystemStrerror(1))
        val nativeExec = IOException("Exec failed, error: 13 ($eacces) ")
        val launch = IOException("Cannot run program \"/bin/echo\": Exec failed, error: 13 ($eacces) ", nativeExec)
        val dirLaunch = IOException("Cannot run program \"/bin/echo\" (in directory \"/tmp\"): Exec failed, error: 1 ($eperm)", IOException("Exec failed, error: 1 ($eperm)"))

        assertTrue(ContainmentDenial.hasPrimaryPermission(launch, ContainmentDenial.Scope.FILESYSTEM_OR_LAUNCH))
        assertTrue(ContainmentDenial.hasPrimaryPermission(dirLaunch, ContainmentDenial.Scope.FILESYSTEM_OR_LAUNCH))
        assertFalse(ContainmentDenial.hasPrimaryPermission(launch, ContainmentDenial.Scope.FILESYSTEM_ONLY))

        // Spoofed filename containing native receipt text without actual native cause is rejected in all scopes.
        val spoofed = IOException("Cannot run program \"/tmp/Exec failed, error: 13 ($eacces)\": No such file or directory")
        assertFalse(ContainmentDenial.hasPrimaryPermission(spoofed, ContainmentDenial.Scope.FILESYSTEM_OR_LAUNCH))
        assertFalse(ContainmentDenial.hasPrimaryPermission(spoofed, ContainmentDenial.Scope.PRIMARY_SYSCALL))

        // Wrong errno or extra cause inside launch receipt is rejected.
        val wrongErrno = IOException("Cannot run program \"/bin/echo\": Exec failed, error: 2 (No such file or directory)", IOException("Exec failed, error: 2 (No such file or directory)"))
        assertFalse(ContainmentDenial.hasPrimaryPermission(wrongErrno, ContainmentDenial.Scope.FILESYSTEM_OR_LAUNCH))
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "error=1",
            "failed (errno: 13)",
            "connect failed errno=13, Permission denied",
            "Operation not permitted",
            "Permission denied",
        ],
    )
    fun `primary syscall accepts kernel errno and strerror receipts`(message: String) {
        assertTrue(ContainmentDenial.hasPrimaryPermission(IOException(message), ContainmentDenial.Scope.PRIMARY_SYSCALL))
        assertFalse(ContainmentDenial.hasPrimaryPermission(IOException(message), ContainmentDenial.Scope.FILESYSTEM_ONLY))
    }

    @ParameterizedTest
    @ValueSource(
        strings = [
            "operation failed error=22",
            "unrelated 13",
            "Exec failed, error: 13 (Wrong text)",
            "error=13, Spoofed mismatch",
        ],
    )
    fun `primary syscall rejects non-denial or mismatched errno receipts`(message: String) {
        assertFalse(ContainmentDenial.hasPrimaryPermission(IOException(message), ContainmentDenial.Scope.PRIMARY_SYSCALL))
    }

    @Test
    fun `suppressed denial never authorizes a denial on primary path`() {
        val ordinary = IllegalStateException("ordinary failure")
        ordinary.addSuppressed(AccessDeniedException("suppressed"))
        for (scope in ContainmentDenial.Scope.entries) {
            assertFalse(ContainmentDenial.hasPrimaryPermission(ordinary, scope))
        }
        val thrown = assertFailsWith<IllegalStateException> { ContainmentDenial.requireDenied(scope = ContainmentDenial.Scope.PRIMARY_SYSCALL) { throw ordinary } }
        assertSame(ordinary, thrown)
    }

    @Test
    fun `prioritizedExceptional promotes fatal over interrupt and handles cyclic graphs`() {
        val a = RuntimeException("cycle a")
        val b = RuntimeException("cycle b", a)
        a.initCause(b)
        var interrupted = false
        assertNull(ContainmentDenial.prioritizedExceptional(a) { interrupted = true })
        assertFalse(interrupted)

        val interrupt = InterruptedException("cancelled")
        val fatal = AssertionError("boom")
        val root = IOException("Permission denied")
        root.addSuppressed(interrupt)
        root.addSuppressed(fatal)
        val chosen = ContainmentDenial.prioritizedExceptional(root) { interrupted = true }
        assertSame(fatal, chosen)
        assertTrue(interrupted, "Interrupted callback must fire even when an Error outranks interruption")
        assertTrue(chosen?.suppressed?.any { it === root } == true)
    }

    @Test
    fun `requireFutureDenied unwraps ExecutionException for classification while preserving exact wrapper on rejection`() {
        val eacces = checkNotNull(getSystemStrerror(13))
        val deniedFuture = ExecutionException(IOException("Cannot run program \"/bin/sh\": Exec failed, error: 13 ($eacces)", IOException("Exec failed, error: 13 ($eacces)")))
        ContainmentDenial.requireFutureDenied { throw deniedFuture }

        assertFailsWith<AssertionError> { ContainmentDenial.requireFutureDenied { "unrestricted" } }

        val unrelated = ExecutionException(IllegalStateException("unrelated future failure"))
        val observed = assertFailsWith<ExecutionException> { ContainmentDenial.requireFutureDenied { throw unrelated } }
        assertSame(unrelated, observed)
    }

    @Test
    fun `isPermissionDenied and requireDenied distinguish success denial and unrelated failures`() {
        assertFalse(ContainmentDenial.isPermissionDenied { "ok" })
        assertTrue(ContainmentDenial.isPermissionDenied { throw AccessDeniedException("denied") })
        val disk = IOException("disk failure")
        assertSame(disk, assertThrows(IOException::class.java) { ContainmentDenial.isPermissionDenied { throw disk } })

        assertFailsWith<AssertionError> { ContainmentDenial.requireDenied { "unexpected success" } }
        assertEquals(Unit, ContainmentDenial.requireDenied { throw AccessDeniedException("denied") })
    }
}
