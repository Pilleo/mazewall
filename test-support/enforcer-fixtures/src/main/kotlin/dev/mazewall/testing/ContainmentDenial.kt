package dev.mazewall.testing

import dev.mazewall.enforcer.api.ContainmentViolationException
import dev.mazewall.ffi.memory.getSystemStrerror
import dev.mazewall.platform.fd.CleanupFailures
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.FileSystemException
import java.util.ArrayDeque
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.ExecutionException

/** Shared kernel-denial classification and fatal-first failure ordering helpers for tests. */
public object ContainmentDenial {
    private val execReceiptPattern = Regex("""(?:Exec|fork|vfork) failed, error: (\d+) \(([^\r\n]*)\) ?""")
    private val errnoReceiptPattern = Regex("""(?:^|[ (,])(?:error|errno)[=:]\s*(\d+)(?:,\s*([^\r\n]*)|\))?$""")
    private val denialErrnos = listOf(1, 13)

    /** Operation boundary checked when authenticating containment denials. */
    public enum class Scope {
        /** Strict filesystem operations only (never unwraps arbitrary wrappers or launch receipts). */
        FILESYSTEM_ONLY,

        /** Filesystem operations plus `ProcessBuilder` native exec launch receipts. */
        FILESYSTEM_OR_LAUNCH,

        /** General primary-chain syscall denials (file, exec, socket). */
        PRIMARY_SYSCALL,
    }

    /**
     * Walks [failure] across causes and suppressed failures without cycling, invokes [onInterrupt]
     * whenever any [InterruptedException] is reachable, and returns the prioritized [Error] or
     * [InterruptedException] merged with [failure] via [CleanupFailures.merge], or `null` if none.
     */
    public fun prioritizedExceptional(
        failure: Throwable,
        onInterrupt: () -> Unit = { Thread.currentThread().interrupt() },
    ): Throwable? {
        val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        val pending = ArrayDeque<Throwable>()
        pending.add(failure)
        var firstError: Error? = null
        var firstInterrupt: InterruptedException? = null
        while (pending.isNotEmpty()) {
            val current = pending.removeFirst()
            if (!seen.add(current)) continue
            if (current is Error && firstError == null) firstError = current
            if (current is InterruptedException && firstInterrupt == null) firstInterrupt = current
            current.cause?.let(pending::addLast)
            current.suppressed.forEach(pending::addLast)
        }
        if (firstInterrupt != null) onInterrupt()
        val chosen = firstError ?: firstInterrupt ?: return null
        return CleanupFailures.merge(chosen, failure)
    }

    public fun prioritizeFailure(
        failure: Throwable,
        onInterrupt: () -> Unit = { Thread.currentThread().interrupt() },
    ): Throwable = prioritizedExceptional(failure, onInterrupt) ?: failure

    public fun mergeFailures(
        previous: Throwable?,
        next: Throwable,
        onInterrupt: () -> Unit = { Thread.currentThread().interrupt() },
    ): Throwable =
        CleanupFailures.merge(
            previous?.let { prioritizeFailure(it, onInterrupt) },
            prioritizeFailure(next, onInterrupt),
        )

    /** Returns true only when [failure]'s primary causal chain proves containment denial under [scope]. */
    public fun hasPrimaryPermission(
        failure: Throwable?,
        scope: Scope = Scope.PRIMARY_SYSCALL,
    ): Boolean =
        when (scope) {
            Scope.FILESYSTEM_ONLY -> hasStrictOperationPermission(failure, allowLaunch = false)
            Scope.FILESYSTEM_OR_LAUNCH -> hasStrictOperationPermission(failure, allowLaunch = true)
            Scope.PRIMARY_SYSCALL -> hasPrimarySyscallPermission(failure)
        }

    public fun isPermissionDenied(
        scope: Scope = Scope.PRIMARY_SYSCALL,
        onInterrupt: () -> Unit = { Thread.currentThread().interrupt() },
        operation: () -> Any?,
    ): Boolean {
        val result = runCatching(operation)
        val failure = result.exceptionOrNull()
        if (failure != null) {
            prioritizedExceptional(failure, onInterrupt)?.let { throw it }
            if (hasPrimaryPermission(failure, scope)) return true
        }
        val _ = result.getOrThrow()
        return false
    }

    public fun requireDenied(
        scope: Scope = Scope.PRIMARY_SYSCALL,
        onInterrupt: () -> Unit = { Thread.currentThread().interrupt() },
        successMessage: String = "Operation should have been denied by containment",
        operation: () -> Any?,
    ) {
        val result = runCatching(operation)
        val failure = result.exceptionOrNull() ?: throw AssertionError(successMessage)
        prioritizedExceptional(failure, onInterrupt)?.let { throw it }
        if (!hasPrimaryPermission(failure, scope)) throw failure
    }

    public fun requireFutureDenied(
        scope: Scope = Scope.FILESYSTEM_OR_LAUNCH,
        onInterrupt: () -> Unit = { Thread.currentThread().interrupt() },
        successMessage: String = "Future operation should have been denied by containment",
        operation: () -> Any?,
    ) {
        val failure =
            try {
                val _ = operation()
                null
            } catch (execution: ExecutionException) {
                execution
            } catch (interrupted: InterruptedException) {
                interrupted
            } ?: throw AssertionError(successMessage)
        prioritizedExceptional(failure, onInterrupt)?.let { throw it }
        val cause = if (failure is ExecutionException) failure.cause else failure
        if (!hasPrimaryPermission(cause, scope)) throw failure
    }

    private fun hasStrictOperationPermission(
        failure: Throwable?,
        allowLaunch: Boolean,
    ): Boolean {
        val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var primary = failure
        // Only containment translation wrappers may unwrap arbitrary operation errors;
        // .suppressed failures never authorize a denial.
        while (primary is ContainmentViolationException) {
            if (!seen.add(primary)) return false
            val errno = primary.errno
            if (errno != null) return errno in denialErrnos
            primary = primary.cause
        }
        return when {
            primary is AccessDeniedException -> true
            primary is FileSystemException -> isKernelPermissionText(primary.reason)
            allowLaunch && primary is IOException -> isLaunchPermissionReceipt(primary)
            else -> false
        }
    }

    private fun hasPrimarySyscallPermission(failure: Throwable?): Boolean {
        val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var current = failure
        while (current != null && seen.add(current)) {
            when (current) {
                is ContainmentViolationException -> {
                    current.errno?.let { return it in denialErrnos }
                }
                is AccessDeniedException -> return true
                is FileSystemException -> return isKernelPermissionText(current.reason)
                is FileNotFoundException -> {
                    if (isNativeFileInputStreamDenial(current)) return true
                }
                is IOException -> {
                    classifyIoPermission(current)?.let { return it }
                }
            }
            current = current.cause
        }
        return false
    }

    private fun classifyIoPermission(failure: IOException): Boolean? {
        val message = failure.message ?: return null
        val execMatch = execReceiptPattern.matchEntire(message)
        if (execMatch != null) {
            val errno = execMatch.groupValues[1].toIntOrNull()
            return errno in denialErrnos && execMatch.groupValues[2] == getSystemStrerror(checkNotNull(errno))
        }
        // A ProcessBuilder filename is not native permission evidence; inspect its cause.
        if (message.startsWith("Cannot run program ")) return null
        val receipt = errnoReceiptPattern.find(message)
        if (receipt != null) {
            val errno = receipt.groupValues[1].toIntOrNull()
            val expectedText = errno?.takeIf { it in denialErrnos }?.let(::getSystemStrerror) ?: return false
            return receipt.groups[2] == null || receipt.groupValues[2] == expectedText
        }
        return if (isKernelPermissionText(message)) true else null
    }

    private fun isLaunchPermissionReceipt(outer: IOException): Boolean {
        val receipt = outer.cause as? IOException ?: return false
        val receiptText = receipt.message ?: return false
        if (receipt.cause != null) return false
        val match = execReceiptPattern.matchEntire(receiptText) ?: return false
        val errno = match.groupValues[1].toIntOrNull()
        if (errno !in denialErrnos || match.groupValues[2] != getSystemStrerror(checkNotNull(errno))) return false
        val launchText = outer.message ?: return false
        return Regex(
            """Cannot run program "[^\r\n]*"(?: \(in directory "[^\r\n]*"\))?: ${Regex.escape(receiptText)}""",
        ).matches(launchText)
    }

    private fun isNativeFileInputStreamDenial(failure: FileNotFoundException): Boolean {
        val frames = failure.stackTrace
        if (frames.size < 3) return false
        val expectedMethods =
            frames[0].className == "java.io.FileInputStream" &&
                frames[0].isNativeMethod &&
                frames[0].methodName == "open0" &&
                frames[1].className == "java.io.FileInputStream" &&
                frames[1].methodName == "open" &&
                frames[2].className == "java.io.FileInputStream" &&
                frames[2].methodName == "<init>"
        if (!expectedMethods) return false
        val message = failure.message ?: return false
        return denialErrnos.any { errno ->
            val reason = getSystemStrerror(errno)
            reason != null && message.endsWith(" ($reason)")
        }
    }

    private fun isKernelPermissionText(text: String?): Boolean {
        if (text == null) return false
        return denialErrnos.any { errno -> getSystemStrerror(errno) == text }
    }
}
