@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.internal.testing

import dev.mazewall.kernelhound.api.BarrierArrival
import dev.mazewall.kernelhound.api.BarrierReleaseOrder
import dev.mazewall.kernelhound.api.BarrierTimeoutDiagnostics
import dev.mazewall.kernelhound.api.DiagnosticSyscallMatcher
import dev.mazewall.kernelhound.api.KernelViolation
import dev.mazewall.kernelhound.api.ObservedFdMetadata
import dev.mazewall.kernelhound.api.SyscallBarrier
import dev.mazewall.kernelhound.api.SyscallMatcher
import dev.mazewall.kernelhound.api.ViolationRule
import java.util.Locale

// @ref: docs/architecture/proposal-testing-profiler.md

/**
 * Pure ASCII diagnostic formatter for `KernelHound` violations, assertion summaries, and
 * `BarrierTimeoutException` timelines.
 */
internal object ViolationDiagnostics {
    internal const val MAX_DISPLAYED_VIOLATIONS = 10
    private const val SYNTHETIC_SYSCALL_NUMBER = -1
    private const val MAX_DISPLAYED_MISSING_PARTIES = 16
    private const val MAX_NEAR_MISS_PREVIEW_BYTES = 64
    private const val MAX_ARRIVAL_SNIPPET_BYTES = 48
    private const val MAX_HEX_PREFIX_BYTES = 16
    private const val PRINTABLE_ASCII_MIN = 0x20
    private const val PRINTABLE_ASCII_MAX = 0x7E
    private const val ASCII_TAB = 0x09
    private const val ASCII_LF = 0x0A
    private const val ASCII_CR = 0x0D
    private const val BYTE_MASK = 0xFF

    private val TOOLING_HINTS: Map<ViolationRule, String> =
        mapOf(
            ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD to
                "Use async-profiler lock profiling or JFR jdk.JavaMonitorEnter/jdk.VirtualThreadPinned for JVM lock contention attribution.",
            ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED to
                "Use async-profiler lock profiling or JFR jdk.JavaMonitorEnter for call-site lock contention attribution.",
            ViolationRule.UNOBSERVABLE_IO_URING_BYPASS to
                "seccomp_unotify cannot inspect io_uring SQE/CQE ring buffers; use eBPF tracepoints, Layer 1 ScopedProfiler, or epoll transport.",
            ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP to
                "seccomp_unotify cannot observe subsequent page-fault I/O after mmap(2); use perf/eBPF page-fault tracing or read/write syscalls.",
        )

    private val CORE_IO_HINTS: Map<ViolationRule, String> =
        mapOf(
            ViolationRule.FORBID_EXTERNAL_NETWORK to
                "Mock or stub external HTTP/TCP clients, or register an expected DB port via IoBoundarySpec.Builder.dbPorts(...).",
            ViolationRule.FORBID_DNS_LOOKUP to
                "Use numeric IP literals (e.g. 127.0.0.1) or pre-resolved endpoints instead of hostname lookups inside this scope.",
            ViolationRule.FORBID_DISK_IO to
                "Keep work in memory inside the boundary, or allow classpath JAR reads via ignoreClasspathJars(true).",
            ViolationRule.MAX_DB_ROUNDTRIPS_EXCEEDED to
                "Eliminate N+1 queries by batching statements, joining tables, or eager-fetching associations.",
            ViolationRule.MAX_DB_BYTES_EXCEEDED to
                "Select only needed columns/rows (add LIMIT or projection) and keep DB sockets open across the scope.",
            ViolationRule.MAX_ACTIVE_DB_SOCKETS_EXCEEDED to
                "Reduce distinct DB sockets touched in this scope or adjust connection pool sizing to match the limit.",
            ViolationRule.CONCURRENT_FD_SHARING to
                "Acquire a dedicated connection per logical/virtual thread instead of sharing one socket across tasks.",
            ViolationRule.ORPHANED_ASYNC_IO to
                "Await and cancel all spawned tasks/futures before returning from the scope so background I/O cannot outlive it.",
            ViolationRule.ORPHANED_SUBPROCESS to
                "Await and terminate all spawned child and grandchild processes before returning from the scope (e.g. destroyForcibly and waitFor).",
            ViolationRule.FD_LEAK_DETECTED to
                "Close every opened socket, file, or channel in a try-with-resources or Kotlin use { } block before scope exit.",
            ViolationRule.THREAD_LEAK_DETECTED to
                "Shut down created executors, timers, event loops, and background threads before closing the scope.",
            ViolationRule.NATIVE_THREAD_LEAK_DETECTED to
                "Join and terminate spawned native/OS threads (pthread_join or equivalent) before closing the scope.",
            ViolationRule.UNCLOSED_PORTAL_HANDLE to
                "Close every returned @PortalHandle in a try-with-resources or Kotlin use { } block before scope exit.",
        )

    private val EFFECT_PARITY_HINTS: Map<ViolationRule, String> =
        mapOf(
            ViolationRule.FORBID_DISK_WRITE to
                "Avoid disk writes, metadata mutations, links, or MAP_SHARED|PROT_WRITE mmaps inside a read-only boundary.",
            ViolationRule.FORBID_PROCESS_EXEC to
                "Avoid spawning external processes (execve/execveat) inside this scope, or pass forbidProcessExec(false).",
            ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC to
                "Open descriptors with O_CLOEXEC/SOCK_CLOEXEC or set FD_CLOEXEC via fcntl before executing child processes.",
            ViolationRule.FORBID_UNIX_DOMAIN_SOCKET to
                "Avoid AF_UNIX sockets and socketpair(AF_UNIX) here, or register expected DB paths via dbUnixPrefixes(...).",
            ViolationRule.FORBID_NETWORK_BIND_LISTEN to
                "Do not bind or listen on inet server sockets inside this client-only scope; start servers before entering.",
            ViolationRule.FORBID_NETWORK_ACCEPT to
                "Do not accept incoming network connections inside this scope; handle server accept outside the boundary.",
            ViolationRule.FORBID_DATAGRAM_SOCKET to
                "Use TCP (SOCK_STREAM) instead of UDP/SOCK_DGRAM sockets, or pass forbidDatagramSockets(false).",
            ViolationRule.FORBID_NATIVE_LIBRARY_LOAD to
                "Remove external native library loads outside java.home, and avoid relative or unsafe '..' paths outside java.home when opening files.",
        )

    private val PURITY_AND_RUNTIME_HINTS: Map<ViolationRule, String> =
        mapOf(
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD to
                "Offload blocking filesystem I/O off event-loop/carrier threads onto a dedicated blocking executor.",
            ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD to
                "Use a non-blocking O_NONBLOCK client or offload blocking socket calls off event-loop/carrier threads.",
            ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD to
                "Replace Thread.sleep or native nanosleep with non-blocking timers or scheduled callbacks.",
            ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD to
                "Avoid blocking poll/select on non-selector FDs inside event-loop/carrier threads; use the loop selector or offload.",
            ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD to
                "Replace contended synchronized/native monitors with lock-free structures or ReentrantLock on non-blocking threads.",
            ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED to
                "Reduce lock contention by sharding state, using LongAdder/ConcurrentHashMap, or shortening critical sections.",
            ViolationRule.INSPECTION_TIMEOUT to
                "Syscall exceeded 5 s daemon deadline and was released uninspected (fail-closed); report as a Mazewall bug.",
            ViolationRule.UNOBSERVABLE_IO_URING_BYPASS to
                "Disable io_uring in tests (e.g. Netty NIO/epoll transport) or opt in via allowIoUring(true).",
            ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP to
                "Replace file-backed mmap with read/write syscalls in tests or opt in via allowFileBackedMmap(true).",
        )

    fun remediationHint(rule: ViolationRule): String =
        when (rule) {
            ViolationRule.FORBID_EXTERNAL_NETWORK,
            ViolationRule.FORBID_DNS_LOOKUP,
            ViolationRule.FORBID_DISK_IO,
            ViolationRule.MAX_DB_ROUNDTRIPS_EXCEEDED,
            ViolationRule.MAX_DB_BYTES_EXCEEDED,
            ViolationRule.MAX_ACTIVE_DB_SOCKETS_EXCEEDED,
            ViolationRule.CONCURRENT_FD_SHARING,
            ViolationRule.ORPHANED_ASYNC_IO,
            ViolationRule.ORPHANED_SUBPROCESS,
            ViolationRule.FD_LEAK_DETECTED,
            ViolationRule.THREAD_LEAK_DETECTED,
            ViolationRule.NATIVE_THREAD_LEAK_DETECTED,
            ViolationRule.UNCLOSED_PORTAL_HANDLE,
            -> CORE_IO_HINTS.getValue(rule)
            ViolationRule.FORBID_DISK_WRITE,
            ViolationRule.FORBID_PROCESS_EXEC,
            ViolationRule.LEAKED_NON_CLOEXEC_FD_AT_EXEC,
            ViolationRule.FORBID_UNIX_DOMAIN_SOCKET,
            ViolationRule.FORBID_NETWORK_BIND_LISTEN,
            ViolationRule.FORBID_NETWORK_ACCEPT,
            ViolationRule.FORBID_DATAGRAM_SOCKET,
            ViolationRule.FORBID_NATIVE_LIBRARY_LOAD,
            -> EFFECT_PARITY_HINTS.getValue(rule)
            ViolationRule.BLOCKING_FILE_IO_ON_NONBLOCKING_THREAD,
            ViolationRule.BLOCKING_SOCKET_ON_NONBLOCKING_THREAD,
            ViolationRule.BLOCKING_SLEEP_ON_NONBLOCKING_THREAD,
            ViolationRule.BLOCKING_POLL_ON_NONBLOCKING_THREAD,
            ViolationRule.CONTENDED_FUTEX_ON_NONBLOCKING_THREAD,
            ViolationRule.FUTEX_CONTENTION_BUDGET_EXCEEDED,
            ViolationRule.INSPECTION_TIMEOUT,
            ViolationRule.UNOBSERVABLE_IO_URING_BYPASS,
            ViolationRule.UNOBSERVABLE_FILE_BACKED_MMAP,
            -> PURITY_AND_RUNTIME_HINTS.getValue(rule)
        }

    fun formatViolationReport(violation: KernelViolation): String =
        buildString {
            val isInspectionTimeout = violation.rule == ViolationRule.INSPECTION_TIMEOUT
            val isSynthetic = violation.syscallNumber == SYNTHETIC_SYSCALL_NUMBER
            append('[')
            append(violation.rule)
            append("] (")
            append(formatTimingLabel(violation, isSynthetic))
            append(")\n")
            appendViolationHeader(this, violation, isInspectionTimeout, isSynthetic)
            violation.fdMetadata?.let { fd ->
                append("  FD: ")
                append(fd)
                append('\n')
            }
            if (violation.detail.isNotEmpty()) {
                append("  Detail: ")
                append(violation.detail)
                append('\n')
            }
            StackTraceFormatter.firstUserFrame(violation.stackTrace)?.let { origin ->
                append("  Origin: ")
                append(StackTraceFormatter.formatFrame(origin))
                append('\n')
            }
            append("  Hint: ")
            append(remediationHint(violation.rule))
            append('\n')
            TOOLING_HINTS[violation.rule]?.let { tooling ->
                append("  Tooling: ")
                append(tooling)
                append('\n')
            }
            if (violation.stackTrace.isNotEmpty()) {
                append("  Stack:\n")
                for (line in StackTraceFormatter.formatStack(violation.stackTrace, indent = "    ")) {
                    append(line)
                    append('\n')
                }
            }
        }

    fun formatAssertionErrorMessage(
        scopeName: String,
        violations: List<KernelViolation>,
    ): String =
        buildString {
            append("MazewallAssertionError: ")
            append(violations.size)
            append(" kernel boundary violation(s) in scope '")
            append(scopeName)
            append('\'')
            if (violations.isEmpty()) return@buildString
            append('\n')
            append("Summary: ")
            append(formatViolationSummary(violations))
            append('\n')
            val displayed = violations.take(MAX_DISPLAYED_VIOLATIONS)
            displayed.forEachIndexed { index, violation ->
                append("  [")
                append(index + 1)
                append("] ")
                append(formatViolationReport(violation).trimEnd().replace("\n", "\n      "))
                append('\n')
            }
            val omitted = violations.size - displayed.size
            if (omitted > 0) {
                append("... and ")
                append(omitted)
                append(" more violation(s) (inspect MazewallAssertionError.violations for full list).")
            }
        }.trimEnd()

    fun formatBarrierTimeoutMessage(
        arrived: Int,
        expected: Int,
        tlsDetected: Boolean,
        diagnostics: BarrierTimeoutDiagnostics,
    ): String =
        buildString {
            appendBarrierHeader(this, arrived, expected, diagnostics)
            appendBarrierTimeline(this, arrived, expected, diagnostics)
            appendBarrierNearMisses(this, diagnostics)
            appendBarrierDiagnosis(this, arrived, expected, tlsDetected, diagnostics)
        }.trimEnd()

    fun formatFdTarget(
        fdMeta: ObservedFdMetadata?,
        pathOperand: String?,
    ): String? {
        val peer = fdMeta?.peer
        val path = pathOperand?.takeIf { it.isNotEmpty() } ?: fdMeta?.path?.takeIf { it.isNotEmpty() }
        return when {
            peer != null -> "peer=$peer"
            path != null -> "path=$path"
            else -> null
        }
    }

    fun formatNearMissPreview(bytes: ByteArray): String {
        if (bytes.isEmpty()) return "\"\" (0B)"
        val sampleLen = bytes.size.coerceAtMost(MAX_NEAR_MISS_PREVIEW_BYTES)
        val sanitized = sanitizeAscii(bytes, sampleLen)
        val asciiSuffix = if (bytes.size > MAX_NEAR_MISS_PREVIEW_BYTES) "..." else ""
        if (sanitized.nonPrintableCount == 0) {
            return "\"${sanitized.text}$asciiSuffix\" (${bytes.size}B)"
        }
        val hexLen = bytes.size.coerceAtMost(MAX_HEX_PREFIX_BYTES)
        val hex =
            (0 until hexLen).joinToString(" ") { idx ->
                "%02x".format(Locale.ROOT, bytes[idx].toInt() and BYTE_MASK)
            }
        val hexSuffix = if (bytes.size > MAX_HEX_PREFIX_BYTES) " ..." else ""
        return "ascii=\"${sanitized.text}$asciiSuffix\" hex=$hex$hexSuffix (${bytes.size}B)"
    }

    fun formatArrivalPayloadSnippet(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return null
        val sampleLen = bytes.size.coerceAtMost(MAX_ARRIVAL_SNIPPET_BYTES)
        val sanitized = sanitizeAscii(bytes, sampleLen)
        val suffix = if (bytes.size > MAX_ARRIVAL_SNIPPET_BYTES) "..." else ""
        return "${sanitized.text}$suffix"
    }

    fun describeBarrierMatcher(matcher: SyscallMatcher): String =
        if (matcher is DiagnosticSyscallMatcher) {
            matcher.describeForDiagnostics()
        } else {
            "custom SyscallMatcher (${matcher.javaClass.name})"
        }

    fun describeBarrierRelease(barrier: SyscallBarrier): String =
        when (barrier.releaseOrder) {
            BarrierReleaseOrder.SIMULTANEOUS -> "SIMULTANEOUS (timeout=${barrier.timeout.toMillis()}ms)"
            BarrierReleaseOrder.FIFO_STAGGERED ->
                "FIFO_STAGGERED(stagger=${barrier.staggerDelay.toMillis()}ms, timeout=${barrier.timeout.toMillis()}ms)"
        }

    private fun appendViolationHeader(
        sb: StringBuilder,
        violation: KernelViolation,
        isInspectionTimeout: Boolean,
        isSynthetic: Boolean,
    ) {
        when {
            isInspectionTimeout && (violation.syscallNumber >= 0 || violation.tid > 0) -> {
                sb.append("  Syscall: ").append(violation.syscallName)
                if (violation.syscallNumber >= 0) sb.append(" (#").append(violation.syscallNumber).append(')')
                if (violation.tid > 0) sb.append(" | tid=").append(violation.tid)
                sb.append('\n')
            }
            !isInspectionTimeout && !isSynthetic -> {
                val threadKind = if (violation.isVirtualThread) "virtual" else "platform"
                sb
                    .append("  Syscall: ")
                    .append(violation.syscallName)
                    .append(" (#")
                    .append(violation.syscallNumber)
                    .append(") | tid=")
                    .append(violation.tid)
                    .append(" | thread=")
                    .append(violation.threadName)
                    .append(" [")
                    .append(threadKind)
                    .append("]\n")
            }
        }
    }

    private fun formatTimingLabel(
        violation: KernelViolation,
        isSynthetic: Boolean,
    ): String =
        when {
            violation.rule == ViolationRule.INSPECTION_TIMEOUT -> "daemon deadline expired"
            isSynthetic -> "at scope close"
            violation.afterScopeClose -> "+${formatOffsetMillis(violation.offsetMillis)}ms AFTER scope closed"
            else -> "+${formatOffsetMillis(violation.offsetMillis)}ms"
        }

    private fun formatOffsetMillis(offsetMillis: Double): String = "%.1f".format(Locale.ROOT, offsetMillis)

    private fun formatViolationSummary(violations: List<KernelViolation>): String {
        val counts = LinkedHashMap<ViolationRule, Int>()
        for (violation in violations) {
            counts[violation.rule] = (counts[violation.rule] ?: 0) + 1
        }
        return counts.entries.joinToString(", ") { (rule, count) -> "$rule x$count" }
    }

    private fun appendBarrierHeader(
        sb: StringBuilder,
        arrived: Int,
        expected: Int,
        diagnostics: BarrierTimeoutDiagnostics,
    ) {
        sb.append("Only ")
        sb.append(arrived)
        sb.append(" of ")
        sb.append(expected)
        sb.append(" parties reached the syscall barrier ")
        sb.append(if (diagnostics.timedOut) "within timeout.\n" else "before the block returned.\n")
        diagnostics.matcherDescription?.let { matcherDesc ->
            sb.append("Matcher: ").append(sanitizeAsciiText(matcherDesc)).append('\n')
        }
        diagnostics.releaseDescription?.let { releaseDesc ->
            sb.append("Release: ").append(releaseDesc).append('\n')
        }
        sb.append("Outcome: ")
        if (diagnostics.timedOut) {
            sb.append("timed out after ").append(diagnostics.elapsedMillis).append("ms\n")
        } else {
            sb.append("block returned early after ").append(diagnostics.elapsedMillis).append("ms (before timeout)\n")
        }
    }

    private fun appendBarrierTimeline(
        sb: StringBuilder,
        arrived: Int,
        expected: Int,
        diagnostics: BarrierTimeoutDiagnostics,
    ) {
        sb.append("Timeline (0ms --- ").append(diagnostics.elapsedMillis).append("ms):\n")
        for (arrival in diagnostics.arrivals) {
            appendArrivalLine(sb, arrival)
        }
        if (arrived > diagnostics.arrivals.size) {
            for (partyIdx in (diagnostics.arrivals.size + 1)..arrived) {
                sb.append("  #").append(partyIdx).append("  (arrived)\n")
            }
        }
        val firstMissing = maxOf(arrived, diagnostics.arrivals.size) + 1
        val shownMissingEnd = minOf(expected, firstMissing + MAX_DISPLAYED_MISSING_PARTIES - 1)
        for (partyIdx in firstMissing..shownMissingEnd) {
            sb.append("  #").append(partyIdx).append("  (missing)\n")
        }
        if (expected > shownMissingEnd) {
            sb.append("  ... ").append(expected - shownMissingEnd).append(" more missing party/parties\n")
        }
    }

    private fun appendArrivalLine(
        sb: StringBuilder,
        arrival: BarrierArrival,
    ) {
        val threadKind = if (arrival.isVirtualThread) "virtual" else "platform"
        sb.append("  #").append(arrival.partyIndex)
        sb.append("  t=+").append(arrival.elapsedMillis).append("ms")
        sb.append("  tid=").append(arrival.tid)
        sb
            .append(" (")
            .append(arrival.threadName)
            .append(", ")
            .append(threadKind)
            .append(')')
        sb.append("  ").append(arrival.syscallName)
        arrival.target?.let { sb.append("  ").append(it) }
        arrival.matchedFrame?.let { sb.append("  [frame: ").append(it).append(']') }
        arrival.payloadSnippet?.let { sb.append("  [payload: \"").append(it).append("\"]") }
        sb.append('\n')
    }

    private fun appendBarrierNearMisses(
        sb: StringBuilder,
        diagnostics: BarrierTimeoutDiagnostics,
    ) {
        if (diagnostics.staleDrops > 0) {
            sb
                .append("Stale drops: ")
                .append(diagnostics.staleDrops)
                .append(" candidate(s) invalidated by kernel before commit (CommitStale)\n")
        }
        if (diagnostics.nonMatchingTargetWrites > 0) {
            sb
                .append("Near misses: ")
                .append(diagnostics.nonMatchingTargetWrites)
                .append(" write(s) hit target port/filter without matching\n")
            diagnostics.lastNearMissPreview?.let { preview ->
                sb.append("  last preview: ").append(preview).append('\n')
            }
            diagnostics.lastNearMissOrigin?.let { origin ->
                sb.append("  last write origin: ").append(origin).append('\n')
            }
        }
    }

    private fun appendBarrierDiagnosis(
        sb: StringBuilder,
        arrived: Int,
        expected: Int,
        tlsDetected: Boolean,
        diagnostics: BarrierTimeoutDiagnostics,
    ) {
        when {
            diagnostics.ioUringSubmissionsObserved > 0 -> {
                sb
                    .append("Diagnosis: Observed ")
                    .append(diagnostics.ioUringSubmissionsObserved)
                    .append(" io_uring submission syscall(s); seccomp_unotify cannot inspect SQE/CQE ring entries.\n")
                sb
                    .append("Hint: Switch the test transport from io_uring to epoll/NIO for barrier synchronization. ")
                    .append("Tooling: Use eBPF io_uring tracepoints or strace-equivalent ring tracing when io_uring is required.\n")
            }
            arrived == 0 &&
                diagnostics.observedCandidateSyscalls == 0 &&
                diagnostics.nonMatchingTargetWrites == 0 &&
                diagnostics.timedOut -> {
                sb
                    .append("Diagnosis: Observed 0 candidate syscalls during the barrier window ")
                    .append("(work may be pure in-memory/user-space or never reached the kernel).\n")
                sb
                    .append("Hint: Verify the scoped block actually executes the target I/O. ")
                    .append("Tooling: For pure in-memory JVM concurrency interleavings, use Lincheck or JCStress.\n")
            }
            tlsDetected && !diagnostics.isStackAwareMatcher -> {
                sb
                    .append("Diagnosis: TLS application-data ciphertext (0x17 0x03) was observed on matching sockets, ")
                    .append("preventing plaintext payload matching.\n")
                sb
                    .append("Hint: Switch to SyscallMatchers.socketWriteFromStack(port, classNamePrefix, methodName) ")
                    .append("for protocol-agnostic TLS/binary matching, and verify connection pool capacity >= ")
                    .append(expected)
                    .append(".\n")
            }
            !diagnostics.timedOut -> {
                sb
                    .append("Diagnosis: Scoped block returned normally before all ")
                    .append(expected)
                    .append(" parties arrived (")
                    .append(arrived)
                    .append('/')
                    .append(expected)
                    .append(" committed; possible missed matcher predicate or unawaited async tasks).\n")
                sb
                    .append("Hint: Await all worker threads/futures inside withBarrier { ... }, inspect the matcher/near-misses above, ")
                    .append("and ensure connection pool and carrier pool capacity >= ")
                    .append(expected)
                    .append(".\n")
                appendDotlessPrefixHint(sb, arrived, diagnostics)
            }
            arrived == 0 && diagnostics.nonMatchingTargetWrites > 0 && diagnostics.isStackAwareMatcher -> {
                sb
                    .append("Diagnosis: Observed ")
                    .append(diagnostics.nonMatchingTargetWrites)
                    .append(" write(s) on the target socket/filter, but none contained a matching Java stack frame.\n")
                sb
                    .append("Hint: Compare classNamePrefix/methodName against 'last write origin' above, ")
                    .append("ensure async workers use KernelHound.wrap(...), ")
                    .append("and verify connection pool capacity >= ")
                    .append(expected)
                    .append(".\n")
                appendDotlessPrefixHint(sb, arrived, diagnostics)
            }
            arrived == 0 && diagnostics.nonMatchingTargetWrites > 0 -> {
                sb
                    .append("Diagnosis: Observed ")
                    .append(diagnostics.nonMatchingTargetWrites)
                    .append(" write(s) on the target socket/filter, but none matched the predicate ")
                    .append("(possible binary/encoding mismatch or wrong class/method prefix).\n")
                sb
                    .append("Hint: Inspect the near-miss preview/origin above, consider SyscallMatchers.socketWriteFromStack(...) ")
                    .append("for binary or encoded protocols, and verify connection pool capacity >= ")
                    .append(expected)
                    .append(".\n")
            }
            else -> {
                sb
                    .append("Diagnosis: Barrier timed out waiting for ")
                    .append((expected - arrived).coerceAtLeast(0))
                    .append(" remaining party/parties; worker threads may be starved waiting on a connection pool or carrier.\n")
                sb
                    .append("Hint: Verify that your connection pool (e.g., HikariCP maximumPoolSize) and carrier pool ")
                    .append("have >= ")
                    .append(expected)
                    .append(" capacity so secondary threads are not blocked in user space waiting for a pooled connection.\n")
            }
        }
    }

    internal fun formatDotlessPrefixHint(dotlessPrefix: String): String =
        "Hint: classNamePrefix=\"${sanitizeAsciiText(dotlessPrefix)}\" has no package qualifier ('.'); " +
            "stack matching uses String.startsWith against fully-qualified JVM class names " +
            "(e.g. \"org.example.MyClass\") -- pass a package-qualified prefix or a Class<?> overload."

    private fun appendDotlessPrefixHint(
        sb: StringBuilder,
        arrived: Int,
        diagnostics: BarrierTimeoutDiagnostics,
    ) {
        val dotless = diagnostics.dotlessStackClassPrefix ?: return
        if (arrived == 0 && diagnostics.nonMatchingTargetWrites > 0 && diagnostics.isStackAwareMatcher) {
            sb.append(formatDotlessPrefixHint(dotless)).append('\n')
        }
    }

    private class SanitizedAscii(
        val text: String,
        val nonPrintableCount: Int,
    )

    internal fun sanitizeAsciiText(raw: String): String {
        val bytes = raw.toByteArray(Charsets.UTF_8)
        return sanitizeAscii(bytes, bytes.size).text
    }

    private fun sanitizeAscii(
        bytes: ByteArray,
        length: Int,
    ): SanitizedAscii {
        val sb = StringBuilder(length)
        var nonPrintable = 0
        for (idx in 0 until length) {
            val value = bytes[idx].toInt() and BYTE_MASK
            when (value) {
                ASCII_CR -> sb.append("\\r")
                ASCII_LF -> sb.append("\\n")
                ASCII_TAB -> sb.append("\\t")
                in PRINTABLE_ASCII_MIN..PRINTABLE_ASCII_MAX -> sb.append(value.toChar())
                else -> {
                    nonPrintable++
                    sb.append('.')
                }
            }
        }
        return SanitizedAscii(sb.toString(), nonPrintable)
    }
}
