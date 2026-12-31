package dev.mazewall.platform.daemon

import java.io.ByteArrayOutputStream
import java.io.PrintStream
import kotlin.test.Test
import kotlin.test.assertEquals

class DiagnosticSinkTest {
    @Test
    fun `formatLine preserves daemon stderr prefixes`() {
        assertEquals("[SECCOMP-DAEMON] listening", DiagnosticSink.formatLine(DiagnosticLevel.INFO, "SECCOMP-DAEMON", "listening"))
        assertEquals("[SECCOMP-DAEMON-WARN] closed", DiagnosticSink.formatLine(DiagnosticLevel.WARN, "SECCOMP-DAEMON", "closed"))
        assertEquals("[SECCOMP-DAEMON] fatal", DiagnosticSink.formatLine(DiagnosticLevel.ERROR, "SECCOMP-DAEMON", "fatal"))
    }

    @Test
    fun `custom sink captures structured level, tag, and message`() {
        val entries = mutableListOf<Triple<DiagnosticLevel, String, String>>()
        val sink = DiagnosticSink { level, tag, message -> entries += Triple(level, tag, message) }
        sink.emit(DiagnosticLevel.INFO, "TAG", "hello")
        sink.emit(DiagnosticLevel.WARN, "TAG", "careful")
        assertEquals(
            listOf(
                Triple(DiagnosticLevel.INFO, "TAG", "hello"),
                Triple(DiagnosticLevel.WARN, "TAG", "careful"),
            ),
            entries,
        )
    }

    @Test
    fun `NOOP sink accepts emissions without error`() {
        val originalErr = System.err
        val captured = ByteArrayOutputStream()
        try {
            System.setErr(PrintStream(captured, true))
            DiagnosticSink.NOOP.emit(DiagnosticLevel.ERROR, "TAG", "ignored")
        } finally {
            System.setErr(originalErr)
        }
        assertEquals(0, captured.size())
    }
}
