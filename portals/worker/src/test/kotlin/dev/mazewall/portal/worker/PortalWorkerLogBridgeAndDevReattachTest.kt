package dev.mazewall.portal.worker

import dev.mazewall.portal.spi.PortalWorkerArgs
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.util.logging.Level
import java.util.logging.LogRecord

class PortalWorkerLogBridgeAndDevReattachTest {
    @Test
    fun `PortalWorkerLogBridge emits escaped flat JSON lines for JUL and System Logger`() {
        val bytes = ByteArrayOutputStream()
        val out = PrintStream(bytes, true)
        val handler = PortalWorkerLogBridge.julHandler(out)
        val record = LogRecord(Level.WARNING, "line1\n\"quoted\" {0}").apply {
            loggerName = "worker.jul"
            parameters = arrayOf("ok")
        }
        handler.publish(record)

        val finder = PortalWorkerLogBridge.JsonSystemLoggerFinder(out)
        val sysLogger = finder.getLogger("worker.sys", PortalWorkerLogBridge::class.java.module)
        sysLogger.log(System.Logger.Level.ERROR, "boom")

        val lines = bytes.toString(Charsets.UTF_8).trim().lines()
        assertEquals(2, lines.size)
        assertEquals("""{"lvl":"WARN","log":"worker.jul","msg":"line1\n\"quoted\" ok"}""", lines[0])
        assertEquals("""{"lvl":"ERROR","log":"worker.sys","msg":"boom"}""", lines[1])
    }

    @Test
    fun `PortalWorkerMain parses --log-seccomp-denials flag`() {
        val decision =
            PortalWorkerMain.parseWorkerLaunchPlan(
                arrayOf("/tmp/worker.sock", PortalWorkerArgs.LOG_SECCOMP_DENIALS),
            ) as PortalWorkerMain.WorkerLaunchDecision.Ready
        assertTrue(decision.plan.logSeccompDenials)
    }

    @Test
    fun `PortalWorkerLogBridge covers escaping, level mappings, throwables, and format parameters`() {
        val bytes = ByteArrayOutputStream()
        val out = PrintStream(bytes, true)
        val handler = PortalWorkerLogBridge.julHandler(out)
        for (lvl in listOf(Level.SEVERE, Level.WARNING, Level.INFO, Level.CONFIG, Level.FINE, Level.FINER, Level.FINEST)) {
            handler.publish(LogRecord(lvl, "m\\r\r\t\b\u000C\u0001").apply { loggerName = "jul" })
        }
        handler.publish(LogRecord(Level.INFO, "bad {unclosed").apply { parameters = arrayOf("x") })
        handler.flush()
        handler.close()

        val sysLogger =
            PortalWorkerLogBridge
                .JsonSystemLoggerFinder(out)
                .getLogger("sys", PortalWorkerLogBridge::class.java.module)
        val noBundle: java.util.ResourceBundle? = null
        for (lvl in listOf(
            System.Logger.Level.ALL,
            System.Logger.Level.TRACE,
            System.Logger.Level.DEBUG,
            System.Logger.Level.INFO,
            System.Logger.Level.WARNING,
            System.Logger.Level.ERROR,
        )) {
            sysLogger.log(lvl, noBundle, "msg", RuntimeException("cause"))
        }
        sysLogger.log(System.Logger.Level.INFO, noBundle, "fmt {0}", "v")
        sysLogger.log(System.Logger.Level.INFO, noBundle, "bad {unclosed", "v")
        sysLogger.log(System.Logger.Level.INFO, noBundle, null as String?, IllegalStateException("only-ex"))
        sysLogger.log(System.Logger.Level.OFF, "ignored")
        sysLogger.log(System.Logger.Level.OFF, noBundle, "ignored", null as Throwable?)
        sysLogger.log(System.Logger.Level.OFF, noBundle, "ignored {0}", "v")
        assertEquals("sys", sysLogger.name)
        assertFalse(sysLogger.isLoggable(System.Logger.Level.OFF))

        val lines = bytes.toString(Charsets.UTF_8).trim().lines()
        assertTrue(lines.size >= 16)
        assertTrue(lines.all { it.startsWith("{\"lvl\":\"") && it.endsWith("\"}") })
        assertTrue(PortalWorkerLogBridge.formatJsonLine("WARN", "l", "m").contains("\"WARN\""))
        assertTrue(PortalWorkerLogBridge.formatJsonLine("DEBUG", "l", "m").contains("\"DEBUG\""))
        assertTrue(PortalWorkerLogBridge.formatJsonLine("TRACE", "l", "m").contains("\"TRACE\""))
        assertTrue(PortalWorkerLogBridge.formatJsonLine("OTHER", "l", "m").contains("\"INFO\""))
    }
}
