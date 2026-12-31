package dev.mazewall.kernelhound.testing

import dev.mazewall.kernelhound.internal.testing.StackTraceFormatter
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class StackTraceFormatterTest {
    @Test
    fun `firstUserFrame skips JDK, framework, and Mazewall internal frames and preserves Test, IT, and demo classes`() {
        val mixed =
            listOf(
                StackTraceElement("sun.nio.ch.SocketDispatcher", "write0", "SocketDispatcher.java", -2),
                StackTraceElement("java.net.SocketOutputStream", "write", "SocketOutputStream.java", 150),
                StackTraceElement("org.postgresql.core.PGStream", "flush", "PGStream.java", 412),
                StackTraceElement("com.zaxxer.hikari.pool.ProxyPreparedStatement", "executeUpdate", "ProxyPreparedStatement.java", 61),
                StackTraceElement("dev.mazewall.kernelhound.internal.testing.IoBoundaryEvaluator", "execute", "IoBoundaryEvaluator.kt", 545),
                StackTraceElement("dev.mazewall.kernelhound.api.KernelHound", "assertIoBoundary", "KernelHound.kt", 88),
                StackTraceElement("com.acme.billing.WalletRepository", "debit", "WalletRepository.kt", 42),
            )
        val first = StackTraceFormatter.firstUserFrame(mixed)
        assertNotNull(first)
        assertEquals("com.acme.billing.WalletRepository", first!!.className)
        assertEquals("debit", first.methodName)

        val internalOnly = mixed.dropLast(1)
        assertNull(StackTraceFormatter.firstUserFrame(internalOnly))

        val mazewallTestFrame =
            StackTraceElement("dev.mazewall.profiler.testing.WalletBoundaryTest\$Helper", "runQuery", "WalletBoundaryTest.kt", 99)
        assertEquals(mazewallTestFrame, StackTraceFormatter.firstUserFrame(listOf(mixed[0], mazewallTestFrame)))

        val mazewallItFrame = StackTraceElement("dev.mazewall.profiler.testing.PostgresRaceIT", "verifyRace", "PostgresRaceIT.kt", 71)
        assertEquals(mazewallItFrame, StackTraceFormatter.firstUserFrame(listOf(mixed[0], mazewallItFrame)))

        val demoFrame = StackTraceElement("demo.CheckoutApp", "placeOrder", "CheckoutApp.kt", 33)
        assertEquals(demoFrame, StackTraceFormatter.firstUserFrame(listOf(mixed[0], demoFrame)))
    }

    @Test
    fun `formatStack keeps top syscall frame, folds internal runs with top 2 root packages, highlights and caps user frames`() {
        val frames =
            listOf(
                StackTraceElement("sun.nio.ch.SocketDispatcher", "write0", "SocketDispatcher.java", -2),
                StackTraceElement("java.net.SocketOutputStream", "socketWrite", "SocketOutputStream.java", 110),
                StackTraceElement("org.postgresql.core.PGStream", "flush", "PGStream.java", 412),
                StackTraceElement("com.zaxxer.hikari.pool.ProxyStatement", "execute", "ProxyStatement.java", 94),
                StackTraceElement("com.acme.WalletRepo", "updateBalance", "WalletRepo.kt", 55),
                StackTraceElement("com.acme.WalletService", "withdraw", "WalletService.kt", 28),
                StackTraceElement("dev.mazewall.kernelhound.api.KernelHound", "assertIoBoundary", "KernelHound.kt", 101),
                StackTraceElement(
                    "org.junit.jupiter.engine.descriptor.TestMethodTestDescriptor",
                    "invokeTestMethod",
                    "TestMethodTestDescriptor.java",
                    213,
                ),
            )
        val formatted = StackTraceFormatter.formatStack(frames, indent = "    ", maxUserFrames = 8)
        assertEquals(
            listOf(
                "    sun.nio.ch.SocketDispatcher.write0(Native Method)",
                "    ... 3 JDK/framework frames folded (java.net, org.postgresql)",
                "    > com.acme.WalletRepo.updateBalance(WalletRepo.kt:55)",
                "    > com.acme.WalletService.withdraw(WalletService.kt:28)",
                "    ... 2 JDK/framework frames folded (dev.mazewall, org.junit)",
            ),
            formatted,
        )

        val manyUsers =
            listOf(StackTraceElement("sun.nio.ch.Net", "connect0", "Net.java", -2)) +
                (1..5).map { idx -> StackTraceElement("com.acme.Layer$idx", "call$idx", "Layer$idx.kt", idx * 10) }
        val capped = StackTraceFormatter.formatStack(manyUsers, indent = "  ", maxUserFrames = 2)
        assertEquals(
            listOf(
                "  sun.nio.ch.Net.connect0(Native Method)",
                "  > com.acme.Layer1.call1(Layer1.kt:10)",
                "  > com.acme.Layer2.call2(Layer2.kt:20)",
                "  ... 3 more frame(s) omitted",
            ),
            capped,
        )
    }

    @Test
    fun `formatStack falls back to top 6 raw frames when zero user frames exist and returns empty for empty input`() {
        assertTrue(StackTraceFormatter.formatStack(emptyList()).isEmpty())

        val allJdk =
            (1..9).map { idx ->
                StackTraceElement("java.io.BufferedOutputStream", "write$idx", "BufferedOutputStream.java", idx)
            }
        val formatted = StackTraceFormatter.formatStack(allJdk, indent = "  ")
        assertEquals(7, formatted.size)
        assertEquals("  java.io.BufferedOutputStream.write1(BufferedOutputStream.java:1)", formatted[0])
        assertEquals("  java.io.BufferedOutputStream.write6(BufferedOutputStream.java:6)", formatted[5])
        assertEquals("  ... 3 JDK/framework frames folded (java.io)", formatted[6])
        assertTrue(formatted.none { it.startsWith("  > ") })
    }

    @Test
    fun `formatJfrFrames folds JDK and framework frames across colon and parenthesis JFR formats`() {
        val jfrFrames =
            listOf(
                "java.base/sun.nio.ch.NioSocketImpl.implWrite:414",
                "java.net.SocketOutputStream.write:150",
                "okhttp3.internal.http1.Http1ExchangeCodec.finishRequest(Http1ExchangeCodec.kt:166)",
                "org.springframework.web.client.RestTemplate.doExecute:782",
                "com.acme.PaymentClient.charge(PaymentClient.kt:48)",
                "demo.OrderFlow.checkout:19",
                "org.junit.platform.launcher.core.DefaultLauncher.execute:86",
            )
        val formatted = StackTraceFormatter.formatJfrFrames(jfrFrames, indent = "  ", maxUserFrames = 6)
        assertEquals(
            listOf(
                "  java.base/sun.nio.ch.NioSocketImpl.implWrite:414",
                "  ... 3 JDK/framework frames folded (java.net, okhttp3.internal)",
                "  > com.acme.PaymentClient.charge(PaymentClient.kt:48)",
                "  > demo.OrderFlow.checkout:19",
                "  ... 1 JDK/framework frame folded (org.junit)",
            ),
            formatted,
        )

        val internalOnlyJfr =
            (1..8).map { idx -> "java.net.Socket.write$idx:$idx" }
        val fallback = StackTraceFormatter.formatJfrFrames(internalOnlyJfr, indent = "  ")
        assertEquals(7, fallback.size)
        assertEquals("  java.net.Socket.write1:1", fallback[0])
        assertEquals("  java.net.Socket.write6:6", fallback[5])
        assertEquals("  ... 2 JDK/framework frames folded (java.net)", fallback[6])
    }

    @Test
    fun `folds Thymeleaf Jakarta Tomcat and Mazewall API wrapper frames while keeping user controller and test frames`() {
        val userFrames =
            listOf(
                StackTraceElement("sun.nio.ch.NioSocketImpl", "write", "NioSocketImpl.java", 414),
                StackTraceElement("jakarta.servlet.http.HttpServlet", "service", "HttpServlet.java", 550),
                StackTraceElement("org.apache.catalina.core.ApplicationFilterChain", "doFilter", "ApplicationFilterChain.java", 140),
                StackTraceElement("org.apache.coyote.http11.Http11Processor", "service", "Http11Processor.java", 390),
                StackTraceElement("org.thymeleaf.TemplateEngine", "process", "TemplateEngine.java", 1070),
                StackTraceElement("org.attoparser.MarkupParser", "parse", "MarkupParser.java", 120),
                StackTraceElement("jakarta.persistence.EntityManager", "find", "EntityManager.java", 1),
                StackTraceElement("jakarta.transaction.TransactionManager", "commit", "TransactionManager.java", 1),
                StackTraceElement("dev.mazewall.profiler.api.ScopePropagatingExecutorService", "execute", "KernelHound.kt", 429),
                StackTraceElement("com.acme.petclinic.OwnerController", "processUpdateOwnerForm", "OwnerController.java", 169),
            )
        assertEquals("com.acme.petclinic.OwnerController", StackTraceFormatter.firstUserFrame(userFrames)?.className)
        val formatted = StackTraceFormatter.formatStack(userFrames, indent = "  ")
        assertEquals(3, formatted.size, formatted.joinToString("\n"))
        assertEquals("  sun.nio.ch.NioSocketImpl.write(NioSocketImpl.java:414)", formatted[0])
        assertTrue(formatted[1].startsWith("  ... 8 JDK/framework frames folded ("), formatted[1])
        assertEquals("  > com.acme.petclinic.OwnerController.processUpdateOwnerForm(OwnerController.java:169)", formatted[2])
    }

    @Test
    fun `extractClassNameFromJfrFrame and formatJfrFrames fold JDK 25 hidden lambdas and SpringBootTest while keeping user lambdas`() {
        assertEquals(
            "java.lang.invoke.LambdaForm\$MH",
            StackTraceFormatter.extractClassNameFromJfrFrame("java.base/java.lang.invoke.LambdaForm\$MH/0x00007f.invoke:-1"),
        )
        assertEquals(
            "org.springframework.web.client.RestClient\$\$Lambda",
            StackTraceFormatter.extractClassNameFromJfrFrame(
                "org.springframework.web.client.RestClient\$\$Lambda/0x00000001003a4b00.apply:120",
            ),
        )
        assertEquals(
            "org.springframework.web.client.RestClient\$\$Lambda",
            StackTraceFormatter.extractClassNameFromJfrFrame(
                "spring.web/org.springframework.web.client.RestClient\$\$Lambda/0x00000001003a4b01.execute:88",
            ),
        )
        assertEquals(
            "sun.nio.ch.SocketChannelImpl",
            StackTraceFormatter.extractClassNameFromJfrFrame("java.base/sun.nio.ch.SocketChannelImpl.write(SocketChannelImpl.java:530)"),
        )
        assertEquals(
            "com.acme.OrderService\$\$Lambda",
            StackTraceFormatter.extractClassNameFromJfrFrame("com.acme.OrderService\$\$Lambda/0x0001.run:42"),
        )
        assertEquals(
            "sun.nio.ch.NioSocketImpl",
            StackTraceFormatter.extractClassNameFromJfrFrame(
                "plugin:1/java.base/sun.nio.ch.NioSocketImpl.implWrite(NioSocketImpl.java:414)",
            ),
        )
        assertEquals(
            "com.acme.OrderService",
            StackTraceFormatter.extractClassNameFromJfrFrame("plugin:1/com.acme.OrderService.save:42"),
        )

        val jfrFrames =
            listOf(
                "java.base/sun.nio.ch.SocketChannelImpl.write(SocketChannelImpl.java:530)",
                "java.base/java.lang.invoke.LambdaForm\$MH/0x00007f.invoke:-1",
                "org.springframework.web.client.RestClient\$\$Lambda/0x00000001003a4b00.apply:120",
                "spring.web/org.springframework.web.client.RestClient\$\$Lambda/0x00000001003a4b01.execute:88",
                "com.acme.OrderService\$\$Lambda/0x0001.run:42",
                "org.springframework.boot.test.context.SpringBootTest.run:10",
            )
        val formatted = StackTraceFormatter.formatJfrFrames(jfrFrames, indent = "  ")
        assertEquals(
            listOf(
                "  java.base/sun.nio.ch.SocketChannelImpl.write(SocketChannelImpl.java:530)",
                "  ... 3 JDK/framework frames folded (java.lang, org.springframework)",
                "  > com.acme.OrderService\$\$Lambda/0x0001.run:42",
                "  ... 1 JDK/framework frame folded (org.springframework)",
            ),
            formatted,
        )

        val springBootTestFrame =
            StackTraceElement("org.springframework.boot.test.context.SpringBootTest", "run", "SpringBootTest.java", 10)
        assertNull(StackTraceFormatter.firstUserFrame(listOf(springBootTestFrame)))

        val mazewallInternalTestFrame =
            StackTraceElement("dev.mazewall.kernelhound.internal.testing.SampleInternalTest", "check", "SampleInternalTest.kt", 12)
        assertEquals(mazewallInternalTestFrame, StackTraceFormatter.firstUserFrame(listOf(springBootTestFrame, mazewallInternalTestFrame)))
    }

    @Test
    fun `formatFrame and formatStack handle null fileName, non-native lineNumber -1, and top-frame USER`() {
        val unknownSource = StackTraceElement("com.acme.GeneratedProxy", "invoke", null, -1)
        val syntheticNoLine = StackTraceElement("com.acme.SyntheticCaller", "run", "SyntheticCaller.java", -1)
        val springBootTest = StackTraceElement("org.springframework.boot.test.context.SpringBootTest", "run", "SpringBootTest.java", 10)

        assertEquals("com.acme.GeneratedProxy.invoke(Unknown Source)", StackTraceFormatter.formatFrame(unknownSource))
        assertEquals("com.acme.SyntheticCaller.run(SyntheticCaller.java)", StackTraceFormatter.formatFrame(syntheticNoLine))

        val formatted = StackTraceFormatter.formatStack(listOf(unknownSource, syntheticNoLine, springBootTest), indent = "  ")
        assertEquals(
            listOf(
                "  > com.acme.GeneratedProxy.invoke(Unknown Source)",
                "  > com.acme.SyntheticCaller.run(SyntheticCaller.java)",
                "  ... 1 JDK/framework frame folded (org.springframework)",
            ),
            formatted,
        )
    }
}
