package dev.mazewall.enforcer.api.execution

import dev.mazewall.enforcer.internal.execution.PreparedRetirement
import dev.mazewall.ffi.enforcer.internal.PreparedPath
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.ResourceRetirement
import dev.mazewall.platform.lifecycle.Deadline
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PreparedRetirementTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `release actor is authorized only during its own callback`() {
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val observed = AtomicReference<Boolean>()
        lateinit var retirement: PreparedRetirement
        retirement = PreparedRetirement("retirement-actor-check", {}, {
            observed.set(retirement.isCurrentReleaseActor())
            entered.countDown()
            check(resume.await(3, TimeUnit.SECONDS))
        }, { throw it })
        assertFalse(retirement.isCurrentReleaseActor())
        retirement.start()
        try {
            retirement.request()
            assertTrue(entered.await(3, TimeUnit.SECONDS))
            assertTrue(observed.get())
            assertFalse(retirement.isCurrentReleaseActor())
        } finally {
            resume.countDown()
            retirement.await(Deadline.afterDuration(Duration.ofSeconds(3)))
        }
        assertTrue(retirement.finished())
        assertFalse(retirement.isCurrentReleaseActor())
    }

    @Test
    fun `unstarted rollback authorizes only its original bootstrap during callback`() {
        val observed = AtomicReference<Boolean>()
        lateinit var retirement: PreparedRetirement
        retirement = PreparedRetirement("retirement-unstarted-actor", {}, {
            observed.set(retirement.isCurrentReleaseActor())
        }, { throw it })
        assertFalse(retirement.isCurrentReleaseActor())
        retirement.releaseUnstarted()
        assertTrue(observed.get())
        assertFalse(retirement.isCurrentReleaseActor())
    }

    @Test
    fun `deadline retains real descriptor until physical worker and stalled validation finish despite cleanup interruption`() {
        val pin = PreparedPath.open(Files.writeString(directory.resolve("resource"), "data"), LinuxNative.snapshot())
        val workerRelease = CountDownLatch(1)
        val validationEntered = CountDownLatch(1)
        val validationRelease = CountDownLatch(1)
        val monitor = Any()
        val worker = Thread.ofPlatform().start { workerRelease.await() }
        val validator = Thread.ofPlatform().start {
            synchronized(monitor) {
                pin.validate()
                validationEntered.countDown()
                validationRelease.await()
            }
        }
        val failure = AtomicReference<Throwable?>()
        val name = "prepared-retirement-real-fd-${pin.descriptor.value}"
        val retirement = PreparedRetirement(name, { worker.join() }, { synchronized(monitor) { pin.retire() } }, { failure.set(it) })
        retirement.start()
        try {
            assertTrue(validationEntered.await(2, TimeUnit.SECONDS))
            retirement.request()
            retirement.await(Deadline.afterDuration(Duration.ofMillis(20)))
            assertFalse(retirement.finished())
            assertTrue(pin.descriptor.isLiveForIo())
            workerRelease.countDown()
            worker.join(2000)
            Thread
                .getAllStackTraces()
                .keys
                .single { it.name == name }
                .interrupt()
            retirement.await(Deadline.afterDuration(Duration.ofMillis(20)))
            assertFalse(retirement.finished())
            assertTrue(pin.descriptor.isLiveForIo())
        } finally {
            workerRelease.countDown()
            validationRelease.countDown()
            worker.join(2000)
            validator.join(2000)
            retirement.await(Deadline.afterDuration(Duration.ofSeconds(3)))
        }
        assertTrue(retirement.finished())
        assertFalse(pin.descriptor.isLiveForIo())
        assertNull(failure.get())
    }

    @Test
    fun `fatal cleanup remains primary after independent genuine descriptors all retire`() {
        val first = PreparedPath.open(Files.writeString(directory.resolve("first"), "one"), LinuxNative.snapshot())
        val second = PreparedPath.open(Files.writeString(directory.resolve("second"), "two"), LinuxNative.snapshot())
        val ordinary = IllegalStateException("first close outcome")
        val fatal = AssertionError("second fatal close outcome")
        val observed = AtomicReference<Throwable?>()
        val uncaught = AtomicReference<Throwable?>()
        val name = "prepared-retirement-fatal-${first.descriptor.value}"
        val retirement = PreparedRetirement(name, {}, {
            val fold = ResourceRetirement()
            fold.attempt {
                first.retire()
                throw ordinary
            }
            fold.attempt {
                second.retire()
                throw fatal
            }
            fold.finish()
        }, { observed.set(it) })
        retirement.start()
        Thread
            .getAllStackTraces()
            .keys
            .single { it.name == name }
            .uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, error -> uncaught.set(error) }
        retirement.request()
        retirement.await(Deadline.afterDuration(Duration.ofSeconds(3)))
        assertTrue(retirement.finished())
        assertFalse(first.descriptor.isLiveForIo())
        assertFalse(second.descriptor.isLiveForIo())
        assertTrue(observed.get() === fatal)
        assertTrue(uncaught.get() === fatal)
        assertTrue(fatal.suppressed.any { it === ordinary })
        val terminal = requireNotNull(retirement.outcome())
        assertTrue(terminal.releaseAttempted)
        assertTrue(terminal.failure === fatal, "Atomic physical-end publication must retain the exact fatal outcome")
    }

    @Test
    fun `physical wait abort publishes failure without pretending genuine resource was released`() {
        val pin = PreparedPath.open(Files.writeString(directory.resolve("unreleased"), "data"), LinuxNative.snapshot())
        val failure = IllegalStateException("physical worker wait aborted")
        val recorded = AtomicReference<Throwable?>()
        val retirement = PreparedRetirement("prepared-retirement-abort-${pin.descriptor.value}", { throw failure }, { pin.retire() }, { recorded.set(it) })
        retirement.start()
        try {
            retirement.request()
            retirement.await(Deadline.afterDuration(Duration.ofSeconds(3)))
            assertFalse(retirement.finished())
            val terminal = requireNotNull(retirement.outcome())
            assertFalse(terminal.releaseAttempted)
            assertTrue(terminal.failure === failure)
            assertTrue(recorded.get() === failure)
            assertTrue(pin.descriptor.isLiveForIo(), "An aborted wait cannot discard a genuine unreleased owner")
        } finally {
            pin.retire()
        }
    }
}
