package dev.mazewall.testing

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.MockNativeEngine
import dev.mazewall.enforcer.api.Platform
import dev.mazewall.enforcer.diagnostics.MazewallEvents
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.MediaType
import org.junit.jupiter.api.MethodOrderer
import org.junit.jupiter.api.Order
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestMethodOrder
import org.junit.jupiter.api.extension.ExtensionContext
import org.junit.jupiter.api.extension.TestInstances
import org.junit.jupiter.api.function.ThrowingConsumer
import org.junit.jupiter.api.parallel.Execution
import org.junit.jupiter.api.parallel.ExecutionMode
import org.junit.jupiter.api.parallel.ExecutionMode.SAME_THREAD
import java.nio.file.Path
import java.util.Optional
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

@TestMethodOrder(MethodOrderer.OrderAnnotation::class)
class GlobalTestStateExtensionTest {
    @Execution(ExecutionMode.CONCURRENT)
    private class ConcurrentProbeFixture {
        fun concurrentByClass() = Unit

        @Execution(ExecutionMode.SAME_THREAD)
        fun sameThreadOverride() = Unit
    }

    @Test
    @Order(1)
    fun `test may mutate reversible global seams`() {
        Platform.isCpuCetSupportedOverride = true
        LinuxNative.setEngine(MockNativeEngine())
        MazewallEvents.register { }
        MazewallEvents.failOnListenerError = true
    }

    @Test
    @Order(2)
    fun `next test starts with default reversible global seams`() {
        assertNull(Platform.isCpuCetSupportedOverride)
        assertTrue(LinuxNative.isRealEngineActive())
        assertEquals(0, MazewallEvents.registeredCount())
        assertFalse(MazewallEvents.failOnListenerError)
    }

    @Test
    @Order(3)
    fun `concurrent execution skips global reset while same-thread override still resets`() {
        val extension = ResetGlobalsExtension()
        LinuxNative.setEngine(MockNativeEngine())
        assertFalse(LinuxNative.isRealEngineActive())

        extension.afterEach(contextFor(ConcurrentProbeFixture::class.java, "concurrentByClass"))
        assertFalse(LinuxNative.isRealEngineActive())

        extension.afterEach(contextFor(ConcurrentProbeFixture::class.java, "sameThreadOverride"))
        assertTrue(LinuxNative.isRealEngineActive())
    }

    private fun contextFor(
        testClass: Class<*>,
        methodName: String,
    ): ExtensionContext {
        val testMethod = testClass.getMethod(methodName)
        return object : ExtensionContext {
            private fun unsupported(): Nothing = throw UnsupportedOperationException("Unexpected ExtensionContext call")

            override fun getParent(): Optional<ExtensionContext> = unsupported()

            override fun getRoot(): ExtensionContext = unsupported()

            override fun getUniqueId(): String = unsupported()

            override fun getDisplayName(): String = unsupported()

            override fun getTags(): MutableSet<String> = unsupported()

            override fun getElement() = unsupported()

            override fun getTestClass(): Optional<Class<*>> = Optional.of(testClass)

            override fun getEnclosingTestClasses(): MutableList<Class<*>> = unsupported()

            override fun getTestMethod() = Optional.of(testMethod)

            override fun getTestInstance(): Optional<Any> = unsupported()

            override fun getTestInstances(): Optional<TestInstances> = unsupported()

            override fun getExecutionException(): Optional<Throwable> = unsupported()

            override fun getConfigurationParameter(key: String): Optional<String> = unsupported()

            override fun <T : Any> getConfigurationParameter(
                key: String,
                transformer: java.util.function.Function<in String, out T?>,
            ): Optional<T> = unsupported()

            override fun publishReportEntry(map: MutableMap<String, String>) = unsupported()

            override fun publishFile(
                name: String,
                mediaType: MediaType,
                action: ThrowingConsumer<Path>,
            ): Unit = unsupported()

            override fun publishDirectory(
                name: String,
                action: ThrowingConsumer<Path>,
            ) = unsupported()

            override fun getStore(namespace: ExtensionContext.Namespace): ExtensionContext.Store = unsupported()

            override fun getStore(
                scope: ExtensionContext.StoreScope,
                namespace: ExtensionContext.Namespace,
            ): ExtensionContext.Store = unsupported()

            override fun getExecutionMode(): ExecutionMode = unsupported()

            override fun getExecutableInvoker() = unsupported()

            override fun getTestInstanceLifecycle(): Optional<org.junit.jupiter.api.TestInstance.Lifecycle> = unsupported()
        }
    }

    companion object {
        @JvmStatic
        @AfterAll
        fun restoreDefaultsIfTheExtensionIsNotRegistered() {
            Platform.isCpuCetSupportedOverride = null
            Platform.resetToDefault()
            LinuxNative.resetToDefault()
            MazewallEvents.clear()
            MazewallEvents.failOnListenerError = false
        }
    }
}
