package dev.mazewall.portal

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class PortalRuntimeClasspathTest {
    @Test
    fun `KotlinPoet is not on the portal runtime classpath`() {
        assertThrows(ClassNotFoundException::class.java) {
            Class.forName("com.squareup.kotlinpoet.FileSpec")
        }
    }

    @Test
    fun `guest PortalBuiltinDispatch is not on the broker classpath`() {
        assertThrows(ClassNotFoundException::class.java) {
            Class.forName("dev.mazewall.portal.worker.PortalBuiltinDispatch")
        }
    }

    @Test
    fun `guest PortalWorkerMain is not on the broker classpath`() {
        assertThrows(ClassNotFoundException::class.java) {
            Class.forName("dev.mazewall.portal.worker.PortalWorkerMain")
        }
    }
}
