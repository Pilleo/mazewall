package io.mazewall.enforcer.internal.supervisor

import io.mazewall.enforcer.api.*
import io.mazewall.platform.engine.*
import io.mazewall.platform.fd.*
import io.mazewall.platform.lifecycle.*
import io.mazewall.platform.process.*
import io.mazewall.platform.socket.*
import io.mazewall.platform.syscall.*
import org.junit.jupiter.api.Test
import kotlin.test.assertTrue

class ValidationListenerPreloadTest {
    @Test
    fun `preload initializes every ACK-path class`() {
        ValidationListenerPreload.ensureLoaded()
        val cl = ValidationListenerPreload::class.java.classLoader
        for (name in ValidationListenerPreload.requiredBinaryNames) {
            val loaded = Class.forName(name, false, cl)
            assertTrue(loaded != null, name)
        }
    }

    @Test
    fun `required set includes listener inspector and scoping policy`() {
        val names = ValidationListenerPreload.requiredBinaryNames
        assertTrue(names.any { it.endsWith("JVMValidationListener") })
        assertTrue(names.any { it.endsWith("JvmStackInspector") })
        assertTrue(names.any { it.endsWith("DefaultStacktraceScopingPolicy") })
        assertTrue(names.any { it.contains("JvmVerdict") })
        assertTrue(names.any { it.contains("SupervisedKind") })
    }

    @Test
    fun `required set includes ValidationPollOutcome and all concrete subtypes`() {
        val names = ValidationListenerPreload.requiredBinaryNames
        val expected = listOf(
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Ready",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Retry",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$OwnerTerminated",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$Interrupted",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$TimedOut",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$PeerClosed",
            "io.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$PollError",
        )
        for (binaryName in expected) {
            assertTrue(binaryName in names, "Missing preloaded poll outcome class: $binaryName")
        }
    }
}
