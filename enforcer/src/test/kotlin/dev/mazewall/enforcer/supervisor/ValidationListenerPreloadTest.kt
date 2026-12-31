package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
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
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Ready",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Retry",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$OwnerTerminated",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$Interrupted",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$TimedOut",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$PeerClosed",
            "dev.mazewall.ffi.enforcer.networking.SupervisorValidationChannel\$ValidationPollOutcome\$Failure\$PollError",
        )
        for (binaryName in expected) {
            assertTrue(binaryName in names, "Missing preloaded poll outcome class: $binaryName")
        }
    }
}
