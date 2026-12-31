package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ViolationMatcher
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*

class TestServiceViolationMatcher : ViolationMatcher {
    override fun matches(t: Throwable): Boolean {
        val msg = t.message ?: return false
        return msg.contains("SPI_VIOLATION_TRIGGER_KEYWORD")
    }
}
