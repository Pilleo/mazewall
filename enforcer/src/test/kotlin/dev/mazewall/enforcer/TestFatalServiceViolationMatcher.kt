package dev.mazewall.enforcer

import dev.mazewall.enforcer.api.*
import dev.mazewall.enforcer.api.ViolationMatcher
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*

class TestFatalServiceViolationMatcher : ViolationMatcher {
    init {
        throw AssertionError("fatal matcher initialization")
    }

    override fun matches(t: Throwable): Boolean = false
}
