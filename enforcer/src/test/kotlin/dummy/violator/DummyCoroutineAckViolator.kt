package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import kotlinx.coroutines.Dispatchers

internal class DummyCoroutineAckViolator {
    fun trigger() {
        val dispatcher = Dispatchers.IO
        println(dispatcher)
    }
}
