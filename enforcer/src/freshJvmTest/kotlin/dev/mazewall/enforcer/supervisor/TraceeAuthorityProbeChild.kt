package dev.mazewall.enforcer.internal.supervisor

import dev.mazewall.enforcer.api.*
import dev.mazewall.ffi.memory.NativeArena
import dev.mazewall.platform.engine.*
import dev.mazewall.platform.engine.LinuxNative
import dev.mazewall.platform.fd.*
import dev.mazewall.platform.lifecycle.*
import dev.mazewall.platform.process.*
import dev.mazewall.platform.socket.*
import dev.mazewall.platform.syscall.*
import dev.mazewall.platform.syscall.PrctlCommand

internal object TraceeAuthorityProbeChild {
    @JvmStatic fun main(args: Array<String>) {
        LinuxNative.process.prctl(PrctlCommand.SetPtracer(args[0].toLong())).getOrThrow("authorize authority probe parent and descendants")
        NativeArena.ofConfined().use { arena ->
            val path = arena.allocateFrom(args[1])
            println("${LinuxNative.process.gettid().value} ${path.address()}")
            System.out.flush()
            System.`in`.read()
        }
    }
}
