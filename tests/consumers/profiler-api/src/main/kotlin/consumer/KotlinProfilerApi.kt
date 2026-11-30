package consumer

import io.mazewall.enforcer.api.Policy
import io.mazewall.enforcer.api.PolicyScope
import io.mazewall.enforcer.api.Uncompiled
import io.mazewall.platform.syscall.Syscall
import io.mazewall.profiler.api.ProfilingResult

internal fun candidate(result: ProfilingResult<*>): Policy<PolicyScope.ThreadLocalOnly, Uncompiled> =
    result.toPolicy()

internal fun observedSyscalls(result: ProfilingResult<*>): Set<Syscall> = result.behavior.syscalls
