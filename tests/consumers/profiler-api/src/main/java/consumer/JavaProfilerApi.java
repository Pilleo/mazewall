package consumer;

import io.mazewall.enforcer.api.Policy;
import io.mazewall.enforcer.api.PolicyScope;
import io.mazewall.enforcer.api.PolicyState.Uncompiled;
import io.mazewall.platform.syscall.Syscall;
import io.mazewall.profiler.api.ProfilingResult;
import java.util.Set;

final class JavaProfilerApi {
    static Policy<PolicyScope.ThreadLocalOnly, Uncompiled> candidate(ProfilingResult<?> result) {
        return result.toPolicy();
    }

    static Set<Syscall> observedSyscalls(ProfilingResult<?> result) {
        return result.getBehavior().getSyscalls();
    }
}
