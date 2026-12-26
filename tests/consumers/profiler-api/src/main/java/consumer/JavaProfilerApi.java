package consumer;

import io.mazewall.enforcer.api.Policy;
import io.mazewall.enforcer.api.PolicyScope;
import io.mazewall.enforcer.api.PolicyState.Uncompiled;
import io.mazewall.platform.syscall.Syscall;
import io.mazewall.profiler.api.MazewallProfiler;
import io.mazewall.profiler.api.ProfiledExecutor;
import io.mazewall.profiler.api.ProfilingResult;
import io.mazewall.profiler.api.ScopedBillOfBehavior;
import io.mazewall.profiler.api.ScopedCaptureResult;
import io.mazewall.profiler.api.ScopedProfiler;
import java.io.IOException;
import java.util.Set;
import java.util.concurrent.ExecutorService;

final class JavaProfilerApi {
    static Policy<PolicyScope.ThreadLocalOnly, Uncompiled> candidate(ProfilingResult<?> result) {
        return result.toPolicy();
    }

    static Set<Syscall> observedSyscalls(ProfilingResult<?> result) {
        return result.getBehavior().getSyscalls();
    }

    static ProfilingResult<Void> profileCheckedVoid(MazewallProfiler profiler) throws Exception {
        return profiler.profile(() -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
    }

    static ProfilingResult<String> profileCheckedValue(MazewallProfiler profiler) throws Exception {
        return profiler.profile(() -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
            return "ok";
        });
    }

    static ScopedBillOfBehavior captureCheckedVoid() throws Exception {
        return ScopedProfiler.capture("consumer-void", () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
        });
    }

    static ScopedCaptureResult<String> captureCheckedValue() throws Exception {
        return ScopedProfiler.captureValue("consumer-value", () -> {
            if (Boolean.FALSE) {
                throw new IOException("checked");
            }
            return "ok";
        });
    }

    static ProfiledExecutor wrapExecutor(ExecutorService delegate) {
        return MazewallProfiler.wrapExecutor(delegate);
    }
}
