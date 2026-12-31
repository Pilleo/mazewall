package fixture;

import dev.mazewall.enforcer.api.execution.InvocationHandle;
import dev.mazewall.portal.PortalRuntime;
import dev.mazewall.portal.PortalRuntimeConfig;
import dev.mazewall.portal.PortalServiceId;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public final class JavaUsageSafeguards {
    private static final PortalServiceId SERVICE = new PortalServiceId("usage-safeguards");

    @FunctionalInterface
    public interface Observe {
        InvocationHandle<UsageSafeguards.Observation> submit(PortalRuntime runtime, UsageSafeguards.Context context);
    }

    public static void main(String[] args) throws Exception {
        verify((runtime, context) -> runtime.bind(UsageSafeguardsPortalStub.OBSERVE_OPERATION).submit(context));
        System.out.println("JAVA_PORTAL_USAGE_SAFEGUARDS_OK");
    }

    public static void verify(Observe observe) throws Exception {
        UsageSafeguards.Markers.process = "host-process";
        UsageSafeguards.Markers.THREAD.set("host-thread");
        ProcessHandle worker;
        var config = PortalRuntimeConfig.loadBaseline();
        var manifest = config.getManifests().stream().filter(entry -> entry.getContractName().equals(UsageSafeguards.class.getName()))
            .findFirst().orElseThrow();
        try (var runtime = PortalRuntime.open(config)) {
            long readyPid = runtime.warmUp(java.util.Set.of(SERVICE.getValue())).getFirst().getWorkerPids().getFirst();
            var entered = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var active = KotlinUsageSafeguardsKt.holdUsageDispatch(runtime, entered, release);
            var context = new UsageSafeguards.Context("first", true, new byte[] {42});
            InvocationHandle<UsageSafeguards.Observation> queued;
            try {
                if (!entered.await(5, TimeUnit.SECONDS)) throw new AssertionError("usage dispatcher did not enter the hold");
                queued = observe.submit(runtime, context);
                Arrays.fill(context.input(), (byte) 0);
                if (queued.result().toCompletableFuture().isDone()) throw new AssertionError("queued call crossed the held dispatcher");
            } finally {
                release.countDown();
            }
            var first = queued.result().toCompletableFuture().get(5, TimeUnit.SECONDS);
            if (first.pid() != readyPid) throw new AssertionError("usage worker changed after readiness");
            worker = ProcessHandle.of(first.pid()).orElseThrow();
            if (worker.parent().orElseThrow().pid() != ProcessHandle.current().pid()) {
                throw new AssertionError("usage worker is not an owned child");
            }
            verifyObservation(active.result().toCompletableFuture().get(5, TimeUnit.SECONDS), "held", false, 1, worker.pid());
            verifyObservation(first, "first", true, 2, worker.pid());
            for (int call = 3; call <= 6; call++) {
                var next = observe.submit(runtime, new UsageSafeguards.Context("next", false, new byte[] {42}))
                    .result().toCompletableFuture().get(5, TimeUnit.SECONDS);
                verifyObservation(next, "next", false, call, worker.pid());
            }
            var usage = runtime.health().stream().filter(entry -> entry.getIsolationGroup().equals(manifest.getIsolationGroup())).findFirst().orElseThrow();
            if (!usage.getWorkerPids().equals(java.util.List.of(worker.pid()))) {
                throw new AssertionError("unexpected worker set " + usage.getWorkerPids());
            }
        } finally {
            UsageSafeguards.Markers.THREAD.remove();
            UsageSafeguards.Markers.process = "worker-default";
        }
        JavaDigestConsumer.requireRetired(worker);
    }

    private static void verifyObservation(UsageSafeguards.Observation observation, String correlation,
                                          boolean authorized, int calls, long pid) {
        if (observation.pid() != pid || !correlation.equals(observation.correlation())
            || authorized != observation.authorized() || !Arrays.equals(new byte[] {42}, observation.input())
            || !"worker-default".equals(observation.staticMarker())
            || !"worker-thread-default".equals(observation.threadMarker())
            || calls != observation.calls() || observation.constructions() != 1) {
            throw new AssertionError("unexpected usage observation " + observation);
        }
    }

    private JavaUsageSafeguards() {}
}
