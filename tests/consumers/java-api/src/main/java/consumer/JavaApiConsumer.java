package consumer;

import io.mazewall.enforcer.api.WorkerPolicyBuilder;
import io.mazewall.enforcer.api.RuntimeProfile;
import io.mazewall.enforcer.api.Mazewall;
import io.mazewall.enforcer.api.MazewallProcess;
import io.mazewall.enforcer.api.Policy;
import io.mazewall.enforcer.api.PolicyScope;
import io.mazewall.enforcer.api.PolicyState;
import io.mazewall.enforcer.api.ProcAccess;
import io.mazewall.enforcer.api.ProcessDegradedPolicy;
import io.mazewall.enforcer.api.ProcessNetworkPolicy;
import io.mazewall.enforcer.api.ProcessSandboxSpec;
import io.mazewall.enforcer.api.SandboxedProcess;
import io.mazewall.enforcer.api.SubprocessChannel;
import io.mazewall.enforcer.api.execution.ManagedRuntime;
import io.mazewall.enforcer.api.execution.InProcessDomain;
import io.mazewall.platform.syscall.Syscall;
import java.io.IOException;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeoutException;

public final class JavaApiConsumer {
    private JavaApiConsumer() {}

    public static int launchSubprocessExample(ProcessSandboxSpec spec)
            throws IOException, TimeoutException, InterruptedException {
        SandboxedProcess process = MazewallProcess.start(spec);
        return process.runAndWait(Duration.ofSeconds(5));
    }

    public static String callableExample(ManagedRuntime runtime, InProcessDomain domain) {
        return Mazewall.callContained(runtime, domain, () -> "contained");
    }

    public static String contextAndCustomPreparation(ManagedRuntime runtime) {
        var policy = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build();
        var domain = runtime.prepare(policy, new io.mazewall.enforcer.api.execution.DomainLimits(1, 1), () -> java.util.Map.of());
        var contexts = (io.mazewall.enforcer.api.execution.InvocationContextBridge) () ->
            new io.mazewall.enforcer.api.execution.InvocationContextSnapshot(java.util.Map.of("request", "java"), metadata -> () -> {});
        return Mazewall.callContained(runtime, domain, runtime.captureInvocation(domain, contexts, () -> "declared"));
    }

    public static void main(String[] args) throws IOException {
        WorkerPolicyBuilder builder = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT);
        Policy<PolicyScope.ProcessWideSafe, PolicyState.Uncompiled> baseline =
            io.mazewall.enforcer.api.ProcessPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).build();
        if (!baseline.getAllowMmapExec()) throw new AssertionError("Process scope lost its runtime floor");
        builder.base(Policy.NO_EXEC_HOTSPOT);
        builder.allowFsRead("/tmp/consumer-resource");
        Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> policy = builder.build();
        if (policy.getAllowedFsReadPaths().size() != 1
                || policy.isSyscallAllowed(Syscall.EXECVE)) {
            throw new AssertionError("Packaged Java builder lost requested restrictions");
        }
        WorkerPolicyBuilder mappings = WorkerPolicyBuilder.denyList(RuntimeProfile.HOTSPOT_JIT).allowMmapExec(true);
        Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> enabled = mappings.build();
        mappings.allowMmapExec(false);
        if (!enabled.getAllowMmapExec() || mappings.build().getAllowMmapExec()) {
            throw new AssertionError("Executable mapping setter lost false or mutated a built policy");
        }
        ProcessSandboxSpec denyNetSpec = MazewallProcess.builder(Path.of("/bin/true"))
            .networkPolicy(ProcessNetworkPolicy.denyAll())
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .buildSpec();
        ProcessSandboxSpec tcpSpec = MazewallProcess.builder(Path.of("/bin/true"))
            .networkPolicy(ProcessNetworkPolicy.allowTcpConnect(Set.of(443)))
            .procAccess(ProcAccess.BASIC_SYSINFO)
            .buildSpec();
        ProcessSandboxSpec socketPairSpec = MazewallProcess.builder(Path.of("/bin/true"))
            .networkPolicy(ProcessNetworkPolicy.preConnectedSocketPair())
            .buildSpec();
        ProcessSandboxSpec unixProxySpec = MazewallProcess.builder(Path.of("/bin/true"))
            .networkPolicy(ProcessNetworkPolicy.preConnectedUnixSocket(Path.of("/tmp/proxy.sock")))
            .buildSpec();
        if (!denyNetSpec.getNetworkPolicy().equals(ProcessNetworkPolicy.denyAll())
                || !(tcpSpec.getNetworkPolicy() instanceof ProcessNetworkPolicy.AllowTcpConnect)
                || !(socketPairSpec.getNetworkPolicy() instanceof ProcessNetworkPolicy.PreConnectedProxy.SocketPair)
                || !(unixProxySpec.getNetworkPolicy() instanceof ProcessNetworkPolicy.PreConnectedProxy.UnixSocket)) {
            throw new AssertionError("MazewallProcess Java builder lost network policy");
        }
        assertExperimentalAnnotations(MazewallProcess.class, "MazewallProcess.class");
        assertExperimentalAnnotations(SubprocessChannel.class, "SubprocessChannel.class");
        assertExperimentalAnnotations(ProcessNetworkPolicy.PreConnectedProxy.class, "ProcessNetworkPolicy$PreConnectedProxy.class");
        System.out.println("Packaged Java policy construction passed.");
    }

    private static void assertExperimentalAnnotations(Class<?> owner, String resourceName) throws IOException {
        try (var classBytes = owner.getResourceAsStream(resourceName)) {
            if (classBytes == null) {
                throw new AssertionError("Missing bytecode resource: " + resourceName);
            }
            var classModel = ClassFile.of().parse(classBytes.readAllBytes());
            var annotations = new java.util.HashSet<String>();
            classModel.findAttribute(Attributes.runtimeInvisibleAnnotations())
                .ifPresent(attr -> attr.annotations().forEach(a -> annotations.add(a.className().stringValue())));
            classModel.findAttribute(Attributes.runtimeVisibleAnnotations())
                .ifPresent(attr -> attr.annotations().forEach(a -> annotations.add(a.className().stringValue())));
            if (!annotations.contains("Lorg/jetbrains/annotations/ApiStatus$Experimental;")
                    || !annotations.contains("Lio/mazewall/enforcer/api/MazewallExperimental;")) {
                throw new AssertionError("Missing experimental bytecode annotations on " + resourceName + ": " + annotations);
            }
        }
    }
}
