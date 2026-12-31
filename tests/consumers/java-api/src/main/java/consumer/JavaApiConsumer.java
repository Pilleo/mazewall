package consumer;

import dev.mazewall.enforcer.api.ArgSlot;
import dev.mazewall.enforcer.api.ContainmentViolationDetector;
import dev.mazewall.enforcer.api.ContainmentViolationEvidence;
import dev.mazewall.enforcer.api.ContainmentViolationException;
import dev.mazewall.enforcer.api.MazewallProcess;
import dev.mazewall.enforcer.api.Policy;
import dev.mazewall.enforcer.api.PolicyScope;
import dev.mazewall.enforcer.api.PolicyState;
import dev.mazewall.enforcer.api.ProcAccess;
import dev.mazewall.enforcer.api.ProcessDegradedPolicy;
import dev.mazewall.enforcer.api.ProcessLockdown;
import dev.mazewall.enforcer.api.ProcessNetworkPolicy;
import dev.mazewall.enforcer.api.ProcessPolicyBuilder;
import dev.mazewall.enforcer.api.ProcessSandboxSpec;
import dev.mazewall.enforcer.api.SandboxedProcess;
import dev.mazewall.enforcer.api.SealedCommandTemplate;
import dev.mazewall.enforcer.api.SubprocessChannel;
import dev.mazewall.enforcer.api.WorkerPolicyBuilder;
import dev.mazewall.enforcer.api.execution.DomainLimits;
import dev.mazewall.enforcer.api.execution.InProcessDomain;
import dev.mazewall.enforcer.api.execution.InvocationContextBridge;
import dev.mazewall.enforcer.api.execution.InvocationContextSnapshot;
import dev.mazewall.enforcer.api.execution.InvocationEvidence;
import dev.mazewall.enforcer.api.execution.ManagedRuntime;
import dev.mazewall.platform.syscall.Syscall;
import java.io.IOException;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

public final class JavaApiConsumer {
    private JavaApiConsumer() {}

    public static int launchSubprocessExample(ProcessSandboxSpec spec)
            throws IOException, TimeoutException, InterruptedException {
        SandboxedProcess process = MazewallProcess.start(spec);
        return process.runAndWait(Duration.ofSeconds(5));
    }

    public static String callableExample(InProcessDomain domain) {
        return domain.call(() -> "contained");
    }

    public static String contextAndCustomPreparation(ManagedRuntime runtime) {
        var policy = WorkerPolicyBuilder.denyList().build();
        var domain = runtime.prepare(policy, DomainLimits.workers(1).maxInFlight(1), Map::of);
        InvocationContextBridge contexts = () ->
            new InvocationContextSnapshot(Map.of("request", "java"), metadata -> () -> {});
        return domain.call(domain.captureInvocation(contexts, () -> "declared"));
    }

    public static ManagedRuntime.Builder runtimeBuilderExample() {
        return ManagedRuntime.builder(ProcessLockdown.Preset.MAZEWALL)
            .preparationTimeout(Duration.ofSeconds(5))
            .closeTimeout(Duration.ofSeconds(5));
    }

    public static void main(String[] args) throws IOException {
        WorkerPolicyBuilder builder = WorkerPolicyBuilder.denyList();
        Policy<PolicyScope.ProcessWideSafe, PolicyState.Uncompiled> baseline =
            ProcessPolicyBuilder.denyList().build();
        if (!baseline.getAllowMmapExec()) throw new AssertionError("Process scope lost its runtime floor");
        builder.base(ProcessPolicyBuilder.denyList().blockProcessCreation().build());
        builder.allowFsRead("/tmp/consumer-resource");
        Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> policy = builder.build();
        if (policy.getAllowedFsReadPaths().size() != 1
                || policy.isSyscallAllowed(Syscall.EXECVE)) {
            throw new AssertionError("Packaged Java builder lost requested restrictions");
        }
        WorkerPolicyBuilder mappings = WorkerPolicyBuilder.denyList().allowMmapExec(true);
        Policy<PolicyScope.ThreadLocalOnly, PolicyState.Uncompiled> enabled = mappings.build();
        mappings.allowMmapExec(false);
        if (!enabled.getAllowMmapExec() || mappings.build().getAllowMmapExec()) {
            throw new AssertionError("Executable mapping setter lost false or mutated a built policy");
        }

        // Verify DomainLimits step builder invariants
        DomainLimits limits = DomainLimits.workers(2).maxInFlight(16);
        if (limits.getWorkers() != 2 || limits.getMaxAdmissions() != 16) {
            throw new AssertionError("DomainLimits builder lost values");
        }

        // Verify immutable ContainmentViolationDetector and 2-state evidence
        var detector = ContainmentViolationDetector.builder()
            .addPattern(Pattern.compile("custom_block_\\d+"))
            .build();
        var structured = new ContainmentViolationException("denied", null, 1, 59, ContainmentViolationEvidence.KERNEL_OBSERVED);
        if (!ContainmentViolationDetector.isViolation(structured)
                || !ContainmentViolationDetector.isKernelObservedViolation(structured)
                || !"EPERM".equals(structured.getErrnoName())) {
            throw new AssertionError("Structured violation contract broken");
        }
        if (ContainmentViolationDetector.isViolation(new IllegalArgumentException("error=22, bad arg"))) {
            throw new AssertionError("EINVAL false positive leaked");
        }
        if (!detector.matchesViolation(new IOException("custom_block_42"))
                || detector.matchesKernelObservedViolation(new IOException("custom_block_42"))) {
            throw new AssertionError("Custom pattern detector misclassified evidence");
        }
        if (InvocationEvidence.current() != null) {
            throw new AssertionError("Expected no invocation evidence outside worker");
        }

        // Verify typed ArgSlot.bind
        ArgSlot.EnumChoice mode = ArgSlot.enumChoice("mode", Set.of("fast", "safe"));
        ArgSlot.BoundArg bound = mode.bind("fast");
        if (!"mode".equals(bound.getSlotName()) || !"fast".equals(bound.getRawValue())) {
            throw new AssertionError("ArgSlot.bind lost value");
        }

        // Verify SealedCommandTemplate discard helpers
        SealedCommandTemplate.builder(Path.of("/bin/true"))
            .discardStdin()
            .discardStdout()
            .discardStderr();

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
                    || !annotations.contains("Ldev/mazewall/enforcer/api/MazewallExperimental;")) {
                throw new AssertionError("Missing experimental bytecode annotations on " + resourceName + ": " + annotations);
            }
        }
    }
}
