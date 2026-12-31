package consumer.jpms;

import dev.mazewall.enforcer.api.MazewallProcess;
import dev.mazewall.enforcer.api.ProcAccess;
import dev.mazewall.enforcer.api.ProcessDegradedPolicy;
import dev.mazewall.enforcer.api.ProcessNetworkPolicy;
import dev.mazewall.enforcer.api.ProcessSandboxSpec;
import dev.mazewall.enforcer.api.SandboxedProcess;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.TimeoutException;

public final class JpmsEnforcerConsumer {
    private JpmsEnforcerConsumer() {}

    public static void main(String[] args) throws IOException, TimeoutException, InterruptedException {
        ProcessSandboxSpec spec = MazewallProcess.builder(Path.of("/bin/true"))
            .networkPolicy(ProcessNetworkPolicy.denyAll())
            .procAccess(ProcAccess.NONE)
            .degradedPolicy(ProcessDegradedPolicy.STRICT)
            .buildSpec();
        SandboxedProcess process = MazewallProcess.start(spec);
        int exitCode = process.runAndWait(Duration.ofSeconds(5));
        if (exitCode != 0) {
            throw new AssertionError("Expected exit code 0 from /bin/true, got " + exitCode);
        }
        System.out.println("JAVA_JPMS_ENFORCER_OK");
    }
}
