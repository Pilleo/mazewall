import io.mazewall.lockdown.Mazewall;
import io.mazewall.lockdown.MazewallInstallationException;
import io.mazewall.lockdown.ProcessPolicy;
import io.mazewall.lockdown.RuntimeProfile;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

class LockdownOciProbe {
    public static void main(String[] args) throws Exception {
        String expected = args[0];
        String initialPrivilegeState = args[1];
        String status = Files.readString(Path.of("/proc/self/status"));
        if (!status.lines().anyMatch(line -> line.matches("NoNewPrivs:\\s+" + initialPrivilegeState))
                || !status.lines().anyMatch(line -> line.matches("Seccomp:\\s+2"))) {
            throw new AssertionError("Container did not apply the requested outer restrictions");
        }
        try {
            var installation = Mazewall.installOnProcess(ProcessPolicy.denyProcessCreation(RuntimeProfile.HOTSPOT_JIT));
            if (!expected.equals("installed") || installation.filterDepth() < 1) {
                throw new AssertionError("Unexpected successful lockdown installation");
            }
        } catch (MazewallInstallationException failure) {
            String message = failure.getMessage();
            if (expected.equals("nnp-refused")) {
                if (!message.contains("PR_SET_NO_NEW_PRIVS") || !message.contains("EPERM")) throw failure;
            } else if (expected.equals("installed") || !message.contains("(TSYNC) failed: " + expected + ".")) {
                throw failure;
            }
            if (new ProcessBuilder("/bin/true").start().waitFor() != 0) {
                throw new AssertionError("Outer profile must allow the control process to start");
            }
            System.out.println("LOCKDOWN_REFUSED " + expected + " " + message);
            return;
        }
        try {
            new ProcessBuilder("/bin/true").start();
            throw new AssertionError("External process unexpectedly started after scoped lockdown");
        } catch (IOException denied) {
            if (!java.util.regex.Pattern.compile("(?:error|errno)\\s*[:=]\\s*1\\b").matcher(denied.getMessage()).find()) {
                throw denied;
            }
        }
        System.out.println("LOCKDOWN_INSTALLED");
    }
}
