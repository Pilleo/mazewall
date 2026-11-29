package preview;

import io.mazewall.enforcer.api.ProcessLockdown;
import io.mazewall.enforcer.api.RuntimeProfile;

public final class EnforcerQuickstart {
    public static void main(String[] args) throws Exception {
        ExecProbe.verify(() -> {
            var installation = ProcessLockdown.install(
                ProcessLockdown.Preset.MAZEWALL,
                RuntimeProfile.HOTSPOT_JIT
            );
            if (installation.getFilterDepth() < 1) {
                throw new AssertionError("missing installation evidence");
            }
        });
    }
}
