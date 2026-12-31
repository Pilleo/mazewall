package preview;

import dev.mazewall.enforcer.api.ProcessLockdown;

public final class EnforcerQuickstart {
    public static void main(String[] args) throws Exception {
        ExecProbe.verify(() -> {
            var installation = ProcessLockdown.install(
                ProcessLockdown.Preset.MAZEWALL
            );
            if (installation.getFilterDepth() < 1) {
                throw new AssertionError("missing installation evidence");
            }
        });
    }
}
