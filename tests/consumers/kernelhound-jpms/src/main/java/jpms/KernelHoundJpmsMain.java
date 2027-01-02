package jpms;

import dev.mazewall.kernelhound.api.DiskPolicy;
import dev.mazewall.kernelhound.api.IoBoundarySpec;
import dev.mazewall.kernelhound.api.KernelHound;
import dev.mazewall.kernelhound.api.NetworkPolicy;
import dev.mazewall.kernelhound.api.OnUnsupportedPlatform;
import dev.mazewall.kernelhound.api.ProfilerAssertionError;
import dev.mazewall.kernelhound.api.ScopedProfiler;
import java.nio.file.Files;
import java.nio.file.Path;

public final class KernelHoundJpmsMain {
    private static final String REQUIRE_PROPERTY = "mazewall.preview.requireKernelHound";

    private KernelHoundJpmsMain() {}

    public static void main(String[] args) throws Exception {
        boolean strict = readStrictFlag();
        boolean scopedSupported = ScopedProfiler.isSupported();
        if (strict && !scopedSupported) {
            throw new AssertionError("Strict KernelHound JPMS check requires ScopedProfiler.isSupported() == true");
        }
        if (scopedSupported) {
            ScopedProfiler.capture("jpms-clean", () -> {}).assertNoTcp();
        }
        OnUnsupportedPlatform policy =
            strict ? OnUnsupportedPlatform.FAIL_ALWAYS : OnUnsupportedPlatform.SKIP_NON_LINUX_FAIL_LINUX;
        IoBoundarySpec spec =
            IoBoundarySpec.builder()
                .scopeName("jpms-io")
                .networkPolicy(NetworkPolicy.builder().forbidExternalTcp(true).build())
                .onUnsupportedPlatform(policy)
                .build();
        KernelHound.assertIoBoundary(spec, () -> {});
        if (strict) {
            Path probeFile = Files.createTempFile("kh-jpms-", ".tmp");
            try {
                IoBoundarySpec positiveSpec =
                    IoBoundarySpec.builder()
                        .scopeName("jpms-positive-control")
                        .diskPolicy(DiskPolicy.readOnly())
                        .onUnsupportedPlatform(OnUnsupportedPlatform.FAIL_ALWAYS)
                        .build();
                boolean caught = false;
                try {
                    KernelHound.assertIoBoundary(positiveSpec, () -> Files.writeString(probeFile, "probe"));
                } catch (ProfilerAssertionError expected) {
                    caught = true;
                }
                if (!caught) {
                    throw new AssertionError("Strict KernelHound JPMS positive control did not throw ProfilerAssertionError");
                }
            } finally {
                Files.deleteIfExists(probeFile);
            }
        }
        System.out.println("KERNELHOUND_JPMS_OK (strict=" + strict + ", scopedSupported=" + scopedSupported + ")");
    }

    private static boolean readStrictFlag() {
        String raw = System.getProperty(REQUIRE_PROPERTY);
        if (raw == null) {
            return false;
        }
        if ("true".equalsIgnoreCase(raw)) {
            return true;
        }
        if ("false".equalsIgnoreCase(raw)) {
            return false;
        }
        throw new IllegalArgumentException("Invalid " + REQUIRE_PROPERTY + " value: '" + raw + "' (expected true or false)");
    }
}
