package dev.mazewall.portal.worker.nativeimage;

import dev.mazewall.portal.spi.PortalInternalMethods;
import dev.mazewall.portal.worker.PortalNativeWorkerMain;
import dev.mazewall.portal.worker.UnknownPortalMethod;

/** Test-only native worker entrypoint exposing negative probe IDs outside the production ELF. */
public final class PortalNativeWorkerTestMain {
    private PortalNativeWorkerTestMain() {}

    public static void main(String[] args) {
        PortalNativeWorkerMain.INSTANCE.runMain(
                args,
                (method, payload, capabilities) -> {
                    if (method.getWire() == PortalInternalMethods.INSTANCE.getNATIVE_TEST_MMAP_WX_PROBE().getWire()) {
                        return NativeWxProbe.probeMmapWxErrno();
                    }
                    throw new UnknownPortalMethod(method);
                });
    }
}
