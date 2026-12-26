package io.mazewall.portal.worker.nativeimage;

import io.mazewall.portal.spi.PortalInternalMethods;
import io.mazewall.portal.worker.PortalNativeWorkerMain;
import io.mazewall.portal.worker.UnknownPortalMethod;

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
