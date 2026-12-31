package dev.mazewall.portal.worker.nativeimage;

import dev.mazewall.portal.spi.PortalInternalMethods;
import dev.mazewall.portal.worker.NativeIsolateExecutor;
import dev.mazewall.portal.worker.NativeIsolateOutcome;
import java.nio.charset.StandardCharsets;
import org.graalvm.nativeimage.ImageInfo;
import org.graalvm.nativeimage.IsolateThread;
import org.graalvm.nativeimage.c.function.CEntryPoint;
import org.graalvm.nativeimage.c.function.CEntryPointLiteral;
import org.graalvm.nativeimage.c.type.CCharPointer;
import org.graalvm.nativeimage.c.type.CIntPointer;

/** Test-only per-call Isolate executor supporting negative probe IDs; excluded from production native worker ELF. */
public final class TestProbeGraalNativeIsolateExecutor implements NativeIsolateExecutor {
    private static final String CLEAN_SENTINEL = "<clean>";
    private static String tenantStaticSentinel = CLEAN_SENTINEL;

    private static final CEntryPointLiteral<GraalNativeIsolateExecutor.DispatchEntryPoint> TEST_DISPATCH_ENTRY =
            CEntryPointLiteral.create(
                    TestProbeGraalNativeIsolateExecutor.class,
                    "dispatchInChildIsolate",
                    IsolateThread.class,
                    int.class,
                    CCharPointer.class,
                    int.class,
                    CIntPointer.class,
                    int.class,
                    CCharPointer.class,
                    int.class,
                    CIntPointer.class,
                    CCharPointer.class,
                    int.class,
                    CIntPointer.class);

    public TestProbeGraalNativeIsolateExecutor() {}

    @Override
    public boolean isAvailable() {
        return ImageInfo.inImageRuntimeCode();
    }

    @Override
    public NativeIsolateOutcome execute(
            int methodWire, byte[] payload, int[] rawFds, int maxResponseBytes) {
        return GraalNativeIsolateExecutor.executeWithEntryPoint(
                TEST_DISPATCH_ENTRY, methodWire, payload, rawFds, maxResponseBytes);
    }

    @CEntryPoint(publishAs = CEntryPoint.Publish.NotPublished)
    private static int dispatchInChildIsolate(
            @CEntryPoint.IsolateThreadContext IsolateThread childIsolate,
            int methodWire,
            CCharPointer requestPtr,
            int requestLen,
            CIntPointer fdArrayPtr,
            int fdCount,
            CCharPointer responsePtr,
            int maxResponseLen,
            CIntPointer responseLenOut,
            CCharPointer errorPtr,
            int maxErrorLen,
            CIntPointer errorLenOut) {
        try {
            byte[] requestBytes =
                    requestLen > 0 ? GraalNativeIsolateExecutor.copyFromNative(requestPtr, requestLen) : new byte[0];
            byte[] replyBytes = dispatchTestMethod(methodWire, requestBytes, fdArrayPtr, fdCount);
            return GraalNativeIsolateExecutor.finishDispatch(
                    replyBytes, responsePtr, maxResponseLen, responseLenOut);
        } catch (Throwable failure) {
            return GraalNativeIsolateExecutor.handleDispatchFailure(
                    failure, errorPtr, maxErrorLen, errorLenOut);
        }
    }

    private static byte[] dispatchTestMethod(
            int methodWire, byte[] requestBytes, CIntPointer fdArrayPtr, int fdCount)
            throws InterruptedException {
        byte[] prod =
                GraalNativeIsolateExecutor.dispatchProductionMethod(methodWire, requestBytes, fdArrayPtr, fdCount);
        if (prod != null) {
            return prod;
        }
        if (methodWire == PortalInternalMethods.INSTANCE.getNATIVE_TEST_MMAP_WX_PROBE().getWire()) {
            return NativeWxProbe.probeMmapWxErrno();
        }
        if (methodWire == PortalInternalMethods.INSTANCE.getNATIVE_TEST_ISOLATE_STATIC_SENTINEL().getWire()) {
            String previous = tenantStaticSentinel;
            tenantStaticSentinel = new String(requestBytes, StandardCharsets.UTF_8);
            long pid = ProcessHandle.current().pid();
            return ("prev=" + previous + ",pid=" + pid).getBytes(StandardCharsets.UTF_8);
        }
        if (methodWire == PortalInternalMethods.INSTANCE.getNATIVE_TEST_ISOLATE_EXCEPTION().getWire()) {
            tenantStaticSentinel = "poisoned-before-throw";
            String detail = new String(requestBytes, StandardCharsets.UTF_8);
            throw new IllegalStateException("guest isolate boom: " + detail);
        }
        return null;
    }
}
