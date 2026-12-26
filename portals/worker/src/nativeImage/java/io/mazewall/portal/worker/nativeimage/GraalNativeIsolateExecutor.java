package io.mazewall.portal.worker.nativeimage;

import io.mazewall.ffi.NativeConstants;
import io.mazewall.platform.engine.LinuxNative;
import io.mazewall.portal.worker.NativeIsolateExecutor;
import io.mazewall.portal.worker.NativeIsolateOutcome;
import io.mazewall.portal.worker.PortalNativeIsolateDispatch;
import io.mazewall.portal.worker.PortalNativeWorkerMain;
import io.mazewall.portal.wire.PortalMethod;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.zip.Adler32;
import org.graalvm.nativeimage.ImageInfo;
import org.graalvm.nativeimage.IsolateThread;
import org.graalvm.nativeimage.Isolates;
import org.graalvm.nativeimage.UnmanagedMemory;
import org.graalvm.nativeimage.c.function.CEntryPoint;
import org.graalvm.nativeimage.c.function.CEntryPointLiteral;
import org.graalvm.nativeimage.c.function.CFunction;
import org.graalvm.nativeimage.c.function.CFunctionPointer;
import org.graalvm.nativeimage.c.function.InvokeCFunctionPointer;
import org.graalvm.nativeimage.c.type.CCharPointer;
import org.graalvm.nativeimage.c.type.CIntPointer;
import org.graalvm.word.WordFactory;

/**
 * Executes each portal RPC inside a fresh GraalVM Native Image {@link IsolateThread}
 * micro-heap with unmanaged-memory buffer exchange and unconditional teardown.
 */
public final class GraalNativeIsolateExecutor implements NativeIsolateExecutor {
    private static final int STATUS_OK = 0;
    private static final int STATUS_GUEST_FAILURE = 1;
    private static final int STATUS_RESPONSE_TOO_LARGE = 2;
    private static final int STATUS_UNKNOWN_METHOD = 3;
    private static final int MAX_ERROR_BYTES = 1024;
    private static final int CHECKSUM_CHUNK_BYTES = 4096;
    private static final String CLEAN_SENTINEL = "<clean>";

    // Per-isolate static field proving disjoint heap teardown between RPCs on the same worker PID.
    private static String tenantStaticSentinel = CLEAN_SENTINEL;

    private interface DispatchEntryPoint extends CFunctionPointer {
        @InvokeCFunctionPointer
        int invoke(
                IsolateThread childIsolate,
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
                CIntPointer errorLenOut);
    }

    private static final CEntryPointLiteral<DispatchEntryPoint> DISPATCH_ENTRY =
            CEntryPointLiteral.create(
                    GraalNativeIsolateExecutor.class,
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

    @CFunction("read")
    private static native long posixRead(int fd, CCharPointer buffer, org.graalvm.word.UnsignedWord count);

    @CFunction("__errno_location")
    private static native CIntPointer errnoLocation();

    public GraalNativeIsolateExecutor() {}

    @Override
    public boolean isAvailable() {
        return ImageInfo.inImageRuntimeCode();
    }

    @Override
    public NativeIsolateOutcome execute(
            int methodWire, byte[] payload, int[] rawFds, int maxResponseBytes) {
        if (!isAvailable()) {
            return new NativeIsolateOutcome.Unsupported(
                    "GraalNativeIsolateExecutor requires a GraalVM Native Image runtime");
        }
        if (maxResponseBytes < 1) {
            return new NativeIsolateOutcome.GuestFailure("maxResponseBytes must be positive");
        }
        CCharPointer requestPtr = WordFactory.nullPointer();
        CIntPointer fdPtr = WordFactory.nullPointer();
        CCharPointer responsePtr = WordFactory.nullPointer();
        CIntPointer responseLenOut = WordFactory.nullPointer();
        CCharPointer errorPtr = WordFactory.nullPointer();
        CIntPointer errorLenOut = WordFactory.nullPointer();
        IsolateThread child = WordFactory.nullPointer();
        try {
            if (payload.length > 0) {
                requestPtr = UnmanagedMemory.malloc(payload.length);
                if (requestPtr.isNull()) {
                    return new NativeIsolateOutcome.GuestFailure("failed to allocate request buffer");
                }
                copyToNative(payload, requestPtr);
            }
            if (rawFds.length > 0) {
                long fdBytes = (long) rawFds.length * Integer.BYTES;
                fdPtr = UnmanagedMemory.malloc(WordFactory.unsigned(fdBytes));
                if (fdPtr.isNull()) {
                    return new NativeIsolateOutcome.GuestFailure("failed to allocate fd buffer");
                }
                for (int i = 0; i < rawFds.length; i++) {
                    fdPtr.write(i, rawFds[i]);
                }
            }
            responsePtr = UnmanagedMemory.malloc(maxResponseBytes);
            responseLenOut = UnmanagedMemory.calloc(Integer.BYTES);
            errorPtr = UnmanagedMemory.malloc(MAX_ERROR_BYTES);
            errorLenOut = UnmanagedMemory.calloc(Integer.BYTES);
            if (responsePtr.isNull()
                    || responseLenOut.isNull()
                    || errorPtr.isNull()
                    || errorLenOut.isNull()) {
                return new NativeIsolateOutcome.GuestFailure("failed to allocate isolate reply buffers");
            }

            child = Isolates.createIsolate(Isolates.CreateIsolateParameters.getDefault());
            if (child.isNull()) {
                return new NativeIsolateOutcome.GuestFailure("Isolates.createIsolate returned null");
            }
            int status =
                    DISPATCH_ENTRY
                            .getFunctionPointer()
                            .invoke(
                                    child,
                                    methodWire,
                                    requestPtr,
                                    payload.length,
                                    fdPtr,
                                    rawFds.length,
                                    responsePtr,
                                    maxResponseBytes,
                                    responseLenOut,
                                    errorPtr,
                                    MAX_ERROR_BYTES,
                                    errorLenOut);
            return decodeOutcome(
                    status, methodWire, responsePtr, maxResponseBytes, responseLenOut, errorPtr, errorLenOut);
        } catch (Throwable failure) {
            String message = failure.getMessage();
            return new NativeIsolateOutcome.GuestFailure(
                    message != null ? message : failure.getClass().getName());
        } finally {
            try {
                if (child.isNonNull()) {
                    Isolates.tearDownIsolate(child);
                }
            } finally {
                int writtenResponseLen =
                        responseLenOut.isNonNull()
                                ? Math.max(0, Math.min(responseLenOut.read(), maxResponseBytes))
                                : 0;
                int writtenErrorLen =
                        errorLenOut.isNonNull()
                                ? Math.max(0, Math.min(errorLenOut.read(), MAX_ERROR_BYTES))
                                : 0;
                zeroAndFree(requestPtr, payload.length);
                if (fdPtr.isNonNull()) {
                    for (int i = 0; i < rawFds.length; i++) {
                        fdPtr.write(i, 0);
                    }
                    UnmanagedMemory.free(fdPtr);
                }
                zeroAndFree(responsePtr, writtenResponseLen);
                if (responseLenOut.isNonNull()) {
                    UnmanagedMemory.free(responseLenOut);
                }
                zeroAndFree(errorPtr, writtenErrorLen);
                if (errorLenOut.isNonNull()) {
                    UnmanagedMemory.free(errorLenOut);
                }
            }
        }
    }

    private static NativeIsolateOutcome decodeOutcome(
            int status,
            int methodWire,
            CCharPointer responsePtr,
            int maxResponseBytes,
            CIntPointer responseLenOut,
            CCharPointer errorPtr,
            CIntPointer errorLenOut) {
        if (status == STATUS_OK) {
            int responseLen = responseLenOut.read();
            if (responseLen < 0 || responseLen > maxResponseBytes) {
                return new NativeIsolateOutcome.GuestFailure(
                        "isolate returned invalid response length: " + responseLen);
            }
            return new NativeIsolateOutcome.Success(copyFromNative(responsePtr, responseLen));
        }
        if (status == STATUS_GUEST_FAILURE) {
            int errLen = Math.max(0, Math.min(errorLenOut.read(), MAX_ERROR_BYTES));
            byte[] errBytes = copyFromNative(errorPtr, errLen);
            String message =
                    errBytes.length > 0 ? new String(errBytes, StandardCharsets.UTF_8) : "guest isolate failure";
            return new NativeIsolateOutcome.GuestFailure(message);
        }
        if (status == STATUS_RESPONSE_TOO_LARGE) {
            return new NativeIsolateOutcome.GuestFailure("isolate response exceeded maxResponseBytes");
        }
        if (status == STATUS_UNKNOWN_METHOD) {
            return new NativeIsolateOutcome.GuestFailure("unknown portal method " + methodWire);
        }
        return new NativeIsolateOutcome.GuestFailure("unexpected isolate status " + status);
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
            byte[] requestBytes = requestLen > 0 ? copyFromNative(requestPtr, requestLen) : new byte[0];
            byte[] replyBytes = dispatchMethod(methodWire, requestBytes, fdArrayPtr, fdCount);
            if (replyBytes == null) {
                return STATUS_UNKNOWN_METHOD;
            }
            if (replyBytes.length > maxResponseLen) {
                return STATUS_RESPONSE_TOO_LARGE;
            }
            copyToNative(replyBytes, responsePtr);
            responseLenOut.write(replyBytes.length);
            return STATUS_OK;
        } catch (Throwable failure) {
            try {
                writeError(failure, errorPtr, maxErrorLen, errorLenOut);
            } catch (Throwable ignored) {
                // Leave errorLenOut at 0 so the outer isolate reports a clean GuestFailure instead of aborting.
            }
            return STATUS_GUEST_FAILURE;
        }
    }

    private static byte[] dispatchMethod(
            int methodWire, byte[] requestBytes, CIntPointer fdArrayPtr, int fdCount)
            throws InterruptedException {
        if (methodWire == PortalMethod.Echo.INSTANCE.getWire()) {
            return requestBytes;
        }
        if (methodWire == PortalMethod.Checksum.INSTANCE.getWire()) {
            if (fdCount != 1 || fdArrayPtr.isNull()) {
                throw new IllegalArgumentException("checksum requires exactly 1 borrowed fd");
            }
            return computeChecksum(fdArrayPtr.read(0));
        }
        if (methodWire == PortalMethod.Sleep.INSTANCE.getWire()) {
            long sleepMs = parseSleepMs(requestBytes);
            Thread.sleep(Math.max(0L, sleepMs));
            return new byte[0];
        }
        if (methodWire == PortalNativeWorkerMain.MMAP_WX_PROBE_METHOD_ID) {
            return PortalNativeWorkerMain.INSTANCE.probeMmapWxErrno(LinuxNative.INSTANCE.snapshot());
        }
        if (methodWire == PortalNativeIsolateDispatch.ISOLATE_STATIC_SENTINEL_METHOD_ID) {
            String previous = tenantStaticSentinel;
            tenantStaticSentinel = new String(requestBytes, StandardCharsets.UTF_8);
            long pid = ProcessHandle.current().pid();
            return ("prev=" + previous + ",pid=" + pid).getBytes(StandardCharsets.UTF_8);
        }
        if (methodWire == PortalNativeIsolateDispatch.ISOLATE_EXCEPTION_METHOD_ID) {
            tenantStaticSentinel = "poisoned-before-throw";
            String detail = new String(requestBytes, StandardCharsets.UTF_8);
            throw new IllegalStateException("guest isolate boom: " + detail);
        }
        return null;
    }

    private static byte[] computeChecksum(int rawFd) {
        CCharPointer buf = UnmanagedMemory.malloc(CHECKSUM_CHUNK_BYTES);
        if (buf.isNull()) {
            throw new OutOfMemoryError("failed to allocate checksum buffer");
        }
        Adler32 adler = new Adler32();
        try {
            byte[] chunk = new byte[CHECKSUM_CHUNK_BYTES];
            while (true) {
                long n = posixRead(rawFd, buf, WordFactory.unsigned(CHECKSUM_CHUNK_BYTES));
                if (n < 0L) {
                    int errno = errnoLocation().read();
                    if (errno == NativeConstants.EINTR) {
                        continue;
                    }
                    throw new IllegalStateException("isolate fd read failed errno=" + errno);
                }
                if (n == 0L) {
                    break;
                }
                if (n > CHECKSUM_CHUNK_BYTES) {
                    throw new IllegalStateException("isolate fd read returned invalid byte count: " + n);
                }
                int count = (int) n;
                for (int i = 0; i < count; i++) {
                    chunk[i] = buf.read(i);
                }
                adler.update(chunk, 0, count);
            }
        } finally {
            UnmanagedMemory.free(buf);
        }
        return ByteBuffer.allocate(Integer.BYTES)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt((int) adler.getValue())
                .array();
    }

    private static long parseSleepMs(byte[] payload) {
        if (payload.length < Integer.BYTES) {
            return 0L;
        }
        return ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN).getInt();
    }

    private static void writeError(
            Throwable failure, CCharPointer errorPtr, int maxErrorLen, CIntPointer errorLenOut) {
        String raw = failure.getMessage();
        String text = raw != null && !raw.isEmpty() ? raw : failure.getClass().getName();
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        int len = Math.min(bytes.length, maxErrorLen);
        for (int i = 0; i < len; i++) {
            errorPtr.write(i, bytes[i]);
        }
        errorLenOut.write(len);
    }

    private static void copyToNative(byte[] src, CCharPointer dst) {
        for (int i = 0; i < src.length; i++) {
            dst.write(i, src[i]);
        }
    }

    private static byte[] copyFromNative(CCharPointer src, int len) {
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = src.read(i);
        }
        return out;
    }

    private static void zeroAndFree(CCharPointer ptr, int len) {
        if (ptr.isNull()) {
            return;
        }
        for (int i = 0; i < len; i++) {
            ptr.write(i, (byte) 0);
        }
        UnmanagedMemory.free(ptr);
    }
}
