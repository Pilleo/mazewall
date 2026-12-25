package com.example.mazewall.confined;

import java.io.IOException;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.spi.FileSystemProvider;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Probe driver executed under libmazewall_manifest_probe.so to resolve libnio PLT slots and emit
 * Manifest v2, plus reflection-based enrollment helpers kept outside Kotlin test roots scanned by
 * VerifyTestReflectionRatchet and outside io.mazewall.* so modular -cp isolation is proven.
 */
public final class LiveStackModeBProbeDriver {
    public enum Mode {
        OPEN0_ALLOWED,
        OPENAT0_DFD_DENIED,
        UNENROLLED_DENIED,
        OUTSIDE_DENIED,
        SYMLINK_DENIED
    }

    public record Request(Mode mode, Path appDir, Path outsideFile) {}

    public static final class EnrollmentData {
        public final List<Class<?>> owners;
        public final List<Executable> methods;
        public final List<List<Executable>> corridors;

        EnrollmentData(List<Class<?>> owners, List<Executable> methods, List<List<Executable>> corridors) {
            this.owners = owners;
            this.methods = methods;
            this.corridors = corridors;
        }
    }

    /** Enrolled helper NOT listed in corridors so Mode B rejects its open0 frame chain. */
    public static final class UnenrolledHelper {
        private UnenrolledHelper() {}

        public static String openUnenrolled(Path file) throws IOException {
            return readAll(FileChannel.open(file, StandardOpenOption.READ));
        }
    }

    /**
     * Reviewed Mode B operation callable submitted directly across 4 concurrent worker threads.
     * Implements Callable<Object> so javac emits no synthetic bridge call() method.
     */
    public static final class EnrolledOperation implements Callable<Object> {
        private final Request request;
        private final CountDownLatch barrier;

        public EnrolledOperation(Request request, CountDownLatch barrier) {
            this.request = request;
            this.barrier = barrier;
        }

        @Override
        public Object call() throws Exception {
            if (barrier != null) {
                barrier.countDown();
                if (!barrier.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("worker barrier timeout");
                }
            }
            Path allowed = request.appDir().resolve("allowed.txt");
            return switch (request.mode()) {
                case OPEN0_ALLOWED -> readAll(FileChannel.open(allowed, StandardOpenOption.READ));
                case OPENAT0_DFD_DENIED -> {
                    try {
                        readViaOpenat(request.appDir(), allowed.getFileName());
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case UNENROLLED_DENIED -> {
                    try {
                        UnenrolledHelper.openUnenrolled(allowed);
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case OUTSIDE_DENIED -> {
                    try {
                        readAll(FileChannel.open(request.outsideFile(), StandardOpenOption.READ));
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
                case SYMLINK_DENIED -> {
                    try {
                        readAll(FileChannel.open(request.appDir().resolve("escape.txt"), StandardOpenOption.READ));
                        yield "UNEXPECTED_ALLOW";
                    } catch (IOException expected) {
                        yield "DENIED_IO";
                    }
                }
            };
        }
    }

    public static void assertUntrustedBoundariesBlocked() {
        try {
            Linker.nativeLinker().downcallHandle(FunctionDescriptor.ofVoid());
            throw new AssertionError("untrusted -cp code must not obtain FFM downcallHandle");
        } catch (IllegalCallerException expected) {
            // Expected under --enable-native-access=io.mazewall.platform --illegal-native-access=deny
        }
        try {
            Class<?> bootstrap = Class.forName("io.mazewall.ffi.internal.LiveStackBootstrap");
            bootstrap.getDeclaredMethod("probe0").invoke(null);
            throw new AssertionError("untrusted -cp code must not access io.mazewall.ffi.internal");
        } catch (IllegalAccessException expected) {
            // Expected because io.mazewall.platform does not export io.mazewall.ffi.internal to unnamed modules
        } catch (ReflectiveOperationException unexpected) {
            throw new AssertionError("unexpected reflective failure", unexpected);
        }
    }

    private static String readViaOpenat(Path appDir, Path fileName) throws IOException {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(appDir)) {
            if (!(stream instanceof SecureDirectoryStream<Path> secure)) {
                throw new IllegalStateException("expected SecureDirectoryStream on Linux");
            }
            try (SeekableByteChannel channel = secure.newByteChannel(fileName, Set.of(StandardOpenOption.READ))) {
                return readAll(channel);
            }
        }
    }

    private static String readAll(SeekableByteChannel channel) throws IOException {
        try (channel) {
            ByteBuffer buf = ByteBuffer.allocate(64);
            StringBuilder out = new StringBuilder();
            while (channel.read(buf) > 0) {
                buf.flip();
                out.append(StandardCharsets.UTF_8.decode(buf));
                buf.clear();
            }
            return out.toString();
        }
    }

    public static EnrollmentData buildEnrollment() throws Exception {
        Class<?> dispatcher = Class.forName("sun.nio.fs.UnixNativeDispatcher", false, null);
        Class<?> channelFactory = Class.forName("sun.nio.fs.UnixChannelFactory", false, null);
        Class<?> abstractProvider = Class.forName("sun.nio.fs.AbstractFileSystemProvider", false, null);
        Class<?> unixProvider = Class.forName("sun.nio.fs.UnixFileSystemProvider", false, null);
        Class<?> secureDir = Class.forName("sun.nio.fs.UnixSecureDirectoryStream", false, null);
        Class<?> unixPath = Class.forName("sun.nio.fs.UnixPath", false, null);
        Class<?> flagsClass = Class.forName("sun.nio.fs.UnixChannelFactory$Flags", false, null);

        Method open0 = dispatcher.getDeclaredMethod("open0", long.class, int.class, int.class);
        Method open = dispatcher.getDeclaredMethod("open", unixPath, int.class, int.class);
        Method openat0 = dispatcher.getDeclaredMethod("openat0", int.class, long.class, int.class, int.class);
        Method openat = dispatcher.getDeclaredMethod("openat", int.class, byte[].class, int.class, int.class);
        Method factoryOpen = channelFactory.getDeclaredMethod("open", int.class, unixPath, flagsClass, int.class);
        Method factoryNew4 = channelFactory.getDeclaredMethod("newFileChannel", int.class, unixPath, Set.class, int.class);
        Method factoryNew3 = channelFactory.getDeclaredMethod("newFileChannel", unixPath, Set.class, int.class);
        Method providerNew = unixProvider.getDeclaredMethod("newFileChannel", Path.class, Set.class, FileAttribute[].class);
        Method fcOpenSet = FileChannel.class.getDeclaredMethod("open", Path.class, Set.class, FileAttribute[].class);
        Method fcOpenArr = FileChannel.class.getDeclaredMethod("open", Path.class, OpenOption[].class);
        Method secureNew = secureDir.getDeclaredMethod("newByteChannel", Path.class, Set.class, FileAttribute[].class);
        Method secureNewBridge = secureDir.getDeclaredMethod("newByteChannel", Object.class, Set.class, FileAttribute[].class);
        Method entryCall = EnrolledOperation.class.getMethod("call");

        List<Class<?>> owners = new ArrayList<>();
        LinkedHashSet<Class<?>> ownerSet = new LinkedHashSet<>();
        Class<?>[] fixedOwners = {
            EnrolledOperation.class,
            UnenrolledHelper.class,
            LiveStackModeBProbeDriver.class,
            FileChannel.class,
            FileSystemProvider.class,
            abstractProvider,
            unixProvider,
            channelFactory,
            dispatcher,
            secureDir,
            Thread.class,
            ThreadPoolExecutor.class,
            Class.forName("java.util.concurrent.ThreadPoolExecutor$Worker"),
            FutureTask.class,
            Class.forName("java.util.concurrent.Executors$RunnableAdapter"),
            Class.forName("io.mazewall.enforcer.internal.execution.OwnedDomain"),
            Class.forName("io.mazewall.enforcer.internal.execution.OwnedDomain$WorkerRunnable"),
            Class.forName("io.mazewall.enforcer.internal.execution.OwnedInvocation"),
        };
        Collections.addAll(ownerSet, fixedOwners);
        owners.addAll(ownerSet);

        LinkedHashSet<Executable> methodSet = new LinkedHashSet<>();
        for (Class<?> owner : owners) {
            methodSet.addAll(Arrays.asList(owner.getDeclaredMethods()));
            methodSet.addAll(Arrays.asList(owner.getDeclaredConstructors()));
        }
        List<Executable> open0Corridor = List.of(
                open0, open, factoryOpen, factoryNew4, factoryNew3, providerNew, fcOpenSet, fcOpenArr, entryCall);
        List<Executable> openat0Corridor = List.of(
                openat0, openat, factoryOpen, factoryNew4, secureNew, secureNewBridge, entryCall);
        methodSet.addAll(open0Corridor);
        methodSet.addAll(openat0Corridor);

        List<Executable> methods = new ArrayList<>(methodSet);
        return new EnrollmentData(owners, methods, List.of(open0Corridor, openat0Corridor));
    }

    private static native void dump0();

    private LiveStackModeBProbeDriver() {}

    public static void main(String[] args) throws Exception {
        // Resolve both open0 and openat0 lazy PLT slots in libnio.so before dumping Manifest v2.
        try (var in = Files.newInputStream(Path.of("/dev/null"))) {
            in.read();
        }
        Path appDir = Path.of("app");
        if (Files.isDirectory(appDir) && Files.isRegularFile(appDir.resolve("allowed.txt"))) {
            try (DirectoryStream<Path> dir = Files.newDirectoryStream(appDir)) {
                if (dir instanceof SecureDirectoryStream<Path> secure) {
                    try (SeekableByteChannel ch = secure.newByteChannel(Path.of("allowed.txt"), Set.of(StandardOpenOption.READ))) {
                        ch.read(ByteBuffer.allocate(8));
                    }
                }
            }
        }
        // Trigger libsyslookup.so and helper native library loads so Manifest v2 includes them.
        Linker.nativeLinker().defaultLookup().find("strlen");
        ProcessHandle.current().pid();
        java.lang.management.ManagementFactory.getRuntimeMXBean().getInputArguments();
        java.nio.channels.SocketChannel.open(java.net.StandardProtocolFamily.UNIX).close();
        for (String name : args) {
            Class.forName(name, false, ClassLoader.getSystemClassLoader());
        }
        dump0();
    }
}
