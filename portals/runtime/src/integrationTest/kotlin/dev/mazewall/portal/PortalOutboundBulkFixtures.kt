package dev.mazewall.portal

internal object PortalOutboundBulkFixtures {
    const val RAW_HANDLER_CLASS_NAME: String = "test.outbound.OutboundBulkHandler"
    const val ISOLATE_IMPL_CLASS_NAME: String = "test.outbound.OutboundBlobServiceImpl"

    fun rawHandlerSource(): String = rawHandlerHeader() + "\n" + rawHandlerMethods()

    fun isolateContractSources(): Map<String, String> =
        mapOf(
            "test.outbound.OutboundBlobService" to
                """
                package test.outbound;
                import dev.mazewall.portal.PortalBlob;
                public interface OutboundBlobService {
                    PortalBlob produceBytes(int size, int seed);
                    PortalBlob produceStream(int size, int seed);
                    PortalBlob echoBlob(PortalBlob input);
                    String checkMemfdDenied();
                }
                """.trimIndent(),
        )

    fun isolateImplSources(): Map<String, String> =
        mapOf(
            ISOLATE_IMPL_CLASS_NAME to
                """
                package test.outbound;
                import dev.mazewall.portal.PortalBlob;
                import java.io.ByteArrayInputStream;
                import java.io.IOException;
                import java.io.InputStream;
                public final class OutboundBlobServiceImpl implements OutboundBlobService {
                    @Override
                    public PortalBlob produceBytes(int size, int seed) {
                        return PortalBlob.fromBytes(pattern(size, seed));
                    }
                    @Override
                    public PortalBlob produceStream(int size, int seed) {
                        return PortalBlob.fromStream(new ByteArrayInputStream(pattern(size, seed)), size);
                    }
                    @Override
                    public PortalBlob echoBlob(PortalBlob input) {
                        try (InputStream in = input.asInputStream()) {
                            byte[] raw = in.readAllBytes();
                            byte[] flipped = new byte[raw.length];
                            for (int i = 0; i < raw.length; i++) {
                                flipped[i] = (byte) (raw[i] ^ 0x5A);
                            }
                            return PortalBlob.fromBytes(flipped);
                        } catch (IOException e) {
                            throw new IllegalStateException("failed reading input blob", e);
                        }
                    }
                    @Override
                    public String checkMemfdDenied() {
                        // In a hardened worker JVM, PortalBlob.fromBytes inside worker scope MUST NOT call memfd_create.
                        return "worker-scope-ok";
                    }
                    private static byte[] pattern(int size, int seed) {
                        byte[] out = new byte[size];
                        for (int i = 0; i < size; i++) {
                            out[i] = (byte) ((i * 31 + seed) ^ (i >>> 12));
                        }
                        return out;
                    }
                }
                """.trimIndent(),
        )

    private fun rawHandlerHeader(): String =
        """
        package test.outbound;

        import dev.mazewall.ffi.Layouts;
        import dev.mazewall.ffi.NativeConstants;
        import dev.mazewall.ffi.memory.ManagedSegment;
        import dev.mazewall.ffi.memory.NativeArena;
        import dev.mazewall.platform.engine.LinuxNative;
        import dev.mazewall.platform.fd.FdOwnership;
        import dev.mazewall.platform.fd.FdState;
        import dev.mazewall.platform.fd.FileDescriptor;
        import dev.mazewall.portal.Capability;
        import dev.mazewall.portal.RawPortalHandler;
        import java.lang.foreign.Arena;
        import java.lang.foreign.FunctionDescriptor;
        import java.lang.foreign.Linker;
        import java.lang.foreign.MemorySegment;
        import java.lang.foreign.StructLayout;
        import java.lang.foreign.ValueLayout;
        import java.lang.invoke.MethodHandle;
        import java.lang.invoke.VarHandle;
        import java.nio.ByteBuffer;
        import java.nio.charset.StandardCharsets;
        import java.util.List;

        public final class OutboundBulkHandler implements RawPortalHandler {
            private static final int MAP_SHARED = 1;
            private static final int CHUNK_BYTES = 256 * 1024;
            private static final Linker LINKER = Linker.nativeLinker();
            private static final StructLayout ERRNO_LAYOUT = Linker.Option.captureStateLayout();
            private static final VarHandle ERRNO_HANDLE = ERRNO_LAYOUT.varHandle(java.lang.foreign.MemoryLayout.PathElement.groupElement("errno"));
            private static final Linker.Option CAPTURE_ERRNO = Linker.Option.captureCallState("errno");
            private static final MethodHandle MMAP =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("mmap"),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG),
                    CAPTURE_ERRNO
                );
            private static final MethodHandle VMSPLICE =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("vmsplice"),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT),
                    CAPTURE_ERRNO
                );
            private static final MethodHandle MEMFD_CREATE =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("memfd_create"),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                    CAPTURE_ERRNO
                );
            private static final MethodHandle SENDMSG =
                LINKER.downcallHandle(
                    LINKER.defaultLookup().findOrThrow("sendmsg"),
                    FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
                    CAPTURE_ERRNO
                );
            private static volatile long leakedMmapAddr = 0L;

            @Override
            public byte[] handle(String toolId, byte[] payload, List<Capability.ReadFd> capabilities) {
                return switch (toolId) {
                    case "memfd-write-64m" -> writePattern(capabilities.get(0), 64L * 1024L * 1024L, 23);
                    case "memfd-write-small" -> writePattern(capabilities.get(0), 4096L, 23);
                    case "memfd-leak-writable-mmap" -> writeAndLeakWritableMmap(capabilities.get(0));
                    case "pipe-write-1m" -> writePattern(capabilities.get(0), 1024L * 1024L, 53);
                    case "pipe-vmsplice" -> attemptVmsplice(capabilities.get(0));
                    case "check-worker-denials" -> checkWorkerDenials();
                    default -> throw new IllegalArgumentException("Unknown toolId: " + toolId);
                };
            }
        """.trimIndent()

    private fun rawHandlerMethods(): String =
        """
            private static byte[] writePattern(Capability.ReadFd target, long totalBytes, int seed) {
                return target.borrow(fd -> {
                    byte[] chunk = new byte[CHUNK_BYTES];
                    try (NativeArena arena = NativeArena.Companion.ofConfined()) {
                        ManagedSegment scratch = arena.allocate(CHUNK_BYTES, 8L);
                        long offset = 0L;
                        while (offset < totalBytes) {
                            int count = (int) Math.min(CHUNK_BYTES, totalBytes - offset);
                            for (int i = 0; i < count; i++) {
                                int pos = (int) (offset + i);
                                chunk[i] = (byte) ((pos * 31 + seed) ^ (pos >>> 12));
                            }
                            ManagedSegment.Companion.copy(chunk, 0, scratch, 0L, count);
                            writeFully(fd, scratch, count);
                            offset += count;
                        }
                    }
                    return ByteBuffer.allocate(Long.BYTES).putLong(totalBytes).array();
                });
            }

            private static byte[] writeAndLeakWritableMmap(Capability.ReadFd target) {
                return target.borrow(fd -> {
                    int length = 4096;
                    try (NativeArena arena = NativeArena.Companion.ofConfined()) {
                        ManagedSegment scratch = arena.allocate(length, 8L);
                        writeFully(fd, scratch, length);
                    }
                    try (Arena arena = Arena.ofConfined()) {
                        MemorySegment err = arena.allocate(ERRNO_LAYOUT);
                        MemorySegment mapped = (MemorySegment) MMAP.invokeExact(
                            err,
                            MemorySegment.NULL,
                            (long) length,
                            NativeConstants.PROT_READ | NativeConstants.PROT_WRITE,
                            MAP_SHARED,
                            fd.getValue(),
                            0L
                        );
                        if (mapped.address() == -1L) {
                            throw new IllegalStateException("Expected writable MAP_SHARED mmap to succeed before sealing, errno=" + ERRNO_HANDLE.get(err, 0L));
                        }
                        leakedMmapAddr = mapped.address();
                        return ByteBuffer.allocate(Long.BYTES).putLong(length).array();
                    } catch (Throwable t) {
                        throw new IllegalStateException("mmap failed", t);
                    }
                });
            }

            private static byte[] attemptVmsplice(Capability.ReadFd pipeWriteEnd) {
                return pipeWriteEnd.borrow(fd -> {
                    try (Arena arena = Arena.ofConfined()) {
                        MemorySegment err = arena.allocate(ERRNO_LAYOUT);
                        MemorySegment page = arena.allocate(4096L, 4096L);
                        MemorySegment iov = arena.allocate(Layouts.INSTANCE.getIOVEC().byteSize(), 8L);
                        iov.set(ValueLayout.JAVA_LONG, Layouts.INSTANCE.getIOVEC_BASE_OFFSET(), page.address());
                        iov.set(ValueLayout.JAVA_LONG, Layouts.INSTANCE.getIOVEC_LEN_OFFSET(), 4096L);
                        long rc = (long) VMSPLICE.invokeExact(err, fd.getValue(), iov, 1L, 0);
                        if (rc < 0L) {
                            return ("vmsplice=" + (int) ERRNO_HANDLE.get(err, 0L)).getBytes(StandardCharsets.UTF_8);
                        }
                        return ("vmsplice=OK:" + rc).getBytes(StandardCharsets.UTF_8);
                    } catch (Throwable t) {
                        throw new IllegalStateException("vmsplice invocation failed", t);
                    }
                });
            }

            private static byte[] checkWorkerDenials() {
                try (Arena arena = Arena.ofConfined()) {
                    MemorySegment err = arena.allocate(ERRNO_LAYOUT);
                    MemorySegment name = arena.allocateFrom("denied");
                    int memfdRc = (int) MEMFD_CREATE.invokeExact(err, name, NativeConstants.MFD_CLOEXEC);
                    int memfdErrno = memfdRc < 0 ? (int) ERRNO_HANDLE.get(err, 0L) : -1;
                    ERRNO_HANDLE.set(err, 0L, 0);
                    long sendmsgRc = (long) SENDMSG.invokeExact(err, -1, MemorySegment.NULL, 0);
                    int sendmsgErrno = sendmsgRc < 0L ? (int) ERRNO_HANDLE.get(err, 0L) : -1;
                    return ("memfd=" + memfdErrno + ";sendmsg=" + sendmsgErrno).getBytes(StandardCharsets.UTF_8);
                } catch (Throwable t) {
                    throw new IllegalStateException("denial check failed", t);
                }
            }

            private static void writeFully(FileDescriptor<?, ? extends FdState.Open, ? extends FdOwnership> fd, ManagedSegment scratch, int totalBytes) {
                int written = 0;
                while (written < totalBytes) {
                    long remaining = totalBytes - written;
                    ManagedSegment slice = (written == 0) ? scratch : scratch.asSlice(written, remaining);
                    LinuxNative.SyscallResult<Long, ?> res = LinuxNative.INSTANCE.getMemory().write(fd, slice, remaining);
                    if (res instanceof LinuxNative.SyscallResult.Success<?, ?> ok) {
                        int count = ((Number) ok.getValue()).intValue();
                        if (count <= 0 || count > remaining) {
                            throw new IllegalStateException("Unexpected write count: " + count);
                        }
                        written += count;
                    } else if (res instanceof LinuxNative.SyscallResult.Error<?> err) {
                        if (err.getErrno() == NativeConstants.EINTR) continue;
                        throw new IllegalStateException("write failed errno=" + err.getErrno());
                    }
                }
            }
        }
        """.trimIndent()
}
