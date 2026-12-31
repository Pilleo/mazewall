package dev.mazewall.portal.worker.nativeimage;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import org.graalvm.nativeimage.c.function.CFunction;
import org.graalvm.nativeimage.c.type.CIntPointer;
import org.graalvm.word.PointerBase;
import org.graalvm.word.UnsignedWord;
import org.graalvm.word.WordFactory;

/** Test-only W^X mmap(PROT_READ|PROT_EXEC) probe; never linked into production native worker ELF. */
final class NativeWxProbe {
    private static final int PROT_READ = 0x1;
    private static final int PROT_EXEC = 0x4;
    private static final int MAP_PRIVATE = 0x02;
    private static final int MAP_ANONYMOUS = 0x20;
    private static final long PROBE_PAGE_BYTES = 4096L;

    private NativeWxProbe() {}

    @CFunction("mmap")
    private static native PointerBase posixMmap(
            PointerBase addr, UnsignedWord length, int prot, int flags, int fd, long offset);

    @CFunction("munmap")
    private static native int posixMunmap(PointerBase addr, UnsignedWord length);

    @CFunction("__errno_location")
    private static native CIntPointer errnoLocation();

    static byte[] probeMmapWxErrno() {
        PointerBase mapped =
                posixMmap(
                        WordFactory.nullPointer(),
                        WordFactory.unsigned(PROBE_PAGE_BYTES),
                        PROT_READ | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS,
                        -1,
                        0L);
        int errno;
        if (mapped.equal(WordFactory.signed(-1))) {
            errno = errnoLocation().read();
        } else {
            posixMunmap(mapped, WordFactory.unsigned(PROBE_PAGE_BYTES));
            errno = 0;
        }
        return ByteBuffer.allocate(Integer.BYTES).order(ByteOrder.BIG_ENDIAN).putInt(errno).array();
    }
}
