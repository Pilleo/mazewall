package mw.ebpf.mod.test;

import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;

public final class ModWorkload {
    private ModWorkload() {}

    public static void main(String[] args) throws Exception {
        Path tmp = Files.createTempFile("mw-ebpf-mod-test-", ".bin");
        try {
            Files.writeString(tmp, "ebpf-mod-ok");
            try (RandomAccessFile raf = new RandomAccessFile(tmp.toFile(), "r")) {
                if (raf.read() != 'e') {
                    throw new AssertionError("unexpected RAF byte");
                }
            }
            System.out.println("EBPF_MOD_OK");
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
