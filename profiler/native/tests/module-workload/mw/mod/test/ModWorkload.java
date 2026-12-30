package mw.mod.test;

import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;

public final class ModWorkload {
    private ModWorkload() {}

    public static void main(String[] args) throws Exception {
        Path tmp = Files.createTempFile("mw-mod-test-", ".bin");
        try {
            Files.writeString(tmp, "mod-ok");
            try (RandomAccessFile raf = new RandomAccessFile(tmp.toFile(), "r")) {
                if (raf.read() != 'm') {
                    throw new AssertionError("unexpected RAF byte");
                }
            }
            System.out.println("MOD_READY");
            System.out.flush();
            while (System.in.read() >= 0) {
                // Wait for parent test harness to inspect mw_stack_dict_v1.
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
