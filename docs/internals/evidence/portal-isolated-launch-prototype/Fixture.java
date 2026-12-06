import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

public final class Fixture {
    private static native int receiveFixtureByte();

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        long brokerPid = Long.parseLong(args[1]);
        var status = Files.readString(Path.of("/proc/self/status"));
        if (ProcessHandle.current().pid() != 1
            || Files.exists(Path.of("/proc", Long.toString(brokerPid)))
            || !Files.isDirectory(Path.of("/proc/self/task"))
            || !status.contains("NoNewPrivs:\t1")) {
            throw new IllegalStateException("worker namespace or privilege check failed");
        }
        var input = new DataInputStream(System.in);
        var output = new DataOutputStream(System.out);
        output.writeByte(1);
        output.flush();
        byte[] frame = input.readNBytes(28);
        byte[] expected = java.util.HexFormat.of().parseHex("4d575031010000000000000100000001000000040100000070696e67");
        if (!java.util.Arrays.equals(frame, expected)) throw new IllegalArgumentException("bad fixture frame");
        output.writeByte(2);
        output.flush();
        if (receiveFixtureByte() != 88) throw new IllegalStateException("bad descriptor payload");
        frame[4] = 2;
        frame[20] = 0;
        output.write(frame);
        output.flush();
        while (input.read() >= 0) {}
    }
}
