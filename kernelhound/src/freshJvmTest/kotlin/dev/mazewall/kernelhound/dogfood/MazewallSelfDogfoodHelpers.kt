@file:OptIn(dev.mazewall.enforcer.api.MazewallExperimental::class)

package dev.mazewall.kernelhound.dogfood

import dev.mazewall.enforcer.api.SubprocessChannel
import java.nio.file.Files
import java.nio.file.Path

internal object ProxyWriteHelper {
    fun writePayload(
        channel: SubprocessChannel,
        payload: ByteArray,
    ) {
        channel.outputStream.write(payload)
    }
}

internal object DogfoodCatalogReader {
    fun readEntry(
        catalogDir: Path,
        relativePath: String,
    ): String = readExactFile(catalogDir.resolve(relativePath))

    fun readExactFile(path: Path): String = Files.readString(path)
}

internal val PROXY_ECHO_HELPER_C: String =
    """
    #include <signal.h>
    #include <stdio.h>
    #include <string.h>
    #include <sys/socket.h>
    #include <unistd.h>
    int main(int argc, char **argv) {
        signal(SIGPIPE, SIG_IGN);
        if (argc >= 2 && strcmp(argv[1], "deny-all") == 0) {
            FILE *f = (argc >= 3) ? fopen(argv[2], "r") : NULL;
            if (!f) return 2;
            char buf[256];
            size_t n = fread(buf, 1, sizeof(buf), f);
            fclose(f);
            return (n > 0 && fwrite(buf, 1, n, stdout) != n) ? 3 : 0;
        }
        if (argc >= 2 && strcmp(argv[1], "proxy-echo") == 0) {
            char buf[4096];
            ssize_t n;
            while ((n = read(3, buf, sizeof(buf))) > 0) {
                for (ssize_t off = 0, w; off < n; off += w) {
                    if ((w = write(3, buf + off, (size_t)(n - off))) <= 0) return 0;
                }
            }
            shutdown(3, SHUT_WR);
            return 0;
        }
        return 1;
    }
    """.trimIndent()
