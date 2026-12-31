package preview

import dev.mazewall.profiler.api.MazewallProfiler
import dev.mazewall.profiler.api.ProfileOptions
import dev.mazewall.profiler.api.ProfileStrategy
import java.nio.file.Files

fun main() {
    val input = Files.createTempFile("mazewall-preview-", ".txt").toRealPath()
    try {
        Files.writeString(input, "preview consumer")
        val options = ProfileOptions(strategy = ProfileStrategy.USER_NOTIF)
        MazewallProfiler.open(options).use { profiler ->
            val result = profiler.profile { Files.readString(input) }
            check(result.value == "preview consumer")
            check(result.coverage.strategy == ProfileStrategy.USER_NOTIF)
            check(result.coverage.drainComplete && result.coverage.droppedEvents == 0)
            check(input.toString() in result.behavior.opens) { "The workload file was absent from the profile" }
            println(result.toProfileDocumentJson())
        }
    } finally {
        Files.deleteIfExists(input)
    }
}
