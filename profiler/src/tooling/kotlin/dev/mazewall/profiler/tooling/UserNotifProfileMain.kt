package dev.mazewall.profiler.tooling

import dev.mazewall.profiler.api.ProfileDocument
import dev.mazewall.profiler.api.Profiler
import java.io.File
import java.net.URLClassLoader
import java.nio.file.Files
import java.nio.file.Path
import kotlin.system.exitProcess

private const val EXIT_USAGE = 2
private const val EXIT_FAILURE = 1

private data class UserNotifProfileCliConfig(
    val mainClass: String,
    val classpathEntries: List<Path>,
    val outProfileDoc: Path,
    val outSbobYaml: Path?,
    val readyFile: Path?,
    val appArgs: Array<String>,
)

private class CliArgAccumulator {
    var mainClass: String? = null
    val classpathEntries = mutableListOf<Path>()
    var outProfileDoc: Path? = null
    var outSbobYaml: Path? = null
    var readyFile: Path? = null
    val appArgs = mutableListOf<String>()

    fun applyFlag(
        flag: String,
        value: String,
    ): Boolean =
        when (flag) {
            "--main-class" -> true.also { mainClass = value }
            "--app-classpath" -> {
                value
                    .split(File.pathSeparator)
                    .filter(String::isNotBlank)
                    .mapTo(classpathEntries) { Path.of(it) }
                true
            }
            "--out-profile-doc" -> true.also { outProfileDoc = Path.of(value) }
            "--out-sbob-yaml" -> true.also { outSbobYaml = Path.of(value) }
            "--ready-file" -> true.also { readyFile = Path.of(value) }
            else -> false
        }

    fun build(): UserNotifProfileCliConfig? {
        val resolvedMain = mainClass?.takeIf(String::isNotBlank)
        val resolvedOut = outProfileDoc
        return if (resolvedMain != null && resolvedOut != null) {
            UserNotifProfileCliConfig(
                mainClass = resolvedMain,
                classpathEntries = classpathEntries,
                outProfileDoc = resolvedOut,
                outSbobYaml = outSbobYaml,
                readyFile = readyFile,
                appArgs = appArgs.toTypedArray(),
            )
        } else {
            null
        }
    }
}

private fun parseArgs(args: Array<String>): UserNotifProfileCliConfig? {
    val acc = CliArgAccumulator()
    var idx = 0
    var afterSeparator = false
    var valid = true
    while (idx < args.size && valid) {
        val token = args[idx]
        if (afterSeparator) {
            acc.appArgs.add(token)
            idx += 1
        } else if (token == "--") {
            afterSeparator = true
            idx += 1
        } else {
            val value = args.getOrNull(idx + 1)
            valid = value != null && acc.applyFlag(token, value)
            idx += 2
        }
    }
    return if (valid) acc.build() else null
}

private fun runWithConfig(config: UserNotifProfileCliConfig): Int {
    val urls = config.classpathEntries.map { it.toUri().toURL() }.toTypedArray()
    val loader = URLClassLoader(urls, UserNotifProfileCliConfig::class.java.classLoader)
    return loader.use { urlLoader ->
        val targetClass = Class.forName(config.mainClass, true, urlLoader)
        val mainMethod = targetClass.getMethod("main", Array<String>::class.java)
        val previousLoader = Thread.currentThread().contextClassLoader
        Thread.currentThread().contextClassLoader = urlLoader
        try {
            config.readyFile?.let { ready ->
                ready.parent?.let(Files::createDirectories)
                Files.writeString(ready, "ready\n")
            }
            val result =
                Profiler.profile(processWide = true, captureStackTraces = true) {
                    try {
                        mainMethod.invoke(null, config.appArgs)
                    } catch (failure: ReflectiveOperationException) {
                        val cause = failure.cause ?: failure
                        System.err.println("Target main failed: ${cause.javaClass.name}: ${cause.message.orEmpty()}")
                        throw cause
                    }
                }
            writeParentAndFile(config.outProfileDoc, ProfileDocument.from(result).toJson())
            config.outSbobYaml?.let { yamlOut ->
                writeParentAndFile(
                    yamlOut,
                    result.behavior.toRuntimeProfileYaml("user-notif-parity", coverage = result.coverage),
                )
            }
            0
        } finally {
            Thread.currentThread().contextClassLoader = previousLoader
        }
    }
}

private fun writeParentAndFile(
    target: Path,
    content: String,
) {
    target.parent?.let(Files::createDirectories)
    Files.writeString(target, content)
}

public object UserNotifProfileMain {
    @JvmStatic
    public fun main(args: Array<String>) {
        val config = parseArgs(args)
        if (config == null) {
            System.err.println(
                "Usage: UserNotifProfileMain --main-class <fqcn> --out-profile-doc <path> " +
                    "[--app-classpath <entries>] [--out-sbob-yaml <path>] [--ready-file <path>] [-- <app-args...>]",
            )
            exitProcess(EXIT_USAGE)
        }
        val code =
            try {
                runWithConfig(config)
            } catch (_: ReflectiveOperationException) {
                EXIT_FAILURE
            }
        if (code != 0) {
            exitProcess(code)
        }
    }
}
