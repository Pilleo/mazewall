package dev.mazewall.landlock

import dev.mazewall.ffi.NativeConstants
import dev.mazewall.platform.fd.CleanupFailures
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.TimeUnit

internal object OwnedProcFdReopenSupport {
    fun awaitWorker(
        worker: Thread,
        release: () -> Unit,
        retired: () -> Unit,
        join: () -> Unit = { worker.join(10_000) },
        operation: () -> Unit,
    ) {
        var interrupted = Thread.interrupted()
        var failure: Throwable? = null

        fun attempt(action: () -> Unit) {
            runCatching(action).exceptionOrNull()?.let { caught ->
                if (caught is InterruptedException) interrupted = true
                failure = CleanupFailures.merge(failure, caught)
            }
            interrupted = Thread.interrupted() || interrupted
        }
        try {
            attempt {
                if (interrupted) throw InterruptedException("Worker await was already interrupted")
                operation()
            }
            attempt(release)
            attempt(join)
            if (worker.isAlive) {
                attempt { error("Worker retirement timeout") }
            } else {
                // Termination detection publishes the trace even if join itself failed.
                attempt(retired)
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
        failure?.let { throw it }
    }

    fun retireSetupOwners(
        worker: Thread?,
        resources: List<AutoCloseable>,
        receipts: MutableList<String>,
        original: Throwable?,
    ): Throwable? {
        var failure = original
        if (worker?.isAlive != true) {
            resources.asReversed().forEach { owner ->
                runCatching { owner.close() }.exceptionOrNull()?.let { cleanup ->
                    failure = CleanupFailures.merge(failure, cleanup)
                }
            }
        } else {
            receipts += "OWNERS_RETAINED worker-alive=true child-process-retirement-required"
        }
        return failure
    }

    fun awaitFifo(fifo: Process) {
        var interrupted = Thread.interrupted()
        var failure: Throwable? = null

        fun attempt(action: () -> Unit) {
            runCatching(action).exceptionOrNull()?.let { caught ->
                if (caught is InterruptedException) interrupted = true
                failure = CleanupFailures.merge(failure, caught)
            }
            interrupted = Thread.interrupted() || interrupted
        }
        try {
            attempt {
                if (interrupted) throw InterruptedException("FIFO await was already interrupted")
                check(fifo.waitFor(10, TimeUnit.SECONDS)) { "mkfifo timeout" }
                check(fifo.exitValue() == 0) { "mkfifo failed exit=${fifo.exitValue()} stderr=${fifo.errorStream.readAllBytes().toString(Charsets.UTF_8)}" }
            }
            attempt { if (fifo.isAlive) fifo.destroyForcibly() }
            attempt { check(fifo.waitFor(10, TimeUnit.SECONDS)) { "mkfifo retirement timeout" } }
            attempt { fifo.inputStream.close() }
            attempt { fifo.errorStream.close() }
            attempt { fifo.outputStream.close() }
        } finally {
            if (interrupted) Thread.currentThread().interrupt()
        }
        failure?.let { throw it }
    }

    fun write(
        path: Path,
        bytes: String,
    ) {
        Files.writeString(path, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
    }

    fun attributes(path: Path): BasicFileAttributes = Files.readAttributes(path, BasicFileAttributes::class.java)

    fun descriptorInventory(
        forbidden: Path,
        receipts: MutableList<String>,
        descriptors: () -> List<Path> = { Files.list(Path.of("/proc/self/fd")).use { it.toList() } },
        readLink: (Path) -> Path = { Files.readSymbolicLink(it) },
        readInfo: (Path) -> String = { Files.readString(it) },
    ) {
        descriptors().forEach { path ->
            val result = runCatching {
                val target = readLink(path)
                val info = readInfo(Path.of("/proc/self/fdinfo/${path.fileName}"))
                val flags = info
                    .lineSequence()
                    .first { it.startsWith("flags:") }
                    .substringAfter(':')
                    .trim()
                    .toLong(8)
                if (target == forbidden) {
                    check(flags and NativeConstants.O_PATH.toLong() != 0L) { "Forbidden readable preopen: $path" }
                }
                "INHERITED_OR_SETUP fd=${path.fileName} target=$target info=${info.replace('\n', ';')}"
            }
            receipts += result.getOrElse { failure ->
                if (failure !is NoSuchFileException) throw failure
                val disappearance = runCatching { readLink(path) }.exceptionOrNull()
                if (disappearance !is NoSuchFileException) {
                    if (disappearance != null) throw disappearance
                    throw failure
                }
                "INVENTORY_TRANSIENT fd=${path.fileName} cause=$failure"
            }
        }
    }

    fun environment(
        root: Path,
        abi: Int,
    ) {
        check(root.fileSystem.provider().scheme == "file")
        println(
            "ENV kernel=${System.getProperty(
                "os.version",
            )} arch=${System.getProperty(
                "os.arch",
            )} java=${System.getProperty(
                "java.runtime.version",
            )} vendor=${System.getProperty("java.vendor")} vm=${System.getProperty("java.vm.name")} provider=${root.fileSystem.provider()} abi=$abi fs=${Files.getFileStore(root)}",
        )
        listOf(
            "/proc/sys/kernel/osrelease",
            "/proc/sys/kernel/version",
            "/proc/sys/kernel/ostype",
            "/proc/version",
            "/proc/self/status",
            "/proc/self/uid_map",
            "/proc/self/gid_map",
            "/proc/self/attr/current",
            "/sys/kernel/security/lsm",
            "/proc/cmdline",
        ).forEach { name ->
            val result = runCatching { Files.readString(Path.of(name)) }
            println("ENV $name=${result.fold({ it }, { "UNREADABLE $it" })}")
        }
        listOf("pid", "mnt", "user").forEach { println("NAMESPACE $it=${Files.readSymbolicLink(Path.of("/proc/self/ns/$it"))}") }
        val config = Path.of("/boot/config-${System.getProperty("os.version")}")
        val configReceipt = runCatching { Files.readAllLines(config).filter { it.contains("LANDLOCK") || it.startsWith("CONFIG_LSM=") || it.startsWith("CONFIG_SECURITY=") } }
        println("KERNEL_CONFIG path=$config receipt=${configReceipt.fold({ it.toString() }, { "UNREADABLE $it" })}")
        println("PREEXISTING_MAPPINGS ${Files.readString(Path.of("/proc/self/maps"))}")
        val mounts = Files.readAllLines(Path.of("/proc/self/mountinfo"))
        listOf(root, Path.of("/proc/self/fd"), Path.of("/dev/null")).forEach { path ->
            val matching = mounts
                .filter { line ->
                    val mount = line.split(' ')[4]
                    path.toString() == mount || path.toString().startsWith(if (mount == "/") "/" else "$mount/")
                }.maxBy { it.split(' ')[4].length }
            println("MOUNT path=$path entry=$matching key=${attributes(path).fileKey()}")
        }
        println("LIMIT security-envelope=observed-not-reconstructed config=not-qualified worker-only-external-restrictions=unknown helper-equivalence=not-exercised")
    }
}
