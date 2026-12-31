package dev.mazewall.sbob.graalvm

import dev.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Resolution result for a GraalVM SubstrateVM POSIX `@CFunction` or support native leaf.
 */
public data class SvmSinkResolution(
    public val matched: Boolean,
    public val effects: Set<JvmEffect>,
)

/**
 * Authoritative mapping from GraalVM 25.6.5.1 SubstrateVM POSIX `@CFunction` headers and
 * internal support types onto Mazewall's 12 `JVM_EFFECT_*` domains.
 */
public object SvmCFunctionSinkCatalog {
    private val exactMethods: Map<String, Set<JvmEffect>> =
        linkedMapOf(
            "com/oracle/svm/core/posix/headers/Unistd#execv" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "com/oracle/svm/core/posix/headers/Unistd#execve" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "com/oracle/svm/core/posix/headers/Unistd#fork" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "com/oracle/svm/core/posix/headers/Unistd#write" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Unistd#fsync" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Unistd#getcwd" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#lseek" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#sysconf" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#confstr" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#getpid" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#getuid" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#getgid" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#getegid" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#getpagesize" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#SEEK_SET" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd#SEEK_CUR" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#write" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#ftruncate" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#fsync" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#read" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#pread" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#close" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#lseek" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#sysconf" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#getpagesize" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#getpid" to emptySet(),
            "com/oracle/svm/core/posix/headers/Unistd\$NoTransitions#geteuid" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_RDONLY" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_WRONLY" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_RDWR" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_CREAT" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_TRUNC" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_EXCL" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_CLOEXEC" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl#O_NOFOLLOW" to emptySet(),
            "com/oracle/svm/core/posix/headers/Fcntl\$NoTransitions#open" to
                setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Fcntl\$NoTransitions#openat" to
                setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Fcntl\$NoTransitions#restartableOpen" to
                setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Fcntl\$NoTransitions#restartableOpenat" to
                setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Fcntl\$NoTransitions#unlink" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Fcntl\$NoTransitions#unlinkat" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Dlfcn#dlopen" to setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
            "com/oracle/svm/core/posix/headers/Dlfcn#dlclose" to emptySet(),
            "com/oracle/svm/core/posix/headers/Dlfcn#dlsym" to emptySet(),
            "com/oracle/svm/core/posix/headers/Dlfcn#dlerror" to emptySet(),
            "com/oracle/svm/core/posix/headers/Dlfcn#dladdr" to emptySet(),
            "com/oracle/svm/core/posix/headers/Dlfcn\$GNUExtensions#dlmopen" to setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
            "com/oracle/svm/core/posix/headers/Dirent#fdopendir" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/headers/Dirent#readdir" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/headers/Dirent#closedir" to emptySet(),
            "com/oracle/svm/core/posix/headers/Mman#mmap" to emptySet(),
            "com/oracle/svm/core/posix/headers/Mman#munmap" to emptySet(),
            "com/oracle/svm/core/posix/headers/Mman\$NoTransitions#shm_open" to
                setOf(JvmEffect.JVM_EFFECT_FS_READ, JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Mman\$NoTransitions#shm_unlink" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/headers/Stdlib#realpath" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/headers/PosixFile#flock" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/PosixLibCHelper#execv" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "com/oracle/svm/core/posix/PosixLibCHelper#execve" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "com/oracle/svm/core/posix/headers/linux/LinuxStat\$NoTransitions#fstat" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/headers/linux/LinuxStat\$NoTransitions#lstat" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/PosixStat\$NoTransitions#mkdir" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/PosixStat\$NoTransitions#fstat" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/PosixStat\$NoTransitions#lstat" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/PosixNativeLibrarySupport#loadLibjava" to setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
            "com/oracle/svm/core/posix/PosixNativeLibrarySupport#createLibrary" to setOf(JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
            "com/oracle/svm/core/posix/PosixProcessPropertiesSupport#exec" to setOf(JvmEffect.JVM_EFFECT_PROCESS_EXEC),
            "com/oracle/svm/core/posix/PosixProcessPropertiesSupport#realpath" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/PosixPerfMemoryProvider#create" to setOf(JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
            "com/oracle/svm/core/posix/PosixPerfMemoryProvider#attach" to setOf(JvmEffect.JVM_EFFECT_FS_READ),
            "com/oracle/svm/core/posix/attach/PosixAttachApiSupport#initialize" to setOf(JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
            "com/oracle/svm/core/posix/attach/PosixAttachListenerThread#dequeue" to setOf(JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
        )

    private val internalBenignSvmPrefixes: List<String> = listOf(
        "com/oracle/svm/core/posix/pthread/",
        "com/oracle/svm/core/posix/thread/",
        "com/oracle/svm/core/posix/linux/LinuxLibCHelper",
        "com/oracle/svm/core/posix/linux/LinuxStackOverflowSupport",
        "com/oracle/svm/core/posix/PosixSignalHandlerSupport",
        "com/oracle/svm/core/posix/PosixStdErrWriter",
    )

    /** Resolves an internal owner/method pair to a modeled [SvmSinkResolution]. */
    public fun resolve(
        ownerInternal: String,
        methodName: String,
    ): SvmSinkResolution {
        val key = "$ownerInternal#$methodName"
        val exact = exactMethods[key]
        return when {
            exact != null -> SvmSinkResolution(matched = true, effects = exact)
            ownerInternal.startsWith("com/oracle/svm/core/posix/attach/") ->
                SvmSinkResolution(matched = true, effects = setOf(JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX))
            internalBenignSvmPrefixes.any { ownerInternal.startsWith(it) } ->
                SvmSinkResolution(matched = true, effects = emptySet())
            else -> SvmSinkResolution(matched = false, effects = emptySet())
        }
    }

    /** Returns every explicitly registered SVM `@CFunction` / support key in catalog format (`owner#method`). */
    public fun allModeledEntries(): Map<String, Set<JvmEffect>> = exactMethods
}
