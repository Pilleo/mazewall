package dev.mazewall.sbob.graalvm

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

// @ref: docs/architecture/proposal-sbob-graalvm-native.md

/**
 * Declarative specification for a JDK 25 FFM downcall required by `:platform` in GraalVM Native Image.
 */
@Serializable
public data class DowncallRegistrationSpec(
    public val symbolName: String,
    public val returnLayout: String,
    public val parameterLayouts: List<String>,
    public val capturesErrno: Boolean = true,
    public val firstVariadicArg: Int? = null,
    public val optionalOnHost: Boolean = false,
    public val critical: Boolean = false,
)

/**
 * Registry of all `:platform` Linux FFM downcall descriptors pre-registered by [MazewallForeignAccessFeature].
 */
public object MazewallDowncallCatalog {
    private const val LAYOUT_SHORT = "JAVA_SHORT"
    private const val LAYOUT_INT = "JAVA_INT"
    private const val LAYOUT_LONG = "JAVA_LONG"
    private const val LAYOUT_ADDR = "ADDRESS"
    private const val VARIADIC_INDEX_ONE = 1
    private const val VARIADIC_INDEX_TWO = 2
    private const val VARIADIC_INDEX_THREE = 3

    private val prettyJson = Json {
        prettyPrint = true
        encodeDefaults = true
    }

    @Serializable
    private data class ForeignDowncallEntry(
        val returnType: String,
        val parameterTypes: List<String>,
        val options: ForeignDowncallOptions,
    )

    @Serializable
    private data class CriticalOption(
        val allowHeapAccess: Boolean,
    )

    @Serializable
    private data class ForeignDowncallOptions(
        val critical: CriticalOption? = null,
        val captureCallState: List<String>? = null,
        val firstVariadicArg: Int? = null,
    )

    @Serializable
    private data class ForeignSection(
        val downcalls: List<ForeignDowncallEntry>,
    )

    @Serializable
    private data class ForeignMetadataEnvelope(
        val foreign: ForeignSection,
    )

    /** Complete deduplicated downcall catalog matching `:platform`'s `RealNativeEngine` and `RealNativeSubprocess`. */
    public val downcalls: List<DowncallRegistrationSpec> =
        listOf(
            DowncallRegistrationSpec(
                "syscall",
                LAYOUT_LONG,
                listOf(LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG),
                firstVariadicArg = VARIADIC_INDEX_ONE,
            ),
            DowncallRegistrationSpec(
                "syscall",
                LAYOUT_LONG,
                listOf(LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG),
                firstVariadicArg = VARIADIC_INDEX_ONE,
                critical = true,
            ),
            DowncallRegistrationSpec(
                "syscall",
                LAYOUT_LONG,
                listOf(LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG),
                capturesErrno = false,
                firstVariadicArg = VARIADIC_INDEX_ONE,
            ),
            DowncallRegistrationSpec("ioctl", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_LONG, LAYOUT_ADDR), firstVariadicArg = VARIADIC_INDEX_TWO),
            DowncallRegistrationSpec("ioctl", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_LONG, LAYOUT_LONG), firstVariadicArg = VARIADIC_INDEX_TWO),
            DowncallRegistrationSpec("fcntl", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_LONG), firstVariadicArg = VARIADIC_INDEX_TWO),
            DowncallRegistrationSpec("poll", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_INT)),
            DowncallRegistrationSpec("lremovexattr", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_ADDR)),
            DowncallRegistrationSpec("open", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_INT, LAYOUT_INT), firstVariadicArg = VARIADIC_INDEX_TWO),
            DowncallRegistrationSpec("close", LAYOUT_INT, listOf(LAYOUT_INT)),
            DowncallRegistrationSpec("readlink", LAYOUT_LONG, listOf(LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_LONG)),
            DowncallRegistrationSpec("mmap", LAYOUT_ADDR, listOf(LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_INT, LAYOUT_INT, LAYOUT_INT, LAYOUT_LONG)),
            DowncallRegistrationSpec(
                "openat",
                LAYOUT_INT,
                listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT, LAYOUT_INT),
                firstVariadicArg = VARIADIC_INDEX_THREE,
            ),
            DowncallRegistrationSpec("openat2", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_LONG)),
            DowncallRegistrationSpec(
                "prctl",
                LAYOUT_INT,
                listOf(LAYOUT_INT, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG, LAYOUT_LONG),
                firstVariadicArg = VARIADIC_INDEX_ONE,
            ),
            DowncallRegistrationSpec("gettid", LAYOUT_INT, emptyList()),
            DowncallRegistrationSpec("pidfd_open", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("pidfd_getfd", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("arch_prctl", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_LONG), optionalOnHost = true),
            DowncallRegistrationSpec("arch_prctl", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR), optionalOnHost = true),
            DowncallRegistrationSpec("kill", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("getpgid", LAYOUT_INT, listOf(LAYOUT_INT)),
            DowncallRegistrationSpec("getpgrp", LAYOUT_INT, emptyList()),
            DowncallRegistrationSpec("getppid", LAYOUT_INT, emptyList()),
            DowncallRegistrationSpec("setrlimit", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR)),
            DowncallRegistrationSpec("getrlimit", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR)),
            DowncallRegistrationSpec("lgetxattr", LAYOUT_LONG, listOf(LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_LONG)),
            DowncallRegistrationSpec("process_vm_readv", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_LONG)),
            DowncallRegistrationSpec("process_vm_writev", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_LONG)),
            DowncallRegistrationSpec("read", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_LONG)),
            DowncallRegistrationSpec("write", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_LONG)),
            DowncallRegistrationSpec("writev", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("posix_spawnattr_init", LAYOUT_INT, listOf(LAYOUT_ADDR), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawnattr_destroy", LAYOUT_INT, listOf(LAYOUT_ADDR), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawnattr_setflags", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_SHORT), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawnattr_setpgroup", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_INT), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawnattr_setsigmask", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_ADDR), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawnattr_setsigdefault", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_ADDR), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawn_file_actions_init", LAYOUT_INT, listOf(LAYOUT_ADDR), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawn_file_actions_destroy", LAYOUT_INT, listOf(LAYOUT_ADDR), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawn_file_actions_adddup2", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_INT, LAYOUT_INT), capturesErrno = false),
            DowncallRegistrationSpec("posix_spawn_file_actions_addclose", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_INT), capturesErrno = false),
            DowncallRegistrationSpec(
                "posix_spawn_file_actions_addchdir_np",
                LAYOUT_INT,
                listOf(LAYOUT_ADDR, LAYOUT_ADDR),
                capturesErrno = false,
                optionalOnHost = true,
            ),
            DowncallRegistrationSpec(
                "posix_spawn_file_actions_addclosefrom_np",
                LAYOUT_INT,
                listOf(LAYOUT_ADDR, LAYOUT_INT),
                capturesErrno = false,
                optionalOnHost = true,
            ),
            DowncallRegistrationSpec(
                "posix_spawn",
                LAYOUT_INT,
                listOf(LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_ADDR),
                capturesErrno = false,
            ),
            DowncallRegistrationSpec("sigemptyset", LAYOUT_INT, listOf(LAYOUT_ADDR)),
            DowncallRegistrationSpec("sigaddset", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("pipe2", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("epoll_create1", LAYOUT_INT, listOf(LAYOUT_INT)),
            DowncallRegistrationSpec("epoll_ctl", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR)),
            DowncallRegistrationSpec("epoll_wait", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("waitid", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("pidfd_send_signal", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT), optionalOnHost = true),
            DowncallRegistrationSpec("close_range", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_INT), optionalOnHost = true),
            DowncallRegistrationSpec("eventfd", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("socket", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("socketpair", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR)),
            DowncallRegistrationSpec("connect", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("bind", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("listen", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("accept", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_ADDR)),
            DowncallRegistrationSpec("accept4", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("sendto", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("recvmsg", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("sendmsg", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("recv", LAYOUT_LONG, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_INT)),
            DowncallRegistrationSpec("getsockopt", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_ADDR)),
            DowncallRegistrationSpec("getpeername", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_ADDR)),
            DowncallRegistrationSpec("getsockname", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_ADDR)),
            DowncallRegistrationSpec("shutdown", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("statfs", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_ADDR)),
            DowncallRegistrationSpec("fstatvfs", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR)),
            DowncallRegistrationSpec("strerror_r", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_ADDR, LAYOUT_LONG), capturesErrno = false),
            DowncallRegistrationSpec("landlock_create_ruleset", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_LONG, LAYOUT_INT)),
            DowncallRegistrationSpec("landlock_add_rule", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("landlock_restrict_self", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT)),
            DowncallRegistrationSpec("seccomp", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR)),
            DowncallRegistrationSpec("io_uring_register", LAYOUT_INT, listOf(LAYOUT_INT, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT)),
            DowncallRegistrationSpec("mazewall_live_info_v1", LAYOUT_INT, listOf(LAYOUT_ADDR, LAYOUT_INT), capturesErrno = false, optionalOnHost = true),
            DowncallRegistrationSpec(
                "mazewall_live_lifecycle_v1",
                LAYOUT_INT,
                listOf(LAYOUT_ADDR, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT),
                capturesErrno = false,
                optionalOnHost = true,
            ),
            DowncallRegistrationSpec(
                "mazewall_live_copy_v1",
                LAYOUT_INT,
                listOf(LAYOUT_ADDR, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT),
                capturesErrno = false,
                optionalOnHost = true,
            ),
            DowncallRegistrationSpec(
                "mazewall_live_match_arguments_v1",
                LAYOUT_INT,
                listOf(LAYOUT_ADDR, LAYOUT_INT, LAYOUT_ADDR, LAYOUT_INT),
                capturesErrno = false,
                optionalOnHost = true,
            ),
        )

    /** Renders GraalVM 25 declarative `reachability-metadata.json` `"foreign"` downcall stubs. */
    public fun renderForeignReachabilityMetadataJson(): String {
        val entries =
            downcalls
                .distinctBy { listOf(it.returnLayout, it.parameterLayouts, it.capturesErrno, it.firstVariadicArg, it.critical) }
                .map { spec ->
                    ForeignDowncallEntry(
                        returnType = toCTypeName(spec.returnLayout),
                        parameterTypes = spec.parameterLayouts.map(::toCTypeName),
                        options =
                            ForeignDowncallOptions(
                                critical = if (spec.critical) CriticalOption(allowHeapAccess = false) else null,
                                captureCallState = if (spec.capturesErrno) listOf("errno") else null,
                                firstVariadicArg = spec.firstVariadicArg,
                            ),
                    )
                }
        return prettyJson.encodeToString(ForeignMetadataEnvelope(ForeignSection(entries))) + "\n"
    }

    private fun toCTypeName(layoutToken: String): String =
        when (layoutToken) {
            LAYOUT_SHORT, "SHORT" -> "jshort"
            LAYOUT_INT, "INT" -> "jint"
            LAYOUT_LONG, "LONG" -> "jlong"
            LAYOUT_ADDR -> "void*"
            else -> layoutToken.lowercase(java.util.Locale.ROOT)
        }
}
