package dev.mazewall.profiler.jvmtiebpf.attribution

import java.security.MessageDigest

/** Stable names for the finite native binding manifest. */
internal enum class TierECaptureBinding(
    val wireName: String,
    private val ownerClassName: String,
    private val methodName: String,
    private val descriptor: String,
) {
    UNIX_OPEN0("unix-open0", "sun.nio.fs.UnixNativeDispatcher", "open0", "(JII)I"),
    UNIX_OPENAT0("unix-openat0", "sun.nio.fs.UnixNativeDispatcher", "openat0", "(IJII)I"),
    UNIX_CLOSE0("unix-close0", "sun.nio.fs.UnixNativeDispatcher", "close0", "(I)V"),
    UNIX_UNLINK0("unix-unlink0", "sun.nio.fs.UnixNativeDispatcher", "unlink0", "(J)V"),
    FILE_READ0("file-read0", "sun.nio.ch.UnixFileDispatcherImpl", "read0", "(Ljava/io/FileDescriptor;JI)I"),
    FILE_WRITE0("file-write0", "sun.nio.ch.UnixFileDispatcherImpl", "write0", "(Ljava/io/FileDescriptor;JI)I"),
    FILE_CLOSE_INT_FD("file-close-int-fd", "sun.nio.ch.UnixFileDispatcherImpl", "closeIntFD", "(I)V"),
    SOCKET_READ0("socket-read0", "sun.nio.ch.SocketDispatcher", "read0", "(Ljava/io/FileDescriptor;JI)I"),
    SOCKET_WRITE0("socket-write0", "sun.nio.ch.SocketDispatcher", "write0", "(Ljava/io/FileDescriptor;JI)I"),
    NET_SOCKET0("net-socket0", "sun.nio.ch.Net", "socket0", "(ZZZZ)I"),
    NET_CONNECT0("net-connect0", "sun.nio.ch.Net", "connect0", "(ZLjava/io/FileDescriptor;Ljava/net/InetAddress;I)I"),
    NET_ACCEPT("net-accept", "sun.nio.ch.Net", "accept", "(Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;[Ljava/net/InetSocketAddress;)I"),
    UNIX_UNLINKAT0("unix-unlinkat0", "sun.nio.fs.UnixNativeDispatcher", "unlinkat0", "(IJI)V"),
    UNIX_MKDIR0("unix-mkdir0", "sun.nio.fs.UnixNativeDispatcher", "mkdir0", "(JI)V"),
    UNIX_RMDIR0("unix-rmdir0", "sun.nio.fs.UnixNativeDispatcher", "rmdir0", "(J)V"),
    UNIX_RENAME0("unix-rename0", "sun.nio.fs.UnixNativeDispatcher", "rename0", "(JJ)V"),
    UNIX_RENAMEAT0("unix-renameat0", "sun.nio.fs.UnixNativeDispatcher", "renameat0", "(IJIJ)V"),
    UNIX_CHMOD0("unix-chmod0", "sun.nio.fs.UnixNativeDispatcher", "chmod0", "(JI)V"),
    UNIX_STAT0("unix-stat0", "sun.nio.fs.UnixNativeDispatcher", "stat0", "(JLsun/nio/fs/UnixFileAttributes;)I"),
    UNIX_LSTAT0("unix-lstat0", "sun.nio.fs.UnixNativeDispatcher", "lstat0", "(JLsun/nio/fs/UnixFileAttributes;)V"),
    UNIX_ACCESS0("unix-access0", "sun.nio.fs.UnixNativeDispatcher", "access0", "(JI)I"),
    NET_BIND0("net-bind0", "sun.nio.ch.Net", "bind0", "(Ljava/io/FileDescriptor;ZZLjava/net/InetAddress;I)V"),
    DATAGRAM_SEND0("datagram-send0", "sun.nio.ch.DatagramChannelImpl", "send0", "(Ljava/io/FileDescriptor;JIJI)I"),
    FIS_OPEN0("fis-open0", "java.io.FileInputStream", "open0", "(Ljava/lang/String;)V"),
    FOS_OPEN0("fos-open0", "java.io.FileOutputStream", "open0", "(Ljava/lang/String;Z)V"),
    RAF_OPEN0("raf-open0", "java.io.RandomAccessFile", "open0", "(Ljava/lang/String;I)V"),
    UNIX_DOMAIN_CONNECT0("unix-domain-connect0", "sun.nio.ch.UnixDomainSockets", "connect0", "(Ljava/io/FileDescriptor;[B)I"),
    UNIX_DOMAIN_BIND0("unix-domain-bind0", "sun.nio.ch.UnixDomainSockets", "bind0", "(Ljava/io/FileDescriptor;[B)V"),
    PROCESS_FORK_AND_EXEC("process-fork-and-exec", "java.lang.ProcessImpl", "forkAndExec", "(I[B[B[BI[BI[B[IZ)I"),
    ;

    /** Exact JVM-level frame identity for a binding admitted by the native manifest. */
    internal fun matchesFrame(
        className: String,
        methodName: String,
        descriptor: String,
    ): Boolean = this.ownerClassName == className && this.methodName == methodName && this.descriptor == descriptor

    internal companion object {
        fun fromWireName(value: String): TierECaptureBinding? = entries.singleOrNull { it.wireName == value }
    }
}

/** Immutable capture-domain declaration shared by session configuration and native-agent launch. */
internal sealed class TierECaptureProfile {
    abstract val bindings: List<TierECaptureBinding>
    abstract val wireName: String
    abstract val captureDomain: String

    /** Stable evidence label; admission configuration never alters attribution identity. */
    abstract val profileId: String

    /** SHA-256 over the normalized selector manifest for evidence correlation. */
    abstract val selectorDigest: String

    /** The full, compatibility-preserving default has no native-agent option. */
    abstract val agentOption: String?

    data object Full : TierECaptureProfile() {
        override val bindings: List<TierECaptureBinding> = emptyList()
        override val wireName: String = "full"
        override val captureDomain: String = "all admitted native bindings"
        override val profileId: String = "full-boundaries-v1"
        override val selectorDigest: String = digest("full")
        override val agentOption: String? = null
    }

    private data class Selected(
        override val bindings: List<TierECaptureBinding>,
        private val compatibilityAlias: Boolean,
    ) : TierECaptureProfile() {
        override val wireName: String = if (compatibilityAlias) LEGACY_OPENAT0 else bindings.joinToString("+") { it.wireName }
        override val captureDomain: String =
            if (compatibilityAlias) {
                "JDK 25 UnixNativeDispatcher.openat0"
            } else {
                "selected native bindings: ${bindings.joinToString(",") { it.wireName }}"
            }
        override val profileId: String = if (compatibilityAlias) "jdk25-unix-openat0-v1" else "selected-boundaries-v1"
        override val selectorDigest: String = digest(bindings.joinToString("+") { it.wireName })
        override val agentOption: String =
            if (compatibilityAlias) {
                "capture-profile=$LEGACY_OPENAT0"
            } else {
                "capture-bindings=${bindings.joinToString("+") { it.wireName }}"
            }
    }

    internal companion object {
        private const val LEGACY_OPENAT0 = "jdk25-unix-openat0"
        private const val BINDINGS_PREFIX = "capture-bindings="

        private fun digest(normalizedSelectors: String): String =
            MessageDigest
                .getInstance("SHA-256")
                .digest("tier-e-capture-profile-v1\u0000$normalizedSelectors".encodeToByteArray())
                .joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }

        fun selected(vararg values: TierECaptureBinding): TierECaptureProfile = selected(values.asList())

        fun selected(values: Iterable<TierECaptureBinding>): TierECaptureProfile {
            val received = values.toList()
            require(received.isNotEmpty()) { "Tier E capture selection must not be empty" }
            require(received.distinct().size == received.size) { "Tier E capture selection contains duplicate bindings" }
            return Selected(received.sortedBy(TierECaptureBinding::ordinal), compatibilityAlias = false)
        }

        /** This is the sole external-string decoder; other callers pass a typed profile. */
        fun fromProperty(value: String): TierECaptureProfile =
            when (value.trim()) {
                "", "full" -> Full
                LEGACY_OPENAT0 -> Selected(listOf(TierECaptureBinding.UNIX_OPENAT0), compatibilityAlias = true)
                "files" -> TierECaptureProfilePreset.FILES.profile
                "network" -> TierECaptureProfilePreset.NETWORK.profile
                "process" -> TierECaptureProfilePreset.PROCESS.profile
                else -> {
                    require(value.startsWith(BINDINGS_PREFIX)) { "unknown Tier E capture profile: $value" }
                    val names = value.removePrefix(BINDINGS_PREFIX).split('+')
                    require(names.none(String::isBlank)) { "Tier E capture selection contains an empty binding" }
                    selected(
                        names.map { name ->
                        requireNotNull(TierECaptureBinding.fromWireName(name)) { "unknown Tier E capture binding: $name" }
                    },
                    )
                }
            }
    }
}

/** Named benchmark conveniences; production still receives only the canonical selected bindings. */
internal enum class TierECaptureProfilePreset(
    val profile: TierECaptureProfile,
) {
    FILESYSTEM_METADATA(
        TierECaptureProfile.selected(
            TierECaptureBinding.UNIX_OPEN0,
            TierECaptureBinding.UNIX_OPENAT0,
            TierECaptureBinding.UNIX_CLOSE0,
            TierECaptureBinding.UNIX_UNLINK0,
        ),
    ),
    FILE_IO(
        TierECaptureProfile.selected(
            TierECaptureBinding.FILE_READ0,
            TierECaptureBinding.FILE_WRITE0,
            TierECaptureBinding.FILE_CLOSE_INT_FD,
        ),
    ),
    NETWORK_IO(
        TierECaptureProfile.selected(
            TierECaptureBinding.SOCKET_READ0,
            TierECaptureBinding.SOCKET_WRITE0,
            TierECaptureBinding.NET_SOCKET0,
            TierECaptureBinding.NET_CONNECT0,
            TierECaptureBinding.NET_ACCEPT,
            TierECaptureBinding.UNIX_DOMAIN_CONNECT0,
            TierECaptureBinding.UNIX_DOMAIN_BIND0,
        ),
    ),
    FILES(
        TierECaptureProfile.selected(
            TierECaptureBinding.UNIX_OPEN0,
            TierECaptureBinding.UNIX_OPENAT0,
            TierECaptureBinding.UNIX_CLOSE0,
            TierECaptureBinding.UNIX_UNLINK0,
            TierECaptureBinding.UNIX_UNLINKAT0,
            TierECaptureBinding.UNIX_MKDIR0,
            TierECaptureBinding.UNIX_RMDIR0,
            TierECaptureBinding.UNIX_RENAME0,
            TierECaptureBinding.UNIX_RENAMEAT0,
            TierECaptureBinding.UNIX_CHMOD0,
            TierECaptureBinding.UNIX_STAT0,
            TierECaptureBinding.UNIX_LSTAT0,
            TierECaptureBinding.UNIX_ACCESS0,
            TierECaptureBinding.FIS_OPEN0,
            TierECaptureBinding.FOS_OPEN0,
            TierECaptureBinding.RAF_OPEN0,
            TierECaptureBinding.FILE_CLOSE_INT_FD,
        ),
    ),
    NETWORK(
        TierECaptureProfile.selected(
            TierECaptureBinding.NET_SOCKET0,
            TierECaptureBinding.NET_BIND0,
            TierECaptureBinding.NET_CONNECT0,
            TierECaptureBinding.NET_ACCEPT,
            TierECaptureBinding.DATAGRAM_SEND0,
            TierECaptureBinding.UNIX_DOMAIN_CONNECT0,
            TierECaptureBinding.UNIX_DOMAIN_BIND0,
        ),
    ),
    PROCESS(
        TierECaptureProfile.selected(
            TierECaptureBinding.PROCESS_FORK_AND_EXEC,
        ),
    ),
}
