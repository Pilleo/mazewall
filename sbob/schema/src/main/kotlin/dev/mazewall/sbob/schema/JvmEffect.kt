package dev.mazewall.sbob.schema

import kotlinx.serialization.Serializable

/**
 * Coarse OS-facing JVM behavioral effect domain computed by SBoB static analysis.
 */
@Serializable
public enum class JvmEffect {
    JVM_EFFECT_PROCESS_EXEC,
    JVM_EFFECT_NET_BIND_LISTEN,
    JVM_EFFECT_NET_ACCEPT,
    JVM_EFFECT_NET_CONNECT_TCP,
    JVM_EFFECT_NET_DATAGRAM,
    JVM_EFFECT_NET_UNIX_SOCKET,
    JVM_EFFECT_FS_READ,
    JVM_EFFECT_FS_WRITE_MUTATE,
    JVM_EFFECT_NATIVE_LIB_LOAD,
    JVM_EFFECT_FFI_DOWNCALL,
    JVM_EFFECT_JVM_ATTACH_JMX,
    JVM_EFFECT_IO_URING,
}
