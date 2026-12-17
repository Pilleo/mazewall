package io.mazewall.sbob.core.internal

import io.mazewall.sbob.core.MethodSignature
import io.mazewall.sbob.schema.JvmEffect

// @ref: docs/architecture/proposal-sbob-static-generator.md

/**
 * Authoritative mapping from OpenJDK 25 standard-library sink signatures to coarse [JvmEffect] domains,
 * including special handling for read-only vs write-mutating NIO open options.
 */
internal object SinkCatalog {
    data class CatalogEntry(
        val owner: String,
        val methodName: String,
        val descriptor: String,
        val effects: Set<JvmEffect>,
    )

    val configurableChannelSinks: Set<MethodSignature> = setOf(
        MethodSignature(
            "java/nio/file/Files",
            "newByteChannel",
            "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/SeekableByteChannel;",
        ),
        MethodSignature(
            "java/nio/channels/FileChannel",
            "open",
            "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/nio/channels/FileChannel;",
        ),
    )

    val allEntries: List<CatalogEntry> = listOf(
        entry("java/lang/ProcessBuilder", "start", "()Ljava/lang/Process;", JvmEffect.JVM_EFFECT_PROCESS_EXEC),
        entry("java/lang/ProcessBuilder", "startPipeline", "(Ljava/util/List;)Ljava/util/List;", JvmEffect.JVM_EFFECT_PROCESS_EXEC),
        entry("java/lang/Runtime", "exec", "(Ljava/lang/String;)Ljava/lang/Process;", JvmEffect.JVM_EFFECT_PROCESS_EXEC),
        entry("java/lang/Runtime", "exec", "([Ljava/lang/String;)Ljava/lang/Process;", JvmEffect.JVM_EFFECT_PROCESS_EXEC),
        entry("java/lang/Runtime", "exec", "([Ljava/lang/String;[Ljava/lang/String;Ljava/io/File;)Ljava/lang/Process;", JvmEffect.JVM_EFFECT_PROCESS_EXEC),
        entry("java/net/ServerSocket", "<init>", "(I)V", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/net/ServerSocket", "<init>", "(II)V", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/net/ServerSocket", "<init>", "(IILjava/net/InetAddress;)V", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/net/ServerSocket", "bind", "(Ljava/net/SocketAddress;)V", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/net/ServerSocket", "bind", "(Ljava/net/SocketAddress;I)V", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/nio/channels/ServerSocketChannel", "bind", "(Ljava/net/SocketAddress;)Ljava/nio/channels/ServerSocketChannel;", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/nio/channels/ServerSocketChannel", "bind", "(Ljava/net/SocketAddress;I)Ljava/nio/channels/ServerSocketChannel;", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/nio/channels/AsynchronousServerSocketChannel", "bind", "(Ljava/net/SocketAddress;)Ljava/nio/channels/AsynchronousServerSocketChannel;", JvmEffect.JVM_EFFECT_NET_BIND_LISTEN),
        entry("java/net/ServerSocket", "accept", "()Ljava/net/Socket;", JvmEffect.JVM_EFFECT_NET_ACCEPT),
        entry("java/nio/channels/ServerSocketChannel", "accept", "()Ljava/nio/channels/SocketChannel;", JvmEffect.JVM_EFFECT_NET_ACCEPT),
        entry("java/nio/channels/AsynchronousServerSocketChannel", "accept", "()Ljava/util/concurrent/Future;", JvmEffect.JVM_EFFECT_NET_ACCEPT),
        entry("java/net/Socket", "<init>", "(Ljava/lang/String;I)V", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry("java/net/Socket", "<init>", "(Ljava/net/InetAddress;I)V", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry("java/net/Socket", "connect", "(Ljava/net/SocketAddress;)V", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry("java/net/Socket", "connect", "(Ljava/net/SocketAddress;I)V", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry("java/nio/channels/SocketChannel", "open", "(Ljava/net/SocketAddress;)Ljava/nio/channels/SocketChannel;", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry("java/nio/channels/SocketChannel", "connect", "(Ljava/net/SocketAddress;)Z", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry("java/net/http/HttpClient", "send", "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse\$BodyHandler;)Ljava/net/http/HttpResponse;", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry(
            "java/net/http/HttpClient",
            "sendAsync",
            "(Ljava/net/http/HttpRequest;Ljava/net/http/HttpResponse\$BodyHandler;)Ljava/util/concurrent/CompletableFuture;",
            JvmEffect.JVM_EFFECT_NET_CONNECT_TCP,
        ),
        entry("java/net/URL", "openConnection", "()Ljava/net/URLConnection;", JvmEffect.JVM_EFFECT_NET_CONNECT_TCP),
        entry("java/net/DatagramSocket", "<init>", "()V", JvmEffect.JVM_EFFECT_NET_DATAGRAM),
        entry("java/net/DatagramSocket", "<init>", "(I)V", JvmEffect.JVM_EFFECT_NET_DATAGRAM),
        entry("java/net/DatagramSocket", "send", "(Ljava/net/DatagramPacket;)V", JvmEffect.JVM_EFFECT_NET_DATAGRAM),
        entry("java/nio/channels/DatagramChannel", "open", "()Ljava/nio/channels/DatagramChannel;", JvmEffect.JVM_EFFECT_NET_DATAGRAM),
        entry("java/net/MulticastSocket", "<init>", "()V", JvmEffect.JVM_EFFECT_NET_DATAGRAM),
        entry("java/net/UnixDomainSocketAddress", "of", "(Ljava/lang/String;)Ljava/net/UnixDomainSocketAddress;", JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET),
        entry("java/net/UnixDomainSocketAddress", "of", "(Ljava/nio/file/Path;)Ljava/net/UnixDomainSocketAddress;", JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET),
        entry("java/nio/channels/SocketChannel", "open", "(Ljava/net/ProtocolFamily;)Ljava/nio/channels/SocketChannel;", JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET),
        entry("java/nio/channels/ServerSocketChannel", "open", "(Ljava/net/ProtocolFamily;)Ljava/nio/channels/ServerSocketChannel;", JvmEffect.JVM_EFFECT_NET_UNIX_SOCKET),
        entry("java/io/FileInputStream", "<init>", "(Ljava/lang/String;)V", JvmEffect.JVM_EFFECT_FS_READ),
        entry("java/io/FileInputStream", "<init>", "(Ljava/io/File;)V", JvmEffect.JVM_EFFECT_FS_READ),
        entry("java/nio/file/Files", "readAllBytes", "(Ljava/nio/file/Path;)[B", JvmEffect.JVM_EFFECT_FS_READ),
        entry("java/nio/file/Files", "readString", "(Ljava/nio/file/Path;)Ljava/lang/String;", JvmEffect.JVM_EFFECT_FS_READ),
        entry("java/nio/file/Files", "newInputStream", "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/InputStream;", JvmEffect.JVM_EFFECT_FS_READ),
        entry("java/nio/file/Files", "list", "(Ljava/nio/file/Path;)Ljava/util/stream/Stream;", JvmEffect.JVM_EFFECT_FS_READ),
        entry("java/nio/file/Files", "walk", "(Ljava/nio/file/Path;[Ljava/nio/file/FileVisitOption;)Ljava/util/stream/Stream;", JvmEffect.JVM_EFFECT_FS_READ),
        entry("java/io/FileOutputStream", "<init>", "(Ljava/lang/String;)V", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/io/FileOutputStream", "<init>", "(Ljava/io/File;)V", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/io/File", "createTempFile", "(Ljava/lang/String;Ljava/lang/String;)Ljava/io/File;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/io/File", "delete", "()Z", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/io/File", "mkdirs", "()Z", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "write", "(Ljava/nio/file/Path;[B[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "writeString", "(Ljava/nio/file/Path;Ljava/lang/CharSequence;[Ljava/nio/file/OpenOption;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "newOutputStream", "(Ljava/nio/file/Path;[Ljava/nio/file/OpenOption;)Ljava/io/OutputStream;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "createTempFile", "(Ljava/lang/String;Ljava/lang/String;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "createDirectories", "(Ljava/nio/file/Path;[Ljava/nio/file/attribute/FileAttribute;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "delete", "(Ljava/nio/file/Path;)V", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "deleteIfExists", "(Ljava/nio/file/Path;)Z", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "move", "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/nio/file/Files", "copy", "(Ljava/nio/file/Path;Ljava/nio/file/Path;[Ljava/nio/file/CopyOption;)Ljava/nio/file/Path;", JvmEffect.JVM_EFFECT_FS_WRITE_MUTATE),
        entry("java/lang/System", "load", "(Ljava/lang/String;)V", JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
        entry("java/lang/System", "loadLibrary", "(Ljava/lang/String;)V", JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
        entry("java/lang/Runtime", "load", "(Ljava/lang/String;)V", JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
        entry("java/lang/Runtime", "loadLibrary", "(Ljava/lang/String;)V", JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
        entry("java/lang/foreign/SymbolLookup", "libraryLookup", "(Ljava/lang/String;Ljava/lang/foreign/Arena;)Ljava/lang/foreign/SymbolLookup;", JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
        entry("java/lang/foreign/SymbolLookup", "libraryLookup", "(Ljava/nio/file/Path;Ljava/lang/foreign/Arena;)Ljava/lang/foreign/SymbolLookup;", JvmEffect.JVM_EFFECT_NATIVE_LIB_LOAD),
        entry(
            "java/lang/foreign/Linker",
            "downcallHandle",
            "(Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
        ),
        entry(
            "java/lang/foreign/Linker",
            "downcallHandle",
            "(Ljava/lang/foreign/MemorySegment;Ljava/lang/foreign/FunctionDescriptor;[Ljava/lang/foreign/Linker\$Option;)Ljava/lang/invoke/MethodHandle;",
            JvmEffect.JVM_EFFECT_FFI_DOWNCALL,
        ),
        entry("java/lang/management/ManagementFactory", "getPlatformMBeanServer", "()Ljavax/management/MBeanServer;", JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
        entry("javax/management/MBeanServer", "registerMBean", "(Ljava/lang/Object;Ljavax/management/ObjectName;)Ljavax/management/ObjectInstance;", JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
        entry(
            "javax/management/remote/JMXConnectorServerFactory",
            "newJMXConnectorServer",
            "(Ljavax/management/remote/JMXServiceURL;Ljava/util/Map;Ljavax/management/MBeanServer;)Ljavax/management/remote/JMXConnectorServer;",
            JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX,
        ),
        entry("com/sun/tools/attach/VirtualMachine", "attach", "(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;", JvmEffect.JVM_EFFECT_JVM_ATTACH_JMX),
    )

    private val exactLookup: Map<MethodSignature, Set<JvmEffect>> =
        allEntries.associate { MethodSignature(it.owner, it.methodName, it.descriptor) to it.effects }

    val tlsTriggerPrefixes: Set<String> = setOf(
        "javax/net/ssl/",
        "sun/security/ssl/",
        "jdk/internal/net/http/",
    )

    fun effectsForExactCall(sig: MethodSignature): Set<JvmEffect> = exactLookup[sig].orEmpty()

    fun isConfigurableOpenChannel(sig: MethodSignature): Boolean = sig in configurableChannelSinks

    private fun entry(
        owner: String,
        methodName: String,
        descriptor: String,
        vararg effects: JvmEffect,
    ): CatalogEntry = CatalogEntry(owner, methodName, descriptor, effects.toSet())
}
