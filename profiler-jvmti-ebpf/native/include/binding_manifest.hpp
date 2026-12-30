#pragma once

#include <array>
#include <cstddef>
#include <string_view>

namespace mazewall::profiler {

enum class BindingKind {
    unsupported,
    unix_open0,
    unix_openat0,
    unix_close0,
    unix_unlink0,
    file_read0,
    file_write0,
    file_close_int_fd,
    socket_read0,
    socket_write0,
    net_socket0,
    net_connect0,
    net_accept,
    unix_unlinkat0,
    unix_mkdir0,
    unix_rmdir0,
    unix_rename0,
    unix_renameat0,
    unix_chmod0,
    unix_stat0,
    unix_lstat0,
    unix_access0,
    net_bind0,
    datagram_send0,
    fis_open0,
    fos_open0,
    process_fork_and_exec,
    raf_open0,
    unix_domain_connect0,
    unix_domain_bind0,
};

/**
 * Exact HotSpot JDK binding manifest. A mismatch is intentionally unsupported: native method
 * proxies have ABI-specific signatures, and redirecting a lookalike method is unsafe.
 */
class BindingManifest final {
public:
    static constexpr std::array<BindingKind, 29> supported_bindings{
        BindingKind::unix_open0,
        BindingKind::unix_openat0,
        BindingKind::unix_close0,
        BindingKind::unix_unlink0,
        BindingKind::file_read0,
        BindingKind::file_write0,
        BindingKind::file_close_int_fd,
        BindingKind::socket_read0,
        BindingKind::socket_write0,
        BindingKind::net_socket0,
        BindingKind::net_connect0,
        BindingKind::net_accept,
        BindingKind::unix_unlinkat0,
        BindingKind::unix_mkdir0,
        BindingKind::unix_rmdir0,
        BindingKind::unix_rename0,
        BindingKind::unix_renameat0,
        BindingKind::unix_chmod0,
        BindingKind::unix_stat0,
        BindingKind::unix_lstat0,
        BindingKind::unix_access0,
        BindingKind::net_bind0,
        BindingKind::datagram_send0,
        BindingKind::fis_open0,
        BindingKind::fos_open0,
        BindingKind::process_fork_and_exec,
        BindingKind::raf_open0,
        BindingKind::unix_domain_connect0,
        BindingKind::unix_domain_bind0,
    };

    [[nodiscard]] static constexpr std::string_view name(BindingKind kind) noexcept {
        switch (kind) {
        case BindingKind::unix_open0: return "unix-open0";
        case BindingKind::unix_openat0: return "unix-openat0";
        case BindingKind::unix_close0: return "unix-close0";
        case BindingKind::unix_unlink0: return "unix-unlink0";
        case BindingKind::file_read0: return "file-read0";
        case BindingKind::file_write0: return "file-write0";
        case BindingKind::file_close_int_fd: return "file-close-int-fd";
        case BindingKind::socket_read0: return "socket-read0";
        case BindingKind::socket_write0: return "socket-write0";
        case BindingKind::net_socket0: return "net-socket0";
        case BindingKind::net_connect0: return "net-connect0";
        case BindingKind::net_accept: return "net-accept";
        case BindingKind::unix_unlinkat0: return "unix-unlinkat0";
        case BindingKind::unix_mkdir0: return "unix-mkdir0";
        case BindingKind::unix_rmdir0: return "unix-rmdir0";
        case BindingKind::unix_rename0: return "unix-rename0";
        case BindingKind::unix_renameat0: return "unix-renameat0";
        case BindingKind::unix_chmod0: return "unix-chmod0";
        case BindingKind::unix_stat0: return "unix-stat0";
        case BindingKind::unix_lstat0: return "unix-lstat0";
        case BindingKind::unix_access0: return "unix-access0";
        case BindingKind::net_bind0: return "net-bind0";
        case BindingKind::datagram_send0: return "datagram-send0";
        case BindingKind::fis_open0: return "fis-open0";
        case BindingKind::fos_open0: return "fos-open0";
        case BindingKind::process_fork_and_exec: return "process-fork-and-exec";
        case BindingKind::raf_open0: return "raf-open0";
        case BindingKind::unix_domain_connect0: return "unix-domain-connect0";
        case BindingKind::unix_domain_bind0: return "unix-domain-bind0";
        case BindingKind::unsupported: return "";
        }
        return "";
    }

    [[nodiscard]] static constexpr BindingKind from_name(std::string_view value) noexcept {
        for (const auto kind : supported_bindings) {
            if (name(kind) == value) return kind;
        }
        return BindingKind::unsupported;
    }

    [[nodiscard]] static constexpr BindingKind from_jdk_symbol(std::string_view symbol) noexcept {
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_open0") return BindingKind::unix_open0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_openat0") return BindingKind::unix_openat0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_close0") return BindingKind::unix_close0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_unlink0") return BindingKind::unix_unlink0;
        if (symbol == "Java_sun_nio_ch_UnixFileDispatcherImpl_read0") return BindingKind::file_read0;
        if (symbol == "Java_sun_nio_ch_UnixFileDispatcherImpl_write0") return BindingKind::file_write0;
        if (symbol == "Java_sun_nio_ch_UnixFileDispatcherImpl_closeIntFD") return BindingKind::file_close_int_fd;
        if (symbol == "Java_sun_nio_ch_SocketDispatcher_read0") return BindingKind::socket_read0;
        if (symbol == "Java_sun_nio_ch_SocketDispatcher_write0") return BindingKind::socket_write0;
        if (symbol == "Java_sun_nio_ch_Net_socket0") return BindingKind::net_socket0;
        if (symbol == "Java_sun_nio_ch_Net_connect0") return BindingKind::net_connect0;
        if (symbol == "Java_sun_nio_ch_Net_accept") return BindingKind::net_accept;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_unlinkat0") return BindingKind::unix_unlinkat0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_mkdir0") return BindingKind::unix_mkdir0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_rmdir0") return BindingKind::unix_rmdir0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_rename0") return BindingKind::unix_rename0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_renameat0") return BindingKind::unix_renameat0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_chmod0") return BindingKind::unix_chmod0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_stat0") return BindingKind::unix_stat0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_lstat0") return BindingKind::unix_lstat0;
        if (symbol == "Java_sun_nio_fs_UnixNativeDispatcher_access0") return BindingKind::unix_access0;
        if (symbol == "Java_sun_nio_ch_Net_bind0") return BindingKind::net_bind0;
        if (symbol == "Java_sun_nio_ch_DatagramChannelImpl_send0") return BindingKind::datagram_send0;
        if (symbol == "Java_java_io_FileInputStream_open0") return BindingKind::fis_open0;
        if (symbol == "Java_java_io_FileOutputStream_open0") return BindingKind::fos_open0;
        if (symbol == "Java_java_lang_ProcessImpl_forkAndExec") return BindingKind::process_fork_and_exec;
        if (symbol == "Java_java_io_RandomAccessFile_open0") return BindingKind::raf_open0;
        if (symbol == "Java_sun_nio_ch_UnixDomainSockets_connect0") return BindingKind::unix_domain_connect0;
        if (symbol == "Java_sun_nio_ch_UnixDomainSockets_bind0") return BindingKind::unix_domain_bind0;
        return BindingKind::unsupported;
    }

    [[nodiscard]] static constexpr std::string_view expected_jdk_library(BindingKind kind) noexcept {
        switch (kind) {
        case BindingKind::fis_open0:
        case BindingKind::fos_open0:
        case BindingKind::raf_open0:
        case BindingKind::process_fork_and_exec:
            return "libjava.so";
        case BindingKind::unsupported:
            return "";
        default:
            return "libnio.so";
        }
    }

    [[nodiscard]] static constexpr std::size_t index(BindingKind kind) noexcept {
        return kind == BindingKind::unsupported ? supported_bindings.size() : static_cast<std::size_t>(kind) - 1;
    }

    [[nodiscard]] static BindingKind classify(
        std::string_view owner,
        std::string_view name,
        std::string_view descriptor) noexcept {
        if (owner == "Lsun/nio/fs/UnixNativeDispatcher;") {
            if (name == "open0" && descriptor == "(JII)I") return BindingKind::unix_open0;
            if (name == "openat0" && descriptor == "(IJII)I") return BindingKind::unix_openat0;
            if (name == "close0" && descriptor == "(I)V") return BindingKind::unix_close0;
            if (name == "unlink0" && descriptor == "(J)V") return BindingKind::unix_unlink0;
            if (name == "unlinkat0" && descriptor == "(IJI)V") return BindingKind::unix_unlinkat0;
            if (name == "mkdir0" && descriptor == "(JI)V") return BindingKind::unix_mkdir0;
            if (name == "rmdir0" && descriptor == "(J)V") return BindingKind::unix_rmdir0;
            if (name == "rename0" && descriptor == "(JJ)V") return BindingKind::unix_rename0;
            if (name == "renameat0" && descriptor == "(IJIJ)V") return BindingKind::unix_renameat0;
            if (name == "chmod0" && descriptor == "(JI)V") return BindingKind::unix_chmod0;
            if (name == "stat0" && descriptor == "(JLsun/nio/fs/UnixFileAttributes;)I") return BindingKind::unix_stat0;
            if (name == "lstat0" && descriptor == "(JLsun/nio/fs/UnixFileAttributes;)V") return BindingKind::unix_lstat0;
            if (name == "access0" && descriptor == "(JI)I") return BindingKind::unix_access0;
        }
        if (owner == "Lsun/nio/ch/UnixFileDispatcherImpl;") {
            if (name == "read0" && descriptor == "(Ljava/io/FileDescriptor;JI)I") return BindingKind::file_read0;
            if (name == "write0" && descriptor == "(Ljava/io/FileDescriptor;JI)I") return BindingKind::file_write0;
            if (name == "closeIntFD" && descriptor == "(I)V") return BindingKind::file_close_int_fd;
        }
        if (owner == "Lsun/nio/ch/SocketDispatcher;") {
            if (name == "read0" && descriptor == "(Ljava/io/FileDescriptor;JI)I") return BindingKind::socket_read0;
            if (name == "write0" && descriptor == "(Ljava/io/FileDescriptor;JI)I") return BindingKind::socket_write0;
        }
        if (owner == "Lsun/nio/ch/Net;") {
            if (name == "socket0" && descriptor == "(ZZZZ)I") return BindingKind::net_socket0;
            if (name == "bind0" && descriptor == "(Ljava/io/FileDescriptor;ZZLjava/net/InetAddress;I)V") return BindingKind::net_bind0;
            if (name == "connect0" && descriptor == "(ZLjava/io/FileDescriptor;Ljava/net/InetAddress;I)I") return BindingKind::net_connect0;
            if (name == "accept" && descriptor == "(Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;[Ljava/net/InetSocketAddress;)I") return BindingKind::net_accept;
        }
        if (owner == "Lsun/nio/ch/DatagramChannelImpl;") {
            if (name == "send0" && descriptor == "(Ljava/io/FileDescriptor;JIJI)I") return BindingKind::datagram_send0;
        }
        if (owner == "Ljava/io/FileInputStream;") {
            if (name == "open0" && descriptor == "(Ljava/lang/String;)V") return BindingKind::fis_open0;
        }
        if (owner == "Ljava/io/FileOutputStream;") {
            if (name == "open0" && descriptor == "(Ljava/lang/String;Z)V") return BindingKind::fos_open0;
        }
        if (owner == "Ljava/io/RandomAccessFile;") {
            if (name == "open0" && descriptor == "(Ljava/lang/String;I)V") return BindingKind::raf_open0;
        }
        if (owner == "Lsun/nio/ch/UnixDomainSockets;") {
            if (name == "connect0" && descriptor == "(Ljava/io/FileDescriptor;[B)I") return BindingKind::unix_domain_connect0;
            if (name == "bind0" && descriptor == "(Ljava/io/FileDescriptor;[B)V") return BindingKind::unix_domain_bind0;
        }
        if (owner == "Ljava/lang/ProcessImpl;") {
            if (name == "forkAndExec" && descriptor == "(I[B[B[BI[BI[B[IZ)I") return BindingKind::process_fork_and_exec;
        }
        return BindingKind::unsupported;
    }
};

} // namespace mazewall::profiler
