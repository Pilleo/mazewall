#include "binding_manifest.hpp"

int main() {
    using mazewall::profiler::BindingKind;
    using mazewall::profiler::BindingManifest;

    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "open0", "(JII)I") != BindingKind::unix_open0) return 1;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "open0", "(JII)V") != BindingKind::unsupported) return 2;
    if (BindingManifest::classify("Lsun/nio/ch/UnixFileDispatcherImpl;", "read0", "(Ljava/io/FileDescriptor;JI)I") != BindingKind::file_read0) return 3;
    if (BindingManifest::classify("Lsun/nio/ch/SocketDispatcher;", "write0", "(Ljava/io/FileDescriptor;JI)I") != BindingKind::socket_write0) return 4;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "unlink0", "(J)V") != BindingKind::unix_unlink0) return 5;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "unlinkat0", "(IJI)V") != BindingKind::unix_unlinkat0) return 6;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "mkdir0", "(JI)V") != BindingKind::unix_mkdir0) return 7;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "rmdir0", "(J)V") != BindingKind::unix_rmdir0) return 8;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "rename0", "(JJ)V") != BindingKind::unix_rename0) return 9;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "renameat0", "(IJIJ)V") != BindingKind::unix_renameat0) return 10;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "chmod0", "(JI)V") != BindingKind::unix_chmod0) return 11;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "stat0", "(JLsun/nio/fs/UnixFileAttributes;)I") != BindingKind::unix_stat0) return 12;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "lstat0", "(JLsun/nio/fs/UnixFileAttributes;)V") != BindingKind::unix_lstat0) return 13;
    if (BindingManifest::classify("Lsun/nio/fs/UnixNativeDispatcher;", "access0", "(JI)I") != BindingKind::unix_access0) return 14;
    if (BindingManifest::classify("Lsun/nio/ch/Net;", "bind0", "(Ljava/io/FileDescriptor;ZZLjava/net/InetAddress;I)V") != BindingKind::net_bind0) return 15;
    if (BindingManifest::classify("Lsun/nio/ch/DatagramChannelImpl;", "send0", "(Ljava/io/FileDescriptor;JIJI)I") != BindingKind::datagram_send0) return 16;
    if (BindingManifest::classify("Ljava/io/FileInputStream;", "open0", "(Ljava/lang/String;)V") != BindingKind::fis_open0) return 17;
    if (BindingManifest::classify("Ljava/io/FileOutputStream;", "open0", "(Ljava/lang/String;Z)V") != BindingKind::fos_open0) return 18;
    if (BindingManifest::classify("Ljava/io/RandomAccessFile;", "open0", "(Ljava/lang/String;I)V") != BindingKind::raf_open0) return 19;
    if (BindingManifest::classify("Lsun/nio/ch/UnixDomainSockets;", "connect0", "(Ljava/io/FileDescriptor;[B)I") != BindingKind::unix_domain_connect0) return 20;
    if (BindingManifest::classify("Lsun/nio/ch/UnixDomainSockets;", "bind0", "(Ljava/io/FileDescriptor;[B)V") != BindingKind::unix_domain_bind0) return 21;
    if (BindingManifest::classify("Ljava/lang/ProcessImpl;", "forkAndExec", "(I[B[B[BI[BI[B[IZ)I") != BindingKind::process_fork_and_exec) return 22;
    if (BindingManifest::supported_bindings.size() != 29) return 23;
    if (BindingManifest::classify("Ljava/io/FileInputStream;", "open0", "(Ljava/lang/String;Z)V") != BindingKind::unsupported) return 24;
    if (BindingManifest::classify("Ljava/io/RandomAccessFile;", "open0", "(Ljava/lang/String;Z)V") != BindingKind::unsupported) return 25;
    if (BindingManifest::classify("Lsun/nio/ch/UnixDomainSockets;", "connect0", "(Ljava/io/FileDescriptor;[B)V") != BindingKind::unsupported) return 26;
    if (BindingManifest::classify("Lsun/nio/ch/UnixDomainSockets;", "bind0", "(Ljava/io/FileDescriptor;[B)I") != BindingKind::unsupported) return 27;
    if (BindingManifest::name(BindingKind::raf_open0) != "raf-open0") return 28;
    if (BindingManifest::name(BindingKind::unix_domain_connect0) != "unix-domain-connect0") return 29;
    if (BindingManifest::name(BindingKind::unix_domain_bind0) != "unix-domain-bind0") return 30;
    if (BindingManifest::from_name("raf-open0") != BindingKind::raf_open0) return 31;
    if (BindingManifest::from_name("unix-domain-connect0") != BindingKind::unix_domain_connect0) return 32;
    if (BindingManifest::from_name("unix-domain-bind0") != BindingKind::unix_domain_bind0) return 33;
}
