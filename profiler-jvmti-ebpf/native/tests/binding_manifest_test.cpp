#include "binding_manifest.hpp"

#include <cstring>
#include <elf.h>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool check_elf_dynsym(const std::string& so_path, const std::vector<std::string_view>& expected) {
    std::ifstream in(so_path, std::ios::binary);
    if (!in) return false;
    const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (bytes.size() < sizeof(Elf64_Ehdr)) return false;
    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, bytes.data(), sizeof(ehdr));
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) return false;
    if (ehdr.e_shoff > bytes.size() ||
        ehdr.e_shentsize < sizeof(Elf64_Shdr) ||
        ehdr.e_shnum > (bytes.size() - ehdr.e_shoff) / ehdr.e_shentsize) {
        return false;
    }
    std::vector<bool> matched(expected.size(), false);
    for (Elf64_Half i = 0; i < ehdr.e_shnum; ++i) {
        Elf64_Shdr sh{};
        std::memcpy(&sh, bytes.data() + ehdr.e_shoff + static_cast<std::size_t>(i) * ehdr.e_shentsize, sizeof(sh));
        if (sh.sh_type != SHT_DYNSYM || sh.sh_entsize < sizeof(Elf64_Sym) || sh.sh_link >= ehdr.e_shnum) continue;
        Elf64_Shdr strsh{};
        std::memcpy(&strsh, bytes.data() + ehdr.e_shoff + static_cast<std::size_t>(sh.sh_link) * ehdr.e_shentsize, sizeof(strsh));
        if (sh.sh_offset > bytes.size() || sh.sh_size > bytes.size() - sh.sh_offset) return false;
        if (strsh.sh_offset > bytes.size() || strsh.sh_size > bytes.size() - strsh.sh_offset) return false;
        const std::size_t count = sh.sh_size / sh.sh_entsize;
        for (std::size_t s = 0; s < count; ++s) {
            Elf64_Sym sym{};
            std::memcpy(&sym, bytes.data() + sh.sh_offset + s * sh.sh_entsize, sizeof(sym));
            if (sym.st_shndx == SHN_UNDEF || ELF64_ST_TYPE(sym.st_info) != STT_FUNC || sym.st_name >= strsh.sh_size) continue;
            const char* name = bytes.data() + strsh.sh_offset + sym.st_name;
            const std::string_view sv(name, ::strnlen(name, strsh.sh_size - sym.st_name));
            for (std::size_t idx = 0; idx < expected.size(); ++idx) {
                const auto want = expected[idx];
                if (sv == want) {
                    matched[idx] = true;
                } else if (sv.size() >= want.size() + 2 && sv.substr(0, want.size()) == want && sv.substr(want.size(), 2) == "__") {
                    std::cerr << "unexpected overloaded JNI symbol: " << sv << "\n";
                    return false;
                }
            }
        }
    }
    for (std::size_t idx = 0; idx < expected.size(); ++idx) {
        if (!matched[idx]) {
            std::cerr << "missing dynsym symbol in " << so_path << ": " << expected[idx] << "\n";
            return false;
        }
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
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

    const std::vector<std::string_view> libjava_syms{
        "Java_java_io_FileInputStream_open0",
        "Java_java_io_FileOutputStream_open0",
        "Java_java_lang_ProcessImpl_forkAndExec",
        "Java_java_io_RandomAccessFile_open0",
    };
    const std::vector<std::string_view> libnio_syms{
        "Java_sun_nio_fs_UnixNativeDispatcher_open0",
        "Java_sun_nio_fs_UnixNativeDispatcher_openat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_close0",
        "Java_sun_nio_fs_UnixNativeDispatcher_unlink0",
        "Java_sun_nio_ch_UnixFileDispatcherImpl_read0",
        "Java_sun_nio_ch_UnixFileDispatcherImpl_write0",
        "Java_sun_nio_ch_UnixFileDispatcherImpl_closeIntFD",
        "Java_sun_nio_ch_SocketDispatcher_read0",
        "Java_sun_nio_ch_SocketDispatcher_write0",
        "Java_sun_nio_ch_Net_socket0",
        "Java_sun_nio_ch_Net_connect0",
        "Java_sun_nio_ch_Net_accept",
        "Java_sun_nio_fs_UnixNativeDispatcher_unlinkat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_mkdir0",
        "Java_sun_nio_fs_UnixNativeDispatcher_rmdir0",
        "Java_sun_nio_fs_UnixNativeDispatcher_rename0",
        "Java_sun_nio_fs_UnixNativeDispatcher_renameat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_chmod0",
        "Java_sun_nio_fs_UnixNativeDispatcher_stat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_lstat0",
        "Java_sun_nio_fs_UnixNativeDispatcher_access0",
        "Java_sun_nio_ch_Net_bind0",
        "Java_sun_nio_ch_DatagramChannelImpl_send0",
        "Java_sun_nio_ch_UnixDomainSockets_connect0",
        "Java_sun_nio_ch_UnixDomainSockets_bind0",
    };
    if (libjava_syms.size() + libnio_syms.size() != BindingManifest::supported_bindings.size()) return 34;
    for (const auto sym : libjava_syms) {
        if (BindingManifest::from_jdk_symbol(sym) == BindingKind::unsupported) return 35;
    }
    for (const auto sym : libnio_syms) {
        if (BindingManifest::from_jdk_symbol(sym) == BindingKind::unsupported) return 36;
    }
    if (BindingManifest::from_jdk_symbol("Java_java_io_RandomAccessFile_initIDs") != BindingKind::unsupported) return 37;
    if (BindingManifest::expected_jdk_library(BindingKind::raf_open0) != "libjava.so") return 40;
    if (BindingManifest::expected_jdk_library(BindingKind::unix_open0) != "libnio.so") return 41;
    if (BindingManifest::expected_jdk_library(BindingKind::unsupported) != "") return 42;
    if (argc == 3 && std::string_view(argv[1]) == "--jdk-lib-dir") {
        if (!check_elf_dynsym(std::string(argv[2]) + "/libjava.so", libjava_syms)) return 38;
        if (!check_elf_dynsym(std::string(argv[2]) + "/libnio.so", libnio_syms)) return 39;
    }
    return 0;
}
