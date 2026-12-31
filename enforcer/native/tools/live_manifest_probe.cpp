#include "../include/live_binding_manifest.hpp"
#include "../src/private_sha256.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <jni.h>
#include <jvmti.h>
#include <limits.h>
#include <link.h>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

JavaVM* g_vm = nullptr;
jvmtiEnv* g_jvmti = nullptr;
std::string g_spec_path;
std::string g_self_path;

struct Spec {
    std::string out_dir;
    std::string target_agent;
    std::string source = "probe:local";
    std::string dump_class = "LiveManifestProbeDriver";
    std::string target_main;
    std::string live_dir = "/etc/mazewall/live";
    bool has_live_dir = false;
    std::string corridor_plan;
    bool has_corridor_plan = false;
    std::vector<std::string> target_args;
    std::vector<std::pair<std::string, std::string>> witnesses;
    std::map<std::size_t, std::string> mp_roles;
    std::map<std::size_t, std::string> cp_roles;
};

bool valid_live_dir_path(std::string_view path) noexcept {
    if (path.size() < 2 || path.size() > 4000 || path.front() != '/' || path.back() == '/'
            || path.find("//") != std::string_view::npos) {
        return false;
    }
    std::size_t start = 1;
    while (start < path.size()) {
        auto end = path.find('/', start);
        if (end == std::string_view::npos) end = path.size();
        const auto part = path.substr(start, end - start);
        if (part.empty() || part.size() > 255 || part == "." || part == "..") return false;
        for (char c : part) {
            const bool allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '+';
            if (!allowed) return false;
        }
        start = end + 1;
    }
    return true;
}

struct MappedElf {
    std::string role;
    std::string path;
    std::string sha256;
    std::string build_id;
    std::uintptr_t base = 0;
    const ElfW(Phdr)* phdrs = nullptr;
    ElfW(Half) phnum = 0;
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> exec_ranges;
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> readable_ranges;
};

std::string to_hex_lower(std::uintptr_t value) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%lx", static_cast<unsigned long>(value));
    return buf;
}

std::string bytes_to_hex(const unsigned char* data, std::size_t size) {
    constexpr char alphabet[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(alphabet[data[i] >> 4]);
        out.push_back(alphabet[data[i] & 0x0f]);
    }
    return out;
}

std::string base64url_encode(std::string_view input) {
    constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((input.size() + 2) / 3) * 4);
    std::uint32_t acc = 0;
    unsigned bits = 0;
    for (unsigned char c : input) {
        acc = (acc << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(table[(acc >> bits) & 0x3f]);
        }
    }
    if (bits > 0) {
        out.push_back(table[(acc << (6 - bits)) & 0x3f]);
    }
    return out;
}

std::string sha256_bytes(std::string_view bytes) {
    mazewall::profiler::integrity::Sha256 sha;
    std::array<std::uint8_t, 32> digest{};
    if (!sha.update(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size())
            || !sha.finish(digest)) {
        return {};
    }
    return bytes_to_hex(digest.data(), digest.size());
}

bool sha256_file(const std::string& path, std::string& out_hex) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    mazewall::profiler::integrity::Sha256 sha;
    std::array<std::uint8_t, 65536> buf{};
    bool ok = true;
    while (true) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        if (n == 0) break;
        if (!sha.update(buf.data(), static_cast<std::size_t>(n))) {
            ok = false;
            break;
        }
    }
    ::close(fd);
    if (!ok) return false;
    std::array<std::uint8_t, 32> digest{};
    if (!sha.finish(digest)) return false;
    out_hex = bytes_to_hex(digest.data(), digest.size());
    return true;
}

bool sha256_regular_file_nofollow(const std::string& path, std::string& out_hex, std::string& err) {
    if (!valid_live_dir_path(path)) {
        err = "invalid corridor_plan path: " + path;
        return false;
    }
    int dir_fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir_fd < 0) {
        err = "cannot open root directory for corridor_plan verification";
        return false;
    }
    std::size_t start = 1;
    while (true) {
        const auto slash = path.find('/', start);
        const bool last = slash == std::string::npos;
        const auto part = path.substr(start, last ? std::string::npos : slash - start);
        const int flags = last ? (O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
                               : (O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        const int next = ::openat(dir_fd, part.c_str(), flags);
        const int open_err = next < 0 ? errno : 0;
        const int close_err = ::close(dir_fd) == 0 ? 0 : errno;
        if (open_err != 0 || close_err != 0) {
            if (next >= 0) (void)::close(next);
            err = "cannot open corridor_plan without following symlinks: " + path;
            return false;
        }
        if (!last) {
            dir_fd = next;
            start = slash + 1;
            continue;
        }
        struct stat before{};
        if (::fstat(next, &before) != 0 || !S_ISREG(before.st_mode)
                || before.st_size < 0 || static_cast<std::uint64_t>(before.st_size) > (std::uint64_t{1} << 30)) {
            (void)::close(next);
            err = "corridor_plan must be a regular file within size limit: " + path;
            return false;
        }
        mazewall::profiler::integrity::Sha256 sha;
        std::array<std::uint8_t, 65536> buf{};
        std::uint64_t total = 0;
        bool ok = true;
        while (true) {
            const ssize_t n = ::read(next, buf.data(), buf.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            if (n == 0) break;
            if (static_cast<std::uint64_t>(n) > (std::uint64_t{1} << 30) - total
                    || !sha.update(buf.data(), static_cast<std::size_t>(n))) {
                ok = false;
                break;
            }
            total += static_cast<std::uint64_t>(n);
        }
        struct stat after{};
        if (ok && (::fstat(next, &after) != 0 || total != static_cast<std::uint64_t>(before.st_size)
                || before.st_dev != after.st_dev || before.st_ino != after.st_ino
                || before.st_size != after.st_size
                || before.st_mtim.tv_sec != after.st_mtim.tv_sec
                || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec
                || before.st_ctim.tv_sec != after.st_ctim.tv_sec
                || before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)) {
            ok = false;
        }
        const bool closed = ::close(next) == 0;
        if (!ok || !closed) {
            err = "failed reading stable corridor_plan file: " + path;
            return false;
        }
        std::array<std::uint8_t, 32> digest{};
        if (!sha.finish(digest)) {
            err = "failed finalizing sha256 for corridor_plan: " + path;
            return false;
        }
        out_hex = bytes_to_hex(digest.data(), digest.size());
        return true;
    }
}

bool read_elf_build_id_from_file(const std::string& path, std::string& out_hex) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.size() < sizeof(Elf64_Ehdr)) return false;
    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, data.data(), sizeof(ehdr));
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        return false;
    }
    if (ehdr.e_phoff > data.size() || ehdr.e_phnum == 0) return false;
    const std::size_t ph_bytes = static_cast<std::size_t>(ehdr.e_phnum) * sizeof(Elf64_Phdr);
    if (ehdr.e_phoff + ph_bytes > data.size()) return false;
    for (Elf64_Half i = 0; i < ehdr.e_phnum; ++i) {
        Elf64_Phdr ph{};
        std::memcpy(&ph, data.data() + ehdr.e_phoff + static_cast<std::size_t>(i) * sizeof(Elf64_Phdr), sizeof(ph));
        if (ph.p_type != PT_NOTE || ph.p_offset > data.size() || ph.p_filesz > data.size() - ph.p_offset) {
            continue;
        }
        std::size_t pos = ph.p_offset;
        const std::size_t end = ph.p_offset + ph.p_filesz;
        while (pos + sizeof(Elf64_Nhdr) <= end) {
            Elf64_Nhdr nh{};
            std::memcpy(&nh, data.data() + pos, sizeof(nh));
            pos += sizeof(nh);
            const std::size_t namesz = (static_cast<std::size_t>(nh.n_namesz) + 3u) & ~std::size_t(3);
            const std::size_t descsz = (static_cast<std::size_t>(nh.n_descsz) + 3u) & ~std::size_t(3);
            if (namesz > end - pos || descsz > end - pos - namesz) break;
            if (nh.n_type == NT_GNU_BUILD_ID && nh.n_namesz == 4
                    && std::memcmp(data.data() + pos, "GNU", 4) == 0 && nh.n_descsz > 0) {
                out_hex = bytes_to_hex(reinterpret_cast<const unsigned char*>(data.data() + pos + namesz), nh.n_descsz);
                return true;
            }
            pos += namesz + descsz;
        }
    }
    return false;
}

bool read_build_id_from_phdr(std::uintptr_t base, const ElfW(Phdr)* phdrs, ElfW(Half) phnum, std::string& out_hex) {
    for (ElfW(Half) i = 0; i < phnum; ++i) {
        const auto& ph = phdrs[i];
        if (ph.p_type != PT_NOTE || ph.p_memsz == 0 || ph.p_memsz > 65536 || base > UINTPTR_MAX - ph.p_vaddr) continue;
        const std::uintptr_t start = base + ph.p_vaddr;
        std::size_t pos = 0;
        while (pos + sizeof(ElfW(Nhdr)) <= ph.p_memsz) {
            ElfW(Nhdr) nh{};
            std::memcpy(&nh, reinterpret_cast<const void*>(start + pos), sizeof(nh));
            pos += sizeof(nh);
            const std::size_t namesz = (static_cast<std::size_t>(nh.n_namesz) + 3u) & ~std::size_t(3);
            const std::size_t descsz = (static_cast<std::size_t>(nh.n_descsz) + 3u) & ~std::size_t(3);
            if (namesz > ph.p_memsz - pos || descsz > ph.p_memsz - pos - namesz) break;
            if (nh.n_type == NT_GNU_BUILD_ID && nh.n_namesz == 4
                    && std::memcmp(reinterpret_cast<const void*>(start + pos), "GNU", 4) == 0 && nh.n_descsz > 0) {
                out_hex = bytes_to_hex(reinterpret_cast<const unsigned char*>(start + pos + namesz), nh.n_descsz);
                return true;
            }
            pos += namesz + descsz;
        }
    }
    return false;
}

std::string sanitize_role(const std::string& path, bool is_exe, std::set<std::string>& used_roles) {
    if (is_exe) {
        used_roles.insert("java");
        return "java";
    }
    const auto slash = path.find_last_of('/');
    std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    if (name == "libjvm.so") {
        used_roles.insert("libjvm");
        return "libjvm";
    }
    if (name == "libjava.so") {
        used_roles.insert("libjava");
        return "libjava";
    }
    if (name == "libnio.so") {
        used_roles.insert("libnio");
        return "libnio";
    }
    if (name.starts_with("libc.so")) {
        used_roles.insert("libc");
        return "libc";
    }
    if (name.starts_with("ld-linux")) {
        used_roles.insert("loader");
        return "loader";
    }
    const auto so_pos = name.find(".so");
    if (so_pos != std::string::npos) {
        name = name.substr(0, so_pos);
    }
    std::string role;
    for (char c : name) {
        const unsigned char uc = static_cast<unsigned char>(c);
        const char lc = static_cast<char>(std::tolower(uc));
        if ((lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9')
                || lc == '_' || lc == '+' || lc == '.' || lc == '-') {
            role.push_back(lc);
        } else {
            role.push_back('_');
        }
    }
    if (role.empty()) role = "elf_lib";
    if (role.size() > 48) role.resize(48);
    if (used_roles.insert(role).second) return role;
    for (int suffix = 2; suffix < 1000; ++suffix) {
        std::string candidate = role;
        const std::string tag = "_" + std::to_string(suffix);
        if (candidate.size() + tag.size() > 48) candidate.resize(48 - tag.size());
        candidate += tag;
        if (used_roles.insert(candidate).second) return candidate;
    }
    return role;
}

bool in_exec_range(const MappedElf& img, std::uintptr_t addr) {
    if (addr < img.base) return false;
    for (const auto& [low, high] : img.exec_ranges) {
        if (addr >= low && addr < high) return true;
    }
    return false;
}

bool in_readable_range(const MappedElf& img, std::uintptr_t addr, std::size_t bytes) {
    if (bytes == 0 || addr > UINTPTR_MAX - bytes) return false;
    const std::uintptr_t end = addr + bytes;
    for (const auto& [low, high] : img.readable_ranges) {
        if (addr >= low && end <= high) return true;
    }
    return false;
}

bool find_openat_bss_slot(
    const MappedElf& libnio,
    std::uintptr_t openat0_addr,
    const std::vector<MappedElf>& elfs,
    std::uintptr_t& out_slot_offset,
    std::uintptr_t& out_target_addr) {
    if (!in_readable_range(libnio, openat0_addr, 7)) return false;
    void* libc_openat = ::dlsym(RTLD_DEFAULT, "openat64");
    if (!libc_openat) libc_openat = ::dlsym(RTLD_DEFAULT, "openat");
    const std::uintptr_t expected_target = reinterpret_cast<std::uintptr_t>(libc_openat);
    const auto* code = reinterpret_cast<const unsigned char*>(openat0_addr);
    for (std::size_t i = 0; i + 7 <= 96; ++i) {
        if (!in_readable_range(libnio, openat0_addr + i, 7)) break;
        if ((code[i] == 0x48 || code[i] == 0x4c) && code[i + 1] == 0x8b && (code[i + 2] & 0xc7) == 0x05) {
            std::int32_t disp = 0;
            std::memcpy(&disp, code + i + 3, sizeof(disp));
            const std::uintptr_t next_ip = openat0_addr + i + 7;
            const std::uintptr_t slot_addr = static_cast<std::uintptr_t>(
                static_cast<std::intptr_t>(next_ip) + static_cast<std::intptr_t>(disp));
            if (slot_addr <= libnio.base || !in_readable_range(libnio, slot_addr, sizeof(std::uintptr_t))) continue;
            std::uintptr_t stored = 0;
            std::memcpy(&stored, reinterpret_cast<const void*>(slot_addr), sizeof(stored));
            if (expected_target != 0 && stored == expected_target) {
                out_slot_offset = slot_addr - libnio.base;
                out_target_addr = stored;
                return true;
            }
            for (const auto& e : elfs) {
                if (e.role == "libc" && in_exec_range(e, stored)) {
                    out_slot_offset = slot_addr - libnio.base;
                    out_target_addr = stored;
                    return true;
                }
            }
        }
    }
    return false;
}

bool find_got_slot(
    const MappedElf& owner,
    const std::vector<std::string>& symbol_names,
    std::uintptr_t& out_slot_offset,
    std::uintptr_t& out_target_addr) {
    const ElfW(Dyn)* dyn = nullptr;
    for (ElfW(Half) i = 0; i < owner.phnum; ++i) {
        if (owner.phdrs[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn)*>(owner.base + owner.phdrs[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return false;
    const ElfW(Sym)* symtab = nullptr;
    const char* strtab = nullptr;
    const ElfW(Rela)* jmprel = nullptr;
    std::size_t jmprel_sz = 0;
    const ElfW(Rela)* rela = nullptr;
    std::size_t rela_sz = 0;
    std::size_t rela_ent = sizeof(ElfW(Rela));
    for (const ElfW(Dyn)* d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_SYMTAB: symtab = reinterpret_cast<const ElfW(Sym)*>(d->d_un.d_ptr); break;
            case DT_STRTAB: strtab = reinterpret_cast<const char*>(d->d_un.d_ptr); break;
            case DT_JMPREL: jmprel = reinterpret_cast<const ElfW(Rela)*>(d->d_un.d_ptr); break;
            case DT_PLTRELSZ: jmprel_sz = d->d_un.d_val; break;
            case DT_RELA: rela = reinterpret_cast<const ElfW(Rela)*>(d->d_un.d_ptr); break;
            case DT_RELASZ: rela_sz = d->d_un.d_val; break;
            case DT_RELAENT: rela_ent = d->d_un.d_val; break;
            default: break;
        }
    }
    if (!symtab || !strtab || rela_ent == 0) return false;
    auto scan_table = [&](const ElfW(Rela)* table, std::size_t byte_size) -> bool {
        if (!table || byte_size == 0) return false;
        const std::size_t count = byte_size / rela_ent;
        for (std::size_t i = 0; i < count; ++i) {
            const auto* entry = reinterpret_cast<const ElfW(Rela)*>(
                reinterpret_cast<const char*>(table) + i * rela_ent);
            const auto rtype = ELF64_R_TYPE(entry->r_info);
            if (rtype != R_X86_64_JUMP_SLOT && rtype != R_X86_64_GLOB_DAT) continue;
            const auto sym_idx = ELF64_R_SYM(entry->r_info);
            const char* sym_name = strtab + symtab[sym_idx].st_name;
            for (const auto& wanted : symbol_names) {
                if (wanted == sym_name) {
                    std::uintptr_t target = 0;
                    std::memcpy(&target, reinterpret_cast<const void*>(owner.base + entry->r_offset), sizeof(target));
                    out_slot_offset = entry->r_offset;
                    out_target_addr = target;
                    return true;
                }
            }
        }
        return false;
    };
    return scan_table(jmprel, jmprel_sz) || scan_table(rela, rela_sz);
}

bool valid_role_name(std::string_view s) noexcept {
    if (s.empty() || s.size() > 48) return false;
    return std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
            || c == '_' || c == '+' || c == '.' || c == '-';
    });
}

bool is_reserved_role(std::string_view s) noexcept {
    return s == "agent" || s == "release" || s == "modules" || s == "corridor_plan";
}

bool parse_spec(const std::string& path, Spec& spec, std::string& err) {
    std::ifstream in(path);
    if (!in) { err = "cannot open spec file: " + path; return false; }
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        const auto eq = line.find('=');
        if (eq == std::string::npos) { err = "invalid spec line: " + line; return false; }
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);
        if (key == "out_dir") {
            spec.out_dir = val;
        } else if (key == "target_agent") {
            spec.target_agent = val;
        } else if (key == "source") {
            spec.source = val;
        } else if (key == "dump_class") {
            spec.dump_class = val;
        } else if (key == "target_main") {
            spec.target_main = val;
        } else if (key == "live_dir") {
            if (spec.has_live_dir) {
                err = "duplicate live_dir spec key";
                return false;
            }
            if (!valid_live_dir_path(val)) {
                err = "invalid live_dir path: " + val;
                return false;
            }
            spec.live_dir = val;
            spec.has_live_dir = true;
        } else if (key == "corridor_plan") {
            if (spec.has_corridor_plan) {
                err = "duplicate corridor_plan spec key";
                return false;
            }
            if (!valid_live_dir_path(val)) {
                err = "invalid corridor_plan path: " + val;
                return false;
            }
            spec.corridor_plan = val;
            spec.has_corridor_plan = true;
        } else if (key == "target_arg") {
            spec.target_args.push_back(val);
        } else if (key == "witness") {
            const auto colon = val.find(':');
            if (colon == std::string::npos) { err = "invalid witness spec: " + val; return false; }
            const std::string role = val.substr(colon + 1);
            if (!valid_role_name(role)) { err = "invalid witness role name: " + role; return false; }
            spec.witnesses.emplace_back(val.substr(0, colon), role);
        } else if (key == "mp_role") {
            const auto colon = val.find(':');
            if (colon == std::string::npos) { err = "invalid mp_role spec: " + val; return false; }
            std::size_t idx = 0;
            const std::string idx_str = val.substr(0, colon);
            const auto [ptr, ec] = std::from_chars(idx_str.data(), idx_str.data() + idx_str.size(), idx);
            if (ec != std::errc{} || ptr != idx_str.data() + idx_str.size()) {
                err = "invalid mp_role index: " + val;
                return false;
            }
            const std::string role = val.substr(colon + 1);
            if (!valid_role_name(role) || is_reserved_role(role)) {
                err = "invalid or reserved mp_role name: " + role;
                return false;
            }
            spec.mp_roles[idx] = role;
        } else if (key == "cp_role") {
            const auto colon = val.find(':');
            if (colon == std::string::npos) { err = "invalid cp_role spec: " + val; return false; }
            std::size_t idx = 0;
            const std::string idx_str = val.substr(0, colon);
            const auto [ptr, ec] = std::from_chars(idx_str.data(), idx_str.data() + idx_str.size(), idx);
            if (ec != std::errc{} || ptr != idx_str.data() + idx_str.size()) {
                err = "invalid cp_role index: " + val;
                return false;
            }
            const std::string role = val.substr(colon + 1);
            if (!valid_role_name(role) || is_reserved_role(role)) {
                err = "invalid or reserved cp_role name: " + role;
                return false;
            }
            spec.cp_roles[idx] = role;
        } else {
            err = "unknown spec key: " + key;
            return false;
        }
    }
    if (spec.out_dir.empty() || spec.target_agent.empty()) {
        err = "spec requires out_dir and target_agent";
        return false;
    }
    return true;
}

bool write_file_all(const std::string& path, const std::string& content) {
    const auto slash = path.find_last_of('/');
    const std::string dir_path = slash == std::string::npos ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    const std::string base_name = slash == std::string::npos ? path : path.substr(slash + 1);
    if (base_name.empty() || base_name == "." || base_name == "..") return false;
    const std::string tmp_name = base_name + ".tmp." + std::to_string(static_cast<long long>(::getpid()));

    const int dir_fd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir_fd < 0) return false;
    const int fd = ::openat(dir_fd, tmp_name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        (void)::close(dir_fd);
        return false;
    }
    bool ok = (::fchmod(fd, 0644) == 0);
    std::size_t off = 0;
    while (ok && off < content.size()) {
        const ssize_t n = ::write(fd, content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        off += static_cast<std::size_t>(n);
    }
    if (ok && ::fsync(fd) != 0) ok = false;
    if (::close(fd) != 0) ok = false;
    if (!ok) {
        (void)::unlinkat(dir_fd, tmp_name.c_str(), 0);
        (void)::close(dir_fd);
        return false;
    }
    if (::renameat(dir_fd, tmp_name.c_str(), dir_fd, base_name.c_str()) != 0) {
        (void)::unlinkat(dir_fd, tmp_name.c_str(), 0);
        (void)::close(dir_fd);
        return false;
    }
    const bool dir_synced = ::fsync(dir_fd) == 0;
    const bool dir_closed = ::close(dir_fd) == 0;
    return dir_synced && dir_closed;
}

std::string get_system_property(JNIEnv* env, const char* key) {
    jclass sys_cls = env->FindClass("java/lang/System");
    if (!sys_cls || env->ExceptionCheck()) return {};
    jmethodID get_prop = env->GetStaticMethodID(sys_cls, "getProperty", "(Ljava/lang/String;)Ljava/lang/String;");
    if (!get_prop || env->ExceptionCheck()) { env->DeleteLocalRef(sys_cls); return {}; }
    jstring jkey = env->NewStringUTF(key);
    jstring jval = static_cast<jstring>(env->CallStaticObjectMethod(sys_cls, get_prop, jkey));
    env->DeleteLocalRef(jkey);
    env->DeleteLocalRef(sys_cls);
    if (!jval || env->ExceptionCheck()) {
        if (jval) env->DeleteLocalRef(jval);
        return {};
    }
    const char* chars = env->GetStringUTFChars(jval, nullptr);
    std::string result = chars ? chars : "";
    if (chars) env->ReleaseStringUTFChars(jval, chars);
    env->DeleteLocalRef(jval);
    return result;
}

bool get_vm_input_args(JNIEnv* env, std::vector<std::string>& out) {
    jclass mf_cls = env->FindClass("java/lang/management/ManagementFactory");
    if (!mf_cls || env->ExceptionCheck()) return false;
    jmethodID get_rt = env->GetStaticMethodID(mf_cls, "getRuntimeMXBean", "()Ljava/lang/management/RuntimeMXBean;");
    if (!get_rt || env->ExceptionCheck()) { env->DeleteLocalRef(mf_cls); return false; }
    jobject rt = env->CallStaticObjectMethod(mf_cls, get_rt);
    env->DeleteLocalRef(mf_cls);
    if (!rt || env->ExceptionCheck()) return false;
    jclass rt_cls = env->GetObjectClass(rt);
    jmethodID get_args = env->GetMethodID(rt_cls, "getInputArguments", "()Ljava/util/List;");
    jobject list = env->CallObjectMethod(rt, get_args);
    env->DeleteLocalRef(rt_cls);
    env->DeleteLocalRef(rt);
    if (!list || env->ExceptionCheck()) return false;
    jclass list_cls = env->GetObjectClass(list);
    jmethodID size_m = env->GetMethodID(list_cls, "size", "()I");
    jmethodID get_m = env->GetMethodID(list_cls, "get", "(I)Ljava/lang/Object;");
    const jint n = env->CallIntMethod(list, size_m);
    for (jint i = 0; i < n; ++i) {
        jstring item = static_cast<jstring>(env->CallObjectMethod(list, get_m, i));
        if (!item || env->ExceptionCheck()) {
            env->DeleteLocalRef(list_cls);
            env->DeleteLocalRef(list);
            return false;
        }
        const char* chars = env->GetStringUTFChars(item, nullptr);
        out.emplace_back(chars ? chars : "");
        if (chars) env->ReleaseStringUTFChars(item, chars);
        env->DeleteLocalRef(item);
    }
    env->DeleteLocalRef(list_cls);
    env->DeleteLocalRef(list);
    return true;
}

bool read_cmdline(std::vector<std::string>& out) {
    const int fd = ::open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::string raw;
    std::array<char, 4096> buf{};
    while (true) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) { if (errno == EINTR) continue; ::close(fd); return false; }
        if (n == 0) break;
        raw.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(fd);
    std::size_t off = 0;
    while (off < raw.size()) {
        const auto end = raw.find('\0', off);
        if (end == std::string::npos) break;
        if (end > off) out.push_back(raw.substr(off, end - off));
        off = end + 1;
    }
    return !out.empty();
}

std::string rewrite_agent_arg(const std::string& arg, const Spec& spec) {
    const std::string probe_prefix = "-agentpath:" + g_self_path + "=";
    if (arg.starts_with(probe_prefix)) {
        return spec.has_live_dir
            ? "-agentpath:" + spec.target_agent + "=live-stack=only,live-dir=" + spec.live_dir
            : "-agentpath:" + spec.target_agent + "=live-stack=only";
    }
    return arg;
}

void throw_runtime(JNIEnv* env, const std::string& message) {
    jclass cls = env->FindClass("java/lang/RuntimeException");
    if (cls) {
        env->ThrowNew(cls, message.c_str());
        env->DeleteLocalRef(cls);
    }
}

struct PhdrContext {
    std::vector<MappedElf>* elfs;
    std::set<std::string>* used_roles;
    std::set<std::string>* seen_paths;
    std::string exe_path;
    std::string error;
};

int collect_elf_cb(dl_phdr_info* info, std::size_t, void* data) {
    auto& ctx = *static_cast<PhdrContext*>(data);
    const bool is_exe = info->dlpi_name[0] == '\0';
    const char* raw = is_exe ? "/proc/self/exe" : info->dlpi_name;
    char resolved[PATH_MAX];
    if (!::realpath(raw, resolved)) return 0;
    std::string path(resolved);
    if (path == g_self_path) return 0;
    if (!ctx.seen_paths->insert(path).second) return 0;
    if (info->dlpi_phdr == nullptr || info->dlpi_phnum == 0) {
        ctx.error = "mapped ELF missing program headers: " + path;
        return 1;
    }
    bool has_exec = false;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X) != 0) {
            has_exec = true;
            break;
        }
    }
    std::string build_id;
    if (!read_build_id_from_phdr(info->dlpi_addr, info->dlpi_phdr, info->dlpi_phnum, build_id)
            && !read_elf_build_id_from_file(path, build_id)) {
        if (has_exec) {
            ctx.error = "mapped executable ELF missing NT_GNU_BUILD_ID: " + path;
            return 1;
        }
        return 0;
    }
    std::string sha;
    if (!sha256_file(path, sha)) {
        ctx.error = "cannot hash mapped ELF: " + path;
        return 1;
    }
    MappedElf elf;
    elf.role = sanitize_role(path, is_exe, *ctx.used_roles);
    elf.path = path;
    elf.sha256 = sha;
    elf.build_id = build_id;
    elf.base = info->dlpi_addr;
    elf.phdrs = info->dlpi_phdr;
    elf.phnum = info->dlpi_phnum;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto& ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_LOAD && ph.p_memsz > 0 && info->dlpi_addr <= UINTPTR_MAX - ph.p_vaddr &&
            info->dlpi_addr + ph.p_vaddr <= UINTPTR_MAX - ph.p_memsz) {
            const std::uintptr_t low = info->dlpi_addr + ph.p_vaddr;
            const std::uintptr_t high = low + ph.p_memsz;
            if ((ph.p_flags & PF_R) != 0) elf.readable_ranges.emplace_back(low, high);
            if ((ph.p_flags & PF_X) != 0) elf.exec_ranges.emplace_back(low, high);
        }
    }
    ctx.elfs->push_back(std::move(elf));
    return 0;
}

bool resolve_class_codesource_realpath(
        JNIEnv* env,
        const std::string& binary_name,
        std::string& out_realpath,
        std::string& err) {
    auto clear_exc = [&] {
        if (env->ExceptionCheck()) env->ExceptionClear();
    };
    jclass cl_cls = env->FindClass("java/lang/ClassLoader");
    if (!cl_cls || env->ExceptionCheck()) { clear_exc(); err = "FindClass ClassLoader failed"; return false; }
    jmethodID get_sys = env->GetStaticMethodID(cl_cls, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    jobject sys_loader = get_sys ? env->CallStaticObjectMethod(cl_cls, get_sys) : nullptr;
    env->DeleteLocalRef(cl_cls);
    if (!sys_loader || env->ExceptionCheck()) { clear_exc(); err = "getSystemClassLoader failed"; return false; }

    jclass cls_cls = env->FindClass("java/lang/Class");
    jmethodID for_name = cls_cls ? env->GetStaticMethodID(
        cls_cls, "forName", "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;") : nullptr;
    jstring jname = env->NewStringUTF(binary_name.c_str());
    jobject target_cls = (for_name && jname)
        ? env->CallStaticObjectMethod(cls_cls, for_name, jname, JNI_FALSE, sys_loader)
        : nullptr;
    if (jname) env->DeleteLocalRef(jname);
    env->DeleteLocalRef(sys_loader);
    if (!target_cls || env->ExceptionCheck()) {
        clear_exc();
        if (cls_cls) env->DeleteLocalRef(cls_cls);
        err = "cannot load class for code source lookup: " + binary_name;
        return false;
    }

    jmethodID get_pd = env->GetMethodID(cls_cls, "getProtectionDomain", "()Ljava/security/ProtectionDomain;");
    jobject pd = get_pd ? env->CallObjectMethod(target_cls, get_pd) : nullptr;
    env->DeleteLocalRef(target_cls);
    env->DeleteLocalRef(cls_cls);
    if (!pd || env->ExceptionCheck()) {
        clear_exc();
        err = "missing ProtectionDomain for " + binary_name;
        return false;
    }

    jclass pd_cls = env->GetObjectClass(pd);
    jmethodID get_cs = env->GetMethodID(pd_cls, "getCodeSource", "()Ljava/security/CodeSource;");
    jobject cs = get_cs ? env->CallObjectMethod(pd, get_cs) : nullptr;
    env->DeleteLocalRef(pd_cls);
    env->DeleteLocalRef(pd);
    if (!cs || env->ExceptionCheck()) {
        clear_exc();
        err = "missing CodeSource for " + binary_name;
        return false;
    }

    jclass cs_cls = env->GetObjectClass(cs);
    jmethodID get_loc = env->GetMethodID(cs_cls, "getLocation", "()Ljava/net/URL;");
    jobject url = get_loc ? env->CallObjectMethod(cs, get_loc) : nullptr;
    env->DeleteLocalRef(cs_cls);
    env->DeleteLocalRef(cs);
    if (!url || env->ExceptionCheck()) {
        clear_exc();
        err = "missing CodeSource location URL for " + binary_name;
        return false;
    }

    jclass url_cls = env->GetObjectClass(url);
    jmethodID to_uri = env->GetMethodID(url_cls, "toURI", "()Ljava/net/URI;");
    jobject uri = to_uri ? env->CallObjectMethod(url, to_uri) : nullptr;
    env->DeleteLocalRef(url_cls);
    env->DeleteLocalRef(url);
    if (!uri || env->ExceptionCheck()) {
        clear_exc();
        err = "cannot convert CodeSource URL to URI for " + binary_name;
        return false;
    }

    jclass path_cls = env->FindClass("java/nio/file/Path");
    jmethodID path_of = path_cls ? env->GetStaticMethodID(path_cls, "of", "(Ljava/net/URI;)Ljava/nio/file/Path;") : nullptr;
    jobject path_obj = path_of ? env->CallStaticObjectMethod(path_cls, path_of, uri) : nullptr;
    env->DeleteLocalRef(uri);
    if (!path_obj || env->ExceptionCheck()) {
        clear_exc();
        if (path_cls) env->DeleteLocalRef(path_cls);
        err = "Path.of(URI) failed for " + binary_name;
        return false;
    }

    jmethodID to_real = env->GetMethodID(path_cls, "toRealPath", "([Ljava/nio/file/LinkOption;)Ljava/nio/file/Path;");
    jclass link_opt_cls = env->FindClass("java/nio/file/LinkOption");
    jobjectArray empty_opts = link_opt_cls ? env->NewObjectArray(0, link_opt_cls, nullptr) : nullptr;
    if (link_opt_cls) env->DeleteLocalRef(link_opt_cls);
    jobject real_path = (to_real && empty_opts) ? env->CallObjectMethod(path_obj, to_real, empty_opts) : nullptr;
    if (empty_opts) env->DeleteLocalRef(empty_opts);
    env->DeleteLocalRef(path_obj);
    if (!real_path || env->ExceptionCheck()) {
        clear_exc();
        env->DeleteLocalRef(path_cls);
        err = "Path.toRealPath() failed for " + binary_name;
        return false;
    }

    jmethodID to_str = env->GetMethodID(path_cls, "toString", "()Ljava/lang/String;");
    jstring jpath = to_str ? static_cast<jstring>(env->CallObjectMethod(real_path, to_str)) : nullptr;
    env->DeleteLocalRef(real_path);
    env->DeleteLocalRef(path_cls);
    if (!jpath || env->ExceptionCheck()) {
        clear_exc();
        err = "Path.toString() failed for " + binary_name;
        return false;
    }

    const char* chars = env->GetStringUTFChars(jpath, nullptr);
    std::string raw_path = chars ? chars : "";
    if (chars) env->ReleaseStringUTFChars(jpath, chars);
    env->DeleteLocalRef(jpath);
    char resolved[PATH_MAX];
    if (raw_path.empty() || !::realpath(raw_path.c_str(), resolved)) {
        err = "cannot realpath CodeSource for " + binary_name + ": " + raw_path;
        return false;
    }
    out_realpath = resolved;
    return true;
}

bool verify_class_module(
        JNIEnv* env,
        const std::string& binary_name,
        const char* expected_boot_module,
        std::string& err) {
    auto clear_exc = [&] {
        if (env->ExceptionCheck()) env->ExceptionClear();
    };
    jclass cl_cls = env->FindClass("java/lang/ClassLoader");
    if (!cl_cls || env->ExceptionCheck()) { clear_exc(); err = "FindClass ClassLoader failed"; return false; }
    jmethodID get_sys = env->GetStaticMethodID(cl_cls, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    jobject sys_loader = get_sys ? env->CallStaticObjectMethod(cl_cls, get_sys) : nullptr;
    if (!sys_loader || env->ExceptionCheck()) { clear_exc(); env->DeleteLocalRef(cl_cls); err = "getSystemClassLoader failed"; return false; }

    jclass cls_cls = env->FindClass("java/lang/Class");
    jmethodID for_name = cls_cls ? env->GetStaticMethodID(
        cls_cls, "forName", "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;") : nullptr;
    jstring jname = env->NewStringUTF(binary_name.c_str());
    jobject target_cls = (for_name && jname)
        ? env->CallStaticObjectMethod(cls_cls, for_name, jname, JNI_FALSE, sys_loader)
        : nullptr;
    if (jname) env->DeleteLocalRef(jname);
    if (!target_cls || env->ExceptionCheck()) {
        clear_exc();
        if (cls_cls) env->DeleteLocalRef(cls_cls);
        env->DeleteLocalRef(sys_loader);
        env->DeleteLocalRef(cl_cls);
        err = "cannot load class for module verification: " + binary_name;
        return false;
    }
    jmethodID get_loader = env->GetMethodID(cls_cls, "getClassLoader", "()Ljava/lang/ClassLoader;");
    jobject actual_loader = get_loader ? env->CallObjectMethod(target_cls, get_loader) : nullptr;
    const bool same_loader = actual_loader != nullptr && env->IsSameObject(actual_loader, sys_loader) == JNI_TRUE;
    if (actual_loader) env->DeleteLocalRef(actual_loader);
    if (!same_loader || env->ExceptionCheck()) {
        clear_exc();
        env->DeleteLocalRef(target_cls);
        env->DeleteLocalRef(cls_cls);
        env->DeleteLocalRef(sys_loader);
        env->DeleteLocalRef(cl_cls);
        err = "witness not defined by system class loader: " + binary_name;
        return false;
    }
    jmethodID get_mod = env->GetMethodID(cls_cls, "getModule", "()Ljava/lang/Module;");
    jobject actual_mod = get_mod ? env->CallObjectMethod(target_cls, get_mod) : nullptr;
    env->DeleteLocalRef(target_cls);
    env->DeleteLocalRef(cls_cls);
    if (!actual_mod || env->ExceptionCheck()) {
        clear_exc();
        env->DeleteLocalRef(sys_loader);
        env->DeleteLocalRef(cl_cls);
        err = "cannot get module for witness: " + binary_name;
        return false;
    }
    bool ok = false;
    if (expected_boot_module == nullptr) {
        jmethodID get_unnamed = env->GetMethodID(cl_cls, "getUnnamedModule", "()Ljava/lang/Module;");
        jobject unnamed = get_unnamed ? env->CallObjectMethod(sys_loader, get_unnamed) : nullptr;
        ok = unnamed != nullptr && !env->ExceptionCheck() && env->IsSameObject(actual_mod, unnamed) == JNI_TRUE;
        if (unnamed) env->DeleteLocalRef(unnamed);
    } else {
        jclass layer_cls = env->FindClass("java/lang/ModuleLayer");
        jmethodID boot_m = layer_cls ? env->GetStaticMethodID(layer_cls, "boot", "()Ljava/lang/ModuleLayer;") : nullptr;
        jobject boot_layer = boot_m ? env->CallStaticObjectMethod(layer_cls, boot_m) : nullptr;
        jmethodID find_m = (layer_cls && boot_layer) ? env->GetMethodID(layer_cls, "findModule", "(Ljava/lang/String;)Ljava/util/Optional;") : nullptr;
        jstring jmod = env->NewStringUTF(expected_boot_module);
        jobject opt = (find_m && jmod) ? env->CallObjectMethod(boot_layer, find_m, jmod) : nullptr;
        if (jmod) env->DeleteLocalRef(jmod);
        if (boot_layer) env->DeleteLocalRef(boot_layer);
        if (layer_cls) env->DeleteLocalRef(layer_cls);
        if (opt && !env->ExceptionCheck()) {
            jclass opt_cls = env->FindClass("java/util/Optional");
            jmethodID or_else = opt_cls ? env->GetMethodID(opt_cls, "orElse", "(Ljava/lang/Object;)Ljava/lang/Object;") : nullptr;
            jobject found = or_else ? env->CallObjectMethod(opt, or_else, nullptr) : nullptr;
            ok = found != nullptr && !env->ExceptionCheck() && env->IsSameObject(actual_mod, found) == JNI_TRUE;
            if (found) env->DeleteLocalRef(found);
            if (opt_cls) env->DeleteLocalRef(opt_cls);
        }
        if (opt) env->DeleteLocalRef(opt);
    }
    clear_exc();
    env->DeleteLocalRef(actual_mod);
    env->DeleteLocalRef(sys_loader);
    env->DeleteLocalRef(cl_cls);
    if (!ok) {
        err = std::string("witness ") + binary_name + " not in expected module "
            + (expected_boot_module ? expected_boot_module : "unnamed");
    }
    return ok;
}

const char* find_forbidden_env_var() noexcept {
    constexpr std::array<const char*, 5> forbidden{
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "_JAVA_OPTIONS",
        "LD_PRELOAD",
        "LD_AUDIT",
    };
    for (const char* name : forbidden) {
        const char* value = std::getenv(name);
        if (value != nullptr && value[0] != '\0') return name;
    }
    return nullptr;
}

bool dump_manifest(JNIEnv* env, std::string& err) {
    if (const char* forbidden = find_forbidden_env_var()) {
        err = std::string("forbidden startup environment variable set: ") + forbidden;
        return false;
    }
    Spec spec;
    if (!parse_spec(g_spec_path, spec, err)) return false;

    char target_resolved[PATH_MAX];
    if (!::realpath(spec.target_agent.c_str(), target_resolved)) {
        err = "cannot realpath target_agent: " + spec.target_agent;
        return false;
    }
    spec.target_agent = target_resolved;

    std::string agent_sha, agent_build;
    if (!sha256_file(spec.target_agent, agent_sha)
            || !read_elf_build_id_from_file(spec.target_agent, agent_build)) {
        err = "cannot read target_agent sha256/build-id: " + spec.target_agent;
        return false;
    }

    const std::string rt_ver = get_system_property(env, "java.runtime.version");
    const std::string vm_name = get_system_property(env, "java.vm.name");
    const std::string vendor = get_system_property(env, "java.vendor");
    const std::string os_name = get_system_property(env, "os.name");
    const std::string os_arch = get_system_property(env, "os.arch");
    const std::string java_home_raw = get_system_property(env, "java.home");
    const std::string mp_raw = get_system_property(env, "jdk.module.path");
    const std::string cp_raw = get_system_property(env, "java.class.path");
    char java_home_buf[PATH_MAX];
    if (!::realpath(java_home_raw.c_str(), java_home_buf)) {
        err = "cannot realpath java.home: " + java_home_raw;
        return false;
    }
    const std::string java_home(java_home_buf);

    std::vector<std::string> proc_args;
    std::vector<std::string> jvm_args;
    if (!read_cmdline(proc_args) || !get_vm_input_args(env, jvm_args)) {
        err = "cannot read cmdline or JVM input arguments";
        return false;
    }
    for (auto& a : proc_args) a = rewrite_agent_arg(a, spec);
    for (auto& a : jvm_args) a = rewrite_agent_arg(a, spec);
    if (proc_args.size() < jvm_args.size() + 4) {
        err = "cmdline JVM-arg slice does not match RuntimeMXBean.getInputArguments() 1:1 (too few args)";
        return false;
    }
    for (std::size_t i = 0; i < jvm_args.size(); ++i) {
        if (proc_args[1 + i] != jvm_args[i]) {
            err = "cmdline JVM-arg slice does not match RuntimeMXBean.getInputArguments() 1:1 at index " + std::to_string(i);
            return false;
        }
    }
    if (proc_args[1 + jvm_args.size()] != "-cp") {
        err = "cmdline JVM-arg slice must be immediately followed by -cp";
        return false;
    }
    if (!spec.target_main.empty()) {
        std::size_t cp_idx = proc_args.size();
        for (std::size_t i = 1; i + 1 < proc_args.size(); ++i) {
            if (proc_args[i] == "-cp" || proc_args[i] == "-classpath") {
                cp_idx = i;
                break;
            }
        }
        if (cp_idx + 1 >= proc_args.size()) {
            err = "cannot rewrite target_main: -cp <classpath> missing from cmdline";
            return false;
        }
        proc_args.resize(cp_idx + 2);
        proc_args.push_back(spec.target_main);
        for (const auto& targ : spec.target_args) proc_args.push_back(targ);
    }

    std::set<std::string> used_roles{"agent", "release", "modules", "corridor_plan"};
    std::set<std::string> seen_paths{spec.target_agent};
    std::vector<MappedElf> elfs;
    PhdrContext ctx{&elfs, &used_roles, &seen_paths, "", ""};
    if (dl_iterate_phdr(collect_elf_cb, &ctx) != 0 || !ctx.error.empty()) {
        err = ctx.error.empty() ? "dl_iterate_phdr failed" : ctx.error;
        return false;
    }

    auto find_elf = [&](std::string_view role) -> const MappedElf* {
        for (const auto& e : elfs) if (e.role == role) return &e;
        return nullptr;
    };
    const MappedElf* libjvm = find_elf("libjvm");
    const MappedElf* libnio = find_elf("libnio");
    const MappedElf* libjava = find_elf("libjava");
    const MappedElf* libc = find_elf("libc");
    const MappedElf* loader = find_elf("loader");
    const MappedElf* java_exe = find_elf("java");
    if (!libjvm || !libnio || !libjava || !libc || !loader || !java_exe) {
        err = "missing one of core ELFs (java/libjvm/libjava/libnio/libc/loader)";
        return false;
    }

    // Rewrite argv[0] to resolved java executable path if needed
    proc_args[0] = java_exe->path;

    // Resolve open0 and openat0 entry offsets in libnio.so
    void* libnio_handle = ::dlopen(libnio->path.c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (!libnio_handle) { err = "dlopen RTLD_NOLOAD libnio failed"; return false; }
    void* open0_sym = ::dlsym(libnio_handle, "Java_sun_nio_fs_UnixNativeDispatcher_open0");
    void* openat0_sym = ::dlsym(libnio_handle, "Java_sun_nio_fs_UnixNativeDispatcher_openat0");
    ::dlclose(libnio_handle);
    if (!open0_sym || !openat0_sym) { err = "missing open0/openat0 symbols in libnio"; return false; }
    const std::uintptr_t open0_addr = reinterpret_cast<std::uintptr_t>(open0_sym);
    const std::uintptr_t openat0_addr = reinterpret_cast<std::uintptr_t>(openat0_sym);
    if (!in_exec_range(*libnio, open0_addr) || !in_exec_range(*libnio, openat0_addr)) {
        err = "open0/openat0 symbols outside libnio exec range";
        return false;
    }
    const std::uintptr_t open0_off = open0_addr - libnio->base;
    const std::uintptr_t openat0_off = openat0_addr - libnio->base;

    // Resolve FileInputStream/FileOutputStream/RandomAccessFile open0 entry offsets in libjava.so
    void* libjava_handle = ::dlopen(libjava->path.c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (!libjava_handle) { err = "dlopen RTLD_NOLOAD libjava failed"; return false; }
    void* fis_open0_sym = ::dlsym(libjava_handle, "Java_java_io_FileInputStream_open0");
    void* fos_open0_sym = ::dlsym(libjava_handle, "Java_java_io_FileOutputStream_open0");
    void* raf_open0_sym = ::dlsym(libjava_handle, "Java_java_io_RandomAccessFile_open0");
    ::dlclose(libjava_handle);
    if (!fis_open0_sym || !fos_open0_sym || !raf_open0_sym) {
        err = "missing FIS/FOS/RAF open0 symbols in libjava";
        return false;
    }
    const std::uintptr_t fis_open0_addr = reinterpret_cast<std::uintptr_t>(fis_open0_sym);
    const std::uintptr_t fos_open0_addr = reinterpret_cast<std::uintptr_t>(fos_open0_sym);
    const std::uintptr_t raf_open0_addr = reinterpret_cast<std::uintptr_t>(raf_open0_sym);
    if (!in_exec_range(*libjava, fis_open0_addr)
            || !in_exec_range(*libjava, fos_open0_addr)
            || !in_exec_range(*libjava, raf_open0_addr)) {
        err = "FIS/FOS/RAF open0 symbols outside libjava exec range";
        return false;
    }
    const std::uintptr_t fis_open0_off = fis_open0_addr - libjava->base;
    const std::uintptr_t fos_open0_off = fos_open0_addr - libjava->base;
    const std::uintptr_t raf_open0_off = raf_open0_addr - libjava->base;

    // Dispatch table offsets in libjvm.so
    const std::uintptr_t jni_addr = reinterpret_cast<std::uintptr_t>(env->functions);
    const std::uintptr_t jvmti_addr = reinterpret_cast<std::uintptr_t>(g_jvmti->functions);
    if (jni_addr < libjvm->base || jvmti_addr < libjvm->base ||
        !in_readable_range(*libjvm, jni_addr, sizeof(std::uintptr_t)) ||
        !in_readable_range(*libjvm, jvmti_addr, sizeof(std::uintptr_t))) {
        err = "JNI/JVMTI dispatch tables outside libjvm readable range";
        return false;
    }
    const std::uintptr_t jni_off = jni_addr - libjvm->base;
    const std::uintptr_t jvmti_off = jvmti_addr - libjvm->base;

    struct DepRow {
        std::string owner;
        std::uintptr_t slot_off;
        std::string target;
        std::uintptr_t target_off;
    };
    std::vector<DepRow> deps;
    auto find_target_elf = [&](std::uintptr_t addr) -> const MappedElf* {
        for (const auto& e : elfs) {
            if (in_exec_range(e, addr)) return &e;
        }
        return nullptr;
    };

    const std::array<std::vector<std::string>, 4> libnio_syms{{
        {"open64", "open"},
        {"openat64", "openat"},
        {"__errno_location"},
        {"JNU_NewObjectByName"},
    }};
    for (const auto& names : libnio_syms) {
        std::uintptr_t slot_off = 0, target_addr = 0;
        bool found = find_got_slot(*libnio, names, slot_off, target_addr);
        if (!found && names.front() == "openat64") {
            found = find_openat_bss_slot(*libnio, reinterpret_cast<std::uintptr_t>(openat0_sym), elfs, slot_off, target_addr);
        }
        if (!found) {
            err = "cannot find libnio GOT/bss slot for " + names.front();
            return false;
        }
        const MappedElf* target = find_target_elf(target_addr);
        if (!target) {
            err = "resolved GOT target for " + names.front() + " not in any mapped ELF exec range (is lazy PLT unresolved?)";
            return false;
        }
        const std::string_view expected_role =
            names.front() == "JNU_NewObjectByName" ? "libjava" : "libc";
        if (target->role != expected_role) {
            err = "resolved GOT target for " + names.front() + " resolved to role '" + target->role
                + "', expected '" + std::string(expected_role) + "' (is lazy PLT unresolved?)";
            return false;
        }
        deps.push_back(DepRow{"libnio", slot_off, target->role, target_addr - target->base});
    }

    static_assert(offsetof(JNINativeInterface_, FindClass) == 0x30);
    static_assert(offsetof(JNINativeInterface_, Throw) == 0x68);
    static_assert(offsetof(JNINativeInterface_, DeleteLocalRef) == 0xb8);
    static_assert(offsetof(JNINativeInterface_, EnsureLocalCapacity) == 0xd0);
    static_assert(offsetof(JNINativeInterface_, NewObjectV) == 0xe8);
    static_assert(offsetof(JNINativeInterface_, GetMethodID) == 0x108);
    constexpr std::array<std::uintptr_t, 6> jni_slots{
        offsetof(JNINativeInterface_, FindClass),
        offsetof(JNINativeInterface_, Throw),
        offsetof(JNINativeInterface_, DeleteLocalRef),
        offsetof(JNINativeInterface_, EnsureLocalCapacity),
        offsetof(JNINativeInterface_, NewObjectV),
        offsetof(JNINativeInterface_, GetMethodID),
    };
    for (std::uintptr_t slot : jni_slots) {
        if (!in_readable_range(*libjvm, libjvm->base + jni_off + slot, sizeof(std::uintptr_t))) {
            err = "JNI table slot " + to_hex_lower(slot) + " outside libjvm readable range";
            return false;
        }
        std::uintptr_t target_addr = 0;
        std::memcpy(&target_addr, reinterpret_cast<const void*>(libjvm->base + jni_off + slot), sizeof(target_addr));
        if (!in_exec_range(*libjvm, target_addr)) {
            err = "JNI table slot " + to_hex_lower(slot) + " target outside libjvm exec range";
            return false;
        }
        deps.push_back(DepRow{"libjvm", jni_off + slot, "libjvm", target_addr - libjvm->base});
    }

    // Append libjava -> libc GOT pins after libnio (0..3) and libjvm (4..9) so index 1 stays libnio's fault slot.
    const std::array<std::vector<std::string>, 2> libjava_syms{{
        {"open64", "open"},
        {"__errno_location"},
    }};
    std::uintptr_t first_libjava_slot = 0;
    for (std::size_t i = 0; i < libjava_syms.size(); ++i) {
        const auto& names = libjava_syms[i];
        std::uintptr_t slot_off = 0, target_addr = 0;
        if (!find_got_slot(*libjava, names, slot_off, target_addr)) {
            err = "cannot find libjava GOT slot for " + names.front();
            return false;
        }
        const MappedElf* target = find_target_elf(target_addr);
        if (!target || target->role != "libc") {
            err = "resolved libjava GOT target for " + names.front() + " did not resolve to libc (is lazy PLT unresolved?)";
            return false;
        }
        if (i == 0) {
            first_libjava_slot = slot_off;
        } else if (slot_off == first_libjava_slot) {
            err = "duplicate libjava GOT slot offset for " + names.front();
            return false;
        }
        deps.push_back(DepRow{"libjava", slot_off, target->role, target_addr - target->base});
    }

    // Parse module-path and classpath entries
    auto split_realpath_list = [&](const std::string& raw, const char* label, std::vector<std::string>& out) -> bool {
        if (raw.empty()) return true;
        std::size_t off = 0;
        while (off <= raw.size()) {
            const auto colon = raw.find(':', off);
            const auto item = raw.substr(off, colon == std::string::npos ? std::string::npos : colon - off);
            if (!item.empty()) {
                char buf[PATH_MAX];
                if (!::realpath(item.c_str(), buf)) {
                    err = std::string("cannot realpath ") + label + " entry: " + item;
                    return false;
                }
                out.emplace_back(buf);
            }
            if (colon == std::string::npos) break;
            off = colon + 1;
        }
        return true;
    };
    std::vector<std::string> mp_paths;
    std::vector<std::string> cp_paths;
    if (!split_realpath_list(mp_raw, "module-path", mp_paths)
            || !split_realpath_list(cp_raw, "classpath", cp_paths)) {
        return false;
    }
    if (mp_paths.size() < 2 || mp_paths.size() > 512) {
        err = "module-path must have 2..512 entries";
        return false;
    }
    if (cp_paths.empty() || cp_paths.size() > 512) {
        err = "classpath must have 1..512 entries";
        return false;
    }
    {
        std::set<std::string> distinct_jars;
        for (const auto& p : mp_paths) {
            if (!distinct_jars.insert(p).second) {
                err = "duplicate module-path entry: " + p;
                return false;
            }
        }
        for (const auto& p : cp_paths) {
            if (!distinct_jars.insert(p).second) {
                err = "classpath entry duplicates module-path or another classpath entry: " + p;
                return false;
            }
        }
    }

    std::vector<std::string> mp_role_names(mp_paths.size());
    std::map<std::string, std::size_t> role_to_mp_idx;
    for (const auto& [idx, role] : spec.mp_roles) {
        if (idx >= mp_paths.size()) {
            err = "mp_role index out of bounds: " + std::to_string(idx);
            return false;
        }
        if (!used_roles.insert(role).second) {
            err = "duplicate module-path role: " + role;
            return false;
        }
        mp_role_names[idx] = role;
        role_to_mp_idx[role] = idx;
    }

    const std::array<std::pair<const char*, const char*>, 2> auto_roles{{
        {"helper", "dev.mazewall.ffi.internal.LiveStackBootstrap"},
        {"enforcer", "dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap"},
    }};
    for (const auto& [role_name, anchor_class] : auto_roles) {
        if (role_to_mp_idx.count(role_name) != 0) continue;
        std::string anchor_path;
        if (!resolve_class_codesource_realpath(env, anchor_class, anchor_path, err)) return false;
        std::size_t matched_idx = mp_paths.size();
        for (std::size_t i = 0; i < mp_paths.size(); ++i) {
            if (mp_paths[i] == anchor_path) {
                if (matched_idx != mp_paths.size()) {
                    err = std::string("ambiguous module-path entries for role ") + role_name;
                    return false;
                }
                matched_idx = i;
            }
        }
        if (matched_idx == mp_paths.size()) {
            err = std::string("module-path entry for auto-detected role ") + role_name + " not found: " + anchor_path;
            return false;
        }
        if (!mp_role_names[matched_idx].empty()) {
            err = std::string("auto-detected role ") + role_name + " collides with explicit role " + mp_role_names[matched_idx];
            return false;
        }
        if (!used_roles.insert(role_name).second) {
            err = std::string("duplicate module-path role: ") + role_name;
            return false;
        }
        mp_role_names[matched_idx] = role_name;
        role_to_mp_idx[role_name] = matched_idx;
    }
    for (std::size_t i = 0; i < mp_paths.size(); ++i) {
        if (!mp_role_names[i].empty()) continue;
        std::string r = "mp_jar_" + std::to_string(i);
        if (!used_roles.insert(r).second) {
            err = "duplicate module-path role: " + r;
            return false;
        }
        mp_role_names[i] = r;
        role_to_mp_idx[r] = i;
    }

    std::vector<std::string> cp_role_names(cp_paths.size());
    std::map<std::string, std::size_t> role_to_cp_idx;
    for (const auto& [idx, role] : spec.cp_roles) {
        if (idx >= cp_paths.size()) {
            err = "cp_role index out of bounds: " + std::to_string(idx);
            return false;
        }
        if (role == "helper" || role == "enforcer") {
            err = "role " + role + " must be on module-path, not classpath";
            return false;
        }
        if (!used_roles.insert(role).second) {
            err = "duplicate classpath role: " + role;
            return false;
        }
        cp_role_names[idx] = role;
        role_to_cp_idx[role] = idx;
    }
    for (std::size_t i = 0; i < cp_paths.size(); ++i) {
        if (!cp_role_names[i].empty()) continue;
        std::string r = "cp_jar_" + std::to_string(i);
        if (!used_roles.insert(r).second) {
            err = "duplicate classpath role: " + r;
            return false;
        }
        cp_role_names[i] = r;
        role_to_cp_idx[r] = i;
    }

    const std::array<std::pair<const char*, const char*>, 5> core_witnesses{{
        {"dev.mazewall.ffi.internal.LiveStackBootstrap", "helper"},
        {"dev.mazewall.ffi.internal.ProductionDeploymentVerifier", "helper"},
        {"dev.mazewall.ffi.internal.RealNativeStackContexts", "helper"},
        {"dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrap", "enforcer"},
        {"dev.mazewall.ffi.enforcer.internal.OwnedStackScopingBootstrapKt", "enforcer"},
    }};
    std::vector<std::pair<std::string, std::string>> effective_witnesses = spec.witnesses;
    std::set<std::string> seen_witness_names;
    for (const auto& [wcls, wrole] : effective_witnesses) {
        (void)wrole;
        seen_witness_names.insert(wcls);
    }
    for (const auto& [wcls, wrole] : core_witnesses) {
        if (seen_witness_names.insert(wcls).second) {
            effective_witnesses.emplace_back(wcls, wrole);
        }
    }
    for (const auto& [wcls, wrole] : effective_witnesses) {
        std::string actual_path;
        if (!resolve_class_codesource_realpath(env, wcls, actual_path, err)) return false;
        if (const auto mit = role_to_mp_idx.find(wrole); mit != role_to_mp_idx.end()) {
            const char* expected_mod = wrole == "helper" ? "dev.mazewall.platform"
                : wrole == "enforcer" ? "dev.mazewall.enforcer" : nullptr;
            if (!expected_mod) {
                err = "module-path witness role must be helper or enforcer: " + wrole + " for " + wcls;
                return false;
            }
            if (actual_path != mp_paths[mit->second]) {
                err = "witness " + wcls + " loaded from " + actual_path + ", expected role " + wrole + " at " + mp_paths[mit->second];
                return false;
            }
            if (!verify_class_module(env, wcls, expected_mod, err)) return false;
        } else if (const auto cit = role_to_cp_idx.find(wrole); cit != role_to_cp_idx.end()) {
            if (actual_path != cp_paths[cit->second]) {
                err = "witness " + wcls + " loaded from " + actual_path + ", expected role " + wrole + " at " + cp_paths[cit->second];
                return false;
            }
            if (!verify_class_module(env, wcls, nullptr, err)) return false;
        } else {
            err = "witness role not in module-path or classpath: " + wrole + " for " + wcls;
            return false;
        }
    }

    // Build Manifest v2
    std::ostringstream out;
    out << "MAZEWALL-MANIFEST\t2\n";
    out << "PROFILE\tCLOSED_V1\n";
    out << "VARIANT\tONLY\n";
    out << "SOURCE\t" << base64url_encode(spec.source) << "\n";
    out << "RUNTIME\truntime_version\t" << base64url_encode(rt_ver) << "\n";
    out << "RUNTIME\tvm_name\t" << base64url_encode(vm_name) << "\n";
    out << "RUNTIME\tvendor\t" << base64url_encode(vendor) << "\n";
    out << "RUNTIME\tos_name\t" << base64url_encode(os_name) << "\n";
    out << "RUNTIME\tos_arch\t" << base64url_encode(os_arch) << "\n";
    for (std::size_t i = 0; i < proc_args.size(); ++i) {
        out << "PROCESSARGV\t" << i << "\t" << base64url_encode(proc_args[i]) << "\n";
    }
    for (std::size_t i = 0; i < jvm_args.size(); ++i) {
        out << "JVMARG\t" << i << "\t" << base64url_encode(jvm_args[i]) << "\n";
    }

    std::size_t art_idx = 0;
    // 0: agent
    out << "ARTIFACT\t" << art_idx++ << "\tagent\telf\t"
        << base64url_encode(spec.target_agent) << "\t" << agent_sha << "\t"
        << agent_build << "\t" << base64url_encode(spec.source) << "\n";
    // Mapped ELFs
    for (const auto& e : elfs) {
        out << "ARTIFACT\t" << art_idx++ << "\t" << e.role << "\telf\t"
            << base64url_encode(e.path) << "\t" << e.sha256 << "\t"
            << e.build_id << "\t" << base64url_encode(spec.source) << "\n";
    }
    // Non-ELF runtime files: release, modules
    for (const auto& [rname, rel] : {std::pair{"release", "/release"}, std::pair{"modules", "/lib/modules"}}) {
        char pbuf[PATH_MAX];
        if (!::realpath((java_home + rel).c_str(), pbuf)) {
            err = std::string("cannot realpath ") + rel;
            return false;
        }
        std::string fsha;
        if (!sha256_file(pbuf, fsha)) {
            err = std::string("cannot hash ") + pbuf;
            return false;
        }
        out << "ARTIFACT\t" << art_idx++ << "\t" << rname << "\tfile\t"
            << base64url_encode(pbuf) << "\t" << fsha << "\tsha256:" << fsha
            << "\t" << base64url_encode(spec.source) << "\n";
    }
    // Module-path JARs
    for (std::size_t i = 0; i < mp_paths.size(); ++i) {
        std::string fsha;
        if (!sha256_file(mp_paths[i], fsha)) {
            err = "cannot hash module-path jar: " + mp_paths[i];
            return false;
        }
        out << "ARTIFACT\t" << art_idx++ << "\t" << mp_role_names[i] << "\tfile\t"
            << base64url_encode(mp_paths[i]) << "\t" << fsha << "\tsha256:" << fsha
            << "\t" << base64url_encode(spec.source) << "\n";
    }
    // Classpath JARs
    for (std::size_t i = 0; i < cp_paths.size(); ++i) {
        std::string fsha;
        if (!sha256_file(cp_paths[i], fsha)) {
            err = "cannot hash classpath jar: " + cp_paths[i];
            return false;
        }
        out << "ARTIFACT\t" << art_idx++ << "\t" << cp_role_names[i] << "\tfile\t"
            << base64url_encode(cp_paths[i]) << "\t" << fsha << "\tsha256:" << fsha
            << "\t" << base64url_encode(spec.source) << "\n";
    }
    // Optional pinned corridor plan
    if (spec.has_corridor_plan) {
        if (!seen_paths.insert(spec.corridor_plan).second) {
            err = "corridor_plan path duplicates another manifest artifact: " + spec.corridor_plan;
            return false;
        }
        std::string plan_sha;
        if (!sha256_regular_file_nofollow(spec.corridor_plan, plan_sha, err)) {
            return false;
        }
        out << "ARTIFACT\t" << art_idx++ << "\tcorridor_plan\tfile\t"
            << base64url_encode(spec.corridor_plan) << "\t" << plan_sha << "\tsha256:" << plan_sha
            << "\t" << base64url_encode(spec.source) << "\n";
    }
    for (std::size_t i = 0; i < mp_role_names.size(); ++i) {
        out << "MODULEPATH\t" << i << "\t" << mp_role_names[i] << "\n";
    }
    for (std::size_t i = 0; i < cp_role_names.size(); ++i) {
        out << "CLASSPATH\t" << i << "\t" << cp_role_names[i] << "\n";
    }
    for (std::size_t i = 0; i < effective_witnesses.size(); ++i) {
        out << "WITNESS\t" << i << "\t" << base64url_encode(effective_witnesses[i].first)
            << "\t" << effective_witnesses[i].second << "\n";
    }
    out << "ROUTE\t0\t" << mazewall::live::kRouteX86_64Open << "\n";
    out << "ROUTE\t1\t" << mazewall::live::kRouteX86_64Openat << "\n";
    out << "BINDING\t0\t" << mazewall::live::kBindingOpen0 << "\tlibnio\t" << to_hex_lower(open0_off) << "\n";
    out << "BINDING\t1\t" << mazewall::live::kBindingOpenat0 << "\tlibnio\t" << to_hex_lower(openat0_off) << "\n";
    out << "BINDING\t2\t" << mazewall::live::kBindingFisOpen0 << "\tlibjava\t" << to_hex_lower(fis_open0_off) << "\n";
    out << "BINDING\t3\t" << mazewall::live::kBindingFosOpen0 << "\tlibjava\t" << to_hex_lower(fos_open0_off) << "\n";
    out << "BINDING\t4\t" << mazewall::live::kBindingRafOpen0 << "\tlibjava\t" << to_hex_lower(raf_open0_off) << "\n";
    out << "DISPATCH\t0\tjni\tlibjvm\t" << to_hex_lower(jni_off) << "\n";
    out << "DISPATCH\t1\tjvmti\tlibjvm\t" << to_hex_lower(jvmti_off) << "\n";
    for (std::size_t i = 0; i < deps.size(); ++i) {
        out << "DEPENDENCY\t" << i << "\t" << deps[i].owner << "\t"
            << to_hex_lower(deps[i].slot_off) << "\t" << deps[i].target << "\t"
            << to_hex_lower(deps[i].target_off) << "\n";
    }
    out << "END\n";

    const std::string manifest = out.str();
    const std::string manifest_sha = sha256_bytes(manifest);
    const std::string manifest_path = spec.live_dir + "/distribution.v1";
    const std::string binding =
        "MAZEWALL-BINDING\t1\nMANIFEST\t" + base64url_encode(manifest_path) + "\t"
        + manifest_sha + "\nEND\n";

    if (!write_file_all(spec.out_dir + "/distribution.v1", manifest)
            || !write_file_all(spec.out_dir + "/startup-binding.v1", binding)) {
        err = "cannot write manifest/binding to " + spec.out_dir;
        return false;
    }
    return true;
}

void JNICALL native_dump(JNIEnv* env, jclass) noexcept {
    try {
        std::string err;
        if (!dump_manifest(env, err)) {
            throw_runtime(env, "mazewall_manifest_probe: " + err);
        }
    } catch (...) {
        throw_runtime(env, "mazewall_manifest_probe: unexpected native exception");
    }
}

void JNICALL on_vm_init(jvmtiEnv*, JNIEnv* env, jthread) noexcept {
    try {
        Spec spec;
        std::string err;
        if (!parse_spec(g_spec_path, spec, err)) {
            const std::string msg = "mazewall_manifest_probe: failed to parse spec: " + err;
            if (env) env->FatalError(msg.c_str());
            return;
        }
        jclass cls = env->FindClass(spec.dump_class.c_str());
        if (!cls || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            const std::string msg = "mazewall_manifest_probe: dump_class not found: " + spec.dump_class;
            env->FatalError(msg.c_str());
            return;
        }
        static JNINativeMethod method = {
            const_cast<char*>("dump0"),
            const_cast<char*>("()V"),
            reinterpret_cast<void*>(&native_dump),
        };
        if (env->RegisterNatives(cls, &method, 1) != JNI_OK || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            env->DeleteLocalRef(cls);
            const std::string msg = "mazewall_manifest_probe: RegisterNatives failed for " + spec.dump_class;
            env->FatalError(msg.c_str());
            return;
        }
        env->DeleteLocalRef(cls);
    } catch (...) {
        if (env) env->FatalError("mazewall_manifest_probe: unexpected exception in VMInit");
    }
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* vm, char* options, void*) {
    try {
        if (const char* forbidden = find_forbidden_env_var()) {
            std::fprintf(stderr, "mazewall_manifest_probe: forbidden startup environment variable set: %s\n", forbidden);
            return JNI_ERR;
        }
        if (!options || options[0] == '\0') return JNI_ERR;
        g_vm = vm;
        g_spec_path = options;

        Dl_info self_info{};
        if (!::dladdr(reinterpret_cast<void*>(&Agent_OnLoad), &self_info) || !self_info.dli_fname) {
            return JNI_ERR;
        }
        char self_buf[PATH_MAX];
        if (!::realpath(self_info.dli_fname, self_buf)) return JNI_ERR;
        g_self_path = self_buf;

        if (vm->GetEnv(reinterpret_cast<void**>(&g_jvmti), JVMTI_VERSION_1_2) != JNI_OK || !g_jvmti) {
            return JNI_ERR;
        }
        jvmtiEventCallbacks cb{};
        cb.VMInit = &on_vm_init;
        if (g_jvmti->SetEventCallbacks(&cb, sizeof(cb)) != JVMTI_ERROR_NONE) return JNI_ERR;
        if (g_jvmti->SetEventNotificationMode(JVMTI_ENABLE, JVMTI_EVENT_VM_INIT, nullptr) != JVMTI_ERROR_NONE) {
            return JNI_ERR;
        }
        return JNI_OK;
    } catch (...) {
        return JNI_ERR;
    }
}
