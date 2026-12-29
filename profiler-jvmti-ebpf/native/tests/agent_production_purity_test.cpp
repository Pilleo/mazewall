#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {

bool read_file(const char* path, std::vector<std::uint8_t>& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{});
    return !out.empty();
}

bool contains_bytes(const std::vector<std::uint8_t>& haystack, std::string_view needle) {
    if (needle.empty() || haystack.size() < needle.size()) return false;
    const auto* begin = haystack.data();
    const auto* end = haystack.data() + haystack.size();
    const auto* found = std::search(
        begin, end,
        reinterpret_cast<const std::uint8_t*>(needle.data()),
        reinterpret_cast<const std::uint8_t*>(needle.data() + needle.size()));
    return found != end;
}

bool is_forbidden_undefined_symbol(std::string_view name) {
    constexpr std::array<std::string_view, 13> kForbiddenExact = {
        "execl",
        "execlp",
        "execle",
        "execv",
        "execvp",
        "execve",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
        "fork",
        "vfork",
        "system",
        "popen",
    };
    for (const auto forbidden : kForbiddenExact) {
        if (name == forbidden) return true;
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <path-to-libmazewall_jvmti_ebpf_profiler.so>\n", argv[0]);
        return 2;
    }

    std::vector<std::uint8_t> bytes;
    if (!read_file(argv[1], bytes)) {
        std::fprintf(stderr, "failed to read ELF binary: %s\n", argv[1]);
        return 1;
    }

    if (bytes.size() < sizeof(Elf64_Ehdr)) {
        std::fprintf(stderr, "file too small for ELF64 header: %s\n", argv[1]);
        return 1;
    }

    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, bytes.data(), sizeof(ehdr));
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        std::fprintf(stderr, "not an ELF64 binary: %s\n", argv[1]);
        return 1;
    }

    if (ehdr.e_shoff == 0 || ehdr.e_shentsize != sizeof(Elf64_Shdr) ||
        ehdr.e_shoff > bytes.size() ||
        static_cast<std::size_t>(ehdr.e_shnum) > (bytes.size() - ehdr.e_shoff) / sizeof(Elf64_Shdr)) {
        std::fprintf(stderr, "invalid ELF64 section header table\n");
        return 1;
    }

    const std::set<std::string> kExpectedExports = {
        "Agent_OnLoad",
        "Agent_OnUnload",
        "mazewall_stack_marker",
        "mazewall_stack_marker_v2",
        "mazewall_symbolization_replacement_begin",
        "mazewall_symbolization_replacement_end",
    };

    bool found_dynsym = false;
    bool failed = false;
    std::set<std::string> actual_exports;

    for (std::uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        Elf64_Shdr shdr{};
        std::memcpy(&shdr, bytes.data() + ehdr.e_shoff + static_cast<std::size_t>(i) * sizeof(Elf64_Shdr), sizeof(shdr));
        if (shdr.sh_type != SHT_DYNSYM) continue;
        found_dynsym = true;

        if (shdr.sh_link >= ehdr.e_shnum) {
            std::fprintf(stderr, "invalid .dynsym sh_link\n");
            return 1;
        }

        Elf64_Shdr strtab{};
        std::memcpy(&strtab, bytes.data() + ehdr.e_shoff + static_cast<std::size_t>(shdr.sh_link) * sizeof(Elf64_Shdr), sizeof(strtab));

        if (shdr.sh_offset > bytes.size() || shdr.sh_size > bytes.size() - shdr.sh_offset ||
            shdr.sh_entsize != sizeof(Elf64_Sym) ||
            strtab.sh_offset > bytes.size() || strtab.sh_size > bytes.size() - strtab.sh_offset) {
            std::fprintf(stderr, "invalid .dynsym/.dynstr bounds\n");
            return 1;
        }

        const auto sym_count = shdr.sh_size / sizeof(Elf64_Sym);
        const char* str_base = reinterpret_cast<const char*>(bytes.data() + strtab.sh_offset);
        for (std::size_t s = 0; s < sym_count; ++s) {
            Elf64_Sym sym{};
            std::memcpy(&sym, bytes.data() + shdr.sh_offset + s * sizeof(Elf64_Sym), sizeof(sym));
            if (sym.st_name >= strtab.sh_size) {
                std::fprintf(stderr, "invalid symbol name offset in .dynsym\n");
                return 1;
            }
            const auto max_len = strtab.sh_size - sym.st_name;
            const char* name_ptr = str_base + sym.st_name;
            const auto* nul = static_cast<const char*>(std::memchr(name_ptr, '\0', max_len));
            if (nul == nullptr) {
                std::fprintf(stderr, "unterminated string in .dynstr\n");
                return 1;
            }
            const std::string_view name(name_ptr, static_cast<std::size_t>(nul - name_ptr));
            if (name.empty()) continue;

            if (sym.st_shndx == SHN_UNDEF) {
                if (is_forbidden_undefined_symbol(name)) {
                    std::fprintf(stderr, "FORBIDDEN undefined .dynsym symbol found: %.*s\n",
                                 static_cast<int>(name.size()), name.data());
                    failed = true;
                }
            } else {
                const auto bind = ELF64_ST_BIND(sym.st_info);
                // Check all non-local defined symbols, including STB_GNU_UNIQUE (10).
                if (bind != STB_LOCAL) {
                    actual_exports.emplace(name);
                }
            }
        }
    }

    if (!found_dynsym) {
        std::fprintf(stderr, "no SHT_DYNSYM section found in %s\n", argv[1]);
        return 1;
    }

    if (actual_exports != kExpectedExports) {
        std::fprintf(stderr, "EXPORT SET MISMATCH in %s:\n", argv[1]);
        for (const auto& exp : actual_exports) {
            if (!kExpectedExports.contains(exp)) {
                std::fprintf(stderr, "  unexpected export: %s\n", exp.c_str());
            }
        }
        for (const auto& exp : kExpectedExports) {
            if (!actual_exports.contains(exp)) {
                std::fprintf(stderr, "  missing export: %s\n", exp.c_str());
            }
        }
        failed = true;
    }

    constexpr std::array<std::string_view, 11> kForbiddenStrings = {
        "force-exec-once",
        "fail-alloc=",
        "fail-alloc=contained",
        "force-capture-failure-once",
        "capture-failure-gate=",
        "callback-suppression-probe",
        "callback-suppression-gate=",
        "callbackSuppressionProbe",
        "lifecycle-barrier=",
        "lifecycle-gate=",
        "TierESharedOpenatOracleWorkload",
    };

    for (const auto needle : kForbiddenStrings) {
        if (contains_bytes(bytes, needle)) {
            std::fprintf(stderr, "FORBIDDEN string found in production binary: %.*s\n",
                         static_cast<int>(needle.size()), needle.data());
            failed = true;
        }
    }

    if (failed) return 1;
    std::fprintf(stdout, "agent_production_purity_test: PASS (%s)\n", argv[1]);
    return 0;
}
