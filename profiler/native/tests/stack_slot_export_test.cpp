#include <cstdint>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fstream>
#include <set>
#include <string>
#include <vector>

namespace {

constexpr unsigned char kStbGnuUnique = 10u;

bool read_file(const char* path, std::vector<uint8_t>& out) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        return false;
    }
    const auto end = ifs.tellg();
    if (end <= 0) {
        return false;
    }
    out.resize(static_cast<std::size_t>(end));
    ifs.seekg(0, std::ios::beg);
    return static_cast<bool>(ifs.read(reinterpret_cast<char*>(out.data()), end));
}

bool range_ok(std::size_t total, std::size_t offset, std::size_t size) {
    return offset <= total && size <= (total - offset);
}

bool is_forbidden_undef_symbol(const std::string& name) {
    // Forbid exec*/posix_spawn*/fork/vfork/system/popen (strip version suffix if any).
    const std::size_t at = name.find('@');
    const std::string base = (at == std::string::npos) ? name : name.substr(0, at);
    if (base.rfind("exec", 0) == 0 ||
        base == "fexecve" ||
        base.rfind("posix_spawn", 0) == 0 ||
        base == "fork" ||
        base == "vfork" ||
        base == "system" ||
        base == "popen") {
        return true;
    }
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s <libmazewall_stack_slot.so>\n", argv[0]);
        return 1;
    }

    std::vector<uint8_t> bytes;
    if (!read_file(argv[1], bytes)) {
        std::fprintf(stderr, "stack_slot_export_test: failed to read %s\n", argv[1]);
        return 2;
    }

    if (bytes.size() < sizeof(Elf64_Ehdr)) {
        std::fprintf(stderr, "stack_slot_export_test: file too small for ELF64 header\n");
        return 3;
    }

    Elf64_Ehdr ehdr{};
    std::memcpy(&ehdr, bytes.data(), sizeof(ehdr));
    if (std::memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        std::fprintf(stderr, "stack_slot_export_test: not an ELF64 binary\n");
        return 4;
    }

    if (ehdr.e_shentsize != sizeof(Elf64_Shdr) ||
        !range_ok(bytes.size(), ehdr.e_shoff, static_cast<std::size_t>(ehdr.e_shnum) * sizeof(Elf64_Shdr))) {
        std::fprintf(stderr, "stack_slot_export_test: invalid ELF64 section header table\n");
        return 5;
    }

    std::vector<Elf64_Shdr> shdrs(ehdr.e_shnum);
    std::memcpy(shdrs.data(), bytes.data() + ehdr.e_shoff, static_cast<std::size_t>(ehdr.e_shnum) * sizeof(Elf64_Shdr));

    const Elf64_Shdr* dynsym_shdr = nullptr;
    for (const auto& sh : shdrs) {
        if (sh.sh_type == SHT_DYNSYM) {
            dynsym_shdr = &sh;
            break;
        }
    }
    if (dynsym_shdr == nullptr) {
        std::fprintf(stderr, "stack_slot_export_test: missing SHT_DYNSYM section\n");
        return 6;
    }
    if (dynsym_shdr->sh_link >= shdrs.size() || dynsym_shdr->sh_entsize != sizeof(Elf64_Sym)) {
        std::fprintf(stderr, "stack_slot_export_test: invalid .dynsym metadata\n");
        return 7;
    }

    const Elf64_Shdr& dynstr_shdr = shdrs[dynsym_shdr->sh_link];
    if (!range_ok(bytes.size(), dynsym_shdr->sh_offset, dynsym_shdr->sh_size) ||
        !range_ok(bytes.size(), dynstr_shdr.sh_offset, dynstr_shdr.sh_size)) {
        std::fprintf(stderr, "stack_slot_export_test: .dynsym/.dynstr out of bounds\n");
        return 8;
    }

    const std::size_t sym_count = static_cast<std::size_t>(dynsym_shdr->sh_size / sizeof(Elf64_Sym));
    const char* strtab = reinterpret_cast<const char*>(bytes.data() + dynstr_shdr.sh_offset);
    const std::size_t strtab_size = static_cast<std::size_t>(dynstr_shdr.sh_size);

    std::set<std::string> exported_defined;
    std::set<std::string> forbidden_undefs;

    for (std::size_t i = 0; i < sym_count; ++i) {
        Elf64_Sym sym{};
        std::memcpy(
            &sym,
            bytes.data() + dynsym_shdr->sh_offset + i * sizeof(Elf64_Sym),
            sizeof(Elf64_Sym));

        if (sym.st_name >= strtab_size) {
            std::fprintf(stderr, "stack_slot_export_test: symbol name offset out of range\n");
            return 9;
        }
        const char* name_ptr = strtab + sym.st_name;
        const std::size_t max_len = strtab_size - sym.st_name;
        const std::size_t name_len = ::strnlen(name_ptr, max_len);
        if (name_len == max_len) {
            std::fprintf(stderr, "stack_slot_export_test: unterminated symbol name in .dynstr\n");
            return 10;
        }
        const std::string name(name_ptr, name_len);
        if (name.empty()) {
            continue;
        }

        const unsigned char bind = ELF64_ST_BIND(sym.st_info);
        if (sym.st_shndx == SHN_UNDEF) {
            if (is_forbidden_undef_symbol(name)) {
                forbidden_undefs.insert(name);
            }
            continue;
        }

        if (bind == STB_GLOBAL || bind == STB_WEAK || bind == kStbGnuUnique) {
            exported_defined.insert(name);
        }
    }

    if (!forbidden_undefs.empty()) {
        std::fprintf(stderr, "stack_slot_export_test: forbidden undefined symbols (%zu):\n", forbidden_undefs.size());
        for (const auto& s : forbidden_undefs) {
            std::fprintf(stderr, "  - %s\n", s.c_str());
        }
        return 11;
    }

    const std::set<std::string> expected_exports = {"Agent_OnLoad", "Agent_OnUnload"};
    if (exported_defined != expected_exports) {
        std::fprintf(stderr, "stack_slot_export_test: unexpected exported symbols (%zu):\n", exported_defined.size());
        for (const auto& s : exported_defined) {
            std::fprintf(stderr, "  - %s\n", s.c_str());
        }
        return 12;
    }

    std::puts("stack_slot_export_test: PASS");
    return 0;
}
