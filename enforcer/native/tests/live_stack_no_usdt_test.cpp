#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string_view>
#include <vector>

namespace {

std::uint32_t u32(const std::vector<char>& image, std::size_t offset) {
    if (offset + sizeof(std::uint32_t) > image.size()) std::exit(EXIT_FAILURE);
    std::uint32_t value{};
    std::memcpy(&value, image.data() + offset, sizeof(value));
    return value;
}

bool has_stapsdt_note(const std::vector<char>& image) {
    for (std::size_t name_offset = 12; name_offset + 8 <= image.size(); ++name_offset) {
        if (std::string_view(image.data() + name_offset, 8) == std::string_view("stapsdt\0", 8) &&
            u32(image, name_offset - 12) == 8 && u32(image, name_offset - 4) == 3) {
            return true;
        }
    }
    return false;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return EXIT_FAILURE;
    std::ifstream input(argv[1], std::ios::binary);
    const std::vector<char> image((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (input.bad()) return EXIT_FAILURE;
    return has_stapsdt_note(image) ? EXIT_FAILURE : EXIT_SUCCESS;
}
