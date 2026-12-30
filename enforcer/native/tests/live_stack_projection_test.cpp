#include "../src/live_stack_projection.hpp"
#include "../src/live_stack_checked_projection.hpp"
#include <cassert>
#include <string>
#include <vector>

int main() {
    // T4V3 is strictly native-constructed from verified Manifest v2 snapshots.
    ParsedProjection v3;
    v3.version = ProjectionVersion::T4V3;
    v3.profile = ProjectionProfile::Closed;
    v3.mask = 3;
    v3.roles = {"agent", "java", "libjvm", "libjava", "libnio", "libc", "loader", "libzip"};
    for (const auto& role : v3.roles) {
        v3.paths.push_back("/native/" + role);
        v3.builds.emplace_back("abcd");
    }
    assert(t4_checked_shape(v3));
    // Arbitrary role order still resolves legacy ELF slots.
    std::swap(v3.roles[0], v3.roles[7]);
    std::swap(v3.paths[0], v3.paths[7]);
    std::swap(v3.builds[0], v3.builds[7]);
    assert(t4_checked_shape(v3));
    size_t agent_idx = 0;
    assert(t4_legacy_image_index(v3, 0, agent_idx) && agent_idx == 7);
    for (size_t slot : {1u, 3u, 4u, 10u}) {
        size_t index = 0;
        assert(!t4_legacy_image_index(v3, slot, index));
    }
    // Missing mandatory core ELF role rejected.
    auto missing = v3;
    missing.roles.erase(missing.roles.begin() + 7);
    missing.paths.erase(missing.paths.begin() + 7);
    missing.builds.erase(missing.builds.begin() + 7);
    assert(!t4_checked_shape(missing));
    // Duplicate role rejected.
    auto dup_role = v3;
    dup_role.roles[0] = "libnio";
    assert(!t4_checked_shape(dup_role));
    // Duplicate path rejected.
    auto dup_path = v3;
    dup_path.paths[0] = dup_path.paths[1];
    assert(!t4_checked_shape(dup_path));
    // Non-closed profile rejected.
    auto non_closed = v3;
    non_closed.profile = ProjectionProfile::Retransform;
    assert(!t4_checked_shape(non_closed));
    // Invalid mask rejected (valid range is 1..31).
    auto valid_mask = v3;
    valid_mask.mask = 31;
    assert(t4_checked_shape(valid_mask));
    auto bad_mask = v3;
    bad_mask.mask = 0;
    assert(!t4_checked_shape(bad_mask));
    bad_mask.mask = 32;
    assert(!t4_checked_shape(bad_mask));
}
