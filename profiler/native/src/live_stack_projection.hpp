#pragma once
#include <string>
#include <vector>

enum class ProjectionVersion { T4V3 };
enum class ProjectionProfile { Closed, Retransform };
enum class ProjectionBranch { Absent, Present };
struct ConditionalImageCheck {
    std::string soname;
    bool present = false;
};
struct ParsedProjection {
    ProjectionVersion version = ProjectionVersion::T4V3;
    ProjectionProfile profile = ProjectionProfile::Closed;
    ProjectionBranch zip = ProjectionBranch::Absent;
    ProjectionBranch simd = ProjectionBranch::Absent;
    std::vector<std::string> roles;
    std::vector<std::string> paths;
    std::vector<std::string> builds;
    std::vector<ConditionalImageCheck> conditionals;
    int mask = 0;
};
inline bool projection_path(const std::string& value) {
    if (value.empty() || value.size() > 4096 || value.front() != '/' || value.back() == '/' || (value.find('\0') != std::string::npos || value.find("\xc0\x80") != std::string::npos) || value.find("//") != std::string::npos) return false;
    size_t start = 1;
    while (start < value.size()) {
        const auto end = value.find('/', start);
        const auto part = value.substr(start, end == std::string::npos ? end : end - start);
        if (part == "." || part == "..") return false;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}
inline bool projection_build(const std::string& value) {
    if (value.size() < 2 || value.size() > 128 || value.size() % 2 != 0) return false;
    for (char c : value) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}
