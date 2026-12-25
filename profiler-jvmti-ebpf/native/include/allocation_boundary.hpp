#pragma once

#include <new>

namespace mazewall::profiler {

/** Runs one allocating step. bad_alloc rolls back and returns false instead of escaping. */
template <typename Body, typename Rollback>
bool contain_allocation(Body&& body, Rollback&& rollback) noexcept {
    try {
        body();
        return true;
    } catch (const std::bad_alloc&) {
        rollback();
        return false;
    }
}

} // namespace mazewall::profiler
