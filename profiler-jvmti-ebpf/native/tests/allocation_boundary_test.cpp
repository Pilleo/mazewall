#include "allocation_boundary.hpp"

#include <cassert>
#include <new>

int main() {
    bool rolled_back = false;
    const auto failed = mazewall::profiler::contain_allocation(
        [] { throw std::bad_alloc(); },
        [&] { rolled_back = true; });
    assert(!failed);
    assert(rolled_back);

    int ran = 0;
    const auto admitted = mazewall::profiler::contain_allocation([&] { ++ran; }, [] { assert(false); });
    assert(admitted);
    assert(ran == 1);
    return 0;
}
