#include "canonical_admission.hpp"

#include <cassert>

int main() {
    assert(mazewall::profiler::canonical_raw_stack_admissible(2, 2));
    assert(!mazewall::profiler::canonical_raw_stack_admissible(2, 1));
    assert(!mazewall::profiler::canonical_raw_stack_admissible(2, 0));
    assert(!mazewall::profiler::canonical_raw_stack_admissible(0, 0));
    return 0;
}
