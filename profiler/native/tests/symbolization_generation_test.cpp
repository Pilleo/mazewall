#include "symbolization_generation.hpp"

#include <atomic>
#include <cassert>
#include <thread>

int main() {
    mazewall::profiler::SymbolizationGeneration generation;

    const auto first = generation.begin_capture();
    assert(first.valid());
    assert(generation.validate(first));

    assert(generation.begin_replacement(false));
    assert(!generation.begin_capture().valid());
    assert(!generation.validate(first));
    assert(!generation.begin_replacement(false));
    assert(generation.complete_replacement());

    const auto second = generation.begin_capture();
    assert(second.valid());
    assert(second.value != first.value);
    assert(generation.validate(second));

    assert(generation.begin_replacement(true));
    assert(!generation.begin_capture().valid());
    generation.resynchronize();
    const auto third = generation.begin_capture();
    assert(third.valid());
    assert(third.value != second.value);

    mazewall::profiler::SymbolizationGeneration overlap;
    assert(overlap.begin_cooperative_replacement());
    assert(!overlap.begin_replacement(true));
    assert(overlap.state() == mazewall::profiler::SymbolizationGeneration::State::external_replacement_unproven);
    assert(!overlap.complete_replacement());
    assert(!overlap.begin_capture().valid());
    overlap.resynchronize();
    assert(overlap.begin_capture().valid());

    mazewall::profiler::SymbolizationGeneration exclusive;
    std::atomic<int> acquired{0};
    auto attempt = [&] {
        if (exclusive.begin_cooperative_replacement()) acquired.fetch_add(1);
    };
    std::thread left(attempt);
    std::thread right(attempt);
    left.join();
    right.join();
    assert(acquired.load() == 1);
    assert(!exclusive.begin_capture().valid());
    assert(exclusive.end_cooperative_replacement());
    assert(exclusive.begin_capture().valid());
    return 0;
}
