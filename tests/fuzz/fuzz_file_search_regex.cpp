// libFuzzer harness for agents/shared/file_search_regex.hpp - the bounded name regex of the file
// search. Pattern and name are both attacker-influenced (the pattern from the request, the name from
// any file on disk), so compile and evaluate must be total and the step bound must hold.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when
// adding sources.

#include "../../agents/shared/file_search_regex.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    namespace fs = yuzu::shared::file_search;
    if (size == 0)
        return 0;
    // First byte splits the rest into pattern and name.
    const std::size_t rest = size - 1;
    const std::size_t split = data[0] % (rest + 1);
    const std::string_view pattern(reinterpret_cast<const char*>(data + 1), split);
    const std::string_view name(reinterpret_cast<const char*>(data + 1) + split, rest - split);
    for (const auto& sem : {fs::byte_exact(), fs::ascii_case_fold()}) {
        if (const auto r = fs::Regex::compile(pattern, sem)) {
            std::size_t steps = 0;
            (void)r->evaluate_counted(name, steps);
            if (r->program_size() > fs::kMaxRegexProgram ||
                steps > r->program_size() * (fs::kMaxCanonicalNameBytes + 1))
                std::abort();
        }
    }
    return 0;
}
