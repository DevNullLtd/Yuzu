#pragma once

/**
 * test_getenv.hpp -- yuzu::test::get_env, the one place the unit tests read an environment variable.
 *
 * MSVC reports C4996 for every std::getenv call. The warning is suppressed once, at the one call below, so a
 * new warning in a test file is not hidden among a hundred and thirty copies of it. The result is the pointer
 * std::getenv returns: null when the variable is unset, an empty string when it is set empty.
 */

#include <cstdlib>

namespace yuzu::test {

inline const char* get_env(const char* name) noexcept {
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
    return std::getenv(name);
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
}

} // namespace yuzu::test
