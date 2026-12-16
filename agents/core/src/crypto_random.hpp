#pragma once

/// @file crypto_random.hpp
/// The agent's one operating-system CSPRNG call: BCryptGenRandom on Windows, RAND_bytes elsewhere.
/// Fills `n` bytes at `buf`; throws std::runtime_error when the generator fails, so a caller never
/// proceeds with a short or zeroed draw.

#ifdef _WIN32
// clang-format off
#include <windows.h>  // must precede bcrypt.h (defines NTSTATUS)
// clang-format on
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#else
#include <openssl/rand.h>
#endif

#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace yuzu::agent {

inline void crypto_random_bytes(uint8_t* buf, size_t n) {
#ifdef _WIN32
    auto status =
        BCryptGenRandom(nullptr, buf, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!BCRYPT_SUCCESS(status)) {
        throw std::runtime_error("BCryptGenRandom failed");
    }
#else
    if (RAND_bytes(buf, static_cast<int>(n)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
#endif
}

} // namespace yuzu::agent
