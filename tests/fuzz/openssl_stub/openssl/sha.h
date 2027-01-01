#pragma once

// Stand-in for the one OpenSSL call server/core/src/outbound_url_policy.hpp makes: see evp.h here.

#include <cstddef>
#include <cstring>

#define SHA256_DIGEST_LENGTH 32

inline unsigned char* SHA256(const unsigned char*, std::size_t, unsigned char* md) {
    std::memset(md, 0, SHA256_DIGEST_LENGTH);
    return md;
}
