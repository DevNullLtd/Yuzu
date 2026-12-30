#pragma once

// Stand-in for the one OpenSSL digest call server/core/src/outbound_sha256.hpp makes, for the fuzz
// build only: the ClusterFuzzLite container has no OpenSSL. It gives a digest of zeros. No parser
// or evaluator under fuzz reads the digest. Never on the include path of any other target.

#include <cstddef>
#include <cstring>

struct EVP_MD;
struct ENGINE;

inline const EVP_MD* EVP_sha256() {
    return nullptr;
}

inline int EVP_Digest(const void*, std::size_t, unsigned char* md, unsigned int* size,
                      const EVP_MD*, ENGINE*) {
    std::memset(md, 0, 32);
    *size = 32;
    return 1;
}
