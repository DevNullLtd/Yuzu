// libFuzzer harness for the whole p11-kit file read of the certificates actions (ADR-3010): parse_cert_file
// (certificates_discover.hpp) with a `.p11-kit` name, so the stanza parser of certificates_p11kit.hpp, and the decode of
// every object it hands back. Every byte is chosen by whoever planted the file.
//
// What must hold (the harness aborts otherwise): every offset is inside the input; an object is an owned copy of a
// block's decoded body, not empty, not longer than the input and inside the object bound; the count and octets stay
// inside the budget; every range a decode reports lies inside that object's own bytes; a gap is partial and carries a
// non-empty reason; a second parse under a fresh budget gives the same result; and under small limits the caps hold and
// a refusing budget is said.
//
// Links libcrypto (the decode). Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh (keep the two in
// sync); its sources are in the path filters of both cflite workflows and its row is in the targets table of
// .clusterfuzzlite/README.md.

#include "cert_parsed_checks.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace sc = yuzu::shared::cert;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    fuzz_cert::drive(
        in,
        [](std::string_view bytes, sc::Budget& budget) {
            return yuzu::certificates_discover::parse_cert_file("fuzz.p11-kit", bytes, budget);
        },
        sc::kMaxObjectBytes);
    return 0;
}
