// libFuzzer harness for the whole GnuPG keybox read of the certificates actions (ADR-3010): parse_key_file with
// KeyFormat::keybox (certificates_ssh_openpgp.hpp over cert_keybox.hpp: the blob framing, the secret check, the split of
// each keyblock) and the decode of every object it hands back. Every byte is chosen by whoever planted the file.
//
// What must hold (the harness aborts otherwise): every offset is inside the input; an object is an owned copy, not
// empty, not longer than the input and inside the blob bound; the count and octets stay inside the budget; every range a
// decode reports lies inside that object's own bytes; a gap is partial and carries a non-empty reason; a second parse
// under a fresh budget gives the same result; and under small limits the caps hold and a refusing budget is said.
//
// Links libcrypto (the SHA-1 of a fingerprint). Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh
// (keep the two in sync); its sources are in the path filters of both cflite workflows and its row is in the targets
// table of .clusterfuzzlite/README.md.

#include "cert_parsed_checks.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace so = yuzu::certificates_ssh_openpgp;
namespace sc = yuzu::shared::cert;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    fuzz_cert::drive(
        in,
        [](std::string_view bytes, sc::Budget& budget) {
            return so::parse_key_file("fuzz.kbx", bytes, so::KeyFormat::keybox, true, budget);
        },
        sc::kMaxKeyboxBlob, "format_unsupported");
    return 0;
}
