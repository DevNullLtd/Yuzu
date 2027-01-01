// libFuzzer harness for the whole SSH public key read of the certificates actions (ADR-3010): parse_key_file with
// KeyFormat::ssh (certificates_ssh_openpgp.hpp over cert_ssh.hpp: the three line grammars) and decode_ssh of every
// blob it hands back. Every byte is chosen by whoever planted the file.
//
// The first input byte modulo 3 picks the file name, and so the grammar (0 authorized_keys, 1 known_hosts, 2 a bare
// public key file); the rest is the file.
//
// What must hold (the harness aborts otherwise): every line offset is inside the input; an object is the base64-decoded
// blob (an owned copy), not empty and inside the line bound; the count and octets stay inside the budget; every range a
// decode reports lies inside that blob; a gap is partial and carries a non-empty reason; a second parse under a fresh
// budget gives the same result; and under small limits the caps hold and a refusing budget is said.
//
// Links libcrypto through the decode seam. Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh (keep the
// two in sync); its sources are in the path filters of both cflite workflows and its row is in the targets table of
// .clusterfuzzlite/README.md.

#include "cert_parsed_checks.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace so = yuzu::certificates_ssh_openpgp;
namespace sc = yuzu::shared::cert;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0)
        return 0;
    constexpr const char* kNames[] = {"authorized_keys", "known_hosts", "fuzz.pub"};
    const char* const name = kNames[data[0] % 3];
    const std::string_view in(reinterpret_cast<const char*>(data + 1), size - 1);
    fuzz_cert::drive(
        in,
        [name](std::string_view bytes, sc::Budget& budget) {
            return so::parse_key_file(name, bytes, so::KeyFormat::ssh, true, budget);
        },
        yuzu::shared::ssh_blob::kMaxKeyLine);
    return 0;
}
