// libFuzzer harness for the pure decoders of the certificate relatives and firmware certificates:
// revocation lists and OCSP responses (cert_revocation.hpp), certificate requests and attribute
// certificates (cert_request.hpp), card verifiable certificates (cert_cvc.hpp), the SignedData content walk
// (cert_cms.hpp), trust lists and timestamp tokens (cert_signed_relatives.hpp) and EFI signature lists
// (cert_efi_siglist.hpp). Every byte is chosen by whoever planted the file or set the firmware variable, so
// each decoder must be total (never read out of range, never throw), must not allocate from a stated count,
// and a span it hands back must stay inside its input (the harness aborts otherwise).
//
// The whole input goes to every decoder. The readers that charge a budget run a second time under small limits, which
// must hold. No libcrypto header is included, so this harness links none.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding
// sources. Both pass the sdk/include path: the decoders take their value bounds from cert_rows.hpp, which
// reaches yuzu/string_utils.hpp through row_field.hpp. A source outside the globs the two cflite workflows
// (cflite-pr.yml, cflite-batch.yml) list also needs their path filter; the .clusterfuzzlite/README.md targets
// table carries this target's row.

#include "../../agents/shared/cert_cms.hpp"
#include "../../agents/shared/cert_cvc.hpp"
#include "../../agents/shared/cert_efi_siglist.hpp"
#include "../../agents/shared/cert_request.hpp"
#include "../../agents/shared/cert_revocation.hpp"
#include "../../agents/shared/cert_signed_relatives.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <optional>
#include <span>

namespace cert = yuzu::shared::cert;

namespace {

constexpr cert::BudgetLimits kSmall{.steps = 8, .objects = 2, .bytes = 1024};

void require(bool ok) {
    if (!ok)
        std::abort();
}

// A span a reader hands back lies inside the input it was given.
void inside(std::span<const unsigned char> part, std::span<const unsigned char> whole) {
    if (part.empty())
        return;
    const std::less_equal<const unsigned char*> le{};
    require(le(whole.data(), part.data()) && le(part.data() + part.size(), whole.data() + whole.size()));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const unsigned char> in(data, size);
    (void)cert::decode_crl(in);
    (void)cert::decode_ocsp_response(in);
    (void)cert::decode_csr(in);
    (void)cert::decode_attr_cert(in);
    (void)cert::decode_cvc(in);
    auto budget = cert::production_budget({});
    (void)cert::decode_ctl(in, budget);
    (void)cert::decode_timestamp_token(in, budget);
    if (const auto signed_data = cert::cms::read_signed_data(in, budget))
        inside(signed_data->econtent, in);
    const auto lists = cert::efi::parse_signature_lists(in, budget);
    for (const auto& entry : lists.x509)
        inside(entry.der, in);

    cert::Budget small(kSmall, {}, std::nullopt, {});
    (void)cert::decode_ctl(in, small);
    (void)cert::decode_timestamp_token(in, small);
    (void)cert::cms::read_signed_data(in, small);
    require(cert::efi::parse_signature_lists(in, small).x509.size() <= kSmall.objects);
    require(small.steps() <= kSmall.steps && small.objects() <= kSmall.objects && small.bytes() <= kSmall.bytes);
    return 0;
}
