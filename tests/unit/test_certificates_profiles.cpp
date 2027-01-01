/**
 * test_certificates_profiles.cpp -- the certificate payload reader of configuration and provisioning profiles
 * (certificates_profiles.hpp): only certificate payloads leave it, and every bound ends the read not-ok.
 * Every fixture is invented: names, identifiers and passwords are sentinels, never a real device or account.
 */

#include <catch2/catch_test_macros.hpp>

#include "certificates_profiles.hpp"
#include "cert_budget_shims.hpp"
#include "secret_wipe_probe.hpp"

#include <libxml/parser.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::certificates_profiles;
namespace fs = std::filesystem;

namespace {

const std::string kHead =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n<dict>\n";
const std::string kTail = "</dict>\n</plist>\n";

constexpr std::string_view kPasswordSentinel = "SENTINEL-PASSWORD-7731";
constexpr std::string_view kOrgSentinel = "SENTINEL-ORG-4410";
constexpr std::string_view kIdSentinel = "SENTINEL-IDENT-9082";
constexpr std::string_view kNameSentinel = "SENTINEL-DISPLAY-5526";
constexpr std::string_view kTeamSentinel = "SENTINEL-TEAM-3319";
constexpr std::string_view kDeviceSentinel = "SENTINEL-DEVICE-6604";
constexpr std::string_view kWifiSentinel = "SENTINEL-WIFI-1187";

std::string data_el(std::string_view bytes) {
    return "<data>\n\t" + yuzu::shared::base64_encode(bytes) + "\n</data>\n";
}

std::string str_key(std::string_view key, std::string_view value) {
    return "<key>" + std::string(key) + "</key><string>" + std::string(value) + "</string>\n";
}

/// One payload dictionary: PayloadContent first, then the identifying fields, so key order is not relied on.
std::string payload(std::string_view type, std::string_view content_xml, std::string_view extra = {}) {
    return "<dict>\n<key>PayloadContent</key>" + std::string(content_xml) + str_key("PayloadType", type) +
           str_key("PayloadIdentifier", kIdSentinel) + str_key("PayloadDisplayName", kNameSentinel) +
           str_key("PayloadOrganization", kOrgSentinel) + std::string(extra) + "</dict>\n";
}

std::string configuration(std::string_view payloads) {
    return kHead + "<key>PayloadContent</key><array>\n" + std::string(payloads) + "</array>\n" +
           str_key("PayloadOrganization", kOrgSentinel) + str_key("PayloadDisplayName", kNameSentinel) + kTail;
}

std::string wrapper(std::string_view inner) {
    return payload("com.apple.example.wrapper", "<array>\n" + std::string(inner) + "</array>\n");
}

std::string mixed_configuration() {
    std::string p;
    p += payload("com.apple.security.root", data_el("ROOT-BYTES"));
    p += payload("com.apple.security.pkcs1", data_el("PKCS1-BYTES"));
    p += payload("com.apple.security.pem", data_el("PEM-BYTES"));
    p += payload("com.apple.security.pkcs12", data_el("PKCS12-BYTES"),
                 str_key("Password", kPasswordSentinel));
    p += "<dict>\n" + str_key("PayloadType", "com.apple.wifi.managed") + str_key("SSID_STR", "invented-net") +
         str_key("Password", kWifiSentinel) + "<key>PayloadContent</key>" + data_el("WIFI-NOT-A-CERT") + "</dict>\n";
    p += "<dict>\n" + str_key("PayloadType", "com.apple.mail.managed") +
         str_key("EmailAddress", "user@example.invalid") + "</dict>\n";
    p += "<dict>\n" + str_key("PayloadType", "com.apple.mobiledevice.passwordpolicy") +
         "<key>minLength</key><integer>8</integer>\n</dict>\n";
    return configuration(p);
}

std::string provisioning() {
    return kHead + "<key>DeveloperCertificates</key><array>\n" + data_el("DEV-CERT-ONE") + data_el("DEV-CERT-TWO") +
           "</array>\n" + str_key("TeamIdentifier", kTeamSentinel) + str_key("Name", kNameSentinel) +
           "<key>ProvisionedDevices</key><array><string>" + std::string(kDeviceSentinel) + "</string></array>\n" + kTail;
}

std::string raw_data(std::string_view base64_text) {
    return "<data>" + std::string(base64_text) + "</data>\n";
}

// A decoder that counts what it is handed, so the tests can see what the reader admits to it.
std::size_t g_decode_calls = 0;
std::size_t g_decode_max_chars = 0;

std::optional<yuzu::shared::SecretBytes> counting_decode(std::string_view in) {
    ++g_decode_calls;
    g_decode_max_chars = std::max(g_decode_max_chars, in.size());
    return yuzu::shared::base64_decode<yuzu::shared::SecretBytes>(in);
}

// An external-entity loader that records every request and loads nothing. libxml2 consults it only when a
// document makes it fetch a DTD or an external entity, so an empty record means no resource was requested.
std::vector<std::string> g_loads;

xmlParserInput* recording_loader(const char* url, const char*, xmlParserCtxt*) {
    g_loads.emplace_back(url != nullptr ? url : "");
    return nullptr;
}

struct LoaderHook {
    xmlExternalEntityLoader previous = xmlGetExternalEntityLoader();
    LoaderHook() {
        g_loads.clear();
        xmlSetExternalEntityLoader(&recording_loader);
    }
    ~LoaderHook() { xmlSetExternalEntityLoader(previous); }
    LoaderHook(const LoaderHook&) = delete;
    LoaderHook& operator=(const LoaderHook&) = delete;
};

// The same read parse_profile makes, with extra libxml2 options: the control that shows the hook does see a
// resource request when the options allow one.
void parse_with_options(const std::string& doc, int extra_options) {
    const yuzu::certificates_protocols::detail::XmlDocGuard g{xmlReadMemory(
        doc.data(), static_cast<int>(doc.size()), "profile.plist", nullptr,
        XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING | extra_options)};
}

/// The header's code with every `//` comment removed: the text the lexical checks read. The header holds no
/// string literal containing two slashes.
std::string header_code() {
    const fs::path p = fs::path(YUZU_PLUGIN_SRC_DIR) / "certificates" / "src" / "certificates_profiles.hpp";
    REQUIRE(fs::exists(p));
    std::ifstream in(p);
    std::string line;
    std::string code;
    while (std::getline(in, line)) {
        line.erase(std::min(line.find("//"), line.size()));
        code += line + "\n";
    }
    return code;
}

std::string trimmed(const std::string& s) {
    const auto b = s.find_first_not_of(" \t");
    return b == std::string::npos ? std::string{} : s.substr(b, s.find_last_not_of(" \t") + 1 - b);
}

/// Every `data` element of `doc`, in document order, taken as a root payload by the reader's own take_data. libxml2 builds
/// the document here, because parse_with refuses a document over kMaxProfileBytes, which is below both element bounds.
detail::Walk take_every_data_element(const std::string& doc, Profile& out, detail::Decode decode, yuzu::shared::cert::Budget& budget) {
    detail::Walk w{out, decode, budget};
    const yuzu::certificates_protocols::detail::XmlDocGuard g{xmlReadMemory(
        doc.data(), static_cast<int>(doc.size()), "profile.plist", nullptr,
        XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING)};
    REQUIRE(g.d != nullptr);
    const auto visit = [&](auto&& self, xmlNodePtr node) -> void {
        for (auto* n = xmlFirstElementChild(node); n != nullptr; n = xmlNextElementSibling(n)) {
            if (detail::name_is(n, "data"))
                detail::take_data(n, Payload::root, w);
            else
                self(self, n);
        }
    };
    visit(visit, xmlDocGetRootElement(g.d));
    return w;
}

bool mentions(const Profile& p, std::string_view needle) {
    if (p.kind.find(needle) != std::string::npos)
        return true;
    for (const auto& c : p.certs)
        if (c.bytes.view().find(needle) != std::string_view::npos)
            return true;
    return false;
}

} // namespace

TEST_CASE("profiles: a configuration profile yields exactly its four certificate payloads", "[certificates][profiles]") {
    const auto p = parse_profile(mixed_configuration());
    REQUIRE(p.ok);
    CHECK(p.kind == "configuration");
    REQUIRE(p.certs.size() == 4);
    CHECK(p.certs[0].payload == Payload::root);
    CHECK(p.certs[0].bytes == "ROOT-BYTES");
    CHECK(p.certs[1].payload == Payload::pkcs1);
    CHECK(p.certs[1].bytes == "PKCS1-BYTES");
    CHECK(p.certs[2].payload == Payload::pem);
    CHECK(p.certs[2].bytes == "PEM-BYTES");
    CHECK(p.certs[3].payload == Payload::pkcs12);
    CHECK(p.certs[3].bytes == "PKCS12-BYTES");
}

TEST_CASE("profiles: profile password sentinel is in no output", "[certificates][profiles]") {
    for (const auto& doc : {mixed_configuration(), provisioning()}) {
        const auto p = parse_profile(doc);
        REQUIRE(p.ok);
        for (const auto s : {kPasswordSentinel, kOrgSentinel, kIdSentinel, kNameSentinel, kTeamSentinel,
                             kDeviceSentinel, kWifiSentinel})
            CHECK_FALSE(mentions(p, s));
    }
}

TEST_CASE("profiles: the PayloadType allow-list gates a payload", "[certificates][profiles]") {
    std::string p = payload("com.apple.security.pkcs12.extra", data_el("NOT-ALLOWED-ONE"));
    p += payload("com.apple.security.rootx", data_el("NOT-ALLOWED-TWO"));
    p += "<dict>\n<key>PayloadContent</key>" + data_el("NO-TYPE") + "</dict>\n";
    p += payload("com.apple.security.pem", data_el("ALLOWED"));
    const auto r = parse_profile(configuration(p));
    REQUIRE(r.ok);
    REQUIRE(r.certs.size() == 1);
    CHECK(r.certs[0].bytes == "ALLOWED");
}

TEST_CASE("profiles: a provisioning profile yields its developer certificates and nothing else",
          "[certificates][profiles]") {
    const auto p = parse_profile(provisioning());
    REQUIRE(p.ok);
    CHECK(p.kind == "provisioning");
    REQUIRE(p.certs.size() == 2);
    CHECK(p.certs[0].payload == Payload::developer);
    CHECK(p.certs[0].bytes == "DEV-CERT-ONE");
    CHECK(p.certs[1].bytes == "DEV-CERT-TWO");
}

TEST_CASE("profiles: a binary property list is flagged and yields nothing", "[certificates][profiles]") {
    const auto p = parse_profile(std::string("bplist00") + std::string(64, '\x01'));
    CHECK(p.binary_plist);
    CHECK_FALSE(p.ok);
    CHECK(p.certs.empty());
}

TEST_CASE("profiles: malformed or unrelated documents are not ok", "[certificates][profiles]") {
    for (const auto& doc : {std::string{}, std::string("<plist><dict><key>PayloadContent"),
                                  std::string("not xml at all"),
                                  kHead + str_key("Name", kNameSentinel) + kTail,
                                  std::string("<html><body/></html>")}) {
        const auto p = parse_profile(doc);
        CHECK_FALSE(p.ok);
        CHECK(p.certs.empty());
    }
}

TEST_CASE("profiles: a document that says more than the reader took is not ok, and keeps what it took",
          "[certificates][profiles]") {
    const std::string root = payload("com.apple.security.root", data_el("ROOT"));
    const std::string hidden = payload("com.apple.security.pem", data_el("HIDDEN"));
    const std::string dev_array = "<key>DeveloperCertificates</key><array>\n" + data_el("DEV-HIDDEN") + "</array>\n";
    const auto configuration_array = [&](std::string_view inner) {
        return "<key>PayloadContent</key><array>\n" + std::string(inner) + "</array>\n";
    };
    std::string doc;
    std::string kept = "ROOT";
    SECTION("a second PayloadContent array in the document") {
        doc = kHead + configuration_array(root) + configuration_array(hidden) + kTail;
    }
    SECTION("a second PayloadContent key whose value is not an array") {
        doc = kHead + configuration_array(root) + "<key>PayloadContent</key><string>x</string>\n" + kTail;
    }
    SECTION("a DeveloperCertificates array after the PayloadContent array") {
        doc = kHead + configuration_array(root) + dev_array + kTail;
    }
    SECTION("a PayloadContent array after the DeveloperCertificates array") {
        doc = kHead + "<key>DeveloperCertificates</key><array>\n" + data_el("DEV-ONE") + "</array>\n" +
              configuration_array(hidden) + kTail;
        kept = "DEV-ONE";
    }
    SECTION("a second DeveloperCertificates array") {
        doc = kHead + "<key>DeveloperCertificates</key><array>\n" + data_el("DEV-ONE") + "</array>\n" + dev_array + kTail;
        kept = "DEV-ONE";
    }
    SECTION("a DeveloperCertificates entry that is not a data element") {
        doc = kHead + "<key>DeveloperCertificates</key><array>\n" + data_el("DEV-ONE") +
              "<string>not-a-certificate</string>\n" + data_el("DEV-TWO") + "</array>\n" + kTail;
        kept = "DEV-ONE";
    }
    SECTION("a payload dictionary that names PayloadContent twice") {
        const std::string twice = "<dict>\n<key>PayloadContent</key>" + data_el("ROOT") + "<key>PayloadContent</key>" +
                                  data_el("HIDDEN") + str_key("PayloadType", "com.apple.security.root") + "</dict>\n";
        doc = kHead + configuration_array(twice) + kTail;
    }
    SECTION("a payload dictionary that names PayloadType twice") {
        const std::string twice = "<dict>\n<key>PayloadContent</key>" + data_el("ROOT") +
                                  str_key("PayloadType", "com.apple.security.root") +
                                  str_key("PayloadType", "com.apple.security.pem") + "</dict>\n";
        doc = kHead + configuration_array(twice) + kTail;
    }
    const auto r = parse_profile(doc);
    CHECK_FALSE(r.ok);
    REQUIRE_FALSE(r.kind.empty());
    REQUIRE(r.certs.size() >= 1);
    CHECK(r.certs[0].bytes == kept);
    CHECK_FALSE(mentions(r, "HIDDEN"));
}

TEST_CASE("profiles: a certificate payload with no usable PayloadContent is not ok, and another payload is still read",
          "[certificates][profiles]") {
    const std::string after = payload("com.apple.security.pem", data_el("AFTER"));
    std::string bad;
    SECTION("no PayloadContent at all") {
        bad = "<dict>\n" + str_key("PayloadType", "com.apple.security.root") + "</dict>\n";
    }
    SECTION("a string where the data belongs") {
        bad = payload("com.apple.security.root", "<string>x</string>");
    }
    SECTION("an integer where the data belongs") {
        bad = payload("com.apple.security.pkcs12", "<integer>7</integer>");
    }
    SECTION("a dictionary where the data belongs") {
        bad = payload("com.apple.security.pkcs1", "<dict><key>k</key><string>v</string></dict>");
    }
    const auto r = parse_profile(configuration(bad + after));
    CHECK_FALSE(r.ok);
    REQUIRE(r.certs.size() == 1);
    CHECK(r.certs[0].bytes == "AFTER");
}

TEST_CASE("profiles: a payload that is no certificate payload is passed over whatever its content", "[certificates][profiles]") {
    const std::string other_type = "com.apple.wifi.managed";
    std::string p;
    p += "<dict>\n" + str_key("PayloadType", other_type) + "</dict>\n";
    p += payload(other_type, "<string>x</string>");
    p += payload(other_type, "<integer>7</integer>");
    p += payload("com.apple.security.root", data_el("ROOT"));
    const auto r = parse_profile(configuration(p));
    CHECK(r.ok);
    REQUIRE(r.certs.size() == 1);
    CHECK(r.certs[0].bytes == "ROOT");
}

TEST_CASE("profiles: a document that declares entities is refused unexpanded", "[certificates][profiles]") {
    const std::string doc =
        "<?xml version=\"1.0\"?>\n<!DOCTYPE plist [<!ENTITY lol \"lollollollol\">"
        "<!ENTITY lol2 \"&lol;&lol;&lol;&lol;\">]>\n<plist version=\"1.0\"><dict>\n"
        "<key>PayloadContent</key><array>\n" +
        payload("com.apple.security.pem", "<data>&lol2;</data>") + "</array></dict></plist>\n";
    const auto p = parse_profile(doc);
    CHECK_FALSE(p.ok);
    CHECK(p.certs.empty());

    // A parameter entity is declared and never referenced: the document is well formed and declares no general
    // entity, so only the pentities half of the refusal answers it. Dropping that half makes this document
    // read ok with one certificate.
    const std::string pe_doc =
        "<?xml version=\"1.0\"?>\n<!DOCTYPE plist [<!ENTITY % int \"x\">]>\n<plist version=\"1.0\"><dict>\n"
        "<key>PayloadContent</key><array>\n" +
        payload("com.apple.security.pem", data_el("ALLOWED")) + "</array></dict></plist>\n";
    const auto pe = parse_profile(pe_doc);
    CHECK_FALSE(pe.ok);
    CHECK(pe.certs.empty());
}

TEST_CASE("profiles: a document of kMaxProfileBytes is read and one byte more is not", "[certificates][profiles]") {
    static_assert(kMaxProfileBytes == 1u * 1024 * 1024);
    std::string doc = configuration(payload("com.apple.security.root", data_el("ROOT")));
    REQUIRE(doc.size() < kMaxProfileBytes);
    doc.append(kMaxProfileBytes - doc.size(), '\n'); // white space after the root element is part of the document
    const auto at_bound = parse_profile(doc);
    CHECK(at_bound.ok);
    CHECK_FALSE(at_bound.over_bound);
    REQUIRE(at_bound.certs.size() == 1);
    CHECK(at_bound.certs[0].bytes == "ROOT");

    doc += '\n';
    const auto past = parse_profile(doc);
    CHECK_FALSE(past.ok);
    CHECK(past.over_bound); // a bound reached: the scan reports it partial, never unsupported
    CHECK(past.kind.empty());
    CHECK(past.certs.empty());
    CHECK_FALSE(past.binary_plist);
}

TEST_CASE("profiles: a data element over the object bound is not taken and the read is not ok",
          "[certificates][profiles]") {
    std::string p = payload("com.apple.security.root", data_el(std::string(6u * 1024 * 1024, 'x')));
    p += payload("com.apple.security.pem", data_el("SMALL"));
    Profile out;
    auto budget = yuzu::shared::cert::production_budget({});
    const auto w = take_every_data_element(configuration(p), out, &yuzu::shared::base64_decode<yuzu::shared::SecretBytes>, budget);
    CHECK_FALSE(w.complete);
    REQUIRE(out.certs.size() == 1);
    CHECK(out.certs[0].bytes == "SMALL");
}

TEST_CASE("profiles: payloads past the cap end the read at the cap, not ok", "[certificates][profiles]") {
    const auto payloads = [](std::size_t n) {
        std::string p;
        for (std::size_t i = 0; i < n; ++i)
            p += "<dict><key>PayloadContent</key><data>QUJDRA==</data>"
                 "<key>PayloadType</key><string>com.apple.security.pem</string></dict>\n";
        return p;
    };
    SECTION("exactly the cap is read whole (#10140)") {
        const auto r = parse_profile(configuration(payloads(yuzu::shared::cert::kMaxCertsPerSource)));
        CHECK(r.ok);
        CHECK(r.certs.size() == yuzu::shared::cert::kMaxCertsPerSource);
    }
    SECTION("one more is refused by the budget and is not ok") {
        auto budget = yuzu::shared::cert::production_budget({});
        const auto r = parse_profile(configuration(payloads(yuzu::shared::cert::kMaxCertsPerSource + 1)), budget);
        CHECK_FALSE(r.ok);
        CHECK(r.certs.size() == yuzu::shared::cert::kMaxCertsPerSource);
        CHECK(budget.stopped() == yuzu::shared::cert::BudgetStop::objects);
    }
    SECTION("an action stop ends the read at once, with no payload taken and the deadline as its reason") {
        auto budget = yuzu::shared::cert::production_budget([] { return true; });
        const auto r = parse_profile(configuration(payloads(3)), budget);
        CHECK_FALSE(r.ok);
        CHECK(r.certs.empty());
        CHECK(yuzu::shared::cert::budget_reason(budget.stopped()) == "deadline_exceeded");
    }
}

TEST_CASE("profiles: payload dictionaries nested past the depth bound are not followed", "[certificates][profiles]") {
    // Depth 1 is a PayloadContent entry of the root; the innermost certificate sits at depth `levels`.
    const auto nested = [](int levels) {
        std::string inner = payload("com.apple.security.pem", data_el("DEEP"));
        for (int i = 1; i < levels; ++i)
            inner = wrapper(inner);
        return parse_profile(configuration(inner));
    };
    const auto at_bound = nested(kMaxPayloadDepth);
    CHECK(at_bound.ok);
    REQUIRE(at_bound.certs.size() == 1);
    CHECK(at_bound.certs[0].bytes == "DEEP");

    const auto past = nested(kMaxPayloadDepth + 1);
    CHECK_FALSE(past.ok);
    CHECK(past.certs.empty());
}

TEST_CASE("profiles: a data element that is not base64 is not taken and the read is not ok",
          "[certificates][profiles]") {
    std::string p = payload("com.apple.security.pem", "<data>!!not-base64!!</data>");
    p += payload("com.apple.security.root", data_el("GOOD"));
    const auto r = parse_profile(configuration(p));
    CHECK_FALSE(r.ok);
    REQUIRE(r.certs.size() == 1);
    CHECK(r.certs[0].bytes == "GOOD");
}

TEST_CASE("profiles: a data element holding anything but text is not taken and the read is not ok",
          "[certificates][profiles]") {
    // Skipping the middle part would join the two texts into a valid base64 string that decodes to ABCD.
    const std::string middles[] = {"<dict/>", "<!-- note -->", "<string>x</string>"};
    for (const auto& middle : middles) {
        std::string p = payload("com.apple.security.pem", "<data>QUJD" + middle + "RA==</data>");
        p += payload("com.apple.security.root", data_el("GOOD"));
        const auto r = parse_profile(configuration(p));
        CHECK_FALSE(r.ok);
        REQUIRE(r.certs.size() == 1);
        CHECK(r.certs[0].bytes == "GOOD");
    }
}

TEST_CASE("profiles: a data element past the base64 bound is never admitted to the decoder",
          "[certificates][profiles][cert_bounds]") {
    const std::size_t at = detail::kMaxBase64Chars;
    {
        // Exactly at the bound it is decoded, and the decoder's reserve (a quarter of the length, times three)
        // is within the object bound.
        Profile out;
        g_decode_calls = 0;
        g_decode_max_chars = 0;
        auto budget = yuzu::shared::cert::production_budget({});
        const auto w = take_every_data_element(
            configuration(payload("com.apple.security.root", raw_data(std::string(at, 'A')))), out, &counting_decode, budget);
        CHECK(w.complete);
        REQUIRE(out.certs.size() == 1);
        CHECK(out.certs[0].bytes.size() == at / 4 * 3);
        CHECK(g_decode_max_chars == at);
        CHECK(g_decode_max_chars / 4 * 3 <= detail::kMaxObjectBytes);
    }
    // One character, one quantum, a padded final quantum (4,194,304 bytes decoded) and 6 MiB of bytes past it:
    // none reaches the decoder, while the small element after each does, which shows the read went on.
    const std::string past[] = {std::string(at + 1, 'A'), std::string(at + 4, 'A'), std::string(at, 'A') + "AA==",
                                std::string(8u * 1024 * 1024, 'A')};
    for (const auto& text : past) {
        std::string p = payload("com.apple.security.root", raw_data(text));
        p += payload("com.apple.security.pem", data_el("SMALL"));
        Profile out;
        g_decode_calls = 0;
        g_decode_max_chars = 0;
        auto budget = yuzu::shared::cert::production_budget({});
        const auto w = take_every_data_element(configuration(p), out, &counting_decode, budget);
        CHECK_FALSE(w.complete);
        REQUIRE(out.certs.size() == 1);
        CHECK(out.certs[0].bytes == "SMALL");
        CHECK(g_decode_calls == 1);
        CHECK(g_decode_max_chars == yuzu::shared::base64_encode("SMALL").size());
    }
}

TEST_CASE("profiles: no external resource is requested, whatever the document names", "[certificates][profiles]") {
    const auto doc = [](std::string_view prolog, std::string_view extra) {
        return std::string(prolog) + "<plist version=\"1.0\"><dict>\n<key>PayloadContent</key><array>\n" +
               payload("com.apple.security.pem", data_el("ALLOWED"), extra) + "</array></dict></plist>\n";
    };
    const std::string dtd_doc =
        doc("<?xml version=\"1.0\"?>\n<!DOCTYPE plist SYSTEM \"file:///profile-test.dtd\">\n", {});
    const std::string entity_doc =
        doc("<?xml version=\"1.0\"?>\n<!DOCTYPE plist [<!ENTITY ext SYSTEM \"file:///profile-test-ext.txt\">]>\n",
            str_key("Password", "&ext;"));
    const std::string pe_doc = doc(
        "<?xml version=\"1.0\"?>\n<!DOCTYPE plist [<!ENTITY % ext SYSTEM \"file:///profile-test-pe.dtd\"> %ext;]>\n", {});
    const LoaderHook hook;

    // An external subset is named and not fetched; the document is read.
    const auto dtd = parse_profile(dtd_doc);
    CHECK(dtd.ok);
    CHECK(dtd.certs.size() == 1);
    CHECK(g_loads.empty());
    // An external entity is declared and referenced; the document is refused and the entity is not fetched.
    const auto entity = parse_profile(entity_doc);
    CHECK_FALSE(entity.ok);
    CHECK(entity.certs.empty());
    CHECK(g_loads.empty());
    // An external parameter entity is declared and referenced; the document is refused and nothing is fetched.
    const auto parameter = parse_profile(pe_doc);
    CHECK_FALSE(parameter.ok);
    CHECK(parameter.certs.empty());
    CHECK(g_loads.empty());

    // Controls: the same documents with the DTD load, and with the entity expansion, switched on do reach the
    // hook, so an empty record above is not a hook that libxml2 never consults. The DTD load also fetches an
    // external parameter entity.
    parse_with_options(dtd_doc, XML_PARSE_DTDLOAD);
    REQUIRE(g_loads.size() == 1);
    CHECK(g_loads[0].find("profile-test.dtd") != std::string::npos);
    g_loads.clear();
    parse_with_options(entity_doc, XML_PARSE_NOENT);
    REQUIRE(g_loads.size() == 1);
    CHECK(g_loads[0].find("profile-test-ext.txt") != std::string::npos);
    g_loads.clear();
    parse_with_options(pe_doc, XML_PARSE_DTDLOAD);
    REQUIRE_FALSE(g_loads.empty());
    CHECK(g_loads[0].find("profile-test-pe.dtd") != std::string::npos);
}

TEST_CASE("profiles: the parse options keep NONET and carry no entity, DTD or size-limit option",
          "[certificates][profiles]") {
    const std::string code = header_code();
    CHECK(code.find("XML_PARSE_NONET") != std::string::npos);
    for (const char* option : {"XML_PARSE_NOENT", "XML_PARSE_DTDLOAD", "XML_PARSE_DTDATTR", "XML_PARSE_DTDVALID",
                               "XML_PARSE_HUGE", "XML_PARSE_RECOVER"})
        CHECK(code.find(option) == std::string::npos);
}

TEST_CASE("profiles: node text is read on two lines only, so a skipped value is never copied",
          "[certificates][profiles]") {
    // Every way libxml2 hands out the text of a node. The reader may use each only on the two sanctioned lines:
    // the in-place comparison against a literal (PayloadType and the key names) and the accepted data element.
    const std::string readers[] = {"->content",       ".content",    "xmlNodeGetContent", "xmlNodeListGetString",
                                   "xmlNodeBufGetContent", "xmlGetProp", "xmlGetNoNsProp",    "xmlGetNsProp",
                                   "xmlStrdup",       "xmlStrndup",  "xmlNodeDump"};
    const std::vector<std::string> sanctioned = {
        "return xmlStrEqual(t->content, reinterpret_cast<const xmlChar*>(literal)) != 0;",
        "for (const xmlChar* p = t->content; p != nullptr && *p != 0; ++p) {"};

    std::istringstream lines(header_code());
    std::vector<std::string> found;
    for (std::string line; std::getline(lines, line);) {
        const bool reads_text = std::any_of(std::begin(readers), std::end(readers), [&](const std::string& r) {
            return line.find(r) != std::string::npos;
        });
        if (reads_text)
            found.push_back(trimmed(line));
    }
    CHECK(found == sanctioned);
}

TEST_CASE("profiles: every prefix of a profile and every changed byte is read with no sentinel in the result",
          "[certificates][profiles][cert_bounds]") {
    // The unit-suite stand-in for a fuzz target: its teeth are the sanitizer legs (no crash, no out-of-range read
    // on truncated or corrupted input) and the sentinel rule. A byte changed by 0xFF is one libxml2 refuses at the
    // encoding layer; one changed by 0x01 stays ASCII, so the document often stays well formed and the walk sees a
    // changed key, type or base64 character.
    const std::string_view sentinels[] = {kPasswordSentinel, kOrgSentinel,    kIdSentinel,    kNameSentinel,
                                          kTeamSentinel,     kDeviceSentinel, kWifiSentinel};
    const auto clean = [&](const std::string& variant, std::size_t unchanged_certs) {
        const auto p = parse_profile(variant);
        return p.certs.size() <= unchanged_certs &&
               std::none_of(std::begin(sentinels), std::end(sentinels),
                            [&](std::string_view s) { return mentions(p, s); });
    };
    for (const auto& doc : {mixed_configuration(), provisioning()}) {
        const std::size_t unchanged_certs = parse_profile(doc).certs.size();
        REQUIRE(unchanged_certs > 0);
        for (std::size_t n = 0; n <= doc.size(); ++n) {
            INFO("prefix of " << n << " bytes");
            CHECK(clean(doc.substr(0, n), unchanged_certs));
        }
        for (const int mask : {0xFF, 0x01}) {
            for (std::size_t i = 0; i < doc.size(); ++i) {
                std::string changed = doc;
                changed[i] = static_cast<char>(static_cast<unsigned char>(changed[i]) ^ mask);
                INFO("byte " << i << " changed by mask " << mask);
                CHECK(clean(changed, unchanged_certs));
            }
        }
    }
}

namespace {

// A decoder that answers the first data element and throws on the second, keeping where the first answer sits.
int g_throwing_calls = 0;
const void* g_first_block = nullptr;

std::optional<yuzu::shared::SecretBytes> throwing_decode(std::string_view in) {
    if (++g_throwing_calls == 2)
        throw std::runtime_error("decode failed");
    auto out = yuzu::shared::base64_decode<yuzu::shared::SecretBytes>(in);
    if (out) {
        g_first_block = out->data();
    }
    return out;
}

} // namespace

TEST_CASE("profiles: a decoder that throws on the second payload leaves the first payload's block wiped",
          "[certificates][profiles][wipe]") {
    const std::string doc = configuration(payload("com.apple.security.root", data_el("FIRST")) +
                                          payload("com.apple.security.pem", data_el("SECOND")));
    g_throwing_calls = 0;
    const yuzu::test::WipeProbe probe;
    auto budget = yuzu::shared::cert::production_budget({});
    CHECK_THROWS_AS(detail::parse_with(doc, &throwing_decode, budget), std::runtime_error);
    REQUIRE(g_first_block != nullptr);
    // the gathered text grows by swapping blocks, so an address can come round again: every record of it is zero
    CHECK(yuzu::test::WipeProbe::wiped(g_first_block));
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

TEST_CASE("profiles: a data element with a child that is no text, and one past the text bound, leave the gathered text wiped",
          "[certificates][profiles][wipe]") {
    {
        // the text before the child element is gathered, then the element is refused
        const yuzu::test::WipeProbe probe;
        Profile out;
        auto budget = yuzu::shared::cert::production_budget({});
        const auto w = take_every_data_element(
            configuration(payload("com.apple.security.root", "<data>QUJD<b/>REVG</data>\n")), out, &counting_decode, budget);
        CHECK_FALSE(w.complete);
        CHECK(out.certs.empty());
        CHECK(yuzu::test::WipeProbe::count() >= 1);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
    {
        const yuzu::test::WipeProbe probe;
        Profile out;
        auto budget = yuzu::shared::cert::production_budget({});
        const auto w = take_every_data_element(
            configuration(payload("com.apple.security.root", raw_data(std::string(detail::kMaxBase64Chars + 1, 'A')))), out,
            &counting_decode, budget);
        CHECK_FALSE(w.complete);
        CHECK(out.certs.empty());
        CHECK(yuzu::test::WipeProbe::count() >= 1);
        CHECK(yuzu::test::WipeProbe::every_record_zero());
    }
}

TEST_CASE("profiles: a refused decode leaves the gathered text and the partial decode wiped", "[certificates][profiles][wipe]") {
    const yuzu::test::WipeProbe probe;
    Profile out;
    // three good characters before the one the decoder refuses: the decode has produced bytes when it gives up
    auto budget = yuzu::shared::cert::production_budget({});
    const auto w = take_every_data_element(configuration(payload("com.apple.security.root", "<data>QUJD!REVG</data>\n")), out,
                                           &yuzu::shared::base64_decode<yuzu::shared::SecretBytes>, budget);
    CHECK_FALSE(w.complete);
    CHECK(out.certs.empty());
    CHECK(yuzu::test::WipeProbe::count() >= 2); // the control: the text block and the decode's block were both held
    CHECK(yuzu::test::WipeProbe::every_record_zero());
}

TEST_CASE("cert profiles: every text, CDATA and attribute value of a document is overwritten before it is freed",
          "[certificates_profiles]") {
    namespace cpd = yuzu::certificates_protocols::detail;
    const std::string xml = "<a password=\"seeded-iis-password\" pin=\"q7\">"
                            "<keyMaterial>seeded-wifi-key</keyMaterial>"
                            "<b><![CDATA[seeded-cdata-secret]]></b>"
                            "<dict><key>Password</key><string>seeded-profile-password</string></dict>"
                            "</a>";
    yuzu::certificates_protocols::ParseEnd end;
    const cpd::XmlDocGuard g = cpd::parse_xml(xml, end);
    REQUIRE(g.d != nullptr);

    // every text and CDATA buffer of the document, with its length, taken while it holds its value
    std::vector<std::pair<const xmlChar*, std::size_t>> buffers;
    std::string seen;
    const auto take = [&](xmlNodePtr n) {
        if (n->type != XML_TEXT_NODE && n->type != XML_CDATA_SECTION_NODE)
            return;
        buffers.emplace_back(n->content, static_cast<std::size_t>(xmlStrlen(n->content)));
        seen += reinterpret_cast<const char*>(n->content);
        seen += '|';
    };
    const auto visit = [&](auto&& self, xmlNodePtr n) -> void {
        for (; n != nullptr; n = n->next) {
            take(n);
            if (n->type != XML_ELEMENT_NODE)
                continue;
            for (auto* a = n->properties; a != nullptr; a = a->next)
                self(self, a->children);
            self(self, n->children);
        }
    };
    visit(visit, g.d->children);
    REQUIRE(seen == "seeded-iis-password|q7|seeded-wifi-key|seeded-cdata-secret|Password|seeded-profile-password|");

    cpd::overwrite_xml_text(g.d);
    for (const auto& [at, size] : buffers) {
        INFO("buffer of " << size);
        CHECK(std::all_of(at, at + size, [](xmlChar c) { return c == 0; }));
    }

    cpd::overwrite_xml_text(nullptr); // no document: nothing to do
}
