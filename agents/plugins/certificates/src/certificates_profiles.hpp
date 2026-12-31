// certificates_profiles.hpp -- the certificate payloads of an Apple configuration profile (.mobileconfig) or a
// provisioning profile (.mobileprovision), read from the property list XML. A signed profile is unwrapped by the
// caller first (cms::read_signed_data); this parser takes the plist itself. No I/O, no logging.
//
// OWNER DECISION: ONLY certificate payloads leave this parser. From a configuration profile that is the
// PayloadContent data element of a payload dictionary whose PayloadType is one of com.apple.security.root,
// .pkcs1, .pem or .pkcs12; from a provisioning profile it is each data element of DeveloperCertificates. Every
// other key and value (names, identifiers, organisation, descriptions, account settings and above all a `Password`)
// is skipped by element: the only text compared is the key names the walk matches and the PayloadType value, and
// both are compared in place against literals, never copied into a string. The one text copied is an accepted data
// element, and a pkcs12 payload's password is a sibling key this parser never looks at. Each accepted element's
// base64 text and its decoded bytes are held in SecretBytes, wiped when the text returns and when the profile goes.
//
// LIMIT. libxml2 holds the document's text as a tree, a skipped value included, until the document guard frees
// it: the tree is freed, not wiped.
//
// BOUNDS. The document is at most kMaxProfileBytes, 1 MiB; a longer one is not parsed and says so (`over_bound`). That bounds the sum of every payload and, because libxml2
// builds a tree whose size follows the count of nodes, attributes and text runs of the document, which no count taken
// before the parse can bound, the memory the parse takes. A data element is admitted to the decoder only when its
// base64 length is at most kMaxBase64Chars, which keeps both the decoded size and the decoder's reserve (a quarter of
// the length, times three) within kMaxObjectBytes (the document bound is the lower of the two); at most
// payload dictionaries are followed to kMaxPayloadDepth, and the payloads taken are the file's Budget's (cert_budget.hpp):
// each data element is one step and each payload one admitted object, so the cap is kMaxCertsPerSource and the action's
// stop ends the walk. A bound hit, or a budget that ends the walk, leaves `ok` false: the payloads read up to it are
// kept, the one that hit it is not, and the caller reads the reason from the budget. A data element holding
// anything but text (an element, a comment, an entity reference) is malformed and is not taken.
//
// COMPLETENESS. `ok` is false, with what was read before kept, for every shape in which the document says more than
// the reader took: a payload dictionary of a certificate PayloadType whose PayloadContent is missing or is neither
// a data element nor an array; a PayloadType or PayloadContent key that one payload dictionary names twice; a
// second PayloadContent or DeveloperCertificates key in the document's own dictionary (only the first array is
// read); and a DeveloperCertificates entry that is not a data element.
//
// XML POSTURE. libxml2 as protocols_parsers_servers.hpp reads it: XML_PARSE_NONET, no XML_PARSE_NOENT (an entity
// reference stays an unexpanded node whose text is never read) and no DTD load, so no external resource is
// requested. The standard plist DOCTYPE names an external subset and is allowed; a document that declares its
// own entities, general or parameter, is refused.
//
// TESTED SEAMS. tests/unit/test_certificates_profiles.cpp pins the three promises that no result shows: the
// only lines that read a node's text are the two listed there (no copy of a skipped value), an external-entity
// loader installed around the parse is never called (no resource request), and detail::parse_with takes the
// decoder as a parameter so a counting decoder shows that an oversized element is never admitted to it.
#pragma once

#include "certificates_discover.hpp"
#include "protocols_parsers_servers.hpp"

#include <base64.hpp>
#include <cert_budget.hpp>
#include <secret_bytes.hpp>

#include <libxml/parser.h>
#include <libxml/tree.h>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::certificates_profiles {

/// Which certificate payload a data element came from.
enum class Payload { root, pkcs1, pem, pkcs12, developer };

struct ProfileCert {
    Payload payload = Payload::root;
    yuzu::shared::SecretBytes bytes; ///< the decoded data element, in the wiping type
};

struct Profile {
    std::string kind; ///< `configuration`, `provisioning`, or empty when the document is neither
    std::vector<ProfileCert> certs;
    bool ok = false;           ///< true only when the whole document was read inside every bound
    bool binary_plist = false; ///< a `bplist` buffer: nothing is read from it
    bool over_bound = false;   ///< longer than kMaxProfileBytes: nothing is read from it
};

inline constexpr std::size_t kMaxProfileBytes = 1u * 1024 * 1024;
inline constexpr int kMaxPayloadDepth = 8;

namespace detail {

inline constexpr std::size_t kMaxObjectBytes = yuzu::shared::cert::kMaxObjectBytes;
/// The longest base64 text handed to the decoder. base64_decode reserves a quarter of the length, times three,
/// before it fills anything, so this is the largest length whose reserve (and so whose decode, whatever its
/// padding) stays within kMaxObjectBytes. The one size it refuses is kMaxObjectBytes itself, which is not a
/// multiple of three and needs a padded final quantum.
inline constexpr std::size_t kMaxBase64Chars = kMaxObjectBytes / 3 * 4;
static_assert(kMaxBase64Chars / 4 * 3 <= kMaxObjectBytes);

/// The decoder a data element is handed to; parse_profile passes yuzu::shared::base64_decode<SecretBytes>.
using Decode = std::optional<yuzu::shared::SecretBytes> (*)(std::string_view);

[[nodiscard]] inline bool name_is(xmlNodePtr n, const char* name) {
    return n != nullptr && n->name != nullptr && xmlStrEqual(n->name, reinterpret_cast<const xmlChar*>(name)) != 0;
}

[[nodiscard]] inline bool is_text(const xmlNode* n) {
    return n->type == XML_TEXT_NODE || n->type == XML_CDATA_SECTION_NODE;
}

/// True when the element's whole text is exactly `literal`; nothing is copied.
[[nodiscard]] inline bool text_is(xmlNodePtr n, const char* literal) {
    const xmlNode* t = n->children;
    if (t == nullptr || t->next != nullptr || !is_text(t))
        return false;
    return xmlStrEqual(t->content, reinterpret_cast<const xmlChar*>(literal)) != 0;
}

enum class Key { other, payload_type, payload_content, developer_certificates };

[[nodiscard]] inline Key classify_key(xmlNodePtr key) {
    if (text_is(key, "PayloadType"))
        return Key::payload_type;
    if (text_is(key, "PayloadContent"))
        return Key::payload_content;
    if (text_is(key, "DeveloperCertificates"))
        return Key::developer_certificates;
    return Key::other;
}

struct PayloadName {
    const char* type;
    Payload payload;
};
inline constexpr PayloadName kPayloadTypes[] = {{"com.apple.security.root", Payload::root},
                                                {"com.apple.security.pkcs1", Payload::pkcs1},
                                                {"com.apple.security.pem", Payload::pem},
                                                {"com.apple.security.pkcs12", Payload::pkcs12}};

struct Walk {
    Profile& out;
    Decode decode;
    yuzu::shared::cert::Budget& budget;
    bool complete = true; ///< false once a bound or a malformed payload was met
    bool stop = false;    ///< the payload cap was reached: nothing more is taken
};

/// Takes one `data` element as a certificate of `payload`: its base64 text (whitespace stripped) is bounded
/// before it is decoded, and the decoded buffer is bounded too. A bad element, including one with a child other
/// than text, is not taken and clears `complete`. A payload the budget refuses (a step, or an object past the cap) ends
/// the walk.
inline void take_data(xmlNodePtr data, Payload payload, Walk& w) {
    if (!w.budget.step()) {
        w.complete = false;
        w.stop = true;
        return;
    }
    yuzu::shared::SecretBytes b64; // the element's base64 text, wiped on every return below
    for (const xmlNode* t = data->children; t != nullptr; t = t->next) {
        if (!is_text(t)) {
            w.complete = false;
            return;
        }
        for (const xmlChar* p = t->content; p != nullptr && *p != 0; ++p) {
            if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
                continue;
            if (b64.size() >= kMaxBase64Chars) {
                w.complete = false;
                return;
            }
            b64.push_back(static_cast<char>(*p));
        }
    }
    auto der = w.decode(b64.view());
    if (!der || der->empty() || der->size() > kMaxObjectBytes) {
        w.complete = false;
        return;
    }
    if (!w.budget.admit_object(der->size())) {
        w.complete = false;
        w.stop = true;
        return;
    }
    w.out.certs.push_back({payload, std::move(*der)});
}

inline void walk_payloads(xmlNodePtr array, int depth, Walk& w);

/// Records that a key was met, and clears `complete` when it was met before: the first is the one the walk reads, so
/// a second one is part of the document the read did not take.
inline void note_key(bool& seen, Walk& w) {
    if (seen)
        w.complete = false;
    seen = true;
}

/// One payload dictionary: its PayloadType and PayloadContent are located by key, in either order; every other
/// key is passed over, and a PayloadType or PayloadContent named twice clears `complete`. A PayloadContent array is
/// a wrapper whose payload dictionaries are walked one level down. A certificate payload with no PayloadContent, or
/// with one that is neither a data element nor an array, clears `complete`.
inline void walk_payload_dict(xmlNodePtr dict, int depth, Walk& w) {
    const Payload* payload = nullptr;
    xmlNodePtr content = nullptr;
    Key pending = Key::other;
    bool seen_type = false;
    bool seen_content = false;
    for (auto* n = xmlFirstElementChild(dict); n != nullptr; n = xmlNextElementSibling(n)) {
        if (name_is(n, "key")) {
            pending = classify_key(n);
            if (pending == Key::payload_type)
                note_key(seen_type, w);
            else if (pending == Key::payload_content)
                note_key(seen_content, w);
            continue;
        }
        if (pending == Key::payload_type && name_is(n, "string") && payload == nullptr) {
            for (const auto& t : kPayloadTypes)
                if (text_is(n, t.type))
                    payload = &t.payload;
        } else if (pending == Key::payload_content && content == nullptr) {
            content = n;
        }
        pending = Key::other;
    }
    if (content == nullptr) {
        if (payload != nullptr)
            w.complete = false;
        return;
    }
    if (name_is(content, "data")) {
        if (payload != nullptr)
            take_data(content, *payload, w);
    } else if (name_is(content, "array")) {
        walk_payloads(content, depth + 1, w);
    } else if (payload != nullptr) {
        w.complete = false;
    }
}

inline void walk_payloads(xmlNodePtr array, int depth, Walk& w) {
    for (auto* d = xmlFirstElementChild(array); d != nullptr && !w.stop; d = xmlNextElementSibling(d)) {
        if (!name_is(d, "dict"))
            continue;
        if (depth > kMaxPayloadDepth) {
            w.complete = false;
            return;
        }
        walk_payload_dict(d, depth, w);
    }
}

/// The whole read, with the decoder a parameter; parse_profile is this with the shared base64 decoder.
[[nodiscard]] inline Profile parse_with(std::string_view bytes, Decode decode, yuzu::shared::cert::Budget& budget) {
    Profile out;
    if (bytes.starts_with("bplist")) {
        out.binary_plist = true;
        return out;
    }
    if (bytes.size() > kMaxProfileBytes) {
        out.over_bound = true;
        return out;
    }
    if (bytes.empty())
        return out;
    certificates_protocols::detail::XmlDocGuard g{xmlReadMemory(bytes.data(), static_cast<int>(bytes.size()),
                                                                "profile.plist", nullptr,
                                                                XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING |
                                                                    XML_PARSE_NODICT)};
    if (g.d == nullptr || (g.d->intSubset != nullptr && (g.d->intSubset->entities != nullptr ||
                                                         g.d->intSubset->pentities != nullptr)))
        return out;
    xmlNodePtr root = xmlDocGetRootElement(g.d);
    if (!name_is(root, "plist"))
        return out;
    xmlNodePtr dict = xmlFirstElementChild(root);
    if (!name_is(dict, "dict"))
        return out;

    Walk w{out, decode, budget};
    Key pending = Key::other;
    bool seen_array_key = false; // a PayloadContent or a DeveloperCertificates key: only the first is read
    for (auto* n = xmlFirstElementChild(dict); n != nullptr && !w.stop; n = xmlNextElementSibling(n)) {
        if (name_is(n, "key")) {
            pending = classify_key(n);
            if (pending == Key::payload_content || pending == Key::developer_certificates)
                note_key(seen_array_key, w);
            continue;
        }
        if (out.kind.empty() && name_is(n, "array")) {
            if (pending == Key::payload_content) {
                out.kind = "configuration";
                walk_payloads(n, 1, w);
            } else if (pending == Key::developer_certificates) {
                out.kind = "provisioning";
                for (auto* d = xmlFirstElementChild(n); d != nullptr && !w.stop; d = xmlNextElementSibling(d)) {
                    if (name_is(d, "data"))
                        take_data(d, Payload::developer, w);
                    else
                        w.complete = false;
                }
            }
        }
        pending = Key::other;
    }
    out.ok = !out.kind.empty() && w.complete;
    return out;
}

} // namespace detail

/// Reads the certificate payloads of one property list; see the header comment for what is and is not taken.
[[nodiscard]] inline Profile parse_profile(std::string_view bytes, yuzu::shared::cert::Budget& budget) {
    return detail::parse_with(bytes, &yuzu::shared::base64_decode<yuzu::shared::SecretBytes>, budget);
}

} // namespace yuzu::certificates_profiles
