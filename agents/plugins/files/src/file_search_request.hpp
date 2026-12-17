/**
 * file_search_request.hpp -- the parameters of one search call, parsed and validated. Pure: it touches no
 * OS and opens no path, so every refusal here costs no syscall. The agent is the trust boundary:
 * direct command dispatch bypasses the definition's schema, so this runs before anything else.
 *
 * PARAMETERS (a missing parameter reads as ""):
 *   root     mandatory. The POSIX form (normalise_root): absolute, at most kMaxRootBytes, no NUL, no "//",
 *            no "." or ".." component. One trailing '/' is stripped; "/" is the whole filesystem. The text
 *            `*` alone (fsr::kAllVolumesRoot) is every local volume, on every OS; it is not a path, so no
 *            normaliser sees it and every other text that starts with it is refused. The
 *            Windows form is the OS shell's own normaliser (file_search_win_rules.hpp), handed to
 *            parse_request: it answers the same canonical '/'-joined label shape. A root that is a link,
 *            missing or not a directory is the driver's to answer, from the leg, because that needs the
 *            filesystem.
 *   pattern  mandatory, except beside a digest, where an absent one matches every name. The leaf-name glob
 *            of file_search_query.hpp ('*' and '?', no regex), compiled with the leg's name rule.
 *   kinds    files (default), directories or both.
 *   cursor   the token of the previous slice; empty for the first. Its length is bounded here, its
 *            content is decoded (and refused if forged) by the driver, which holds the query hash.
 *   version  optional: the version filter of file_search_query.hpp (an operator and 1 to 5 components). With
 *            it, only files whose own header declares a matching version are reported.
 *   product  optional: a product name pattern (the name pattern language: `*`, at most four, and `?`),
 *            compared ASCII-case-insensitively with the product name a file's header declares. Only where
 *            the OS shell can answer it (`product_supported`; Windows only).
 *            A filter is only for kinds=files.
 *   sha256   the digest of a find_by_hash request, and then mandatory: 64 hex digits in either case, held in
 *            lower case. Every other action passes none.
 *   regex    "true" reads `pattern` as the bounded name regex of file_search_regex.hpp, matched against the whole
 *            name; "false" or empty reads it as the glob.
 *   max_depth  optional, 1 to kMaxPositionDepth: entries deeper than this below the root are not searched.
 *   base_dir   optional: the root must be it or lie under it (judge_action_path).
 *
 * ERROR TOKENS are a closed set: they are what the `search` trailer says on an invalid call, including
 * the three root tokens the driver emits from the leg's answer.
 */
#pragma once

#include <file_search_query.hpp>
#include <local_path_policy.hpp>

#include "file_search_rows.hpp"

#include <charconv>
#include <cstddef>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::file_search {

enum class RequestError {
    missing_root,
    root_not_absolute,
    root_too_long,
    root_bad_component,
    root_unc,         // Windows: a UNC or network root, never searched
    root_device_path, // Windows: a device or NT-namespace root other than a volume GUID path
    missing_pattern,
    pattern_too_long,
    pattern_too_many_stars,
    pattern_too_few_literals,
    pattern_forbidden_byte,
    bad_kinds,
    bad_cursor,
    bad_version,
    bad_product,
    product_unsupported, // the OS this agent runs on cannot answer a product filter
    bad_sha256,          // a digest request without 64 hex digits
    bad_regex,           // a pattern the name regex does not accept, or `regex` neither true nor false
    regex_too_large,     // over the pattern or program cap
    bad_max_depth,       // not a whole number from 1 to kMaxPositionDepth
    bad_base_dir,        // a base_dir the root normaliser refuses
    base_dir_outside,    // the root is neither base_dir nor under it
    filter_kinds,        // a version or product filter with kinds other than files
    // emitted by the driver from the leg's root_state, never by parse_request
    root_is_link,
    root_not_found,
    root_not_a_directory
};

[[nodiscard]] constexpr const char* to_token(RequestError e) noexcept {
    switch (e) {
    case RequestError::missing_root:
        return "missing_root";
    case RequestError::root_not_absolute:
        return "root_not_absolute";
    case RequestError::root_too_long:
        return "root_too_long";
    case RequestError::root_bad_component:
        return "root_bad_component";
    case RequestError::root_unc:
        return "root_unc";
    case RequestError::root_device_path:
        return "root_device_path";
    case RequestError::missing_pattern:
        return "missing_pattern";
    case RequestError::pattern_too_long:
        return "pattern_too_long";
    case RequestError::pattern_too_many_stars:
        return "pattern_too_many_stars";
    case RequestError::pattern_too_few_literals:
        return "pattern_too_few_literals";
    case RequestError::pattern_forbidden_byte:
        return "pattern_forbidden_byte";
    case RequestError::bad_kinds:
        return "bad_kinds";
    case RequestError::bad_cursor:
        return "bad_cursor";
    case RequestError::bad_version:
        return "bad_version";
    case RequestError::bad_product:
        return "bad_product";
    case RequestError::product_unsupported:
        return "product_unsupported";
    case RequestError::bad_sha256:
        return "bad_sha256";
    case RequestError::bad_regex:
        return "bad_regex";
    case RequestError::regex_too_large:
        return "regex_too_large";
    case RequestError::bad_max_depth:
        return "bad_max_depth";
    case RequestError::bad_base_dir:
        return "bad_base_dir";
    case RequestError::base_dir_outside:
        return "base_dir_outside";
    case RequestError::filter_kinds:
        return "filter_kinds";
    case RequestError::root_is_link:
        return "root_is_link";
    case RequestError::root_not_found:
        return "root_not_found";
    case RequestError::root_not_a_directory:
        return "root_not_a_directory";
    }
    return "bad_cursor";
}

/// The longest cursor token accepted: the fs1 token plus the volume prefix around it.
inline constexpr std::size_t kMaxRequestCursorBytes = fsr::kMaxCursorTokenBytes + 128;
static_assert(kMaxRequestCursorBytes <= 64 * 1024,
              "a cursor longer than the server's per-parameter cap (kMaxParamValueLen, bundle_service.hpp) "
              "could not be passed back on any surface");

struct Request {
    fsr::Query
        query; // name matcher (compiled), kinds, root (normalised), the optional filters and bounds
    std::string cursor; // empty for the first slice
    /// The server's `approval_binding` parameter for a first step it dispatched under an approval, else empty
    /// (an administrator, a job, a bundle). Set by the execute seam, never parsed from the caller's own
    /// parameters; file_search_start.hpp reads it, the driver never does.
    std::string approval_binding{};
    /// A name the reserved check refuses is not reported. Set by the execute seam for search_dir.
    bool hide_reserved{false};
};

/// The root a request may carry, normalised, or the reason it may not (the POSIX rule).
[[nodiscard]] inline std::expected<std::string, RequestError> normalise_root(std::string_view raw) {
    if (raw.empty())
        return std::unexpected(RequestError::missing_root);
    if (raw.front() != '/')
        return std::unexpected(RequestError::root_not_absolute);
    if (raw.size() > kMaxRootBytes)
        return std::unexpected(RequestError::root_too_long);
    if (raw.find('\0') != std::string_view::npos || raw.find("//") != std::string_view::npos)
        return std::unexpected(RequestError::root_bad_component);
    std::string root(raw);
    if (root.size() > 1 && root.back() == '/')
        root.pop_back();
    for (std::size_t pos = 1; pos < root.size();) {
        std::size_t end = root.find('/', pos);
        if (end == std::string::npos)
            end = root.size();
        const std::string_view comp = std::string_view{root}.substr(pos, end - pos);
        if (comp.empty() || comp == "." || comp == "..")
            return std::unexpected(RequestError::root_bad_component);
        pos = end + 1;
    }
    return root;
}

/// The root normaliser of an OS: the POSIX rule above, or the Windows one in file_search_win_rules.hpp.
using RootNormaliser = std::expected<std::string, RequestError> (*)(std::string_view);

/// The path front door of the direct content and write actions. Lexical and pure: both spellings go through the
/// OS's root normaliser (so a relative or empty text, a NUL, a doubled separator and a `.` or `..` component are
/// refused, and one trailing separator is dropped), and a `base_dir` must hold the path on a component boundary,
/// compared byte for byte (a case or normalisation variant of the base is outside it). Answers the normalised
/// spellings, or the refusal token.
struct JudgedPath {
    std::string path;
    std::string base_dir{}; ///< empty: none was given
};

[[nodiscard]] inline std::expected<JudgedPath, std::string_view>
judge_action_path(std::string_view path, std::string_view base_dir, RootNormaliser normalise) {
    // `\\?\C:\...`, the Windows long-path spelling of a drive path, names that drive path.
    const auto plain = [](std::string_view p) {
        if (p.starts_with("\\\\?\\") && yuzu::shared::local_path::win_drive_letter(p.substr(4)) != 0)
            p.remove_prefix(4);
        return p;
    };
    auto target = normalise(plain(path));
    if (!target)
        return std::unexpected("bad_path");
    JudgedPath judged{std::move(*target)};
    if (!base_dir.empty()) {
        auto base = normalise(plain(base_dir));
        if (!base)
            return std::unexpected("bad_base_dir");
        if (!yuzu::shared::local_path::posix_under_mount(judged.path, {*base}))
            return std::unexpected("base_dir_outside");
        judged.base_dir = std::move(*base);
    }
    return judged;
}

/// The three parameters `search` and `search_dir` take beyond the four, raw ("" is none).
struct WalkOptions {
    std::string_view regex{};
    std::string_view max_depth{};
    std::string_view base_dir{};
};

/// The name matcher of a request: the glob, or the regex when `regex` is "true". A digest request may name no
/// pattern, and then every name matches.
[[nodiscard]] inline std::expected<fsr::NameMatcher, RequestError>
compile_matcher(std::string_view pattern, std::string_view regex, bool any_name, const fsr::NameSemantics& semantics) {
    if (!regex.empty() && regex != "true" && regex != "false")
        return std::unexpected(RequestError::bad_regex);
    if (pattern.empty()) {
        if (any_name)
            return fsr::Pattern::any(semantics);
        return std::unexpected(RequestError::missing_pattern);
    }
    if (regex == "true") {
        auto r = fsr::Regex::compile(pattern, semantics);
        if (!r)
            return std::unexpected(r.error() == fsr::RegexError::bad_regex ? RequestError::bad_regex
                                                                           : RequestError::regex_too_large);
        return std::move(*r);
    }
    auto p = fsr::Pattern::compile(pattern, semantics);
    if (p)
        return std::move(*p);
    switch (p.error()) {
    case fsr::PatternError::empty:
        return std::unexpected(RequestError::missing_pattern);
    case fsr::PatternError::too_long:
        return std::unexpected(RequestError::pattern_too_long);
    case fsr::PatternError::too_many_stars:
        return std::unexpected(RequestError::pattern_too_many_stars);
    case fsr::PatternError::too_few_literals:
        return std::unexpected(RequestError::pattern_too_few_literals);
    case fsr::PatternError::forbidden_byte:
        return std::unexpected(RequestError::pattern_forbidden_byte);
    }
    return std::unexpected(RequestError::pattern_forbidden_byte);
}

/// `version` and `product` are the raw filter parameters ("" is none). A filter this call refuses costs no
/// system call, and one valid filter with kinds other than files is refused too (a directory has no header).
/// `digest` is set by a request that filters on content: it then needs 64 hex digits and the pattern is optional.
[[nodiscard]] inline std::expected<Request, RequestError>
parse_request(std::string_view root, std::string_view pattern, std::string_view kinds, std::string_view cursor,
              const fsr::NameSemantics& semantics, RootNormaliser normalise = &normalise_root,
              std::string_view version = {}, std::string_view product = {}, bool product_supported = false,
              std::optional<std::string_view> digest = std::nullopt, const WalkOptions& options = {}) {
    auto r = root == fsr::kAllVolumesRoot ? std::expected<std::string, RequestError>(std::string(root)) : normalise(root);
    if (!r)
        return std::unexpected(r.error());

    std::string base_dir;
    if (!options.base_dir.empty()) {
        // The all-volumes root lies under no directory.
        auto held = *r == fsr::kAllVolumesRoot ? std::unexpected(std::string_view{"base_dir_outside"})
                                               : judge_action_path(*r, options.base_dir, normalise);
        if (!held)
            return std::unexpected(held.error() == "base_dir_outside" ? RequestError::base_dir_outside
                                                                      : RequestError::bad_base_dir);
        base_dir = std::move(held->base_dir);
    }

    auto matcher = compile_matcher(pattern, options.regex, digest.has_value(), semantics);
    if (!matcher)
        return std::unexpected(matcher.error());

    std::size_t max_depth = 0;
    if (!options.max_depth.empty()) {
        const char* end = options.max_depth.data() + options.max_depth.size();
        const auto [at, ec] = std::from_chars(options.max_depth.data(), end, max_depth);
        if (ec != std::errc{} || at != end || max_depth < 1 || max_depth > fsr::kMaxPositionDepth)
            return std::unexpected(RequestError::bad_max_depth);
    }

    fsr::Kinds k = fsr::Kinds::files;
    if (kinds.empty() || kinds == "files")
        k = fsr::Kinds::files;
    else if (kinds == "directories")
        k = fsr::Kinds::directories;
    else if (kinds == "both")
        k = fsr::Kinds::both;
    else
        return std::unexpected(RequestError::bad_kinds);

    if (cursor.size() > kMaxRequestCursorBytes)
        return std::unexpected(RequestError::bad_cursor);

    fsr::Query query{std::move(*matcher), k, std::move(*r)};
    query.max_depth = max_depth;
    query.base_dir = std::move(base_dir);
    if (!version.empty()) {
        query.version = fsr::VersionFilter::parse(version);
        if (!query.version)
            return std::unexpected(RequestError::bad_version);
    }
    if (!product.empty()) {
        if (!fsr::valid_product_filter(product))
            return std::unexpected(RequestError::bad_product);
        if (!product_supported)
            return std::unexpected(RequestError::product_unsupported);
        query.product = fsr::fold_ascii(product);
    }
    if (digest) {
        query.sha256 = fsr::fold_ascii(*digest);
        if (query.sha256.size() != 64 || query.sha256.find_first_not_of("0123456789abcdef") != std::string::npos)
            return std::unexpected(RequestError::bad_sha256);
    }
    if ((query.has_filter() || !query.sha256.empty()) && k != fsr::Kinds::files)
        return std::unexpected(RequestError::filter_kinds);

    return Request{std::move(query), std::string(cursor), {}};
}

} // namespace yuzu::file_search
