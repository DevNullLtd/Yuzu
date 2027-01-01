#include <yuzu/agent/plugin_loader.hpp>

#include <yuzu/agent/detached_signature.hpp>

#include <yuzu/agent/file_hash.hpp> // sha256_from_fd / sha256_from_handle (#807, extracted)
#include <yuzu/agent/scoped_fd.hpp>

#include "session_bridge_route.hpp" // session_declarations / validate_session_declarations

#include <spdlog/spdlog.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint> // std::uintmax_t (sha256_file bounded-read counter, used before the #ifdef)
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_set>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")
#define YUZU_DLOPEN(p) LoadLibraryW((p).wstring().c_str())
#define YUZU_DLSYM(h, s) GetProcAddress(static_cast<HMODULE>(h), s)
#define YUZU_DLCLOSE(h) FreeLibrary(static_cast<HMODULE>(h))
#define YUZU_SO_EXT ".dll"
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#define YUZU_DLOPEN(p) dlopen((p).c_str(), RTLD_LAZY | RTLD_LOCAL)
#define YUZU_DLSYM(h, s) dlsym(h, s)
#define YUZU_DLCLOSE(h) dlclose(h)
#ifdef __APPLE__
#define YUZU_SO_EXT ".dylib"
#else
#define YUZU_SO_EXT ".so"
#endif
#endif

// pem.h must come before cms.h so the PEM_*_CMS macros are declared
// (cms.h gates them on OPENSSL_PEM_H).
#include <openssl/evp.h>
#include <openssl/x509_vfy.h>

namespace yuzu::agent {

// ── SHA-256 file hashing ─────────────────────────────────────────────────────

std::string sha256_file(const std::filesystem::path& path, std::size_t max_bytes) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        spdlog::error("sha256_file: cannot open {}", path.string());
        return {};
    }

    constexpr size_t kBufSize = 64 * 1024;
    char buf[kBufSize];
    constexpr size_t kDigestLen = 32;
    unsigned char digest[kDigestLen]{};
    std::uintmax_t hashed_total = 0; // bounded-read guard against max_bytes

#ifdef _WIN32
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)))
        return {};

    DWORD obj_size = 0, data_len = 0;
    BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_size), sizeof(DWORD),
                      &data_len, 0);
    std::vector<unsigned char> hash_obj(obj_size);
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, hash_obj.data(),
                                         static_cast<ULONG>(hash_obj.size()), nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return {};
    }

    while (f.read(buf, kBufSize) || f.gcount() > 0) {
        hashed_total += static_cast<std::uintmax_t>(f.gcount());
        if (hashed_total > max_bytes) { // exceeds the read cap — refuse (oversize)
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(alg, 0);
            return {};
        }
        if (!BCRYPT_SUCCESS(BCryptHashData(hash, reinterpret_cast<PUCHAR>(buf),
                                           static_cast<ULONG>(f.gcount()), 0))) {
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(alg, 0);
            return {};
        }
        if (f.eof())
            break;
    }

    bool ok = BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, kDigestLen, 0));
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok)
        return {};
#else
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        if (ctx)
            EVP_MD_CTX_free(ctx);
        return {};
    }

    while (f.read(buf, kBufSize) || f.gcount() > 0) {
        hashed_total += static_cast<std::uintmax_t>(f.gcount());
        if (hashed_total > max_bytes) { // exceeds the read cap — refuse (oversize)
            EVP_MD_CTX_free(ctx);
            return {};
        }
        EVP_DigestUpdate(ctx, buf, static_cast<size_t>(f.gcount()));
        if (f.eof())
            break;
    }

    unsigned int out_len = 0;
    bool ok = EVP_DigestFinal_ex(ctx, digest, &out_len) == 1 && out_len == kDigestLen;
    EVP_MD_CTX_free(ctx);
    if (!ok)
        return {};
#endif

    static constexpr char kHex[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(kDigestLen * 2);
    for (size_t i = 0; i < kDigestLen; ++i) {
        hex.push_back(kHex[digest[i] >> 4]);
        hex.push_back(kHex[digest[i] & 0x0F]);
    }
    return hex;
}

// ── Plugin code-signing verification ─────────────────────────────────────────
//
// Wire format:
//   * Signature file lives at `<plugin-path>.sig` (e.g. chargen.so.sig).
//   * Content is a PEM-armoured CMS detached signature, exactly what
//     `openssl cms -sign -binary -nodetach=false -outform PEM` produces.
//   * Trust anchor is a PEM file with one or more X.509 root/intermediate
//     certificates the operator chooses to trust. The bundle is
//     deployment-format-agnostic — it can hold a public CA root, an
//     internal-CA root, or (when shipped) the Yuzu self-managed CA root.
//
// What the verifier checks: CMS_verify with X509_V_FLAG inherits from the
// store. The store is built fresh per scan() call from the trust bundle.
// CMS_verify validates the embedded signing cert chain, the signature over
// the plugin file bytes, and basic cert validity (notBefore/notAfter,
// signature alg sanity). It does *not* fetch CRLs by default — CRL/OCSP
// integration is a future enhancement (issue follow-up).
//
// What the verifier does *not* claim: it does not bind the signature to
// the plugin filename. That binding is provided by the existing allowlist
// (which maps filename → expected SHA-256 of file content). When both
// allowlist and signature are enforced, an attacker cannot cross-replay
// signatures because: stolen-sig-on-different-file → CMS_verify fails
// (digest mismatch); stolen-sig-on-renamed-original → allowlist filename
// mismatch.

namespace {

// The signature of `plugin_path`, checked over `artifact_fd` (the loader's held descriptor) or, with -1, over
// the path. The signature itself is read from `<plugin_path>.sig` either way.
std::optional<std::string> verify_signature_of(const std::filesystem::path& plugin_path, int artifact_fd,
                                               const std::filesystem::path& trust_bundle_path) {
    auto sig_path = plugin_path;
    sig_path += ".sig";

    std::error_code ec;
    if (!std::filesystem::exists(sig_path, ec)) {
        return std::string{kSignatureMissingReason};
    }

    // Read the detached signature into memory and hand it to the shared
    // verifier. The verifier takes a buffer rather than a path because the OTA
    // update path (#416/#3807) receives its signature over the wire; the CMS
    // policy, the codeSigning-EKU purpose and the flag ban all live there now,
    // so the two callers cannot drift apart.
    // BOUNDED. The lift replaced a streaming BIO_new_file with a whole-file read,
    // which dropped the implicit bound the stream gave us: a plugin directory is
    // root-owned, but a .sig symlinked at /dev/zero would otherwise be read until
    // memory ran out. A detached CMS signature is a few KB; the server side caps
    // the equivalent OTA sidecar at the same order.
    std::error_code sig_sz_ec;
    const auto sig_size = std::filesystem::file_size(sig_path, sig_sz_ec);
    if (sig_sz_ec || sig_size > kMaxSignatureBytes) {
        return std::string{kSignatureInvalidReason} + ": signature file unusable or too large";
    }
    std::ifstream sig_in(sig_path, std::ios::binary);
    if (!sig_in) {
        return std::string{kSignatureInvalidReason} + ": cannot open signature file";
    }
    const std::string sig_pem((std::istreambuf_iterator<char>(sig_in)),
                              std::istreambuf_iterator<char>());

    auto err = artifact_fd >= 0 ? verify_detached_cms_fd(artifact_fd, sig_pem, trust_bundle_path)
                                : verify_detached_cms(plugin_path, sig_pem, trust_bundle_path);
    if (!err)
        return std::nullopt; // verified

    // An unreadable trust bundle (#5249's kBundleUnreadable) stays an
    // "untrusted" refusal here, exactly as before that kind existed: the plugin
    // reason set is unchanged, and the detail string names the bundle fault.
    const std::string_view prefix =
        err->kind == CmsFailure::kInvalid ? kSignatureInvalidReason : kSignatureUntrustedReason;
    return std::string{prefix} + ": " + err->detail;
}

} // namespace

std::optional<std::string> verify_plugin_signature(const std::filesystem::path& plugin_path,
                                                   const std::filesystem::path& trust_bundle_path) {
    return verify_signature_of(plugin_path, -1, trust_bundle_path);
}

PluginAllowlistLoad load_plugin_allowlist(const std::filesystem::path& allowlist_path) {
    PluginAllowlistLoad out;
    if (allowlist_path.empty())
        return out; // NotConfigured

    // error_code overloads only: the throwing exists() raised filesystem_error on a
    // permission fault in a parent directory, which escaped run() as a crash.
    std::error_code ec;
    const auto st = std::filesystem::status(allowlist_path, ec);
    if (st.type() == std::filesystem::file_type::not_found) {
        out.status = AllowlistStatus::Missing;
        out.detail = "file not found";
        return out;
    }
    if (ec || st.type() != std::filesystem::file_type::regular) {
        out.status = AllowlistStatus::Unreadable;
        out.detail = ec ? ec.message() : "not a regular file";
        return out;
    }

    std::ifstream f(allowlist_path);
    if (!f) {
        out.status = AllowlistStatus::Unreadable;
        out.detail = "cannot open file";
        return out;
    }

    auto& result = out.entries;
    std::string line;
    int lineno = 0;
    while (std::getline(f, line)) {
        ++lineno;
        // A UTF-8 BOM (Windows editors / PowerShell) would otherwise glue itself to the first
        // hash, so the first real entry fails the shape check and its plugin is refused.
        if (lineno == 1 && line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
            static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF)
            line.erase(0, 3);
        if (!line.empty() && line.back() == '\r')
            line.pop_back(); // CRLF file
        if (line.empty() || line[0] == '#')
            continue;
        // Format: "hash  filename" or "hash filename" (sha256sum compatible)
        std::istringstream iss(line);
        std::string hash, filename;
        if (!(iss >> hash >> filename)) {
            spdlog::warn("Allowlist line {} malformed, skipping: {}", lineno, line);
            continue;
        }
        // sha256sum "binary mode" marks the filename with a leading '*'.
        if (!filename.empty() && filename.front() == '*')
            filename.erase(0, 1);
        // Normalize hash to lowercase
        for (auto& c : hash)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        // A SHA-256 is exactly 64 hex digits. Anything else (a wrong-format file, a different
        // digest, junk) can never match a plugin, so it is NOT an entry: counting it would turn
        // a bad file into "enforcement on, every plugin refused, agent healthy with no plugins".
        const bool hex64 = hash.size() == 64 &&
                           std::all_of(hash.begin(), hash.end(), [](unsigned char c) {
                               return std::isxdigit(c) != 0;
                           });
        if (!hex64 || filename.empty()) {
            spdlog::warn("Allowlist line {} is not '<64-hex sha256>  <filename>', skipping", lineno);
            continue;
        }
        // Strip path prefix if present — match on filename only
        auto fname = std::filesystem::path(filename).filename().string();
        if (fname.empty()) {
            spdlog::warn("Allowlist line {} names no file, skipping", lineno);
            continue;
        }
        result[fname] = hash;
        spdlog::debug("Allowlist entry: {} -> {}", fname, hash);
    }
    if (f.bad()) {
        // A mid-read I/O fault: a truncated map must not enforce as if it were complete.
        out.status = AllowlistStatus::Unreadable;
        out.detail = "read error";
        out.entries.clear();
        return out;
    }

    if (result.empty()) {
        out.status = AllowlistStatus::NoValidEntries;
        out.detail = "no valid entries (empty, comments only, or every line malformed)";
        return out;
    }
    out.status = AllowlistStatus::Loaded;
    spdlog::info("Loaded {} plugin allowlist entries from {}", result.size(),
                 allowlist_path.string());
    return out;
}

std::optional<std::string> evaluate_allowlist_startup(const std::filesystem::path& configured_path,
                                                      const PluginAllowlistLoad& load) {
    if (configured_path.empty())
        return std::nullopt; // not configured: nothing to enforce
    if (load.status == AllowlistStatus::Loaded && !load.entries.empty())
        return std::nullopt;
    const char* cause = "no valid entries";
    switch (load.status) {
    case AllowlistStatus::Missing:
        cause = "file is missing";
        break;
    case AllowlistStatus::Unreadable:
        cause = "file is unreadable";
        break;
    case AllowlistStatus::NoValidEntries:
        cause = "file has no valid entries";
        break;
    default:
        break;
    }
    std::string reason = "--plugin-allowlist '" + configured_path.string() + "' is configured but " +
                         cause;
    if (!load.detail.empty())
        reason += " (" + load.detail + ")";
    return reason;
}

// ── PluginHandle ──────────────────────────────────────────────────────────────

// #2204 / plugin B2 — single source of truth for the ABI-gate on
// action_descriptor_count: action_descriptors/action_descriptor_count exist
// ONLY at ABI v4+ (sdk/include/yuzu/plugin.h). An ABI<4 plugin's actual
// in-memory descriptor (tests/fixtures/abi3/plugin_abi3.h is the frozen,
// real-world proof) ends at sdk_version — reading action_descriptor_count
// off it is not merely wrong data, it is a read past the end of the real
// allocation. Kept as the one place that computes this value (PluginHandle::
// load()'s diagnostic log line below calls it) so nothing can silently read
// the raw field instead. No public header — tests/unit/
// test_capability_descriptor.cpp forward-declares it directly, the same
// convention agents/core/src/agent.cpp uses for
// derive_effective_result_status()/dispatch_with_capture().
YUZU_EXPORT std::size_t gated_action_descriptor_count(const YuzuPluginDescriptor* desc) {
    return (desc->abi_version >= 4) ? desc->action_descriptor_count : 0;
}

PluginHandle::PluginHandle(PluginHandle&& o) noexcept
    : handle_{o.handle_}, descriptor_{o.descriptor_}, path_{std::move(o.path_)},
      source_path_{std::move(o.source_path_)}, sha256_{std::move(o.sha256_)} {
    o.handle_ = nullptr;
    o.descriptor_ = nullptr;
}

PluginHandle& PluginHandle::operator=(PluginHandle&& o) noexcept {
    if (this != &o) {
        if (handle_)
            YUZU_DLCLOSE(handle_);
        handle_ = o.handle_;
        descriptor_ = o.descriptor_;
        path_ = std::move(o.path_);
        source_path_ = std::move(o.source_path_);
        sha256_ = std::move(o.sha256_);
        o.handle_ = nullptr;
        o.descriptor_ = nullptr;
    }
    return *this;
}

PluginHandle::~PluginHandle() {
    if (handle_) {
        spdlog::debug("Unloading plugin: {}", path_);
        YUZU_DLCLOSE(handle_);
    }
}

std::expected<PluginHandle, LoadError> PluginHandle::load(const std::filesystem::path& so_path) {
    return load_via(so_path, so_path, /*never_unmap=*/false);
}

std::expected<PluginHandle, LoadError>
PluginHandle::load_via(const std::filesystem::path& so_path,
                       const std::filesystem::path& dlopen_path, bool never_unmap) {
    spdlog::debug("Loading plugin: {}", so_path.string());

#ifdef _WIN32
    (void)never_unmap; // a library held by a handle is not unmapped under its users here
    void* handle = YUZU_DLOPEN(dlopen_path);
#else
    void* handle =
        dlopen(dlopen_path.c_str(), RTLD_LAZY | RTLD_LOCAL | (never_unmap ? RTLD_NODELETE : 0));
#endif
    if (!handle) {
#ifdef _WIN32
        auto err = GetLastError();
        return std::unexpected(
            LoadError{so_path.string(), "LoadLibrary failed with error " + std::to_string(err)});
#else
        return std::unexpected(LoadError{so_path.string(), dlerror()});
#endif
    }

    auto* sym =
        reinterpret_cast<yuzu_plugin_descriptor_fn>(YUZU_DLSYM(handle, "yuzu_plugin_descriptor"));
    if (!sym) {
        YUZU_DLCLOSE(handle);
        return std::unexpected(
            LoadError{so_path.string(), "missing export 'yuzu_plugin_descriptor'"});
    }

    const YuzuPluginDescriptor* desc = sym();
    if (!desc) {
        YUZU_DLCLOSE(handle);
        return std::unexpected(
            LoadError{so_path.string(), "yuzu_plugin_descriptor() returned null"});
    }

    if (desc->abi_version < YUZU_PLUGIN_ABI_VERSION_MIN ||
        desc->abi_version > YUZU_PLUGIN_ABI_VERSION) {
        YUZU_DLCLOSE(handle);
        return std::unexpected(LoadError{
            so_path.string(), "ABI version mismatch: plugin=" + std::to_string(desc->abi_version) +
                                  " host_range=[" + std::to_string(YUZU_PLUGIN_ABI_VERSION_MIN) +
                                  "," + std::to_string(YUZU_PLUGIN_ABI_VERSION) + "]"});
    }

    // ABI v3+ includes sdk_version for diagnostics
    const char* sdk_ver =
        (desc->abi_version >= 3 && desc->sdk_version) ? desc->sdk_version : "unknown";
    // ABI v4+ includes per-action capability declarations (#2204); ABI<4
    // plugins (or an ABI4 plugin that simply never populated the array)
    // report 0 here, which the capability-matrix generator reads as
    // "undeclared" for every action rather than an error.
    const std::size_t action_descriptor_count = gated_action_descriptor_count(desc);
    spdlog::info("Loaded plugin '{}' v{} (ABI={}, SDK={}, capability declarations={})", desc->name,
                 desc->version, desc->abi_version, sdk_ver, action_descriptor_count);

    PluginHandle ph;
    ph.handle_ = handle;
    ph.descriptor_ = desc;
    ph.path_ = so_path.string();
    ph.source_path_ = so_path;
    return ph;
}

// ── PluginLoader ──────────────────────────────────────────────────────────────

// W2.2 / #807 follow-up — glibc dlopen path cache.
//
// The /proc/self/fd/N path that the Linux branch passes to dlopen is
// CACHED by glibc keyed on the path string. If we close the fd at
// end-of-file and the next file's open() recycles the
// number (almost always true — fd allocation is lowest-available),
// every subsequent dlopen of /proc/self/fd/<reused-number> returns
// the FIRST plugin's cached handle. Symptom: every plugin's
// descriptor reports the name of the FIRST plugin loaded.
//
// Fix: stash each per-plugin fd into a vector with the scope of the
// whole load pass (one scan() or load_listed() call), so fd numbers don't
// recycle within it and each /proc/self/fd/N stays unique while glibc
// resolves the path. Closed when the pass ends; the dlopen()-mapped .so
// stays loaded independently. A process makes one load pass.
struct PluginLoader::LoadState {
    std::unordered_set<std::string> seen_names;
    std::vector<int> linux_fd_keepalive; // Linux only
#ifndef _WIN32
    // macOS held-descriptor load: the descriptors a pass has loaded through, kept for the same
    // reason as the Linux keepalive (a recycled fd number must not name a loaded file's path).
    std::vector<ScopedFd> held_fds;
#endif
    /// Set by load_listed only: the images it loads are never unmapped (macOS).
    bool never_unmap{false};
    const std::function<void()>* after_hash{nullptr}; ///< the _for_test entries: runs after the hash check

#ifdef __linux__
    LoadState() = default;
    LoadState(const LoadState&) = delete;
    LoadState& operator=(const LoadState&) = delete;
    ~LoadState() {
        // Plugins are all dlopen'd and the dynamic linker has its own
        // mapping for each .so — safe to release the keepalive fds now.
        // No further dlopen of /proc/self/fd/N is issued after the pass.
        for (int fd : linux_fd_keepalive) {
            if (fd >= 0)
                ::close(fd);
        }
    }
#endif
};

void PluginLoader::load_file(const std::filesystem::path& file,
                             const std::unordered_map<std::string, std::string>* allowlist,
                             const PluginSigningPolicy& signing, LoadState& state,
                             ScanResult& result) {
    // W2.2 / #807: pin the inode by opening ONCE.
    //
    // POSIX: open with O_NOFOLLOW + O_CLOEXEC. The previous flow
    //   sha256_file(path) → is_symlink(path) → dlopen(path)
    // did three independent path resolutions, each racy against a writer
    // in the plugin directory. We now hash via the held fd, and on Linux
    // load via `/proc/self/fd/N` so dlopen sees the same inode the hash
    // covered. On macOS the load goes through `/dev/fd/N` the same way.
    //
    // Windows (cross-platform-debt closure): CreateFileW with
    // FILE_SHARE_READ only (no SHARE_WRITE, no SHARE_DELETE) — while we
    // hold the handle nothing can write to, delete, or rename our file,
    // so the directory entry at this path cannot be re-pointed at a
    // different inode. LoadLibraryW(path) therefore loads the same inode
    // we hashed. FILE_FLAG_OPEN_REPARSE_POINT opens reparse points raw
    // (matching POSIX O_NOFOLLOW) so we can refuse symlinks/junctions
    // via the reparse-point attribute check.
#ifdef _WIN32
    struct ScopedHandle {
        HANDLE h = INVALID_HANDLE_VALUE;
        ScopedHandle() = default;
        ~ScopedHandle() {
            if (h != INVALID_HANDLE_VALUE)
                CloseHandle(h);
        }
        ScopedHandle(const ScopedHandle&) = delete;
        ScopedHandle& operator=(const ScopedHandle&) = delete;
        ScopedHandle(ScopedHandle&&) = delete;
        ScopedHandle& operator=(ScopedHandle&&) = delete;
    } guard;
    guard.h = CreateFileW(file.wstring().c_str(), GENERIC_READ,
                          FILE_SHARE_READ, // path-swap blocked while held
                          nullptr, OPEN_EXISTING,
                          FILE_FLAG_OPEN_REPARSE_POINT, // don't follow symlinks
                          nullptr);
    if (guard.h == INVALID_HANDLE_VALUE) {
        auto err = GetLastError();
        spdlog::error("Plugin {} CreateFileW failed: {}", file.string(), err);
        result.errors.push_back(LoadError{
            file.string(), "CreateFileW failed with error " + std::to_string(err)});
        return;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(guard.h, &info)) {
        auto err = GetLastError();
        spdlog::error("Plugin {} GetFileInformationByHandle failed: {}", file.string(),
                      err);
        result.errors.push_back(
            LoadError{file.string(),
                      "GetFileInformationByHandle failed with error " + std::to_string(err)});
        return;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        spdlog::warn("Plugin {} is a reparse point (symlink/junction) — skipping",
                     file.string());
        result.errors.push_back(
            LoadError{file.string(), "symlinks not allowed in plugin directory"});
        return;
    }
#else
    struct ScopedFd {
        int fd = -1;
        ~ScopedFd() {
            if (fd >= 0)
                ::close(fd);
        }
    } guard;
    guard.fd = ::open(file.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (guard.fd < 0) {
        if (errno == ELOOP) {
            spdlog::warn("Plugin {} is a symlink — skipping", file.string());
            result.errors.push_back(
                LoadError{file.string(), "symlinks not allowed in plugin directory"});
        } else {
            spdlog::error("Plugin {} open failed: {}", file.string(),
                          std::strerror(errno));
            result.errors.push_back(LoadError{
                file.string(), std::string{"open failed: "} + std::strerror(errno)});
        }
        return;
    }
#endif

    // Allowlist verification: hash the file BEFORE dlopen (on POSIX,
    // hash from the fd we already hold, so the swap-after-hash TOCTOU
    // is closed).
    if (allowlist != nullptr) {
        auto fname = file.filename().string();
        auto it = allowlist->find(fname);
        if (it == allowlist->end()) {
            spdlog::warn("Plugin {} not in allowlist — skipping", fname);
            result.errors.push_back(
                LoadError{file.string(), "not in plugin allowlist"});
            return;
        }

#ifdef _WIN32
        auto actual_hash = sha256_from_handle(guard.h);
#else
        auto actual_hash = sha256_from_fd(guard.fd);
#endif
        if (actual_hash.empty()) {
            result.errors.push_back(
                LoadError{file.string(), "failed to compute SHA-256 hash"});
            return;
        }

        if (actual_hash != it->second) {
            spdlog::error("Plugin {} hash mismatch: expected={}, actual={}", fname, it->second,
                          actual_hash);
            result.errors.push_back(LoadError{file.string(),
                                              "SHA-256 hash mismatch (expected " + it->second +
                                                  ", got " + actual_hash + ")"});
            return;
        }
        spdlog::debug("Plugin {} hash verified: {}", fname, actual_hash);
    }

    if (state.after_hash != nullptr && *state.after_hash)
        (*state.after_hash)();

    // Code-signing verification — runs after allowlist (cheap-fail-first)
    // and before dlopen so a malformed/sig-bad library is never mapped.
    // Two-mode contract:
    //   * require_signature=true  → no sig OR bad sig = reject
    //   * require_signature=false → no sig is allowed (transitional);
    //     a sig file present must still verify or the plugin is
    //     rejected (defence against attacker-supplied malicious .sig).
    //
    // POSIX: the check reads the held descriptor, so it covers the file the hash read
    // and the load maps, whatever the path names by then. Windows: it reads the path,
    // which the share-restricted handle keeps on the held file.
    if (signing.enabled()) {
        auto sig_path = file;
        sig_path += ".sig";
        const bool sig_present = std::filesystem::exists(sig_path);
        if (!sig_present && !signing.require_signature) {
            spdlog::debug("Plugin {} has no signature (require=false), allowing",
                          file.filename().string());
        } else {
#ifdef _WIN32
            auto err = verify_plugin_signature(file, signing.trust_bundle_path);
#else
            auto err = verify_signature_of(file, guard.fd, signing.trust_bundle_path);
#endif
            if (err) {
                spdlog::error("Plugin {} signature rejected: {}", file.string(), *err);
                result.errors.push_back(LoadError{file.string(), std::move(*err)});
                return;
            }
            spdlog::info("Plugin {} signature verified", file.filename().string());
        }
    }

#ifndef _WIN32
    const int held_fd = guard.fd; // stays open until this function returns, or in the keepalive
#endif

#ifdef _WIN32
    // Symlinks were refused at handle-open time via FILE_FLAG_OPEN_REPARSE_POINT
    // + FILE_ATTRIBUTE_REPARSE_POINT check — no separate is_symlink stat
    // needed (and using one would re-introduce a path resolution race).
    // LoadLibraryW(path) is safe here even though it is path-based: the
    // FILE_SHARE_READ-only handle we still hold in `guard` prevents any
    // other party from writing to, deleting, or renaming our file, so the
    // directory entry at this path cannot be re-pointed at a different
    // inode while LoadLibrary resolves it.
    auto loaded = PluginHandle::load(file);
#elif defined(__linux__)
    // Linux: load via /proc/self/fd/N — the kernel resolves this to the
    // open file description we hold, so the same inode the hash covered
    // is the one dlopen maps. Full TOCTOU close.
    //
    // After dlopen, transfer fd ownership to the pass-scoped keepalive
    // vector so the fd number does NOT recycle into the next file's open
    // (see LoadState above for the glibc-path-cache rationale). guard.fd
    // is set to -1 to disarm this call's ScopedFd destructor.
    std::filesystem::path fd_path{"/proc/self/fd/"};
    fd_path += std::to_string(guard.fd);
    auto loaded = PluginHandle::load(fd_path);
    state.linux_fd_keepalive.push_back(guard.fd);
    guard.fd = -1;
#else
    // macOS: no /proc/self/fd, but dyld loads `/dev/fd/N` from the held inode.
    //
    // scan() and load_listed() both load through the descriptor the hash was taken from, so a
    // swap of the path after the hash check loads nothing else; there is no fallback to the path,
    // and a failed load is a LoadError. A rewrite of the held file in place is still seen by the
    // load (docs/darwin-compat.md). A listed image is never unmapped: the session helper's plugin
    // queues blocks to the main queue and owns AppKit objects that the main thread may run or
    // release after the plugin's shutdown call.
    std::filesystem::path fd_path{"/dev/fd/"};
    fd_path += std::to_string(guard.fd);
    auto loaded = PluginHandle::load_via(file, fd_path, state.never_unmap);
    state.held_fds.emplace_back(guard.fd); // the pass owns it from here
    guard.fd = -1;
#endif
    if (loaded) {
        // The descriptor name is plugin-self-declared and crosses the C ABI
        // as a bare `const char*`. Validate it before constructing a
        // std::string_view from it — the string_view(const char*) ctor calls
        // strlen, which is UB on a null pointer that a malformed C plugin
        // could set — and before any reserved-name / dispatch comparison, so
        // a crafted name cannot diverge between this security check and a
        // downstream C-string consumer of descriptor->name (#822).
        const char* raw_name = loaded->descriptor()->name;
        if (raw_name == nullptr || !is_valid_plugin_name(raw_name)) {
            // Do NOT echo raw_name: it may carry NUL/control/newline bytes
            // that would forge log lines or corrupt the error channel. The
            // on-disk entry path is operator-controlled and safe to log.
            spdlog::error("Plugin {} declares an invalid name — rejecting (a "
                          "plugin name must be a non-empty [A-Za-z0-9_] "
                          "identifier of at most {} bytes)",
                          file.string(), kMaxPluginNameLen);
            result.errors.push_back(
                LoadError{file.string(), std::string{kInvalidNameReason}});
            return;
        }
        const std::string_view plugin_name{raw_name};
        if (is_reserved_plugin_name(plugin_name)) {
            // #453: prevent a compromised plugin author from shadowing
            // the Guardian (__guard__) or other reserved dispatch names.
            // The handle destructs here and dlcloses the library.
            spdlog::error("Plugin {} declares reserved name '{}' — rejecting to protect "
                          "internal dispatch",
                          file.string(), plugin_name);
            result.errors.push_back(
                LoadError{file.string(), std::string{kReservedNameReason} + ": '" +
                                                     std::string{plugin_name} + "'"});
            return;
        }
        if (is_retired_plugin_name(plugin_name)) {
            // Pre-rename install guard (kept while a stale tar plugin can still exist): a stale
            // pre-rename plugin beside the renamed one must not load. The handle destructs
            // here and dlcloses the library.
            spdlog::error("Plugin {} declares the retired pre-rename name '{}' - rejecting; "
                          "install the renamed plugin and remove this file",
                          file.string(), plugin_name);
            result.errors.push_back(
                LoadError{file.string(), std::string{kRetiredNameReason} + ": '" +
                                                     std::string{plugin_name} + "'"});
            return;
        }
        if (const auto invalid = validate_session_declarations(loaded->descriptor())) {
            // The detail is one of a fixed set of strings: nothing the plugin supplied is echoed.
            spdlog::error("Plugin {} has an invalid session declaration ({}) — rejecting",
                          file.string(), *invalid);
            result.errors.push_back(LoadError{
                file.string(), std::string{kInvalidSessionDeclarationReason} + ": " + *invalid});
            return;
        }
        if (!state.seen_names.insert(std::string{plugin_name}).second) {
            // The handle destructs here and dlcloses the library (first file wins).
            spdlog::warn("Plugin {} declares name '{}' already loaded from another file in "
                         "this scan — rejecting (first file wins)",
                         file.string(), plugin_name);
            result.errors.push_back(
                LoadError{file.string(), std::string{kDuplicateNameReason} + ": '" +
                                                     std::string{plugin_name} + "'"});
            return;
        }
        // Log with the on-disk entry path, not loaded->path(): on Linux
        // the latter is `/proc/self/fd/N` (our race-free dlopen handle)
        // which is useless in operator logs.
        spdlog::info("Loaded plugin: {} v{} from {}", loaded->descriptor()->name,
                     loaded->descriptor()->version, file.string());
        std::error_code abs_ec;
        const auto on_disk = std::filesystem::absolute(file, abs_ec);
        loaded->source_path_ = abs_ec ? file : on_disk;
        if (has_host_session_entry(session_declarations(loaded->descriptor()))) {
            // Hashed under the handle held since before the load: what the session helper must
            // find on disk. An empty hash is never listed to a helper.
#ifdef _WIN32
            loaded->sha256_ = sha256_from_handle(guard.h);
#else
            loaded->sha256_ = sha256_from_fd(held_fd);
#endif
            if (loaded->sha256_.empty())
                spdlog::warn("Plugin {} could not be hashed: its session actions will not be "
                             "reachable",
                             file.string());
        }
        result.loaded.push_back(std::move(*loaded));
    } else {
        spdlog::error("Failed to load plugin {}: {}", file.string(),
                      loaded.error().reason);
        // Rewrite the error path to the on-disk entry path so the
        // operator-visible error string isn't `/proc/self/fd/N`.
        loaded.error().path = file.string();
        result.errors.push_back(std::move(loaded.error()));
    }
}

PluginLoader::ScanResult
PluginLoader::scan(const std::filesystem::path& plugin_dir,
                   const std::unordered_map<std::string, std::string>& allowlist,
                   const PluginSigningPolicy& signing, bool allowlist_required) {
    return scan_hooked(plugin_dir, allowlist, signing, allowlist_required, nullptr);
}

PluginLoader::ScanResult
PluginLoader::scan_for_test(const std::filesystem::path& plugin_dir,
                            const std::unordered_map<std::string, std::string>& allowlist,
                            const PluginSigningPolicy& signing,
                            const std::function<void()>& after_hash) {
    return scan_hooked(plugin_dir, allowlist, signing, false, &after_hash);
}

PluginLoader::ScanResult
PluginLoader::scan_hooked(const std::filesystem::path& plugin_dir,
                          const std::unordered_map<std::string, std::string>& allowlist,
                          const PluginSigningPolicy& signing, bool allowlist_required,
                          const std::function<void()>* after_hash) {
    ScanResult result;

    if (!std::filesystem::is_directory(plugin_dir)) {
        spdlog::warn("Plugin directory does not exist: {}", plugin_dir.string());
        return result;
    }

    const bool enforce_allowlist = allowlist_required || !allowlist.empty();
    if (enforce_allowlist) {
        spdlog::info("Plugin allowlist enforcement active ({} entries)", allowlist.size());
    }
    if (signing.enabled()) {
        spdlog::info("Plugin code-signing enforcement active (trust bundle '{}', require={})",
                     signing.trust_bundle_path.string(), signing.require_signature);
    }

    LoadState state;
    state.after_hash = after_hash;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(plugin_dir)) {
        if (!entry.is_regular_file())
            continue;
        if (entry.path().extension() != YUZU_SO_EXT)
            continue;
        load_file(entry.path(), enforce_allowlist ? &allowlist : nullptr, signing, state, result);
    }

    return result;
}

PluginLoader::ScanResult PluginLoader::load_listed(std::span<const ListedPlugin> listed) {
    return load_listed_hooked(listed, nullptr);
}

PluginLoader::ScanResult
PluginLoader::load_listed_for_test(std::span<const ListedPlugin> listed,
                                   const std::function<void()>& after_hash) {
    return load_listed_hooked(listed, &after_hash);
}

PluginLoader::ScanResult
PluginLoader::load_listed_hooked(std::span<const ListedPlugin> listed,
                                 const std::function<void()>* after_hash) {
    ScanResult result;
    LoadState state;
    state.never_unmap = true;
    state.after_hash = after_hash;
    for (const auto& item : listed) {
        std::error_code ec;
        if (!item.path.is_absolute() || item.path.extension() != YUZU_SO_EXT) {
            result.errors.push_back(
                LoadError{item.path.string(),
                          "a listed plugin path must be absolute and end in " YUZU_SO_EXT});
            continue;
        }
        if (!std::filesystem::is_regular_file(item.path, ec)) {
            result.errors.push_back(
                LoadError{item.path.string(), "listed plugin is not a regular file"});
            continue;
        }
        // The listed hash is a one-entry allowlist: checked under the held handle, before the load.
        const std::unordered_map<std::string, std::string> expected{
            {item.path.filename().string(), item.sha256}};
        load_file(item.path, &expected, PluginSigningPolicy{}, state, result);
    }
    return result;
}

} // namespace yuzu::agent
