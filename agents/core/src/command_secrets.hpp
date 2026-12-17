#pragma once

/// @file command_secrets.hpp
/// The agent side of per-command secret delivery (ADR-3011).
///
/// A command may arrive with `DeliveredSecret`s. The read loop moves them into ONE owner,
/// `CommandSecrets`, wipes and clears the protobuf field, and the execute task installs the owner
/// for the plugin call only (`ScopedCommandSecrets`). `yuzu_ctx_get_secret` answers from that
/// scope through `current_command_secret`, and only for the plugin the command was dispatched to.
///
/// Nothing here logs, stores or persists a value. The pointer `current_command_secret` returns is
/// valid until the scope ends (the plugin's `execute` returns), on the installing thread only.
/// Cleansing is best effort: gRPC and protobuf internals are outside this owner's reach.

#include <yuzu/plugin.h> // YUZU_EXPORT
#include <yuzu/secure_zero.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::agent {

/// One size answer for both sides: the server store caps a secret at 64 KiB too.
inline constexpr std::size_t kMaxCommandSecrets = 16;
inline constexpr std::size_t kMaxCommandSecretKeyBytes = 128;
inline constexpr std::size_t kMaxCommandSecretValueBytes = 64 * 1024;

/// Owns the secrets of one command; wipes every value on destruction. Move-only.
class CommandSecrets {
public:
    CommandSecrets() = default;
    CommandSecrets(const CommandSecrets&) = delete;
    CommandSecrets& operator=(const CommandSecrets&) = delete;
    CommandSecrets(CommandSecrets&& o) noexcept : items_(std::move(o.items_)) { o.items_.clear(); }
    CommandSecrets& operator=(CommandSecrets&& o) noexcept {
        if (this != &o) {
            wipe();
            items_ = std::move(o.items_);
            o.items_.clear();
        }
        return *this;
    }
    ~CommandSecrets() { zero(); }

    /// Copies `value` into the bag, then zeroes the source: a move would not (a short string is
    /// copied by a move, leaving the plaintext behind).
    void add(std::string_view key, std::string& value) {
        // Reserve the whole cap before the first add: vector growth MOVES the earlier pairs, and a
        // moved short string leaves its plaintext in the freed block, past any wipe.
        items_.reserve(kMaxCommandSecrets);
        items_.emplace_back(std::string(key), value);
        yuzu::secure_zero(value);
    }

    /// The value of the FIRST secret named `key`, NUL-terminated; nullptr when none. Exact match,
    /// never a fallback to another key.
    [[nodiscard]] const char* find(std::string_view key) const noexcept {
        for (const auto& [k, v] : items_)
            if (k == key)
                return v.c_str();
        return nullptr;
    }

    [[nodiscard]] bool empty() const noexcept { return items_.empty(); }

    /// Zeroes every value in place. The entries stay, with their capacity, so a test can observe
    /// the bytes; a zeroed entry reads as an empty string, so use `wipe()` when done.
    void zero() noexcept {
        for (auto& [k, v] : items_)
            yuzu::secure_zero(v);
    }

    /// Zeroes every value, then drops the entries.
    void wipe() noexcept {
        zero();
        items_.clear();
    }

private:
    std::vector<std::pair<std::string, std::string>> items_;
};

/// Wipes `secrets` (when not null) when it goes out of scope, however the scope is left: a
/// return, a throw, an early exit. The owner of a command's bag installs one so no path can skip
/// the wipe. Not copyable, not movable.
class WipeCommandSecretsOnExit {
public:
    explicit WipeCommandSecretsOnExit(CommandSecrets* secrets) noexcept : secrets_(secrets) {}
    WipeCommandSecretsOnExit(const WipeCommandSecretsOnExit&) = delete;
    WipeCommandSecretsOnExit& operator=(const WipeCommandSecretsOnExit&) = delete;
    ~WipeCommandSecretsOnExit() {
        if (secrets_ != nullptr)
            secrets_->wipe();
    }

private:
    CommandSecrets* secrets_;
};

/// Judges one delivered secret: a non-empty key of at most 128 bytes, no NUL in key or value
/// (the plugin reads both as C strings), a value of at most 64 KiB.
[[nodiscard]] inline bool command_secret_well_formed(std::string_view key,
                                                     std::string_view value) noexcept {
    return !key.empty() && key.size() <= kMaxCommandSecretKeyBytes &&
           value.size() <= kMaxCommandSecretValueBytes &&
           key.find('\0') == std::string_view::npos && value.find('\0') == std::string_view::npos;
}

/// Moves `msg.secrets()` (a `CommandRequest`) into `out`, then ALWAYS wipes and clears the
/// message field, whatever the verdict and however this function exits (a throw from an add
/// included). Returns false, leaving `out` empty, when there are more than 16 secrets or any one
/// is malformed (the caller refuses the command).
template <typename Msg>
[[nodiscard]] bool take_command_secrets(Msg& msg, CommandSecrets& out) {
    struct CleanseMessage {
        Msg& m;
        ~CleanseMessage() {
            for (int i = 0; i < m.secrets_size(); ++i)
                yuzu::secure_zero(*m.mutable_secrets(i)->mutable_value());
            m.clear_secrets();
        }
    } cleanse{msg};
    bool ok = static_cast<std::size_t>(msg.secrets_size()) <= kMaxCommandSecrets;
    for (int i = 0; ok && i < msg.secrets_size(); ++i) {
        auto* s = msg.mutable_secrets(i);
        if (!command_secret_well_formed(s->key(), s->value())) {
            ok = false;
            break;
        }
        out.add(s->key(), *s->mutable_value());
    }
    if (!ok)
        out.wipe();
    return ok;
}

/// Installs `secrets` for `plugin`'s command on THIS thread until destruction, restoring the
/// previous scope. `secrets` must outlive the scope. Not copyable, not movable.
class YUZU_EXPORT ScopedCommandSecrets {
public:
    ScopedCommandSecrets(std::string_view plugin, const CommandSecrets& secrets);
    ScopedCommandSecrets(const ScopedCommandSecrets&) = delete;
    ScopedCommandSecrets& operator=(const ScopedCommandSecrets&) = delete;
    ~ScopedCommandSecrets();

    /// `key`'s value when this scope was installed for `plugin`; nullptr otherwise.
    [[nodiscard]] const char* lookup(std::string_view plugin, std::string_view key) const noexcept {
        return plugin_ == plugin ? secrets_->find(key) : nullptr;
    }

private:
    std::string plugin_;
    const CommandSecrets* secrets_;
    const ScopedCommandSecrets* prev_;
};

/// The secret named `key` for `plugin`'s current command on this thread; nullptr outside a scope,
/// on another thread, for another plugin, or for an unknown key.
[[nodiscard]] YUZU_EXPORT const char* current_command_secret(std::string_view plugin,
                                                             std::string_view key) noexcept;

} // namespace yuzu::agent
