/**
 * secret_bytes.hpp -- the one owner of secret bytes in agent code: a heap buffer whose destructor wipes its
 * whole capacity before the block is freed.
 *
 * SecretBuffer<Byte> is move-only. There is no small-string storage, so a move hands over the block itself
 * and the capacity that is wiped is the capacity that was allocated. The wipe is written in exactly one
 * place, the destructor: every operation that replaces a block builds the new block, swaps, and lets the old
 * one leave through a temporary's destructor, so no hand-written wipe exists outside a destructor.
 *
 * Copying is explicit: the view constructor copies bytes in, view() reads them out, and nothing converts to
 * std::string, so every plain copy of a secret is visible in a diff.
 *
 * The wipe is a call through a volatile function pointer to memset, which the compiler cannot prove dead.
 * `detail::wiped_hook` is null in production; a test sets it to observe a block after it is zeroed and before
 * it is freed (tests/unit/secret_wipe_probe.hpp). Header-inline state is one copy per image, so a buffer
 * destroyed inside a shared library reads that library's copy.
 *
 * STL only, so every target that includes the bounded reader can include this without a new dependency.
 */
#pragma once

#include <atomic>
#include <cstddef>
#include <cstring>
#include <memory>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

namespace yuzu::shared {

namespace detail {

/// Called with the block and its capacity after the wipe and before the free. Null unless a test sets it.
using WipedHook = void (*)(const void*, std::size_t) noexcept;

inline constinit std::atomic<WipedHook> wiped_hook{nullptr};

/// memset through a volatile function pointer: the compiler cannot elide the call as a dead store.
inline void* (*const volatile zero_fill)(void*, int, std::size_t) = std::memset;

} // namespace detail

template <typename Byte>
class SecretBuffer {
    static_assert(sizeof(Byte) == 1, "SecretBuffer owns single-byte elements");

public:
    using value_type = Byte;
    using View = std::conditional_t<std::is_same_v<Byte, char>, std::string_view, std::span<const Byte>>;

    SecretBuffer() noexcept = default;

    /// `n` bytes, each `fill`.
    explicit SecretBuffer(std::size_t n, Byte fill = Byte{}) : p_(n != 0 ? new Byte[n] : nullptr), size_(n), cap_(n) {
        if (n != 0)
            std::memset(static_cast<void*>(p_.get()), static_cast<int>(fill), n);
    }

    /// Copies `v` into a block this buffer owns.
    explicit SecretBuffer(View v) : SecretBuffer(v.size()) {
        if (!v.empty())
            std::memcpy(static_cast<void*>(p_.get()), v.data(), v.size());
    }

    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;

    SecretBuffer(SecretBuffer&& o) noexcept
        : p_(std::move(o.p_)), size_(std::exchange(o.size_, 0)), cap_(std::exchange(o.cap_, 0)) {}

    /// The target's old block leaves through `tmp`'s destructor.
    SecretBuffer& operator=(SecretBuffer&& o) noexcept {
        SecretBuffer tmp(std::move(o));
        swap(tmp);
        return *this;
    }

    ~SecretBuffer() {
        if (p_) {
            detail::zero_fill(p_.get(), 0, cap_);
            if (const auto h = detail::wiped_hook.load(std::memory_order_relaxed))
                h(p_.get(), cap_);
        }
    }

    void swap(SecretBuffer& o) noexcept {
        p_.swap(o.p_);
        std::swap(size_, o.size_);
        std::swap(cap_, o.cap_);
    }

    [[nodiscard]] Byte* data() noexcept { return p_.get(); }
    [[nodiscard]] const Byte* data() const noexcept { return p_.get(); }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] std::size_t capacity() const noexcept { return cap_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
    [[nodiscard]] Byte* begin() noexcept { return p_.get(); }
    [[nodiscard]] Byte* end() noexcept { return p_.get() + size_; }
    [[nodiscard]] const Byte* begin() const noexcept { return p_.get(); }
    [[nodiscard]] const Byte* end() const noexcept { return p_.get() + size_; }
    [[nodiscard]] Byte& operator[](std::size_t i) noexcept { return p_[i]; }
    [[nodiscard]] const Byte& operator[](std::size_t i) const noexcept { return p_[i]; }
    [[nodiscard]] View view() const noexcept { return View(p_.get(), size_); }

private:
    std::unique_ptr<Byte[]> p_;
    std::size_t size_{0};
    std::size_t cap_{0};
};

/// File and text bytes.
using SecretBytes = SecretBuffer<char>;
/// DER and other binary bytes.
using SecretOctets = SecretBuffer<unsigned char>;

} // namespace yuzu::shared
