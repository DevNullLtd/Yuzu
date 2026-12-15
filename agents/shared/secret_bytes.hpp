/**
 * secret_bytes.hpp -- the owner of the bytes a certificate scan or the tag key custody reads: a heap buffer whose
 * destructor wipes its whole capacity before the block is freed.
 *
 * SecretBuffer<Byte> is move-only. There is no small-string storage, so a move hands over the block itself
 * and the capacity that is wiped is the capacity that was allocated. The wipe is written in exactly one
 * place, the destructor: every operation that replaces a block builds the new block, swaps, and lets the old
 * one leave through a temporary's destructor, so the type writes no wipe outside its destructor.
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
#include <array>
#include <cstddef>
#include <cstring>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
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

/// a + b, or std::length_error when the sum would wrap, before any allocation or state change.
[[nodiscard]] inline std::size_t checked_sum(std::size_t a, std::size_t b) {
    if (b > (std::numeric_limits<std::size_t>::max)() - a)
        throw std::length_error("SecretBuffer: size overflow");
    return a + b;
}

/// The capacity a growth from `cap` to hold `need` bytes allocates: 1.5x, never less than `need`, and `need`
/// itself when 1.5x would wrap.
[[nodiscard]] constexpr std::size_t grown_capacity(std::size_t cap, std::size_t need) noexcept {
    const std::size_t half = cap / 2;
    const std::size_t grown = cap > (std::numeric_limits<std::size_t>::max)() - half ? need : cap + half;
    return grown > need ? grown : need;
}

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

    /// Growth builds a new block, copies, and swaps: the old block leaves through the temporary's destructor, so
    /// it is wiped at its old capacity. A growth that throws (length_error, bad_alloc) leaves this buffer as it was.
    void reserve(std::size_t n) {
        if (n <= cap_)
            return;
        SecretBuffer next = with_capacity(n);
        copy_bytes(next.p_.get(), p_.get(), size_);
        next.size_ = size_;
        swap(next);
    }

    /// New bytes are zero.
    void resize(std::size_t n) {
        if (n > cap_)
            reserve(detail::grown_capacity(cap_, n));
        if (n > size_)
            std::memset(static_cast<void*>(p_.get() + size_), 0, n - size_);
        size_ = n;
    }

    /// `v` may view this buffer's own bytes: it is copied before the old block is released.
    void append(View v) {
        const std::size_t need = detail::checked_sum(size_, v.size());
        if (v.empty())
            return;
        if (need <= cap_) {
            std::memmove(static_cast<void*>(p_.get() + size_), v.data(), v.size());
            size_ = need;
            return;
        }
        SecretBuffer next = with_capacity(detail::grown_capacity(cap_, need));
        copy_bytes(next.p_.get(), p_.get(), size_);
        copy_bytes(next.p_.get() + size_, v.data(), v.size());
        next.size_ = need;
        swap(next);
    }

    void push_back(Byte b) { append(View(&b, 1)); }

    /// Always builds the new block first, so `v` may view this buffer's own bytes.
    void assign(View v) {
        SecretBuffer next(v);
        swap(next);
    }

    /// Empties the buffer and keeps the block: its full capacity is wiped when the buffer is destroyed.
    void clear() noexcept { size_ = 0; }

    /// Compares with memcmp, which stops at the first difference: it is not constant-time, so a MAC or digest check
    /// uses CRYPTO_memcmp or mac_equal instead.
    [[nodiscard]] friend bool operator==(const SecretBuffer& a, const SecretBuffer& b) noexcept {
        return same(a.p_.get(), a.size_, b.p_.get(), b.size_);
    }
    [[nodiscard]] friend bool operator==(const SecretBuffer& a, View v) noexcept {
        return same(a.p_.get(), a.size_, v.data(), v.size());
    }

private:
    [[nodiscard]] static SecretBuffer with_capacity(std::size_t n) {
        SecretBuffer b;
        if (n != 0) {
            b.p_.reset(new Byte[n]);
            b.cap_ = n;
        }
        return b;
    }
    static void copy_bytes(Byte* to, const Byte* from, std::size_t n) noexcept {
        if (n != 0)
            std::memcpy(static_cast<void*>(to), from, n);
    }
    [[nodiscard]] static bool same(const Byte* a, std::size_t an, const Byte* b, std::size_t bn) noexcept {
        return an == bn && (an == 0 || std::memcmp(a, b, an) == 0);
    }

    std::unique_ptr<Byte[]> p_;
    std::size_t size_{0};
    std::size_t cap_{0};
};

/// A fixed-size secret held by value: a key copy, a pad, a hash context that absorbed key bytes. The destructor
/// wipes the value, and a copy is a SecretValue too, so it wipes itself. It stays an aggregate (no constructor), so
/// `SecretArray<32> k{f()}` initialises `value` straight from the returned array with no temporary of its own.
template <typename T>
struct SecretValue {
    static_assert(std::is_trivially_copyable_v<T>, "SecretValue wipes by byte: T must be trivially copyable");
    T value{};
    ~SecretValue() { detail::zero_fill(&value, 0, sizeof(T)); }
};

template <std::size_t N>
using SecretArray = SecretValue<std::array<unsigned char, N>>;

/// File and text bytes.
using SecretBytes = SecretBuffer<char>;
/// DER and other binary bytes.
using SecretOctets = SecretBuffer<unsigned char>;

} // namespace yuzu::shared
