// file_search_regex.hpp -- the bounded name regex of the file search: a compiler to a small program
// whose simulation visits each instruction at most once per name position, so the work is bounded
// by construction. No backtracking and no give-up outcome.
//
// The pattern matches the WHOLE canonical entry name. The unit is one UTF-8 scalar, or one byte
// where the bytes are not a well-formed scalar (the rule of the glob's '?'). The grammar is: a
// literal, `.`, an ASCII class with ranges and `^` negation, `\d \w \s \D \W \S`, a backslash
// before ASCII punctuation, `^` first and `$` last (neither changes the result), `|`, `( )`, `(?:
// )` and the repeats
// `* + ? {m} {m,} {m,n}` (n <= kMaxRegexRepeat; a lazy form answers as the greedy one). Anything
// else is `bad_regex`. Literals go through NameSemantics::canon, and under a rule that folds case
// an ASCII letter in a literal or a class matches both cases.
//
// The limits, NameSemantics and the Match answer that both name matchers use are declared here
// too: file_search_query.hpp includes this file for its Query.
//
// Pure C++ with no OS call and no I/O.
#pragma once

#include "file_search_position.hpp"
#include "wire_utf8.hpp"

#include <algorithm>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::file_search {

// ---- what both name matchers share ----

inline constexpr std::size_t kMaxPatternBytes = 128;
// The assert below proves one thing only: a RAW name at the position bound (kMaxNameBytes, 765)
// fits the matcher before it is canonicalised. It does not prove the canonical form fits, on any
// OS: the macOS canonicaliser (normalisation and case folding) can expand a name, and the Windows
// upper-casing sizes its result separately, with nothing checking that it keeps the length. A name
// either one pushes past this cap is not_evaluated, which the walk records as a `name_too_long` gap
// (agents/plugins/file_search/src/file_search_driver.hpp), never as a non-match. That gap is the
// intended honest answer, pinned in test_file_search_query.cpp ("A canonicaliser that expands a
// short name past the cap"); raising the cap only moves where the gap starts.
inline constexpr std::size_t kMaxCanonicalNameBytes = 4 * 255;
static_assert(kMaxCanonicalNameBytes >= kMaxNameBytes,
              "a raw name a Position can hold must fit the matcher");

/// The answer for one name: not_evaluated is neither a match nor a non-match (see
/// Pattern::evaluate).
enum class Match { no, yes, not_evaluated };

using Canonicaliser = std::function<std::string(std::string_view)>;

/// How names are compared: the id is bound into the query hash; canon maps both the pattern and
/// every candidate name to the form that is compared byte for byte.
/// CONTRACT: canon is pure, its id names exactly one behaviour, and it never writes a '*' or '?'
/// its input did not hold; compile() checks the star and literal limits again on its output.
struct NameSemantics {
    std::string id;
    Canonicaliser canon;
};

[[nodiscard]] inline NameSemantics byte_exact() {
    return {"bytes", [](std::string_view s) { return std::string(s); }};
}

/// Folds A-Z to a-z and leaves every other byte alone. Full Unicode case folding and
/// normalisation need OS services (ICU / CharLowerW / CFString), so an OS leg injects those as its
/// own NameSemantics; this one is the portable floor.
[[nodiscard]] inline NameSemantics ascii_case_fold() {
    return {"ascii_fold", [](std::string_view s) {
                std::string out(s);
                for (auto& c : out)
                    if (c >= 'A' && c <= 'Z')
                        c = static_cast<char>(c - 'A' + 'a');
                return out;
            }};
}

// ---- the bounded regex ----

inline constexpr std::size_t kMaxRegexProgram = 1024; ///< instructions, the accepting one included
inline constexpr std::size_t kMaxRegexRepeat = 255;

enum class RegexError { bad_regex, regex_too_large };

[[nodiscard]] constexpr std::string_view to_token(RegexError e) noexcept {
    return e == RegexError::bad_regex ? "bad_regex" : "regex_too_large";
}

namespace regex_detail {

/// What a class matches: its ASCII members, and whether every other unit (a non-ASCII scalar or an
/// ill-formed byte) does.
struct UnitClass {
    std::bitset<128> ascii;
    bool others{false};
};

enum class Op : std::uint8_t { literal, set, split, jump, accept };

/// Jump targets are offsets from the instruction itself, so a fragment is copied as it is.
struct Inst {
    Op op{Op::accept};
    std::uint32_t arg{0}; ///< literal: the unit's bytes; set: the class index
    std::int32_t x{0};    ///< split and jump: a target
    std::int32_t y{0};    ///< split: the other target
};

/// The unit at `at`: its length, and its bytes packed (no two units pack alike).
[[nodiscard]] inline std::pair<std::uint32_t, std::size_t> unit_at(std::string_view s,
                                                                   std::size_t at) {
    const std::size_t len = (std::max)(utf8_scalar_len(s, at), std::size_t{1});
    std::uint32_t packed = 0;
    for (std::size_t i = 0; i < len; ++i)
        packed = (packed << 8) | static_cast<unsigned char>(s[at + i]);
    return {packed, len};
}

[[nodiscard]] inline bool punct(char c) {
    const auto u = static_cast<unsigned char>(c);
    return u > 0x20 && u < 0x7F && !(u >= '0' && u <= '9') && !(u >= 'A' && u <= 'Z') &&
           !(u >= 'a' && u <= 'z');
}

/// `\d \w \s`, and in upper case their complements over all units.
[[nodiscard]] inline std::optional<UnitClass> shorthand(char c) {
    const char kind = static_cast<char>(c | 0x20);
    if (kind != 'd' && kind != 'w' && kind != 's')
        return std::nullopt;
    UnitClass set;
    for (int u = 0; u < 128; ++u) {
        const bool digit = u >= '0' && u <= '9';
        const bool alpha = (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z');
        set.ascii[static_cast<std::size_t>(u)] = kind == 'd' ? digit
                                                 : kind == 'w'
                                                     ? digit || alpha || u == '_'
                                                     : u == ' ' || (u >= '\t' && u <= '\r');
    }
    if (c != kind) {
        set.ascii.flip();
        set.others = true;
    }
    return set;
}

/// One class member at `at`: a byte of ASCII or an escaped punctuation byte; a shorthand is added
/// to `set` and answers -1.
[[nodiscard]] inline std::optional<int> class_member(std::string_view text, std::size_t& at,
                                                     UnitClass& set) {
    if (at >= text.size() || static_cast<unsigned char>(text[at]) >= 0x80)
        return std::nullopt;
    if (text[at] != '\\')
        return text[at++];
    if (++at >= text.size())
        return std::nullopt;
    if (punct(text[at]))
        return text[at++];
    const auto more = shorthand(text[at++]);
    if (!more)
        return std::nullopt;
    set.ascii |= more->ascii;
    set.others = set.others || more->others;
    return -1;
}

/// The class whose `[` is just before `at`, which is left after its `]`. nullopt: not a class of
/// the grammar. `folds`: an ASCII letter brings its other case.
[[nodiscard]] inline std::optional<UnitClass> parse_class(std::string_view text, std::size_t& at,
                                                          bool folds) {
    UnitClass set;
    const bool negated = at < text.size() && text[at] == '^';
    at += negated ? 1 : 0;
    if (at < text.size() && text[at] == ']')
        return std::nullopt; // an empty class
    while (at >= text.size() || text[at] != ']') {
        const auto low = class_member(text, at, set);
        if (!low)
            return std::nullopt;
        int high = *low;
        if (at + 1 < text.size() && text[at] == '-' && text[at + 1] != ']') {
            ++at;
            const auto end = class_member(text, at, set);
            if (*low < 0 || !end || *end < *low) // a shorthand answers -1: it bounds no range
                return std::nullopt;
            high = *end;
        }
        for (int u = *low; u >= 0 && u <= high; ++u)
            set.ascii.set(static_cast<std::size_t>(u));
    }
    ++at; // the `]`
    if (folds)
        for (std::size_t u = 'a'; u <= 'z'; ++u)
            if (set.ascii[u] || set.ascii[u - 32]) {
                set.ascii.set(u);
                set.ascii.set(u - 32);
            }
    if (negated) {
        set.ascii.flip();
        set.others = !set.others;
    }
    return set;
}

class Compiler {
public:
    using Fragment = std::vector<Inst>;
    using Result = std::expected<Fragment, RegexError>;

    Compiler(std::string_view pattern, const NameSemantics& sem, std::vector<UnitClass>& classes)
        : text_(pattern), sem_(sem), classes_(classes),
          folds_(sem.canon && sem.canon("A") == sem.canon("a")) {
        if (text_.starts_with('^'))
            text_.remove_prefix(1);
        if (text_.ends_with('$')) { // the anchor, unless an odd run of backslashes escapes it
            const std::string_view body = text_.substr(0, text_.size() - 1);
            const std::size_t last = body.find_last_not_of('\\');
            if ((body.size() - (last == std::string_view::npos ? 0 : last + 1)) % 2 == 0)
                text_ = body;
        }
    }

    [[nodiscard]] Result run() {
        Result all = alternation();
        if (all && at_ != text_.size())
            return bad(); // an unopened `)`
        if (all)
            all->push_back({Op::accept});
        if (all && all->size() > kMaxRegexProgram)
            return std::unexpected(RegexError::regex_too_large);
        return all;
    }

private:
    [[nodiscard]] static Result bad() { return std::unexpected(RegexError::bad_regex); }
    [[nodiscard]] bool peek(char c) const { return at_ < text_.size() && text_[at_] == c; }
    [[nodiscard]] bool take(char c) {
        if (!peek(c))
            return false;
        ++at_;
        return true;
    }
    [[nodiscard]] bool quantifier_at(std::size_t i) const {
        return i < text_.size() &&
               std::string_view("*+?{").find(text_[i]) != std::string_view::npos;
    }
    Result alternation() {
        Result left = sequence();
        while (left && take('|')) {
            const Result right = sequence();
            if (!right)
                return right;
            if (left->size() + right->size() + 2 > kMaxRegexProgram)
                return std::unexpected(RegexError::regex_too_large);
            Fragment both{{Op::split, 0, 1, static_cast<std::int32_t>(left->size() + 2)}};
            both.insert(both.end(), left->begin(), left->end());
            both.push_back({Op::jump, 0, static_cast<std::int32_t>(right->size() + 1)});
            both.insert(both.end(), right->begin(), right->end());
            left = std::move(both);
        }
        return left;
    }

    Result sequence() {
        Fragment out;
        std::string run; // literals not yet canonicalised: canon sees them together
        while (at_ < text_.size() && !peek('|') && !peek(')')) {
            const char c = text_[at_];
            Result atom = Fragment{};
            if (quantifier_at(at_) || c == '^' || c == '$')
                return bad(); // nothing to repeat, or an anchor elsewhere
            if (take('.')) {
                atom = emit_class({std::bitset<128>{}.set(), true});
            } else if (take('[')) {
                const auto set = parse_class(text_, at_, folds_);
                if (!set)
                    return bad();
                atom = emit_class(*set);
            } else if (take('(')) {
                if (take('?') && !take(':'))
                    return bad();
                atom = alternation();
                if (atom && !take(')'))
                    return bad();
            } else if (c == '\\' && at_ + 1 < text_.size() && !punct(text_[at_ + 1])) {
                at_ += 2;
                const auto set = shorthand(text_[at_ - 1]);
                if (!set)
                    return bad();
                atom = emit_class(*set);
            } else {
                if (c == '\\' && ++at_ == text_.size())
                    return bad();
                const std::size_t len = unit_at(text_, at_).second;
                const std::string_view unit = text_.substr(at_, len);
                at_ += len;
                if (!quantifier_at(at_)) {
                    run += unit;
                    continue;
                }
                atom = literals(unit); // a repeat applies to this literal alone
            }
            if (atom)
                atom = repeated(std::move(*atom));
            if (!atom)
                return atom;
            const Fragment flushed = literals(run);
            run.clear();
            if (out.size() + flushed.size() + atom->size() > kMaxRegexProgram)
                return std::unexpected(RegexError::regex_too_large);
            out.insert(out.end(), flushed.begin(), flushed.end());
            out.insert(out.end(), atom->begin(), atom->end());
        }
        const Fragment flushed = literals(run);
        out.insert(out.end(), flushed.begin(), flushed.end());
        if (out.size() > kMaxRegexProgram)
            return std::unexpected(RegexError::regex_too_large);
        return out;
    }

    Fragment literals(std::string_view raw) {
        const std::string canonical = sem_.canon ? sem_.canon(raw) : std::string(raw);
        Fragment out;
        for (std::size_t i = 0; i < canonical.size();) {
            const auto [packed, len] = unit_at(canonical, i);
            const auto c = static_cast<std::size_t>(static_cast<unsigned char>(canonical[i]));
            const std::size_t lower = c | 0x20;
            if (folds_ && c < 0x80 && lower >= 'a' && lower <= 'z') {
                UnitClass both;
                both.ascii.set(lower);
                both.ascii.set(lower - 0x20);
                out.push_back(emit_class(both).front());
            } else {
                out.push_back({Op::literal, packed});
            }
            i += len;
        }
        return out;
    }

    Fragment emit_class(const UnitClass& set) {
        classes_.push_back(set);
        return {{Op::set, static_cast<std::uint32_t>(classes_.size() - 1)}};
    }

    std::optional<std::size_t> number() {
        std::size_t n = 0, digits = 0;
        for (; at_ < text_.size() && text_[at_] >= '0' && text_[at_] <= '9'; ++at_, ++digits)
            n = (std::min)(n * 10 + static_cast<std::size_t>(text_[at_] - '0'),
                           kMaxRegexRepeat + 1);
        return digits == 0 ? std::nullopt : std::optional<std::size_t>(n);
    }

    /// `atom` under the repeat that follows it, if one does.
    Result repeated(Fragment atom) {
        std::size_t least = 0;
        std::optional<std::size_t> most; // nullopt: unbounded
        if (take('{')) {
            const auto low = number();
            if (!low)
                return bad();
            least = *low;
            most = *low;
            if (take(','))
                most = number();
            if (!take('}') || least > kMaxRegexRepeat ||
                (most && (*most > kMaxRegexRepeat || *most < least)))
                return bad();
        } else if (take('+')) {
            least = 1;
        } else if (take('?')) {
            most = 1;
        } else if (!take('*')) {
            return atom;
        }
        (void)take('?'); // lazy: the same names match
        if (quantifier_at(at_))
            return bad();
        const std::size_t copies = most ? *most : least + 1;
        if (copies * (atom.size() + 2) > 2 * kMaxRegexProgram)
            return std::unexpected(RegexError::regex_too_large);
        const auto n = static_cast<std::int32_t>(atom.size());
        Fragment out;
        for (std::size_t i = 0; i < least; ++i)
            out.insert(out.end(), atom.begin(), atom.end());
        if (!most) { // then any number more
            out.push_back({Op::split, 0, 1, n + 2});
            out.insert(out.end(), atom.begin(), atom.end());
            out.push_back({Op::jump, 0, -(n + 1)});
        }
        for (std::size_t i = least; most && i < *most; ++i) { // then each optional copy
            out.push_back({Op::split, 0, 1, n + 1});
            out.insert(out.end(), atom.begin(), atom.end());
        }
        if (out.size() > kMaxRegexProgram)
            return std::unexpected(RegexError::regex_too_large);
        return out;
    }

    std::string_view text_;
    std::size_t at_{0};
    const NameSemantics& sem_;
    std::vector<UnitClass>& classes_;
    bool folds_;
};

} // namespace regex_detail

class Regex {
public:
    [[nodiscard]] static std::expected<Regex, RegexError> compile(std::string_view raw,
                                                                  const NameSemantics& sem) {
        if (raw.empty())
            return std::unexpected(RegexError::bad_regex);
        if (raw.size() > kMaxPatternBytes)
            return std::unexpected(RegexError::regex_too_large);
        Regex r;
        auto program = regex_detail::Compiler(raw, sem, r.classes_).run();
        if (!program)
            return std::unexpected(program.error());
        r.program_ = std::move(*program);
        r.canon_fn_ = sem.canon;
        r.sem_id_ = sem.id;
        r.source_ = raw;
        return r;
    }

    /// `raw_name`, canonicalised, matched whole. `not_evaluated` only when the canonical name is
    /// over kMaxCanonicalNameBytes (the walk's `name_too_long` gap): there is no other give-up.
    [[nodiscard]] Match evaluate(std::string_view raw_name) const {
        std::size_t steps = 0;
        return evaluate_counted(raw_name, steps);
    }

    /// `steps` grows by one per (instruction, position) pair visited: at most program_size() times
    /// (units of the canonical name + 1), whatever the pattern and the name.
    [[nodiscard]] Match evaluate_counted(std::string_view raw_name, std::size_t& steps) const {
        const std::string name = canon_fn_ ? canon_fn_(raw_name) : std::string(raw_name);
        if (name.size() > kMaxCanonicalNameBytes)
            return Match::not_evaluated;
        std::vector<std::size_t> now, next, pending;
        std::vector<std::size_t> queued(program_.size(), 0); // the position each pc was last met at
        std::size_t position = 1;
        // Follow the splits and jumps from `pc`, listing what reads a unit or accepts.
        const auto follow = [&](std::size_t pc, std::vector<std::size_t>& list) {
            pending.assign(1, pc);
            while (!pending.empty()) {
                const std::size_t at = pending.back();
                pending.pop_back();
                if (queued[at] == position)
                    continue;
                queued[at] = position;
                ++steps;
                const regex_detail::Inst& in = program_[at];
                const auto to = [at](std::int32_t offset) {
                    return static_cast<std::size_t>(static_cast<std::ptrdiff_t>(at) + offset);
                };
                if (in.op == regex_detail::Op::jump || in.op == regex_detail::Op::split) {
                    pending.push_back(to(in.x));
                    if (in.op == regex_detail::Op::split)
                        pending.push_back(to(in.y));
                } else {
                    list.push_back(at);
                }
            }
        };
        follow(0, now);
        std::size_t i = 0;
        while (i < name.size() && !now.empty()) {
            const auto [packed, len] = regex_detail::unit_at(name, i);
            ++position;
            next.clear();
            for (const std::size_t at : now) {
                const regex_detail::Inst& in = program_[at];
                bool hit = in.op == regex_detail::Op::literal && in.arg == packed;
                if (in.op == regex_detail::Op::set) {
                    const regex_detail::UnitClass& set = classes_[in.arg];
                    hit = len == 1 && packed < 128 ? set.ascii[packed] : set.others;
                }
                if (hit)
                    follow(at + 1, next);
            }
            now.swap(next);
            i += len;
        }
        // The accepting instruction is the last one; it was met at this position or it was not.
        return i == name.size() && queued.back() == position ? Match::yes : Match::no;
    }

    [[nodiscard]] std::size_t program_size() const noexcept { return program_.size(); }
    /// What the query hash binds: the pattern as given (the program follows from it and the
    /// semantics).
    [[nodiscard]] const std::string& canonical() const noexcept { return source_; }
    [[nodiscard]] const std::string& semantics_id() const noexcept { return sem_id_; }

private:
    Regex() = default;
    std::vector<regex_detail::Inst> program_;
    std::vector<regex_detail::UnitClass> classes_;
    Canonicaliser canon_fn_;
    std::string source_;
    std::string sem_id_;
};

} // namespace yuzu::shared::file_search
