#pragma once

/// @file human_root.hpp
/// Four-eyes P3 (ruling D4 A, ADR-1009 "Excluded roots through one resolver, one commit"): who is
/// the HUMAN behind a principal name, as the approval decisions ask it.
///
/// THE ONE QUESTION. "Is this reviewer the same human as that principal?" is answered here and
/// nowhere else: `ApprovalManager::approve` (the submitter check and the excluded-roots check),
/// the redemption integrity re-check, the continuation cover (`ApprovalManager::covers_continuation`,
/// which also keeps a cheap raw `reviewed_by <> submitted_by` test in its SQL that can only refuse
/// more), and the Approvals page's Approve and Reject buttons all go through
/// `compare_human_roots` on roots this resolver produced.
///
/// THE RULE (`compare_human_roots`), in this order:
///   1. byte-for-byte equal names are the same human (kSame);
///   2. a side that is unresolved decides nothing: kUndecidable when either unresolved side has a
///      PERMANENT cause (see UNRESOLVED below), else kUnknown;
///   3. two persons are the same human when ANY person id of one side equals ANY person id of the
///      other (kSame), else different. A root lists every person id its sources give: the SCIM
///      link's `scim:<id>` when a live link exists AND the hand-set person when a hand-set row
///      exists, even while the link wins for display (`person_id`). So an account that was set by
///      hand to a person and later got a SCIM link keeps counting as that hand-set person too,
///      and a relink to another SCIM resource does not split it from an account set to the old
///      one. The rule can only say kSame in MORE cases than "the effective ids are equal", never
///      fewer.
///   4. anything else (unmapped, no person) is different, the raw-name comparison P3 keeps.
///
/// PRINCIPAL CLASS (exhaustive, from the principal string a session carries as `username`):
///   - local account: no `:` in the name (a local username never contains one);
///   - `oidc:<iss>#<sub>` (oidc_principal.hpp) and `saml:<entity_id>#<name_id>`
///     (saml_principal.hpp): an SSO identity;
///   - `engine:<slug>`: an engine principal, which has no person;
///   - anything else with a `:` (for example `system:four-eyes` or `ad:`): no person.
/// A token session carries its OWNING account's name as `username`, so a token resolves to that
/// account's person; whether a token may act at all is a separate credential-class check.
///
/// WHAT A ROOT IS (`HumanRoot`):
///   - kPerson: a governed person id, from a SCIM link (OIDC or SAML) or from a row an
///     administrator set. ONE precedence rule for the DISPLAYED person (`pick_person`): a live
///     SCIM link wins over a hand-set row; the hand-set row is the displayed person only while
///     the identity has no link. Both are kept in the root (`link_person_id`,
///     `hand_set_person_id`) and BOTH take part in the comparison.
///   - kUnmapped: the mapping was read and holds no person for this principal. Comparisons then
///     fall back to the raw principal name, as before P3.
///   - kNoPerson: an engine or another non-human class. Raw name comparison.
///   - kUnresolved: the mapping could not be decided, for a stated `cause`. NEVER "itself": a
///     comparison with an unresolved root is kUnknown or kUndecidable, never different.
///
/// UNRESOLVED, TRANSIENT versus PERMANENT. `kReadFailed` is transient: the mapping store could not
/// be read, and a retry may succeed (kUnknown: the decision is refused and may be retried). The
/// other three causes come from the principal name or from link rows that spell it twice
/// (`kAmbiguousLink`: two link rows give one principal name with different SCIM resources;
/// `kTooManySplits`: more '#' split points than the resolver tries; `kNameInvalid`: a name over
/// 2048 bytes or holding a NUL byte). Neither a retry nor waiting clears them (an ambiguous link
/// has no supported repair; a name is fixed only by a different name): they are PERMANENT
/// (kUndecidable). Approving through a permanently undecidable comparison
/// is refused with a non-retryable error, so the request can be rejected instead of waiting for
/// its 7-day expiry; rejecting is the safe direction and is allowed through it (a transient
/// kUnknown of the SUBMITTER comparison still refuses a reject, retryably, because whether the
/// reviewer is the submitter is then unknown; an excluded root's unreadable mapping bears only on
/// an approve, so a reject goes through it). When one question mixes the two, the permanent
/// answer wins: a retry cannot make that comparison decidable, so it is never reported as
/// retryable. A permanent cause is concluded only from the name itself (too long, a NUL byte,
/// too many splits) or from link rows that were actually read; a failed read is never itself the
/// reason a cause is permanent (a name that is permanent on its own stays permanent whether or
/// not the read worked).
///
/// THE VERSION. `version` is the effective mapping version: the greatest high-water value among
/// the sources the resolver consulted for this principal (account_person_store.hpp). Every
/// effective change takes a fresh value from one sequence, so any change raises it. 0 means no
/// source has ever recorded anything for this principal. A stored version is never lower than
/// an earlier committed one for the same principal (account_person_store.hpp): the link
/// trigger's ON CONFLICT arm and the hand-set writer draw after the row lock; the TRUNCATE
/// UPDATE draws before the lock wait and redraws if a concurrent update committed.
/// `changed_at_ms` is the database clock of that greatest value (0 when `version` is 0).
///
/// Pure decision code: no I/O here. The resolver that reads the database is
/// `AccountPersonStore` (account_person_store.hpp).

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// libpq's connection type (`typedef struct pg_conn PGconn`), declared here so this header stays
// free of libpq.
struct pg_conn;

namespace yuzu::server {

enum class PrincipalClass : std::uint8_t {
    kLocal,  ///< a local account name (no colon)
    kOidc,   ///< oidc:<iss>#<sub>
    kSaml,   ///< saml:<entity_id>#<name_id>
    kEngine, ///< engine:<slug>, never a person
    kOther,  ///< any other prefixed name (system principals, ad:), never a person
};

/// The class of a principal name. Prefixes are matched exactly and in lower case, as every
/// builder of them writes them (`oidc_principal_id`, `saml_principal_id`, the engine store).
[[nodiscard]] constexpr PrincipalClass classify_principal(std::string_view p) noexcept {
    if (p.starts_with("oidc:"))
        return PrincipalClass::kOidc;
    if (p.starts_with("saml:"))
        return PrincipalClass::kSaml;
    if (p.starts_with("engine:"))
        return PrincipalClass::kEngine;
    if (p.find(':') != std::string_view::npos)
        return PrincipalClass::kOther;
    return PrincipalClass::kLocal;
}

/// Whether a principal of this class can have a person at all.
[[nodiscard]] constexpr bool class_can_have_person(PrincipalClass c) noexcept {
    switch (c) {
    case PrincipalClass::kLocal:
    case PrincipalClass::kOidc:
    case PrincipalClass::kSaml:
        return true;
    case PrincipalClass::kEngine:
    case PrincipalClass::kOther:
        return false;
    }
    return false;
}

enum class HumanRootKind : std::uint8_t { kPerson, kUnmapped, kNoPerson, kUnresolved };

[[nodiscard]] constexpr std::string_view human_root_kind_name(HumanRootKind k) noexcept {
    switch (k) {
    case HumanRootKind::kPerson:
        return "person";
    case HumanRootKind::kUnmapped:
        return "unmapped";
    case HumanRootKind::kNoPerson:
        return "no_person";
    case HumanRootKind::kUnresolved:
        return "unresolved";
    }
    return "unresolved";
}

/// Where a kPerson root's person id came from.
enum class PersonSource : std::uint8_t { kNone, kOidcLink, kSamlLink, kHandSet };

[[nodiscard]] constexpr std::string_view person_source_name(PersonSource s) noexcept {
    switch (s) {
    case PersonSource::kNone:
        return "none";
    case PersonSource::kOidcLink:
        return "oidc_link";
    case PersonSource::kSamlLink:
        return "saml_link";
    case PersonSource::kHandSet:
        return "hand_set";
    }
    return "none";
}

/// The person id a SCIM link gives: the linked SCIM resource's id under a fixed prefix, so an
/// administrator can map a local account to the same person (set its person id to this value).
inline constexpr std::string_view kScimPersonPrefix = "scim:";
[[nodiscard]] inline std::string scim_person_id(std::string_view scim_id) {
    std::string out{kScimPersonPrefix};
    out.append(scim_id);
    return out;
}

/// Why a root is kUnresolved (see the file comment, "TRANSIENT versus PERMANENT").
enum class UnresolvedCause : std::uint8_t {
    kNone,          ///< not unresolved; also what a default-constructed root carries (read as transient)
    kReadFailed,    ///< the mapping store could not be read: transient
    kAmbiguousLink, ///< two link rows spell this principal with different SCIM resources: permanent
    kTooManySplits, ///< more '#' split points than the resolver tries: permanent
    kNameInvalid,   ///< over 2048 bytes or holding a NUL byte: permanent
};

[[nodiscard]] constexpr bool unresolved_cause_is_permanent(UnresolvedCause c) noexcept {
    switch (c) {
    case UnresolvedCause::kAmbiguousLink:
    case UnresolvedCause::kTooManySplits:
    case UnresolvedCause::kNameInvalid:
        return true;
    case UnresolvedCause::kNone:
    case UnresolvedCause::kReadFailed:
        return false;
    }
    return false;
}

/// A closed token, safe for an audit detail (lower-case letters and underscores only).
[[nodiscard]] constexpr std::string_view unresolved_cause_name(UnresolvedCause c) noexcept {
    switch (c) {
    case UnresolvedCause::kNone:
        return "none";
    case UnresolvedCause::kReadFailed:
        return "read_failed";
    case UnresolvedCause::kAmbiguousLink:
        return "ambiguous_link";
    case UnresolvedCause::kTooManySplits:
        return "too_many_splits";
    case UnresolvedCause::kNameInvalid:
        return "name_invalid";
    }
    return "none";
}

struct HumanRoot {
    std::string principal;
    HumanRootKind kind{HumanRootKind::kUnresolved};
    PersonSource source{PersonSource::kNone};
    std::string person_id;       ///< the DISPLAYED person (link wins); set only for kPerson
    std::int64_t version{0};     ///< effective mapping version (see the file comment)
    std::int64_t changed_at_ms{0}; ///< database clock of `version`, epoch milliseconds
    /// Every person id the sources give, for the comparison (file comment, rule 3): the SCIM
    /// link's `scim:<id>` ("" when no live link) and the hand-set person ("" when no hand-set
    /// row), both kept while the link wins `person_id`. Set only for kPerson.
    std::string link_person_id;
    std::string hand_set_person_id;
    UnresolvedCause cause{UnresolvedCause::kNone}; ///< meaningful only for kUnresolved
};

/// Whether two persons share a person id (file comment, rule 3). Never allocates. A root's ids
/// are its link person, its hand-set person and its displayed `person_id`; the last is always one
/// of the first two when `pick_person` built the root, and is read as well so a root filled in by
/// hand with only `person_id` still compares by it (that can only answer kSame more often).
[[nodiscard]] inline bool shares_person_id(const HumanRoot& a, const HumanRoot& b) noexcept {
    const std::string* const ids_a[] = {&a.link_person_id, &a.hand_set_person_id, &a.person_id};
    const std::string* const ids_b[] = {&b.link_person_id, &b.hand_set_person_id, &b.person_id};
    for (const auto* x : ids_a)
        for (const auto* y : ids_b)
            if (!x->empty() && *x == *y)
                return true;
    return false;
}

/// What the sources hold for one principal, as read. Input of `pick_person`.
struct PersonSources {
    bool link_present{false};   ///< a SCIM link row names this identity
    bool link_ambiguous{false}; ///< two link rows spell this identity with different resources
    std::string link_scim_id;
    bool hand_set_present{false};
    std::string hand_set_person;
};

/// THE precedence rule between a SCIM link and a hand-set row for the DISPLAYED person, for a
/// principal of a class that can have a person (the caller handles the other classes). The
/// comparison does not use the precedence: it uses both ids (file comment, rule 3). An ambiguous
/// link is unresolved, never a fall back to the hand-set row.
[[nodiscard]] inline HumanRoot pick_person(std::string principal, PrincipalClass cls,
                                           const PersonSources& s) {
    HumanRoot r;
    r.principal = std::move(principal);
    if (s.link_ambiguous) {
        r.kind = HumanRootKind::kUnresolved;
        r.cause = UnresolvedCause::kAmbiguousLink;
        return r;
    }
    if (s.link_present) {
        r.kind = HumanRootKind::kPerson;
        r.source = cls == PrincipalClass::kSaml ? PersonSource::kSamlLink : PersonSource::kOidcLink;
        r.link_person_id = scim_person_id(s.link_scim_id);
        r.person_id = r.link_person_id;
        // The hand-set row still counts in the comparison while the link is the displayed person.
        if (s.hand_set_present)
            r.hand_set_person_id = s.hand_set_person;
        return r;
    }
    if (s.hand_set_present) {
        r.kind = HumanRootKind::kPerson;
        r.source = PersonSource::kHandSet;
        r.hand_set_person_id = s.hand_set_person;
        r.person_id = r.hand_set_person_id;
        return r;
    }
    r.kind = HumanRootKind::kUnmapped;
    return r;
}

enum class RootMatch : std::uint8_t {
    kDifferent, ///< two different humans, as far as the mapping shows
    kSame,      ///< the same principal, or two principals mapped to one person
    kUnknown,   ///< a mapping could not be read (transient): refuse, never treat as different
    /// The comparison can NEVER be decided by a retry: a side is unresolved for a permanent
    /// cause (see the file comment). Approve refuses it without a retry hint; Reject goes ahead.
    kUndecidable,
};

/// Which side of a review is the undecidable one (`match_review_roots`). The request side
/// (submitter, excluded) wins over the reviewer, including an excluded root that is the
/// reviewer's own account: a request-side permanent fault is reported whoever reviews. kReviewer
/// ("another reviewer may approve") is reported only when the request side is otherwise
/// approvable; when the reviewer is the only permanent fault but the request side could not be
/// read, or the stored request state cannot be approved (the store and the page check that),
/// it is kReviewerBlocked, which promises nothing about another reviewer. When the request side
/// is permanently unresolved for more than one root, a cause that comes from a name wins over an
/// ambiguous link, so the remediation names the cause that is in the account name itself.
enum class UndecidableSide : std::uint8_t {
    kNone,
    kReviewer,
    kReviewerBlocked,
    kSubmitter,
    kExcluded,
};

/// The permanent cause that makes the comparison of `a` and `b` undecidable, or kNone when there
/// is none (the sides are decidable, or only transiently unresolved). `a`'s cause comes first.
[[nodiscard]] inline UnresolvedCause permanent_cause(const HumanRoot& a, const HumanRoot& b) noexcept {
    if (a.kind == HumanRootKind::kUnresolved && unresolved_cause_is_permanent(a.cause))
        return a.cause;
    if (b.kind == HumanRootKind::kUnresolved && unresolved_cause_is_permanent(b.cause))
        return b.cause;
    return UnresolvedCause::kNone;
}

/// THE comparison (file comment, "THE RULE"). Byte-for-byte equal names are always the same human
/// (account names are case-sensitive keys, and folding case would equate two accounts).
/// Otherwise: an unresolved side is kUndecidable when either unresolved side's cause is
/// permanent, else kUnknown; two persons are the same when their person-id sets intersect;
/// anything else (unmapped, no person) is different, which is the raw-name comparison P3 keeps
/// for unmapped accounts.
[[nodiscard]] inline RootMatch compare_human_roots(const HumanRoot& a, const HumanRoot& b) noexcept {
    if (a.principal == b.principal)
        return RootMatch::kSame;
    if (a.kind == HumanRootKind::kUnresolved || b.kind == HumanRootKind::kUnresolved)
        return permanent_cause(a, b) != UnresolvedCause::kNone ? RootMatch::kUndecidable
                                                               : RootMatch::kUnknown;
    if (a.kind == HumanRootKind::kPerson && b.kind == HumanRootKind::kPerson)
        return shares_person_id(a, b) ? RootMatch::kSame : RootMatch::kDifferent;
    return RootMatch::kDifferent;
}

/// Folds one more comparison into the answer of ONE question over several roots: kSame wins
/// outright; then kUndecidable (a retry cannot clear it, so it is never hidden behind a transient
/// answer); then kUnknown; else kDifferent.
[[nodiscard]] constexpr RootMatch fold_root_match(RootMatch acc, RootMatch next) noexcept {
    const auto rank = [](RootMatch m) {
        switch (m) {
        case RootMatch::kSame:
            return 3;
        case RootMatch::kUndecidable:
            return 2;
        case RootMatch::kUnknown:
            return 1;
        case RootMatch::kDifferent:
            return 0;
        }
        return 0;
    };
    return rank(next) > rank(acc) ? next : acc;
}

/// The resolver interface. `resolve` returns one root per input name, in input order. It never
/// throws; a failed read yields kUnresolved for every name whose class can have a person.
class HumanRootResolver {
public:
    virtual ~HumanRootResolver() = default;
    [[nodiscard]] virtual std::vector<HumanRoot>
    resolve(std::span<const std::string> principals) const = 0;
    /// As `resolve`, but on `held`, a connection the caller holds inside its own transaction,
    /// so a caller that already holds a pooled connection takes no second lease (a nested lease
    /// deadlocks a size-1 pool). A null `held` is the pooled read. The default ignores the
    /// connection, which is right for a resolver that reads nothing. A failed read on `held`
    /// is unresolved, and leaves the caller's transaction aborted.
    [[nodiscard]] virtual std::vector<HumanRoot>
    resolve_on(pg_conn* held, std::span<const std::string> principals) const {
        (void)held;
        return resolve(principals);
    }
};

/// The pre-P3 behaviour: every principal is its own root (kUnmapped, or kNoPerson for a class
/// that has no person). The default of an `ApprovalManager` that was given no resolver, which
/// tests use; production wires `AccountPersonStore` (server.cpp, pinned by
/// tests/test_human_root_wiring_lexical.py).
class RawNameHumanRootResolver final : public HumanRootResolver {
public:
    [[nodiscard]] std::vector<HumanRoot>
    resolve(std::span<const std::string> principals) const override {
        std::vector<HumanRoot> out;
        out.reserve(principals.size());
        for (const auto& p : principals) {
            HumanRoot r;
            r.principal = p;
            r.kind = class_can_have_person(classify_principal(p)) ? HumanRootKind::kUnmapped
                                                                   : HumanRootKind::kNoPerson;
            out.push_back(std::move(r));
        }
        return out;
    }
};

/// "Is `reviewer` the same human as `other`?" through `resolver`.
[[nodiscard]] inline RootMatch same_human_root(const HumanRootResolver& resolver,
                                               const std::string& reviewer,
                                               const std::string& other) {
    if (reviewer == other)
        return RootMatch::kSame;
    const std::string names[2] = {reviewer, other};
    const auto roots = resolver.resolve(names);
    if (roots.size() != 2)
        return RootMatch::kUnknown;
    return compare_human_roots(roots[0], roots[1]);
}

/// "Is `reviewer` one of `roots`?" through `resolver`, one read for all names: kSame when any
/// root is the same human, else kUndecidable when any comparison can never be decided, else
/// kUnknown when any comparison could not be read, else kDifferent (`fold_root_match`).
[[nodiscard]] inline RootMatch match_any_human_root(const HumanRootResolver& resolver,
                                                    const std::string& reviewer,
                                                    const std::vector<std::string>& roots) {
    if (roots.empty())
        return RootMatch::kDifferent;
    for (const auto& r : roots)
        if (r == reviewer)
            return RootMatch::kSame;
    std::vector<std::string> names;
    names.reserve(roots.size() + 1);
    names.push_back(reviewer);
    names.insert(names.end(), roots.begin(), roots.end());
    const auto resolved = resolver.resolve(names);
    if (resolved.size() != names.size())
        return RootMatch::kUnknown;
    RootMatch acc = RootMatch::kDifferent;
    for (std::size_t i = 1; i < resolved.size(); ++i) {
        acc = fold_root_match(acc, compare_human_roots(resolved[0], resolved[i]));
        if (acc == RootMatch::kSame)
            return acc;
    }
    return acc;
}

/// The names one review decision reads, in the order `match_review_roots` expects: the
/// reviewer, the submitter, then every excluded root.
[[nodiscard]] inline std::vector<std::string>
review_names(const std::string& reviewer, const std::string& submitter,
             const std::vector<std::string>& excluded_roots) {
    std::vector<std::string> names;
    names.reserve(excluded_roots.size() + 2);
    names.push_back(reviewer);
    names.push_back(submitter);
    names.insert(names.end(), excluded_roots.begin(), excluded_roots.end());
    return names;
}

/// The two answers of one review decision.
struct ReviewRootMatch {
    RootMatch submitter{RootMatch::kUnknown}; ///< is the reviewer the submitter's human
    RootMatch excluded{RootMatch::kUnknown};  ///< is the reviewer one of the excluded roots
    /// Set only when `submitter` or `excluded` is kUndecidable; `side_cause` is that side's own
    /// permanent cause (see `UndecidableSide`), kNone otherwise.
    UndecidableSide undecidable_side{UndecidableSide::kNone};
    UnresolvedCause side_cause{UnresolvedCause::kNone};
};

/// Decides both questions from roots resolved in `review_names` order, so the approve path, the
/// redemption re-check and the page take one read and the same rule. A result of the wrong size
/// is kUnknown for both. Within the excluded question the folding is `fold_root_match`: kSame,
/// then kUndecidable, then kUnknown.
[[nodiscard]] inline ReviewRootMatch match_review_roots(const std::vector<HumanRoot>& roots,
                                                        std::size_t expected_size) noexcept {
    ReviewRootMatch out;
    if (roots.size() != expected_size || roots.size() < 2)
        return out;
    out.submitter = compare_human_roots(roots[0], roots[1]);
    out.excluded = RootMatch::kDifferent;
    for (std::size_t i = 2; i < roots.size(); ++i) {
        out.excluded = fold_root_match(out.excluded, compare_human_roots(roots[0], roots[i]));
        if (out.excluded == RootMatch::kSame)
            break;
    }
    if (out.submitter != RootMatch::kUndecidable && out.excluded != RootMatch::kUndecidable)
        return out;
    bool request_side_unread = false;
    for (std::size_t i = 1; i < roots.size(); ++i) {
        const auto& r = roots[i];
        // Only the submitter slot skips the reviewer's own name (the store refuses that review
        // before this matters); an excluded root equal to the reviewer is a request-side root.
        if ((i == 1 && r.principal == roots[0].principal) || r.kind != HumanRootKind::kUnresolved)
            continue;
        if (!unresolved_cause_is_permanent(r.cause)) {
            request_side_unread = true;
            continue;
        }
        const bool unfixable = r.cause != UnresolvedCause::kAmbiguousLink;
        if (out.undecidable_side == UndecidableSide::kNone || unfixable) {
            out.undecidable_side = i == 1 ? UndecidableSide::kSubmitter : UndecidableSide::kExcluded;
            out.side_cause = r.cause;
        }
        if (unfixable)
            break;
    }
    if (out.undecidable_side == UndecidableSide::kNone) {
        out.undecidable_side = request_side_unread ? UndecidableSide::kReviewerBlocked
                                                   : UndecidableSide::kReviewer;
        out.side_cause = roots[0].cause;
    }
    return out;
}

} // namespace yuzu::server
