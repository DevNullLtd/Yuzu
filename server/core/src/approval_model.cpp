#include "approval_model.hpp"

namespace yuzu::server {

ReducedBoundFacts reduced_bound_facts(const Approval& a) {
    ReducedBoundFacts f;
    f.bound = !a.request_json.empty() || !a.request_digest.empty() || !a.excluded_roots.empty() ||
              a.excluded_roots_unreadable;
    if (!f.bound)
        return f;
    f.request_digest = a.request_digest;
    f.request_unreadable = !a.request_json.empty() && !bound_request_is_readable(a.request_json);
    f.excluded_roots_unreadable = a.excluded_roots_unreadable;
    if (!a.request_json.empty() && !f.request_unreadable) {
        const auto doc = nlohmann::json::parse(a.request_json, nullptr, /*allow_exceptions=*/false);
        if (doc.is_object()) {
            const auto it = doc.find("targets");
            if (it != doc.end() && it->is_array())
                f.target_count = static_cast<std::int64_t>(it->size());
        }
    }
    return f;
}

nlohmann::json approval_row_json(const Approval& a, ApprovalReadTier tier) {
    const bool reduced = tier == ApprovalReadTier::kReduced;
    nlohmann::json row{
        {"id", a.id},
        {"definition_id", a.definition_id},
        {"status", a.status},
        {"submitted_by", a.submitted_by},
        {"submitted_at", a.submitted_at},
        {"reviewed_by", a.reviewed_by},
        {"reviewed_at", a.reviewed_at},
    };
    if (!reduced) {
        row["review_comment"] = a.review_comment;
        row["scope_expression"] = a.scope_expression;
    } else {
        row["redacted"] = true;
    }

    // A BOUND ticket (#6062) adds three fields; an unbound row is byte-identical to the
    // shape every caller has always seen. "Bound" is read from the stored state, not from
    // the origin: a row carrying ANY of the three columns shows all of them, so an
    // inconsistent row (a digest with no request, an unreadable roots list) is visible
    // rather than silently dropped.
    const bool bound = !a.request_json.empty() || !a.request_digest.empty() ||
                       !a.excluded_roots.empty() || a.excluded_roots_unreadable;
    if (!bound)
        return row;

    if (reduced) {
        // Content withheld (#4654): no `request`, no `excluded_roots`. The digest identifies
        // the request without disclosing it. `target_count` is read from the FROZEN request
        // only, and is null (never 0) when that request is absent, unreadable or has no
        // `targets` array. The HTML views read the same facts (`reduced_bound_facts`).
        const auto facts = reduced_bound_facts(a);
        row["request_digest"] = facts.request_digest;
        row["target_count"] = facts.target_count ? nlohmann::json(*facts.target_count)
                                                 : nlohmann::json(nullptr);
        if (facts.request_unreadable)
            row["request_unreadable"] = true;
        if (facts.excluded_roots_unreadable)
            row["excluded_roots_unreadable"] = true;
        return row;
    }

    // `request` is the stored document PARSED, not the stored string: the digest below is
    // of the exact stored bytes, which a re-serialisation (sorted keys, no whitespace) may
    // not reproduce, so it identifies the ticket's request and is not a recipe for
    // recomputing it from this object. A request that cannot be shown is `null` with
    // `request_unreadable: true`; it is parsed only after the shared size/depth bound, so a
    // hostile row cannot reach the recursive serializer.
    if (a.request_json.empty()) {
        row["request"] = nullptr;
    } else if (bound_request_is_readable(a.request_json)) {
        row["request"] = nlohmann::json::parse(a.request_json, nullptr, /*allow_exceptions=*/false);
    } else {
        row["request"] = nullptr;
        row["request_unreadable"] = true;
    }
    row["request_digest"] = a.request_digest;
    row["excluded_roots"] = a.excluded_roots;
    if (a.excluded_roots_unreadable)
        row["excluded_roots_unreadable"] = true;
    return row;
}

} // namespace yuzu::server
