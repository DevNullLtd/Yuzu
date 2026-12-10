#pragma once

/// @file guardian_rule_scope.hpp
/// The authoring check of a Guardian rule's `scope_expr` (SG-5).
///
/// A non-empty `scope_expr` is evaluated by the server at push time against each agent. An
/// expression that does not parse is read as "not a member of anything" (the rule is stored and
/// never armed). One that parses but names an attribute the resolver does not answer is worse:
/// the resolver answers "" for it and `!=`/`NOT` invert that into "every agent", so a one-letter
/// typo in `ostyp != "windows"` arms the rule fleet-wide. This check refuses both, using the same
/// durable-selector rules the enablement store applies (`validate_selector_attributes`): attribute
/// kinds from `scope_kind_catalog()` minus `from_result_set:<id>` (which a push never resolves), a
/// closed `ostype` value set, and a compilable MATCHES pattern.
///
/// Empty is accepted: it is the deliberate "every agent of the OS target" choice.

#include <string_view>

namespace yuzu::server::guardian {

/// True when `scope_expr` is empty, or parses and uses only attributes a push can resolve.
/// Never throws.
[[nodiscard]] bool rule_scope_expr_resolvable(std::string_view scope_expr);

} // namespace yuzu::server::guardian
