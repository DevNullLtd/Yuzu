#include "guardian_rule_scope.hpp"

#include "agent_registry.hpp" // scope_kind_catalog
#include "enablement_resolver.hpp"
#include "scope_engine.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::guardian {

bool rule_scope_expr_resolvable(std::string_view scope_expr) {
    if (scope_expr.empty())
        return true;
    try {
        auto parsed = yuzu::scope::parse(scope_expr);
        if (!parsed)
            return false;
        const auto kinds = yuzu::server::enablement::durable_attribute_kinds(yuzu::server::detail::scope_kind_catalog());
        return yuzu::server::enablement::validate_selector_attributes(*parsed, kinds).has_value();
    } catch (...) {
        return false; // an exception from the parser is a refusal, never an admission
    }
}

} // namespace yuzu::server::guardian
