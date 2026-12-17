#pragma once

// PolicyStore::create_fragment REQUIRES the authorised-pair snapshot (it has no default). Tests that
// are not about authorisation store fragments through this helper, which authorises every instruction
// the YAML names as ("test", "pair") - or, given an InstructionStore, as the (plugin, action) each id
// really resolves to (needed when the evaluator will compare it against the definition).
//
// The snapshot is one JSON object, `{"<id>":{"plugin":"p","action":"a"}}`: two fields, never a
// joined string (both parts may contain '.'). A fragment naming no instruction takes "" like
// production.

#include "instruction_store.hpp"
#include "policy_store.hpp"

#include <nlohmann/json.hpp>

#include <expected>
#include <string>

namespace yuzu::test {

inline std::string authorized_pairs_for(const std::string& yaml,
                                        yuzu::server::InstructionStore* instructions = nullptr) {
    nlohmann::json pairs = nlohmann::json::object();
    for (const auto& named : yuzu::server::PolicyStore::peek_fragment_instructions(yaml)) {
        const auto& id = named.id;
        std::string plugin = "test";
        std::string action = "pair";
        if (instructions) {
            auto def = instructions->get_definition(id);
            if (def && *def) {
                plugin = (*def)->plugin;
                action = (*def)->action;
            }
        }
        pairs[id] = nlohmann::json{{"plugin", plugin}, {"action", action}};
    }
    return pairs.empty() ? std::string{} : pairs.dump();
}

inline std::expected<std::string, std::string>
create_fragment_for_test(yuzu::server::PolicyStore& store, const std::string& yaml,
                         yuzu::server::InstructionStore* instructions = nullptr) {
    return store.create_fragment(yaml, authorized_pairs_for(yaml, instructions), "test-approver");
}

} // namespace yuzu::test
