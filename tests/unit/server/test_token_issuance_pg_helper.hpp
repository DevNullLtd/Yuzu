#pragma once

// test_token_issuance_pg_helper.hpp - pre-migrated template holding BOTH the api_token_store
// and the scim_store schemas, shared by test_token_issuance_hardening.cpp and
// test_token_issuance_gate.cpp (one registration, one migration per run).

#include "api_token_store.hpp"
#include <yuzu/server/scim_store.hpp>

#include "pg/pg_pool.hpp"

#include "../test_helpers.hpp"

#include <stdexcept>
#include <string>

namespace yuzu::test {

namespace detail {
inline void setup_token_issuance_pg_template(const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 2}};
    yuzu::server::ApiTokenStore tokens{pool};
    yuzu::server::ScimStore scim{pool};
    if (!tokens.is_open() || !scim.is_open())
        throw std::runtime_error("token issuance template: a store failed to migrate");
}
} // namespace detail

inline PgTestTemplate token_issuance_pg_template{"tokenissuance",
                                                 &detail::setup_token_issuance_pg_template};

} // namespace yuzu::test
