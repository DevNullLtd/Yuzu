#pragma once

namespace yuzu::server::pg {

// The Postgres WAL timeline of the primary this connection is writing to (#6535).
// The first 8 hex digits of the current WAL file name ARE the insertion timeline,
// and unlike pg_control_checkpoint().timeline_id (the control file lags a fast
// promotion until the post-promotion checkpoint completes) it is already the NEW
// timeline when the first write after a promotion runs. On a standby
// pg_current_wal_lsn() raises, so a statement carrying this fails there. Both
// functions are PUBLIC-execute; the 8 hex digits zero-extend through bit(32).
// A LITERAL, never built from input: callers splice it into their own statements.
inline constexpr const char* kTimelineSql =
    "('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::bigint";

} // namespace yuzu::server::pg
