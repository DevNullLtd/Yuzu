#pragma once

// echo_sqlite_progress.hpp -- the shared statement interrupt guard (agents/shared/sqlite_progress.hpp) under
// Echo's name, used by the fold's GC passes and EchoDatabase::execute_user_query.

#include <sqlite_progress.hpp>

namespace yuzu::echo {
using yuzu::shared::ScopedProgressHandler;
} // namespace yuzu::echo
