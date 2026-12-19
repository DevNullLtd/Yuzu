#pragma once

/**
 * open_descriptor_proc_visibility.hpp -- the one reading of /proc's own mount options on Linux, shared by the
 * descriptor reader (open_descriptor_read.cpp) and the descriptor hash (open_descriptor_hash.cpp). Internal to
 * agent-core; not exported.
 *
 * `own_proc_visibility` is defined once, in open_descriptor_read.cpp, the one TU that names this process's
 * `mountinfo`. A pid that /proc answers "no such file" for is judged by it: it is a process that is gone, or one
 * that /proc hides from this account (hidepid), and each TU reports the cause its own way.
 */

#include <proc_visibility.hpp>

namespace yuzu::agent::detail {

/// What /proc's own mount options say about other accounts' processes: this process's mount table, read once
/// through held descriptors from the open /proc directory `proc_fd`. `unknown` when it cannot be read.
[[nodiscard]] yuzu::shared::ProcVisibility own_proc_visibility(int proc_fd);

} // namespace yuzu::agent::detail
