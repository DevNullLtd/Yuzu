#pragma once

/// @file response_rows_floor.hpp
/// The fewest rows per (command, agent) pair that store one whole slice of a certificate answer, and
/// the startup warning for `--response-max-rows-per-agent` below it (#9407). Pure: no I/O.
///
/// A slice of `discover`, `scan`, `walk` or `protocols` is at most 8 MiB of rows (`kSliceBytes`,
/// agents/shared/cert_rows.hpp), and the agent sends its output in frames of at least 64 KiB
/// (`kOutputFlushThreshold`, agents/core/src/agent.cpp), each stored as one row of the pair. A slice
/// is therefore at most 8 MiB / 64 KiB = 128 full frames, one frame for the remainder and the
/// terminal status frame: 130 rows, an upper bound and not a count. Below it the store refuses the
/// newest frames (response_cap_rules.hpp), and the last frames of a slice hold its cursor row and its
/// coverage trailer, so the stored answer has no trailer and cannot be told from a truncated one.
/// The server cannot include the agent headers, so both sizes are stated here.

#include <format>
#include <string>

namespace yuzu::server {

inline constexpr int kSliceMaxBytes = 8 * 1024 * 1024;
inline constexpr int kOutputFrameMinBytes = 64 * 1024;
/// The most rows one certificate slice can store: full frames, the remainder frame, the terminal frame.
inline constexpr int kCertificateSliceMaxRows = kSliceMaxBytes / kOutputFrameMinBytes + 2;

/// The warning for `cap` (`--response-max-rows-per-agent`); empty when `cap` stores a whole slice.
[[nodiscard]] inline std::string response_rows_floor_warning(int cap) {
    if (cap >= kCertificateSliceMaxRows)
        return {};
    return std::format("--response-max-rows-per-agent={} is below {}, the rows one certificate slice "
                       "(discover, scan, walk or protocols) can need: the store refuses the newest frames, "
                       "the cursor row and the coverage trailer among them, so a stored certificate "
                       "answer has no trailer and reads as truncated. Set it to {} or more.",
                       cap, kCertificateSliceMaxRows, kCertificateSliceMaxRows);
}

} // namespace yuzu::server
