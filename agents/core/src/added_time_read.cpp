// added_time_read.cpp -- bounded pass over the macOS added times. See
// yuzu/agent/added_time_read.hpp.

#include <yuzu/agent/added_time_read.hpp>

#include "bounded_run.hpp"

#include <cerrno>
#include <utility>

#if defined(__APPLE__)
#include <sys/attr.h>
#include <unistd.h>
#endif

namespace yuzu::agent {

namespace {

SingleFlightSlot& g_added_time_slot = bounded_run::new_slot();
SingleFlightSlot& g_added_time_test_slot = bounded_run::new_slot();

AddedTime read_one(const std::string& path) {
#if defined(__APPLE__)
    attrlist want{};
    want.bitmapcount = ATTR_BIT_MAP_COUNT;
    want.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_ADDEDTIME;
    struct __attribute__((aligned(4), packed)) {
        std::uint32_t length;
        attribute_set_t returned;
        timespec added;
    } got{};
    if (::getattrlist(path.c_str(), &want, &got, sizeof(got), FSOPT_NOFOLLOW) != 0)
        return {AddedTime::State::failed, 0, bounded_run::failed_errno()};
    if ((got.returned.commonattr & ATTR_CMN_ADDEDTIME) == 0)
        return {AddedTime::State::not_stored};
    return {AddedTime::State::read, static_cast<std::int64_t>(got.added.tv_sec)};
#else
    (void)path;
    return {AddedTime::State::not_stored};
#endif
}

/// One bounded pass through `slot`. The worker owns copies of the paths and the reader; a setup
/// that cannot be made is Rejected.
AddedTimesRead run(SingleFlightSlot& slot, const std::vector<std::string>& paths,
                   std::chrono::milliseconds deadline,
                   const std::function<AddedTime(const std::string&)>& reader) {
    auto work = bounded_run::contained_setup([&] {
        return [paths = paths, reader = reader]() -> AddedTimesRead {
            AddedTimesRead out;
            out.times.reserve(paths.size());
            for (const std::string& path : paths)
                out.times.push_back(out.times.size() < kMaxAddedTimePaths
                                        ? reader(path)
                                        : AddedTime{AddedTime::State::failed, 0, E2BIG});
            return out;
        };
    });
    if (!work)
        return {};
    return bounded_run::run_bounded_read<AddedTimesRead>(slot, deadline, "added_time",
                                                         std::move(*work));
}

} // namespace

AddedTimesRead read_added_times(const std::vector<std::string>& paths,
                                std::chrono::milliseconds deadline) {
    return run(g_added_time_slot, paths, deadline, &read_one);
}

AddedTimesRead read_added_times_for_test(
    const std::vector<std::string>& paths, std::chrono::milliseconds deadline,
    const std::function<AddedTime(const std::string&)>& reader) {
    return run(g_added_time_test_slot, paths, deadline, reader);
}

} // namespace yuzu::agent
