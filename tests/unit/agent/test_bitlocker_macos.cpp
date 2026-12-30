/**
 * test_bitlocker_macos.cpp -- fixture-driven vectors for the macOS
 * bitlocker leg's pure `diskutil apfs list` parser (bitlocker_macos_apfs.hpp,
 * A-1.16, P8).
 *
 * Everything here runs against a captured/synthetic `diskutil apfs list`
 * transcript -- no `diskutil` subprocess, no real APFS container -- because
 * the parser is pure by design (same header-for-testability pattern as
 * installed_apps_inventory.hpp). Pins the honesty contract: a volume whose
 * encryption state can't be determined from the text comes out "unknown",
 * never guessed as encrypted or not.
 */

#include <catch2/catch_test_macros.hpp>

#include <bitlocker_macos_apfs.hpp>
#include <bitlocker_macos_leg.hpp>

#include <protection_row_schema.hpp>

#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::bitlocker::macos;

namespace {

// A trimmed-but-representative `diskutil apfs list` transcript: one
// container with two volumes, one FileVault-encrypted-and-unlocked, one not.
const char* kRealisticTranscript = R"(
+-- Container disk3 A1B2C3D4-0000-0000-0000-000000000000
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      994662584320 B (994.7 GB)
|   Capacity In Use By Volumes:   500000000000 B (500.0 GB) (50.3% used)
|   Capacity Not Allocated:       494662584320 B (49.7% free)
|   |
|   +-> Volume disk3s1 7263F4B6-1234-4321-AAAA-BBBBCCCCDDDD
|   |   ---------------------------------------------------
|   |   APFS Volume Disk (Role):   disk3s1 (Data)
|   |   Name:                      Macintosh HD - Data (Case-insensitive)
|   |   Mount Point:               /System/Volumes/Data
|   |   Capacity Consumed:         499000000000 B (499.0 GB)
|   |   FileVault:                 Yes (Unlocked)
|   |
|   +-> Volume disk3s6 CCCC1111-2222-3333-4444-555566667777
|   |   ---------------------------------------------------
|   |   APFS Volume Disk (Role):   disk3s6 (Preboot)
|   |   Name:                      Preboot
|   |   Mount Point:               Not Mounted
|   |   Capacity Consumed:         500000000 B (500.0 MB)
|   |   FileVault:                 No
)";

} // namespace

TEST_CASE("parse_diskutil_apfs_list parses a realistic two-volume transcript",
          "[bitlocker][macos]") {
    const auto volumes = parse_diskutil_apfs_list(kRealisticTranscript);

    REQUIRE(volumes.size() == 2);

    const auto& data = volumes[0];
    CHECK(data.disk_id == "disk3s1");
    CHECK(data.role == "Data");
    CHECK(data.encrypted_state == "encrypted");

    const auto& preboot = volumes[1];
    CHECK(preboot.disk_id == "disk3s6");
    CHECK(preboot.role == "Preboot");
    CHECK(preboot.encrypted_state == "not_encrypted");
}

TEST_CASE("parse_diskutil_apfs_list reports unknown, never guesses, when no "
          "encryption key is present",
          "[bitlocker][macos]") {
    const char* transcript = R"(
+-> Volume disk4s1 11112222-3333-4444-5555-666677778888
|   APFS Volume Disk (Role):   disk4s1 (Data)
|   Name:                      SomeVolume
|   Mount Point:               /Volumes/SomeVolume
)";

    const auto volumes = parse_diskutil_apfs_list(transcript);

    REQUIRE(volumes.size() == 1);
    CHECK(volumes[0].encrypted_state == "unknown");
    CHECK(volumes[0].unreadable);
}

TEST_CASE("parse_diskutil_apfs_list reads the encryption values exactly", "[bitlocker][macos]") {
    const auto record = [](const std::string& lines) {
        const auto volumes = parse_diskutil_apfs_list(
            "+-> Volume disk4s1 11112222-3333-4444-5555-666677778888\n"
            "|   APFS Volume Disk (Role):   disk4s1 (Data)\n" +
            lines);
        REQUIRE(volumes.size() == 1);
        return std::pair{volumes[0].encrypted_state, volumes[0].unreadable};
    };
    for (const char* value : {"Yes", "Yes (Unlocked)", "Yes (Locked)"})
        CHECK(record(std::string("|   FileVault: ") + value + "\n") ==
              std::pair{std::string("encrypted"), false});
    for (const char* value : {"No", "No (Encrypted at rest)"})
        CHECK(record(std::string("|   FileVault: ") + value + "\n") ==
              std::pair{std::string("not_encrypted"), false});
    for (const char* value : {"Not Available", "Yesterday", "No key", "yes", ""}) {
        CAPTURE(value);
        CHECK(record(std::string("|   FileVault: ") + value + "\n") ==
              std::pair{std::string("unknown"), true});
        // An `Encrypted:` line never stands in for a FileVault value that could not be read.
        CHECK(record(std::string("|   FileVault: ") + value + "\n|   Encrypted: No\n") ==
              std::pair{std::string("unknown"), true});
    }
    CHECK(record("|   Encrypted: Yes\n") == std::pair{std::string("encrypted"), false});
    // A second `Encrypted:` line starts no record of its own: the first value stands, and a
    // FileVault line after it is still this volume's.
    CHECK(record("|   Encrypted: Yes\n|   Encrypted: No\n") ==
          std::pair{std::string("encrypted"), true});
    CHECK(record("|   Encrypted: No\n|   Encrypted: No\n|   FileVault: Yes\n") ==
          std::pair{std::string("encrypted"), true});
    // punctuation in front of a known word is not that word
    for (const char* value : {"-Yes", "+No", "> Yes", "=No", "| Yes"}) {
        CAPTURE(value);
        CHECK(record(std::string("|   FileVault: ") + value + "\n") ==
              std::pair{std::string("unknown"), true});
    }
    // two different roles contradict each other
    CHECK(record("|   APFS Volume Disk (Role):   disk4s1 (Preboot)\n|   FileVault: No\n") ==
          std::pair{std::string("not_encrypted"), true});
}

TEST_CASE("parse_diskutil_apfs_list reads a converting volume from its progress line",
          "[bitlocker][macos]") {
    // The record `diskutil apfs list` prints on macOS 27 for a disk-image volume part-way through
    // a conversion: a progress line stands where `FileVault:` does.
    const auto record = [](const std::string& progress) {
        const auto volumes = parse_diskutil_apfs_list(
            "    +-> Volume disk6s1 4371AD61-8706-4F65-9675-1C8A6EDFA0A4\n"
            "        ---------------------------------------------------\n"
            "        APFS Volume Disk (Role):   disk6s1 (No specific role)\n"
            "        Name:                      yzconv (Case-insensitive)\n"
            "        Mount Point:               /Volumes/yzconv\n"
            "        Capacity Consumed:         1786880000 B (1.8 GB)\n"
            "        Sealed:                    No\n"
            "        " + progress + "\n");
        REQUIRE(volumes.size() == 1);
        return std::pair{volumes[0].encrypted_state, volumes[0].unreadable};
    };
    CHECK(record("Encryption Progress:       10.0% (Unlocked)") ==
          std::pair{std::string("encrypting"), false});
    CHECK(record("Encryption Progress:       55.0% (Paused) (Locked)") ==
          std::pair{std::string("encrypting"), false});
    CHECK(record("Decryption Progress:       10.0% (Unlocked)") ==
          std::pair{std::string("decrypting"), false});
}

TEST_CASE("parse_diskutil_apfs_list on empty/garbled input yields an empty vector, "
          "never a fabricated record",
          "[bitlocker][macos]") {
    CHECK(parse_diskutil_apfs_list("").empty());
    CHECK(parse_diskutil_apfs_list("this is not diskutil output\nrandom garbage\n").empty());
}

TEST_CASE("parse_diskutil_apfs_list keeps a volume header with no extractable disk id",
          "[bitlocker][macos]") {
    // A "Volume" header line with no diskNsM token in it: the record is kept with an empty
    // disk_id so the leg can report it as unreadable.
    const char* transcript = "+-> Volume with no disk token at all\n"
                              "|   Name: Whatever\n";

    const auto volumes = parse_diskutil_apfs_list(transcript);
    REQUIRE(volumes.size() == 1);
    CHECK(volumes[0].disk_id.empty());
}

// ── classify_fdesetup_status (#8314): the whole output, exact lines ─────────────────────────────

TEST_CASE("classify_fdesetup_status settles only on the exact FileVault lines",
          "[bitlocker][macos][fdesetup]") {
    CHECK(classify_fdesetup_status("FileVault is On.\n") == FdesetupStatus::settled_on);
    CHECK(classify_fdesetup_status("FileVault is On.") == FdesetupStatus::settled_on);
    CHECK(classify_fdesetup_status("FileVault is On.\r\n") == FdesetupStatus::settled_on);
    CHECK(classify_fdesetup_status("FileVault is Off.\n") == FdesetupStatus::settled_off);
}

TEST_CASE("classify_fdesetup_status: a deferred-enablement line after Off still settles Off",
          "[bitlocker][macos][fdesetup]") {
    CHECK(classify_fdesetup_status("FileVault is Off.\nDeferred enablement appears to be active "
                                   "for user 'alice'.\n") == FdesetupStatus::settled_off);
    CHECK(classify_fdesetup_status("FileVault is Off.\nDeferred enablement appears to be active.\n") ==
          FdesetupStatus::settled_off);
    // Only after Off, and only the exact shapes.
    CHECK(classify_fdesetup_status("FileVault is On.\nDeferred enablement appears to be active.\n") ==
          FdesetupStatus::unreadable);
    CHECK(classify_fdesetup_status("FileVault is Off.\nDeferred enablement appears to be active for "
                                   "user ''.\n") == FdesetupStatus::unreadable);
    CHECK(classify_fdesetup_status("FileVault is Off.\nDeferred enablement appears to be active "
                                   "for user 'a' and more\n") == FdesetupStatus::unreadable);
}

TEST_CASE("classify_fdesetup_status: a pending restart or a conversion in progress is changing",
          "[bitlocker][macos][fdesetup]") {
    for (const char* text : {"FileVault is Off, but will be enabled after the next restart.\n",
                             "FileVault is On, but needs to be restarted to finish.\n",
                             "FileVault is Off, but needs to be restarted to finish.\n",
                             "FileVault is On.\nEncryption in progress: Percent completed = 12\n",
                             "FileVault is On.\nDecryption in progress: Percent completed = 7\n",
                             "FileVault is On.\nEncryption in progress: Pending\n",
                             "FileVault is On.\nDecryption in progress: Pending\n"}) {
        CAPTURE(text);
        CHECK(classify_fdesetup_status(text) == FdesetupStatus::changing);
    }
}

TEST_CASE("classify_fdesetup_status: an error, no output or an unknown line is unreadable",
          "[bitlocker][macos][fdesetup]") {
    for (const char* text :
         {"", "\n", "Error: Unable to initialize internal structures.\n",
          "FileVault is On\n",                      // no period
          "filevault is on.\n",                     // other case
          "FileVault is On. \n",                    // trailing space
          "The disk is On and FileVault is Off.\n", // contains On and Off, is neither line
          "FileVault is On.\nsomething else\n",     // an unknown extra line
          "FileVault is Off.\nsomething else\n",
          "FileVault is Maybe.\n"}) {
        CAPTURE(text);
        CHECK(classify_fdesetup_status(text) == FdesetupStatus::unreadable);
    }
}

// ── APFS rows in the protection schema ────────────────────────────────────────────────────────

namespace {

// The shape of `diskutil apfs list` on a Mac: a header per container, then per volume a
// `+-> Volume <disk id> <UUID>` header, `APFS Volume Disk (Role):`, and a `FileVault:` line.
// Identifiers are synthetic. The System volume reads `FileVault: Yes` and `Encrypted: No`.
const char* kApfsShape = R"(APFS Containers (2 found)
|
+-- Container disk3 00000000-0000-0000-0000-000000000003
    ====================================================
    APFS Container Reference:     disk3
    |
    +-< Physical Store disk0s2 00000000-0000-0000-0000-0000000000f2
    |   -----------------------------------------------------------
    |   APFS Physical Store Disk:   disk0s2
    |
    +-> Volume disk3s1 00000000-0000-0000-0000-000000000031
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s1 (System)
    |   Name:                      Macintosh HD (Case-insensitive)
    |   Mount Point:               Not Mounted
    |   Sealed:                    Yes
    |   FileVault:                 Yes (Unlocked)
    |   Encrypted:                 No
    |
    +-> Volume disk3s2 00000000-0000-0000-0000-000000000032
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s2 (Preboot)
    |   Name:                      Preboot (Case-insensitive)
    |   FileVault:                 No
    |
    +-> Volume disk3s3 00000000-0000-0000-0000-000000000033
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s3 (Recovery)
    |   Name:                      Recovery (Case-insensitive)
    |   FileVault:                 No
    |
    +-> Volume disk3s5 00000000-0000-0000-0000-000000000035
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Data (Case-insensitive)
    |   Mount Point:               /System/Volumes/Data
    |   FileVault:                 Yes (Unlocked)
    |
    +-> Volume disk3s6 00000000-0000-0000-0000-000000000036
        ---------------------------------------------------
        APFS Volume Disk (Role):   disk3s6 (VM)
        Name:                      VM (Case-insensitive)
        FileVault:                 No

+-- Container disk5 00000000-0000-0000-0000-000000000005
    ====================================================
    +-> Volume disk5s1 00000000-0000-0000-0000-000000000051
    |   APFS Volume Disk (Role):   disk5s1 (No specific role)
    |   Name:                      Backup
    |   FileVault:                 No
    |
    +-> Volume disk5s2 00000000-0000-0000-0000-000000000052
        APFS Volume Disk (Role):   disk5s2 (No specific role)
        Name:                      Scratch
        FileVault:                 No (Encrypted at rest)
)";

std::vector<std::string> state_rows_of(const char* transcript) {
    std::vector<std::string> rows;
    for (const auto& vol : parse_diskutil_apfs_list(transcript))
        if (!is_support_volume(vol))
            if (const auto row = format_state_row(vol))
                rows.push_back(*row);
    return rows;
}

} // namespace

TEST_CASE("APFS rows: FileVault Yes is encrypted, No is not_encrypted",
          "[bitlocker][macos][apfs]") {
    CHECK(state_rows_of(kApfsShape) ==
          std::vector<std::string>{"encryption|disk3s1|encrypted|-", "encryption|disk3s5|encrypted|-",
                                   "encryption|disk5s1|not_encrypted|-",
                                   "encryption|disk5s2|not_encrypted|-"});
}

TEST_CASE("APFS rows: the system volume roles are support volumes in any case",
          "[bitlocker][macos][apfs]") {
    for (const char* role :
         {"Preboot", "Recovery", "VM", "xART", "Hardware", "Update", "preboot", "RECOVERY", "vm",
          "XART", "UPDATE"}) {
        ApfsVolumeStatus v;
        v.role = role;
        CAPTURE(role);
        CHECK(is_support_volume(v));
    }
    for (const char* role : {"Data", "System", "No specific role", ""}) {
        ApfsVolumeStatus v;
        v.role = role;
        CAPTURE(role);
        CHECK_FALSE(is_support_volume(v));
    }
}

TEST_CASE("APFS rows: a disk id the schema refuses gets no row", "[bitlocker][macos][apfs]") {
    ApfsVolumeStatus v;
    v.encrypted_state = "encrypted";
    for (const char* id : {"", "/dev/disk3s1", "disk3 s1", "a|b"}) {
        v.disk_id = id;
        CAPTURE(id);
        CHECK_FALSE(format_state_row(v).has_value());
    }
    v.disk_id = "disk3s1";
    CHECK(format_state_row(v) == "encryption|disk3s1|encrypted|-");
}

// ── the macOS leg with an injected runner (#11017) ────────────────────────────────────────────

namespace {

using yuzu::agent::SubprocessResult;
using yuzu::agent::TerminationReason;

SubprocessResult exited(std::string output) {
    SubprocessResult r;
    r.tool_ran = true;
    r.exit_code = 0;
    r.termination_reason = TerminationReason::exited;
    r.output = std::move(output);
    return r;
}

SubprocessResult cut_short(TerminationReason reason) {
    SubprocessResult r;
    r.termination_reason = reason;
    r.tool_ran = reason != TerminationReason::spawn_error;
    r.timed_out = reason == TerminationReason::deadline;
    return r;
}

// Scripted runner: returns the next canned result and records every argv it was asked to run.
struct ScriptedRunner {
    std::vector<SubprocessResult> results;
    std::vector<std::vector<std::string>> calls;
    SubprocessResult operator()(const std::vector<std::string>& argv) {
        calls.push_back(argv);
        return results.at(calls.size() - 1);
    }
};

const std::vector<std::string> kFdesetupArgv{"/usr/bin/fdesetup", "status"};
const std::vector<std::string> kDiskutilArgv{"/usr/sbin/diskutil", "apfs", "list"};

std::string many_volumes(std::size_t n) {
    std::string t = "+-- Container disk3 00000000-0000-0000-0000-000000000003\n";
    for (std::size_t i = 0; i < n; ++i)
        t += "    +-> Volume disk3s" + std::to_string(i + 1) +
             " 00000000-0000-0000-0000-000000000000\n    |   APFS Volume Disk (Role):   disk3s" +
             std::to_string(i + 1) + " (Data)\n    |   FileVault:                 Yes (Unlocked)\n";
    return t;
}

} // namespace

TEST_CASE("macOS leg: a clean run reads both tools and returns the rows in disk order",
          "[bitlocker][macos][leg]") {
    ScriptedRunner run{{exited("FileVault is On.\n"), exited(kApfsShape)}, {}};
    const auto leg = run_state_leg(std::ref(run));

    CHECK(run.calls == std::vector<std::vector<std::string>>{kFdesetupArgv, kDiskutilArgv});
    CHECK(leg.rows == std::vector<std::string>{"encryption|disk3s1|encrypted|-",
                                               "encryption|disk3s5|encrypted|-",
                                               "encryption|disk5s1|not_encrypted|-",
                                               "encryption|disk5s2|not_encrypted|-"});
    CHECK_FALSE(leg.constraint.any_failure());
    CHECK_FALSE(leg.failure.has_value());
}

TEST_CASE("macOS leg: a first tool cut short runs no second tool and carries that outcome",
          "[bitlocker][macos][leg]") {
    const std::pair<TerminationReason, std::string_view> cases[] = {
        {TerminationReason::deadline, "subprocess_runner:deadline"},
        {TerminationReason::cancelled, "subprocess_runner:cancelled"},
        {TerminationReason::signaled, "subprocess_runner:signaled"},
        {TerminationReason::spawn_error, "subprocess_runner:spawn_error"}};
    for (const auto& [reason, token] : cases) {
        ScriptedRunner run{{cut_short(reason), exited(kApfsShape)}, {}};
        const auto leg = run_state_leg(std::ref(run));
        CAPTURE(token);
        CHECK(run.calls == std::vector<std::vector<std::string>>{kFdesetupArgv}); // diskutil never run
        REQUIRE(leg.failure.has_value());
        CHECK(std::string_view{leg.failure->provenance} == token);
        CHECK(leg.constraint.reason() == token);
        CHECK(leg.rows.empty());
    }
}

TEST_CASE("macOS leg: a second tool cut short returns no volume rows and forwards its outcome",
          "[bitlocker][macos][leg]") {
    ScriptedRunner run{{exited("FileVault is On.\n"), cut_short(TerminationReason::spawn_error)}, {}};
    const auto leg = run_state_leg(std::ref(run));
    CHECK(run.calls.size() == 2);
    CHECK(leg.rows.empty());
    REQUIRE(leg.failure.has_value());
    CHECK(std::string_view{leg.failure->provenance} == "subprocess_runner:spawn_error");
    CHECK(leg.constraint.reason() == "subprocess_runner:spawn_error");

    ScriptedRunner late{{exited("FileVault is On.\n"), cut_short(TerminationReason::deadline)}, {}};
    const auto timed_out = run_state_leg(std::ref(late));
    REQUIRE(timed_out.failure.has_value());
    CHECK(std::string_view{timed_out.failure->provenance} == "subprocess_runner:deadline");
    CHECK(timed_out.rows.empty());
}

TEST_CASE("macOS leg: a changing or unreadable FileVault verdict constrains the answer but the "
          "volumes are still read",
          "[bitlocker][macos][leg]") {
    ScriptedRunner changing{{exited("FileVault is On, but needs to be restarted to finish.\n"),
                             exited(kApfsShape)},
                            {}};
    const auto a = run_state_leg(std::ref(changing));
    CHECK(a.constraint.reason() == "filevault:change_in_progress");
    CHECK(a.rows.size() == 4);
    CHECK_FALSE(a.failure.has_value());

    ScriptedRunner unreadable{{exited("Error: Unable to initialize internal structures.\n"),
                               exited(kApfsShape)},
                              {}};
    const auto b = run_state_leg(std::ref(unreadable));
    CHECK(b.constraint.reason() == "filevault:status_unreadable");
    CHECK(b.rows.size() == 4);
}

TEST_CASE("macOS leg: no parsed volume, or a cut-off listing, constrains the answer",
          "[bitlocker][macos][leg]") {
    ScriptedRunner none{{exited("FileVault is Off.\n"), exited("not diskutil output\n")}, {}};
    const auto a = run_state_leg(std::ref(none));
    CHECK(a.constraint.reason() == "diskutil:no_volumes_parsed");
    CHECK(a.rows.empty());

    auto cut = exited(kApfsShape);
    cut.output_truncated = true;
    ScriptedRunner truncated{{exited("FileVault is Off.\n"), cut}, {}};
    CHECK(run_state_leg(std::ref(truncated)).constraint.reason() == "diskutil:output_truncated");
}

TEST_CASE("macOS leg: a diskutil run that exited non-zero constrains the answer, the rows it printed "
          "are still returned",
          "[bitlocker][macos][leg]") {
    auto failed = exited(kApfsShape);
    failed.exit_code = 1;
    ScriptedRunner run{{exited("FileVault is Off.\n"), failed}, {}};
    const auto leg = run_state_leg(std::ref(run));
    CHECK(leg.constraint.reason() == "diskutil:exit_nonzero");
    CHECK(leg.rows.size() == 4);
    CHECK_FALSE(leg.failure.has_value());
}

TEST_CASE("macOS leg: a cut-off fdesetup output constrains the answer",
          "[bitlocker][macos][leg]") {
    auto cut = exited("FileVault is On.\n");
    cut.output_truncated = true;
    ScriptedRunner run{{cut, exited(kApfsShape)}, {}};
    const auto leg = run_state_leg(std::ref(run));
    CHECK(leg.constraint.reason() == "fdesetup:output_truncated");
    CHECK(leg.rows.size() == 4);
    CHECK_FALSE(leg.failure.has_value());
}

TEST_CASE("macOS leg: `FileVault is Off.` with exit 1 constrains nothing",
          "[bitlocker][macos][leg]") {
    auto off = exited("FileVault is Off.\n");
    off.exit_code = 1;
    ScriptedRunner run{{off, exited(kApfsShape)}, {}};
    const auto leg = run_state_leg(std::ref(run));
    CHECK_FALSE(leg.constraint.any_failure());
    CHECK(leg.rows.size() == 4);
    CHECK_FALSE(leg.failure.has_value());
}

TEST_CASE("macOS leg: a volume header with no disk id gets no row and constrains the answer",
          "[bitlocker][macos][leg]") {
    const std::string listing = "+-> Volume with no disk token at all\n"
                                "|   FileVault:                 Yes (Unlocked)\n" +
                                std::string(kApfsShape);
    ScriptedRunner run{{exited("FileVault is On.\n"), exited(listing)}, {}};
    const auto leg = run_state_leg(std::ref(run));
    CHECK(leg.constraint.reason() == "diskutil:volume_unreadable,bitlocker:volume_id_unreadable");
    CHECK(leg.rows.size() == 4);
}

TEST_CASE("macOS leg: the row cap holds at the schema's limit and constrains past it",
          "[bitlocker][macos][leg]") {
    ScriptedRunner at_cap{{exited("FileVault is On.\n"),
                           exited(many_volumes(yuzu::shared::kProtectionMaxVolumes))},
                          {}};
    const auto a = run_state_leg(std::ref(at_cap));
    CHECK(a.rows.size() == yuzu::shared::kProtectionMaxVolumes);
    CHECK_FALSE(a.constraint.any_failure());

    ScriptedRunner over_cap{{exited("FileVault is On.\n"),
                             exited(many_volumes(yuzu::shared::kProtectionMaxVolumes + 1))},
                            {}};
    const auto b = run_state_leg(std::ref(over_cap));
    CHECK(b.rows.size() == yuzu::shared::kProtectionMaxVolumes);
    CHECK(b.constraint.reason() == "bitlocker:volume_rows_capped");
}

TEST_CASE("macOS leg: a record that cannot be read in full constrains the answer",
          "[bitlocker][macos][leg]") {
    const std::string good = "+-> Volume disk3s1 00000000-0000-0000-0000-000000000031\n"
                             "|   APFS Volume Disk (Role):   disk3s1 (Data)\n"
                             "|   FileVault:                 Yes (Unlocked)\n";
    const std::string_view listings[] = {
        // a damaged header: the role line names another disk
        "|   APFS Volume Disk (Role):   disk3s5 (Data)\n|   FileVault:                 No\n",
        // a damaged header with no role line: a second FileVault line
        "|   FileVault:                 No\n",
        // a listing cut after a header
        "+-> Volume disk3s5 00000000-0000-0000-0000-000000000035\n",
        // a support role on a record with no disk id: it is skipped, and may be any volume
        "+-> Volume with no disk token at all\n"
        "|   APFS Volume Disk (Role):   disk3s2 (Preboot)\n"
        "|   FileVault:                 No\n",
        // two `Encrypted:` lines on one record
        "+-> Volume disk3s2 00000000-0000-0000-0000-000000000032\n"
        "|   APFS Volume Disk (Role):   disk3s2 (Preboot)\n"
        "|   FileVault:                 No\n"
        "|   Encrypted:                 Yes\n"
        "|   Encrypted:                 No\n",
    };
    for (const auto tail : listings) {
        CAPTURE(tail);
        ScriptedRunner run{{exited("FileVault is On.\n"), exited(good + std::string(tail))}, {}};
        const auto leg = run_state_leg(std::ref(run));
        CHECK(leg.constraint.reason().find("diskutil:volume_unreadable") != std::string::npos);
        // the record read before it keeps its own state
        REQUIRE_FALSE(leg.rows.empty());
        CHECK(leg.rows.front() == "encryption|disk3s1|encrypted|-");
    }
}

TEST_CASE("macOS leg: a settled FileVault line with an error exit constrains the answer",
          "[bitlocker][macos][leg]") {
    const std::pair<const char*, int> cases[] = {
        {"FileVault is On.\n", 1}, {"FileVault is On.\n", 38}, {"FileVault is Off.\n", 2}};
    for (const auto& [output, code] : cases) {
        CAPTURE(output, code);
        auto failed = exited(output);
        failed.exit_code = code;
        ScriptedRunner run{{failed, exited(kApfsShape)}, {}};
        const auto leg = run_state_leg(std::ref(run));
        CHECK(leg.constraint.reason() == "fdesetup:exit_nonzero");
        CHECK(leg.rows.size() == 4);
    }
}
