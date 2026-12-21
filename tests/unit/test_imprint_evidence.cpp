/**
 * test_imprint_evidence.cpp -- judge_unchanged (ADR-3019 D6, D7): the one decision that a file is unchanged
 * since the index last saw it. Pure: every case compares two evidence values.
 */
#include <catch2/catch_test_macros.hpp>

#include "imprint_evidence.hpp"

using namespace yuzu::imprint;

namespace {

Evidence base() {
    Evidence e;
    e.dev = 7;
    e.file_id[0] = 42;
    e.incarnation = 1'700'000'000;
    e.continuity = {1, 10, 20, 30};
    return e;
}

} // namespace

TEST_CASE("imprint evidence: equal evidence is the same, on the incarnation", "[imprint][evidence]") {
    const Judgement j = judge_unchanged(base(), base());
    CHECK(j.result == Unchanged::same);
    CHECK(j.basis == EvidenceBasis::incarnation);
}

TEST_CASE("imprint evidence: each field differing alone gives its own answer", "[imprint][evidence]") {
    Evidence seen = base();
    SECTION("device") {
        seen.dev = 8;
        CHECK(judge_unchanged(base(), seen).result == Unchanged::other_volume);
    }
    SECTION("file id") {
        seen.file_id[0] = 43;
        CHECK(judge_unchanged(base(), seen).result == Unchanged::other_object);
    }
    SECTION("incarnation") {
        seen.incarnation = 1'700'000'001;
        CHECK(judge_unchanged(base(), seen).result == Unchanged::other_object);
    }
    SECTION("size, modification time or change time (the continuity blob)") {
        seen.continuity = {1, 11, 20, 30};
        CHECK(judge_unchanged(base(), seen).result == Unchanged::changed);
        seen.continuity = {1, 10, 21, 30};
        CHECK(judge_unchanged(base(), seen).result == Unchanged::changed);
        seen.continuity = {1, 10, 20, 31};
        CHECK(judge_unchanged(base(), seen).result == Unchanged::changed);
    }
}

TEST_CASE("imprint evidence: only the device differs is another volume, whatever else matches", "[imprint][evidence]") {
    Evidence seen = base();
    seen.dev = 99;
    const Judgement j = judge_unchanged(base(), seen);
    CHECK(j.result == Unchanged::other_volume);
    CHECK(j.result != Unchanged::same);
}

TEST_CASE("imprint evidence: no incarnation on either side is the same, reported as times only", "[imprint][evidence]") {
    Evidence stored = base();
    Evidence seen = base();
    stored.incarnation.reset();
    seen.incarnation.reset();
    const Judgement j = judge_unchanged(stored, seen);
    CHECK(j.result == Unchanged::same);
    CHECK(j.basis == EvidenceBasis::times_only);
}

TEST_CASE("imprint evidence: an incarnation that becomes known is a change; one that goes unknown is not",
          "[imprint][evidence]") {
    Evidence stored = base();
    stored.incarnation.reset();
    CHECK(judge_unchanged(stored, base()).result == Unchanged::changed);
    Evidence seen = base();
    seen.incarnation.reset();
    const Judgement j = judge_unchanged(base(), seen);
    CHECK(j.result == Unchanged::same);
    CHECK(j.basis == EvidenceBasis::times_only);
}

TEST_CASE("imprint evidence: a stamp without identity is no evidence, never the same", "[imprint][evidence]") {
    Evidence seen = base();
    seen.file_id = {};
    CHECK(judge_unchanged(base(), seen).result == Unchanged::no_evidence);
    Evidence stored = base();
    stored.file_id = {};
    CHECK(judge_unchanged(stored, seen).result == Unchanged::no_evidence);
}

TEST_CASE("imprint evidence: a stored row without continuity is changed", "[imprint][evidence]") {
    Evidence stored = base();
    stored.continuity.clear();
    Evidence seen = base();
    seen.continuity.clear();
    CHECK(judge_unchanged(stored, seen).result == Unchanged::changed);
}
