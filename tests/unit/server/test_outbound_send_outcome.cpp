/**
 * test_outbound_send_outcome.cpp: the outbound send outcome taxonomy (outbound_send_outcome.hpp)
 * and the classification rule (outbound_send_classify.hpp).
 *
 * One named case per row of the spec review R-a2 §2 walk table (spike rows T1-T10, Stage 3 rows
 * EF-*), each asserting the reason AND the outcome label; then an exhaustive walk over every
 * boolean fact combination x every httplib::Error x statuses {-1, 0, 99, 100, 101, 102, 103, 199,
 * 200, 299, 301, 413, 503} checking the safety properties of spike-plan §0 C5, C6 and K (spec d2.1
 * A-NS7b). Pure: no socket, no PG.
 */

#include "../../../server/core/src/outbound_send_classify.hpp"
#include "../../../server/core/src/outbound_send_outcome.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <string_view>

using namespace yuzu::server::outbound;

namespace {

using E = httplib::Error;
using R = OutcomeReason;

// The walk covers every httplib::Error of 0.59.0; a library bump that adds one must be reviewed
// here (and in pre_write_allow_listed) before this compiles.
constexpr int kLastError = static_cast<int>(E::SSLPeerCouldBeClosed_);
static_assert(kLastError == 37,
              "httplib::Error changed: review pre_write_allow_listed and the walk");

std::string_view label(SendOutcome o) {
    return kSendOutcomeLabels[static_cast<std::size_t>(o)];
}

/// Reason and outcome are asserted separately: the outcome as a literal label, so a wrong
/// reason -> outcome mapping fails here too.
void expect(const SendFacts& f, std::string_view outcome, R reason) {
    const R got = classify(f);
    CHECK(reason_name(got) == reason_name(reason));
    CHECK(label(outcome_of(got)) == outcome);
}

/// An allow-listed error before anything was written.
SendFacts pre_write(E e) {
    SendFacts f;
    f.error = e;
    return f;
}

/// Writer fired, the whole body handed, acknowledged at the final (K.4 option (b)).
SendFacts written() {
    SendFacts f;
    f.header_writer_fired = true;
    f.upload_progress_fired = true;
    f.body_handed = true;
    f.ack_sampled = true;
    f.unacked_zero_at_final = true;
    return f;
}

/// `written()` and a successful send with `status`.
SendFacts done(int status) {
    SendFacts f = written();
    f.send_ok = true;
    f.status = status;
    return f;
}

/// `written()`, a 2xx status read, then the send failed with `e`.
SendFacts failed_after_2xx(E e) {
    SendFacts f = written();
    f.status = 200;
    f.error = e;
    return f;
}

} // namespace

// ---------------------------------------------------------------- walk-table rows (R-a2 §2)

TEST_CASE("outcome: T1a/T1b/T2/T5a allow-listed error before the header writer is not_sent",
          "[outbound_send_outcome]") {
    // T1a connect refused.
    expect(pre_write(E::Connection), "not_sent", R::PreWriteError);
    // T1b black-holed connect, cut by the watchdog at D (spike-plan :761: not_sent required).
    SendFacts t1b = pre_write(E::Connection);
    t1b.deadline_fired = true;
    t1b.watchdog_cut = true;
    expect(t1b, "not_sent", R::PreWriteError);
    t1b.error = E::ConnectionTimeout;
    expect(t1b, "not_sent", R::PreWriteError);
    // T2a/b untrusted certificate, hostname mismatch; T2c/d old TLS version.
    expect(pre_write(E::SSLServerVerification), "not_sent", R::PreWriteError);
    expect(pre_write(E::SSLServerHostnameVerification), "not_sent", R::PreWriteError);
    expect(pre_write(E::SSLConnection), "not_sent", R::PreWriteError);
    // T5a handshake drip, cut by the watchdog.
    SendFacts t5a = pre_write(E::SSLConnection);
    t5a.deadline_fired = true;
    t5a.watchdog_cut = true;
    expect(t5a, "not_sent", R::PreWriteError);
    // Local failures are pre-write too (the loop stops on them: local_failure).
    expect(pre_write(E::BindIPAddress), "not_sent", R::PreWriteError);
    expect(pre_write(E::SSLLoadingCerts), "not_sent", R::PreWriteError);
    expect(pre_write(E::InvalidHeaders), "not_sent", R::PreWriteError);
}

TEST_CASE("outcome: T8a-c under M4 a refused reconnect after the writer fired is ambiguous",
          "[outbound_send_outcome]") {
    // T8a / T8c: full 512 B request, close_notify, the second connect refused by M4.
    SendFacts t8a = written();
    t8a.ack_sampled = false;
    t8a.unacked_zero_at_final = false;
    t8a.reconnect_refused = true;
    t8a.error = E::Connection;
    expect(t8a, "ambiguous", R::ReconnectRefused);
    // T8b: close_notify mid-body, body not handed.
    SendFacts t8b;
    t8b.header_writer_fired = true;
    t8b.upload_progress_fired = true;
    t8b.reconnect_refused = true;
    t8b.error = E::Connection;
    expect(t8b, "ambiguous", R::ReconnectRefused);
    // Headers only, writer fired, refused reconnect (the C5 rule alone would also say ambiguous).
    SendFacts head_only;
    head_only.header_writer_fired = true;
    head_only.reconnect_refused = true;
    head_only.error = E::ConnectionTimeout;
    expect(head_only, "ambiguous", R::ReconnectRefused);
}

TEST_CASE("outcome: T3/T9d/T1e(iii) a failure after the header writer is ambiguous",
          "[outbound_send_outcome]") {
    // T3a bodyless GET, RST after the head was read; T1e(iii) RST after the head.
    SendFacts t3a;
    t3a.header_writer_fired = true;
    t3a.request_body_empty = true;
    t3a.error = E::Read;
    expect(t3a, "ambiguous", R::ErrorNotAllowListed);
    // T3c / T9d(i) the body write meets the RST.
    SendFacts t3c;
    t3c.header_writer_fired = true;
    t3c.upload_progress_fired = true;
    t3c.error = E::Write;
    expect(t3c, "ambiguous", R::ErrorNotAllowListed);
    // T4e silent server: read timeout, no deadline.
    SendFacts t4e = written();
    t4e.ack_sampled = false;
    t4e.unacked_zero_at_final = false;
    t4e.error = E::Read;
    expect(t4e, "ambiguous", R::ErrorNotAllowListed);
    // An allow-listed error once the writer fired (T8c without M4) is never not_sent.
    SendFacts t8c;
    t8c.header_writer_fired = true;
    t8c.error = E::Connection;
    expect(t8c, "ambiguous", R::ErrorAfterHeaderWriter);
}

TEST_CASE("outcome: T4a/b/T4f/T5b a deadline before a 2xx status line is ambiguous",
          "[outbound_send_outcome]") {
    // T4a/b drip in the status line / headers, cut at D.
    SendFacts t4a = written();
    t4a.ack_sampled = false;
    t4a.unacked_zero_at_final = false;
    t4a.deadline_fired = true;
    t4a.watchdog_cut = true;
    t4a.error = E::Read;
    expect(t4a, "ambiguous", R::DeadlineExceeded);
    // T4f endless 100 Continue: no final status.
    SendFacts t4f = t4a;
    t4f.error = E::Canceled;
    expect(t4f, "ambiguous", R::DeadlineExceeded);
    // T5b 8 MiB body, server stops reading: body never handed, cut mid-write.
    SendFacts t5b;
    t5b.header_writer_fired = true;
    t5b.upload_progress_fired = true;
    t5b.deadline_fired = true;
    t5b.watchdog_cut = true;
    t5b.error = E::Write;
    expect(t5b, "ambiguous", R::DeadlineExceeded);
    // Step 7 comes before step 8: an allow-listed error after the writer, at D.
    SendFacts conn = t4a;
    conn.error = E::Connection;
    expect(conn, "ambiguous", R::DeadlineExceeded);
    // deadline_fired alone (no cut) is enough.
    SendFacts late = t4a;
    late.watchdog_cut = false;
    expect(late, "ambiguous", R::DeadlineExceeded);
}

TEST_CASE("outcome: T4c/d a deadline after a 2xx with the body written is effect_assumed",
          "[outbound_send_outcome]") {
    // T4c Content-Length body cut at D: truncated too, deadline wins (A-NS3).
    SendFacts t4c = failed_after_2xx(E::Read);
    t4c.deadline_fired = true;
    t4c.watchdog_cut = true;
    t4c.body_truncated = true;
    expect(t4c, "effect_assumed", R::SuccessDeadline);
    // T4d chunked body cut at D.
    SendFacts t4d = failed_after_2xx(E::Read);
    t4d.deadline_fired = true;
    t4d.watchdog_cut = true;
    t4d.body_read_failed = true;
    expect(t4d, "effect_assumed", R::SuccessDeadline);
}

TEST_CASE("outcome: T7a-e/T7g a 2xx body over the cap, truncated or failed is effect_assumed",
          "[outbound_send_outcome]") {
    // T7a honest 64 MiB, T7b endless chunked, T7c lying Content-Length: over the cap.
    SendFacts t7a = failed_after_2xx(E::Read);
    t7a.body_over_cap = true;
    expect(t7a, "effect_assumed", R::SuccessOverCap);
    // T7d no length, endless until close: over the cap, close-delimited, no cut.
    SendFacts t7d = t7a;
    t7d.body_close_delimited = true;
    expect(t7d, "effect_assumed", R::SuccessOverCap);
    // T7g Content-Length 1000, 500 bytes, FIN.
    SendFacts t7g = failed_after_2xx(E::Read);
    t7g.body_truncated = true;
    expect(t7g, "effect_assumed", R::SuccessTruncated);
    // RST mid-body.
    SendFacts rst = failed_after_2xx(E::Read);
    rst.body_read_failed = true;
    expect(rst, "effect_assumed", R::SuccessBodyReadFailed);
}

TEST_CASE("outcome: EF-200-fit/EF-204-fit a 2xx while the handed body is unacked is "
          "ambiguous final_mid_body",
          "[outbound_send_outcome]") {
    // The send succeeds, but the FIRST ack sample (response_handler, or the logger for 204) saw
    // unacked payload (A-NS2: a later drained sample never replaces it).
    for (const int status : {200, 204}) {
        SendFacts f = done(status);
        f.unacked_zero_at_final = false;
        expect(f, "ambiguous", R::FinalMidBody);
    }
}

TEST_CASE("outcome: T9e a 2xx before any body byte left is ambiguous final_before_body",
          "[outbound_send_outcome]") {
    SendFacts t9e;
    t9e.send_ok = true;
    t9e.header_writer_fired = true;
    t9e.status = 200;
    expect(t9e, "ambiguous", R::FinalBeforeBody);
    // K.4: a call that ended in Error::Write may have put body bytes out before upload_progress.
    SendFacts write = t9e;
    write.send_ok = false;
    write.error = E::Write;
    expect(write, "ambiguous", R::FinalMidBody);
    // upload_progress fired: some body bytes were handed.
    SendFacts partial = t9e;
    partial.upload_progress_fired = true;
    expect(partial, "ambiguous", R::FinalMidBody);
}

TEST_CASE("outcome: EF-200-big a 2xx read after a failed write is ambiguous final_mid_body",
          "[outbound_send_outcome]") {
    // Status from res.status, Error::Write, no ack sample: a K.1 reason, not final_ack_unsampled
    // (A-NS1, S3REP:60).
    SendFacts f;
    f.header_writer_fired = true;
    f.upload_progress_fired = true;
    f.status = 200;
    f.error = E::Write;
    expect(f, "ambiguous", R::FinalMidBody);
}

TEST_CASE("outcome: a 2xx with the body handed but no ack sample is ambiguous final_ack_unsampled",
          "[outbound_send_outcome]") {
    SendFacts f = failed_after_2xx(E::Read);
    f.ack_sampled = false;
    f.unacked_zero_at_final = false;
    expect(f, "ambiguous", R::FinalAckUnsampled);
    f.send_ok = true;
    f.error = E::Success;
    expect(f, "ambiguous", R::FinalAckUnsampled);
}

TEST_CASE("outcome: EF-413-big a non-2xx after a failed write is ambiguous",
          "[outbound_send_outcome]") {
    SendFacts f;
    f.header_writer_fired = true;
    f.upload_progress_fired = true;
    f.status = 413;
    f.error = E::Write;
    expect(f, "ambiguous", R::ErrorNotAllowListed);
}

TEST_CASE("outcome: EF-204-read/T4g/T6/T7h/T10 a complete response is definite",
          "[outbound_send_outcome]") {
    expect(done(204), "definite", R::Complete);        // EF-204-read
    expect(done(200), "definite", R::Complete);        // T4g, T7h
    for (const int status : {301, 302, 303, 307, 308}) // T6, never followed
        expect(done(status), "definite", R::Complete);
    expect(done(401), "definite", R::Complete); // T10a
    expect(done(407), "definite", R::Complete); // T10b
    expect(done(417), "definite", R::Complete); // T9c
    // A non-2xx early final keeps its definite (K.3), even with unacked payload.
    SendFacts early_413 = done(413);
    early_413.unacked_zero_at_final = false;
    expect(early_413, "definite", R::Complete);
}

TEST_CASE("outcome: a bodyless 2xx counts as fully written", "[outbound_send_outcome]") {
    // A-NS4: an empty body is handed and acked by definition (PLAN:431, S3REP:61).
    SendFacts f;
    f.send_ok = true;
    f.header_writer_fired = true;
    f.request_body_empty = true;
    f.status = 200;
    expect(f, "definite", R::Complete);
    // The head itself unacked at the final: still definite.
    f.ack_sampled = true;
    expect(f, "definite", R::Complete);
    // Conflicting Content-Length in the answer: Q1 gives effect_assumed.
    SendFacts bad = f;
    bad.send_ok = false;
    bad.error = E::Read;
    bad.body_read_failed = true;
    expect(bad, "effect_assumed", R::SuccessBodyReadFailed);
}

TEST_CASE("outcome: a 2xx with an encoded body is effect_assumed even when the send succeeded",
          "[outbound_send_outcome]") {
    // A-NB2: 200 + br (or gzip) within the cap.
    SendFacts br = done(200);
    br.body_not_identity = true;
    expect(br, "effect_assumed", R::SuccessBodyEncoded);
    // Encoded wins over every other EffectAssumed reason (A-NS3).
    SendFacts big = failed_after_2xx(E::Read);
    big.body_not_identity = true;
    big.body_over_cap = true;
    big.deadline_fired = true;
    expect(big, "effect_assumed", R::SuccessBodyEncoded);
    // A-NB2b: a non-2xx encoded body is Complete (bytes dropped, body_not_identity reported).
    SendFacts err = done(500);
    err.body_not_identity = true;
    expect(err, "definite", R::Complete);
}

TEST_CASE("outcome: a close-delimited body ended by our own cut is never definite",
          "[outbound_send_outcome]") {
    // A-NB1: plain HTTP, no length, drip past D; our shutdown reads as EOF and send() succeeds.
    SendFacts f = done(200);
    f.body_close_delimited = true;
    f.watchdog_cut = true;
    expect(f, "effect_assumed", R::SuccessDeadline);
    SendFacts not_found = f;
    not_found.status = 404;
    expect(not_found, "ambiguous", R::DeadlineExceeded);
    // Controls: the peer's own close, and a cut after a length-framed body was read.
    SendFacts peer_close = done(200);
    peer_close.body_close_delimited = true;
    expect(peer_close, "definite", R::Complete);
    SendFacts framed = done(200);
    framed.watchdog_cut = true;
    expect(framed, "definite", R::Complete);
}

TEST_CASE("outcome: inconsistent inputs never give not_sent (A-NS7)", "[outbound_send_outcome]") {
    // Allow-listed error and the writer never fired, but some other fact says bytes may have left.
    SendFacts ok = pre_write(E::Connection);
    ok.send_ok = true;
    CHECK(outcome_of(classify(ok)) != SendOutcome::NotSent);
    for (const int status : {200, 302, 500}) {
        SendFacts st = pre_write(E::Connection);
        st.status = status;
        CHECK(outcome_of(classify(st)) != SendOutcome::NotSent);
    }
    SendFacts up = pre_write(E::Connection);
    up.upload_progress_fired = true;
    expect(up, "ambiguous", R::ErrorAfterHeaderWriter);
    SendFacts rr = pre_write(E::Connection);
    rr.reconnect_refused = true;
    expect(rr, "ambiguous", R::ReconnectRefused);
    // A-S5: a handed body or an ack sample means request bytes were written, so the facts
    // contradict "nothing can have left". They fall through to the later fail-closed steps.
    SendFacts handed = pre_write(E::Connection);
    handed.body_handed = true;
    expect(handed, "ambiguous", R::ErrorAfterHeaderWriter);
    SendFacts acked = pre_write(E::Connection);
    acked.ack_sampled = true;
    expect(acked, "ambiguous", R::ErrorAfterHeaderWriter);
    SendFacts handed_late = handed;
    handed_late.deadline_fired = true;
    expect(handed_late, "ambiguous", R::DeadlineExceeded);
    SendFacts acked_late = acked;
    acked_late.watchdog_cut = true;
    expect(acked_late, "ambiguous", R::DeadlineExceeded);
    // The writer condition is not part of K.1: a 2xx with no body handed is final_before_body.
    SendFacts no_writer;
    no_writer.send_ok = true;
    no_writer.status = 200;
    expect(no_writer, "ambiguous", R::FinalBeforeBody);
    // A non-allow-listed error before the writer is never not_sent.
    expect(pre_write(E::Read), "ambiguous", R::ErrorNotAllowListed);
    expect(pre_write(E::Unknown), "ambiguous", R::ErrorNotAllowListed);
    // !send_ok with Error::Success (a library that forgot the error) is not complete.
    expect(pre_write(E::Success), "ambiguous", R::ErrorNotAllowListed);
}

TEST_CASE("outcome: effect_assumed reasons follow the A-NS3 priority", "[outbound_send_outcome]") {
    SendFacts f = failed_after_2xx(E::Read);
    f.body_not_identity = true;
    f.deadline_fired = true;
    f.body_over_cap = true;
    f.body_truncated = true;
    f.body_read_failed = true;
    expect(f, "effect_assumed", R::SuccessBodyEncoded);
    f.body_not_identity = false;
    expect(f, "effect_assumed", R::SuccessDeadline);
    f.deadline_fired = false;
    f.watchdog_cut = true;
    expect(f, "effect_assumed", R::SuccessDeadline);
    f.watchdog_cut = false;
    expect(f, "effect_assumed", R::SuccessOverCap);
    f.body_over_cap = false;
    expect(f, "effect_assumed", R::SuccessTruncated);
    f.body_truncated = false;
    expect(f, "effect_assumed", R::SuccessBodyReadFailed);
    f.body_read_failed = false; // any other failure after the 2xx
    expect(f, "effect_assumed", R::SuccessBodyReadFailed);
}

TEST_CASE("outcome: a 2xx read before a refused reconnect is effect_assumed",
          "[outbound_send_outcome]") {
    // Step 5 precedes step 6 (Q1 / C6): a 2xx status line was read with the body fully written, so
    // the effect is assumed, whatever M4 refused afterwards. ReconnectRefused is for the case
    // where no 2xx was read.
    SendFacts f = failed_after_2xx(E::Connection);
    f.reconnect_refused = true;
    expect(f, "effect_assumed", R::SuccessBodyReadFailed);
    f.deadline_fired = true;
    expect(f, "effect_assumed", R::SuccessDeadline);
}

TEST_CASE("outcome: A-S4 a send that returned true with no status is not definite",
          "[outbound_send_outcome]") {
    // send_ok, Success, status 0: a "complete response" with no status line is inconsistent.
    // It is Ambiguous (step 8), or a deadline reason (step 7) when the deadline fired.
    expect(done(0), "ambiguous", R::ErrorNotAllowListed);
    SendFacts bodyless = done(0);
    bodyless.request_body_empty = true;
    bodyless.body_handed = false;
    expect(bodyless, "ambiguous", R::ErrorNotAllowListed);
    SendFacts late = done(0);
    late.deadline_fired = true;
    expect(late, "ambiguous", R::DeadlineExceeded);
    // A reconnect refused after such a send is step 6, as for any other incomplete response.
    SendFacts refused = done(0);
    refused.reconnect_refused = true;
    expect(refused, "ambiguous", R::ReconnectRefused);
}

TEST_CASE("outcome: A-S4 rev 2 a send that returned true with status below 100 is not definite",
          "[outbound_send_outcome]") {
    // httplib's Response::status defaults to -1 ("no status line read"); a transport that copied
    // it would hand classify -1. Any value below 100 is "no status", exactly as 0 is.
    for (const int status : {-1, 99}) {
        INFO("status=" << status);
        expect(done(status), "ambiguous", R::ErrorNotAllowListed);
        SendFacts late = done(status);
        late.deadline_fired = true;
        expect(late, "ambiguous", R::DeadlineExceeded);
        SendFacts refused = done(status);
        refused.reconnect_refused = true;
        expect(refused, "ambiguous", R::ReconnectRefused);
    }
    // Step 1 reads `status == 0` only: -1 is not "nothing was read" there, so no NotSent. The
    // failure falls through to step 8 (ambiguous), the safe direction.
    SendFacts failed;
    failed.error = httplib::Error::Connection;
    failed.status = -1;
    expect(failed, "ambiguous", R::ErrorAfterHeaderWriter);
}

TEST_CASE("outcome: A-S4 rev 3 a send that returned true with a final 1xx is not definite",
          "[outbound_send_outcome]") {
    // A 1xx is interim: a final status of 100..199 (101, 102, 103, ...) is no final response, so
    // it is never complete and never definite. 200 is the smallest complete status.
    for (const int status : {100, 101, 102, 103, 199}) {
        INFO("status=" << status);
        CHECK_FALSE(response_complete(done(status)));
        expect(done(status), "ambiguous", R::ErrorNotAllowListed);
        SendFacts bodyless = done(status);
        bodyless.request_body_empty = true;
        bodyless.body_handed = false;
        bodyless.ack_sampled = false;
        expect(bodyless, "ambiguous", R::ErrorNotAllowListed);
        SendFacts late = done(status);
        late.deadline_fired = true;
        expect(late, "ambiguous", R::DeadlineExceeded);
        SendFacts refused = done(status);
        refused.reconnect_refused = true;
        expect(refused, "ambiguous", R::ReconnectRefused);
    }
    CHECK(response_complete(done(200)));
    expect(done(200), "definite", R::Complete);
    expect(done(204), "definite", R::Complete);
}

TEST_CASE("outcome: A-S4 a 2xx that returned true with a body flag set is effect_assumed",
          "[outbound_send_outcome]") {
    // The body flags say the body was not delivered whole; send() returning true does not undo
    // them. Step 5 reason priority applies (A-NS3); never Complete.
    for (const int status : {200, 204, 299}) {
        SendFacts over = done(status);
        over.body_over_cap = true;
        expect(over, "effect_assumed", R::SuccessOverCap);
        SendFacts cut = done(status);
        cut.body_truncated = true;
        expect(cut, "effect_assumed", R::SuccessTruncated);
        SendFacts failed = done(status);
        failed.body_read_failed = true;
        expect(failed, "effect_assumed", R::SuccessBodyReadFailed);
    }
    SendFacts all = done(200);
    all.body_over_cap = true;
    all.body_truncated = true;
    all.body_read_failed = true;
    expect(all, "effect_assumed", R::SuccessOverCap);
    all.body_over_cap = false;
    expect(all, "effect_assumed", R::SuccessTruncated);
    all.body_truncated = false;
    expect(all, "effect_assumed", R::SuccessBodyReadFailed);
    // The higher-priority reasons still win.
    SendFacts deadline = done(200);
    deadline.body_over_cap = true;
    deadline.deadline_fired = true;
    expect(deadline, "effect_assumed", R::SuccessDeadline);
    SendFacts encoded = done(200);
    encoded.body_over_cap = true;
    encoded.body_not_identity = true;
    expect(encoded, "effect_assumed", R::SuccessBodyEncoded);
    // A 2xx whose request body was not acknowledged stays a K.4 reason (steps 2-4 come first).
    SendFacts unacked = done(200);
    unacked.body_truncated = true;
    unacked.unacked_zero_at_final = false;
    expect(unacked, "ambiguous", R::FinalMidBody);
}

TEST_CASE("outcome: A-S4 a non-2xx that returned true with a body flag set is ambiguous",
          "[outbound_send_outcome]") {
    // Not a complete response (step 8), whatever the status class.
    for (const int status : {301, 413, 503}) {
        SendFacts over = done(status);
        over.body_over_cap = true;
        expect(over, "ambiguous", R::ErrorNotAllowListed);
        SendFacts cut = done(status);
        cut.body_truncated = true;
        expect(cut, "ambiguous", R::ErrorNotAllowListed);
        SendFacts failed = done(status);
        failed.body_read_failed = true;
        expect(failed, "ambiguous", R::ErrorNotAllowListed);
    }
    SendFacts late = done(503);
    late.body_over_cap = true;
    late.watchdog_cut = true;
    expect(late, "ambiguous", R::DeadlineExceeded);
}

TEST_CASE("outcome: is_2xx bounds", "[outbound_send_outcome]") {
    CHECK_FALSE(is_2xx(0));
    CHECK_FALSE(is_2xx(199));
    CHECK(is_2xx(200));
    CHECK(is_2xx(299));
    CHECK_FALSE(is_2xx(300));
}

// ---------------------------------------------------------------- exhaustive walk (A-NS7b)

namespace {

constexpr int kFactBits = 15;

/// Facts that agree with a "complete response" (spec A-S4 rev 3): a final status was read
/// (httplib's "none" is -1, the transport's is 0; a 1xx is interim, so anything below 200 is no
/// final status) and no body flag says the body was not delivered whole.
bool consistent_facts(const SendFacts& f) {
    return f.status >= 200 && !f.body_over_cap && !f.body_truncated && !f.body_read_failed;
}

SendFacts facts_from(unsigned bits, E error, int status) {
    const auto bit = [bits](int i) {
        return ((bits >> i) & 1u) != 0;
    };
    SendFacts f;
    f.send_ok = bit(0);
    f.header_writer_fired = bit(1);
    f.upload_progress_fired = bit(2);
    f.reconnect_refused = bit(3);
    f.deadline_fired = bit(4);
    f.watchdog_cut = bit(5);
    f.body_close_delimited = bit(6);
    f.request_body_empty = bit(7);
    f.body_handed = bit(8);
    f.ack_sampled = bit(9);
    f.unacked_zero_at_final = bit(10);
    f.body_over_cap = bit(11);
    f.body_truncated = bit(12);
    f.body_read_failed = bit(13);
    f.body_not_identity = bit(14);
    f.error = error;
    f.status = status;
    return f;
}

std::string describe(unsigned bits, E error, int status, R got) {
    return "bits=" + std::to_string(bits) + " error=" + std::to_string(static_cast<int>(error)) +
           " status=" + std::to_string(status) + " got=" + std::string(reason_name(got));
}

} // namespace

TEST_CASE("outcome: exhaustive walk keeps the C5, C6 and K safety properties",
          "[outbound_send_outcome]") {
    constexpr std::array kStatuses{-1, 0, 99, 100, 101, 102, 103, 199, 200, 299, 301, 413, 503};
    std::size_t combos = 0;
    std::size_t violations = 0;
    std::string first;
    std::array<bool, kOutcomeReasonCount + 1> seen{};
    const auto fail = [&](const char* what, unsigned bits, E e, int status, R got) {
        if (violations++ == 0)
            first = std::string(what) + ": " + describe(bits, e, status, got);
    };

    for (unsigned bits = 0; bits < (1u << kFactBits); ++bits) {
        for (int ei = 0; ei <= kLastError; ++ei) {
            const auto e = static_cast<E>(ei);
            for (const int status : kStatuses) {
                ++combos;
                const SendFacts f = facts_from(bits, e, status);
                const R r = classify(f);
                const SendOutcome o = outcome_of(r);
                seen[static_cast<std::size_t>(r)] = true;
                const bool two_xx = status >= 200 && status < 300;
                const bool complete = f.send_ok && e == E::Success &&
                                      !(f.watchdog_cut && f.body_close_delimited) &&
                                      consistent_facts(f);
                const bool any_body_flag =
                    f.body_over_cap || f.body_truncated || f.body_read_failed;
                const bool k1 = !f.request_body_empty &&
                                (!f.body_handed || !f.ack_sampled || !f.unacked_zero_at_final);
                const bool pre_write = !f.send_ok && !f.header_writer_fired && status == 0 &&
                                       !f.upload_progress_fired && !f.reconnect_refused &&
                                       !f.body_handed && !f.ack_sampled &&
                                       pre_write_allow_listed(e);

                // (a) NotSent only (and always) in the tightened C5 state.
                if ((o == SendOutcome::NotSent) != pre_write)
                    fail("(a) not_sent", bits, e, status, r);
                // (b) Definite only for a complete response that is not an early or encoded 2xx.
                if (o == SendOutcome::Definite &&
                    (!complete || (two_xx && (f.body_not_identity || k1))))
                    fail("(b) definite", bits, e, status, r);
                if ((r == R::Complete) !=
                    (complete && !f.reconnect_refused && !(two_xx && (f.body_not_identity || k1))))
                    fail("(b) complete iff", bits, e, status, r);
                // A-S4: Complete needs consistent facts, whatever else is set.
                if (r == R::Complete && !consistent_facts(f))
                    fail("A-S4 complete", bits, e, status, r);
                // A-S4: a 2xx that returned true with a body flag, past K.1, is EffectAssumed.
                if (two_xx && !k1 && f.send_ok && e == E::Success && any_body_flag &&
                    o != SendOutcome::EffectAssumed)
                    fail("A-S4 effect_assumed", bits, e, status, r);
                // K.1 / Q1: EffectAssumed only for a 2xx whose body was fully written.
                if (o == SendOutcome::EffectAssumed && (!two_xx || k1))
                    fail("effect_assumed", bits, e, status, r);
                // K.1: an early 2xx (not pre-write) is always Ambiguous.
                if (two_xx && k1 && o != SendOutcome::Ambiguous)
                    fail("k1 ambiguous", bits, e, status, r);
                // K.5: final_before_body only when no body byte can have left.
                if (r == R::FinalBeforeBody && (f.upload_progress_fired || e == E::Write))
                    fail("final_before_body", bits, e, status, r);
                // Deadline reasons only with a deadline or a cut.
                if ((r == R::DeadlineExceeded || r == R::SuccessDeadline) &&
                    !(f.deadline_fired || f.watchdog_cut))
                    fail("deadline reason", bits, e, status, r);
                // A-NN11: classify never returns a reason the transport sets itself.
                if (set_outside_classify(r) || r == R::kCount)
                    fail("A-NN11", bits, e, status, r);
            }
        }
    }

    INFO(first);
    CHECK(combos == (std::size_t{1} << kFactBits) * static_cast<std::size_t>(kLastError + 1) *
                        kStatuses.size());
    CHECK(violations == 0);
    // Every reason classify may return is reachable, PreWriteError included.
    for (std::size_t i = 0; i < kOutcomeReasonCount; ++i) {
        const auto r = static_cast<R>(i);
        INFO(reason_name(r));
        CHECK(seen[i] == !set_outside_classify(r));
    }
}

// ---------------------------------------------------------------- taxonomy

TEST_CASE("outcome: kSendOutcomeLabels follows SendOutcome order", "[outbound_send_outcome]") {
    REQUIRE(kSendOutcomeLabels.size() == 4);
    CHECK(label(SendOutcome::NotSent) == "not_sent");
    CHECK(label(SendOutcome::Ambiguous) == "ambiguous");
    CHECK(label(SendOutcome::Definite) == "definite");
    CHECK(label(SendOutcome::EffectAssumed) == "effect_assumed");
    for (std::size_t i = 0; i < kOutcomeReasonCount; ++i)
        CHECK(static_cast<std::size_t>(outcome_of(static_cast<R>(i))) < kSendOutcomeLabels.size());
}

TEST_CASE("outcome: reason_name is unique snake_case for every reason", "[outbound_send_outcome]") {
    std::set<std::string_view> names;
    for (std::size_t i = 0; i < kOutcomeReasonCount; ++i) {
        const std::string_view n = reason_name(static_cast<R>(i));
        INFO(n);
        REQUIRE_FALSE(n.empty());
        CHECK(n != "unknown");
        CHECK(n.front() != '_');
        CHECK(n.back() != '_');
        CHECK(n.find("__") == std::string_view::npos);
        bool snake = true;
        for (const char c : n)
            snake = snake && ((c >= 'a' && c <= 'z') || c == '_');
        CHECK(snake);
        names.insert(n);
    }
    CHECK(names.size() == kOutcomeReasonCount);
    CHECK(reason_name(R::kCount) == "unknown");
}

TEST_CASE("outcome: pre_write_allow_listed is exactly the spike's eight errors",
          "[outbound_send_outcome]") {
    const std::set<E> allow{
        E::Connection,      E::ConnectionTimeout,     E::BindIPAddress,
        E::SSLConnection,   E::SSLServerVerification, E::SSLServerHostnameVerification,
        E::SSLLoadingCerts, E::InvalidHeaders};
    const std::set<E> local{E::InvalidHeaders, E::SSLLoadingCerts, E::BindIPAddress};
    for (int ei = 0; ei <= kLastError; ++ei) {
        const auto e = static_cast<E>(ei);
        INFO(ei);
        CHECK(pre_write_allow_listed(e) == allow.contains(e));
        CHECK(local_failure(e) == local.contains(e));
    }
}
