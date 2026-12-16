#pragma once

/// @file outbound_send_classify.hpp
/// The facts one httplib send leaves behind (`SendFacts`) and the ONE rule that turns them into an
/// `OutcomeReason` (`classify`), for the outbound transport. This PR adds no transport and
/// no include check: its only includer is its unit test. The transport (outbound_transport.cpp,
/// in the next PR) will be the only production includer, and that PR will add the lexical check
/// that enforces it; everything else will use the httplib-free `outbound_send_outcome.hpp`.
///
/// SOURCES. spike-plan §0 C5 (header-writer rule), C6 (Q1: failure after a
/// 2xx status line with the body written is `effect_assumed`), K.1-K.4 (an early 2xx final is
/// `ambiguous`), and the interface spec draft 2.1 amendments (A-NB1, A-NB2, A-NS1,
/// A-NS3, A-NS4, A-NS7). The pre-write allow-list is the spike's `allow_listed()`,
/// unchanged.
///
/// The facts are built AFTER the watchdog is stopped and joined, so no fact changes under
/// `classify`. `classify` never returns a reason for which `set_outside_classify` is true.
///
/// Pure: no I/O.

#include <httplib.h>

#include "outbound_send_outcome.hpp"

namespace yuzu::server::outbound {

/// Errors after which, with the header writer never fired, no request byte can have left
/// (spike-plan §0 C5). CLOSED: exactly the spike's `allow_listed()`. Everything else, `Read`,
/// `Write`, `Canceled` and `Unknown` included, is never `NotSent`.
[[nodiscard]] constexpr bool pre_write_allow_listed(httplib::Error e) noexcept {
    using E = httplib::Error;
    switch (e) {
    case E::Connection:
    case E::ConnectionTimeout:
    case E::BindIPAddress:
    case E::SSLConnection:
    case E::SSLServerVerification:
    case E::SSLServerHostnameVerification:
    case E::SSLLoadingCerts:
    case E::InvalidHeaders:
        return true;
    default:
        return false;
    }
}

/// Pre-write errors caused by this host, not by the destination. `InvalidHeaders` and
/// `SSLLoadingCerts` do not depend on the address, so a second address would fail the same way.
/// `BindIPAddress` may not repeat on an address of another family (the source address has one
/// family). The address loop is to stop on all three (R4, N6), which can skip an address of
/// another family that would have worked.
[[nodiscard]] constexpr bool local_failure(httplib::Error e) noexcept {
    using E = httplib::Error;
    return e == E::InvalidHeaders || e == E::SSLLoadingCerts || e == E::BindIPAddress;
}

static_assert(pre_write_allow_listed(httplib::Error::InvalidHeaders) &&
                  pre_write_allow_listed(httplib::Error::SSLLoadingCerts) &&
                  pre_write_allow_listed(httplib::Error::BindIPAddress),
              "a local failure is a pre-write error that ends the loop");

/// Everything `classify` reads. Defaults describe "nothing happened"; the transport (next PR) will
/// set each field from its hooks after the watchdog is joined.
struct SendFacts {
    bool send_ok = false;                           ///< `send()` returned true
    httplib::Error error = httplib::Error::Success; ///< the error `send()` left
    bool header_writer_fired = false;   ///< any attempt; set on entry to the header writer
    bool upload_progress_fired = false; ///< `req.upload_progress` ran at least once
    bool reconnect_refused = false;     ///< M4 refused a connect after the writer fired
    bool deadline_fired = false;        ///< now >= D when `send()` returned false
    bool watchdog_cut = false;          ///< the watchdog shut down an adopted socket (A-NB1)
    bool body_close_delimited = false;  ///< final response had no Content-Length and no chunking
    int status = 0; ///< response_handler status, else res.status (204 / HEAD / failed write);
                    ///< 0 = none: the transport must store 0, never httplib's -1, for "none";
                    ///< 0 is the only "none" that step 1 turns into NotSent. Any other value below
                    ///< 100 (-1, 99) is no status for `response_complete` (A-S4 rev 2) but is
                    ///< treated as unknown by step 1: with a connect error it stays Ambiguous.
                    ///< A final 1xx (100..199) is no final status either (A-S4 rev 3)
    bool request_body_empty = false;    ///< the request had no body (counts as handed and acked)
    bool body_handed = false;           ///< upload_progress reached the body size
    bool ack_sampled = false;           ///< an unacked-payload sample was taken at the final
    bool unacked_zero_at_final = false; ///< that FIRST sample read 0 unacked payload (J.3)
    bool body_over_cap = false;         ///< response body over `kTransportBodyCap` (A-NN2)
    bool body_truncated = false;        ///< fewer body bytes than the framing promised
    bool body_read_failed = false;      ///< the body read failed otherwise
    bool body_not_identity = false; ///< response Content-Encoding is not identity (bytes dropped)
};

[[nodiscard]] constexpr bool is_2xx(int status) noexcept {
    return status >= 200 && status < 300;
}

/// A complete response. A-NB1: a close-delimited body ended by our own watchdog's shutdown reads as
/// a clean EOF over plain HTTP; over TLS the read fails instead. Either way it is not complete, so
/// a `true` from `send()` is not a complete response then. A-S4 (fail closed): the
/// facts must also agree with it (A-S4 rev 2). A `true` with no final status (below 200: httplib's
/// "none" is -1, ours is 0, and a 1xx, 101..199, is interim and never final: A-S4 rev 3), or with a
/// body flag saying the body was over the cap, cut short or unreadable, is inconsistent and never
/// complete, whatever the status class.
[[nodiscard]] constexpr bool response_complete(const SendFacts& f) noexcept {
    return f.send_ok && f.error == httplib::Error::Success &&
           !(f.watchdog_cut && f.body_close_delimited) && f.status >= 200 && !f.body_over_cap &&
           !f.body_truncated && !f.body_read_failed;
}

/// Spec d2.1 "Classification": nine steps, first match wins. The order is part of the rule.
[[nodiscard]] constexpr OutcomeReason classify(const SendFacts& f) noexcept {
    using R = OutcomeReason;
    const bool complete = response_complete(f);
    const bool two_xx = is_2xx(f.status);
    const bool cut = f.deadline_fired || f.watchdog_cut;

    // 1. C5, tightened (A-NS7, A-S5): nothing can have left. Extra conditions only shrink NotSent;
    //    a handed body or an ack sample contradicts "nothing left" and falls through (fail closed).
    if (!f.send_ok && !f.header_writer_fired && f.status == 0 && !f.upload_progress_fired &&
        !f.reconnect_refused && !f.body_handed && !f.ack_sampled && pre_write_allow_listed(f.error))
        return R::PreWriteError;
    // 2. K.1 / K.4: 2xx before the body was handed. Before-body only if no byte can have left.
    if (two_xx && !f.request_body_empty && !f.body_handed)
        return !f.upload_progress_fired && f.error != httplib::Error::Write ? R::FinalBeforeBody
                                                                            : R::FinalMidBody;
    // 3. Handed, but no ack sample: "fully written" is unknown (A-NS1).
    if (two_xx && !f.request_body_empty && f.body_handed && !f.ack_sampled)
        return R::FinalAckUnsampled;
    // 4. K.4 option (b): handed but not acknowledged when the final arrived.
    if (two_xx && !f.request_body_empty && f.ack_sampled && !f.unacked_zero_at_final)
        return R::FinalMidBody;
    // 5. Q1 / C6 (A-NB2): a 2xx after the whole body was written that did not complete (A-S4
    //    included: inconsistent facts), or whose body was not identity-encoded. Reasons in
    //    priority order (A-NS3).
    if (two_xx && (f.body_not_identity || !complete)) {
        if (f.body_not_identity)
            return R::SuccessBodyEncoded;
        if (cut)
            return R::SuccessDeadline;
        if (f.body_over_cap)
            return R::SuccessOverCap;
        if (f.body_truncated)
            return R::SuccessTruncated;
        return R::SuccessBodyReadFailed; // body_read_failed, or any other failure after the 2xx
    }
    // 6. M4.
    if (f.reconnect_refused)
        return R::ReconnectRefused;
    // 7. Deadline before a 2xx status line was read.
    if (!complete && cut)
        return R::DeadlineExceeded;
    // 8. Any other failure once a byte may have left.
    if (!complete)
        return pre_write_allow_listed(f.error) ? R::ErrorAfterHeaderWriter : R::ErrorNotAllowListed;
    // 9. Any status read, non-2xx with a non-identity body included (bytes dropped, A-NB2b).
    return R::Complete;
}

// A few fixed cases (A-NS7b); the exhaustive walk is in
// tests/unit/server/test_outbound_send_outcome.cpp.
static_assert([] {
    SendFacts f; // T1a: connect refused
    f.error = httplib::Error::Connection;
    return classify(f);
}() == OutcomeReason::PreWriteError);
static_assert([] {
    SendFacts f; // T9e: 200 on the headers, no body byte sent
    f.send_ok = true;
    f.header_writer_fired = true;
    f.status = 200;
    return classify(f);
}() == OutcomeReason::FinalBeforeBody);
static_assert([] {
    SendFacts f; // close-delimited 200 ended by our own cut (A-NB1)
    f.send_ok = true;
    f.header_writer_fired = true;
    f.upload_progress_fired = true;
    f.watchdog_cut = true;
    f.body_close_delimited = true;
    f.status = 200;
    f.body_handed = true;
    f.ack_sampled = true;
    f.unacked_zero_at_final = true;
    return classify(f);
}() == OutcomeReason::SuccessDeadline);
static_assert([] {
    SendFacts f; // T7h: complete within the cap
    f.send_ok = true;
    f.header_writer_fired = true;
    f.upload_progress_fired = true;
    f.status = 200;
    f.body_handed = true;
    f.ack_sampled = true;
    f.unacked_zero_at_final = true;
    return classify(f);
}() == OutcomeReason::Complete);
static_assert([] {
    SendFacts f; // A-S4: send() returned true but no status was read
    f.send_ok = true;
    f.header_writer_fired = true;
    f.upload_progress_fired = true;
    f.body_handed = true;
    f.ack_sampled = true;
    f.unacked_zero_at_final = true;
    return classify(f);
}() == OutcomeReason::ErrorNotAllowListed);
static_assert([] {
    SendFacts f; // A-S4: a 2xx that returned true with the body over the cap
    f.send_ok = true;
    f.header_writer_fired = true;
    f.upload_progress_fired = true;
    f.status = 200;
    f.body_handed = true;
    f.ack_sampled = true;
    f.unacked_zero_at_final = true;
    f.body_over_cap = true;
    return classify(f);
}() == OutcomeReason::SuccessOverCap);

} // namespace yuzu::server::outbound
