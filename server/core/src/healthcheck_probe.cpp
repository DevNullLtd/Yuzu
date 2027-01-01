#include "healthcheck_probe.hpp"
#include "gateway_peer_pinset.hpp"
#include "outbound_http_client.hpp"

#include <yuzu/server/auth_types.hpp>

#include <csignal>
#include <exception>
#include <future>
#include <ostream>
#include <stdexcept>
#include <string>
#include <thread>

namespace yuzu::server::healthcheck {

#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
std::unique_ptr<httplib::SSLClient> make_tls_client(const HealthcheckTarget& t) {
    // An empty CA path makes httplib's load_client_ca_config() merge the OS trust store when the
    // system-CA mode is Auto (httplib.h v0.59.0:10896-10903), the fallback this probe must never
    // take: refuse instead.
    if (t.trust_anchor.empty())
        return nullptr;
    auto c = std::make_unique<httplib::SSLClient>(t.host, t.port);
    harden_outbound_client(*c, OutboundBodyCap::StatusOnly);
    // SSL_CTX_new can fail (a broken OPENSSL_CONF); httplib then leaves the context null and
    // the dereferences below would crash with no diagnostic. run_healthcheck turns this
    // exception into exit 1 plus one `exception:` line.
    if (!c->is_valid())
        throw std::runtime_error("TLS context unavailable");
    // The anchor goes in through the CA-file setter or the PEM one, NEVER httplib's
    // store-injection setter: with no CA file, directory or PEM set, httplib merges the OS trust
    // store into the context on first connect (0.37.1: load_certs(); 0.59.0:
    // load_client_ca_config() when the system-CA mode is Auto). Both of ours skip that merge and
    // load ONLY the anchor, which is the whole trust
    // decision (the server's own install CA, or the operator's --https-cert). The [live]
    // containment test counts the store after a connect.
    auto* ctx = static_cast<SSL_CTX*>(c->tls_context());
    if (t.partial_chain) {
        // Operator mode: the anchor is the FIRST certificate of the file only (see
        // first_pem_certificate); PARTIAL_CHAIN because it may be non-self-signed. There is no
        // whole-file fallback: set_ca_cert_path loads every block OpenSSL's PEM reader accepts
        // (`CERTIFICATE`, `X509 CERTIFICATE`, `TRUSTED CERTIFICATE`), so a file this function
        // cannot read as "plain certificate first" would trust the issuing CA behind the leaf and,
        // with hostname checking off, any sibling leaf under it. An unreadable or
        // certificate-less file is a loading error naming the anchor instead. The read is
        // bounded (regular files only, 64 KiB): a FIFO, /dev/zero or a huge file cannot hold
        // the probe or its memory, and a non-Ok read takes the same loading-error path.
        const auto anchor = gateway_peer::read_file_bounded(t.trust_anchor.string(), 64 * 1024);
        const auto pem = anchor.status == gateway_peer::FileReadResult::Status::Ok
                             ? first_pem_certificate(anchor.content)
                             : std::string{};
        if (pem.empty())
            throw std::runtime_error(
                "SSL certificate loading failed: the anchor file is missing, unreadable, larger "
                "than 64 KiB, or holds no usable -----BEGIN CERTIFICATE----- block (the first "
                "certificate in it must be a plain CERTIFICATE block holding the server "
                "certificate)");
        X509_STORE_set_flags(SSL_CTX_get_cert_store(ctx), X509_V_FLAG_PARTIAL_CHAIN);
        c->load_ca_cert_store(pem.data(), pem.size());
        // httplib's load_ca_cert_store is void and drops the PEM reader's result: a block with
        // the right markers but an undecodable body would load nothing and surface as a
        // misleading verification failure. The store is empty before this call (no CA path is
        // set; httplib loads certificates only at connect), so exactly one object means it took.
        if (sk_X509_OBJECT_num(X509_STORE_get0_objects(SSL_CTX_get_cert_store(ctx))) != 1)
            throw std::runtime_error(
                "SSL certificate loading failed: the first -----BEGIN CERTIFICATE----- block of "
                "the anchor file does not decode as a certificate");
    } else {
        // Default-CA mode: the one-CA default-ca.pem the server itself writes, loaded whole.
        c->set_ca_cert_path(t.trust_anchor.string());
    }
    c->enable_server_certificate_verification(true);
    c->enable_server_hostname_verification(false);
    c->set_follow_location(false);
    // Quiet shutdown: skip the TLS close_notify exchange. The request's scope exit always
    // closes the session gracefully, and httplib's tls::shutdown calls SSL_shutdown twice,
    // the second waiting for the peer's close_notify on a socket whose SO_RCVTIMEO is the
    // read timeout. A peer that stalls (never answers, so never reads ours) would cost
    // one more read timeout on top of the request deadline (measured +2.0 s). The probe
    // reads one status line and exits, so there is nothing a clean close would protect.
    SSL_CTX_set_quiet_shutdown(ctx, 1);
    return c;
}
#endif

HealthcheckOutcome probe_once(const HealthcheckTarget& t, int max_total_ms) {
    // Heap client + explicit reset before return: httplib 0.37.1's SSLClient
    // destructor can crash after a failed handshake (same workaround as
    // oidc_provider.cpp). 0.59.0 rewrote that destructor and this was not re-tested against it;
    // the explicit reset is kept because it is harmless.
    std::unique_ptr<httplib::ClientImpl> client;
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
    if (t.tls) {
        client = make_tls_client(t);
        if (!client)
            return HealthcheckOutcome{.status = 0, .error = "no trust anchor"};
        harden_outbound_client(*client, OutboundBodyCap::StatusOnly);
    } else
#endif
    {
        client = std::make_unique<httplib::ClientImpl>(t.host, t.port);
        harden_outbound_client(*client, OutboundBodyCap::StatusOnly);
        client->set_follow_location(false);
    }
    // Per-phase knobs: connect, write and read timeouts plus the request-phase ceiling
    // max_total_ms. Name resolution is NOT bounded by the connect timeout on glibc: the vcpkg
    // httplib defines CPPHTTPLIB_USE_NON_BLOCKING_GETADDRINFO, and since the #2431 fix (httplib
    // >= 0.43.2) a timed-out getaddrinfo_a is cancelled and then WAITED for (gai_suspend with no
    // timeout), so the calling thread is held for the system resolver's own timeout. The
    // handshake loop is bounded per select, never in total. Hence run_healthcheck runs this under
    // probe_bounded's absolute kProbeDeadline, which is what actually bounds the caller.
    client->set_connection_timeout(kConnectSec, 0);
    client->set_write_timeout(kWriteSec, 0);
    client->set_read_timeout(kReadSec, 0);
    client->set_max_timeout(max_total_ms);

    HealthcheckOutcome out;
    const auto r = client->Get(t.path);
    if (r) {
        out.status = r->status;
    } else {
        out.error = httplib::to_string(r.error());
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
        if (r.error() == httplib::Error::SSLServerVerification)
            out.error += ": " + httplib::tls::verify_error_string(
                                    static_cast<long>(r.ssl_backend_error()));
#endif
    }
    client.reset();
    return out;
}

std::optional<HealthcheckOutcome> probe_bounded(std::chrono::milliseconds deadline,
                                                std::function<HealthcheckOutcome()> probe) {
    // The packaged_task owns the probe and co-owns the shared state with `done`, so an
    // abandoned worker (deadline first) can finish long after this frame is gone. Unlike a
    // std::async future, a packaged_task future does not block in its destructor.
    std::packaged_task<HealthcheckOutcome()> task(std::move(probe));
    auto done = task.get_future();
    // Raw std::thread join/detach rather than an RAII wrapper: a governance-recorded exemption
    // (#5906). Detach is inherent, since the worker is blocked in an uncancellable OpenSSL or
    // name-resolution call and a joining destructor would block on it. Between construction and
    // the terminal join-or-detach the only statement is wait_for on a valid future, which cannot
    // throw, so no path leaves a joinable thread to terminate the process. If the constructor
    // throws (a pids/thread limit), no thread exists; run_healthcheck turns that into exit 1.
    std::thread worker(std::move(task));
    if (done.wait_for(deadline) != std::future_status::ready) {
        worker.detach();
        return std::nullopt;
    }
    worker.join();
    return done.get();
}

int run_healthcheck(const Config& cfg, std::string_view path, std::ostream& diag,
                    std::function<HealthcheckOutcome(const HealthcheckTarget&)> probe,
                    std::chrono::milliseconds deadline, void (*hard_exit)(int)) {
#ifndef _WIN32
    // httplib ignores SIGPIPE only inside Server::Server() (httplib.h v0.59.0:12956-12958), which this
    // one-shot mode never constructs, and sends with flags 0: a client writing into a reset peer
    // would otherwise die with 141 and no diagnostic. Set before the first socket write.
    std::signal(SIGPIPE, SIG_IGN);
#endif
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
    constexpr bool kTlsSupported = true;
#else
    constexpr bool kTlsSupported = false;
#endif
    const auto target =
        resolve_healthcheck_target(cfg, path, auth::default_cert_dir(), kTlsSupported);
    // The worker owns its copy of `probe` and `target`, so abandoning it (deadline first) is safe.
    // probe_bounded rethrows what the probe threw (httplib can throw: through 0.37.1 it reserved
    // res.body from a peer-claimed Content-Length before its payload ceiling applied, and 0.59.0
    // still reserves up to that ceiling, std::bad_alloc) and a
    // failed thread start (std::system_error). The exit contract is exit 1 plus one line for
    // either, never an abort.
    std::optional<HealthcheckOutcome> outcome;
    try {
        outcome = probe_bounded(deadline, [probe = std::move(probe), target] {
            return probe(target);
        });
    } catch (const std::exception& e) {
        outcome = HealthcheckOutcome{.status = 0, .error = std::string{"exception: "} + e.what()};
    } catch (...) {
        outcome = HealthcheckOutcome{.status = 0, .error = "unknown exception"};
    }
    const bool timed_out = !outcome;
    if (timed_out)
        outcome = HealthcheckOutcome{
            .status = 0, .error = "timed out after " + std::to_string(deadline.count()) + " ms"};
    const HealthcheckOutcome& result = *outcome;
    const int code = healthcheck_exit_code(result);
    if (code != 0) {
        diag << healthcheck_diagnostic(target, result) << '\n';
        diag.flush(); // required before hard_exit: _Exit runs no stream destructors
    }
    // The abandoned worker is blocked in httplib/OpenSSL, so production skips static destructors
    // (std::_Exit). A test hook that returns falls through to `return code`.
    if (timed_out)
        hard_exit(code);
    return code;
}

} // namespace yuzu::server::healthcheck
