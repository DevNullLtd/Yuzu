/**
 * test_outbound_credential_rotation.cpp -- outbound REST engine: rotating a connection's
 * credential by stage then promote while requests are being sent. The sender runs for real
 * (several worker threads where the case says so) over a fake request queue, a fake audit sink and
 * a fake vendor; the connection side is either an in-memory model of the connection row or, in the
 * [pg] cases, the real OutboundConnectionStore, so the same scenario is run against both.
 *
 * What is pinned here: while a credential is rotated, no request ends failed
 * because of the rotation; each send carries either the whole old or the whole new credential
 * (a Basic user name and its secret, or an OAuth client's access token, never a mix); a send whose
 * connection snapshot is taken after the switch carries the new one; and staging or discarding a
 * next credential changes no send and drops no cached token. The interleavings
 * are: a promote while a send is on the wire, between the snapshot and the
 * open, an update that replaces the credential, a stage or discard between the snapshot and the
 * open, a wrong secret promoted and then replaced, and a refusal of the old credential that arrives
 * after the promote.
 *
 * Time is simulated: the sender's clock is an injected counter that a case advances, and a request
 * held by a changed connection comes back 60 s later on that clock. Every request expires in the
 * year 2100, far past any hold. No case sleeps to pass time; every wait on another thread is
 * bounded by a real-time limit so a failure cannot hang the suite.
 *
 * The [pg] cases skip when YUZU_TEST_POSTGRES_DSN is unset; the others need no database. The
 * store's own rules (stale numbers, damaged blobs, key rotation) are tested in
 * test_outbound_connection_store.cpp.
 */
#include "outbound_sender.hpp"

#include "outbound_connection_pg_support.hpp"
#include "outbound_credential_injection.hpp" // detail::append_base64
#include "outbound_pack.hpp"
#include "outbound_render.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using S = RequestState;
using Tick = std::chrono::steady_clock;
using Status = std::expected<void, ConnectionError>;
using yuzu::test::as_bytes;

namespace {

// --- the fixture pack ------------------------------------------------------------------------

std::string rotation_pack_json() {
    return std::string{R"json({
  "pack_format": 1, "registry_version": )json"} +
           std::to_string(kOutboundRegistryVersion) + R"json(, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 400, "status_hi": 400, "outcome": "rejected"},
              {"status_lo": 401, "status_hi": 401, "outcome": "auth_failed"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}}]
})json";
}

DefinitionCatalogue make_catalogue() {
    std::vector<Pack> packs;
    auto pack = parse_pack(rotation_pack_json());
    if (!pack)
        throw std::runtime_error("fixture pack refused at " + pack.error().where);
    packs.push_back(std::move(*pack));
    return DefinitionCatalogue{std::move(packs)};
}

// --- credentials -----------------------------------------------------------------------------

/// One credential: the Basic user name (or OAuth client id), the secret and the name the fake
/// vendor knows it by. Unreserved characters only, so the same values suit client authentication
/// `basic` of the token endpoint.
struct Cred {
    const char* user;
    const char* secret;
    const char* label;
};

constexpr Cred kOld{"svc-old", "secret-old-AAAA1111", "old"};
constexpr Cred kNew{"svc-new", "secret-new-BBBB2222", "new"};
constexpr Cred kCtl{"svc-ctl", "secret-ctl-CCCC3333", "ctl"};
constexpr Cred kStg{"svc-stg", "secret-stg-EEEE5555", "stg"};
constexpr Cred kWrong{"svc-new", "secret-wrong-DDDD4444", "wrong"};

constexpr const char* kRefused = "yuzu_server_outbound_authorization_refused_total";

std::string base64_of(std::string_view s) {
    std::string out;
    yuzu::server::outbound::detail::append_base64(out, s);
    return out;
}

/// The Authorization value a Basic credential becomes, and the one an OAuth client sends to the
/// token endpoint.
std::string basic_value(const Cred& c) {
    return "Basic " + base64_of(std::string{c.user} + ":" + c.secret);
}

std::string hex_of(std::string_view s, bool upper) {
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    for (const char c : s) {
        out += digits[static_cast<unsigned char>(c) >> 4];
        out += digits[static_cast<unsigned char>(c) & 0xF];
    }
    return out;
}

std::string url_encoded_of(std::string_view s) {
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        if (std::isalnum(b) || c == '-' || c == '.' || c == '_' || c == '~') {
            out += c;
        } else {
            out += '%';
            out += kDigits[b >> 4];
            out += kDigits[b & 0xF];
        }
    }
    return out;
}

/// The raw, Base64, URL-encoded and hex spellings of a secret value.
std::vector<std::string> spellings_of(std::string_view value) {
    return {std::string{value}, base64_of(value), url_encoded_of(value), hex_of(value, false),
            hex_of(value, true)};
}

// --- bounded waiting -------------------------------------------------------------------------

/// Waits for `pred` on the REAL clock, at most `limit`. This bounds a wait on another thread so a
/// failure ends the case; it never stands in for simulated time.
template <class Pred> bool wait_for(Pred pred, std::chrono::seconds limit = 20s) {
    const auto end = std::chrono::steady_clock::now() + limit;
    while (!pred()) {
        if (std::chrono::steady_clock::now() >= end)
            return false;
        std::this_thread::yield();
    }
    return true;
}

// --- the connection side ---------------------------------------------------------------------

/// What the sender and the rotation need of a connection store, so one scenario runs over a model
/// and over the real store. `replace` is an update that gives a new credential and keeps the
/// specification; its value says whether it dropped a staged credential.
class ConnectionSide {
public:
    virtual ~ConnectionSide() = default;
    virtual std::int64_t create(const ConnectionSpec& spec, const Cred& credential) = 0;
    [[nodiscard]] virtual std::expected<Connection, ConnectionError> get(std::int64_t id) const = 0;
    [[nodiscard]] virtual std::expected<OpenedCredential, ConnectionError>
    open(const Connection& snapshot) const = 0;
    [[nodiscard]] virtual Status stage(std::int64_t id, std::int64_t revision,
                                       std::int64_t next_revision, const Cred& credential) = 0;
    [[nodiscard]] virtual Status promote(std::int64_t id, std::int64_t revision,
                                         std::int64_t next_revision) = 0;
    [[nodiscard]] virtual Status discard(std::int64_t id, std::int64_t next_revision) = 0;
    [[nodiscard]] virtual std::expected<bool, ConnectionError>
    replace(std::int64_t id, std::int64_t revision, const Cred& credential) = 0;
};

OpenedCredential opened_of(const std::string& user, const std::string& secret) {
    yuzu::server::SecureBuffer buf(user.size() + secret.size());
    std::copy(user.begin(), user.end(), buf.data());
    std::copy(secret.begin(), secret.end(), buf.data() + user.size());
    return OpenedCredential{std::move(buf), 0, user.size(), user.size(), secret.size()};
}

/// An in-memory connection row with the rules of the store's rotation calls: the caller's numbers
/// are compared, staging moves only `next_revision`, a promote moves both numbers and swaps the
/// credential in one step, an open refuses a snapshot whose revision is not the row's.
class ModelSide final : public ConnectionSide {
public:
    std::int64_t create(const ConnectionSpec& spec, const Cred& credential) override {
        std::lock_guard lock(mu_);
        Row row;
        row.connection.id = next_id_++;
        row.connection.spec = spec;
        row.connection.revision = 1;
        row.user = credential.user;
        row.secret = credential.secret;
        const auto id = row.connection.id;
        rows_.emplace(id, std::move(row));
        return id;
    }

    [[nodiscard]] std::expected<Connection, ConnectionError> get(std::int64_t id) const override {
        std::lock_guard lock(mu_);
        const auto it = rows_.find(id);
        if (it == rows_.end())
            return std::unexpected(ConnectionError::NotFound);
        return it->second.connection;
    }

    [[nodiscard]] std::expected<OpenedCredential, ConnectionError>
    open(const Connection& snapshot) const override {
        std::lock_guard lock(mu_);
        const auto it = rows_.find(snapshot.id);
        if (it == rows_.end())
            return std::unexpected(ConnectionError::NotFound);
        const Row& row = it->second;
        if (snapshot.spec != row.connection.spec || snapshot.paused != row.connection.paused ||
            snapshot.revision != row.connection.revision)
            return std::unexpected(ConnectionError::Changed);
        return opened_of(row.user, row.secret);
    }

    [[nodiscard]] Status stage(std::int64_t id, std::int64_t revision, std::int64_t next_revision,
                               const Cred& credential) override {
        std::lock_guard lock(mu_);
        const auto it = rows_.find(id);
        if (it == rows_.end())
            return std::unexpected(ConnectionError::NotFound);
        Row& row = it->second;
        if (row.connection.revision != revision || row.connection.next_revision != next_revision)
            return std::unexpected(ConnectionError::Changed);
        const std::string user = credential.user;
        const std::string secret = credential.secret;
        if (const auto fault = validate_credential(
                row.connection.spec, CredentialInput{as_bytes(user), as_bytes(secret)}))
            return std::unexpected(*fault);
        row.next_user = user;
        row.next_secret = secret;
        row.connection.next_staged_at = kStagedAt;
        ++row.connection.next_revision;
        return {};
    }

    [[nodiscard]] Status promote(std::int64_t id, std::int64_t revision,
                                 std::int64_t next_revision) override {
        std::lock_guard lock(mu_);
        const auto it = rows_.find(id);
        if (it == rows_.end())
            return std::unexpected(ConnectionError::NotFound);
        Row& row = it->second;
        if (row.connection.revision != revision || row.connection.next_revision != next_revision)
            return std::unexpected(ConnectionError::Changed);
        if (!row.connection.next_staged_at)
            return std::unexpected(ConnectionError::NextMissing);
        row.user = std::move(row.next_user);
        row.secret = std::move(row.next_secret);
        row.next_user.clear();
        row.next_secret.clear();
        row.connection.next_staged_at.reset();
        ++row.connection.next_revision;
        ++row.connection.revision;
        return {};
    }

    [[nodiscard]] Status discard(std::int64_t id, std::int64_t next_revision) override {
        std::lock_guard lock(mu_);
        const auto it = rows_.find(id);
        if (it == rows_.end())
            return std::unexpected(ConnectionError::NotFound);
        Row& row = it->second;
        if (row.connection.next_revision != next_revision)
            return std::unexpected(ConnectionError::Changed);
        if (!row.connection.next_staged_at)
            return std::unexpected(ConnectionError::NextMissing);
        row.next_user.clear();
        row.next_secret.clear();
        row.connection.next_staged_at.reset();
        ++row.connection.next_revision;
        return {};
    }

    [[nodiscard]] std::expected<bool, ConnectionError>
    replace(std::int64_t id, std::int64_t revision, const Cred& credential) override {
        std::lock_guard lock(mu_);
        const auto it = rows_.find(id);
        if (it == rows_.end())
            return std::unexpected(ConnectionError::NotFound);
        Row& row = it->second;
        if (row.connection.revision != revision)
            return std::unexpected(ConnectionError::Changed);
        row.user = credential.user;
        row.secret = credential.secret;
        ++row.connection.revision;
        const bool dropped = row.connection.next_staged_at.has_value();
        if (dropped) {
            row.next_user.clear();
            row.next_secret.clear();
            row.connection.next_staged_at.reset();
            ++row.connection.next_revision;
        }
        return dropped;
    }

private:
    static constexpr std::int64_t kStagedAt = 1'800'000'000;
    struct Row {
        Connection connection;
        std::string user;
        std::string secret;
        std::string next_user;
        std::string next_secret;
    };
    mutable std::mutex mu_;
    std::map<std::int64_t, Row> rows_;
    std::int64_t next_id_ = 7;
};

/// The real store behind the same calls.
class StoreSide final : public ConnectionSide {
public:
    explicit StoreSide(OutboundConnectionStore& store) : store_(store) {}

    std::int64_t create(const ConnectionSpec& spec, const Cred& credential) override {
        const auto made = store_.create(
            spec, CredentialInput{as_bytes(credential.user), as_bytes(credential.secret)});
        REQUIRE(made.has_value());
        return *made;
    }
    [[nodiscard]] std::expected<Connection, ConnectionError> get(std::int64_t id) const override {
        return store_.get(id);
    }
    [[nodiscard]] std::expected<OpenedCredential, ConnectionError>
    open(const Connection& snapshot) const override {
        return store_.open_credential(snapshot);
    }
    [[nodiscard]] Status stage(std::int64_t id, std::int64_t revision, std::int64_t next_revision,
                               const Cred& credential) override {
        const auto done =
            store_.stage(id, revision, next_revision,
                         CredentialInput{as_bytes(credential.user), as_bytes(credential.secret)});
        if (!done)
            return std::unexpected(done.error());
        return {};
    }
    [[nodiscard]] Status promote(std::int64_t id, std::int64_t revision,
                                 std::int64_t next_revision) override {
        const auto done = store_.promote(id, revision, next_revision);
        if (!done)
            return std::unexpected(done.error());
        return {};
    }
    [[nodiscard]] Status discard(std::int64_t id, std::int64_t next_revision) override {
        const auto done = store_.discard(id, next_revision);
        if (!done)
            return std::unexpected(done.error());
        return {};
    }
    [[nodiscard]] std::expected<bool, ConnectionError>
    replace(std::int64_t id, std::int64_t revision, const Cred& credential) override {
        const auto current = store_.get(id);
        if (!current)
            return std::unexpected(current.error());
        const auto done =
            store_.update(id, revision, current->spec,
                          CredentialInput{as_bytes(credential.user), as_bytes(credential.secret)});
        if (!done)
            return std::unexpected(done.error());
        return done->staged_dropped;
    }

private:
    OutboundConnectionStore& store_;
};

// --- helpers on the connection side (no assertions: threads call some of them) ---------------

Status promote_now(ConnectionSide& side, std::int64_t id) {
    const auto current = side.get(id);
    if (!current)
        return std::unexpected(current.error());
    return side.promote(id, current->revision, current->next_revision);
}

Status stage_now(ConnectionSide& side, std::int64_t id, const Cred& credential) {
    const auto current = side.get(id);
    if (!current)
        return std::unexpected(current.error());
    return side.stage(id, current->revision, current->next_revision, credential);
}

Status discard_now(ConnectionSide& side, std::int64_t id) {
    const auto current = side.get(id);
    if (!current)
        return std::unexpected(current.error());
    return side.discard(id, current->next_revision);
}

std::expected<bool, ConnectionError> replace_now(ConnectionSide& side, std::int64_t id,
                                                 const Cred& credential) {
    const auto current = side.get(id);
    if (!current)
        return std::unexpected(current.error());
    return side.replace(id, current->revision, credential);
}

Connection fetch(const ConnectionSide& side, std::int64_t id) {
    const auto current = side.get(id);
    REQUIRE(current.has_value());
    return *current;
}

// --- the fake vendor -------------------------------------------------------------------------

SendResult definite(int status, const std::string& body) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = OutcomeReason::Complete;
    r.core.status = status;
    r.core.response_body = body;
    r.core.response_headers = {{"Content-Type", "application/json"}};
    return r;
}

std::string header_of(const PreparedRequest& request, std::string_view name) {
    for (const auto& [n, v] : request.headers) {
        if (n == name)
            return v;
    }
    return {};
}

/// One resource request the vendor saw.
struct Seen {
    char connection; ///< 'A' (the rotated connection) or 'B' (the control)
    std::string label;
    int index = 0; ///< the request's number (its title is "TITLE-<index>")
    int status = 0;
};

/// One transport for the token endpoint and the resource, told apart by host. Thread-safe. It
/// accepts the credentials named in `accepted` (the old and the new by default) and answers 401 to
/// anything else, including a Basic user and secret that belong to two different credentials.
class Vendor final : public OutboundTransport {
public:
    explicit Vendor(bool use_oauth) : oauth_(use_oauth) {}

    // Set before any thread starts, or between joins.
    std::map<std::string, std::string> names; ///< Basic value -> label
    std::set<std::string> accepted{"old", "new", "ctl"};
    std::size_t gate_at = 0;       ///< the A send that waits; 0: none
    std::function<void()> on_send; ///< one-shot, on an A send

    std::atomic<std::size_t> a_started{0};
    std::atomic<bool> gate_reached{false};
    std::atomic<bool> gate_released{false};

    SendResult send(const PreparedRequest& request, Deadline) override {
        const std::string auth = header_of(request, "Authorization");
        if (request.url.find("://login") != std::string::npos)
            return token_call(auth);
        return resource_call(request, auth);
    }

    [[nodiscard]] std::vector<Seen> seen() const {
        std::lock_guard lock(mu_);
        return seen_;
    }
    [[nodiscard]] std::vector<std::string> labels(char connection) const {
        std::lock_guard lock(mu_);
        std::vector<std::string> out;
        for (const auto& s : seen_) {
            if (s.connection == connection)
                out.push_back(s.label);
        }
        return out;
    }
    [[nodiscard]] std::size_t sends() const {
        std::lock_guard lock(mu_);
        return seen_.size();
    }
    [[nodiscard]] std::size_t refused() const {
        std::lock_guard lock(mu_);
        return static_cast<std::size_t>(
            std::ranges::count_if(seen_, [](const Seen& s) { return s.status != 201; }));
    }
    [[nodiscard]] std::vector<std::string> token_labels() const {
        std::lock_guard lock(mu_);
        return token_labels_;
    }
    [[nodiscard]] std::vector<std::string> issued_tokens() const {
        std::lock_guard lock(mu_);
        return issued_;
    }

private:
    SendResult token_call(const std::string& auth) {
        std::lock_guard lock(mu_);
        const auto it = names.find(auth);
        const std::string label = it == names.end() ? "unknown" : it->second;
        token_labels_.push_back(label);
        if (!accepted.contains(label))
            return definite(401, "{}");
        const std::string token = "ACCESS-" + label + "-" + std::to_string(++issued_count_);
        issued_.push_back(token);
        return definite(200, R"({"access_token":")" + token +
                                 R"(","token_type":"Bearer","expires_in":1800})");
    }

    [[nodiscard]] std::string label_of(const std::string& auth) const {
        if (!oauth_) {
            const auto it = names.find(auth);
            return it == names.end() ? "unknown" : it->second;
        }
        constexpr std::string_view kPrefix = "Bearer ACCESS-";
        if (!auth.starts_with(kPrefix))
            return "unknown";
        const std::string_view rest = std::string_view{auth}.substr(kPrefix.size());
        const auto dash = rest.find('-');
        return dash == std::string_view::npos ? std::string{"unknown"}
                                              : std::string{rest.substr(0, dash)};
    }

    SendResult resource_call(const PreparedRequest& request, const std::string& auth) {
        const char connection =
            request.url.find("control.example.com") != std::string::npos ? 'B' : 'A';
        int index = 0;
        if (const auto at = request.body.find("TITLE-"); at != std::string::npos)
            index = std::stoi(request.body.substr(at + 6));
        bool gate = false;
        std::function<void()> hook;
        int status = 0;
        {
            std::lock_guard lock(mu_);
            const std::string label = label_of(auth);
            status = accepted.contains(label) ? 201 : 401;
            seen_.push_back(Seen{connection, label, index, status});
            if (connection == 'A') {
                const std::size_t started = ++a_started;
                gate = gate_at != 0 && started == gate_at;
                hook = std::move(on_send);
                on_send = nullptr;
            }
        }
        if (gate) {
            gate_reached = true;
            (void)wait_for([this] { return gate_released.load(); });
        }
        if (hook)
            hook();
        return definite(status, status == 201 ? R"({"id":"abc"})" : "{}");
    }

    bool oauth_;
    mutable std::mutex mu_;
    std::vector<Seen> seen_;
    std::vector<std::string> token_labels_;
    std::vector<std::string> issued_;
    int issued_count_ = 0;
};

// --- the fake request queue ------------------------------------------------------------------

std::string id_of(int index) {
    const std::string digits = std::to_string(index);
    return "00000000-0000-4000-8000-" + std::string(12 - digits.size(), '0') + digits;
}

/// The request side of the sender's backend: a queue with due times on the injected clock, one
/// request `sending` per connection, and records of what the sender did. The connection side is
/// forwarded to `side`. Thread-safe.
class FakeRequests final : public SenderBackend {
public:
    struct Entry {
        RequestRecord rec;
        Tick::time_point due{};
        int intents = 0;
        std::int64_t snapshot_revision = -1; ///< of the latest attempt
        std::string reason;
    };

    FakeRequests(ConnectionSide& side, std::function<Tick::time_point()> now)
        : side_(side), now_(std::move(now)) {}

    void add(RequestRecord rec) {
        std::lock_guard lock(mu_);
        Entry e;
        e.rec = std::move(rec);
        entries_.push_back(std::move(e));
    }

    /// Run `fn` once, on the claiming thread, right after the next snapshot of a connection was
    /// read and before the sender uses it.
    void arm_after_snapshot(std::function<void()> fn) {
        std::lock_guard lock(mu_);
        after_snapshot_ = std::move(fn);
    }

    [[nodiscard]] std::size_t count(S state) const {
        std::lock_guard lock(mu_);
        return static_cast<std::size_t>(
            std::ranges::count_if(entries_, [&](const Entry& e) { return e.rec.state == state; }));
    }
    [[nodiscard]] std::size_t finished() const {
        std::lock_guard lock(mu_);
        return static_cast<std::size_t>(std::ranges::count_if(entries_, [](const Entry& e) {
            return e.rec.state != S::Pending && e.rec.state != S::RetryWait &&
                   e.rec.state != S::Sending;
        }));
    }
    [[nodiscard]] std::size_t sending() const { return count(S::Sending); }
    [[nodiscard]] std::size_t intents() const {
        std::lock_guard lock(mu_);
        std::size_t n = 0;
        for (const auto& e : entries_)
            n += static_cast<std::size_t>(e.intents);
        return n;
    }
    [[nodiscard]] std::vector<Entry> entries() const {
        std::lock_guard lock(mu_);
        return {entries_.begin(), entries_.end()};
    }
    [[nodiscard]] std::vector<std::string> release_reasons() const {
        std::lock_guard lock(mu_);
        return release_reasons_;
    }
    [[nodiscard]] std::vector<SettleSpec> settles() const {
        std::lock_guard lock(mu_);
        return settles_;
    }

    bool open() const override { return true; }
    RequestResult<std::vector<std::string>> expire_due(std::size_t) override {
        return std::vector<std::string>{};
    }
    RequestResult<ReclaimCounts> reclaim_expired(std::size_t, const LeaderFence&) override {
        return ReclaimCounts{};
    }
    RequestResult<std::optional<RequestRecord>>
    claim_next(const LeaderFence&, std::chrono::seconds,
               std::span<const std::int64_t> excluded) override {
        std::lock_guard lock(mu_);
        const auto t = now_();
        for (auto& e : entries_) {
            if (e.rec.state != S::Pending && e.rec.state != S::RetryWait)
                continue;
            if (e.due > t)
                continue;
            if (std::ranges::find(excluded, e.rec.connection_id) != excluded.end())
                continue;
            if (busy_locked(e.rec.connection_id))
                continue;
            e.rec.state = S::Sending;
            ++e.rec.attempt_no;
            e.rec.attempt_token = "attempt-" + e.rec.id + "-" + std::to_string(e.rec.attempt_no);
            claimed_by_[std::this_thread::get_id()] = e.rec.id;
            return std::optional<RequestRecord>{e.rec};
        }
        return std::optional<RequestRecord>{};
    }
    RequestResult<bool> record_send_intent(std::string_view id, std::string_view,
                                           const LeaderFence&,
                                           std::optional<std::chrono::seconds>) override {
        std::lock_guard lock(mu_);
        if (auto* e = find_locked(id))
            ++e->intents;
        return true;
    }
    RequestResult<bool> settle(std::string_view id, std::string_view, const SettleSpec& spec,
                               const LeaderFence&) override {
        std::lock_guard lock(mu_);
        if (auto* e = find_locked(id)) {
            e->rec.state = spec.to;
            e->due = now_() + spec.delay;
            e->reason = spec.reason;
        }
        settles_.push_back(spec);
        return true;
    }
    RequestResult<bool> release_unsent(std::string_view id, std::string_view,
                                       const ReleaseSpec& spec, const LeaderFence&) override {
        std::lock_guard lock(mu_);
        if (auto* e = find_locked(id)) {
            e->rec.state = spec.to;
            e->due = now_() + spec.delay;
            e->reason = spec.reason;
        }
        release_reasons_.push_back(spec.reason);
        return true;
    }
    RequestResult<bool> record_late_result(std::string_view, std::string_view,
                                           std::string_view) override {
        return true;
    }
    RequestResult<bool> mark_audit_written(std::string_view, std::int32_t,
                                           std::string_view) override {
        return true;
    }
    RequestResult<std::size_t> end_overdue_probes(std::size_t, const LeaderFence&) override {
        return std::size_t{0};
    }
    RequestResult<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence&, std::span<const std::int64_t>) override {
        return std::optional<DuplicateLook>{}; // no delivered request is waiting for a look
    }
    RequestResult<bool> record_duplicate_step(const LeaderFence&, std::string_view,
                                              const DuplicateStep&) override {
        return false;
    }
    RequestResult<std::int64_t> count_audit_owed() const override { return 0; }
    RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const override { return 0; }

    std::expected<Connection, ConnectionError> connection(std::int64_t id) const override {
        auto got = side_.get(id);
        std::function<void()> hook;
        {
            std::lock_guard lock(mu_);
            if (got) {
                const auto it = claimed_by_.find(std::this_thread::get_id());
                if (it != claimed_by_.end()) {
                    if (auto* e = find_locked(it->second))
                        e->snapshot_revision = got->revision;
                }
            }
            hook = std::move(after_snapshot_);
            after_snapshot_ = nullptr;
        }
        if (hook)
            hook();
        return got;
    }
    std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection& snapshot) const override {
        return side_.open(snapshot);
    }

private:
    [[nodiscard]] bool busy_locked(std::int64_t connection) const {
        return std::ranges::any_of(entries_, [&](const Entry& e) {
            return e.rec.state == S::Sending && e.rec.connection_id == connection;
        });
    }
    [[nodiscard]] Entry* find_locked(std::string_view id) const {
        for (auto& e : entries_) {
            if (e.rec.id == id)
                return &e;
        }
        return nullptr;
    }

    ConnectionSide& side_;
    std::function<Tick::time_point()> now_;
    mutable std::mutex mu_;
    mutable std::deque<Entry> entries_;
    mutable std::map<std::thread::id, std::string> claimed_by_;
    mutable std::function<void()> after_snapshot_;
    std::vector<std::string> release_reasons_;
    std::vector<SettleSpec> settles_;
};

class FakeAuthority final : public SubmitterAuthority {
public:
    AuthorityVerdict check(std::string_view) const override { return AuthorityVerdict::Permitted; }
};

/// Captures what the sender logs for the life of the object.
class LogCapture {
public:
    LogCapture() {
        auto logger = std::make_shared<spdlog::logger>(
            "outbound_rotation_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(stream_));
        logger->set_level(spdlog::level::trace);
        saved_ = spdlog::default_logger();
        spdlog::set_default_logger(logger);
        logger_ = logger;
    }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    ~LogCapture() { spdlog::set_default_logger(saved_); }
    [[nodiscard]] std::string text() {
        logger_->flush();
        return stream_.str();
    }

private:
    std::ostringstream stream_;
    std::shared_ptr<spdlog::logger> logger_;
    std::shared_ptr<spdlog::logger> saved_;
};

// --- the rig ---------------------------------------------------------------------------------

/// Two connections on one connection side: A (host records.example.com) is the one the cases
/// rotate; B (host control.example.com) is never rotated and must be unaffected. Both use the
/// scheme under test: Basic, or OAuth 2.0 client credentials.
struct Rig {
    ConnectionSide& side;
    bool oauth;
    std::atomic<std::int64_t> clock_ns{1'000'000'000'000}; ///< the sender's clock: 1000 s
    Vendor vendor;
    DefinitionCatalogue catalogue = make_catalogue();
    FakeAuthority authority;
    FakeRequests backend;
    yuzu::MetricsRegistry metrics;
    std::mutex rows_mu;
    std::vector<SubmitAuditRow> rows;
    std::int64_t a = 0;
    std::int64_t b = 0;
    int next_index = 1;
    std::unique_ptr<OutboundSender> sender;

    Rig(ConnectionSide& connection_side, bool use_oauth)
        : side(connection_side), oauth(use_oauth), vendor(use_oauth),
          backend(connection_side, [this] { return now(); }) {
        const auto scheme = oauth ? AuthScheme::OAuth2ClientCredentials : AuthScheme::Basic;
        a = side.create(yuzu::test::spec_for(scheme, "records"), kOld);
        auto spec_b = yuzu::test::spec_for(scheme, "control");
        spec_b.host = "control.example.com";
        b = side.create(spec_b, kCtl);
        for (const Cred* c : {&kOld, &kNew, &kCtl, &kStg, &kWrong})
            vendor.names[basic_value(*c)] = c->label;
        SenderDeps deps{backend,
                        catalogue,
                        vendor,
                        authority,
                        [this](const SubmitAuditRow& row) {
                            std::lock_guard lock(rows_mu);
                            rows.push_back(row);
                            return true;
                        },
                        [] {
                            return std::optional<LeaderFence>{LeaderFence{"leader", 77}};
                        },
                        [] { return true; },
                        [] { return false; },
                        [this] { return now(); },
                        std::function<void(const PreparedRequest&)>{},
                        &metrics,
                        JitterFn{[](std::int64_t ceiling) {
                            return ceiling;
                        }},
                        0ms,
                        1};
        sender = std::make_unique<OutboundSender>(std::move(deps));
        sender->seed_metrics();
    }

    [[nodiscard]] Tick::time_point now() const {
        return Tick::time_point{
            std::chrono::duration_cast<Tick::duration>(std::chrono::nanoseconds{clock_ns.load()})};
    }
    void advance(std::chrono::seconds by) {
        clock_ns += std::chrono::duration_cast<std::chrono::nanoseconds>(by).count();
    }

    /// Queue `count` requests for `connection`, numbered from the next free index.
    void submit(std::int64_t connection, std::size_t count) {
        const auto* def = catalogue.find("example_api", "create_record");
        const auto* pack = catalogue.find_pack("example_api");
        for (std::size_t i = 0; i < count; ++i) {
            const int n = next_index++;
            RequestRecord r;
            r.id = id_of(n);
            r.connection_id = connection;
            r.pack = "example_api";
            r.pack_version = 1;
            r.pack_digest_hex = to_hex(pack->digest());
            r.definition_id = "create_record";
            r.submitter = "alice";
            r.generation = 1;
            r.attempt_no = 0;
            r.expires_at_ms = 4'102'444'800'000; // year 2100: far past any hold
            r.state = S::Pending;
            r.variables =
                *canonical_variable_bytes(*def, {{"title", "TITLE-" + std::to_string(n)}});
            backend.add(std::move(r));
        }
    }

    std::size_t tick() { return sender->tick(); }

    double counter(const char* name, const char* key, const char* label) {
        return metrics.counter(name, {{key, label}}).value();
    }

    /// Every text the sender wrote that could carry a secret: audit rows and settle records.
    [[nodiscard]] std::string written_text() {
        std::string text;
        {
            std::lock_guard lock(rows_mu);
            for (const auto& r : rows)
                text += r.principal + "|" + r.correlation_id + "|" + r.action + "|" + r.result +
                        "|" + r.target_id + "|" + r.detail + "\n";
        }
        for (const auto& s : backend.settles())
            text += s.result + "|" + s.reason + "|" + s.external_ref.value_or("") + "\n";
        return text;
    }

    [[nodiscard]] std::vector<SubmitAuditRow> audit_rows() {
        std::lock_guard lock(rows_mu);
        return rows;
    }
};

std::vector<std::string> repeat(const std::string& label, std::size_t n) {
    return std::vector<std::string>(n, label);
}

std::vector<std::string> concat(std::vector<std::string> first,
                                const std::vector<std::string>& second) {
    first.insert(first.end(), second.begin(), second.end());
    return first;
}

std::size_t count_of(const std::vector<std::string>& v, const std::string& label) {
    return static_cast<std::size_t>(std::ranges::count(v, label));
}

/// No spelling of any secret, Basic pair or issued access token is in `text`.
void expect_no_secret_text(Rig& rig, const std::string& text) {
    std::vector<std::string> needles;
    for (const Cred* c : {&kOld, &kNew, &kCtl, &kStg, &kWrong}) {
        for (auto& s : spellings_of(c->secret))
            needles.push_back(std::move(s));
        for (auto& s : spellings_of(std::string{c->user} + ":" + c->secret))
            needles.push_back(std::move(s));
    }
    for (const auto& token : rig.vendor.issued_tokens())
        needles.push_back(token);
    const std::string haystack = text + rig.written_text();
    for (const auto& needle : needles) {
        INFO("a secret spelling of " << needle.size() << " bytes");
        CHECK(haystack.find(needle) == std::string::npos);
    }
}

/// Run `threads` workers until a pass finds nothing to claim and nothing is `sending`, or the real
/// time limit passes. Nothing here asserts: the caller does after the join.
struct WorkerRun {
    bool timed_out = false;
    int exceptions = 0;
};

WorkerRun run_workers(Rig& rig, std::size_t threads) {
    std::atomic<bool> timed_out{false};
    std::atomic<int> exceptions{0};
    const auto end = std::chrono::steady_clock::now() + 30s;
    // Declared after everything the workers capture: it joins them first when this function
    // unwinds, whatever the reason.
    std::vector<std::jthread> pool;
    pool.reserve(threads);
    for (std::size_t i = 0; i < threads; ++i) {
        pool.emplace_back([&] {
            for (;;) {
                if (std::chrono::steady_clock::now() >= end) {
                    timed_out = true;
                    return;
                }
                std::size_t attempted = 0;
                try {
                    attempted = rig.sender->work();
                } catch (...) {
                    ++exceptions;
                    return;
                }
                if (attempted == 0) {
                    if (rig.backend.sending() == 0)
                        return;
                    std::this_thread::yield();
                }
            }
        });
    }
    pool.clear(); // joins every worker
    return WorkerRun{timed_out.load(), exceptions.load()};
}

} // namespace

// =================================================================================================
// Scenarios. Each runs against a connection side and is called for the model and for the store.
// =================================================================================================

namespace {

/// Staging, re-staging and discarding a next credential change no send, move no revision and drop
/// no cached token.
void scenario_staging_changes_no_send(ConnectionSide& side, bool oauth) {
    Rig rig(side, oauth);
    rig.submit(rig.a, 1);
    CHECK(rig.tick() == 1);

    const Connection c0 = fetch(side, rig.a);
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    const Connection c1 = fetch(side, rig.a);
    CHECK(c1.revision == c0.revision);
    CHECK(c1.next_staged_at.has_value());
    CHECK(c1.next_revision == c0.next_revision + 1);

    rig.submit(rig.a, 2);
    CHECK(rig.tick() == 2);

    // A second stage replaces the first; neither is sent.
    REQUIRE(stage_now(side, rig.a, kStg).has_value());
    const Connection c2 = fetch(side, rig.a);
    CHECK(c2.revision == c0.revision);
    CHECK(c2.next_revision == c1.next_revision + 1);
    rig.submit(rig.a, 1);
    CHECK(rig.tick() == 1);

    REQUIRE(discard_now(side, rig.a).has_value());
    const Connection c3 = fetch(side, rig.a);
    CHECK(c3.revision == c0.revision);
    CHECK_FALSE(c3.next_staged_at.has_value());
    CHECK(c3.next_revision == c2.next_revision + 1);
    rig.submit(rig.a, 1);
    CHECK(rig.tick() == 1);

    CHECK(rig.vendor.labels('A') == repeat("old", 5));
    CHECK(rig.vendor.refused() == 0);
    CHECK(rig.backend.count(S::Delivered) == 5);
    CHECK(rig.backend.release_reasons().empty());
    // A cached token survives all of it: one fetch for five sends.
    CHECK(rig.vendor.token_labels() == (oauth ? repeat("old", 1) : std::vector<std::string>{}));
}

/// Stage, send, promote, send: the sends before the promote carry the whole old credential, those
/// after it the whole new one, and nothing the sender wrote holds a secret.
void scenario_rotate_in_sequence(ConnectionSide& side, bool oauth) {
    LogCapture log;
    Rig rig(side, oauth);
    const Connection c0 = fetch(side, rig.a);

    rig.submit(rig.a, 2);
    CHECK(rig.tick() == 2);
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    rig.submit(rig.a, 2);
    CHECK(rig.tick() == 2);
    REQUIRE(promote_now(side, rig.a).has_value());
    rig.submit(rig.a, 3);
    CHECK(rig.tick() == 3);

    CHECK(rig.vendor.labels('A') == concat(repeat("old", 4), repeat("new", 3)));
    CHECK(rig.vendor.refused() == 0);
    CHECK(rig.backend.count(S::Delivered) == 7);
    CHECK(rig.backend.count(S::Dead) == 0);
    CHECK(rig.backend.count(S::NeedsResolution) == 0);
    CHECK(rig.backend.release_reasons().empty());
    CHECK(rig.backend.intents() == 7);
    // One token for each credential: the promote moved the revision, so the cached old token was
    // not used again.
    CHECK(rig.vendor.token_labels() ==
          (oauth ? concat(repeat("old", 1), repeat("new", 1)) : std::vector<std::string>{}));

    const Connection c1 = fetch(side, rig.a);
    CHECK(c1.revision == c0.revision + 1);
    CHECK(c1.next_revision == c0.next_revision + 2);
    CHECK_FALSE(c1.next_staged_at.has_value());

    // Promoted: nothing is staged any more.
    const auto again = promote_now(side, rig.a);
    REQUIRE_FALSE(again.has_value());
    CHECK(again.error() == ConnectionError::NextMissing);

    expect_no_secret_text(rig, log.text());
}

/// A promote that commits while a send is on the wire does not touch that send; the next one
/// carries the new credential.
void scenario_promote_on_the_wire(ConnectionSide& side, bool oauth) {
    Rig rig(side, oauth);
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    rig.submit(rig.a, 2);
    rig.vendor.on_send = [&] {
        REQUIRE(promote_now(side, rig.a).has_value());
    };

    CHECK(rig.tick() == 2);

    CHECK(rig.vendor.labels('A') == concat(repeat("old", 1), repeat("new", 1)));
    CHECK(rig.vendor.refused() == 0);
    CHECK(rig.backend.count(S::Delivered) == 2);
    CHECK(rig.backend.release_reasons().empty());
    CHECK(rig.vendor.token_labels() ==
          (oauth ? concat(repeat("old", 1), repeat("new", 1)) : std::vector<std::string>{}));
}

/// A promote between a send's snapshot and its open: the send is held 60 s, not failed, and no
/// byte leaves; after the hold it carries the new credential.
void scenario_promote_between_snapshot_and_open(ConnectionSide& side, bool oauth) {
    Rig rig(side, oauth);
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    rig.submit(rig.a, 1);
    rig.backend.arm_after_snapshot([&] { REQUIRE(promote_now(side, rig.a).has_value()); });

    CHECK(rig.tick() == 1);

    CHECK(rig.vendor.sends() == 0);
    CHECK(rig.backend.intents() == 0); // no attempt row
    CHECK(rig.backend.release_reasons() == std::vector<std::string>{"connection_changed"});
    CHECK(rig.backend.count(S::RetryWait) == 1);
    CHECK(rig.backend.count(S::Dead) == 0);
    CHECK(rig.counter(kRefused, "reason", "connection_changed") == 1);
    CHECK(rig.vendor.token_labels().empty()); // nothing was asked of the token endpoint
    const auto held = std::ranges::count_if(rig.audit_rows(), [](const SubmitAuditRow& row) {
        return row.action == "outbound.request.authorization_revoked" && row.result == "held" &&
               row.detail.find("reason=connection_changed disposition=held") != std::string::npos;
    });
    CHECK(held == 1);

    // Held for 60 s on the sender's clock.
    CHECK(rig.tick() == 0);
    rig.advance(59s);
    CHECK(rig.tick() == 0);
    rig.advance(2s);
    CHECK(rig.tick() == 1);

    CHECK(rig.backend.count(S::Delivered) == 1);
    CHECK(rig.vendor.labels('A') == repeat("new", 1));
    CHECK(rig.vendor.refused() == 0);
    CHECK(rig.backend.intents() == 1);
    CHECK(rig.vendor.token_labels() == (oauth ? repeat("new", 1) : std::vector<std::string>{}));
}

/// A cached OAuth token is used without opening anything: a promote between the snapshot and the
/// token lookup does not stop one send that carries the whole old token. The next send's snapshot
/// has the new revision, so it fetches a token with the new client secret.
void scenario_oauth_cache_hit_keeps_old_token(ConnectionSide& side) {
    Rig rig(side, true);
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    rig.submit(rig.a, 1);
    CHECK(rig.tick() == 1);

    rig.submit(rig.a, 1);
    rig.backend.arm_after_snapshot([&] { REQUIRE(promote_now(side, rig.a).has_value()); });
    CHECK(rig.tick() == 1);
    CHECK(rig.backend.release_reasons().empty());
    CHECK(rig.vendor.token_labels() == repeat("old", 1));

    rig.submit(rig.a, 1);
    CHECK(rig.tick() == 1);

    CHECK(rig.vendor.labels('A') == concat(repeat("old", 2), repeat("new", 1)));
    CHECK(rig.vendor.token_labels() == concat(repeat("old", 1), repeat("new", 1)));
    CHECK(rig.vendor.refused() == 0);
    CHECK(rig.backend.count(S::Delivered) == 3);
}

/// A stage, and then a discard, between a send's snapshot and its open change nothing for that
/// send: no hold, the old credential, no new token fetch.
void scenario_stage_and_discard_between_snapshot_and_open(ConnectionSide& side, bool oauth) {
    Rig rig(side, oauth);
    const Connection c0 = fetch(side, rig.a);

    rig.submit(rig.a, 1);
    rig.backend.arm_after_snapshot([&] { REQUIRE(stage_now(side, rig.a, kNew).has_value()); });
    CHECK(rig.tick() == 1);
    CHECK(fetch(side, rig.a).next_staged_at.has_value());

    rig.submit(rig.a, 1);
    rig.backend.arm_after_snapshot([&] { REQUIRE(discard_now(side, rig.a).has_value()); });
    CHECK(rig.tick() == 1);
    CHECK_FALSE(fetch(side, rig.a).next_staged_at.has_value());

    CHECK(fetch(side, rig.a).revision == c0.revision);
    CHECK(rig.backend.release_reasons().empty());
    CHECK(rig.vendor.labels('A') == repeat("old", 2));
    CHECK(rig.vendor.refused() == 0);
    CHECK(rig.backend.count(S::Delivered) == 2);
    CHECK(rig.vendor.token_labels() == (oauth ? repeat("old", 1) : std::vector<std::string>{}));
}

/// An update that gives a new credential, between a send's snapshot and its open: the send is held
/// 60 s and then carries the new credential; the staged credential was dropped by the update and
/// is never sent.
void scenario_update_between_snapshot_and_open(ConnectionSide& side, bool oauth) {
    Rig rig(side, oauth);
    REQUIRE(stage_now(side, rig.a, kStg).has_value());
    const Connection c0 = fetch(side, rig.a);
    rig.submit(rig.a, 1);
    std::optional<bool> dropped;
    rig.backend.arm_after_snapshot([&] {
        const auto replaced = replace_now(side, rig.a, kNew);
        REQUIRE(replaced.has_value());
        dropped = *replaced;
    });

    CHECK(rig.tick() == 1);
    CHECK(dropped == std::optional<bool>{true});
    CHECK(rig.vendor.sends() == 0);
    CHECK(rig.backend.release_reasons() == std::vector<std::string>{"connection_changed"});

    const Connection c1 = fetch(side, rig.a);
    CHECK(c1.revision == c0.revision + 1);
    CHECK_FALSE(c1.next_staged_at.has_value());
    CHECK(c1.next_revision == c0.next_revision + 1);

    rig.advance(61s);
    CHECK(rig.tick() == 1);
    CHECK(rig.vendor.labels('A') == repeat("new", 1));
    CHECK(rig.vendor.refused() == 0); // the staged "stg" credential was never sent
    CHECK(rig.backend.count(S::Delivered) == 1);
    CHECK(rig.vendor.token_labels() == (oauth ? repeat("new", 1) : std::vector<std::string>{}));
}

/// A wrong secret promoted: the vendor's refusal holds the request and the connection for 15
/// minutes and ends nothing; staging the right one and promoting it recovers, and every held
/// request is then delivered.
void scenario_wrong_secret_then_recovery(ConnectionSide& side) {
    Rig rig(side, false);
    REQUIRE(stage_now(side, rig.a, kWrong).has_value());
    REQUIRE(promote_now(side, rig.a).has_value());
    rig.submit(rig.a, 2);

    CHECK(rig.tick() >= 1);
    CHECK(rig.vendor.labels('A') == repeat("wrong", 1));
    CHECK(rig.vendor.refused() == 1);
    CHECK(rig.backend.count(S::RetryWait) >= 1);
    CHECK(rig.backend.count(S::Delivered) == 0);
    CHECK(rig.backend.count(S::Dead) == 0);
    CHECK(rig.backend.count(S::NeedsResolution) == 0);
    const auto settles = rig.backend.settles();
    REQUIRE(settles.size() == 1);
    CHECK(settles[0].to == S::RetryWait);
    CHECK(settles[0].reason == std::string{reason::kAuthFailed});
    CHECK(settles[0].delay == kAuthHold);

    // Roll forward: stage the right secret and promote it, then wait out the hold.
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    REQUIRE(promote_now(side, rig.a).has_value());
    rig.advance(899s);
    CHECK(rig.tick() == 0);
    rig.advance(2s);
    for (int i = 0; i < 5 && rig.backend.count(S::Delivered) < 2; ++i)
        (void)rig.tick();

    CHECK(rig.backend.count(S::Delivered) == 2);
    CHECK(rig.backend.count(S::Dead) == 0);
    CHECK(rig.backend.count(S::NeedsResolution) == 0);
    CHECK(rig.vendor.labels('A') == concat(repeat("wrong", 1), repeat("new", 2)));
    CHECK(rig.vendor.refused() == 1);
}

/// The vendor refuses the old credential of a send that was on the wire while the promote
/// committed. The refusal holds the connection for 15 minutes although the new credential is
/// current and the vendor accepts it. This pins that behaviour for a static scheme: the hold is
/// judged on the answer, not on the revision the send was made with.
void scenario_late_refusal_of_the_old_credential(ConnectionSide& side) {
    Rig rig(side, false);
    rig.vendor.accepted = {"new", "ctl"};
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    rig.submit(rig.a, 2);
    rig.vendor.on_send = [&] {
        REQUIRE(promote_now(side, rig.a).has_value());
    };

    CHECK(rig.tick() >= 1);
    CHECK(rig.vendor.labels('A') == repeat("old", 1));
    CHECK(rig.vendor.refused() == 1);
    CHECK(rig.backend.count(S::Delivered) == 0);
    CHECK(rig.backend.count(S::Dead) == 0);
    CHECK(rig.backend.count(S::NeedsResolution) == 0);
    const auto settles = rig.backend.settles();
    REQUIRE(settles.size() == 1);
    CHECK(settles[0].to == S::RetryWait);
    CHECK(settles[0].reason == std::string{reason::kAuthFailed});
    CHECK(settles[0].delay == kAuthHold);
    CHECK_FALSE(fetch(side, rig.a).next_staged_at.has_value()); // the promote did commit

    rig.advance(899s);
    CHECK(rig.tick() == 0);
    CHECK(rig.vendor.sends() == 1);
    rig.advance(2s);
    for (int i = 0; i < 5 && rig.backend.count(S::Delivered) < 2; ++i)
        (void)rig.tick();

    CHECK(rig.backend.count(S::Delivered) == 2);
    CHECK(rig.vendor.labels('A') == concat(repeat("old", 1), repeat("new", 2)));
    CHECK(rig.vendor.refused() == 1);
}

constexpr std::size_t kRequestsA = 24;
constexpr std::size_t kRequestsB = 12;
constexpr std::size_t kGateAt = 8;
constexpr std::size_t kTotalRequests = kRequestsA + kRequestsB;

/// Three workers send for two connections while A's credential is promoted.
/// `gated`: A's eighth send waits on the wire until the promote has committed, so the order is
/// exact. Not gated: the promote lands wherever the threads put it and only the invariants are
/// asserted.
void scenario_rotation_under_load(ConnectionSide& side, bool oauth, bool gated) {
    Rig rig(side, oauth);
    rig.vendor.gate_at = gated ? kGateAt : 0;
    REQUIRE(stage_now(side, rig.a, kNew).has_value());
    const Connection before = fetch(side, rig.a);
    rig.submit(rig.a, kRequestsA);
    rig.submit(rig.b, kRequestsB);
    constexpr std::size_t kTotal = kTotalRequests;

    std::atomic<bool> promote_ok{false};
    std::atomic<bool> promoter_threw{false};
    // After everything it captures, so that it is joined before any of it goes away. It catches,
    // records the failure for the main thread and always releases the gate: a send never waits on
    // a promoter that is gone.
    std::jthread promoter([&] {
        try {
            const bool reached =
                gated ? wait_for([&] { return rig.vendor.gate_reached.load(); })
                      : wait_for([&] { return rig.vendor.a_started.load() >= kGateAt; });
            if (reached)
                promote_ok = promote_now(side, rig.a).has_value();
        } catch (...) {
            promoter_threw = true;
        }
        rig.vendor.gate_released = true;
    });

    int exceptions = 0;
    bool timed_out = false;
    for (int wave = 0; wave < 10 && rig.backend.finished() < kTotal; ++wave) {
        const WorkerRun run = run_workers(rig, 3);
        exceptions += run.exceptions;
        timed_out = timed_out || run.timed_out;
        if (rig.backend.finished() < kTotal)
            rig.advance(61s); // a request held by a changed connection is due again
    }
    promoter.join();

    REQUIRE_FALSE(promoter_threw.load());
    REQUIRE_FALSE(timed_out);
    REQUIRE(exceptions == 0);
    REQUIRE(promote_ok.load());

    // No request ends failed; every one is delivered, by exactly one send.
    CHECK(rig.backend.count(S::Delivered) == kTotal);
    CHECK(rig.backend.count(S::Dead) == 0);
    CHECK(rig.backend.count(S::NeedsResolution) == 0);
    CHECK(rig.vendor.sends() == kTotal);
    CHECK(rig.vendor.refused() == 0); // the vendor never saw a mixed or unknown credential
    CHECK(rig.backend.intents() == kTotal);
    for (const auto& e : rig.backend.entries())
        CHECK(e.intents == 1);

    // A held attempt is the only release this run can make, and it sent nothing.
    const auto releases = rig.backend.release_reasons();
    for (const auto& r : releases)
        CHECK(r == "connection_changed");

    // Each send carries the whole credential of the snapshot it was made from: the old one before
    // the promote, the new one after it. The control connection never changes.
    const std::int64_t old_revision = before.revision;
    const std::int64_t new_revision = before.revision + 1;
    const auto entries = rig.backend.entries();
    std::size_t old_sends = 0;
    std::size_t new_sends = 0;
    for (const auto& s : rig.vendor.seen()) {
        if (s.connection == 'B') {
            CHECK(s.label == "ctl");
            continue;
        }
        const auto& e = entries.at(static_cast<std::size_t>(s.index - 1));
        REQUIRE(e.rec.id == id_of(s.index));
        INFO("request " << s.index << " snapshot revision " << e.snapshot_revision);
        REQUIRE((e.snapshot_revision == old_revision || e.snapshot_revision == new_revision));
        CHECK(s.label == (e.snapshot_revision == old_revision ? "old" : "new"));
        (s.label == "old" ? old_sends : new_sends)++;
    }
    CHECK(old_sends + new_sends == kRequestsA);
    CHECK(old_sends >= kGateAt); // the sends that started before the promote carry the old one

    if (gated) {
        // Exact: the eighth A send was on the wire when the promote committed, so it carried the
        // old credential, and the sixteen after it carry the new one. Nothing was held.
        CHECK(releases.empty());
        CHECK(rig.vendor.labels('A') ==
              concat(repeat("old", kGateAt), repeat("new", kRequestsA - kGateAt)));
        if (oauth) {
            const auto tokens = rig.vendor.token_labels();
            CHECK(tokens.size() == 3);
            CHECK(count_of(tokens, "old") == 1);
            CHECK(count_of(tokens, "new") == 1);
            CHECK(count_of(tokens, "ctl") == 1);
        }
    }
    CHECK(rig.vendor.labels('B') == repeat("ctl", kRequestsB));
}

} // namespace

// =================================================================================================
// Cases on the model of the connection row (no database).
// =================================================================================================

TEST_CASE("credential rotation: staging and discarding change no send, no revision and no token",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_staging_changes_no_send(side, oauth);
}

TEST_CASE("credential rotation: stage then promote switches whole credentials between two sends",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_rotate_in_sequence(side, oauth);
}

TEST_CASE("credential rotation: a promote while a send is on the wire does not touch that send",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_promote_on_the_wire(side, oauth);
}

TEST_CASE("credential rotation: a promote between the snapshot and the open holds the send 60 s "
          "and fails nothing",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_promote_between_snapshot_and_open(side, oauth);
}

TEST_CASE("credential rotation: a cached OAuth token is used once more after a promote, then the "
          "new secret is used",
          "[outbound_sender][outbound_credential_rotation]") {
    ModelSide side;
    scenario_oauth_cache_hit_keeps_old_token(side);
}

TEST_CASE("credential rotation: a stage or discard between the snapshot and the open changes "
          "nothing",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_stage_and_discard_between_snapshot_and_open(side, oauth);
}

TEST_CASE("credential rotation: an update with a credential between the snapshot and the open "
          "holds the send and drops the staged one",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_update_between_snapshot_and_open(side, oauth);
}

TEST_CASE("credential rotation: a wrong secret promoted holds requests 15 minutes and a second "
          "rotation recovers them",
          "[outbound_sender][outbound_credential_rotation]") {
    ModelSide side;
    scenario_wrong_secret_then_recovery(side);
}

TEST_CASE("credential rotation: a refusal of the old credential that arrives after the promote "
          "holds the connection 15 minutes",
          "[outbound_sender][outbound_credential_rotation]") {
    ModelSide side;
    scenario_late_refusal_of_the_old_credential(side);
}

TEST_CASE("credential rotation: under load, with the promote committing while a send is on the "
          "wire, no request fails and every send carries one whole credential",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_rotation_under_load(side, oauth, true);
}

TEST_CASE("credential rotation: under load, with the promote landing wherever the threads put "
          "it, no request fails and every send carries the credential of its own snapshot",
          "[outbound_sender][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    ModelSide side;
    scenario_rotation_under_load(side, oauth, false);
}

// =================================================================================================
// The same scenarios over the real store.
// =================================================================================================

TEST_CASE("credential rotation[pg]: staging and discarding change no send, no revision and no "
          "token",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_staging_changes_no_send(side, oauth);
}

TEST_CASE("credential rotation[pg]: stage then promote switches whole credentials between two "
          "sends",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_rotate_in_sequence(side, oauth);
}

TEST_CASE("credential rotation[pg]: a promote while a send is on the wire does not touch that "
          "send",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_promote_on_the_wire(side, oauth);
}

TEST_CASE("credential rotation[pg]: a promote between the snapshot and the open holds the send "
          "60 s and fails nothing",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_promote_between_snapshot_and_open(side, oauth);
}

TEST_CASE("credential rotation[pg]: a cached OAuth token is used once more after a promote, then "
          "the new secret is used",
          "[pg][outbound_credential_rotation]") {
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_oauth_cache_hit_keeps_old_token(side);
}

TEST_CASE("credential rotation[pg]: a stage or discard between the snapshot and the open changes "
          "nothing",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_stage_and_discard_between_snapshot_and_open(side, oauth);
}

TEST_CASE("credential rotation[pg]: an update with a credential between the snapshot and the open "
          "holds the send and drops the staged one",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_update_between_snapshot_and_open(side, oauth);
}

TEST_CASE("credential rotation[pg]: a wrong secret promoted holds requests 15 minutes and a "
          "second rotation recovers them",
          "[pg][outbound_credential_rotation]") {
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_wrong_secret_then_recovery(side);
}

TEST_CASE("credential rotation[pg]: a refusal of the old credential that arrives after the "
          "promote holds the connection 15 minutes",
          "[pg][outbound_credential_rotation]") {
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_late_refusal_of_the_old_credential(side);
}

TEST_CASE("credential rotation[pg]: under load, with the promote committing while a send is on "
          "the wire, no request fails and every send carries one whole credential",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_rotation_under_load(side, oauth, true);
}

TEST_CASE("credential rotation[pg]: under load, with the promote landing wherever the threads put "
          "it, no request fails and every send carries the credential of its own snapshot",
          "[pg][outbound_credential_rotation]") {
    const bool oauth = GENERATE(false, true);
    INFO((oauth ? "oauth2_client_credentials" : "basic"));
    yuzu::test::AdminStoreFixture fx;
    StoreSide side(*fx.store);
    scenario_rotation_under_load(side, oauth, false);
}
