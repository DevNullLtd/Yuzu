#!/usr/bin/env python3
"""PR 3.1 lexical gate: the OAuth client credentials token module.

The module is server/core/src/outbound_token.{hpp,cpp}. It holds the client secret and the access
token in memory for the length of one call or one token's life, so what it may touch is narrow.
The gate reads both files with comments blanked (string literals kept where a rule is about a
literal, blanked where it is about code), so a mention in a comment neither satisfies nor trips a
rule. It is lexical: a floor under the unit tests, not a proof. Rules:

  1. no logging: no spdlog include and no `spdlog::` call. A fault is a fixed name and a status
     class returned to the sender, which logs it; nothing the token endpoint sent may reach a log.
  2. no HTTP client of its own: no `httplib`, no `connect(`, no `getaddrinfo`, no
     `set_follow_location`, no socket call. The one call goes through `OutboundTransport::send`,
     which carries the destination guard, the pinned connect and the refusal to follow a redirect.
  3. one JSON reader: no `json::parse(` and no `sax_parse(`; exactly one `parse_strict(` call.
  4. the only members read from an answer are `access_token`, `token_type` and `expires_in`
     (every `->find("...")` / `.find("...")` literal on the parsed document); `refresh_token`,
     `instance_url` and every other member are never named.
  5. one send, one open: exactly one `.send(` or `->send(` in the .cpp, inside `call_token_endpoint`, and
     exactly one `cfg_.open(`, inside `OAuthTokenSource::fetch`. `call_token_endpoint(` is called
     once, from `fetch`. `fetch` is called only after `lock.unlock();`, so the call and the
     credential open never run under the cache's lock.
  6. no unbounded wait: no `cv_.wait(`; every wait has a deadline (`wait_until` / `wait_for`).
  7. no threads: no `std::thread`, `std::jthread`, `std::async`, `detach(` or `sleep_for` in
     production code. The module starts nothing and sleeps never.
  8. secrets are wiped: the request wipe zeroes the body and every header value,
     `call_token_endpoint` holds a `RequestWipe` on the request and a `StringWipe` on the response
     body, and the answer parser holds a `TreeWipe` on its JSON tree, which zeroes every string of
     the tree with `zero_strings`.
  9. the Authorization header is made by `inject_credential` only: no `"Basic "` or `"Bearer "`
     literal and no `append_base64` call in the module.
 10. the token is never put in a URL: `token_url` names no credential, no `access_token` and no
     `client_secret`, and the module has no `?` query construction (`"?"` literal).
 11. ASCII: every string literal in both files is ASCII (metric HELP texts reach the exposition).
 12. the access token bound leaves room for `Bearer ` in kMaxHeaderValueBytes: the header holds
     `kMaxAccessTokenBytes = kMaxHeaderValueBytes - 7`.
 13. the connection's TLS settings reach the token request: `call_token_endpoint` sets
     `request->tls = tls` before its one send, and `fetch` passes `token_endpoint_tls(` of the
     snapshot's spec as the settings (the address table lives in that one function).

The self-test mutates in-memory copies of the real files and requires each rule to fire, and a
comment to satisfy nothing.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "server/core/src/"
HPP = SRC + "outbound_token.hpp"
CPP = SRC + "outbound_token.cpp"
FILES = (HPP, CPP)

ALLOWED_MEMBERS = {"access_token", "token_type", "expires_in"}


def blank(text, keep_strings=False):
    """Blank comments (and, unless `keep_strings`, string and char literals) in one pass.

    Offsets and newlines are kept. One left-to-right pass: a `//` inside a string must not start a
    comment and a quote inside a comment must not start a string.
    """
    out, i, n = [], 0, len(text)

    def blank_span(a, b):
        out.append(re.sub(r"[^\n]", " ", text[a:b]))

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank_span(i, j)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank_span(i, j)
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n) if j < n and text[j] == c else j
            if keep_strings:
                out.append(text[i:j])
            else:
                blank_span(i, j)
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def body_of(b, signature):
    """The text of the `{...}` that follows the first `signature` in blanked text `b`, or None."""
    at = b.find(signature)
    if at < 0:
        return None
    start = b.find("{", at)
    if start < 0:
        return None
    depth = 0
    for j in range(start, len(b)):
        if b[j] == "{":
            depth += 1
        elif b[j] == "}":
            depth -= 1
            if depth == 0:
                return b[start:j + 1]
    return None


def check_all(files):
    """Every problem of `files` ({relative path: text}), as sorted strings."""
    found = []
    code = {p: blank(t) for p, t in files.items()}
    lit = {p: blank(t, keep_strings=True) for p, t in files.items()}
    cpp_code, cpp_lit = code.get(CPP, ""), lit.get(CPP, "")
    hpp_lit = lit.get(HPP, "")

    # 1. no logging
    for p in files:
        if re.search(r"\bspdlog\s*::", code[p]) or re.search(r"#\s*include\s*[<\"]spdlog", lit[p]):
            found.append(f"{p}: logging (spdlog) in the token module (rule 1)")

    # 2. no HTTP client of its own
    for p, b in code.items():
        for pat, what in ((r"\bhttplib\b", "httplib"), (r"\bconnect\s*\(", "connect("),
                          (r"\bgetaddrinfo\b", "getaddrinfo"), (r"\bset_follow_location\b",
                                                                "set_follow_location"),
                          (r"#\s*include\s*[<\"]httplib", "an httplib include"),
                          (r"\b(?:socket|bind|listen|accept|sendto|recvfrom)\s*\(", "a socket call")):
            if re.search(pat, b) or re.search(pat, lit[p]):
                found.append(f"{p}: {what} in the token module (rule 2)")

    # 3. one JSON reader
    for p, b in code.items():
        if re.search(r"\bjson\s*::\s*parse\s*\(|\bsax_parse\s*\(", b):
            found.append(f"{p}: json::parse or sax_parse (rule 3)")
    if len(re.findall(r"\bparse_strict\s*\(", cpp_code)) != 1:
        found.append(f"{CPP}: expected exactly one parse_strict( call (rule 3)")

    # 4. only the three members are read
    read = set(re.findall(r"(?:->|\.)\s*find\s*\(\s*\"([^\"]*)\"", cpp_lit))
    if read != ALLOWED_MEMBERS:
        found.append(f"{CPP}: members read from the answer are {sorted(read)}, "
                     f"expected {sorted(ALLOWED_MEMBERS)} (rule 4)")
    for name in ("refresh_token", "instance_url"):
        for p, b in lit.items():
            if re.search(r"\"" + name + r"\"", b):
                found.append(f"{p}: the member {name} is named (rule 4)")

    # 5. one send in call_token_endpoint, one open in fetch, one call of the first from fetch,
    #    fetch only after unlock
    call_body = body_of(cpp_code, "TokenCall call_token_endpoint(")
    fetch_body = body_of(cpp_code, "OAuthTokenSource::fetch(")
    if call_body is None:
        found.append(f"{CPP}: call_token_endpoint not found (rule 5)")
    else:
        total = len(re.findall(r"(?:\.|->)\s*send\s*\(", cpp_code))
        inside = len(re.findall(r"(?:\.|->)\s*send\s*\(", call_body))
        if total != 1 or inside != 1:
            found.append(f"{CPP}: expected exactly one send( and inside call_token_endpoint, found "
                         f"{total} in the file and {inside} in it (rule 5)")
    if fetch_body is None:
        found.append(f"{CPP}: OAuthTokenSource::fetch not found (rule 5)")
    else:
        total = len(re.findall(r"\bcfg_\s*\.\s*open\s*\(", cpp_code))
        inside = len(re.findall(r"\bcfg_\s*\.\s*open\s*\(", fetch_body))
        if total != 1 or inside != 1:
            found.append(f"{CPP}: expected exactly one cfg_.open( and inside fetch, found {total} "
                         f"in the file and {inside} in fetch (rule 5)")
        total = len(re.findall(r"\bcall_token_endpoint\s*\(", cpp_code))
        inside = len(re.findall(r"\bcall_token_endpoint\s*\(", fetch_body))
        if total != 2 or inside != 1:
            found.append(f"{CPP}: expected the definition and one call of call_token_endpoint( "
                         f"from fetch, found {total} in the file and {inside} in fetch (rule 5)")
    calls = list(re.finditer(r"\bfetch\s*\(\s*snapshot\s*\)", cpp_code))
    if len(calls) != 1:
        found.append(f"{CPP}: expected exactly one call of fetch(snapshot) (rule 5)")
    else:
        before = cpp_code[:calls[0].start()]
        if not re.search(r"\block\s*\.\s*unlock\s*\(\s*\)\s*;\s*(?:Fetched\s+\w+\s*=\s*)?$", before):
            found.append(f"{CPP}: fetch(snapshot) is not called right after lock.unlock() (rule 5)")

    # 6. no unbounded wait
    for p, b in code.items():
        if re.search(r"\bcv_\s*\.\s*wait\s*\(", b):
            found.append(f"{p}: cv_.wait( without a deadline (rule 6)")

    # 7. no threads, no sleeping
    for p, b in code.items():
        if re.search(r"\bstd\s*::\s*(?:thread|jthread|async)\b|\bdetach\s*\(|\bsleep_for\b|"
                     r"\bsleep_until\b", b):
            found.append(f"{p}: a thread, an async task or a sleep in the token module (rule 7)")

    # 8. secrets are wiped
    wipe = body_of(cpp_code, "~RequestWipe()")
    if wipe is None or not re.search(r"secure_zero\s*\(\s*r_\s*\.\s*body\s*\)", wipe) or \
            not re.search(r"for\s*\(.*:\s*r_\s*\.\s*headers\s*\)[\s\S]*secure_zero\s*\(\s*\w+\s*\.\s*second",
                          wipe):
        found.append(f"{CPP}: ~RequestWipe does not zero the body and every header value (rule 8)")
    call_body = body_of(cpp_code, "TokenCall call_token_endpoint(") or ""
    if not re.search(r"\bconst\s+RequestWipe\s+\w+\s*\{\s*\*\s*request\s*\}", call_body):
        found.append(f"{CPP}: call_token_endpoint holds no RequestWipe on the request (rule 8)")
    if not re.search(r"\bconst\s+StringWipe\s+\w+\s*\{\s*sent\s*\.\s*core\s*\.\s*response_body\s*\}",
                     call_body):
        found.append(f"{CPP}: call_token_endpoint holds no StringWipe on the response body (rule 8)")
    tree_wipe = body_of(cpp_code, "~TreeWipe()")
    if tree_wipe is None or not re.search(r"\bzero_strings\s*\(\s*tree_\s*\)", tree_wipe):
        found.append(f"{CPP}: ~TreeWipe does not call zero_strings on the tree (rule 8)")
    parse_body = body_of(cpp_code, "parse_token_response(std::string_view")
    if parse_body is None or not re.search(r"\bconst\s+TreeWipe\s+\w+\s*\{\s*\*\s*doc\s*\}",
                                           parse_body):
        found.append(f"{CPP}: the parser holds no TreeWipe on its JSON tree (rule 8)")
    elif re.search(r"\bsecure_zero\s*\(\s*\*\s*p\s*\)", parse_body):
        found.append(f"{CPP}: the parser zeroes the access token alone (rule 8)")

    # 9. the Authorization header comes from inject_credential
    for p, b in lit.items():
        if re.search(r"\"\s*(?:Basic|Bearer)\s*\"", b) or re.search(r"\"(?:Basic|Bearer) ", b):
            found.append(f"{p}: a Basic or Bearer literal (rule 9)")
        if re.search(r"\bappend_base64\s*\(", code[p]):
            found.append(f"{p}: append_base64 (rule 9)")
    if not re.search(r"\binject_credential\s*\(", cpp_code):
        found.append(f"{CPP}: the Basic header is not made by inject_credential (rule 9)")

    # 10. the token and the secret are never part of a URL
    url_body = body_of(cpp_code, "token_url(std::string_view")
    if url_body is None:
        found.append(f"{CPP}: token_url not found (rule 10)")
    elif re.search(r"secret|client_id|access_token|\blease\b|\bcredential\b", url_body, re.I):
        found.append(f"{CPP}: token_url names a credential (rule 10)")
    if any("?" in m.group(0) for m in re.finditer(r"\"(?:[^\"\\\n]|\\.)*\"|'\\?.'", cpp_lit)):
        found.append(f"{CPP}: a query string is built (a ? literal) (rule 10)")

    # 11. ASCII string literals
    for p, t in files.items():
        for m in re.finditer(r"\"(?:[^\"\\\n]|\\.)*\"", blank(t, keep_strings=True)):
            if any(ord(ch) > 0x7F for ch in m.group(0)):
                found.append(f"{p}: a non-ASCII string literal (rule 11)")
                break

    # 12. the token bound leaves room for "Bearer "
    if not re.search(r"kMaxAccessTokenBytes\s*=\s*kMaxHeaderValueBytes\s*-\s*7\s*;", hpp_lit):
        found.append(f"{HPP}: kMaxAccessTokenBytes is not kMaxHeaderValueBytes - 7 (rule 12)")

    # 13. the TLS settings of the connection reach the token request
    call_body = body_of(cpp_code, "TokenCall call_token_endpoint(") or ""
    set_at = re.search(r"\brequest\s*->\s*tls\s*=\s*tls\s*;", call_body)
    send_at = re.search(r"(?:\.|->)\s*send\s*\(", call_body)
    if set_at is None or send_at is None or set_at.start() > send_at.start():
        found.append(f"{CPP}: call_token_endpoint does not set request->tls = tls before its "
                     f"send (rule 13)")
    fetch_body = body_of(cpp_code, "OAuthTokenSource::fetch(") or ""
    if not re.search(r"\bcall_token_endpoint\s*\([^;]*\btoken_endpoint_tls\s*\(\s*snapshot\s*\.\s*spec"
                     r"\s*\)", fetch_body):
        found.append(f"{CPP}: fetch does not pass token_endpoint_tls(snapshot.spec) (rule 13)")
    return sorted(found)


def read_real():
    return {p: (ROOT / p).read_text(encoding="utf-8") for p in FILES}


def mutate(files, path, old, new, count=1):
    text = files[path]
    assert old in text, f"self-test anchor not found in {path}: {old!r}"
    out = dict(files)
    out[path] = text.replace(old, new, count)
    return out


class RealTree(unittest.TestCase):
    def test_token_module_files_exist(self):
        for p in FILES:
            self.assertTrue((ROOT / p).is_file(), p)

    def test_real_tree_is_clean(self):
        self.assertEqual(check_all(read_real()), [])


class SelfTest(unittest.TestCase):
    """Each rule must fire on a mutated copy of the real files; a comment satisfies nothing."""

    def fires(self, files, rule):
        found = check_all(files)
        self.assertTrue(any(f"(rule {rule})" in f for f in found),
                        f"rule {rule} did not fire: {found}")

    def setUp(self):
        self.real = read_real()

    def test_clean_baseline(self):
        self.assertEqual(check_all(self.real), [])

    def test_rule1_logging(self):
        self.fires(mutate(self.real, CPP, "namespace yuzu::server::outbound {\nnamespace {",
                          "#include <spdlog/spdlog.h>\nnamespace yuzu::server::outbound {\nnamespace {"),
                   1)
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n    spdlog::info(\"x\");"), 1)

    def test_rule2_http_client(self):
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n    httplib::Client c(\"x\");"), 2)
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n    c.set_follow_location(true);"),
                   2)

    def test_rule3_json_reader(self):
        self.fires(mutate(self.real, CPP, "auto doc = parse_strict(body, kMaxTokenResponseBytes);",
                          "auto doc = parse_strict(body, kMaxTokenResponseBytes);\n"
                          "    auto d2 = nlohmann::json::parse(body);"), 3)
        self.fires(mutate(self.real, CPP, "auto doc = parse_strict(body, kMaxTokenResponseBytes);",
                          "auto doc = parse_strict(body, kMaxTokenResponseBytes);\n"
                          "    auto d2 = parse_strict(body, 1);"), 3)

    def test_rule4_members(self):
        self.fires(mutate(self.real, CPP, 'doc->find("expires_in")', 'doc->find("refresh_token")'), 4)
        self.fires(mutate(self.real, CPP, 'doc->find("token_type")', 'doc->find("instance_url")'), 4)

    def test_rule5_send_and_open(self):
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n    cfg_.transport.send(*x, d);"),
                   5)
        self.fires(mutate(self.real, CPP, "Fetched fetched = fetch(snapshot);",
                          "Fetched fetched = fetch(snapshot);\n        (void)cfg_.open(snapshot);"), 5)
        self.fires(mutate(self.real, CPP, "lock.unlock();\n        Fetched fetched = fetch(snapshot);",
                          "Fetched fetched = fetch(snapshot);"), 5)
        # the send is outside call_token_endpoint, or the helper is called a second time
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::Fetched OAuthTokenSource::fetch(const Connection& snapshot) {",
                          "OAuthTokenSource::Fetched OAuthTokenSource::fetch(const Connection& snapshot) {\n"
                          "    cfg_.transport.send(*x, d);"), 5)
        self.fires(mutate(self.real, CPP, "    out.token = std::move(call.token);",
                          "    (void)call_token_endpoint(cfg_.transport, snapshot.spec.oauth, "
                          "cfg_.url_scheme, policy, *opened, cfg_.fetch_deadline);\n"
                          "    out.token = std::move(call.token);"), 5)
        # a send through a pointer counts too
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n    cfg_.transport->send(*x, d);"),
                   5)
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::Fetched OAuthTokenSource::fetch(const Connection& snapshot) {",
                          "OAuthTokenSource::Fetched OAuthTokenSource::fetch(const Connection& snapshot) {\n"
                          "    p->send(*x, d);"), 5)
        # the helper is no longer called from fetch
        self.fires(mutate(self.real, CPP, "TokenCall call =\n        call_token_endpoint(",
                          "TokenCall call =\n        call_other("), 5)

    def test_rule6_unbounded_wait(self):
        self.fires(mutate(self.real, CPP, "cv_.wait_until(lock, give_up);", "cv_.wait(lock);"), 6)

    def test_rule7_threads(self):
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n    std::thread t([] {});"), 7)
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n"
                          "    std::this_thread::sleep_for(std::chrono::seconds{1});"), 7)

    def test_rule8_wipes(self):
        self.fires(mutate(self.real, CPP, "::yuzu::secure_zero(r_.body);", ""), 8)
        self.fires(mutate(self.real, CPP, "::yuzu::secure_zero(h.second);", ""), 8)
        self.fires(mutate(self.real, CPP, "const RequestWipe wipe_request{*request};", ""), 8)
        self.fires(mutate(self.real, CPP, "const StringWipe wipe_body{sent.core.response_body};", ""), 8)
        self.fires(mutate(self.real, CPP, "const TreeWipe wipe_tree{*doc};", ""), 8)
        self.fires(mutate(self.real, CPP, "~TreeWipe() { zero_strings(tree_); }", "~TreeWipe() {}"), 8)

    def test_rule9_authorization_header(self):
        self.fires(mutate(self.real, CPP, "request.headers.emplace_back(\"Accept\", \"application/json\");",
                          "request.headers.emplace_back(\"Authorization\", \"Bearer x\");"), 9)
        self.fires(mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                          "OAuthTokenSource::~OAuthTokenSource() {\n    std::string v; append_base64(v, \"x\");"),
                   9)

    def test_rule10_url(self):
        self.fires(mutate(self.real, CPP, "url.append(oauth.token_path);",
                          "url.append(oauth.token_path);\n    url.append(\"?client_secret=\");"), 10)

    def test_rule11_ascii(self):
        self.fires(mutate(self.real, CPP, "\"Outbound OAuth access tokens held in memory now\"",
                          "\"Outbound OAuth access tokens held in memory now –\""), 11)

    def test_rule12_bound(self):
        self.fires(mutate(self.real, HPP, "kMaxHeaderValueBytes - 7", "kMaxHeaderValueBytes"), 12)

    def test_rule13_tls_settings(self):
        self.fires(mutate(self.real, CPP, "request->tls = tls;", ""), 13)
        self.fires(mutate(self.real, CPP, "request->tls = tls;", "request->tls = std::nullopt;"),
                   13)
        self.fires(mutate(self.real, CPP,
                          "    request->tls = tls;\n    SendResult sent = transport.send(*request, "
                          "Deadline{SteadyClock::now() + deadline});",
                          "    SendResult sent = transport.send(*request, Deadline{SteadyClock::now() "
                          "+ deadline});\n    request->tls = tls;"), 13)
        self.fires(mutate(self.real, CPP, "token_endpoint_tls(snapshot.spec)", "snapshot.spec.tls"),
                   13)
        self.fires(mutate(self.real, CPP, "token_endpoint_tls(snapshot.spec)", "std::nullopt"), 13)
        self.fires(mutate(self.real, CPP, "request->tls = tls;", "// request->tls = tls;"), 13)

    def test_comments_satisfy_and_trip_nothing(self):
        mutated = mutate(self.real, CPP, "OAuthTokenSource::~OAuthTokenSource() {",
                         "OAuthTokenSource::~OAuthTokenSource() {\n"
                         "    // spdlog::info(\"x\"); httplib::Client c; std::thread t; cv_.wait(lock);\n"
                         "    // doc->find(\"refresh_token\"); \"Bearer \"; sleep_for\n"
                         "    /* json::parse( cfg_.open( .send( */")
        self.assertEqual(check_all(mutated), [])
        stripped = mutate(self.real, CPP, "::yuzu::secure_zero(r_.body);",
                          "// ::yuzu::secure_zero(r_.body);")
        self.fires(stripped, 8)


if __name__ == "__main__":
    unittest.main()
