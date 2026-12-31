#!/usr/bin/env python3
"""PR 0.2 lexical gate: the outbound transport's include boundaries and its response-cap tie.

The transport is server/core/src/outbound_transport.{hpp,cpp}. What it checks (comments and string
literals are blanked first, offsets preserved; an include is read only where the blanked text still
holds the `#include` directive, so a commented-out include neither satisfies nor trips a rule):

  1. N10 / A-NS6. outbound_transport.hpp does not include httplib.h, directly or through any
     server/core/src header it includes (transitive closure over quoted includes), and does not
     include outbound_send_classify.hpp.
  2. A-NS6. outbound_send_classify.hpp is included only by outbound_transport.cpp and by its unit
     test, tests/unit/server/test_outbound_send_outcome.cpp (workstream A; there is no separate
     classify test file).
  3. R5.2 / EC6. outbound_transport.hpp and .cpp include no pack, vendor or store header, directly
     or transitively through server/core/src.
  4. R5.1 / EC5. No file under server/core/src other than outbound_transport.cpp and the engine
     files outbound_prepare.hpp and outbound_credential_injection.hpp (the transport adapter and
     the credential injector, the same pair as _TRANSPORT_INCLUDERS in
     tests/test_outbound_seam_lexical.py), outbound_sender.{hpp,cpp} and outbound_token.hpp (the
     token source sends its one request through the transport) includes outbound_transport.hpp; webhook_store.cpp and
     offload_target_store.cpp are named in the message.
  5. A-NS5. outbound_transport.cpp holds exactly one `harden_outbound_client(<var>,
     OutboundBodyCap::<Name>)` call and exactly one `kTransportBodyCap = OutboundBodyCap::<Name>`
     initialiser, with the same <Name>, and <Name> is a member of the closed enum in
     outbound_http_client.hpp.
  6. S3 / requirement 9. outbound_http_client.hpp contains no `set_logger(`: httplib has no
     logger getter, so the transport must be the only logger installer on its client.
  7. A-PE1. outbound_transport.cpp constructs exactly one `httplib::Client <var>(...)`, and the
     innermost brace scope holding that construction calls `<var>.set_path_encode(false)` after
     it. The file has no other `set_path_encode(` call. httplib 0.59.0 defaults path_encode_ =
     true (httplib.h:3000) and would re-encode the already-encoded target (httplib.h:9069-9098).
     The behavioural proof is the "an encoded path and a non-empty query go on the wire
     unchanged" case in test_outbound_transport.cpp.

  8. A-G2 / A-G5. The Watchdog class calls `cut()` and nothing else on the guard: no `shutdown(`
     anywhere in outbound_transport.cpp, and no `fd()` call inside the Watchdog class.
  9. A-G4 rev 1, M2. The transport has no refusal path of its own (no `refuse_connect`, `dup2(`,
     `dup3(`); the `set_header_writer` lambda starts with the deadline check `if (Clock::now() >=
     <deadline>) { ...; return ...; }` (no `.write(` and no `mark_request_written(` in it), and
     its next statement is `<guard>.mark_request_written()`, before `header_writer_fired` is set
     and before any `.write(`.
 10. A-G6 / A-NN10. Exactly one `mark_clean(` call; it passes `.response_complete =
     response_complete(...)`; a `<wd>.stop()` precedes it in the same function.
 11. A-G3 / S4. Every call of `exchange(` (the function that constructs the client) lies inside an
     `if (<guard>.reserved()) {` block: an unready guard builds no client.
 12. A-NS0. `status_fact(` is defined once and called once, and httplib's `res.status` is read
     only as its argument: "no status" becomes 0 in exactly one place.
 13. EC1. Exactly one `set_follow_location(` call in outbound_transport.cpp, with `false`.
 14. TLS pins. The word CertificateAccepted never appears (an accept would skip the library's chain
     and host name checks). Exactly one `set_session_verifier(` call, inside an
     `if (!<settings>.spki_pins.empty())` block, whose lambda holds exactly two returns: NoDecisionMade
     right after `if (peer_key_is_pinned(...))`, then CertificateRejected last. These two are the
     only SSLVerifierResponse members the file names.
 15. TLS bundle. Exactly one `set_ca_cert_path(` call, guarded by `!own_ca`; exactly one
     `load_ca_cert_store(` call, after `enable_system_ca(false)` and followed by the refusal
     `if (!store_holds_exactly(...)) return false;`.
 16. TLS floor. Exactly one `set_min_version(` call, whose result is checked (`!httplib::tls::
     set_min_version(`).
 17. TLS refusal to apply. `if (!configure(...))` ends the attempt with LocalResourceUnavailable
     and a return, before `cli.send(`.
 18. Client identity, interface. outbound_transport.hpp itself names no httplib or OpenSSL type, and
     neither outbound_client_identity.hpp nor outbound_tls.hpp includes an OpenSSL header.
 19. Client identity, use. outbound_transport.cpp calls `apply_client_identity(` exactly once, inside
     `apply_tls`, with its result checked (`!apply_client_identity(...)` then `return false;`: a
     request whose identity cannot be put on the connection is never sent). It calls
     `client_identity_present(` exactly once, negated, as part of the condition that ends the call
     NotSent InvalidRequest and before the first `vet_delivery_destination(` (no lookup for a
     request whose identity and settings disagree). It puts no certificate or key on a context
     itself (`SSL_CTX_use_*`, `SSL_use_*`, `SSL_CTX_add*chain*`): the identity module is the one site.

Red until outbound_transport.cpp exists (rules 4, 5 and 7 report it missing). The self-test mutates
in-memory copies (of the real tree, plus a synthetic transport .cpp while the real one is absent)
and requires each rule to fire, and a comment to satisfy nothing. The single-site gate count is
the coordinator's (tests/test_server_http_no_decompress_lexical.py); this file does not repeat it.
"""
import functools
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / "server" / "core" / "src"
UNIT_DIR = ROOT / "tests" / "unit"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_agent_http_no_decompress_lexical as nd  # noqa: E402  (blank(): shared helper)

SRC = "server/core/src/"
HPP = SRC + "outbound_transport.hpp"
CPP = SRC + "outbound_transport.cpp"
CLASSIFY = "outbound_send_classify.hpp"
HELPER = SRC + "outbound_http_client.hpp"
CLASSIFY_ALLOWED = {
    CPP,
    "tests/unit/server/test_outbound_send_outcome.cpp",
}
NAMED_CALLERS = (SRC + "webhook_store.cpp", SRC + "offload_target_store.cpp")
# The engine files (two headers, the sender's header and source, and the token source's header) that may include outbound_transport.hpp (rule 4); every other file under
# server/core/src that includes it is a finding.
ENGINE_INCLUDERS = (SRC + "outbound_prepare.hpp", SRC + "outbound_credential_injection.hpp",
                    SRC + "outbound_sender.hpp", SRC + "outbound_sender.cpp",
                    SRC + "outbound_token.hpp")
# A pack, vendor or store header: the transport reports transport facts only (EC6).
FORBIDDEN_DEP = re.compile(r"(^|/)(packs?|vendors?)(/|[^/]*\.h(pp)?$)|_store\.h(pp)?$|(^|/)store[^/]*\.h(pp)?$")

INCLUDE = re.compile(r"^[ \t]*#[ \t]*include[ \t]*([<\"])([^>\"\n]*)[>\"]", re.M)
DIRECTIVE = re.compile(r"^[ \t]*#[ \t]*include\b", re.M)
HARDEN = re.compile(r"\bharden_outbound_client\s*\(\s*\*?\s*\w+\s*,\s*OutboundBodyCap\s*::\s*(\w+)\s*\)")
HARDEN_ANY = re.compile(r"\bharden_outbound_client\s*\(")
CAP_INIT = re.compile(r"\bkTransportBodyCap\s*(?:=|\{)\s*OutboundBodyCap\s*::\s*(\w+)")
CAP_INIT_ANY = re.compile(r"\bkTransportBodyCap\s*(?:=|\{)")
CLIENT_CTOR = re.compile(r"\bhttplib\s*::\s*Client\s+(\w+)\s*[({]")
PATH_ENCODE_ANY = re.compile(r"\bset_path_encode\s*\(")


def enclosing_scope(b, pos):
    """(start, end) of the innermost {...} of blanked text `b` that contains offset `pos`;
    (0, len(b)) at file scope."""
    depth, i = 0, pos
    while i > 0:
        i -= 1
        if b[i] == "}":
            depth += 1
        elif b[i] == "{":
            if depth == 0:
                break
            depth -= 1
    else:
        return 0, len(b)
    start, depth, j = i, 0, i
    while j < len(b):
        if b[j] == "{":
            depth += 1
        elif b[j] == "}":
            depth -= 1
            if depth == 0:
                return start, j + 1
        j += 1
    return start, len(b)


def path_encode_problems(b):
    """Rule 7 over the blanked transport .cpp."""
    found = []
    ctors = list(CLIENT_CTOR.finditer(b))
    if len(ctors) != 1:
        return [f"{CPP}: expected exactly one httplib::Client construction, found {len(ctors)} (A-NB3)"]
    var = ctors[0].group(1)
    _, end = enclosing_scope(b, ctors[0].start())
    after = b[ctors[0].end():end]
    if not re.search(r"\b" + re.escape(var) + r"\s*\.\s*set_path_encode\s*\(\s*false\s*\)", after):
        found.append(f"{CPP}: the scope constructing `{var}` does not call {var}.set_path_encode(false) (A-PE1)")
    if len(PATH_ENCODE_ANY.findall(b)) != 1:
        found.append(f"{CPP}: expected exactly one set_path_encode( call, found {len(PATH_ENCODE_ANY.findall(b))}")
    return found


def brace_scope(b, open_pos):
    """(start, end) of the {...} whose '{' is at `open_pos` of blanked text `b`."""
    depth = 0
    for j in range(open_pos, len(b)):
        if b[j] == "{":
            depth += 1
        elif b[j] == "}":
            depth -= 1
            if depth == 0:
                return open_pos, j + 1
    return open_pos, len(b)


def function_scope(b, pos):
    """The outermost {...} around `pos` that is not a namespace body (a function or class body)."""
    best = None
    while True:
        start, end = enclosing_scope(b, pos)
        if start == 0 and end == len(b):
            return best
        if re.search(r"\bnamespace\b[^{;]*$", b[max(0, start - 200):start]):
            return best
        best = (start, end)
        pos = start


# M2: the first statement of the header writer, before mark_request_written(). The block holds no
# braces of its own.
DEADLINE_CHECK = r"\s*if\s*\(\s*(?:\w+::)?now\s*\(\s*\)\s*>=\s*\w+\s*\)\s*\{[^{}]*\}"


def interface_problems(b):
    """Rules 8-13 over the blanked transport .cpp."""
    found = []
    # 8. watchdog: cut() only
    if re.search(r"\bshutdown\s*\(", b):
        found.append(f"{CPP}: calls shutdown( (the watchdog calls CloseGuard::cut() only, A-G2)")
    m = re.search(r"\bclass\s+Watchdog\b[^{;]*\{", b)
    if not m:
        found.append(f"{CPP}: no Watchdog class")
    else:
        s0, e0 = brace_scope(b, m.end() - 1)
        body = b[s0:e0]
        if not re.search(r"\.\s*cut\s*\(\s*\)", body):
            found.append(f"{CPP}: the Watchdog does not call <guard>.cut() (A-G2)")
        if re.search(r"\bfd\s*\(|\bfd_\b|\bguard_fd\b", body):
            found.append(f"{CPP}: the Watchdog uses the guard's descriptor number (A-G2)")
    # 9. no refusal of its own; mark_request_written first in the header writer
    for pat in (r"\brefuse_connect\b", r"\bdup2\s*\(", r"\bdup3\s*\("):
        if re.search(pat, b):
            found.append(f"{CPP}: has its own refusal path ({pat}): the close guard refuses (A-G4 rev 1)")
    hw = re.search(r"\bset_header_writer\s*\(", b)
    if not hw:
        found.append(f"{CPP}: no set_header_writer( call")
    else:
        brace = b.find("{", b.find("->", hw.end()) if "->" in b[hw.end():hw.end() + 200] else hw.end())
        s1, e1 = brace_scope(b, brace)
        body = b[s1 + 1:e1 - 1]
        chk = re.match(DEADLINE_CHECK, body)
        if (not chk or not re.search(r"\breturn\b", chk.group())
                or re.search(r"\.\s*write\s*\(|mark_request_written", chk.group())):
            found.append(f"{CPP}: the set_header_writer lambda must start with the deadline check "
                         "`if (Clock::now() >= <deadline>) { ...; return ...; }`, which writes nothing "
                         "and does not call mark_request_written() (M2)")
        first = re.match(DEADLINE_CHECK + r"\s*\w+\s*\.\s*mark_request_written\s*\(\s*\)\s*;", body)
        if not first:
            found.append(f"{CPP}: the set_header_writer lambda must call <guard>.mark_request_written() "
                         "right after the deadline check, before any byte (A-G4 rev 1)")
        else:
            flag = re.search(r"header_writer_fired\s*=\s*true", body)
            wr = re.search(r"\.\s*write\s*\(", body)
            if not flag or flag.start() < first.end():
                found.append(f"{CPP}: header_writer_fired must be set after mark_request_written()")
            if not wr or wr.start() < first.end():
                found.append(f"{CPP}: the header writer must write after mark_request_written()")
    # 10. mark_clean: one call, the real response_complete, the watchdog already stopped
    mcs = list(re.finditer(r"\bmark_clean\s*\(", b))
    if len(mcs) != 1:
        found.append(f"{CPP}: expected exactly one mark_clean( call, found {len(mcs)}")
    else:
        pos = mcs[0].start()
        depth, j = 0, mcs[0].end() - 1
        while j < len(b):
            if b[j] == "(":
                depth += 1
            elif b[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        args = b[mcs[0].end():j]
        if not re.search(r"\.\s*response_complete\s*=\s*response_complete\s*\(", args):
            found.append(f"{CPP}: mark_clean must pass .response_complete = response_complete(<facts>) (A-G6)")
        fs = function_scope(b, pos)
        before = b[fs[0]:pos] if fs else ""
        if not re.search(r"\b\w+\s*\.\s*stop\s*\(\s*\)", before):
            found.append(f"{CPP}: the watchdog must be stopped before mark_clean in the same function (A-G5)")
    # 11. an unready guard builds no client
    rs = re.search(r"\bif\s*\(\s*\w+\s*\.\s*reserved\s*\(\s*\)\s*\)\s*\{", b)
    calls = [m for m in re.finditer(r"\bexchange\s*\(", b)
             if not re.search(r"\bvoid\s+$", b[max(0, m.start() - 8):m.start()])]
    if not rs:
        found.append(f"{CPP}: no `if (<guard>.reserved()) {{` block (A-G3)")
    elif not calls:
        found.append(f"{CPP}: no call of exchange(")
    else:
        s2, e2 = brace_scope(b, rs.end() - 1)
        for c in calls:
            if not (s2 < c.start() < e2):
                found.append(f"{CPP}: exchange( is called outside the reserved() block (A-G3)")
    # 12. one place for "no status"
    sf_calls = re.findall(r"\bstatus_fact\s*\(", b)
    if len(sf_calls) != 2:  # the definition and exactly one call
        found.append(f"{CPP}: status_fact( must be defined once and called once, found {len(sf_calls)} (A-NS0)")
    res_reads = re.findall(r"\bres\s*\.\s*status\b", b)
    in_arg = re.findall(r"\bstatus_fact\s*\([^;]*\bres\s*\.\s*status\b", b)
    if len(res_reads) != len(in_arg) or len(res_reads) != 1:
        found.append(f"{CPP}: httplib's res.status must be read once, as the argument of status_fact (A-NS0)")
    # 13. no redirect
    fl = re.findall(r"\bset_follow_location\s*\(\s*(\w*)\s*\)", b)
    if fl != ["false"] or len(re.findall(r"\bset_follow_location\s*\(", b)) != 1:
        found.append(f"{CPP}: expected exactly one set_follow_location(false) (EC1)")
    return found


VERIFIER_CALL = re.compile(r"\bset_session_verifier\s*\(")
RESPONSE_NAME = re.compile(r"\bSSLVerifierResponse\s*::\s*(\w+)")
VERDICT = r"httplib\s*::\s*SSLVerifierResponse\s*::\s*"


def matching_paren(b, open_pos):
    """Offset of the ')' that closes the '(' at `open_pos` of blanked text `b`."""
    depth = 0
    for j in range(open_pos, len(b)):
        if b[j] == "(":
            depth += 1
        elif b[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return len(b)


def tls_problems(b):
    """Rules 14-17 over the blanked transport .cpp."""
    found = []
    # 14. the pin verifier never accepts
    if re.search(r"\bCertificateAccepted\b", b):
        found.append(f"{CPP}: names CertificateAccepted (an accept skips the chain and host name checks)")
    names = set(RESPONSE_NAME.findall(b))
    if names != {"NoDecisionMade", "CertificateRejected"}:
        found.append(f"{CPP}: SSLVerifierResponse members named: {sorted(names)}; only NoDecisionMade and "
                     "CertificateRejected, both, are allowed")
    calls = list(VERIFIER_CALL.finditer(b))
    if len(calls) != 1:
        found.append(f"{CPP}: expected exactly one set_session_verifier( call, found {len(calls)}")
    else:
        m = calls[0]
        body = b[m.end():matching_paren(b, m.end() - 1)]
        first = re.search(r"\bif\s*\(\s*peer_key_is_pinned\s*\([^;{}]*\)\s*\)\s*return\s+" + VERDICT
                          + r"NoDecisionMade\s*;", body)
        last = re.search(r"\breturn\s+" + VERDICT + r"CertificateRejected\s*;\s*\}\s*$", body)
        if not first or not last or len(re.findall(r"\breturn\b", body)) != 2 or first.start() > last.start():
            found.append(f"{CPP}: the pin verifier must return NoDecisionMade only right after "
                         "`if (peer_key_is_pinned(...))` and CertificateRejected otherwise, and nothing else")
        start, _ = enclosing_scope(b, m.start())
        if not re.search(r"\bif\s*\(\s*!\s*[\w.]*spki_pins\s*\.\s*empty\s*\(\s*\)\s*\)\s*$",
                         b[max(0, start - 160):start]):
            found.append(f"{CPP}: set_session_verifier( must sit inside `if (!<settings>.spki_pins.empty())`")
    # 15. the bundle replaces the process-wide file and is read back
    cps = list(re.finditer(r"\bset_ca_cert_path\s*\(", b))
    if len(cps) != 1:
        found.append(f"{CPP}: expected exactly one set_ca_cert_path( call, found {len(cps)}")
    elif not re.search(r"\bif\s*\(\s*!\s*own_ca\s*&&\s*!\s*\w+\s*\.\s*ca_cert_path\s*\.\s*empty\s*\(\s*\)\s*\)"
                       r"\s*\w+\s*\.\s*$", b[max(0, cps[0].start() - 160):cps[0].start()]):
        found.append(f"{CPP}: set_ca_cert_path( must be guarded by `if (!own_ca && ...)`: a connection's own "
                     "bundle replaces the process-wide file")
    loads = list(re.finditer(r"\bload_ca_cert_store\s*\(", b))
    if len(loads) != 1:
        found.append(f"{CPP}: expected exactly one load_ca_cert_store( call, found {len(loads)}")
    else:
        after = b[loads[0].end():]
        before = b[:loads[0].start()]
        if not re.search(r"\benable_system_ca\s*\(\s*false\s*\)", before[-400:]):
            found.append(f"{CPP}: enable_system_ca(false) must precede load_ca_cert_store(")
        if not re.match(r"[^;]*;\s*if\s*\(\s*!\s*store_holds_exactly\s*\([^;{}]*\)\s*\)\s*return\s+false\s*;", after):
            found.append(f"{CPP}: load_ca_cert_store( must be followed by "
                         "`if (!store_holds_exactly(...)) return false;`")
    # 16. the floor is applied and the result is checked
    floors = list(re.finditer(r"\bset_min_version\s*\(", b))
    if len(floors) != 1:
        found.append(f"{CPP}: expected exactly one set_min_version( call, found {len(floors)}")
    elif not re.search(r"!\s*httplib\s*::\s*tls\s*::\s*$", b[max(0, floors[0].start() - 40):floors[0].start()]):
        found.append(f"{CPP}: the result of set_min_version( must be checked (`!httplib::tls::set_min_version(`)")
    # 17. settings that cannot be applied end the attempt before send
    cf = re.search(r"\bif\s*\(\s*!\s*configure\s*\(", b)
    if not cf:
        found.append(f"{CPP}: the result of configure( must be checked: `if (!configure(...))`")
    else:
        brace = b.find("{", matching_paren(b, b.find("(", cf.start())))
        s0, e0 = brace_scope(b, brace)
        block = b[s0:e0]
        if (not re.search(r"\bOutcomeReason\s*::\s*LocalResourceUnavailable\b", block)
                or not re.search(r"\breturn\s*;", block)):
            found.append(f"{CPP}: a failed configure( must end the attempt with LocalResourceUnavailable and a return")
        send = re.search(r"\bcli\s*\.\s*send\s*\(", b)
        if send and send.start() < s0:
            found.append(f"{CPP}: the configure( check must come before cli.send(")
    return found


LIB_TYPE = re.compile(r"\bhttplib\b|\b(?:ssl_ctx_st|ssl_st|x509_st|evp_pkey_st)\b|\b(?:SSL|X509|EVP|OPENSSL)\w*")
IDENTITY_HEADERS = ("outbound_client_identity.hpp", "outbound_tls.hpp")
APPLY_TLS_DEF = re.compile(r"\bapply_tls\s*\([^)]*\)\s*(?:noexcept\s*)?\{")
APPLY_IDENTITY = re.compile(r"\bapply_client_identity\s*\(")
PRESENT_CALL = re.compile(r"\bclient_identity_present\s*\(")
CTX_PUT = re.compile(r"\bSSL_CTX_use_\w+|\bSSL_use_\w+|\bSSL_CTX_add\w*chain\w*|\bSSL_add\w*chain\w*")


def identity_header_problems(srcs):
    """Rule 18 over the interface header and the two TLS headers."""
    found = []
    for m in LIB_TYPE.finditer(blank(srcs[HPP])):
        found.append(f"{HPP}: names a library type ({m.group()}): the interface keeps to plain types")
    edges, _ = closure(srcs, HPP)
    for name, target in sorted(edges):
        if basename(name) in IDENTITY_HEADERS and target.startswith("openssl/"):
            found.append(f"{name}: includes {target} (the identity and TLS headers include no OpenSSL header)")
    return found


def identity_problems(b):
    """Rule 19 over the blanked transport .cpp."""
    found = []
    # the identity goes onto the context in apply_tls, and a failure ends the attempt
    calls = list(APPLY_IDENTITY.finditer(b))
    if len(calls) != 1:
        found.append(f"{CPP}: expected exactly one apply_client_identity( call, found {len(calls)}")
    else:
        m = calls[0]
        if not re.search(r"!\s*$", b[max(0, m.start() - 8):m.start()]):
            found.append(f"{CPP}: the result of apply_client_identity( must be checked "
                         "(`!apply_client_identity(`)")
        close = matching_paren(b, m.end() - 1)
        if not re.match(r"\s*\)\s*return\s+false\s*;", b[close + 1:]):
            found.append(f"{CPP}: a failed apply_client_identity( must end apply_tls with `return false;`")
        d = APPLY_TLS_DEF.search(b)
        if not d:
            found.append(f"{CPP}: no apply_tls definition")
        else:
            s0, e0 = brace_scope(b, d.end() - 1)
            if not s0 < m.start() < e0:
                found.append(f"{CPP}: apply_client_identity( must be called inside apply_tls")
    # a request whose identity and settings disagree ends NotSent InvalidRequest before any lookup
    pres = list(PRESENT_CALL.finditer(b))
    if len(pres) != 1:
        found.append(f"{CPP}: expected exactly one client_identity_present( call, found {len(pres)}")
    else:
        m = pres[0]
        if not re.search(r"!\s*$", b[max(0, m.start() - 8):m.start()]):
            found.append(f"{CPP}: client_identity_present( must be negated: a refusal when it is false")
        close = matching_paren(b, m.end() - 1)
        tail = re.match(r"([\s)]*)\{", b[close + 1:])
        if not tail:
            found.append(f"{CPP}: client_identity_present( must sit in the condition that ends the call")
        else:
            s0, e0 = brace_scope(b, close + 1 + tail.end() - 1)
            block = b[s0:e0]
            if (not re.search(r"\bOutcomeReason\s*::\s*InvalidRequest\b", block)
                    or not re.search(r"\breturn\s*;", block)):
                found.append(f"{CPP}: a request whose identity and settings disagree must end "
                             "with InvalidRequest and a return")
        vet = re.search(r"\bvet_delivery_destination\s*\(", b)
        if not vet or vet.start() < m.start():
            found.append(f"{CPP}: client_identity_present( must be checked before vet_delivery_destination(")
    # the identity module is the one place that puts a certificate or key on a context
    for m in CTX_PUT.finditer(b):
        found.append(f"{CPP}: calls {m.group()}: only apply_client_identity puts a certificate or key on a context")
    return found


ENUM_BODY = re.compile(r"enum\s+class\s+OutboundBodyCap\b[^{]*\{(.*?)\};", re.S)


@functools.lru_cache(maxsize=None)
def blank(text):
    return nd.blank(text)


def sources():
    out = {}
    for base in (SRC_DIR, UNIT_DIR):
        for ext in ("*.cpp", "*.hpp", "*.h"):
            for p in base.rglob(ext):
                out[str(p.relative_to(ROOT))] = p.read_text(encoding="utf-8", errors="replace")
    return out


def includes(text):
    """(kind, target) of every live include directive: the directive must survive blanking (not a
    comment); the target is read from the raw text at the same offset (blank() empties quotes)."""
    b = blank(text)
    live = {m.start() for m in DIRECTIVE.finditer(b)}
    return [(m.group(1), m.group(2).strip()) for m in INCLUDE.finditer(text) if m.start() in live]


def resolve(srcs, from_name, target):
    """The tree path a quoted include names, when it is a file we hold."""
    base = pathlib.PurePosixPath(from_name).parent
    cand = str((base / target).as_posix())
    parts = []
    for p in cand.split("/"):
        if p == "..":
            if parts:
                parts.pop()
        elif p not in (".", ""):
            parts.append(p)
    cand = "/".join(parts)
    if cand in srcs:
        return cand
    if (SRC + target) in srcs:
        return SRC + target
    return None


def closure(srcs, start):
    """Every include target reachable from `start` through quoted includes of files we hold:
    returns (set of (file, target) edges, set of files visited)."""
    edges, seen, todo = set(), {start}, [start]
    while todo:
        name = todo.pop()
        for kind, target in includes(srcs[name]):
            edges.add((name, target))
            if kind != '"':
                continue
            nxt = resolve(srcs, name, target)
            if nxt and nxt not in seen:
                seen.add(nxt)
                todo.append(nxt)
    return edges, seen


def basename(target):
    return target.rsplit("/", 1)[-1]


def problems(srcs):
    found = []
    if HPP not in srcs:
        return [f"{HPP}: missing"]
    # 1. no httplib, no classify header behind the interface header
    edges, _ = closure(srcs, HPP)
    for name, target in sorted(edges):
        if basename(target) == "httplib.h":
            found.append(f"{HPP}: reaches httplib.h through {name}")
        if basename(target) == CLASSIFY:
            found.append(f"{HPP}: reaches {CLASSIFY} through {name}")
    # 18. the interface names no library type
    found.extend(identity_header_problems(srcs))
    # 2. classify header users
    for name, text in sorted(srcs.items()):
        if CLASSIFY not in text:  # raw prefilter: a file that never names it cannot include it
            continue
        for _, target in includes(text):
            if basename(target) == CLASSIFY and name not in CLASSIFY_ALLOWED:
                found.append(f"{name}: includes {CLASSIFY} (only {CPP} and its unit test may)")
    # 3. no pack / vendor / store header behind the transport
    for start in (HPP, CPP):
        if start not in srcs:
            continue
        edges, _ = closure(srcs, start)
        for name, target in sorted(edges):
            if FORBIDDEN_DEP.search(target):
                found.append(f"{start}: reaches pack/vendor/store header {target} through {name}")
    # 4. no includer in server/core/src beyond outbound_transport.cpp and the engine files
    for name, text in sorted(srcs.items()):
        if (not name.startswith(SRC) or name in (HPP, CPP) or name in ENGINE_INCLUDERS
                or "outbound_transport.hpp" not in text):
            continue
        for _, target in includes(text):
            if basename(target) == "outbound_transport.hpp":
                tag = " (a named delivery caller)" if name in NAMED_CALLERS else ""
                found.append(f"{name}: includes outbound_transport.hpp{tag}; only "
                             "outbound_prepare.hpp, outbound_credential_injection.hpp, "
                             "outbound_sender.{hpp,cpp} and outbound_token.hpp may (EC5)")
    if CPP not in srcs:
        found.append(f"{CPP}: missing (the transport is not implemented yet)")
    else:
        # 5. the cap tie
        b = blank(srcs[CPP])
        calls = HARDEN.findall(b)
        any_calls = HARDEN_ANY.findall(b)
        inits = CAP_INIT.findall(b)
        any_inits = CAP_INIT_ANY.findall(b)
        if len(any_calls) != 1 or len(calls) != 1:
            found.append(f"{CPP}: expected exactly one harden_outbound_client(<var>, OutboundBodyCap::<Name>) "
                         f"call, found {len(any_calls)} call(s), {len(calls)} in that form")
        if len(any_inits) != 1 or len(inits) != 1:
            found.append(f"{CPP}: expected exactly one kTransportBodyCap = OutboundBodyCap::<Name> "
                         f"initialiser, found {len(any_inits)}")
        if len(calls) == 1 and len(inits) == 1:
            if calls[0] != inits[0]:
                found.append(f"{CPP}: harden_outbound_client uses OutboundBodyCap::{calls[0]} but "
                             f"kTransportBodyCap is OutboundBodyCap::{inits[0]}")
            members = cap_members(srcs)
            if calls[0] not in members:
                found.append(f"{CPP}: OutboundBodyCap::{calls[0]} is not a member of the closed set {sorted(members)}")
        # 7. the target is sent as given
        found.extend(path_encode_problems(b))
        # 8-13. the 0.2a interface
        found.extend(interface_problems(b))
        # 14-17. the TLS trust settings of a request
        found.extend(tls_problems(b))
        # 19. our certificate and key
        found.extend(identity_problems(b))
    # 6. the helper installs no logger
    if HELPER not in srcs:
        found.append(f"{HELPER}: missing")
    elif re.search(r"\bset_logger\s*\(", blank(srcs[HELPER])):
        found.append(f"{HELPER}: contains set_logger( (the transport must be the only logger installer)")
    return found


def cap_members(srcs):
    m = ENUM_BODY.search(blank(srcs.get(HELPER, "")))
    if not m:
        return set()
    return set(re.findall(r"^\s*(\w+)\s*=", m.group(1), re.M))


# A minimal transport .cpp that satisfies every rule, for the self-test while the real one is absent.
GOOD_CPP = """#include "outbound_transport.hpp"
#include "outbound_send_classify.hpp"
#include "outbound_http_client.hpp"
#include <httplib.h>
namespace yuzu::server::outbound {
inline constexpr OutboundBodyCap kTransportBodyCap = OutboundBodyCap::StatusOnly;
class Watchdog {
public:
    explicit Watchdog(CloseGuard& g) : guard_(g) {}
    void run() { if (guard_.cut()) cut_ = true; }
private:
    CloseGuard& guard_;
    bool cut_ = false;
};
constexpr int status_fact(int s) noexcept { return s < 100 ? 0 : s; }
bool apply_tls(httplib::Client& cli, const Call& call) {
    const TlsSettings& tls = *call.request.tls;
    if (!tls.ca_pem.empty()) {
        cli.enable_system_ca(false);
        cli.load_ca_cert_store(tls.ca_pem.data(), tls.ca_pem.size());
        if (!store_holds_exactly(ctx, tls.ca_pem))
            return false;
    }
    if (!version || !httplib::tls::set_min_version(ctx, *version))
        return false;
    if (call.request.client_identity &&
        !apply_client_identity(static_cast<ssl_ctx_st*>(ctx), *call.request.client_identity))
        return false;
    if (!tls.spki_pins.empty()) {
        cli.set_session_verifier([&pins = tls.spki_pins](httplib::tls::session_t session) {
            if (peer_key_is_pinned(static_cast<const ssl_st*>(session), pins))
                return httplib::SSLVerifierResponse::NoDecisionMade;
            return httplib::SSLVerifierResponse::CertificateRejected;
        });
    }
    return true;
}
void send_call(const PreparedRequest& request) {
    if (!target || !allowed_method(request.method) ||
        (target->scheme == "https" && !client_identity_present(request.tls, request.client_identity))) {
        out.core = core_of(OutcomeReason::InvalidRequest);
        return;
    }
    const auto vetted = vet_delivery_destination(request.url, request.policy);
}
bool configure(httplib::Client& cli, const Call& call) {
    const bool own_ca = tls_applies && !call.request.tls->ca_pem.empty();
    if (!own_ca && !cfg.ca_cert_path.empty())
        cli.set_ca_cert_path(cfg.ca_cert_path);
    return apply_tls(cli, call);
}
void exchange(CloseGuard& guard, Watchdog& wd, const std::string& base) {
    httplib::Client cli(base);
    harden_outbound_client(cli, OutboundBodyCap::StatusOnly);
    cli.set_path_encode(false);
    cli.set_follow_location(false);
    if (!configure(cli, call)) {
        out.core = core_of(OutcomeReason::LocalResourceUnavailable);
        return;
    }
    cli.set_header_writer([&guard, deadline](httplib::Stream& s, httplib::Headers& h) -> ssize_t {
        if (Clock::now() >= deadline) {
            st.header_refused_at_deadline = true;
            return -1;
        }
        guard.mark_request_written();
        st.header_writer_fired = true;
        return s.write("x", 1);
    });
    httplib::Response res;
    const int status = status_fact(res.status);
    wd.stop();
    if (ok) {
        (void)guard.mark_clean(DrainParams{.response_complete = response_complete(f)});
    }
}
void attempt(CloseGuard& guard, Watchdog& wd, const std::string& base) {
    if (guard.reserved()) {
        exchange(guard, wd, base);
    }
}
}
"""


class OutboundTransportLexical(unittest.TestCase):
    def setUp(self):
        self.srcs = sources()

    def test_tree_has_no_problems(self):
        self.assertEqual(problems(self.srcs), [])

    def test_transport_header_exists(self):
        self.assertIn(HPP, self.srcs)


class SelfTest(unittest.TestCase):
    def setUp(self):
        self.srcs = dict(sources())
        if CPP not in self.srcs:
            self.srcs[CPP] = GOOD_CPP
        self.base = problems(self.srcs)

    def mutated(self, name, text):
        m = dict(self.srcs)
        m[name] = text
        return problems(m)

    def assertNew(self, found):
        self.assertTrue([p for p in found if p not in self.base], found)

    def test_baseline_with_a_good_cpp_is_clean_for_the_rules_it_covers(self):
        m = dict(self.srcs)
        m[CPP] = GOOD_CPP
        self.assertEqual([p for p in problems(m) if CPP in p and "missing" not in p and HPP not in p], [])

    def test_httplib_in_the_header_is_caught_direct_and_transitive(self):
        hpp = self.srcs[HPP]
        self.assertNew(self.mutated(HPP, "#include <httplib.h>\n" + hpp))
        self.assertNew(self.mutated(HPP, '#include "outbound_http_client.hpp"\n' + hpp))
        self.assertNew(self.mutated(HPP, '#include "outbound_send_classify.hpp"\n' + hpp))

    def test_a_commented_include_satisfies_and_trips_nothing(self):
        hpp = self.srcs[HPP]
        self.assertEqual(self.mutated(HPP, "// #include <httplib.h>\n/* #include \"webhook_store.hpp\" */\n" + hpp),
                         self.base)

    def test_classify_header_elsewhere_is_caught(self):
        name = SRC + "webhook_store.cpp"
        self.assertNew(self.mutated(name, '#include "outbound_send_classify.hpp"\n' + self.srcs[name]))
        self.assertNew(self.mutated("tests/unit/server/test_other.cpp", '#include "../../../server/core/src/outbound_send_classify.hpp"\n'))
        # a classify test file of its own is not on the allow-list
        self.assertNew(self.mutated("tests/unit/server/test_outbound_send_classify.cpp",
                                    '#include "../../../server/core/src/outbound_send_classify.hpp"\n'))
        # the one allowed unit test stays quiet
        self.assertEqual(self.mutated("tests/unit/server/test_outbound_send_outcome.cpp",
                                      '#include "../../../server/core/src/outbound_send_classify.hpp"\n'), self.base)

    def test_store_pack_vendor_headers_are_caught(self):
        for inc in ('"webhook_store.hpp"', '"pack_registry.hpp"', '"vendor_catalog.hpp"', '"packs/servicenow.hpp"'):
            self.assertNew(self.mutated(CPP, f"#include {inc}\n" + self.srcs[CPP]))
            self.assertNew(self.mutated(HPP, f"#include {inc}\n" + self.srcs[HPP]))

    def test_a_transitive_store_header_is_caught(self):
        m = dict(self.srcs)
        m[SRC + "yuzu_test_middle.hpp"] = '#include "offload_target_store.hpp"\n'
        m[HPP] = '#include "yuzu_test_middle.hpp"\n' + self.srcs[HPP]
        self.assertTrue([p for p in problems(m) if p not in self.base])

    def test_a_call_site_is_caught(self):
        for name in NAMED_CALLERS + (SRC + "server.cpp",):
            if name not in self.srcs:
                continue
            found = self.mutated(name, '#include "outbound_transport.hpp"\n' + self.srcs[name])
            self.assertNew(found)

    def test_only_the_two_engine_headers_may_include_the_transport(self):
        inc = '#include "outbound_transport.hpp"\n'
        # each of the two allowed files alone is no finding (whether or not it exists yet)
        for name in ENGINE_INCLUDERS:
            m = dict(self.srcs)
            m[name] = inc + m.get(name, "")
            self.assertEqual([p for p in problems(m) if name in p], [], name)
        # a third file under server/core/src that includes it is a finding, whatever its name
        for name in (SRC + "outbound_render.hpp", SRC + "outbound_outcome_rules.cpp",
                     SRC + "outbound_prepare.cpp", SRC + "outbound_credential_injection.cpp",
                     SRC + "webhook_store.cpp"):
            found = self.mutated(name, inc + self.srcs.get(name, ""))
            self.assertTrue([p for p in found if name in p and p not in self.base], name)
        # the sender's two files are allowed too (PR 1.6) and the finding says what is allowed (and no longer says there is no call site)
        found = self.mutated(SRC + "outbound_render.hpp", inc)
        msg = [p for p in found if SRC + "outbound_render.hpp" in p][0]
        self.assertIn("outbound_prepare.hpp", msg)
        self.assertIn("outbound_credential_injection.hpp", msg)
        self.assertIn("outbound_sender.{hpp,cpp}", msg)
        self.assertNotIn("no call site", msg)
        # a comment is not an include
        self.assertEqual(
            self.mutated(SRC + "outbound_render.hpp", '// #include "outbound_transport.hpp"\n'),
            self.base)

    def test_cap_tie(self):
        good = GOOD_CPP
        self.assertEqual([p for p in self.mutated(CPP, good) if p.startswith(CPP)], [])
        # mismatched names
        self.assertNew(self.mutated(CPP, good.replace("kTransportBodyCap = OutboundBodyCap::StatusOnly",
                                                      "kTransportBodyCap = OutboundBodyCap::Token")))
        # a second harden call
        self.assertNew(self.mutated(CPP, good.replace("}\n}\n", "    harden_outbound_client(cli, OutboundBodyCap::StatusOnly);\n}\n}\n")))
        # a second initialiser
        self.assertNew(self.mutated(CPP, good + "constexpr OutboundBodyCap kTransportBodyCap = OutboundBodyCap::StatusOnly;\n"))
        # no initialiser / no call
        self.assertNew(self.mutated(CPP, good.replace("kTransportBodyCap = OutboundBodyCap::StatusOnly", "kOther = OutboundBodyCap::StatusOnly")))
        self.assertNew(self.mutated(CPP, good.replace("harden_outbound_client(cli, OutboundBodyCap::StatusOnly);", "")))
        # a name outside the closed set
        self.assertNew(self.mutated(CPP, good.replace("OutboundBodyCap::StatusOnly", "OutboundBodyCap::Huge")))
        # a call in a comment does not count
        self.assertNew(self.mutated(CPP, good.replace("    harden_outbound_client(cli, OutboundBodyCap::StatusOnly);",
                                                      "    // harden_outbound_client(cli, OutboundBodyCap::StatusOnly);")))

    def test_set_logger_in_the_helper_is_caught_but_not_in_a_comment(self):
        h = self.srcs[HELPER]
        self.assertNew(self.mutated(HELPER, h.replace("client.set_decompress(false);",
                                                      "client.set_decompress(false);\n    client.set_logger(nullptr);")))
        self.assertEqual(self.mutated(HELPER, "// client.set_logger(x);\n" + h), self.base)

    def test_path_encode_off_at_the_construction_site(self):
        good = GOOD_CPP
        self.assertEqual([p for p in self.mutated(CPP, good) if p.startswith(CPP)], [])
        line = "    cli.set_path_encode(false);\n"
        # removed
        self.assertNew(self.mutated(CPP, good.replace(line, "")))
        # left on
        self.assertNew(self.mutated(CPP, good.replace(line, "    cli.set_path_encode(true);\n")))
        # in a comment
        self.assertNew(self.mutated(CPP, good.replace(line, "    // cli.set_path_encode(false);\n")))
        # on another variable
        self.assertNew(self.mutated(CPP, good.replace(line, "    other.set_path_encode(false);\n")))
        # moved out of the construction scope into another function
        moved = good.replace(line, "") + "void configure(httplib::Client& cli) { cli.set_path_encode(false); }\n"
        self.assertNew(self.mutated(CPP, moved))
        # a second call that switches it back on
        self.assertNew(self.mutated(CPP, good.replace(line, line + "    cli.set_path_encode(true);\n")))
        # a second construction site
        self.assertNew(self.mutated(CPP, good + "void g() { httplib::Client c2(\"x\"); c2.set_path_encode(false); }\n"))

    def test_interface_rules_8_to_13_each_fire(self):
        # Mutations of the transport (the real one, or GOOD_CPP while it is absent).
        src = self.srcs[CPP]
        def probs(text):
            return [p for p in self.mutated(CPP, text) if p.startswith(CPP) and p not in self.base]
        def sub(old, new, count=1):
            self.assertIn(old, src)
            return src.replace(old, new, count)
        # 8. a raw shutdown, or the descriptor number, in the watchdog
        self.assertTrue(probs(src + "\nvoid f(int fd) { ::shutdown(fd, 2); }\n"))
        self.assertTrue(probs(sub("guard_.cut()", "guard_.fd()")))
        # 9. an own refusal path; mark_request_written missing or late (in the header writer, the
        # last of the transport's calls; the first is the test seam's refusal)
        self.assertTrue(probs(src + "\nvoid g(int a, int b) { dup3(a, b, 0); }\n"))
        call = "guard.mark_request_written();"
        i = src.rindex(call)
        self.assertTrue(probs(src[:i] + src[i + len(call):]))
        self.assertTrue(probs(src[:i] + "// " + call + src[i + len(call):]))
        flag = "st.header_writer_fired = true;"
        j = src.index(flag, i)
        self.assertTrue(probs(src[:i] + src[i + len(call):j + len(flag)] + "\n" + call + src[j + len(flag):]))
        # M2: the deadline check removed, writing, marking or not returning, or placed after the call
        chk = re.search(r"if \(Clock::now\(\) >= deadline\) \{[^{}]*\}", src[:i])
        self.assertTrue(chk)
        self.assertTrue(probs(src[:chk.start()] + src[chk.end():]))
        self.assertTrue(probs(src[:chk.start()] + "if (Clock::now() >= deadline) { st.x = true; }"
                              + src[chk.end():]))
        self.assertTrue(probs(src[:chk.start()] + "if (Clock::now() >= deadline) { guard.mark_request_written(); return -1; }"
                              + src[chk.end():]))
        self.assertTrue(probs(src[:chk.start()] + src[chk.end():i] + call + chk.group() + src[i + len(call):]))
        # 10. a constant instead of the real value, a second call, a late stop
        self.assertTrue(probs(src.replace("response_complete(f)", "true", 1)
                              if "response_complete(f)" in src else src))
        self.assertTrue(probs(src + "\nvoid h(CloseGuard& g) { g.mark_clean({}); }\n"))
        self.assertTrue(probs(sub("wd.stop();", "")) )
        # 11. exchange called outside the reserved() block
        self.assertTrue(probs(src + "\nvoid k(CloseGuard& g, Watchdog& w) { exchange(g, w, \"x\"); }\n"))
        self.assertTrue(probs(sub("guard.reserved()", "true")))
        # 12. a second place reading httplib's status; the single place removed
        self.assertTrue(probs(src + "\nint z(const httplib::Response& res) { return std::max(res.status, 0); }\n"))
        self.assertTrue(probs(sub("status_fact(", "status_fac2(", 1)))
        # 13. redirects
        self.assertTrue(probs(sub("set_follow_location(false)", "set_follow_location(true)")))
        self.assertTrue(probs(sub("set_follow_location(false);", "")))
        # a comment satisfies nothing
        self.assertTrue(probs(sub("cli.set_follow_location(false);", "// cli.set_follow_location(false);")))

    def test_tls_rules_14_to_17_each_fire(self):
        src = self.srcs[CPP]
        def probs(text):
            return [p for p in self.mutated(CPP, text) if p.startswith(CPP) and p not in self.base]
        def sub(old, new, count=1):
            self.assertIn(old, src)
            return src.replace(old, new, count)
        yes = "httplib::SSLVerifierResponse::NoDecisionMade"
        no = "httplib::SSLVerifierResponse::CertificateRejected"
        # 14. a pin match accepts, the two answers swap, a mismatch makes no decision, a second
        # verifier, the pin guard dropped, the match test dropped, a third return
        self.assertTrue(probs(sub(yes, "httplib::SSLVerifierResponse::CertificateAccepted")))
        self.assertTrue(probs(sub(yes, "@@").replace(no, yes).replace("@@", no)))
        self.assertTrue(probs(sub(no, yes)))
        self.assertTrue(probs(src + "\nvoid z(httplib::Client& c) { c.set_session_verifier(nullptr); }\n"))
        self.assertTrue(probs(sub("if (!tls.spki_pins.empty()) {", "if (true) {")))
        self.assertTrue(probs(sub("if (peer_key_is_pinned(", "if (!peer_key_is_pinned(")))
        self.assertTrue(probs(sub("return " + no + ";", "return " + no + ";\n                return " + no + ";")))
        # a comment satisfies nothing, and a comment names nothing
        self.assertTrue(probs(sub("cli.set_session_verifier(", "// cli.set_session_verifier(")))
        self.assertEqual(self.mutated(CPP, src + "\n// CertificateAccepted is never returned\n"), self.base)
        # 15. the process-wide file kept beside the bundle, the system store left on, the load
        # unchecked, a second load
        self.assertTrue(probs(sub("if (!own_ca && !cfg.ca_cert_path.empty())", "if (!cfg.ca_cert_path.empty())")))
        self.assertTrue(probs(sub("cli.enable_system_ca(false);", "")))
        self.assertTrue(probs(sub("if (!store_holds_exactly(ctx, tls.ca_pem))", "if (false)")))
        self.assertTrue(probs(src + "\nvoid y(httplib::Client& c) { c.load_ca_cert_store(\"\", 0); }\n"))
        self.assertTrue(probs(src + "\nvoid x(httplib::Client& c) { c.set_ca_cert_path(\"p\"); }\n"))
        # 16. the floor not applied, or applied and not checked
        self.assertTrue(probs(sub("if (!version || !httplib::tls::set_min_version(ctx, *version))", "if (!version)")))
        self.assertTrue(probs(sub("!httplib::tls::set_min_version(", "httplib::tls::set_min_version(")))
        # 17. a failure to apply ignored, or reported as another reason
        self.assertTrue(probs(sub("if (!configure(cli, call, ip, st, guard)) {",
                                  "if (configure(cli, call, ip, st, guard), false) {")))
        self.assertTrue(probs(sub("OutcomeReason::LocalResourceUnavailable);\n        return;",
                                  "OutcomeReason::PreWriteError);\n        return;")))

    def test_identity_rules_18_and_19_each_fire(self):
        src = self.srcs[CPP]
        hpp = self.srcs[HPP]
        def probs(text):
            return [p for p in self.mutated(CPP, text) if p.startswith(CPP) and p not in self.base]
        def sub(old, new, count=1):
            self.assertIn(old, src)
            return src.replace(old, new, count)
        # 18. a library type named in the interface, or an OpenSSL header behind the TLS headers
        self.assertNew(self.mutated(HPP, hpp + "\nstruct ssl_ctx_st;\n"))
        self.assertNew(self.mutated(HPP, hpp + "\nusing K = httplib::Headers;\n"))
        self.assertNew(self.mutated(HPP, hpp + "\nusing K = X509*;\n"))
        self.assertEqual(self.mutated(HPP, hpp + "\n// struct ssl_ctx_st; X509 httplib\n"), self.base)
        tls_hpp = SRC + "outbound_tls.hpp"
        self.assertNew(self.mutated(tls_hpp, "#include <openssl/evp.h>\n" + self.srcs[tls_hpp]))
        ident = SRC + "outbound_client_identity.hpp"
        if ident in self.srcs:
            self.assertNew(self.mutated(ident, "#include <openssl/ssl.h>\n" + self.srcs[ident]))
        # 19. the apply call removed, unchecked, a second one, outside apply_tls, or its failure
        # not ending the attempt
        m = re.search(r"if \(call\.request\.client_identity &&\s*!apply_client_identity\([^;]*\)\)\s*return false;", src)
        self.assertTrue(m)
        self.assertTrue(probs(src[:m.start()] + src[m.end():]))
        self.assertTrue(probs(src[:m.start()] + m.group().replace("!apply_client_identity", "apply_client_identity")
                              + src[m.end():]))
        self.assertTrue(probs(src[:m.start()] + m.group().replace("return false;", "return true;")
                              + src[m.end():]))
        self.assertTrue(probs(src + "\nvoid w(ssl_ctx_st* c, const ClientIdentity& i) { (void)apply_client_identity(c, i); }\n"))
        self.assertTrue(probs(src[:m.start()] + src[m.end():] +
                              "\nbool w(ssl_ctx_st* c, const ClientIdentity& i) { if (!apply_client_identity(c, i)) return false; return true; }\n"))
        self.assertTrue(probs(src[:m.start()] + "// " + m.group().replace("\n", "\n// ") + src[m.end():]))
        # the presence check removed, not negated, after the lookup, or ending the call as another reason
        p = re.search(r"\(target->scheme == \"https\" &&\s*!client_identity_present\([^;]*?\)\)\)", src)
        self.assertTrue(p)
        self.assertTrue(probs(src[:p.start()] + "(false))" + src[p.end():]))
        self.assertTrue(probs(src.replace("!client_identity_present(", "client_identity_present(", 1)))
        self.assertTrue(probs(src.replace("client_identity_present(", "client_identity_presnt(", 1)))
        after = src.replace("OutcomeReason::InvalidRequest);\n        return;\n    }\n\n    // Step 2",
                            "OutcomeReason::LocalResourceUnavailable);\n        return;\n    }\n\n    // Step 2", 1)
        self.assertNotEqual(after, src)
        self.assertTrue(probs(after))
        # a certificate put on a context by the transport itself
        self.assertTrue(probs(src + "\nvoid q(ssl_ctx_st* c, X509* x) { SSL_CTX_use_certificate(c, x); }\n"))
        self.assertEqual(self.mutated(CPP, src + "\n// SSL_CTX_use_certificate is not called here\n"), self.base)

    def test_missing_cpp_is_reported(self):
        m = dict(self.srcs)
        m.pop(CPP, None)
        self.assertIn(f"{CPP}: missing (the transport is not implemented yet)", problems(m))


if __name__ == "__main__":
    unittest.main()
