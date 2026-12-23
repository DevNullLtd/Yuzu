#!/usr/bin/env python3
"""BEST-EFFORT lexical tripwire (#8307 part A): the login client key has ONE resolver and ONE
limiter-key function, and neither the PBKDF2 budget nor a rate-limit bucket is keyed on the raw TCP
peer.

  1. `AuthRoutes::acquire_pbkdf2` (auth_routes.cpp) resolves the key through
     `resolve_login_client_key(req, client_key_cfg_)` and passes `client.key` -- not
     `req.remote_addr` -- to `try_acquire`; it is the only `try_acquire` call in the file. EVERY
     call of `acquire_pbkdf2(` passes `req` (the login, MFA-recovery and step-up families; a
     rewrite of verify_password_with_lockout must not drop the request the key is resolved from).
  2. The pre-routing limiter (server.cpp) takes its key from `limiter_key_for(req, is_login,
     client_key_cfg_)`, keys the limiter on that result's `.key`, and counts its `.note`.
  3. `limiter_key_for` (client_key_http.hpp) guards the trust-resolved key with `is_login` and
     otherwise uses `canonical_peer_key(req.remote_addr)`; the probe bucket (health_routes.hpp)
     uses the same canonicaliser. Neither bucket ever reads the header.
  4. `resolve_login_client_key(` is called from exactly auth_routes.cpp and client_key_http.hpp.
  5. server.cpp logs the boot posture of the configuration it installs, and that helper
     warns once per `wide_ranges()` entry.
A SELFTEST applies each mutation (delete the assignment, drop the is_login guard, revert the API
bucket to the raw peer, drop `req` from an acquire call, ...) to an in-memory copy and requires the
check to fail. Not proof: the unit tests drive the behaviour.
"""
import pathlib
import re
import sys

SRC = pathlib.Path(__file__).resolve().parent.parent / "server" / "core" / "src"


def read(name):
    return (SRC / name).read_text(encoding="utf-8", errors="replace")


def strip_comments(t):
    t = re.sub(r"/\*.*?\*/", "", t, flags=re.S)
    return re.sub(r"//[^\n]*", "", t)


def check(files):
    errs = []
    a = strip_comments(files["auth_routes.cpp"])
    s = strip_comments(files["server.cpp"])
    h = strip_comments(files["client_key_http.hpp"])
    hr = strip_comments(files["health_routes.hpp"])

    if len(re.findall(r"\.try_acquire\(", a)) != 1:
        errs.append("auth_routes.cpp must have exactly one try_acquire call (acquire_pbkdf2)")
    if not re.search(r"resolve_login_client_key\(\s*req\s*,\s*client_key_cfg_\s*\)", a):
        errs.append("acquire_pbkdf2 must resolve through resolve_login_client_key(req, client_key_cfg_)")
    if not re.search(r"try_acquire\(\s*cls\s*,\s*client\.key\s*,", a):
        errs.append("acquire_pbkdf2 must key the budget on client.key")
    if re.search(r"try_acquire\([^;]*remote_addr", a):
        errs.append("the PBKDF2 budget must never be keyed on req.remote_addr")
    # the definition is `Pbkdf2Budget::Slot AuthRoutes::acquire_pbkdf2(Pbkdf2Class cls, const httplib::Request& req, ...`
    uses = [m for m in re.finditer(r"acquire_pbkdf2\(\s*([^;{]*)", a)
            if "const httplib::Request&" not in m.group(1)]
    if len(uses) < 4:
        errs.append(f"expected at least four acquire_pbkdf2 call sites, found {len(uses)}")
    for m in uses:
        if not re.search(r"\breq\b", m.group(1)):
            errs.append("an acquire_pbkdf2 call does not pass `req`: " + m.group(1)[:60].strip())

    if not re.search(r"limiter_key_for\(\s*req\s*,\s*is_login\s*,\s*client_key_cfg_\s*\)", s):
        errs.append("server.cpp's limiter must take its key from limiter_key_for(req, is_login, client_key_cfg_)")
    m = re.search(r"(?:const\s+)?auto\s+(\w+)\s*=\s*client_key::limiter_key_for\(", s)
    name = m.group(1) if m else None
    if not name:
        errs.append("server.cpp must bind the limiter_key_for result to a variable")
    else:
        if not re.search(r"limiter\.allow\(\s*" + name + r"\.key\s*\)", s):
            errs.append("server.cpp must key the limiter on the limiter_key_for result's .key")
        if not re.search(r"count_degraded\(\s*metrics_\s*,\s*" + name + r"\.note\s*\)", s):
            errs.append("server.cpp must count the limiter_key_for result's .note")
    if not re.search(r"auto&\s+limiter\s*=\s*is_login\s*\?\s*login_rate_limiter_\s*:\s*api_rate_limiter_\s*;", s):
        errs.append("server.cpp must select the limiter as `is_login ? login_rate_limiter_ : api_rate_limiter_`")
    if not re.search(r"take_overflow_count\(\)", s) or not re.search(r"counter\(\s*\"yuzu_rate_limiter_overflow_total\"\s*,\s*\{\{\"limiter\",\s*name\}\}\s*\)\s*\.increment\(\s*static_cast<double>\(\s*over\s*\)\s*\)", s):
        errs.append("the 15 s sweep must call take_overflow_count() and publish yuzu_rate_limiter_overflow_total")
    if not re.search(r"lim->purge_stale\(\)", s):
        errs.append("the 15 s sweep must purge each limiter (lim->purge_stale()) in its own try")
    if re.search(r"limiter\.allow\(\s*req\.remote_addr", s):
        errs.append("server.cpp must never key the limiter on req.remote_addr directly")

    if not re.search(r"client_key::log_client_key_posture\(\s*client_key_cfg_\s*\)", s):
        errs.append("server.cpp must log the client-key posture for client_key_cfg_")

    if not re.search(r"log_client_key_posture\([^)]*\)\s*\{\s*for\s*\([^)]*cfg\.wide_ranges\(\)\)\s*spdlog::warn\(", h):
        errs.append("log_client_key_posture must spdlog::warn once per cfg.wide_ranges() entry")

    body = re.search(r"limiter_key_for\([^)]*\)\s*\{(.*?)\n\}", h, flags=re.S)
    b = body.group(1) if body else ""
    if not re.search(r"if\s*\(\s*is_login\s*\)\s*return\s+resolve_login_client_key\(\s*req\s*,\s*cfg\s*\)", re.sub(r"\s+", " ", b)):
        errs.append("limiter_key_for must guard the trust-resolved key with `if (is_login)`")
    if not re.search(r"canonical_peer_key\(\s*req\.remote_addr\s*\)", b):
        errs.append("limiter_key_for's non-login bucket must be canonical_peer_key(req.remote_addr)")
    if "joined_forwarded_for" in b or "X-Forwarded-For" in b:
        errs.append("limiter_key_for's non-login bucket must never read the header")
    if not re.search(r"allow\(\s*\"probe:\"\s*\+\s*client_key::canonical_peer_key\(\s*req\.remote_addr\s*\)\s*\)", hr):
        errs.append("the probe bucket must use client_key::canonical_peer_key(req.remote_addr)")
    return errs


def call_sites():
    out = []
    for p in sorted(SRC.glob("*.cpp")) + sorted(SRC.glob("*.hpp")):
        if re.search(r"\bresolve_login_client_key\(", strip_comments(p.read_text(encoding="utf-8", errors="replace"))):
            out.append(p.name)
    return out


def mutate(files, name, old, new):
    assert old in files[name], f"selftest anchor missing in {name}: {old[:50]}"
    f = dict(files)
    f[name] = files[name].replace(old, new, 1)
    return f


def main():
    files = {n: read(n) for n in ("auth_routes.cpp", "server.cpp", "client_key_http.hpp", "health_routes.hpp")}
    errs = check(files)
    sites = call_sites()
    if sites != ["auth_routes.cpp", "client_key_http.hpp"]:
        errs.append(f"resolve_login_client_key must be called from exactly auth_routes.cpp and client_key_http.hpp, got {sites}")
    mutants = {
        "acquire resolves the raw peer": ("auth_routes.cpp", "resolve_login_client_key(req, client_key_cfg_)", "req.remote_addr"),
        "budget keyed on the peer": ("auth_routes.cpp", "cls, client.key,", "cls, req.remote_addr,"),
        "limiter keyed on the peer": ("server.cpp", "limiter.allow(limiter_key.key)", "limiter.allow(req.remote_addr)"),
        "API limiter forced for the login bucket": ("server.cpp", "is_login ? login_rate_limiter_ : api_rate_limiter_", "api_rate_limiter_"),
        "overflow never drained": ("server.cpp", "lim->take_overflow_count()", "0"),
        "overflow counter dropped": ("server.cpp", ".increment(static_cast<double>(over))", ".increment(0.0)"),
        "sweep purge dropped": ("server.cpp", "lim->purge_stale();", ""),
        "assignment deleted": ("server.cpp", "const auto limiter_key = client_key::limiter_key_for(req, is_login, client_key_cfg_);", ""),
        "posture log dropped": ("server.cpp", "client_key::log_client_key_posture(client_key_cfg_);", ""),
        "wide-range warning emptied": ("client_key_http.hpp", "cfg.wide_ranges()", "std::vector<std::string>{}"),
        "note not counted": ("server.cpp", "client_key::count_degraded(metrics_, limiter_key.note);", ""),
        "is_login guard dropped": ("client_key_http.hpp", "if (is_login)\n        return resolve_login_client_key(req, cfg);", "return resolve_login_client_key(req, cfg);"),
        "API bucket on the raw peer": ("client_key_http.hpp", "{canonical_peer_key(req.remote_addr), Note::kOk}", "{req.remote_addr, Note::kOk}"),
        "probe bucket on the raw peer": ("health_routes.hpp", "client_key::canonical_peer_key(req.remote_addr)", "req.remote_addr"),
    }
    for label, (name, old, new) in mutants.items():
        if not check(mutate(files, name, old, new)):
            errs.append(f"selftest mutant not detected ({label}): the tripwire has stopped tripping")
    # an acquire_pbkdf2 call that drops `req`
    m = re.search(r"acquire_pbkdf2\((Pbkdf2Class::\w+),\s*req\b", files["auth_routes.cpp"])
    if not m:
        errs.append("selftest anchor missing: no `acquire_pbkdf2(Pbkdf2Class::X, req` call")
    else:
        mut = dict(files)
        mut["auth_routes.cpp"] = files["auth_routes.cpp"].replace(m.group(0), f"acquire_pbkdf2({m.group(1)}, other", 1)
        if not check(mut):
            errs.append("selftest mutant not detected (acquire_pbkdf2 without req)")
    if errs:
        print("\n".join("FAIL: " + e for e in errs))
        return 1
    print("client key wiring lexical gate: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
