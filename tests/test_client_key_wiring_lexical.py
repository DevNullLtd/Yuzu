#!/usr/bin/env python3
"""BEST-EFFORT lexical tripwire (#8307 part A): the login client key has ONE resolver and TWO call
sites, and the PBKDF2 budget is never keyed on the raw TCP peer.

  1. `AuthRoutes::acquire_pbkdf2` (auth_routes.cpp) resolves the key through
     `resolve_login_client_key(` and passes `client.key` -- not `req.remote_addr` -- to
     `try_acquire`. It is the only `try_acquire` call in auth_routes.cpp.
  2. The pre-routing login limiter (server.cpp) resolves through the same helper, keys the LOGIN
     bucket on it, and keeps the API bucket on `req.remote_addr`.
  3. `resolve_login_client_key(` is called from exactly those two files (a third site would let the
     limiter and the budget disagree about who a client is).
Not proof: the unit tests drive the behaviour. A SELFTEST removes each anchor from an in-memory copy
and requires the check to fail.
"""
import pathlib
import re
import sys

SRC = pathlib.Path(__file__).resolve().parent.parent / "server" / "core" / "src"


def strip_comments(t):
    t = re.sub(r"/\*.*?\*/", "", t, flags=re.S)
    return re.sub(r"//[^\n]*", "", t)


def check(auth_routes, server):
    errs = []
    a, s = strip_comments(auth_routes), strip_comments(server)
    if len(re.findall(r"\.try_acquire\(", a)) != 1:
        errs.append("auth_routes.cpp must have exactly one try_acquire call (acquire_pbkdf2)")
    if not re.search(r"resolve_login_client_key\(\s*req\s*,\s*client_key_cfg_\s*\)", a):
        errs.append("acquire_pbkdf2 must resolve through resolve_login_client_key(req, client_key_cfg_)")
    if not re.search(r"try_acquire\(\s*cls\s*,\s*client\.key\s*,", a):
        errs.append("acquire_pbkdf2 must key the budget on client.key")
    if re.search(r"try_acquire\([^;]*remote_addr", a):
        errs.append("the PBKDF2 budget must never be keyed on req.remote_addr")
    if not re.search(r"resolve_login_client_key\(\s*req\s*,\s*client_key_cfg_\s*\)", s):
        errs.append("server.cpp's login limiter must resolve through resolve_login_client_key")
    if not re.search(r"std::string\s+limiter_key\s*=\s*req\.remote_addr\s*;", s):
        errs.append("server.cpp's API bucket must default to the TCP peer (limiter_key = req.remote_addr)")
    if not re.search(r"limiter\.allow\(\s*limiter_key\s*\)", s):
        errs.append("server.cpp must key the limiter on limiter_key")
    return errs


def call_sites():
    out = []
    for p in sorted(SRC.glob("*.cpp")) + sorted(SRC.glob("*.hpp")):
        if p.name in ("client_key_http.hpp",):
            continue
        if re.search(r"\bresolve_login_client_key\(", strip_comments(p.read_text(errors="replace"))):
            out.append(p.name)
    return out


def main():
    ar = (SRC / "auth_routes.cpp").read_text()
    sv = (SRC / "server.cpp").read_text()
    errs = check(ar, sv)
    sites = call_sites()
    if sites != ["auth_routes.cpp", "server.cpp"]:
        errs.append(f"resolve_login_client_key must be called from exactly auth_routes.cpp and server.cpp, got {sites}")
    # SELFTEST: every anchor must matter.
    mutants = [
        (ar.replace("resolve_login_client_key(req, client_key_cfg_)", "req.remote_addr"), sv),
        (ar.replace("cls, client.key,", "cls, req.remote_addr,"), sv),
        (ar, sv.replace("limiter.allow(limiter_key)", "limiter.allow(req.remote_addr)")),
        (ar, sv.replace("std::string limiter_key = req.remote_addr;", "std::string limiter_key;")),
    ]
    for i, (a2, s2) in enumerate(mutants):
        if not check(a2, s2):
            errs.append(f"selftest mutant {i} was not detected: the tripwire has stopped tripping")
    if errs:
        print("\n".join("FAIL: " + e for e in errs))
        return 1
    print("client key wiring lexical gate: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
