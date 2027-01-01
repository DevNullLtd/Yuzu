#!/usr/bin/env python3
"""BEST-EFFORT lexical tripwire (#8307 part A): the login client key has ONE resolver and ONE
limiter-key function, and neither the PBKDF2 budget nor a rate-limit bucket is keyed on the raw TCP
peer.

  1. `AuthRoutes::acquire_pbkdf2` (auth_routes.cpp) resolves the key through
     `resolve_login_client_key(req, client_key_cfg_)` and passes `client.key` -- not
     `req.remote_addr` -- to `try_acquire`; it is the only `try_acquire` call in the file. EVERY
     call of `acquire_pbkdf2(` passes `req` (the login, MFA-recovery and step-up families; a
     rewrite of verify_password_with_lockout must not drop the request the key is resolved from).
     The ONE other `try_acquire` is the reserved lane (#10879), taken only when `client.reserved`
     and only for the login and MFA recovery-code routes, before the ordinary class. The
     known-device lane (#8307, `try_acquire_device`) is tried only after the ordinary class
     refused, keyed on the account id of a verified cookie.
  2. The pre-routing limiter (server.cpp) decides through `admit_rate_limit(rate_limiters, req,
     is_login, client_key_cfg_, device_key)` and counts its note; `device_key` comes only from
     `device_cookie_limiter_key(req)`; the set names the five limiters in order, the
     probe branch picks by `is_reserved_peer`, the reserved instances are capped, and every one is
     purged by the sweep. The reserved-source list is installed on the config before either
     consumer copies it, and the flag is bound to the field server.cpp reads.
  3. `limiter_key_for` (client_key_http.hpp) guards the trust-resolved key with `is_login` and
     otherwise uses `canonical_peer_key(req.remote_addr)`; the probe bucket (health_routes.hpp)
     uses the same canonicaliser. Neither bucket ever reads the header, for the key or for
     whether the source is reserved.
  4. `resolve_login_client_key(` is called from exactly auth_routes.cpp and client_key_http.hpp.
  5. server.cpp logs the boot posture of the configuration it installs, and that helper
     warns once per `wide_ranges()` entry.
  6. server.cpp calls `auth_routes_->load_device_cookie_key()` exactly once, before the web
     listener thread is started (#8307: the key never changes under a request).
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
    # Literals are matched too and kept: a "/static/*" string must not open a block comment.
    pat = r"""(?<=[0-9A-Fa-f])'(?=[0-9A-Fa-f])|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'"""
    return re.sub(pat, lambda m: "" if m.group(0).startswith("/") else m.group(0), t, flags=re.S)


def check(files):
    errs = []
    a = strip_comments(files["auth_routes.cpp"])
    s = strip_comments(files["server.cpp"])
    h = strip_comments(files["client_key_http.hpp"])
    hr = strip_comments(files["health_routes.hpp"])

    flat_a = re.sub(r"\s+", " ", a)
    if len(re.findall(r"\.try_acquire\(", a)) != 2:
        errs.append("auth_routes.cpp must have exactly two try_acquire calls (reserved lane, then the class)")
    if not re.search(r'if \(client\.reserved && \(route == "login" \|\| \(route == "mfa_recovery" && '
                     r"cls == Pbkdf2Class::kUnauthenticated\)\)\) \{ "
                     r"if \(auto extra = pbkdf2_budget_\.try_acquire\(Pbkdf2Class::kReserved\); "
                     r"extra\.ok\(\)\) return extra; \} auto slot = pbkdf2_budget_\.try_acquire\(cls,", flat_a):
        errs.append("acquire_pbkdf2 must try the reserved lane for a reserved login / recovery hash, "
                    "then fall back to the class")
    ordinary = flat_a.find("auto slot = pbkdf2_budget_.try_acquire(cls,")
    device = flat_a.find("try_device_lane(req, *device_username)")
    if not (0 <= ordinary < device) or "pbkdf2_budget_.try_acquire_device(device_cookie::account_key(*claim))" not in flat_a:
        errs.append("the known-device lane must be tried after the ordinary class, on the cookie's account")
    # #8307: a request only the cookie's bucket admitted is judged on its account by both routes.
    for judged in ("if (take_device_only_admission() && refuse_device_only(req, res, username))",
                   "if (refuse_device_only(req, res, pending_user))"):
        if judged not in flat_a:
            errs.append("a device-only admission must be judged by the route: " + judged)
    if not re.search(r"const auto client = client_key::resolve_login_client_key\(\s*req\s*,\s*client_key_cfg_\s*\);", a):
        errs.append("acquire_pbkdf2 must resolve through resolve_login_client_key(req, client_key_cfg_)")
    # #10879: the password lockout's source (reserve / refund, and the recognised-address mark).
    if len(re.findall(r"source = client_key::resolve_login_client_key\(req, client_key_cfg_\)\.key;", a)) != 2:
        errs.append("the lockout source must be the resolved login client key at both sites")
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

    fs = re.sub(r"\s+", " ", s)
    m = re.search(r"(?:const )?auto (\w+) = client_key::admit_rate_limit\( ?rate_limiters, req, "
                  r"is_login, client_key_cfg_, device_key\);", fs)
    name = m.group(1) if m else None
    if not name:
        errs.append("server.cpp must decide through admit_rate_limit(rate_limiters, req, is_login, client_key_cfg_, device_key)")
    else:
        if f"if (!{name}.admitted) {{ write_rate_limited_response(res);" not in fs:
            errs.append("server.cpp must refuse when the admission is not admitted")
        if f"client_key::count_degraded(metrics_, {name}.key.note);" not in fs:
            errs.append("server.cpp must count the admission's key note")
        if f"AuthRoutes::note_device_only_admission({name}.device_only);" not in fs:
            errs.append("server.cpp must hand the admission's device_only to the route")
    if ("const client_key::LimiterSet rate_limiters{ login_rate_limiter_, api_rate_limiter_, "
            "reserved_login_rate_limiter_, reserved_api_rate_limiter_, "
            "device_login_rate_limiter_};") not in fs:
        errs.append("server.cpp must build the LimiterSet as login, api, reserved login, reserved api, device")
    if "const auto device_key = auth_routes_ ? auth_routes_->device_cookie_limiter_key(req) : std::string{};" not in fs:
        errs.append("server.cpp must take the device key only from device_cookie_limiter_key(req)")
    if ("client_key::limiter_for( rate_limiters, false, "
            "client_key::is_reserved_peer(req.remote_addr, client_key_cfg_))") not in fs:
        errs.append("the probe branch must pick its limiter by is_reserved_peer")
    if ("reserved_api_rate_limiter_(cfg_.rate_limit, client_key::kReservedMaxBuckets), "
            "reserved_login_rate_limiter_(cfg_.login_rate_limit, client_key::kReservedMaxBuckets)") not in fs:
        errs.append("the reserved limiters must take the ordinary rates and the reserved key ceiling")
    for lim in ("reserved_login_rate_limiter_", "reserved_api_rate_limiter_", "device_login_rate_limiter_"):
        if not re.search(r"RateLimiter\*>\{ ?\"\w+\", ?&" + lim + r"\}", fs):
            errs.append(f"the 15 s sweep must include {lim}")
    set_at = fs.find("tp->set_reserved_sources(std::move(*reserved));")
    copy_at = fs.find("client_key_cfg_ = *tp;")
    hand_at = fs.find("auth_routes_->set_client_key_config(*tp);")
    if not (0 <= set_at < copy_at < hand_at):
        errs.append("the reserved list must be set on the config before the limiter and AuthRoutes copy it")
    if "client_key::ReservedSources::make(cfg_.auth_reserved_source_cidrs)" not in fs:
        errs.append("server.cpp must build the reserved list from cfg_.auth_reserved_source_cidrs")
    if not re.search(r'add_option\("--auth-reserved-source-cidr", cfg\.auth_reserved_source_cidrs,', strip_comments(files["main.cpp"])):
        errs.append("main.cpp must bind --auth-reserved-source-cidr to cfg.auth_reserved_source_cidrs")
    main = strip_comments(files["main.cpp"])
    if not re.search(r'add_option\("--auth-lockout-account-threshold",\s*cfg\.auth_lockout_account_threshold,', main):
        errs.append("main.cpp must bind --auth-lockout-account-threshold to cfg.auth_lockout_account_threshold")
    if not re.search(r"account_lockout_config_error\(\s*cfg\.auth_lockout_threshold,\s*cfg\.auth_lockout_account_threshold\)", main):
        errs.append("main.cpp must refuse boot on account_lockout_config_error")
    if not re.search(r"take_overflow_count\(\)", s) or not re.search(r"counter\(\s*\"yuzu_rate_limiter_overflow_total\"\s*,\s*\{\{\"limiter\",\s*name\}\}\s*\)\s*\.increment\(\s*static_cast<double>\(\s*over\s*\)\s*\)", s):
        errs.append("the 15 s sweep must call take_overflow_count() and publish yuzu_rate_limiter_overflow_total")
    if not re.search(r"lim->purge_stale\(\)", s):
        errs.append("the 15 s sweep must purge each limiter (lim->purge_stale()) in its own try")
    if re.search(r"limiter\w*\.allow\(\s*req\.remote_addr", s):
        errs.append("server.cpp must never key the limiter on req.remote_addr directly")

    loaded = fs.find("auth_routes_->load_device_cookie_key();")
    listens = fs.find("web_thread_ = std::thread(")
    if not (0 <= loaded < listens) or fs.count("load_device_cookie_key()") != 1:
        errs.append("server.cpp must load the known-device cookie key once, before the web listener")

    if not re.search(r"client_key::log_client_key_posture\(\s*client_key_cfg_\s*,\s*"
                     r"cfg_\.auth_lockout_threshold > 0\s*\)", s):
        errs.append("server.cpp must log the client-key posture for client_key_cfg_")

    if not re.search(r"else if \(reserved > 0 \|\| lockout_active\) spdlog::warn\(", re.sub(r"\s+", " ", h)):
        errs.append("no proxy configured must be a WARN while a reserved list or lockout is active")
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
    if not re.search(r"is_reserved_peer\(\s*req\.remote_addr\s*,\s*cfg\s*\)", b):
        errs.append("limiter_key_for's non-login bucket must judge reservedness on the TCP peer")
    fh = re.sub(r"\s+", " ", h)
    if ("if (limiter_for(set, is_login, key.reserved).allow(key.key)) return {true, std::move(key)}; "
            "const bool device = is_login && !key.reserved && !device_key.empty() && "
            "set.login_device.allow(device_key); return {device, std::move(key), device};") not in fh:
        errs.append("admit_rate_limit must spend the token on the limiter the key's reservedness picks")
    if "if (reserved) return is_login ? set.login_reserved : set.api_reserved; return is_login ? set.login : set.api;" not in fh:
        errs.append("limiter_for must map (is_login, reserved) to the four limiters")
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
    files = {n: read(n) for n in ("auth_routes.cpp", "server.cpp", "client_key_http.hpp",
                                  "health_routes.hpp", "main.cpp")}
    errs = check(files)
    sites = call_sites()
    if sites != ["auth_routes.cpp", "client_key_http.hpp"]:
        errs.append(f"resolve_login_client_key must be called from exactly auth_routes.cpp and client_key_http.hpp, got {sites}")
    mutants = {
        "acquire resolves the raw peer": ("auth_routes.cpp", "const auto client = client_key::resolve_login_client_key(req, client_key_cfg_);", "const auto client = req.remote_addr;"),
        "lockout keyed on the raw peer": ("auth_routes.cpp", "const std::string source = client_key::resolve_login_client_key(req, client_key_cfg_).key;", "const std::string source = req.remote_addr;"),
        "budget keyed on the peer": ("auth_routes.cpp", "cls, client.key,", "cls, req.remote_addr,"),
        "admission dropped": ("server.cpp", "client_key::admit_rate_limit(rate_limiters, req, is_login,", "ignored(rate_limiters, req, is_login,"),
        "set out of order": ("server.cpp", "login_rate_limiter_, api_rate_limiter_, reserved_login_rate_limiter_,", "api_rate_limiter_, login_rate_limiter_, reserved_login_rate_limiter_,"),
        "device key never loaded": ("server.cpp", "auth_routes_->load_device_cookie_key();", ""),
        "device lane never tried": ("auth_routes.cpp", "try_device_lane(req, *device_username)", "ignored(req, *device_username)"),
        "device key forged": ("server.cpp", "auth_routes_->device_cookie_limiter_key(req)", "req.get_header_value(\"Cookie\")"),
        "device-only not handed on": ("server.cpp", "AuthRoutes::note_device_only_admission(admission.device_only);", ""),
        "device-only unjudged at /login": ("auth_routes.cpp", "refuse_device_only(req, res, username)", "false"),
        "device-only unjudged at /login/mfa": ("auth_routes.cpp", "if (refuse_device_only(req, res, pending_user))", "if (false)"),
        "device limiter for reserved": ("client_key_http.hpp", "is_login && !key.reserved && !device_key.empty()", "!device_key.empty()"),
        "probe ignores reservedness": ("server.cpp", "client_key::is_reserved_peer(req.remote_addr, client_key_cfg_)", "false"),
        "reserved lane never tried": ("auth_routes.cpp", "client.reserved && (route", "false && (route"),
        "recovery route left out": ("auth_routes.cpp", 'route == "mfa_recovery" &&', "false &&"),
        "step-up takes the reserved lane": ("auth_routes.cpp", "cls == Pbkdf2Class::kUnauthenticated))) {", "true))) {"),
        "reserved list not installed": ("server.cpp", "tp->set_reserved_sources(std::move(*reserved));", ""),
        "reserved list not swept": ("server.cpp", "&reserved_login_rate_limiter_}", "&login_rate_limiter_}"),
        "flag bound elsewhere": ("main.cpp", "cfg.auth_reserved_source_cidrs,", "unused,"),
        "boot check dropped": ("main.cpp", "account_lockout_config_error(", "ignored("),
        "admission on the ordinary limiter": ("client_key_http.hpp", "limiter_for(set, is_login, key.reserved)", "limiter_for(set, is_login, false)"),
        "API reservedness from the key": ("client_key_http.hpp", "is_reserved_peer(req.remote_addr, cfg)}", "false}"),
        "no-proxy line demoted": ("client_key_http.hpp", "else if (reserved > 0 || lockout_active)\n        spdlog::warn(", "else if (reserved > 0 || lockout_active)\n        spdlog::info("),
        "overflow never drained": ("server.cpp", "lim->take_overflow_count()", "0"),
        "overflow counter dropped": ("server.cpp", ".increment(static_cast<double>(over))", ".increment(0.0)"),
        "sweep purge dropped": ("server.cpp", "lim->purge_stale();", ""),
        "posture log dropped": ("server.cpp", "client_key::log_client_key_posture(client_key_cfg_, cfg_.auth_lockout_threshold > 0);", ""),
        "wide-range warning emptied": ("client_key_http.hpp", "cfg.wide_ranges()", "std::vector<std::string>{}"),
        "note not counted": ("server.cpp", "client_key::count_degraded(metrics_, admission.key.note);", ""),
        "is_login guard dropped": ("client_key_http.hpp", "if (is_login)\n        return resolve_login_client_key(req, cfg);", "return resolve_login_client_key(req, cfg);"),
        "API bucket on the raw peer": ("client_key_http.hpp", "{canonical_peer_key(req.remote_addr), Note::kOk,", "{req.remote_addr, Note::kOk,"),
        "probe bucket on the raw peer": ("health_routes.hpp", "client_key::canonical_peer_key(req.remote_addr)", "req.remote_addr"),
    }
    for label, (name, old, new) in mutants.items():
        if not check(mutate(files, name, old, new)):
            errs.append(f"selftest mutant not detected ({label}): the tripwire has stopped tripping")
    # the key load moved to after the web listener starts
    load, listen = "auth_routes_->load_device_cookie_key();", "web_thread_ = std::thread("
    moved = files["server.cpp"].replace(load, "", 1).replace(listen, listen + load, 1)
    if moved == files["server.cpp"] or not check({**files, "server.cpp": moved}):
        errs.append("selftest mutant not detected (device key loaded after the listener)")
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
