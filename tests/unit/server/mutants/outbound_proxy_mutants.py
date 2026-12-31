#!/usr/bin/env python3
"""Mutation suite for the CONNECT exchange (outbound_tunnel.cpp) and the forward proxy setting
(outbound_proxy.cpp) of the outbound REST engine.

Each mutant is one or more text patches applied to a COPY of the server sources in a fresh temporary
directory. The two units and their tests (test_outbound_tunnel.cpp, test_outbound_proxy.cpp), with
the runner's own main, are compiled with the compile commands of an existing build directory and
linked against that build's libraries; only those objects come from the copy. The real files are
only ever read: their SHA-256 is checked before and after the run.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is run on its named killer case only (the fourth member), at most 120 s. It is KILLED
    when the build succeeds, the run matches as many cases as the baseline does for that name, and
    at least one fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill. One exception: a timeout of a mutant listed in
    WEDGES_HANDSHAKE is reported as KILLED (timeout), because that mutant leaves the client
    waiting in a handshake that cannot finish, so the case cannot end.
  * --check-anchors also checks that each killer name occurs in the name of a TEST_CASE.
  * No test of these units needs Postgres.

What is not mutated, and why: the wipe of the request buffer in outbound_tunnel.cpp (the buffer's
destructor wipes it too, so only the time of the wipe differs and no test can observe that); the
cleanse of the answer head array in outbound_tunnel.cpp (the array is on the stack of a function
that has returned, so no test can read it); the size and control-byte guards at the start of
parse_address, the empty-brackets check, the port test `v == 0` and the size check on the finished
header in outbound_proxy.cpp (each is also refused by a later check, so no input tells them apart);
the upper edge of the address length check in `ProxyTunnel::make` (a text of 46 bytes or more is
refused by the parser as well, and removing the check is a stack overrun, not a failing case; the
lower edge is mutant 95) and its empty-address check (inet_pton refuses an empty text).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_proxy_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                 [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run.
  --check-anchors   no build: apply every patch of every mutant to the real file in memory (an
                    anchor that is not found exactly once is an ERROR) and look up each killer.
                    Needs no --build.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = "server/core/src"
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_tunnel", "outbound_proxy"))
TESTS = ("tests/unit/test_runner_main.cpp", "tests/unit/server/test_outbound_tunnel.cpp",
         "tests/unit/server/test_outbound_proxy.cpp")
TEST_FILES = TESTS[1:]

T = "tunnel: "
P = "outbound_proxy: "

# name, file under server/core/src, [(old, new)], the test case that kills it (a part of its name
# that occurs in one string literal). Every anchor must occur exactly once.
MUTANTS = [
    # ---- ProxyTunnel::make: what it refuses ------------------------------------------------
    ("01-port-0-is-accepted", "outbound_tunnel.cpp", [
        ("if (port == 0 || auth.size()", "if (false || auth.size()")],
     T + "make refuses port 0"),
    ("02-credential-bound-one-too-tight", "outbound_tunnel.cpp", [
        ("auth.size() > kMaxProxyAuthorizationBytes", "auth.size() >= kMaxProxyAuthorizationBytes")],
     T + "make bounds the credential at exactly kMaxProxyAuthorizationBytes"),
    ("03-credential-bound-one-too-wide", "outbound_tunnel.cpp", [
        ("auth.size() > kMaxProxyAuthorizationBytes",
         "auth.size() > kMaxProxyAuthorizationBytes + 1")],
     T + "make bounds the credential at exactly kMaxProxyAuthorizationBytes"),
    ("04-credential-bytes-not-checked", "outbound_tunnel.cpp", [
        ("            if (b < 0x20 || b > 0x7e)", "            if (false)")],
     T + "make refuses a credential with a byte outside 0x20..0x7e"),
    ("05-credential-byte-0x1f-accepted", "outbound_tunnel.cpp", [
        ("            if (b < 0x20 || b > 0x7e)", "            if (b < 0x1f || b > 0x7e)")],
     T + "make refuses a credential with a byte outside 0x20..0x7e"),
    ("06-credential-byte-0x7f-accepted", "outbound_tunnel.cpp", [
        ("            if (b < 0x20 || b > 0x7e)", "            if (b < 0x20 || b > 0x7f)")],
     T + "make refuses a credential with a byte outside 0x20..0x7e"),
    ("07-credential-byte-0x7e-refused", "outbound_tunnel.cpp", [
        ("            if (b < 0x20 || b > 0x7e)", "            if (b < 0x20 || b > 0x7d)")],
     T + "make accepts IP literals, an empty or full credential and any port"),
    ("08-address-with-a-nul-accepted", "outbound_tunnel.cpp", [
        (" ||\n            address.size() >= INET6_ADDRSTRLEN || address.find('\\0') != std::string_view::npos)",
         " ||\n            address.size() >= INET6_ADDRSTRLEN)")],
     T + "make refuses anything that is not an IP literal"),
    # ---- the bytes written ------------------------------------------------------------------
    ("09-ipv6-address-not-in-brackets", "outbound_tunnel.cpp", [
        ('authority = std::string("[") + out + "]";', "authority = out;")],
     T + "the CONNECT request is exact"),
    ("10-ipv6-address-not-canonical", "outbound_tunnel.cpp", [
        ('authority = std::string("[") + out + "]";', 'authority = std::string("[") + text + "]";')],
     T + "the CONNECT request is exact"),
    ("11-port-not-written-whole", "outbound_tunnel.cpp", [
        ("authority += ':' + std::to_string(port);", "authority += ':' + std::to_string(port & 0xff);")],
     T + "the CONNECT request is exact"),
    ("12-host-line-missing", "outbound_tunnel.cpp", [
        ('" HTTP/1.1\\r\\nHost: ",', '" HTTP/1.1\\r\\nX-Host: ",')],
     T + "the CONNECT request is exact"),
    ("13-authorization-line-always-written", "outbound_tunnel.cpp", [
        ('cred.empty() ? "" : "Proxy-Authorization: ",', '"Proxy-Authorization: ",')],
     T + "no credential means no Proxy-Authorization line"),
    ("14-blank-line-missing-after-the-credential", "outbound_tunnel.cpp", [
        ('cred.empty() ? "\\r\\n" : "\\r\\n\\r\\n"', '"\\r\\n"')],
     T + "the CONNECT request is exact"),
    # ---- the answer: status line -------------------------------------------------------------
    ("15-http-1-0-refused", "outbound_tunnel.cpp", [
        ('(h.substr(0, 8) != "HTTP/1.0" && h.substr(0, 8) != "HTTP/1.1")',
         '(h.substr(0, 8) != "HTTP/1.1")')],
     T + "HTTP/1.0 and a status line without a reason are accepted"),
    ("16-any-http-version-accepted", "outbound_tunnel.cpp", [
        ('(h.substr(0, 8) != "HTTP/1.0" && h.substr(0, 8) != "HTTP/1.1")',
         '(h.substr(0, 5) != "HTTP/")')],
     T + "a malformed status line is Malformed"),
    ("17-no-space-after-the-version-needed", "outbound_tunnel.cpp", [
        ("        h[8] != ' ' || ", "        ")],
     T + "a malformed status line is Malformed"),
    ("18-middle-status-digit-unchecked", "outbound_tunnel.cpp", [
        ("!digit(9) || !digit(10) || !digit(11)", "!digit(9) || !digit(11)")],
     T + "a malformed status line is Malformed"),
    ("19-status-0xx-accepted", "outbound_tunnel.cpp", [
        ("h[9] < '1' || h[9] > '5'", "h[9] < '0' || h[9] > '5'")],
     T + "a malformed status line is Malformed"),
    ("20-status-6xx-accepted", "outbound_tunnel.cpp", [
        ("h[9] < '1' || h[9] > '5'", "h[9] < '1' || h[9] > '9'")],
     T + "a malformed status line is Malformed"),
    ("21-no-end-of-status-needed", "outbound_tunnel.cpp", [
        ("(h[12] != ' ' && h[12] != '\\r'))\n        return -1;", "false)\n        return -1;")],
     T + "a malformed status line is Malformed"),
    ("22-malformed-line-reads-as-refused", "outbound_tunnel.cpp", [
        ("        return fail(TunnelFault::Malformed, fd);", "        return fail(TunnelFault::Refused, fd);")],
     T + "a malformed status line is Malformed"),
    ("23-status-recorded-nowhere", "outbound_tunnel.cpp", [
        ("    status_ = status;\n", "")],
     T + "every status from 100 to 599 gets its fault"),
    ("24-status-300-opens-the-tunnel", "outbound_tunnel.cpp", [
        ("if (status < 200 || status > 299)", "if (status < 200 || status > 300)")],
     T + "every status from 100 to 599 gets its fault"),
    ("25-status-199-opens-the-tunnel", "outbound_tunnel.cpp", [
        ("if (status < 200 || status > 299)", "if (status < 199 || status > 299)")],
     T + "every status from 100 to 599 gets its fault"),
    ("26-407-reads-as-refused", "outbound_tunnel.cpp", [
        ("status == 407 ? TunnelFault::SignIn : TunnelFault::Refused",
         "status == 408 ? TunnelFault::SignIn : TunnelFault::Refused")],
     T + "every status from 100 to 599 gets its fault"),
    # ---- the answer: size, faults ----------------------------------------------------------
    ("27-head-limit-one-byte-short", "outbound_tunnel.cpp", [
        ("        if (n == head.size())\n", "        if (n + 1 == head.size())\n")],
     T + "a head of exactly 8192 bytes is accepted, 8193 is refused"),
    ("28-reads-more-than-one-byte-at-a-time", "outbound_tunnel.cpp", [
        ("::recv(fd, &head[n], 1, MSG_DONTWAIT)", "::recv(fd, &head[n], head.size() - n, MSG_DONTWAIT)"),
        ('        if (r == 1) {\n            if (++n >= 4 && std::memcmp(&head[n - 4], "\\r\\n\\r\\n", 4) == 0)\n                break;',
         '        if (r >= 1) {\n            n += static_cast<std::size_t>(r);\n            if (n >= 4 && std::memcmp(&head[n - 4], "\\r\\n\\r\\n", 4) == 0)\n                break;')],
     T + "bytes after the blank line are left for OpenSSL"),
    ("29-end-of-stream-reads-as-a-read-failure", "outbound_tunnel.cpp", [
        ("return fail(fault_at(TunnelFault::Closed, deadline_), fd);",
         "return fail(fault_at(TunnelFault::ReadFailed, deadline_), fd);")],
     T + "a proxy that closes before the blank line is Closed"),
    ("30-write-failure-reads-as-a-read-failure", "outbound_tunnel.cpp", [
        ("        } else {\n            return fail(fault_at(TunnelFault::WriteFailed, deadline_), fd);",
         "        } else {\n            return fail(fault_at(TunnelFault::ReadFailed, deadline_), fd);")],
     T + "a socket that cannot be written is WriteFailed"),
    ("31-a-late-failure-is-not-a-deadline", "outbound_tunnel.cpp", [
        ("    return Clock::now() >= deadline ? TunnelFault::Deadline : base;", "    return base;")],
     T + "a proxy that stays silent runs into the deadline"),
    ("32-deadline-not-checked-before-the-first-send", "outbound_tunnel.cpp", [
        ("        if (Clock::now() >= deadline_) // checked before every send, the first included\n            return fail(TunnelFault::Deadline, fd);\n", "")],
     T + "a deadline that has already passed is a Deadline and sends nothing"),
    ("33-failed-socket-not-shut-down", "outbound_tunnel.cpp", [
        ("        ::shutdown(fd, SHUT_RDWR); // never close: the library owns the descriptor", "")],
     T + "when the proxy fails the exchange the descriptor stays open and is shut down"),
    ("34-failed-socket-closed-not-shut-down", "outbound_tunnel.cpp", [
        ("::shutdown(fd, SHUT_RDWR); // never close", "::close(fd); // never close")],
     T + "when the proxy fails the exchange the descriptor stays open and is shut down"),
    # ---- arm and the callback -----------------------------------------------------------------
    ("35-existing-info-callback-overwritten", "outbound_tunnel.cpp", [
        ("SSL_CTX_get_info_callback(ctx) != nullptr ||", "")],
     T + "arm refuses a context that already has an info callback"),
    ("36-arm-twice-allowed", "outbound_tunnel.cpp", [
        ("if (ctx == nullptr || armed_)", "if (ctx == nullptr)")],
     T + "arm works once; a second call is refused and changes nothing"),
    ("37-second-session-not-refused", "outbound_tunnel.cpp", [
        ("    if (self->fault_ != TunnelFault::NotStarted) {", "    if (false) {")],
     T + "a second session on the context is refused and sends nothing"),
    ("38-later-handshake-starts-run-the-exchange-again", "outbound_tunnel.cpp", [
        ("if (self == nullptr || SSL_get_ex_data(ssl, ssl_slot()) == self)", "if (self == nullptr)")],
     T + "a TLS 1.2 renegotiation does not start a second exchange"),
    ("39-session-without-a-socket-is-not-told-apart", "outbound_tunnel.cpp", [
        ("    else if (fd < 0)\n        self->fail(TunnelFault::NoSocket, -1);\n    else\n", "    else\n")],
     T + "a session with memory BIOs has no socket"),
    ("40-fault-names-swapped", "outbound_tunnel.hpp", [
        ('"refused",     "sign_in",     "second_session"};', '"sign_in",     "refused",     "second_session"};')],
     T + "fault names are stable, distinct and snake_case"),
    # ---- OutboundProxy::make: HOST:PORT ---------------------------------------------------
    ("41-port-with-a-leading-zero", "outbound_proxy.cpp", [
        ("t.empty() || t.size() > 5 || t.front() == '0'", "t.empty() || t.size() > 5")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("42-port-65536-accepted", "outbound_proxy.cpp", [
        ("if (v == 0 || v > 65535)", "if (v == 0 || v > 65536)")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("43-port-digits-not-checked", "outbound_proxy.cpp", [
        ("        if (!is_digit(c))\n            return std::nullopt;\n        v = v", "        v = v")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("44-port-digit-count-not-bounded", "outbound_proxy.cpp", [
        ("t.empty() || t.size() > 5 || t.front()", "t.empty() || t.front()")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("45-bracket-needs-no-colon-after-it", "outbound_proxy.cpp", [
        ("            hp[close + 1] != ':')", "            false)")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("46-ipv6-text-not-checked", "outbound_proxy.cpp", [
        ("        if (!egress::parse_ipv6(host))\n            return std::nullopt;\n        port_text = hp.substr(close + 2);",
         "        if (false)\n            return std::nullopt;\n        port_text = hp.substr(close + 2);")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("47-ipv6-address-not-lower-cased", "outbound_proxy.cpp", [
        ("        host.assign(hp.substr(1, close - 1));\n        for (char& c : host)\n            c = lower(c);\n",
         "        host.assign(hp.substr(1, close - 1));\n")],
     P + "a name, an IPv4 address and a bracketed IPv6 address each make a proxy"),
    ("48-name-not-lower-cased", "outbound_proxy.cpp", [
        ("        host.assign(hp.substr(0, colon));\n        for (char& c : host)\n            c = lower(c);\n",
         "        host.assign(hp.substr(0, colon));\n")],
     P + "a name, an IPv4 address and a bracketed IPv6 address each make a proxy"),
    ("49-name-not-checked", "outbound_proxy.cpp", [
        ("            if (!dns_name_ok(host))\n                return std::nullopt;\n", "")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("50-number-like-spellings-accepted", "outbound_proxy.cpp", [
        ("            if (yuzu::server::detail::resolver_reads_as_numeric_host(host))\n                return std::nullopt;\n",
         "")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("51-name-with-a-numeric-last-label-accepted", "outbound_proxy.cpp", [
        ("    if (digits_only)\n        return false;\n", "")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("52-name-of-254-bytes-accepted", "outbound_proxy.cpp", [
        ("if (h.empty() || h.size() > 253)", "if (h.empty() || h.size() > 254)")],
     P + "a name of 253 bytes is a name and one of 254 is not"),
    ("53-label-of-64-bytes-accepted", "outbound_proxy.cpp", [
        ("if (++label > 63)", "if (++label > 64)")],
     P + "a name of 253 bytes is a name and one of 254 is not"),
    ("54-empty-label-accepted", "outbound_proxy.cpp", [
        ("            if (label == 0 || prev == '-')\n                return false;", "            if (prev == '-')\n                return false;")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("55-label-ending-in-a-hyphen-accepted-before-a-dot", "outbound_proxy.cpp", [
        ("            if (label == 0 || prev == '-')\n                return false;", "            if (label == 0)\n                return false;")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("56-label-starting-with-a-hyphen-accepted", "outbound_proxy.cpp", [
        ("            if (label == 0 && c == '-')\n                return false;\n", "")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("57-name-ending-in-a-hyphen-accepted", "outbound_proxy.cpp", [
        ("    return label != 0 && prev != '-';", "    return label != 0;")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("58-name-ending-in-a-dot-accepted", "outbound_proxy.cpp", [
        ("    return label != 0 && prev != '-';", "    return prev != '-';")],
     P + "every other shape of HOST:PORT is refused with one fixed text"),
    ("59-underscore-refused-in-a-name", "outbound_proxy.cpp", [
        ("is_alnum(c) || c == '-' || c == '_'", "is_alnum(c) || c == '-'")],
     P + "a name, an IPv4 address and a bracketed IPv6 address each make a proxy"),
    ("60-hyphen-refused-in-a-name", "outbound_proxy.cpp", [
        ("is_alnum(c) || c == '-' || c == '_'", "is_alnum(c) || c == '_'")],
     P + "a name, an IPv4 address and a bracketed IPv6 address each make a proxy"),
    ("61-ipv6-address-not-bracketed-in-the-address", "outbound_proxy.cpp", [
        ('out.address = host.find(\':\') != std::string::npos ? "[" + host + "]" : host;',
         "out.address = host;")],
     P + "a name, an IPv4 address and a bracketed IPv6 address each make a proxy"),
    ("62-port-not-in-the-address", "outbound_proxy.cpp", [
        ("    out.address += ':' + std::to_string(*port);\n", "")],
     P + "a name, an IPv4 address and a bracketed IPv6 address each make a proxy"),
    # ---- OutboundProxy::make: the credential ----------------------------------------------
    ("63-credential-without-a-user-accepted", "outbound_proxy.cpp", [
        ("if (colon == std::string_view::npos || colon == 0)", "if (colon == std::string_view::npos)")],
     P + "a credential that is not user:password in printable ASCII is refused"),
    ("64-credential-without-a-colon-accepted", "outbound_proxy.cpp", [
        ("if (colon == std::string_view::npos || colon == 0)", "if (colon == 0)")],
     P + "a credential that is not user:password in printable ASCII is refused"),
    ("65-credential-bytes-not-checked", "outbound_proxy.cpp", [
        ("                if (u < 0x20 || u > 0x7e)", "                if (false)")],
     P + "a credential that is not user:password in printable ASCII is refused"),
    ("66-credential-byte-0x1f-accepted", "outbound_proxy.cpp", [
        ("                if (u < 0x20 || u > 0x7e)", "                if (u < 0x1f || u > 0x7e)")],
     P + "a credential that is not user:password in printable ASCII is refused"),
    ("67-credential-byte-0x7f-accepted", "outbound_proxy.cpp", [
        ("                if (u < 0x20 || u > 0x7e)", "                if (u < 0x20 || u > 0x7f)")],
     P + "a credential that is not user:password in printable ASCII is refused"),
    ("68-credential-byte-0x7e-refused", "outbound_proxy.cpp", [
        ("                if (u < 0x20 || u > 0x7e)", "                if (u < 0x20 || u > 0x7d)")],
     P + "the header is Basic and the Base64 of user:password"),
    ("69-longest-credential-refused", "outbound_proxy.cpp", [
        ("if (cred.size() > kMaxProxyCredentialBytes)", "if (cred.size() >= kMaxProxyCredentialBytes)")],
     P + "the longest credential fits the header limit and one byte more is refused"),
    ("70-credential-over-the-limit-accepted", "outbound_proxy.cpp", [
        ("if (cred.size() > kMaxProxyCredentialBytes)", "if (cred.size() > kMaxProxyCredentialBytes + 2)"),
        ("            if (header.size() > kMaxProxyAuthorizationBytes)\n                return std::unexpected(std::string(kLongCredential));\n", "")],
     P + "the longest credential fits the header limit and one byte more is refused"),
    # ---- the header ----------------------------------------------------------------------------
    ("71-scheme-text-changed", "outbound_proxy.cpp", [
        ('kScheme = "Basic ";', 'kScheme = "Basic:";')],
     P + "the header is Basic and the Base64 of user:password"),
    ("72-base64-alphabet-62-and-63-swapped", "outbound_proxy.cpp", [
        ("0123456789+/\";", "0123456789/+\";")],
     P + "the header is Basic and the Base64 of user:password"),
    ("73-base64-third-character-of-a-short-group-not-padded", "outbound_proxy.cpp", [
        ("left > 1 ? kAlphabet[(v >> 6) & 63] : '='", "left > 1 ? kAlphabet[(v >> 6) & 63] : 'A'")],
     P + "the header is Basic and the Base64 of user:password"),
    ("74-base64-fourth-character-of-a-short-group-not-padded", "outbound_proxy.cpp", [
        ("left > 2 ? kAlphabet[v & 63] : '='", "left > 2 ? kAlphabet[v & 63] : 'A'")],
     P + "the header is Basic and the Base64 of user:password"),
    ("75-base64-of-the-last-group-lost", "outbound_proxy.cpp", [
        ("const unsigned b2 = left > 2 ? static_cast<unsigned char>(in[i + 2]) : 0U;",
         "const unsigned b2 = 0U;")],
     P + "the header is Basic and the Base64 of user:password"),
    ("76-no-sign-in-reads-as-a-sign-in", "outbound_proxy.hpp", [
        ("return !authorization_.empty();", "return true;")],
     P + "a name, an IPv4 address and a bracketed IPv6 address each make a proxy"),
    ("77-sign-in-reads-as-none", "outbound_proxy.hpp", [
        ("return !authorization_.empty();", "return false;")],
     P + "the header is Basic and the Base64 of user:password"),
    ("78-no-header-copy-for-a-proxy-that-signs-in", "outbound_proxy.cpp", [
        ("return authorization_.empty() ? SecureBuffer() : SecureBuffer(authorization_.span());",
         "return SecureBuffer();")],
     P + "the header is Basic and the Base64 of user:password"),
    # ---- the error texts -----------------------------------------------------------------------
    ("79-address-error-quotes-the-address", "outbound_proxy.cpp", [
        ("            return std::unexpected(std::string(kBadAddress));\n        SecureBuffer header;",
         "            return std::unexpected(std::string(kBadAddress) + std::string(host_port));\n        SecureBuffer header;")],
     P + "the error text names the option and holds no byte of either argument"),
    ("80-credential-error-quotes-the-credential", "outbound_proxy.cpp", [
        ("            if (colon == std::string_view::npos || colon == 0)\n                return std::unexpected(std::string(kBadCredential));",
         "            if (colon == std::string_view::npos || colon == 0)\n                return std::unexpected(std::string(kBadCredential) + std::string(cred));")],
     P + "the error text names the option and holds no byte of either argument"),
    ("81-address-error-names-no-option", "outbound_proxy.cpp", [
        ('"--outbound-proxy must be HOST:PORT:', '"The proxy must be HOST:PORT:')],
     P + "the error text names the option and holds no byte of either argument"),
    # ---- the wipe -----------------------------------------------------------------------------
    ("82-credential-not-wiped", "outbound_proxy.cpp", [
        ("    const WipeOnExit wipe(credential);\n", "")],
     P + "make wipes the credential, the capacity included, on every path"),
    ("83-wipe-reaches-the-size-only", "outbound_proxy.cpp", [
        ("        s_.resize(s_.capacity()); // never reallocates: the size grows to the capacity\n", "")],
     P + "make wipes the credential, the capacity included, on every path"),
    ("84-wipe-writes-nothing", "outbound_proxy.cpp", [
        ("        ::yuzu::secure_zero(s_);", "        s_.clear();")],
     P + "make wipes the credential, the capacity included, on every path"),
    ("85-credential-string-left-full", "outbound_proxy.cpp", [
        ("        ::yuzu::secure_zero(s_);", "        explicit_bzero(s_.data(), s_.size());")],
     P + "make wipes the credential, the capacity included, on every path"),
    # ---- where a sign-in may go -----------------------------------------------------------
    ("86-any-ipv4-address-accepted-for-a-sign-in", "outbound_proxy.cpp", [
        ("return v4 && egress::classify_ipv4(*v4) == egress::AddressClass::Private;",
         "return v4.has_value();")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    ("87-carrier-grade-nat-accepted-for-a-sign-in", "outbound_proxy.cpp", [
        ("return v4 && egress::classify_ipv4(*v4) == egress::AddressClass::Private;",
         "return v4 && (egress::classify_ipv4(*v4) == egress::AddressClass::Private ||\n                      egress::classify_ipv4(*v4) == egress::AddressClass::CarrierGradeNat);")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    ("88-unique-local-metadata-address-accepted", "outbound_proxy.cpp", [
        ("        return egress::classify_ipv6(a) == egress::AddressClass::UniqueLocal;",
         "        return true;")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    ("89-unique-local-range-too-narrow", "outbound_proxy.cpp", [
        ("if ((a[0] & 0xfe) == 0xfc)", "if (a[0] == 0xfd)")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    ("90-translated-forms-accepted", "outbound_proxy.cpp", [
        ("    return mapped && egress::classify_ipv4(", "    return egress::classify_ipv4(")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    ("91-mapped-prefix-not-checked", "outbound_proxy.cpp", [
        ("    for (std::size_t i = 0; i < 10 && mapped; ++i)\n        mapped = a[i] == 0;\n", "")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    ("92-mapped-private-refused", "outbound_proxy.cpp", [
        ("    bool mapped = a[10] == 0xff && a[11] == 0xff;", "    bool mapped = false;")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    ("93-private-mapped-address-class-not-judged", "outbound_proxy.cpp", [
        ("egress::classify_ipv4(egress::Ipv4{a[12], a[13], a[14], a[15]}) ==\n                         egress::AddressClass::Private;",
         "true;")],
     P + "a sign-in may go to RFC 1918 and unique-local addresses only"),
    # ---- later additions -----------------------------------------------------------------------
    ("94-credential-error-texts-swapped", "outbound_proxy.cpp", [
        ("if (cred.size() > kMaxProxyCredentialBytes)\n                return std::unexpected(std::string(kLongCredential));",
         "if (cred.size() > kMaxProxyCredentialBytes)\n                return std::unexpected(std::string(kBadCredential));"),
        ("if (colon == std::string_view::npos || colon == 0)\n                return std::unexpected(std::string(kBadCredential));",
         "if (colon == std::string_view::npos || colon == 0)\n                return std::unexpected(std::string(kLongCredential));")],
     P + "a credential that is not user:password in printable ASCII is refused"),
    ("95-address-text-of-45-bytes-refused", "outbound_tunnel.cpp", [
        ("address.size() >= INET6_ADDRSTRLEN", "address.size() >= INET6_ADDRSTRLEN - 1")],
     T + "make takes an address text of 45 bytes and refuses a longer one"),
    ("96-send-that-would-block-is-a-failure", "outbound_tunnel.cpp", [
        ("        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {",
         "        } else if (false) {")],
     T + "a CONNECT that has to wait for room in the send queue arrives whole and once"),
]

# Mutants that leave the client waiting in a handshake that cannot finish: the killer case cannot
# end, so a timeout counts as a kill for these and for no other mutant.
WEDGES_HANDSHAKE = {"33-failed-socket-not-shut-down"}
RUN_LIMIT = 120  # seconds for one mutant's killer case


def hashes():
    files = sorted((REPO / SRC).glob("outbound_*"))
    files += [REPO / t for t in TESTS]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def case_names():
    """The names of every TEST_CASE of the two test files."""
    names = []
    for t in TEST_FILES:
        text = (REPO / t).read_text(encoding="utf-8")
        names += re.findall(r'TEST_CASE\(\s*"((?:[^"\\]|\\.)*)"', text)
    return names


def killer_exists(killer):
    return any(killer in n for n in case_names())


def catch_spec(killer):
    """A Catch2 test spec that matches every case whose name holds `killer`."""
    return "*" + re.sub(r'([,\[\]\\"])', r"\\\1", killer) + "*"


def matching_cases(exe, killer):
    """How many cases `exe` selects for `killer`, by --list-tests (nothing is run)."""
    run = subprocess.run([str(exe), catch_spec(killer), "--list-tests"], capture_output=True,
                         text=True, timeout=60)
    m = re.search(r"^(\d+) matching test cases?", run.stdout, re.M)
    if not m or int(m.group(1)) == 0:
        raise RuntimeError(f"no case matches {killer!r}")
    return int(m.group(1))


def patch(text, patches, name):
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError(f"{name}: anchor found {text.count(old)} times: {old[:60]!r}")
        text = text.replace(old, new)
    return text


class Build:
    """The compile and link commands of an existing build directory, retargeted to a copy."""

    def __init__(self, build):
        self.dir = build.resolve()
        db = json.loads((self.dir / "compile_commands.json").read_text())
        root = None
        self.commands = {}
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.name == "server.cpp" and path.parent.name == "src":
                root = path.parents[3]
        if root is None:
            raise RuntimeError("server.cpp is not in compile_commands.json")
        self.root = root
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.is_relative_to(root):
                self.commands.setdefault(path.relative_to(root).as_posix(), entry)
        lines = (self.dir / "build.ninja").read_text().split("\n")
        start = next(i for i, ln in enumerate(lines) if ln.startswith("build tests/yuzu_server_tests:"))
        args = next(ln for ln in lines[start + 1:] if ln.lstrip().startswith("LINK_ARGS"))
        self.link_args = shlex.split(args.split("=", 1)[1])

    def compile(self, rel, tree, out):
        entry = self.commands[rel]
        args = shlex.split(entry["command"])
        if Path(args[0]).name == "ccache":
            args = args[1:]
        cmd, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in ("-o", "-MF", "-MQ", "-MT"):
                skip = True
            elif a in ("-c", "-MD", "-MMD", entry["file"]):
                continue
            else:
                # include paths of the copied directories point at the copy
                for d in (SRC, "tests/unit"):
                    a = re.sub(rf"^(-I|-iquote|-isystem)?(\.\./)+{d}(?=$|/)",
                               lambda m: (m.group(1) or "") + str(tree / d), a)
                cmd.append(a)
        cmd += ["-g0", "-c", str(tree / rel), "-o", str(out)]
        try:
            done = subprocess.run(cmd, cwd=entry["directory"], capture_output=True, text=True,
                                  timeout=1800)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"compile of {rel} timed out") from None
        if done.returncode != 0:
            raise RuntimeError(f"compile of {rel} failed:\n{done.stderr[:3000]}")

    def link(self, objects, out):
        cmd = ["c++", "-o", str(out), *map(str, objects), *self.link_args]
        try:
            done = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=1800)
        except subprocess.TimeoutExpired:
            raise RuntimeError("link timed out") from None
        if done.returncode != 0:
            raise RuntimeError(f"link failed:\n{done.stderr[:3000]}")


def build_and_run(build, args, work, name, target, patches, cache, killer=None):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach. With `killer`, only
    the cases whose name holds it are run, for at most RUN_LIMIT seconds."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    if target:
        path = tree / SRC / target
        path.write_text(patch(path.read_text(), patches, name))
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        reuse = rel in cache and (target is None or (target.endswith(".cpp")
                                                     and Path(rel).name != target))
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if target is None:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    cmd = [str(exe)] + ([catch_spec(killer)] if killer else [])
    run = subprocess.run(cmd, capture_output=True, text=True,
                         timeout=RUN_LIMIT if killer else 900)
    out = run.stdout + run.stderr
    ok = re.search(r"^All tests passed \(\d+ assertions? in (\d+) test cases?\)", out, re.M)
    if ok and run.returncode == 0:
        return int(ok.group(1)), 0, 0
    bad = re.search(r"^test cases:\s+(\d+) \|.*$", out, re.M)
    if bad and run.returncode >= 0:
        line = bad.group(0)
        failed = re.search(r"(\d+) failed", line)
        skipped = re.search(r"(\d+) skipped", line)
        return (int(bad.group(1)), int(failed.group(1)) if failed else 0,
                int(skipped.group(1)) if skipped else 0)
    raise RuntimeError(f"{name}: no usable test summary (rc {run.returncode}):\n{out[-2000:]}")


def check_anchors(selected):
    """Resolve every patch against the real file with no build. True when every anchor is found
    exactly once and every patch changes its file."""
    ok = True
    for name, target, patches, killer in selected:
        try:
            before = (REPO / SRC / target).read_text(encoding="utf-8")
            if patch(before, patches, name) == before:
                raise ValueError(f"{name}: the patch of {target} changed nothing")
            if not killer_exists(killer):
                raise ValueError(f"{name}: no TEST_CASE name holds {killer!r}")
            print(f"{name}: anchors ok ({target}); killed by: {killer}")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    print("ANCHORS OK" if ok else "FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    ap.add_argument("--baseline-only", action="store_true",
                    help="build and run the unmodified copy only, then stop")
    ap.add_argument("--check-anchors", action="store_true",
                    help="resolve every patch on the real files; no build")
    args = ap.parse_args()
    if args.check_anchors:
        return 0 if check_anchors([m for m in MUTANTS if args.only in m[0]]) else 1
    if args.build is None:
        ap.error("--build is required (except with --check-anchors)")
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if not selected:
        print("no mutant matches --only")
        return 2
    commit = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True,
                            text=True).stdout.strip()
    dirty = subprocess.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True,
                           text=True).stdout.strip()
    lines = [f"commit {commit}" + (" (tree NOT clean)" if dirty else " (clean tree)")]

    def note(line):
        print(line, flush=True)
        lines.append(line)

    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache = Path(td), {}
        cases, failed, skipped = build_and_run(build, args, work, "baseline", None, [], cache)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
        if failed or skipped or not cases:
            ok = False
        elif args.baseline_only:
            pass
        else:
            baseline_exe = work / "baseline" / "t"
            for name, target, patches, killer in selected:
                try:
                    expected = matching_cases(baseline_exe, killer)
                    n, f, _ = build_and_run(build, args, work, name, target, patches, cache,
                                            killer)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == expected and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except subprocess.TimeoutExpired:
                    verdict = ("KILLED (timeout: the handshake wedged)"
                               if name in WEDGES_HANDSHAKE
                               else f"ERROR: the killer case ran past {RUN_LIMIT} s")
                except (RuntimeError, ValueError) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
