#!/bin/sh
# Builds priv/yuzu_gw_ktls_nif.so, the agent listener's kTLS handshake NIF
# (c_src/yuzu_gw_ktls_nif.c). Run by the "-linux-" pre_hook in ../rebar.config,
# so on glibc AND musl Linux; never on macOS or Windows, which have no kernel
# TLS. A script rather than an inline hook command because rebar3 runs only the
# first command of a hook string.
#
# Needs a C compiler, the Linux UAPI header <linux/tls.h> and OpenSSL 3 headers
# (Debian/Ubuntu libssl-dev, Alpine openssl-dev + linux-headers, RHEL
# openssl-devel). It links the system libssl.so.3 / libcrypto.so.3, the ones
# OTP's own crypto and ssl already use in every gateway image.
#
# When the headers are missing the build is SKIPPED with a notice, and a
# listener configured with `ktls => true' then refuses to start (it never falls
# back to OTP ssl), so a missing .so is loud where it matters. Set
# YUZU_GW_KTLS_NIF=required (the gateway Dockerfiles do) to make a missing
# header fail `rebar3 compile' instead. When the headers are present a compile
# error always fails the build. Set YUZU_GW_KTLS_NIF=disabled (the release
# workflow's package build does) to build no NIF whatever headers the host has,
# so the tarball, .deb and .rpm stay image-only. Any other non-empty value is
# refused.
#
# CC overrides the compiler. The output goes to a temporary name and is
# renamed, so parallel rebar3 runs sharing this priv/ never load a
# half-written file.
set -eu
cd "$(dirname "$0")/.."
: "${ERLANG_ROOT_DIR:?set by rebar3 for hooks}"
: "${ERLANG_ERTS_VER:?set by rebar3 for hooks}"
mkdir -p priv
case "${YUZU_GW_KTLS_NIF:-}" in
    ''|required) ;;
    disabled)
        echo "build_ktls_nif.sh: NOTICE: YUZU_GW_KTLS_NIF=disabled; the kTLS NIF is not built" >&2
        rm -f priv/yuzu_gw_ktls_nif.so
        exit 0
        ;;
    *)
        echo "build_ktls_nif.sh: YUZU_GW_KTLS_NIF must be unset, required or disabled (got '${YUZU_GW_KTLS_NIF}')" >&2
        exit 1
        ;;
esac
tmp="priv/yuzu_gw_ktls_nif.so.tmp.$$"
probe="priv/.ktls_probe.$$.c"
trap 'rm -f "$tmp" "$probe"' EXIT

ssl_cflags=$(pkg-config --cflags openssl 2>/dev/null || true)
ssl_libs=$(pkg-config --libs openssl 2>/dev/null || echo "-lssl -lcrypto")

cat > "$probe" <<'PROBE'
#include <linux/tls.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>
#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "OpenSSL 3 required"
#endif
PROBE
# shellcheck disable=SC2086 # CC and the pkg-config output may be several words
if ! ${CC:-cc} $ssl_cflags -E "$probe" >/dev/null 2>&1; then
    if [ "${YUZU_GW_KTLS_NIF:-}" = required ]; then
        echo "build_ktls_nif.sh: <linux/tls.h> or OpenSSL 3 headers not found and YUZU_GW_KTLS_NIF=required" >&2
        exit 1
    fi
    echo "build_ktls_nif.sh: NOTICE: <linux/tls.h> or OpenSSL 3 headers not found; the kTLS NIF is not built (a ktls => true listener will refuse to start)" >&2
    rm -f priv/yuzu_gw_ktls_nif.so
    exit 0
fi

# Hardening: this C parses bytes from unauthenticated peers.
# shellcheck disable=SC2086
${CC:-cc} -O2 -fPIC -shared -Wall -Wextra -Werror \
    -D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wl,-z,relro -Wl,-z,now \
    -I"$ERLANG_ROOT_DIR/erts-$ERLANG_ERTS_VER/include" $ssl_cflags \
    -o "$tmp" c_src/yuzu_gw_ktls_nif.c $ssl_libs
mv -f "$tmp" priv/yuzu_gw_ktls_nif.so
