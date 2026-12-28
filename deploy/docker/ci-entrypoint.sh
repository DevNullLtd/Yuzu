#!/bin/bash
# Yuzu CI entrypoint — run configure + build + test matching ci.yml
#
# Usage:
#   ci-entrypoint.sh gcc-15 debug     # GCC 15 debug build
#   ci-entrypoint.sh clang-21 release # Clang 21 release build
#   ci-entrypoint.sh bash             # interactive shell

set -euo pipefail

# If first arg is "bash" or "sh", drop into shell
if [[ "${1:-}" == "bash" || "${1:-}" == "sh" ]]; then
    exec "$@"
fi

COMPILER="${1:-gcc-15}"
BUILD_TYPE="${2:-debug}"

echo "════════════════════════════════════════════════════════"
echo "  Yuzu CI — $COMPILER $BUILD_TYPE"
echo "════════════════════════════════════════════════════════"

# ── Copy source to writable build dir ────────────────────────────────────
if [[ -d /src ]]; then
    echo "[1/4] Copying source..."
    cp -r /src /build/src
    cd /build/src
    rm -rf builddir vcpkg_installed node_modules .uat gateway/_build gateway/.deps_cache
else
    echo "ERROR: Mount your source at /src: docker run -v \$(pwd):/src ..."
    exit 1
fi

# ── Link pre-built vcpkg packages ────────────────────────────────────────
echo "[2/4] Linking pre-built vcpkg packages..."
cp -r /opt/vcpkg_installed ./vcpkg_installed

# ── Set compiler ─────────────────────────────────────────────────────────
case "$COMPILER" in
    gcc-15)
        export CC="ccache gcc-15"
        export CXX="ccache g++-15"
        NATIVE_FILE="meson/native/linux-gcc15.ini"
        ;;
    clang-21)
        export CC="ccache clang-21"
        export CXX="ccache clang++-21"
        NATIVE_FILE="meson/native/linux-clang21.ini"
        ;;
    *)
        echo "Unknown compiler: $COMPILER (use gcc-15 or clang-21)"
        exit 1
        ;;
esac

LTO_FLAG=""
if [[ "$BUILD_TYPE" == "release" ]]; then
    LTO_FLAG="-Db_lto=true"
fi

# ── Configure ────────────────────────────────────────────────────────────
echo "[3/4] Configuring ($COMPILER $BUILD_TYPE)..."
export PKG_CONFIG_PATH="$(pwd)/vcpkg_installed/x64-linux/lib/pkgconfig"
meson setup builddir \
    --native-file "$NATIVE_FILE" \
    --buildtype="$BUILD_TYPE" \
    -Dcmake_prefix_path="$(pwd)/vcpkg_installed/x64-linux" \
    -Dbuild_tests=true \
    $LTO_FLAG

# ── Build ────────────────────────────────────────────────────────────────
echo "[4/4] Building..."
meson compile -C builddir

# ── Test ─────────────────────────────────────────────────────────────────
echo ""
echo "════════════════════════════════════════════════════════"
echo "  Running tests..."
echo "════════════════════════════════════════════════════════"
meson test -C builddir --no-suite trial --print-errorlogs

echo ""
echo "════════════════════════════════════════════════════════"
echo "  ✓ $COMPILER $BUILD_TYPE — all tests passed"
echo "════════════════════════════════════════════════════════"

# ── ccache stats ─────────────────────────────────────────────────────────
echo ""
ccache -s
