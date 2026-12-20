#!/usr/bin/env bash
# Build either the legacy loose-binary package or an opt-in signed app bundle.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DIR=""
BUNDLE_DIR=""
VERSION=""
OUTPUT_DIR="."
IDENTIFIER="com.yuzu.agent"
PLUGIN_TRUST_BUNDLE=""

usage() { echo "Usage: $0 (--bin-dir DIR | --bundle-dir DIR) --version VER [--output DIR] [--plugin-trust-bundle PEM]" >&2; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bin-dir) BIN_DIR="$2"; shift 2 ;;
        --bundle-dir) BUNDLE_DIR="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --output) OUTPUT_DIR="$2"; shift 2 ;;
        --plugin-trust-bundle) PLUGIN_TRUST_BUNDLE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: unknown option: $1" >&2; usage; exit 1 ;;
    esac
done
if [[ -z "$VERSION" || ( -z "$BIN_DIR" && -z "$BUNDLE_DIR" ) || ( -n "$BIN_DIR" && -n "$BUNDLE_DIR" ) ]]; then
    echo "ERROR: exactly one of --bin-dir or --bundle-dir and --version are required" >&2
    usage; exit 1
fi
# The version is written into the payload manifest and the distribution XML.
# release.yml turns a tag's "-" into "_" (0.15.0_rc1), so "_" is allowed.
[[ "$VERSION" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]*$ ]] || {
    echo "ERROR: --version must be a plain version string: $VERSION" >&2; exit 1; }

STAGING="$(mktemp -d)"
SCRIPTS="$(mktemp -d)"
COMPONENT_DIR="$(mktemp -d)"
VALIDATION_DIR="$(mktemp -d)"
# Success is decided by reaching the end, never by $? in this trap: stock macOS
# /bin/bash 3.2 reports $?=0 to an EXIT trap after a `set -u` abort, so a
# status-preserving trap would still turn that abort into a successful exit.
BUILD_COMPLETED=0
cleanup() {
    local rc=$?
    rm -rf "$STAGING" "$SCRIPTS" "$COMPONENT_DIR" "$VALIDATION_DIR"
    # Keep a real failure's own status; only a "0" from an unfinished run is false.
    if [[ "$BUILD_COMPLETED" != 1 && "$rc" == 0 ]]; then rc=1; fi
    exit "$rc"
}
trap cleanup EXIT
install -m 755 "$SCRIPT_DIR/preinstall" "$SCRIPTS/preinstall"
install -m 755 "$SCRIPT_DIR/postinstall" "$SCRIPTS/postinstall"
install -d "${STAGING}/usr/local/lib/yuzu/.plugins.incoming"
# The first manifest line names the package version. preinstall compares it
# with the Installer receipt: a mismatch means an older package without this
# manifest was installed over it, so the manifest and hashes are stale.
printf '# package-version %s\n' "$VERSION" > "${STAGING}/usr/local/lib/yuzu/.package-files.incoming"
: > "${STAGING}/usr/local/lib/yuzu/.package-files.sha256.incoming"
# Ownership of an installed plugin is its exact bytes, not just its name: the
# installer re-verifies these hashes before treating a file as package-owned.
record_plugin() {
    local staged="$1" name digest
    name="$(basename "$staged")"
    [[ "$name" != *[[:space:]]* ]] || { echo "ERROR: plugin name contains whitespace: $name" >&2; return 1; }
    # Hash in its own statement: inside a printf argument a failing shasum's
    # status is discarded and an empty hash would be recorded.
    digest="$(shasum -a 256 "$staged")" || { echo "ERROR: cannot hash plugin: $name" >&2; return 1; }
    digest="${digest%% *}"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: invalid SHA-256 for plugin: $name" >&2; return 1; }
    printf 'plugins/%s\n' "$name" >> "${STAGING}/usr/local/lib/yuzu/.package-files.incoming"
    printf '%s  plugins/%s\n' "$digest" "$name" >> "${STAGING}/usr/local/lib/yuzu/.package-files.sha256.incoming"
}
# The loose-lane code lands in the shared /usr/local/bin before postinstall
# runs; postinstall promotes it only if its bytes still match (governance ch-5).
record_loose_binary() {
    local staged="$1" name="$2" digest
    digest="$(shasum -a 256 "$staged")" || { echo "ERROR: cannot hash $name" >&2; return 1; }
    digest="${digest%% *}"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "ERROR: invalid SHA-256 for $name" >&2; return 1; }
    printf '%s  bin/%s\n' "$digest" "$name" >> "${STAGING}/usr/local/lib/yuzu/.package-files.sha256.incoming"
}
# The plist-merge helper runs as root, so it ships in the package's own
# root-owned Scripts directory, never in the payload below /usr/local (PR #4482
# governance G8-S3).
install -m 644 "$SCRIPT_DIR/merge-launchd-plist.js" "$SCRIPTS/merge-launchd-plist.js"

PACKAGE_MODE="loose"
AGENT_BIN=""
PLUGIN_COUNT=0
stage_loose_plugin() {
    local plugin="$1" name destination
    name="$(basename "$plugin")"
    destination="${STAGING}/usr/local/lib/yuzu/.plugins.incoming/$name"
    [[ "$name" != .* && ! -e "$destination" ]] || {
        echo "ERROR: duplicate or hidden plugin basename: $name" >&2; return 1; }
    install -m 755 "$plugin" "$destination"
    record_plugin "$destination"
    PLUGIN_COUNT=$((PLUGIN_COUNT + 1))
}
if [[ -n "$BUNDLE_DIR" ]]; then
    PACKAGE_MODE="bundle"
    APP="$BUNDLE_DIR/YuzuAgent.app"
    PLUGINS="$BUNDLE_DIR/plugins"
    AGENT_BIN="$APP/Contents/MacOS/yuzu-agent"
    [[ -d "$APP" && -x "$AGENT_BIN" && -d "$PLUGINS" ]] || {
        echo "ERROR: --bundle-dir must contain YuzuAgent.app and plugins/" >&2; exit 1; }
    install -d "${STAGING}/Library/Application Support/YuzuAgent"
    install -d "${STAGING}/Library/LaunchDaemons" "${STAGING}/usr/local/lib/yuzu/.plugins.incoming"
    # pkgbuild recognizes a signed .app by its bundle identifier and relocates it
    # before postinstall, even when its payload name is hidden. Deliver a ZIP of
    # Contents instead; postinstall reconstructs and verifies the sealed app.
    STAGED_BUNDLE_ARCHIVE="${STAGING}/usr/local/lib/yuzu/.bundle-contents.incoming.zip"
    ditto -c -k --keepParent "$APP/Contents" "$STAGED_BUNDLE_ARCHIVE"
    STAGED_APP="${VALIDATION_DIR}/YuzuAgent.app"
    ditto -x -k "$STAGED_BUNDLE_ARCHIVE" "$STAGED_APP"
    STAGED_PLUGINS="${STAGING}/usr/local/lib/yuzu/.plugins.incoming"
    STAGED_POLICY="${STAGING}/usr/local/lib/yuzu/plugin-signing-policy.json"
    AGENT_BIN="$STAGED_APP/Contents/MacOS/yuzu-agent"
    [[ -x "$AGENT_BIN" ]] || { echo "ERROR: staged bundle executable is missing" >&2; exit 1; }
    ACTUAL_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$STAGED_APP/Contents/Info.plist")"
    [[ "$ACTUAL_VERSION" == "$VERSION" ]] || { echo "ERROR: staged bundle version does not match --version" >&2; exit 1; }
    POLICY_ARGS=()
    if [[ -f "$PLUGINS/plugin-signing-policy.json" ]]; then
        install -m 644 "$PLUGINS/plugin-signing-policy.json" \
            "$STAGED_POLICY"
    fi
    for plugin in "$PLUGINS"/*.dylib; do
        [[ -f "$plugin" ]] || continue
        install -m 755 "$plugin" "$STAGED_PLUGINS/$(basename "$plugin")"
        [[ ! -f "$plugin.sig" ]] || install -m 644 "$plugin.sig" "$STAGED_PLUGINS/$(basename "$plugin").sig"
    done
    # The per-user session helper ships inside the bundle. Validate only this private archive snapshot.
    # Source bundle paths are intentionally never read again, closing validation-to-publication races.
    STAGED_HELPER="$STAGED_APP/Contents/MacOS/yuzu-session-helper"
    [[ -x "$STAGED_HELPER" ]] || { echo "ERROR: staged bundle has no executable yuzu-session-helper" >&2; exit 1; }
    codesign --verify --deep --strict --verbose=2 "$STAGED_APP"
    codesign --verify --strict -R='identifier "com.yuzu.session-helper"' "$STAGED_HELPER"
    [[ ! -f "$STAGED_POLICY" ]] || POLICY_ARGS=(--plugin-signing-policy "$STAGED_POLICY")
    CMS_ENFORCEMENT=0
    if [[ -f "$STAGED_POLICY" ]] || compgen -G "$STAGED_PLUGINS/*.dylib.sig" >/dev/null; then
        CMS_ENFORCEMENT=1
        [[ -f "$STAGED_POLICY" ]] || {
            echo "ERROR: plugin CMS sidecars require a verified signing policy" >&2; exit 1; }
        [[ -n "$PLUGIN_TRUST_BUNDLE" && -f "$PLUGIN_TRUST_BUNDLE" ]] || {
            echo "ERROR: plugin CMS sidecars require --plugin-trust-bundle for final-byte verification" >&2; exit 1; }
        for plugin in "$STAGED_PLUGINS"/*.dylib; do
            [[ -f "$plugin" ]] || continue
            [[ -f "$plugin.sig" ]] || {
                echo "ERROR: all external plugins must have CMS sidecars when signing policy is present" >&2; exit 1; }
        done
    fi
    # The LaunchAgent that starts the helper names the bundle's copy, in the place the loose lane stages it.
    install -d "${STAGING}/Library/LaunchAgents"
    install -m 644 "$SCRIPT_DIR/com.yuzu.session-helper.plist" \
        "${STAGING}/Library/LaunchAgents/.com.yuzu.session-helper.incoming.plist"
    /usr/libexec/PlistBuddy -c 'Set :ProgramArguments:0 /Library/Application Support/YuzuAgent/YuzuAgent.app/Contents/MacOS/yuzu-session-helper' \
        "${STAGING}/Library/LaunchAgents/.com.yuzu.session-helper.incoming.plist"
    python3 "$SCRIPT_DIR/generate-launchd-plist.py" --source "$SCRIPT_DIR/com.yuzu.agent.plist" \
        --output "${STAGING}/Library/LaunchDaemons/.com.yuzu.agent.incoming.plist" \
        --bundle-executable "/Library/Application Support/YuzuAgent/YuzuAgent.app/Contents/MacOS/yuzu-agent" \
        ${POLICY_ARGS[@]+"${POLICY_ARGS[@]}"}  # bash 3.2: a bare empty "${a[@]}" trips set -u
    for plugin in "$STAGED_PLUGINS"/*.dylib; do
        [[ -f "$plugin" ]] || continue
        codesign --verify --strict --verbose=2 "$plugin"
        if [[ "$CMS_ENFORCEMENT" == 1 ]]; then
            "$STAGED_APP/Contents/MacOS/yuzu-agent" --verify-plugin-signature "$plugin" \
                --plugin-trust-bundle "$PLUGIN_TRUST_BUNDLE"
        fi
        record_plugin "$plugin"
        PLUGIN_COUNT=$((PLUGIN_COUNT + 1))
    done
    [[ "$PLUGIN_COUNT" -gt 0 ]] || { echo "ERROR: bundle has no external plugins" >&2; exit 1; }
else
    AGENT_BIN="$BIN_DIR/yuzu-agent"
    [[ -f "$AGENT_BIN" ]] || AGENT_BIN="$BIN_DIR/agents/core/yuzu-agent"
    [[ -f "$AGENT_BIN" ]] || { echo "ERROR: yuzu-agent not found in $BIN_DIR" >&2; exit 1; }
    install -d "${STAGING}/usr/local/bin"
    install -m 755 "$AGENT_BIN" "${STAGING}/usr/local/bin/.yuzu-agent.incoming"
    record_loose_binary "${STAGING}/usr/local/bin/.yuzu-agent.incoming" yuzu-agent
    CORE_LIB=""
    for candidate in "$BIN_DIR/libyuzu_agent_core.dylib" "$BIN_DIR/agents/core/libyuzu_agent_core.dylib"; do
        [[ -f "$candidate" ]] || continue
        CORE_LIB="$candidate"
        break
    done
    # yuzu-agent links the shared core (agents/core/meson.build), so a package
    # without it installs an agent that cannot start (PR #4482 review,
    # FortitudeEtc 2026-10-15). build-app.py refuses the same for the bundle.
    [[ -n "$CORE_LIB" ]] || { echo "ERROR: libyuzu_agent_core.dylib not found in $BIN_DIR" >&2; exit 1; }
    # Beside the binary, not in /usr/local/lib (#5144): yuzu-agent loads
    # @rpath/libyuzu_agent_core.dylib and its only LC_RPATH is @loader_path/.
    install -m 755 "$CORE_LIB" "${STAGING}/usr/local/bin/.libyuzu_agent_core.incoming.dylib"
    record_loose_binary "${STAGING}/usr/local/bin/.libyuzu_agent_core.incoming.dylib" libyuzu_agent_core.dylib
    # The agent starts this per-user helper through its LaunchAgent when a call
    # needs the signed-in user, so a package without either file would install
    # an agent whose interaction actions can never reach a user: the build
    # refuses it, as it refuses a missing core library.
    SESSION_HELPER=""
    for candidate in "$BIN_DIR/yuzu-session-helper" "$BIN_DIR/agents/core/yuzu-session-helper"; do
        [[ -f "$candidate" ]] || continue
        SESSION_HELPER="$candidate"
        break
    done
    [[ -n "$SESSION_HELPER" ]] || { echo "ERROR: yuzu-session-helper not found in $BIN_DIR" >&2; exit 1; }
    install -m 755 "$SESSION_HELPER" "${STAGING}/usr/local/bin/.yuzu-session-helper.incoming"
    record_loose_binary "${STAGING}/usr/local/bin/.yuzu-session-helper.incoming" yuzu-session-helper
    install -d "${STAGING}/Library/LaunchAgents"
    install -m 644 "$SCRIPT_DIR/com.yuzu.session-helper.plist" \
        "${STAGING}/Library/LaunchAgents/.com.yuzu.session-helper.incoming.plist"
    if [[ -d "$BIN_DIR/plugins" ]]; then
        for plugin in "$BIN_DIR/plugins"/*.dylib; do
            [[ -f "$plugin" ]] || continue
            stage_loose_plugin "$plugin"
        done
    fi
    if [[ "$PLUGIN_COUNT" -eq 0 && -d "$BIN_DIR/agents/plugins" ]]; then
        while IFS= read -r -d '' plugin; do
            stage_loose_plugin "$plugin"
        done < <(find "$BIN_DIR/agents/plugins" -type f -name '*.dylib' -print0)
    fi
    # An Objective-C++ target the native file's link flags do not reach carries the SDK's minos, and a
    # binary that does not load on the project's floor must not ship: check every staged Mach-O.
    MINOS_CHECK=("${STAGING}/usr/local/bin/.yuzu-agent.incoming"
                 "${STAGING}/usr/local/bin/.libyuzu_agent_core.incoming.dylib"
                 "${STAGING}/usr/local/bin/.yuzu-session-helper.incoming")
    for staged_plugin in "${STAGING}/usr/local/lib/yuzu/.plugins.incoming"/*.dylib; do
        [[ -f "$staged_plugin" ]] && MINOS_CHECK+=("$staged_plugin")
    done
    python3 "$SCRIPT_DIR/build-app.py" --check-deployment-target "${MINOS_CHECK[@]}"
    install -d "${STAGING}/Library/LaunchDaemons"
    install -m 644 "$SCRIPT_DIR/com.yuzu.agent.plist" "${STAGING}/Library/LaunchDaemons/.com.yuzu.agent.incoming.plist"
fi

install -d "${STAGING}/Library/LaunchDaemons" "${STAGING}/Library/Application Support/YuzuAgent" "${STAGING}/Library/Logs/Yuzu"
install -m 755 "$SCRIPT_DIR/uninstall.sh" "${STAGING}/usr/local/lib/yuzu/uninstall.sh"
printf '%s\n' "$PACKAGE_MODE" > "${STAGING}/usr/local/lib/yuzu/.package-mode.incoming"
# preinstall runs before the payload exists, so it learns what this package
# delivers from its Scripts directory: the lane, whether any plugin is unsigned,
# and the plugin list. Every check that needs only these runs there, before
# Installer changes anything on disk (PR #4482 governance rd-n2).
UNSIGNED_PLUGINS=0
for plugin in "${STAGING}/usr/local/lib/yuzu/.plugins.incoming"/*.dylib; do
    [[ -f "$plugin" ]] || continue
    [[ -f "$plugin.sig" ]] || UNSIGNED_PLUGINS=1
done
printf 'mode=%s\nunsigned_plugins=%s\n' "$PACKAGE_MODE" "$UNSIGNED_PLUGINS" > "$SCRIPTS/package-info"
install -m 644 "${STAGING}/usr/local/lib/yuzu/.package-files.incoming" "$SCRIPTS/package-files.list"

ARCHES="$(lipo -archs "$AGENT_BIN")"
case "$ARCHES" in
    arm64) ARCH="arm64" ;;
    x86_64) ARCH="x86_64" ;;
    *) echo "ERROR: package must contain one supported architecture, got: $ARCHES" >&2; exit 1 ;;
esac
COMPONENT_PKG="$COMPONENT_DIR/yuzu-agent-component.pkg"
pkgbuild --root "$STAGING" --identifier "$IDENTIFIER" --version "$VERSION" --scripts "$SCRIPTS" --install-location / "$COMPONENT_PKG"
mkdir -p "$OUTPUT_DIR"
PRODUCT_PKG="$OUTPUT_DIR/YuzuAgent-${VERSION}-macos-${ARCH}.pkg"
DIST_XML="$COMPONENT_DIR/distribution.xml"
cat > "$DIST_XML" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2"><title>Yuzu Agent ${VERSION}</title><organization>${IDENTIFIER}</organization><domains enable_localSystem="true"/><options customize="never" require-scripts="true" rootVolumeOnly="true"/><volume-check><allowed-os-versions><os-version min="13.3"/></allowed-os-versions></volume-check><choices-outline><line choice="default"><line choice="${IDENTIFIER}"/></line></choices-outline><choice id="default"/><choice id="${IDENTIFIER}" visible="false"><pkg-ref id="${IDENTIFIER}"/></choice><pkg-ref id="${IDENTIFIER}" version="${VERSION}" onConclusion="none">yuzu-agent-component.pkg</pkg-ref></installer-gui-script>
XML
# Remove any earlier artifact first, so the existence check below proves THIS run wrote it.
rm -f "$PRODUCT_PKG"
productbuild --distribution "$DIST_XML" --package-path "$COMPONENT_DIR" "$PRODUCT_PKG"
[[ -f "$PRODUCT_PKG" ]] || {
    echo "ERROR: productbuild reported success but did not write $PRODUCT_PKG" >&2; exit 1; }
BUILD_COMPLETED=1
echo "Built $PACKAGE_MODE package: $PRODUCT_PKG"
