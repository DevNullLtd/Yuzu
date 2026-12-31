#!/usr/bin/env bash
#
# Live capability check of the SHIPPED agent systemd unit (deploy/systemd/yuzu-agent.service).
# Needs no server and no Postgres, but needs systemd as PID 1 and root (or passwordless sudo).
#
# WHY THIS EXISTS
# ---------------
# The unit grants the agent CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE and CAP_PERFMON as ambient capabilities and
# blocks ptrace, process_vm_writev and pidfd_getfd (ADR-3009), the agent clears its inheritable
# and ambient sets at start so exec'd children do not inherit them, and a root ExecStartPre
# helper copies the DMI tables into the agent's state directory. None of that can be seen from a
# unit test: a typo in a directive name, a missing NoNewPrivileges, or a removed
# clear_child_capabilities() call all leave every compile and unit suite green. This script
# installs the shipped unit file under unique runtime names and reads the kernel's view
# (/proc/<pid>/status) of what a process really holds. The shipped file is compared byte for byte
# to a verbatim copy; the unit that runs differs from it in its Wants= and After= lines only,
# which name the salted broker socket instead of the real yuzu-fw-snapshot.socket.
#
# WHAT IS ASSERTED
# ----------------
#   shipped files (static):
#     * the unit's helper path is the path build-deb.sh and yuzu-agent.spec install the helper
#       to (with its mode); the test drop-ins run the unit's own two ExecStartPre lines
#   control unit (a plain shell child, oneshot):
#     * CapAmb = CapEff = CapBnd = 0x4000080004, NoNewPrivs = 1 and Seccomp = 2   (positive control:
#       proves the "child holds nothing" assertions below can fail)
#     * readlink of /proc/1/exe (another account's process) succeeds
#     * ptrace (invalid request on pid 0), process_vm_writev (its own pid, no iovecs) and
#       pidfd_getfd (descriptor -1, by number) all answer EPERM
#     * a 1-byte read of the 0400 DMI serial file succeeds (when the file exists)
#     * snapshot success over a pre-existing loose directory with a stale dmi.tmp (0755 -> 0700,
#       files 0600, byte-identical to the source, no dmi.tmp left)
#     * snapshot refresh with a partial source removes the pair (all-or-none, never stale)
#     * the five documented opt-outs (taken verbatim from docs/user-manual/upgrading.md): the
#       file-only one leaves CapAmb = CapEff = CapBnd = 0x4, the cross-account readlink fails
#       and the block stays; the block-removal one gives Seccomp = 0, the three probes answer
#       ESRCH, 0 and EBADF (ENOSYS before Linux 5.6) and the capabilities are unchanged; the
#       capability-only one drops all three capabilities and still publishes the snapshot; the
#       capability-and-snapshot one drops all three capabilities and removes the snapshot
#     * an operator drop-in that sets only an allow list (SystemCallFilter=@system-service) merges
#       with the shipped deny list instead of replacing it: one WARN line for each of the three
#       calls that stops answering EPERM (a warning, never a failure: what the merge leaves blocked
#       is the host's systemd to define); the reset recipe printed in the upgrading guide, taken
#       verbatim, leaves Seccomp = 2 and all three calls answering EPERM
#     * the snapshot helper, run directly: no arguments, a state dir the account cannot write,
#       and a non-regular source each exit 0 with a stderr diagnostic and publish nothing
#   agent unit (the real binary):
#     * CapEff = CapPrm = CapBnd = 0x4000080004 exactly, NoNewPrivs = 1, Seccomp = 2
#     * every thread has CapInh = CapAmb = 0 once plugins have loaded
#     * the startup log line reports the same effective mask as /proc
#     * with capset denied by seccomp (SystemCallFilter=~capset, merged with the shipped deny
#       list) the agent refuses to start:
#       exit 1 (EXIT_FAILURE), the exact refusal line, no plugin loaded (the fail-closed path)
#     * the real firmware tables, when the host has them, are copied byte-identically; on a
#       host with none, a stale snapshot is removed and the agent still starts
#   read-only firewall snapshot broker (the shipped yuzu-fw-snapshot.socket, the template
#   yuzu-fw-snapshot@.service and the script, docs/adr/3007-os-activated-read-helpers.md):
#     * the two shipped units are installed byte-for-byte under salted names with path-only
#       drop-ins (the socket path and the script path are the only overrides; the script is
#       staged in $run_dir, never under /usr/share), and the run dies if a rewritten line still
#       names a real path
#     * the script's path is the path build-deb.sh and yuzu-agent.spec install it to (with its mode)
#     * a client run as the yuzu-agent account connects, sends junk bytes (which nothing reads) and
#       reads to the end: the reply starts `== nft -a list ruleset`, ends `== end`, is at most
#       4 MiB and its nft section is not `[failed]` when /usr/sbin/nft exists; a connection reset
#       counts only after the end line arrived. Section names and byte counts are printed, never
#       the ruleset (CI logs are public)
#     * a control copy of the template whose ExecStart prints /proc/self/status shows the sandbox
#       the shipped service has: CapBnd = CapEff = 0x3000 (CAP_NET_ADMIN, CAP_NET_RAW),
#       NoNewPrivs = 0 (the service deliberately does not set it: with SELinux enforcing the exec
#       of nft under it was a denied nnp_transition, see the unit) with Seccomp = 2 (the system
#       call filter is installed without it)
#     * an account outside the socket's group cannot connect (EACCES), and the socket file is
#       root:yuzu-agent 0660
#     * the units that run name the salted broker socket in Wants= and After= (a rewrite of those
#       two lines of a copy), so the real yuzu-fw-snapshot.socket is never pulled in and a host
#       that has the package installed, or a concurrent run, is not disturbed; its state is
#       checked unchanged at the end
#
# NOT RUN, AND WHY. No child process is exec'd by the agent here: the check is server-less, so
# no instruction can be dispatched to make it spawn one. A child's capabilities follow from the
# per-thread CapInh = CapAmb = 0 assertion by the kernel rule (capabilities(7)): a non-root exec
# of a file without file capabilities gives P' = (I & F_I) | A' = 0. What a host binary carrying
# file capabilities holds is a recorded measurement (ADR-3009), not an assertion here. The
# EINVAL branch of clear_child_capabilities (a kernel without ambient capability support) cannot
# be injected by a unit setting and is covered by reading only.
#
# The test drop-ins override paths (and, for the refusal case, the seccomp filter and log file)
# only. A guard asserts the path drop-ins contain no User/Group/NoNewPrivileges/Capability/
# Protect/Private/SystemCall directive (and, for the broker units, no Restrict/System/IPAddress/
# Memory/Lock/Accept/Socket/MaxConn/Runtime/Tasks directive: the one ListenStream path is the only
# socket override), so the shipped hardening is what runs.
#
# This prints PASS/FAIL lines and capability hex only. It never prints firmware bytes or
# serial numbers (CI logs are public).
#
# Inputs (mirroring agent-shutdown-smoke.sh):
#   YUZU_AGENT_BIN      agent binary           (default build-linux/agents/core/yuzu-agent)
#   YUZU_PLUGIN_DIR     built plugins          (default build-linux/agents/plugins)
#   YUZU_AGENT_LIB_DIR  dir holding libyuzu_agent_core.so (default: found under the build dir)
#
# Exit: 0 all passed, 1 a check failed, 77 skipped (local runs only; in CI a missing
# precondition is a FAIL, never a skip).

set -euo pipefail

AGENT=${YUZU_AGENT_BIN:-build-linux/agents/core/yuzu-agent}
PLUGINS=${YUZU_PLUGIN_DIR:-build-linux/agents/plugins}
REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
UNIT_FILE=$REPO_ROOT/deploy/systemd/yuzu-agent.service
HELPER=$REPO_ROOT/deploy/systemd/yuzu-agent-dmi-snapshot.sh
UPGRADING_DOC=$REPO_ROOT/docs/user-manual/upgrading.md
DEB_SCRIPT=$REPO_ROOT/deploy/packaging/debian/build-deb.sh
RPM_SPEC=$REPO_ROOT/deploy/packaging/rpm/yuzu-agent.spec
SNAP_SOCKET_FILE=$REPO_ROOT/deploy/systemd/yuzu-fw-snapshot.socket
SNAP_SERVICE_FILE=$REPO_ROOT/deploy/systemd/yuzu-fw-snapshot@.service
SNAP_SCRIPT=$REPO_ROOT/deploy/systemd/yuzu-fw-snapshot.sh
REAL_SNAP_SOCKET=yuzu-fw-snapshot.socket
CAP_AGENT=0000004000080004      # CAP_DAC_READ_SEARCH | CAP_SYS_PTRACE | CAP_PERFMON
CAP_FILE_ONLY=0000000000000004
CAP_NO_PERFMON=0000000000080004
CAP_NONE=0000000000000000
SVC_USER=yuzu-agent

precondition() {
    if [[ -n ${GITHUB_ACTIONS:-} ]]; then
        echo "FAIL: precondition not met: $1" >&2
        exit 1
    fi
    echo "SKIP: $1"
    exit 77
}

[[ $(uname -s) == Linux ]] || precondition "not Linux"
[[ -d /run/systemd/system ]] || precondition "systemd is not PID 1"
SUDO=()
if [[ $(id -u) -ne 0 ]]; then
    SUDO=(sudo -n)
    sudo -n true 2>/dev/null || precondition "passwordless sudo is required"
fi
as_root() { ${SUDO[@]+"${SUDO[@]}"} "$@"; }

[[ -x $AGENT ]] || { echo "FAIL: agent binary not found or not executable: $AGENT" >&2; exit 1; }
[[ -d $PLUGINS ]] || { echo "FAIL: plugin dir not found: $PLUGINS" >&2; exit 1; }
for f in "$UNIT_FILE" "$HELPER" "$UPGRADING_DOC" "$DEB_SCRIPT" "$RPM_SPEC" \
         "$SNAP_SOCKET_FILE" "$SNAP_SERVICE_FILE" "$SNAP_SCRIPT"; do
    [[ -f $f ]] || { echo "FAIL: missing input file: $f" >&2; exit 1; }
done

# The library itself only: meson also writes libyuzu_agent_core.so.p/libyuzu_agent_core.so.symbols,
# a regular file that a bare 'libyuzu_agent_core.so*' glob matches, and 'find -quit' can return it
# before the library (the agent then fails to load in the unit).
lib_match=( -name libyuzu_agent_core.so \( -type f -o -type l \) )
LIB_DIR=${YUZU_AGENT_LIB_DIR:-}
if [[ -z $LIB_DIR ]]; then
    build_root=${AGENT%/agents/core/*}
    found=$(find "$build_root" "${lib_match[@]}" -print -quit 2>/dev/null || true)
    [[ -n $found ]] && LIB_DIR=$(dirname "$found")
fi
[[ -n $LIB_DIR ]] || { echo "FAIL: libyuzu_agent_core.so not found; set YUZU_AGENT_LIB_DIR" >&2; exit 1; }

# The real broker socket, if the package is installed, is never pulled in: the units that run name
# the salted socket in Wants= and After=. Its state is recorded here and checked unchanged at the end
# (and cleanup stops it only if this run somehow started it).
if as_root systemctl is-active --quiet "$REAL_SNAP_SOCKET" 2>/dev/null; then
    real_snap_was_active=1
else
    real_snap_was_active=0
fi

# Unique names so concurrent runners on one box never collide (shared-identity CI pools).
id=$(printf 'yuzu-capcheck-%s-%s-%s' "${GITHUB_RUN_ID:-local}" "${RUNNER_NAME:-host}" "$$" |
         tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9-' '-')
ctl="$id-ctl"
snap="$id-fwsnap"       # the shipped broker units, salted, running the shipped script
snapctl="$id-fwctl"     # a control copy of the broker service whose ExecStart prints its own status
run_dir=/run/$id
sysd=/run/systemd/system

cleanup() {
    local rc=$?
    set +e
    if [[ -n $id ]]; then
        as_root systemctl stop "$id.service" "$ctl.service" >/dev/null 2>&1
        # The salted broker sockets first (so no new instance starts), then their instances.
        as_root systemctl stop "$snap.socket" "$snapctl.socket" >/dev/null 2>&1
        as_root systemctl stop "$snap@*.service" "$snapctl@*.service" >/dev/null 2>&1
        as_root rm -rf "$sysd/$id.service" "$sysd/$id.service.d" \
                       "$sysd/$ctl.service" "$sysd/$ctl.service.d" \
                       "$sysd/$snap.socket" "$sysd/$snap.socket.d" "$sysd/$snap@.service" "$sysd/$snap@.service.d" \
                       "$sysd/$snapctl.socket" "$sysd/$snapctl.socket.d" "$sysd/$snapctl@.service" "$sysd/$snapctl@.service.d"
        as_root systemctl daemon-reload >/dev/null 2>&1
        as_root systemctl reset-failed "$id.service" "$ctl.service" "$snap.socket" "$snapctl.socket" >/dev/null 2>&1
        # The real broker socket is left as it was found: stopped only if this run started it.
        if [[ ${real_snap_was_active:-1} -eq 0 ]] &&
           as_root systemctl is-active --quiet "$REAL_SNAP_SOCKET" >/dev/null 2>&1; then
            as_root systemctl stop "$REAL_SNAP_SOCKET" >/dev/null 2>&1
        fi
        as_root rm -rf "$run_dir" "/var/lib/$id" "/var/lib/$ctl"
    fi
    exit $rc
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

FAILS=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; FAILS=$((FAILS + 1)); }
eq() { if [[ $2 == "$3" ]]; then pass "$1 ($2)"; else fail "$1 (got '$2', want '$3')"; fi; }
absent() { if as_root test -e "$2"; then fail "$1 (present)"; else pass "$1"; fi; }

# --- the shipped unit's ExecStartPre lines, and where the packages install the helper ------
# The test drop-ins run the SHIPPED ExecStartPre lines, so a typo in their flags, interpreter,
# helper path or arguments fails here instead of passing CI: only the two paths are substituted.
die() { echo "FAIL: $1" >&2; exit 1; }
[[ $(grep -c '^ExecStartPre=' "$UNIT_FILE" || true) -eq 2 ]] ||
    die "the shipped unit must have exactly two ExecStartPre lines (pre-clean, then helper)"
shipped_clean=$(grep '^ExecStartPre=' "$UNIT_FILE" | sed -n 1p)
shipped_helper=$(grep '^ExecStartPre=' "$UNIT_FILE" | sed -n 2p)
sub_paths() { sed -e "s|/var/lib/yuzu-agent|/var/lib/$1|g" -e "s|/usr/share/yuzu/scripts/|$run_dir/|g"; }
pre_clean() { printf '%s\n' "$shipped_clean" | sub_paths "$1"; }
pre_helper() { printf '%s\n' "$shipped_helper" | sub_paths "$1"; }
for u in "$id" "$ctl"; do
    [[ $(pre_clean "$u") == *"/var/lib/$u/dmi"* && $(pre_helper "$u") == *" $run_dir/yuzu-agent-dmi-snapshot.sh /var/lib/$u "* ]] ||
        die "shipped ExecStartPre lines do not point at /var/lib/yuzu-agent and /usr/share/yuzu/scripts/; the test would run the real paths"
done

unit_helper=$(sed -n 's|^ExecStartPre=-+/bin/bash \([^ ]*\) .*|\1|p' "$UNIT_FILE")
rpm_helper="%{_datadir}${unit_helper#/usr/share}"
# Comment lines are dropped first, so a commented-out cp or chmod cannot keep this green.
deb_code=$(grep -v '^[[:space:]]*#' "$DEB_SCRIPT" || true)
deb_cp="deploy/systemd/${unit_helper##*/}\" \"\$PKG${unit_helper%/*}/\""
deb_chmod="chmod 0755 \"\$PKG$unit_helper\""
if [[ $unit_helper == /usr/share/*/yuzu-agent-dmi-snapshot.sh &&
      $deb_code == *"$deb_cp"* && $deb_code == *"$deb_chmod"* ]]; then
    pass "unit helper path ($unit_helper) is copied and installed 0755 by build-deb.sh"
else
    fail "unit helper path ('$unit_helper') is not copied and installed 0755 by build-deb.sh"
fi
if [[ $unit_helper == /usr/share/* ]] &&
   grep -qF "install -D -m 0755 %{_sourcedir}/${unit_helper##*/} %{buildroot}$rpm_helper" "$RPM_SPEC" &&
   grep -qxF "$rpm_helper" "$RPM_SPEC"; then
    pass "unit helper path ($unit_helper) is installed 0755 and listed by yuzu-agent.spec"
else
    fail "unit helper path ('$unit_helper') is not installed 0755 and listed by yuzu-agent.spec"
fi

# --- account and staging -----------------------------------------------------------------
command -v python3 >/dev/null || precondition "python3 is required for the control probe and the broker client"
getent passwd "$SVC_USER" >/dev/null ||
    as_root useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$SVC_USER" ||
    getent passwd "$SVC_USER" >/dev/null   # a concurrent runner may have created it first

# /tmp is unusable here: the unit sets PrivateTmp. /run/$id is root 0755 and readable by the account.
as_root install -d -m 0755 "$run_dir" "$run_dir/bin" "$run_dir/lib" "$run_dir/plugins" "$run_dir/src"
as_root install -m 0755 "$AGENT" "$run_dir/bin/yuzu-agent"
find "$LIB_DIR" -maxdepth 1 "${lib_match[@]}" -print0 |
    as_root xargs -0 -r install -m 0755 -t "$run_dir/lib"
# The name the agent links against (its NEEDED entry). Without it the unit fails to load the
# binary and every assertion that needs the real agent would otherwise be reached too late.
[[ -e $run_dir/lib/libyuzu_agent_core.so ]] ||
    { echo "FAIL: libyuzu_agent_core.so was not staged from '$LIB_DIR'; set YUZU_AGENT_LIB_DIR" >&2; exit 1; }
find "$PLUGINS" -name '*.so' -type f -print0 |
    as_root xargs -0 -r install -m 0755 -t "$run_dir/plugins"
as_root install -m 0755 "$HELPER" "$run_dir/yuzu-agent-dmi-snapshot.sh"

# Control program: records what a plain child of the unit holds. No '$' in the unit file itself.
as_root tee "$run_dir/ctl.sh" >/dev/null <<'EOF'
#!/bin/sh
d=$1
grep -E '^(Cap|NoNewPrivs|Seccomp)' /proc/self/status > "$d/status.txt"
readlink /proc/1/exe >/dev/null 2>&1   # pid 1 belongs to another account
echo $? > "$d/pid1_exe_rc"
python3 -I "${0%/*}/probe.py" > "$d/probes.txt" 2>&1
if [ -e /sys/class/dmi/id/product_serial ]; then
    head -c1 /sys/class/dmi/id/product_serial >/dev/null 2>&1
    echo $? > "$d/serial_rc"
fi
EOF
as_root chmod 0755 "$run_dir/ctl.sh"
# One line per blocked call. No argument names a real process or descriptor, so an unfiltered call
# changes nothing: it answers ESRCH, 0 and EBADF (ENOSYS before Linux 5.6, which has no pidfd_getfd).
# pidfd_getfd goes by number (438 on x86-64 and aarch64): glibc before 2.36 has no wrapper.
as_root tee "$run_dir/probe.py" >/dev/null <<'EOF'
import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
L = ctypes.c_long
libc.ptrace.restype = libc.process_vm_writev.restype = libc.syscall.restype = L
def show(name, rc):
    e = ctypes.get_errno()
    print("%s=%s" % (name, rc if rc >= 0 else errno.errorcode.get(e, e)))
show("ptrace", libc.ptrace(9999, 0, None, None))
show("process_vm_writev", libc.process_vm_writev(os.getpid(), None, L(0), None, L(0), L(0)))
show("pidfd_getfd", libc.syscall(L(438), L(-1), L(0), L(0)))
EOF
as_root chmod 0644 "$run_dir/probe.py"

# The shipped unit, byte for byte, is kept for the comparison only. The two units that run are
# copies whose Wants= and After= name the salted broker socket, never the real one.
as_root install -m 0644 "$UNIT_FILE" "$run_dir/shipped-yuzu-agent.service"
for u in "$id" "$ctl"; do
    own_socket=$snap.socket
    [[ $u == "$ctl" ]] && own_socket=$snapctl.socket
    sed -E "s/^(Wants|After)=yuzu-fw-snapshot\.socket\$/\1=$own_socket/" "$UNIT_FILE" |
        as_root tee "$sysd/$u.service" >/dev/null
    as_root chmod 0644 "$sysd/$u.service"
    # The running unit differs from the shipped file in its Wants= and After= lines and nothing else.
    # This is fatal and runs before any unit starts: a production-socket dependency that the rewrite
    # missed (a changed line form, a new Requires=) would pull the real broker socket in.
    unit_diff=$(diff "$UNIT_FILE" <(as_root cat "$sysd/$u.service") | grep -E '^[<>]' | sort || true)
    want_diff=$(printf '%s\n' "< Wants=yuzu-fw-snapshot.socket" "< After=yuzu-fw-snapshot.socket" \
                    "> Wants=$own_socket" "> After=$own_socket" | sort)
    [[ $unit_diff == "$want_diff" ]] ||
        die "running unit $u differs from the shipped unit beyond Wants= and After= ($unit_diff)"
    if as_root grep -Eq '^[A-Za-z]+=.*yuzu-fw-snapshot\.socket' "$sysd/$u.service"; then
        die "running unit $u still names the real yuzu-fw-snapshot.socket in a directive"
    fi
    pass "running unit $u differs from the shipped unit in Wants= and After= only ($own_socket)"
done
as_root install -d -m 0755 "$sysd/$id.service.d" "$sysd/$ctl.service.d"

# Path-only drop-ins. The agent's snapshot source is the real /sys (helper SRC omitted); the
# control unit's is the fixture dir.
as_root tee "$sysd/$id.service.d/00-capcheck-paths.conf" >/dev/null <<EOF
[Service]
ExecStart=
ExecStart=$run_dir/bin/yuzu-agent --server 127.0.0.1:1 --no-tls --data-dir /var/lib/$id --plugin-dir $run_dir/plugins
ExecStartPre=
$(pre_clean "$id")
$(pre_helper "$id")
StateDirectory=
StateDirectory=$id
WorkingDirectory=/var/lib/$id
ReadWritePaths=
Environment=LD_LIBRARY_PATH=$run_dir/lib
StandardOutput=file:$run_dir/agent.log
StandardError=file:$run_dir/agent.log
Restart=no
EOF
as_root tee "$sysd/$ctl.service.d/00-capcheck-paths.conf" >/dev/null <<EOF
[Service]
Type=oneshot
ExecStart=
ExecStart=/bin/sh $run_dir/ctl.sh /var/lib/$ctl
ExecStartPre=
$(pre_clean "$ctl")
$(pre_helper "$ctl") $run_dir/src
StateDirectory=
StateDirectory=$ctl
WorkingDirectory=/var/lib/$ctl
ReadWritePaths=
StandardOutput=file:$run_dir/ctl.log
StandardError=file:$run_dir/ctl.log
Restart=no
EOF
as_root systemctl daemon-reload

# Guard: the test drop-ins must not touch the hardening under test.
for u in "$id" "$ctl"; do
    if as_root grep -Eqi '^(User|Group|NoNewPrivileges|Capabilit|Ambient|Protect|Private|SystemCall)' \
            "$sysd/$u.service.d/00-capcheck-paths.conf"; then
        fail "drop-in guard: $u path drop-in overrides hardening"
    else
        pass "drop-in guard: $u path drop-in overrides paths only"
    fi
done
if as_root cmp -s "$UNIT_FILE" "$run_dir/shipped-yuzu-agent.service"; then
    pass "shipped unit copy is verbatim"
else
    fail "shipped unit copy is verbatim"
fi

# --- helpers -----------------------------------------------------------------------------
ctl_state=/var/lib/$ctl
write_fixtures() {
    head -c 4096 /dev/urandom | as_root tee "$run_dir/src/DMI" >/dev/null
    head -c 32 /dev/urandom | as_root tee "$run_dir/src/smbios_entry_point" >/dev/null
}
seed_stale() { # $1 = state dir; leaves a loose 0755 dmi/ with a stale file and a stale dmi.tmp (interrupted staging)
    as_root install -d -o "$SVC_USER" -g "$SVC_USER" -m 0755 "$1" "$1/dmi" "$1/dmi.tmp"
    printf 'stale' | as_root tee "$1/dmi/DMI" >/dev/null
    as_root chown "$SVC_USER:$SVC_USER" "$1/dmi/DMI"
}
start_ctl() {
    as_root rm -f "$ctl_state/status.txt" "$ctl_state/serial_rc" "$ctl_state/pid1_exe_rc" "$ctl_state/probes.txt"
    # The shipped unit rate-limits starts (StartLimitBurst=5 per 300s); this runs more than 5.
    as_root systemctl reset-failed "$ctl.service" >/dev/null 2>&1 || true
    as_root systemctl start "$ctl.service" || fail "control unit failed to start"
}
ctl_field() { as_root cat "$ctl_state/status.txt" 2>/dev/null | awk -v k="$1:" '$1 == k {print $2}'; }
pid1_exe_rc() { as_root cat "$ctl_state/pid1_exe_rc" 2>/dev/null || echo missing; }
ctl_probe() { as_root cat "$ctl_state/probes.txt" 2>/dev/null | sed -n "s/^$1=//p"; }
check_blocked() { # $1 = label: the shipped block answers EPERM for each of the three calls
    local c
    for c in ptrace process_vm_writev pidfd_getfd; do
        eq "$1: $c is blocked" "$(ctl_probe "$c")" "EPERM"
    done
}
perm() { as_root stat -c '%a %U' "$1" 2>/dev/null || echo "missing"; }
check_snapshot_published() { # $1 = label; dmi/ holds both fixtures, owned and moded as documented
    eq "$1: dmi/ owner and mode" "$(perm "$ctl_state/dmi")" "700 $SVC_USER"
    for n in DMI smbios_entry_point; do
        eq "$1: $n owner and mode" "$(perm "$ctl_state/dmi/$n")" "600 $SVC_USER"
        if as_root cmp -s "$run_dir/src/$n" "$ctl_state/dmi/$n"; then
            pass "$1: $n identical to source"
        else
            fail "$1: $n identical to source"
        fi
    done
    absent "$1: dmi.tmp is absent" "$ctl_state/dmi.tmp"
}
# ini_block NEED LACK: the first ```ini block of the upgrading guide that contains NEED and does not
# match the extended regular expression LACK (LACK empty = no exclusion), verbatim apart from leading
# indentation.
ini_block() {
    awk -v need="$1" -v lack="$2" '
        /^[[:space:]]*```ini/ {inblk = 1; blk = ""; next}
        /^[[:space:]]*```/    {if (inblk && index(blk, need) && (lack == "" || blk !~ lack)) {printf "%s", blk; exit} inblk = 0; next}
        inblk                 {sub(/^[[:space:]]+/, ""); blk = blk $0 "\n"}
    ' "$UPGRADING_DOC"
}
apply_optout() { # $1 = ini text from the guide; its state paths are pointed at the control unit's
    printf '%s\n' "${1//\/var\/lib\/yuzu-agent/\/var\/lib\/$ctl}" |
        as_root tee "$sysd/$ctl.service.d/50-optout.conf" >/dev/null
    as_root systemctl daemon-reload
}
remove_optout() {
    as_root rm -f "$sysd/$ctl.service.d/50-optout.conf"
    as_root systemctl daemon-reload
}

# --- (i) positive control ----------------------------------------------------------------
start_ctl
eq "control: CapAmb" "$(ctl_field CapAmb)" "$CAP_AGENT"
eq "control: CapEff" "$(ctl_field CapEff)" "$CAP_AGENT"
eq "control: CapBnd" "$(ctl_field CapBnd)" "$CAP_AGENT"
eq "control: NoNewPrivs" "$(ctl_field NoNewPrivs)" "1"
eq "control: Seccomp (filter)" "$(ctl_field Seccomp)" "2"
eq "control: readlink of /proc/1/exe (another account) exit code" "$(pid1_exe_rc)" "0"
check_blocked "control"
if [[ -e /sys/class/dmi/id/product_serial ]]; then
    eq "control: 1-byte read of the 0400 DMI serial file exit code" \
       "$(as_root cat "$ctl_state/serial_rc" 2>/dev/null || echo missing)" "0"
else
    echo "NOTE: no /sys/class/dmi/id/product_serial on this host; serial-read control not run"
fi

# --- (ii) snapshot success over a loose directory and a stale dmi.tmp --------------------
write_fixtures
seed_stale "$ctl_state"
start_ctl
check_snapshot_published "snapshot"

# --- (iii) refresh with a partial source removes the existing pair -----------------------
as_root rm -f "$run_dir/src/DMI"
start_ctl
absent "partial source: dmi/ removed (all-or-none)" "$ctl_state/dmi"
absent "partial source: dmi.tmp removed" "$ctl_state/dmi.tmp"

# --- (iv) the five documented opt-outs, taken verbatim from the upgrading guide ----------
# The file-only block drops CAP_SYS_PTRACE and CAP_PERFMON; the block-removal block lifts the system call
# filter alone. The capability-only block (AmbientCapabilities= alone) keeps the snapshot; the
# capability-and-snapshot block (the one with the rm -rf line) removes it.
optout_file_only=$(ini_block 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH' 'CAP_SYS_PTRACE|CAP_PERFMON')
optout_perfmon=$(ini_block 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE' '')
# The recipe block (the allow-list reset, printed before the opt-outs) also contains
# 'SystemCallFilter=', so the block-removal lookup excludes it by its '~ptrace' line.
optout_filter=$(ini_block 'SystemCallFilter=' '~ptrace')
optout_recipe=$(ini_block '~ptrace' '')
optout_cap=$(ini_block 'AmbientCapabilities=' 'rm -rf|CapabilityBoundingSet=')
optout_both=$(ini_block 'rm -rf' '')
if [[ $optout_cap == *'AmbientCapabilities='* ]]; then
    pass "capability-only opt-out text found in upgrading guide"
else
    fail "capability-only opt-out text found in upgrading guide"
fi
if [[ $optout_both == *'AmbientCapabilities='* && $optout_both == *'ExecStartPre=-/bin/rm -rf /var/lib/yuzu-agent/dmi'* ]]; then
    pass "capability-and-snapshot opt-out text found in upgrading guide"
else
    fail "capability-and-snapshot opt-out text found in upgrading guide"
fi

if [[ $optout_file_only == *'AmbientCapabilities=CAP_DAC_READ_SEARCH'* ]]; then
    pass "file-only opt-out text found in upgrading guide"
else
    fail "file-only opt-out text found in upgrading guide"
fi
if [[ $optout_filter == *'SystemCallFilter=' ]]; then   # $() drops the final newline
    pass "block-removal opt-out text found in upgrading guide"
else
    fail "block-removal opt-out text found in upgrading guide"
fi
if [[ $optout_recipe == *$'SystemCallFilter=\nSystemCallFilter=@system-service\nSystemCallFilter=~ptrace process_vm_writev pidfd_getfd' ]]; then
    pass "allow-list recipe text found in upgrading guide"
else
    fail "allow-list recipe text found in upgrading guide"
fi

apply_optout "$optout_file_only"
start_ctl
eq "file-only opt-out: CapAmb" "$(ctl_field CapAmb)" "$CAP_FILE_ONLY"
eq "file-only opt-out: CapEff" "$(ctl_field CapEff)" "$CAP_FILE_ONLY"
eq "file-only opt-out: CapBnd" "$(ctl_field CapBnd)" "$CAP_FILE_ONLY"
rc=$(pid1_exe_rc)
if [[ $rc =~ ^[0-9]+$ && $rc -ne 0 ]]; then
    pass "file-only opt-out: readlink of /proc/1/exe fails (exit $rc)"
else
    fail "file-only opt-out: readlink of /proc/1/exe did not fail (exit '$rc')"
fi
check_blocked "file-only opt-out"
remove_optout

apply_optout "$optout_perfmon"
start_ctl
eq "perfmon-only opt-out: CapAmb" "$(ctl_field CapAmb)" "$CAP_NO_PERFMON"
eq "perfmon-only opt-out: CapEff" "$(ctl_field CapEff)" "$CAP_NO_PERFMON"
eq "perfmon-only opt-out: CapBnd" "$(ctl_field CapBnd)" "$CAP_NO_PERFMON"
check_blocked "perfmon-only opt-out"
remove_optout

apply_optout "$optout_filter"
start_ctl
eq "block-removal opt-out: Seccomp" "$(ctl_field Seccomp)" "0"
eq "block-removal opt-out: CapAmb" "$(ctl_field CapAmb)" "$CAP_AGENT"
eq "block-removal opt-out: CapEff" "$(ctl_field CapEff)" "$CAP_AGENT"
eq "block-removal opt-out: CapBnd" "$(ctl_field CapBnd)" "$CAP_AGENT"
eq "block-removal opt-out: ptrace answers" "$(ctl_probe ptrace)" "ESRCH"
eq "block-removal opt-out: process_vm_writev answers" "$(ctl_probe process_vm_writev)" "0"
getfd=$(ctl_probe pidfd_getfd)
if [[ $getfd == EBADF || $getfd == ENOSYS ]]; then
    pass "block-removal opt-out: pidfd_getfd answers ($getfd)"
else
    fail "block-removal opt-out: pidfd_getfd (got '$getfd', want EBADF or ENOSYS)"
fi
remove_optout

# An operator's own allow list merges with the shipped deny list. Measured on systemd 259 the filter
# became `~pidfd_getfd ptrace`, so process_vm_writev stopped being blocked. What a merge leaves
# blocked belongs to the host's systemd, so this drop-in only WARNS, once per call that stops
# answering EPERM. The guide's recipe (reset, the allow list, the shipped line again) is asserted.
apply_optout $'[Service]\nSystemCallFilter=@system-service'
start_ctl
for call in ptrace process_vm_writev pidfd_getfd; do
    got=$(ctl_probe "$call")
    [[ $got == EPERM ]] ||
        echo "WARN: allow-list drop-in alone: $call answers '$got', not EPERM: the merged filter does not block it" \
             "on this host's systemd (docs/user-manual/upgrading.md, 'If you already have a SystemCallFilter= drop-in')"
done
remove_optout

apply_optout "$optout_recipe"
start_ctl
eq "allow-list recipe: Seccomp" "$(ctl_field Seccomp)" "2"
check_blocked "allow-list recipe"
remove_optout

apply_optout "$optout_cap"
write_fixtures
seed_stale "$ctl_state"
start_ctl
eq "capability-only opt-out: CapAmb" "$(ctl_field CapAmb)" "$CAP_NONE"
eq "capability-only opt-out: CapEff" "$(ctl_field CapEff)" "$CAP_NONE"
check_snapshot_published "capability-only opt-out snapshot"
remove_optout

apply_optout "$optout_both"
write_fixtures
seed_stale "$ctl_state"
start_ctl
eq "opt-out: CapAmb" "$(ctl_field CapAmb)" "$CAP_NONE"
eq "opt-out: CapEff" "$(ctl_field CapEff)" "$CAP_NONE"
absent "opt-out: existing snapshot removed" "$ctl_state/dmi"
remove_optout

# --- (v) the snapshot helper's failure states, run directly as root ----------------------
# Each exits 0 with one stderr diagnostic and publishes no dmi/ and no dmi.tmp.
helper_case() { # $1 = label, $2 = expected stderr fragment, $3.. = helper arguments
    local label=$1 want=$2 err rc=0
    shift 2
    err=$(as_root bash "$run_dir/yuzu-agent-dmi-snapshot.sh" "$@" 2>&1 >/dev/null) || rc=$?
    eq "$label: exit code" "$rc" "0"
    if [[ $err == *"$want"* ]]; then
        pass "$label: stderr diagnostic"
    else
        fail "$label: stderr diagnostic (got '${err:0:120}', want '$want')"
    fi
}
write_fixtures
helper_case "helper without arguments" "usage"

as_root install -d -m 0755 "$run_dir/st-ro"   # root-owned: the account cannot create dmi.tmp in it
helper_case "helper with an unwritable state dir" "cannot create" "$run_dir/st-ro" "$SVC_USER" "$run_dir/src"
absent "unwritable state dir: dmi/ not published" "$run_dir/st-ro/dmi"
absent "unwritable state dir: dmi.tmp not left" "$run_dir/st-ro/dmi.tmp"

as_root install -d -o "$SVC_USER" -g "$SVC_USER" -m 0755 "$run_dir/st-nr"
as_root install -d -m 0755 "$run_dir/src-nr" "$run_dir/src-nr/DMI"   # DMI is a directory
as_root install -m 0644 "$run_dir/src/smbios_entry_point" "$run_dir/src-nr/smbios_entry_point"
helper_case "helper with a non-regular source" "not a readable file" "$run_dir/st-nr" "$SVC_USER" "$run_dir/src-nr"
absent "non-regular source: dmi/ not published" "$run_dir/st-nr/dmi"
absent "non-regular source: dmi.tmp removed" "$run_dir/st-nr/dmi.tmp"

# The helper's own stale-pair removal. In the unit path the shipped pre-clean line runs before
# the helper, so only a direct run shows the helper cleaning up: seed a stale dmi/ and dmi.tmp
# in an agent-owned state dir and give it a source with DMI missing.
as_root install -d -m 0755 "$run_dir/src-part"
as_root install -m 0644 "$run_dir/src/smbios_entry_point" "$run_dir/src-part/smbios_entry_point"
seed_stale "$run_dir/st-stale"
helper_case "helper over a stale pair with a partial source" "not a readable file" "$run_dir/st-stale" "$SVC_USER" "$run_dir/src-part"
absent "stale pair, partial source: stale dmi/ removed" "$run_dir/st-stale/dmi"
absent "stale pair, partial source: stale dmi.tmp removed" "$run_dir/st-stale/dmi.tmp"

# --- agent unit: the real binary ---------------------------------------------------------
agent_state=/var/lib/$id
seed_stale "$agent_state"
if ! as_root systemctl start "$id.service"; then
    fail "agent unit failed to start"
fi

ready=0
for _ in $(seq 1 120); do
    if as_root grep -qiE 'Loaded .* plugin' "$run_dir/agent.log" 2>/dev/null; then ready=1; break; fi
    as_root systemctl is-active --quiet "$id.service" || break
    sleep 0.5
done
if [[ $ready -ne 1 ]]; then
    fail "agent never finished loading plugins within 60s"
    echo "--- agent log tail (startup only) ---" >&2
    as_root tail -n 20 "$run_dir/agent.log" 2>/dev/null | grep -viE 'serial|uuid' >&2 || true
else
    pid=$(as_root systemctl show -p MainPID --value "$id.service")
    if [[ -z $pid || $pid == 0 ]] || [[ ! -r /proc/$pid/status ]]; then
        fail "agent main process not found"
    else
        field() { awk -v k="$1:" '$1 == k {print $2}' "/proc/$pid/status"; }
        eq "agent: CapEff" "$(field CapEff)" "$CAP_AGENT"
        eq "agent: CapPrm" "$(field CapPrm)" "$CAP_AGENT"
        eq "agent: CapBnd" "$(field CapBnd)" "$CAP_AGENT"
        eq "agent: NoNewPrivs" "$(field NoNewPrivs)" "1"
        eq "agent: Seccomp (filter)" "$(field Seccomp)" "2"

        threads=0 bad=0
        for t in /proc/"$pid"/task/*/status; do
            # One read of the thread's status file: two opens could straddle the thread's
            # exit and count a healthy agent as an offender.
            st=$(cat "$t" 2>/dev/null) || continue   # thread exited while scanning
            inh=$(awk '$1 == "CapInh:" {print $2}' <<<"$st")
            amb=$(awk '$1 == "CapAmb:" {print $2}' <<<"$st")
            [[ -n $inh && -n $amb ]] || continue
            threads=$((threads + 1))
            if [[ $inh != "$CAP_NONE" || $amb != "$CAP_NONE" ]]; then
                bad=$((bad + 1))
                [[ $bad -le 3 ]] &&   # first few only; the summary below carries the count
                    echo "FAIL: thread $(basename "$(dirname "$t")") CapInh=$inh CapAmb=$amb" >&2
            fi
        done
        if [[ $threads -gt 0 && $bad -eq 0 ]]; then
            pass "agent: CapInh and CapAmb are 0 on all $threads threads"
        else
            fail "agent: CapInh/CapAmb not cleared (threads checked $threads, offenders $bad)"
        fi

        # The startup log line carries the effective mask the agent saw; it must equal /proc.
        cap_eff=$(field CapEff)
        logged=$(as_root sed -n 's/.*Linux capabilities: effective \(0x[0-9a-f]*\);.*/\1/p' \
                     "$run_dir/agent.log" 2>/dev/null | head -n 1)
        if [[ $logged =~ ^0x[0-9a-f]+$ && $cap_eff =~ ^[0-9a-f]{16}$ ]] &&
           [[ $((logged)) -eq $((16#$cap_eff)) ]]; then
            pass "agent: startup log reports the live effective mask ($logged)"
        else
            fail "agent: startup log line 'Linux capabilities: effective ...' (got '${logged:-none}') does not match CapEff $cap_eff"
        fi

        if [[ -e /sys/firmware/dmi/tables/DMI ]]; then
            for n in DMI smbios_entry_point; do
                if as_root cmp -s "/sys/firmware/dmi/tables/$n" "$agent_state/dmi/$n"; then
                    pass "real source: $n copied byte-identically"
                else
                    fail "real source: $n copied byte-identically"
                fi
                eq "real source: $n owner and mode" "$(perm "$agent_state/dmi/$n")" "600 $SVC_USER"
            done
            eq "real source: dmi/ owner and mode" "$(perm "$agent_state/dmi")" "700 $SVC_USER"
        else
            absent "no DMI on this host: stale snapshot removed" "$agent_state/dmi"
        fi
    fi
fi
as_root systemctl stop "$id.service" >/dev/null 2>&1 || true

# --- agent unit: fail-closed refusal -----------------------------------------------------
# Deny capset with a seccomp filter (systemd applies it last, just before execve, so its own
# capability setup is unaffected; the line merges with the shipped deny list). clear_child_capabilities() then fails and the agent must
# refuse to start rather than run with inheritable/ambient capabilities children could keep.
# Its own log file: file: does not truncate and agent.log holds the earlier run.
as_root tee "$sysd/$id.service.d/60-capset-deny.conf" >/dev/null <<EOF
[Service]
SystemCallFilter=~capset
SystemCallErrorNumber=EPERM
StandardOutput=file:$run_dir/refuse.log
StandardError=file:$run_dir/refuse.log
EOF
as_root systemctl daemon-reload
as_root systemctl reset-failed "$id.service" >/dev/null 2>&1 || true
as_root systemctl start "$id.service" >/dev/null 2>&1 || true   # simple unit: returns at fork
for _ in $(seq 1 60); do
    st=$(as_root systemctl show -p ActiveState --value "$id.service")
    [[ $st == active || $st == activating ]] || break
    sleep 0.5
done
st=$(as_root systemctl show -p ActiveState --value "$id.service")
status=$(as_root systemctl show -p ExecMainStatus --value "$id.service")
# Exactly 1 (main()'s EXIT_FAILURE): a loader failure is 127 and a crash is 128+signal, and
# neither is the agent refusing.
if [[ $st == failed && $status == 1 ]]; then
    pass "refusal: agent exited 1 when capset is denied"
else
    fail "refusal: agent did not fail when capset is denied (state '$st', exit status '$status')"
fi
if as_root grep -qxF 'yuzu-agent: cannot clear inheritable/ambient capabilities; refusing to start' \
        "$run_dir/refuse.log" 2>/dev/null; then
    pass "refusal: exact refusal line written"
else
    fail "refusal: exact refusal line written"
    as_root tail -n 5 "$run_dir/refuse.log" 2>/dev/null | grep -viE 'serial|uuid' >&2 || true
fi
if as_root grep -qiE 'Loaded .* plugin' "$run_dir/refuse.log" 2>/dev/null; then
    fail "refusal: a plugin loaded after the refusal"
else
    pass "refusal: no plugin loaded"
fi
as_root systemctl stop "$id.service" >/dev/null 2>&1 || true
as_root rm -f "$sysd/$id.service.d/60-capset-deny.conf"
as_root systemctl daemon-reload

# --- the read-only firewall snapshot broker ------------------------------------------------
# The SHIPPED socket and template units are installed byte-for-byte under salted names. The only
# overrides are paths: the socket path (so it never collides with a real broker) and the script
# path (the script is staged in $run_dir, never under /usr/share). The service's own sandbox and
# the socket's owner, group, mode, Accept= and MaxConnections= are the shipped ones.
snap_unit_exec=$(grep '^ExecStart=' "$SNAP_SERVICE_FILE" || true)
[[ $(printf '%s\n' "$snap_unit_exec" | grep -c .) -eq 1 ]] ||
    die "the shipped broker service must have exactly one ExecStart line"
snap_unit_script=$(sed -n 's|^ExecStart=/bin/sh \([^ ]*\)$|\1|p' "$SNAP_SERVICE_FILE")
snap_unit_listen=$(sed -n 's|^ListenStream=\(.*\)$|\1|p' "$SNAP_SOCKET_FILE")
[[ $snap_unit_script == /usr/share/*/yuzu-fw-snapshot.sh && $snap_unit_listen == /run/yuzu-fw-snapshot.sock ]] ||
    die "the shipped broker units do not name /usr/share/yuzu/scripts/yuzu-fw-snapshot.sh and /run/yuzu-fw-snapshot.sock"
snap_exec_rewritten=$(printf '%s\n' "$snap_unit_exec" | sub_paths "$ctl")
[[ $snap_exec_rewritten == "ExecStart=/bin/sh $run_dir/yuzu-fw-snapshot.sh" ]] ||
    die "the broker ExecStart line still names a real path after the path rewrite ('$snap_exec_rewritten'); the test would run the real script"

# The package installs the script where the unit runs it, with its mode (the dmi helper's check).
snap_rpm_script="%{_datadir}${snap_unit_script#/usr/share}"
snap_deb_cp="deploy/systemd/${snap_unit_script##*/}\" \"\$PKG${snap_unit_script%/*}/\""
snap_deb_chmod="chmod 0755 \"\$PKG$snap_unit_script\""
if [[ $deb_code == *"$snap_deb_cp"* && $deb_code == *"$snap_deb_chmod"* ]]; then
    pass "broker script path ($snap_unit_script) is copied and installed 0755 by build-deb.sh"
else
    fail "broker script path ('$snap_unit_script') is not copied and installed 0755 by build-deb.sh"
fi
if grep -qF "install -D -m 0755 %{_sourcedir}/${snap_unit_script##*/} %{buildroot}$snap_rpm_script" "$RPM_SPEC" &&
   grep -qxF "$snap_rpm_script" "$RPM_SPEC"; then
    pass "broker script path ($snap_unit_script) is installed 0755 and listed by yuzu-agent.spec"
else
    fail "broker script path ('$snap_unit_script') is not installed 0755 and listed by yuzu-agent.spec"
fi

# install_broker NAME EXEC_LINE: the shipped socket and template service under NAME, with path-only
# drop-ins (the socket path, and the one ExecStart line). The socket file is named fwsnap.sock or
# fwctl.sock inside the per-run directory, never after the long salted unit name: a unix socket path
# is limited to 108 bytes and systemd refuses a longer ListenStream as a bad unit file setting (CI
# ids carry the run id, the runner name and the pid, which made the long form 120 bytes).
install_broker() {
    local name=$1 exec_line=$2
    local sock=$run_dir/${name##*-}.sock
    (( ${#sock} <= 100 )) || die "broker socket path '$sock' is ${#sock} bytes (limit 108)"
    as_root install -m 0644 "$SNAP_SOCKET_FILE" "$sysd/$name.socket"
    as_root install -m 0644 "$SNAP_SERVICE_FILE" "$sysd/$name@.service"
    as_root install -d -m 0755 "$sysd/$name.socket.d" "$sysd/$name@.service.d"
    as_root tee "$sysd/$name.socket.d/00-capcheck-paths.conf" >/dev/null <<EOF
[Socket]
ListenStream=
ListenStream=$sock
EOF
    as_root tee "$sysd/$name@.service.d/00-capcheck-paths.conf" >/dev/null <<EOF
[Service]
ExecStart=
$exec_line
EOF
}
as_root install -m 0755 "$SNAP_SCRIPT" "$run_dir/${snap_unit_script##*/}"
printf '#!/bin/sh\ngrep -E "^(CapBnd|CapEff|NoNewPrivs|Seccomp):" /proc/self/status\n' |
    as_root tee "$run_dir/fwctl.sh" >/dev/null
as_root chmod 0755 "$run_dir/fwctl.sh"
install_broker "$snap" "$snap_exec_rewritten"
install_broker "$snapctl" "ExecStart=/bin/sh $run_dir/fwctl.sh"
as_root systemctl daemon-reload

# Guard: the drop-ins override paths only, so the shipped sandbox and socket permissions are what run.
for u in "$snap" "$snapctl"; do
    if as_root grep -Eqi '^(User|Group|NoNewPrivileges|Capabilit|Ambient|Protect|Private|Restrict|System|IPAddress|Memory|Lock|Accept|Socket|MaxConn|Runtime|Tasks)' \
            "$sysd/$u.socket.d/00-capcheck-paths.conf" "$sysd/$u@.service.d/00-capcheck-paths.conf"; then
        fail "drop-in guard: $u drop-ins override more than paths"
    else
        pass "drop-in guard: $u drop-ins override paths only"
    fi
    if as_root cmp -s "$SNAP_SOCKET_FILE" "$sysd/$u.socket" && as_root cmp -s "$SNAP_SERVICE_FILE" "$sysd/$u@.service"; then
        pass "shipped broker units installed verbatim as $u"
    else
        fail "shipped broker units installed verbatim as $u"
    fi
done

# The client: connect, send junk (nothing reads it), read to the end, print names and counts only.
read -r -d '' SNAP_CLIENT <<'PYEOF' || true
import socket, sys
path, junk, mode = sys.argv[1], sys.argv[2] == "1", sys.argv[3]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(40)
try:
    s.connect(path)
except OSError as e:
    print("connect_errno=%d" % e.errno)
    sys.exit(3)
if junk:
    try:
        s.sendall(b"junk bytes that nothing reads\n" * 50)
    except OSError:
        pass
buf, reset = b"", False
while len(buf) <= 2 * 4194304:
    try:
        chunk = s.recv(65536)
    except ConnectionResetError:
        reset = True
        break
    except OSError as e:
        print("read_errno=%d" % e.errno)
        break
    if not chunk:
        break
    buf += chunk
if mode == "status":
    for line in buf.decode("ascii", "replace").splitlines():
        if line.split(":")[0] in ("CapBnd", "CapEff", "NoNewPrivs", "Seccomp"):
            print("status_" + line.split(":")[0] + "=" + line.split(":", 1)[1].strip())
    sys.exit(0)
print("bytes=%d" % len(buf))
print("reset=%d" % reset)
print("starts=%d" % buf.startswith(b"== nft -a list ruleset\n"))
print("ends=%d" % (buf.endswith(b"\n== end\n") or buf == b"== end\n"))
name, sizes, failed = None, {}, set()
for line in buf.split(b"\n"):
    if line.startswith(b"== "):
        name = line[3:].decode("ascii", "replace")
        sizes[name] = 0
    elif name is not None:
        sizes[name] += len(line) + 1
        if line == b"[failed]":
            failed.add(name)
for n, c in sizes.items():
    print("section=%s %d%s" % (n, c, " FAILED" if n in failed else ""))
PYEOF
snap_client() { # $1 = account, $2 = socket, $3 = send junk (1/0), $4 = mode (listing | status)
    as_root runuser -u "$1" -- python3 -c "$SNAP_CLIENT" "$2" "$3" "$4" 2>&1
}
kv() { printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -n 1; }
command -v runuser >/dev/null || precondition "runuser is required for the broker client"

as_root systemctl start "$snap.socket" || fail "broker socket failed to start"
eq "broker socket: active" "$(as_root systemctl is-active "$snap.socket" 2>/dev/null)" "active"
eq "broker socket: owner, group and mode" \
   "$(as_root stat -c '%U:%G %a' "$run_dir/fwsnap.sock" 2>/dev/null || echo missing)" "root:$SVC_USER 660"

reply=$(snap_client "$SVC_USER" "$run_dir/fwsnap.sock" 1 listing) || true
eq "broker reply: starts with the nft section header" "$(kv "$reply" starts)" "1"
# A reset after the junk is acceptable only once the end line has arrived: ends=1 is that proof.
eq "broker reply: ends with the end line" "$(kv "$reply" ends)" "1"
bytes=$(kv "$reply" bytes)
if [[ $bytes =~ ^[0-9]+$ && $bytes -gt 0 && $bytes -le 4194304 ]]; then
    pass "broker reply: $bytes bytes, within 4 MiB"
else
    fail "broker reply: size '$bytes' is not within 4 MiB"
fi
printf '%s\n' "$reply" | grep '^section=' | sed 's/^/NOTE: /' || true
if [[ -x /usr/sbin/nft ]]; then
    if printf '%s\n' "$reply" | grep -q '^section=nft -a list ruleset .*FAILED'; then
        fail "broker reply: the nft section is [failed] although /usr/sbin/nft exists"
    else
        pass "broker reply: the nft section is not [failed]"
    fi
else
    echo "NOTE: no /usr/sbin/nft on this host; the nft section is expected [absent]"
fi

as_root systemctl start "$snapctl.socket" || fail "broker control socket failed to start"
status=$(snap_client "$SVC_USER" "$run_dir/fwctl.sock" 0 status) || true
eq "broker service: CapBnd" "$(kv "$status" status_CapBnd)" "0000000000003000"
eq "broker service: CapEff" "$(kv "$status" status_CapEff)" "0000000000003000"
eq "broker service: NoNewPrivs (deliberately not set)" "$(kv "$status" status_NoNewPrivs)" "0"
eq "broker service: Seccomp (filter)" "$(kv "$status" status_Seccomp)" "2"

if getent passwd nobody >/dev/null && ! id -nG nobody | tr ' ' '\n' | grep -qx "$SVC_USER"; then
    outside=$(snap_client nobody "$run_dir/fwsnap.sock" 0 listing) || true
    eq "broker socket: an account outside the group cannot connect (errno)" "$(kv "$outside" connect_errno)" "13"
else
    echo "NOTE: no account outside the $SVC_USER group to test the group gate with"
fi
as_root systemctl stop "$snap.socket" "$snapctl.socket" >/dev/null 2>&1 || true

# the real broker socket was not touched by this run
if as_root systemctl is-active --quiet "$REAL_SNAP_SOCKET" >/dev/null 2>&1; then
    real_snap_now=1
else
    real_snap_now=0
fi
eq "the real $REAL_SNAP_SOCKET is in the state it was found in (1 = active)" "$real_snap_now" "$real_snap_was_active"

if [[ $FAILS -ne 0 ]]; then
    echo "agent-unit-capcheck: $FAILS check(s) FAILED" >&2
    exit 1
fi
echo "agent-unit-capcheck: all checks passed"
