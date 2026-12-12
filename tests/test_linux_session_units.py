#!/usr/bin/env python3
"""The Linux user-session helper's units and the agent unit's runtime directory stay as the code reads them
(docs/user-session-bridge.md, "Linux").

The daemon publishes its per-start socket at <runtime directory>/<uid>.sock; a path unit in each user's own
systemd manager watches that name and starts the helper's service. The two ends are in different languages
and different files, and nothing links them but their text: a renamed directory, a start limit left on, a
hold removed or a key a supported systemd does not know leaves every unit test green and breaks the start on
a real host. This test reads the constants from the rules header and pins the unit files to them:

  * the path unit has exactly [Unit] Description and Documentation and [Path] PathExists, no [Install], and
    PathExists is the rules header's directory plus `/%U.sock`;
  * the service unit has exactly [Unit] Description, Documentation, PartOf=graphical-session.target and
    StartLimitIntervalSec=0, and [Service] ExecStart (an absolute path under /usr/libexec/yuzu naming the
    program the build installs) and ExecStopPost=/bin/sleep <kLinuxHelperExitHold seconds>; no Restart, no
    KillMode, no [Install]; no key outside these sets (a start or trigger limit key newer than the supported
    systemd, a restart loop);
  * the unit file names are kLinuxHelperUnit and kLinuxHelperPathUnit;
  * yuzu-agent.service carries exactly one RuntimeDirectory, the last component of the rules header's
    directory (never `yuzu-agent`, which is the container-runtime proxy directory), and mode 0755;
  * agents/core/meson.build installs the helper program under libexecdir/yuzu;
  * the Linux packages ship them: the .deb and .rpm stage the helper (required, 0755) under
    /usr/libexec/yuzu, both units under /usr/lib/systemd/user (0644) and the link that puts the path unit in
    paths.target.wants, in the agent package only, with the dialog tools as Suggests; the package scripts
    reach each signed-in user's own manager with `runuser -u <name> -- env XDG_RUNTIME_DIR=/run/user/<uid>
    systemctl --user ...` (never `-M`, which needs systemd 248), skip uid 0, run in the agent package only,
    and end every step in `|| true`; the release archive carries the helper; the .deb and .rpm smoke tests
    check it, its owner, its units, the service unit's two keys and its link, and run it with no daemon.

`--selftest` mutates the real files in memory, one rule at a time, and requires the test to name each one.

Usage: python3 -I tests/test_linux_session_units.py [--selftest]
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
RULES = "agents/core/src/session_bridge_linux_rules.hpp"
USER_UNITS = "deploy/systemd/user"
AGENT_UNIT = "deploy/systemd/yuzu-agent.service"
CORE_MESON = "agents/core/meson.build"
HELPER_PROGRAM = "yuzu-session-helper"
HELPER_DIR = "/usr/libexec/yuzu"
HINT = (" (this test pins the helper's units to the constants in " + RULES + "; if the design changed on "
        "purpose, update tests/test_linux_session_units.py and docs/user-session-bridge.md)")

DEB_BUILD = "deploy/packaging/debian/build-deb.sh"
DEB_POSTINST = "deploy/packaging/debian/postinst"
DEB_PRERM = "deploy/packaging/debian/prerm"
RPM_BUILD = "deploy/packaging/rpm/build-rpm.sh"
RPM_SPEC = "deploy/packaging/rpm/yuzu-agent.spec"
RELEASE_YML = ".github/workflows/release.yml"
PRE_RELEASE_YML = ".github/workflows/pre-release.yml"
USER_UNIT_DIR = "/usr/lib/systemd/user"
LOOP_GUARD_UID = "case \"$uid\" in ''|0|*[!0-9]*) continue ;; esac"
DEB_AGENT_MARKER = "=== Building yuzu-agent_"
RPM_FILES_MARKER = "\n%files\n"

PATH_KEYS = {"Unit": {"Description", "Documentation"}, "Path": {"PathExists"}}
SERVICE_KEYS = {"Unit": {"Description", "Documentation", "PartOf", "StartLimitIntervalSec"},
                "Service": {"ExecStart", "ExecStopPost"}}


def parse_unit(text: str) -> dict[str, list[tuple[str, str]]]:
    """{section: [(key, value)]} of a unit file; comments and blank lines dropped, repeats kept."""
    sections: dict[str, list[tuple[str, str]]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, [])
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            sections[current].append((key.strip(), value.strip()))
        else:
            sections.setdefault("<stray>", []).append((line, ""))
    return sections


def values(unit: dict[str, list[tuple[str, str]]], section: str, key: str) -> list[str]:
    return [v for k, v in unit.get(section, []) if k == key]


def constant(rules: str, name: str) -> str | None:
    m = re.search(name + r'\s*=\s*"([^"]*)"', rules)
    return m.group(1) if m else None


def hold_seconds(rules: str) -> str | None:
    m = re.search(r"kLinuxHelperExitHold\s*\{\s*(\d+)\s*\}", rules)
    return m.group(1) if m else None


def key_set_problems(name: str, unit: dict[str, list[tuple[str, str]]], allowed: dict[str, set[str]]) -> list[str]:
    found: list[str] = []
    for section in unit:
        if section not in allowed:
            found.append(f"{name} has a [{section}] section: its closed set is {sorted(allowed)}{HINT}")
    for section, keys in allowed.items():
        got = [k for k, _ in unit.get(section, [])]
        for key in sorted(set(got) - keys):
            found.append(f"{name} [{section}] has the key {key}: its closed set is {sorted(keys)}{HINT}")
        for key in sorted(keys - set(got)):
            found.append(f"{name} [{section}] does not have {key}{HINT}")
        for key in sorted({k for k in got if got.count(k) > 1}):
            found.append(f"{name} [{section}] has {key} more than once{HINT}")
    return found


def scoped(files: dict[str, str], path: str, scope: str) -> str:
    """The part of `path` a packaging rule is about: the agent half of build-deb.sh, the %files, %post or %preun
    section of the spec, the Package archive step of release.yml, or the whole file."""
    text = files.get(path, "")
    if scope == "deb_agent":
        return text.partition(DEB_AGENT_MARKER)[2]
    if scope == "deb_server":
        return text.partition(DEB_AGENT_MARKER)[0]
    if scope == "rpm_files":
        return text.partition(RPM_FILES_MARKER)[2]
    if scope == "rpm_post":
        return text.partition("\n%post\n")[2].partition("\n%preun\n")[0]
    if scope == "rpm_preun":
        return text.partition("\n%preun\n")[2].partition("\n%postun\n")[0]
    if scope == "release_archive":
        return text.partition("- name: Package archive")[2].partition("tar czf \"yuzu-linux-x64.tar.gz\"")[0]
    return text


def packaging_requirements(path_unit: str, service_unit: str) -> list[tuple[str, str, str, str, int]]:
    """(file, scope, literal text it must hold, what it pins, how many times)."""
    helper = f"{HELPER_DIR}/{HELPER_PROGRAM}"
    deb_helper = helper.lstrip("/")
    unit_src = "deploy/systemd/user"
    req: list[tuple[str, str, str, str, int]] = [
        (DEB_BUILD, "deb_agent", f'cp "$SESSION_HELPER" "$PKG/{deb_helper}"', "the .deb staging the helper under usr/libexec/yuzu", 1),
        (DEB_BUILD, "deb_agent", f'chmod 0755 "$PKG/{deb_helper}"', "the .deb helper mode 0755", 1),
        (DEB_BUILD, "deb_agent", f'echo "ERROR: {HELPER_PROGRAM} not found in $BIN_DIR" >&2; exit 1', "the .deb build failing when the helper is absent", 1),
        (DEB_BUILD, "deb_agent", f'{unit_src}/{path_unit}" "$PKG{USER_UNIT_DIR}/"', "the .deb carrying the path unit", 1),
        (DEB_BUILD, "deb_agent", f'{unit_src}/{service_unit}" "$PKG{USER_UNIT_DIR}/"', "the .deb carrying the service unit", 1),
        (DEB_BUILD, "deb_agent", f'chmod 0644 "$PKG{USER_UNIT_DIR}/{path_unit}" "$PKG{USER_UNIT_DIR}/{service_unit}"', "the .deb unit mode 0644", 1),
        (DEB_BUILD, "deb_agent", f'ln -s ../{path_unit} "$PKG{USER_UNIT_DIR}/paths.target.wants/{path_unit}"', "the .deb linking the path unit into paths.target.wants", 1),
        (DEB_BUILD, "deb_agent", "Suggests: zenity, libnotify-bin", "the .deb suggesting zenity and libnotify-bin", 1),
        (RPM_BUILD, "all", f"for bin in yuzu-server yuzu-agent {HELPER_PROGRAM}; do", "the .rpm build requiring the helper", 1),
        (RPM_BUILD, "all", 'ERROR: $bin not found in $BIN_DIR" >&2; exit 1', "the .rpm build failing when a binary is absent", 1),
        (RPM_BUILD, "all", f'{unit_src}/{path_unit}" "$TOPDIR/SOURCES/"', "the .rpm sources carrying the path unit", 1),
        (RPM_BUILD, "all", f'{unit_src}/{service_unit}" "$TOPDIR/SOURCES/"', "the .rpm sources carrying the service unit", 1),
        (RPM_SPEC, "all", "Suggests:       zenity libnotify", "the .rpm suggesting zenity and libnotify", 1),
        (RPM_SPEC, "all", f"install -D -m 0755 %{{_sourcedir}}/{HELPER_PROGRAM} %{{buildroot}}{helper}", "the .rpm installing the helper at /usr/libexec/yuzu", 1),
        (RPM_SPEC, "all", f"install -D -m 0644 %{{_sourcedir}}/{path_unit} %{{buildroot}}{USER_UNIT_DIR}/{path_unit}", "the .rpm installing the path unit", 1),
        (RPM_SPEC, "all", f"install -D -m 0644 %{{_sourcedir}}/{service_unit} %{{buildroot}}{USER_UNIT_DIR}/{service_unit}", "the .rpm installing the service unit", 1),
        (RPM_SPEC, "all", f"ln -s ../{path_unit} %{{buildroot}}{USER_UNIT_DIR}/paths.target.wants/{path_unit}", "the .rpm linking the path unit into paths.target.wants", 1),
        (RPM_SPEC, "rpm_files", f"\n{helper}\n", "the .rpm listing the helper", 1),
        (RPM_SPEC, "rpm_files", f"\n{USER_UNIT_DIR}/{path_unit}\n", "the .rpm listing the path unit", 1),
        (RPM_SPEC, "rpm_files", f"\n{USER_UNIT_DIR}/{service_unit}\n", "the .rpm listing the service unit", 1),
        (RPM_SPEC, "rpm_files", f"\n{USER_UNIT_DIR}/paths.target.wants/{path_unit}\n", "the .rpm listing the paths.target.wants link", 1),
        (RELEASE_YML, "release_archive", f'cp build-linux/agents/core/{HELPER_PROGRAM} "${{STAGING}}/bin/"', "the release archive carrying the helper", 1),
    ]
    for smoke in (f'HELPER={helper}',
                  'stat -c %U:%G "$HELPER")" = root:root',
                  f'test -f "{USER_UNIT_DIR}/$USER_UNIT"',
                  f"grep -qxF 'StartLimitIntervalSec=0' {USER_UNIT_DIR}/{service_unit}",
                  f"grep -qxF 'ExecStopPost=/bin/sleep 1' {USER_UNIT_DIR}/{service_unit}",
                  f'readlink {USER_UNIT_DIR}/paths.target.wants/{path_unit})" = ../{path_unit}',
                  f'runs "{HELPER_PROGRAM} with no daemon" timeout 30 "$HELPER"'):
        req.append((PRE_RELEASE_YML, "all", smoke, f"each package smoke test checking the helper: {smoke.split()[0]}", 2))
    return req


# The one shape of a step of the package scripts that reaches a user's manager, and the verbs each script runs.
RUNUSER_LINE = re.compile(
    r'^\s*runuser -u "\$name" -- env XDG_RUNTIME_DIR="/run/user/\$uid" systemctl --user '
    r'(?P<verb>daemon-reload|start (?P<start>\S+)|stop (?P<stop1>\S+) (?P<stop2>\S+)) </dev/null \|\| true$')


def scriptlet_problems(label: str, text: str, verbs: list[str], guard: str, path_unit: str, service_unit: str) -> list[str]:
    found: list[str] = []
    steps = [line for line in text.splitlines() if "runuser" in line and not line.lstrip().startswith("#")]
    seen: list[str] = []
    for line in steps:
        m = RUNUSER_LINE.match(line)
        if not m:
            found.append(f"{label}: a runuser step must be exactly `runuser -u \"$name\" -- env XDG_RUNTIME_DIR=\"/run/user/$uid\" "
                         f"systemctl --user <verb> </dev/null || true` (never `--user -M`, which needs systemd 248, and "
                         f"always `|| true`): {line.strip()}{HINT}")
            continue
        if m.group("start") not in (None, path_unit) or (m.group("stop1") is not None and
                                                         (m.group("stop1"), m.group("stop2")) != (path_unit, service_unit)):
            found.append(f"{label}: a runuser step names a unit other than {path_unit} and {service_unit}: {line.strip()}{HINT}")
        seen.append(m.group("verb").split()[0])
    if seen != verbs:
        found.append(f"{label}: the runuser steps must be {verbs} in that order, not {seen}{HINT}")
    if LOOP_GUARD_UID not in text:
        found.append(f"{label}: the loop must skip uid 0 and a non-numeric uid ({LOOP_GUARD_UID}){HINT}")
    if guard not in text:
        found.append(f"{label}: the loop over loginctl list-users must sit under `{guard.splitlines()[0]}`: "
                     f"the agent package only, and only on a host with systemd{HINT}")
    return found


def packaging_problems(files: dict[str, str], path_unit: str, service_unit: str) -> list[str]:
    found: list[str] = []
    for path, scope, literal, what, count in packaging_requirements(path_unit, service_unit):
        if scoped(files, path, scope).count(literal) < count:
            found.append(f"{path}: {what}: `{literal}` must appear {count} time(s){HINT}")
    server = scoped(files, DEB_BUILD, "deb_server")
    for word in (HELPER_PROGRAM, "Suggests:"):
        if word in server:
            found.append(f"{DEB_BUILD}: the server package must not carry `{word}`: the helper and its Suggests are the "
                         f"agent package's{HINT}")
    unit_loop = 'loginctl list-users --no-legend 2>/dev/null | while read -r uid name _; do'
    for path in (DEB_POSTINST, DEB_PRERM):
        if unit_loop not in files.get(path, ""):
            found.append(f"{path}: must loop over `{unit_loop}`{HINT}")
    deb_guard = 'if [[ "$COMPONENT" == "yuzu-agent" ]]; then\n                ' + unit_loop.split(" | ")[0]
    found += scriptlet_problems(DEB_POSTINST, files.get(DEB_POSTINST, ""), ["daemon-reload", "start"], deb_guard,
                                path_unit, service_unit)
    found += scriptlet_problems(DEB_PRERM, files.get(DEB_PRERM, ""), ["stop"], deb_guard, path_unit, service_unit)
    found += scriptlet_problems(f"{RPM_SPEC} %post", scoped(files, RPM_SPEC, "rpm_post"), ["daemon-reload", "start"],
                                "if [ -d /run/systemd/system ]; then\n    loginctl list-users --no-legend", path_unit, service_unit)
    found += scriptlet_problems(f"{RPM_SPEC} %preun", scoped(files, RPM_SPEC, "rpm_preun"), ["stop"],
                                'if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then\n    loginctl list-users --no-legend',
                                path_unit, service_unit)
    return found


def problems(files: dict[str, str]) -> list[str]:
    """Every defect in `files` ({repo path: text}); empty when the units match the code."""
    found: list[str] = []
    rules = files.get(RULES, "")
    directory = constant(rules, "kLinuxRendezvousDir")
    service_name = constant(rules, "kLinuxHelperUnit")
    path_name = constant(rules, "kLinuxHelperPathUnit")
    hold = hold_seconds(rules)
    if not (directory and service_name and path_name and hold):
        return [f"{RULES} does not define kLinuxRendezvousDir, kLinuxHelperUnit, kLinuxHelperPathUnit and "
                f"kLinuxHelperExitHold in the form this test reads: this pin is stale{HINT}"]

    if f"{USER_UNITS}/{path_name}" not in files or f"{USER_UNITS}/{service_name}" not in files:
        found.append(f"{USER_UNITS} must hold exactly the files {path_name} and {service_name}{HINT}")
        return found
    path_unit = parse_unit(files[f"{USER_UNITS}/{path_name}"])
    service_unit = parse_unit(files[f"{USER_UNITS}/{service_name}"])

    found += key_set_problems(path_name, path_unit, PATH_KEYS)
    exists = values(path_unit, "Path", "PathExists")
    if exists != [f"{directory}/%U.sock"]:
        found.append(f"{path_name}: PathExists must be {directory}/%U.sock (the daemon's directory and the "
                     f"user's own uid), not {exists}{HINT}")

    found += key_set_problems(service_name, service_unit, SERVICE_KEYS)
    if values(service_unit, "Unit", "PartOf") != ["graphical-session.target"]:
        found.append(f"{service_name}: PartOf must be graphical-session.target{HINT}")
    if values(service_unit, "Unit", "StartLimitIntervalSec") != ["0"]:
        found.append(f"{service_name}: StartLimitIntervalSec must be 0: the default limit fails the path unit "
                     f"for five healthy starts in ten seconds{HINT}")
    exec_start = values(service_unit, "Service", "ExecStart")
    if len(exec_start) != 1 or exec_start[0] != f"{HELPER_DIR}/{HELPER_PROGRAM}":
        found.append(f"{service_name}: ExecStart must be the absolute path {HELPER_DIR}/{HELPER_PROGRAM} "
                     f"with no argument and no prefix character, not {exec_start}{HINT}")
    if values(service_unit, "Service", "ExecStopPost") != [f"/bin/sleep {hold}"]:
        found.append(f"{service_name}: ExecStopPost must be `/bin/sleep {hold}`, the hold kLinuxHelperExitHold "
                     f"states: it is what bounds the start rate of a helper that dies before it dials{HINT}")

    agent = parse_unit(files.get(AGENT_UNIT, ""))
    runtime = values(agent, "Service", "RuntimeDirectory")
    wanted = directory.rsplit("/", 1)[-1]
    if runtime != [wanted]:
        found.append(f"{AGENT_UNIT}: RuntimeDirectory must be exactly {wanted} (the last component of "
                     f"{directory}), not {runtime}: `yuzu-agent` is the container-runtime proxy directory{HINT}")
    if values(agent, "Service", "RuntimeDirectoryMode") != ["0755"]:
        found.append(f"{AGENT_UNIT}: RuntimeDirectoryMode must be 0755: the helper refuses a directory another "
                     f"user can write in, and every user must be able to reach the socket in it{HINT}")

    meson = files.get(CORE_MESON, "")
    exe = re.search(r"executable\(\s*'" + re.escape(HELPER_PROGRAM) + r"',\s*files\('src/session_helper_linux_main\.cpp'\)"
                    r"(?:(?!executable\().)*?install_dir:\s*get_option\('libexecdir'\)\s*/\s*'yuzu'", meson, re.S)
    if not exe:
        found.append(f"{CORE_MESON} must build {HELPER_PROGRAM} from src/session_helper_linux_main.cpp and "
                     f"install it under get_option('libexecdir') / 'yuzu', where {service_name} names it{HINT}")
    found += packaging_problems(files, path_name, service_name)
    return found


def load(root: str = REPO_ROOT) -> dict[str, str]:
    files: dict[str, str] = {}
    paths = [RULES, AGENT_UNIT, CORE_MESON, DEB_BUILD, DEB_POSTINST, DEB_PRERM, RPM_BUILD, RPM_SPEC, RELEASE_YML,
             PRE_RELEASE_YML]
    user_dir = os.path.join(root, USER_UNITS)
    if os.path.isdir(user_dir):
        paths += [f"{USER_UNITS}/{name}" for name in sorted(os.listdir(user_dir))]
    for rel in paths:
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            files[rel] = fh.read()
    return files


def selftest() -> int:
    failures: list[str] = []
    base = load()

    def expect(cond: bool, what: str) -> None:
        if not cond:
            failures.append(what)
            print(f"FAIL: {what}", file=sys.stderr)

    def mutated(path: str, fn) -> dict[str, str]:
        out = dict(base)
        before = out[path]
        out[path] = fn(before)
        if out[path] == before:
            failures.append(f"mutation of {path} changed nothing: this self-test is stale")
            print(f"FAIL: mutation of {path} changed nothing", file=sys.stderr)
        return out

    def named(files: dict[str, str], *words: str) -> bool:
        return any(all(w in p for w in words) for p in problems(files))

    path_file = f"{USER_UNITS}/yuzu-session-helper.path"
    service_file = f"{USER_UNITS}/yuzu-session-helper.service"
    expect(problems(base) == [], "the real tree must pass: " + "; ".join(problems(base)))

    expect(named(mutated(path_file, lambda t: t + "TriggerLimitIntervalSec=0\n"), "TriggerLimitIntervalSec"),
           "a key added to the path unit was NOT named")
    expect(named(mutated(path_file, lambda t: t + "\n[Install]\nWantedBy=default.target\n"), "Install"),
           "an [Install] added to the path unit was NOT named")
    expect(named(mutated(path_file, lambda t: t.replace("/run/yuzu-agent-session/", "/run/yuzu-agent/")),
                 "PathExists"), "the directory renamed in the path unit alone was NOT named")
    expect(named(mutated(path_file, lambda t: t.replace("%U", "1000")), "PathExists"),
           "a fixed uid in PathExists was NOT named")
    expect(named(mutated(RULES, lambda t: t.replace('"/run/yuzu-agent-session"', '"/run/yuzu-agent-sessions"')),
                 "PathExists"), "the directory renamed in the rules header alone was NOT named")
    expect(named(mutated(RULES, lambda t: t.replace("kLinuxHelperExitHold{1}", "kLinuxHelperExitHold{2}")),
                 "ExecStopPost"), "the hold changed in the rules header alone was NOT named")

    expect(named(mutated(service_file, lambda t: t.replace("StartLimitIntervalSec=0\n", "")), "StartLimitIntervalSec"),
           "the start limit left at its default was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("StartLimitIntervalSec=0", "StartLimitIntervalSec=10")),
                 "StartLimitIntervalSec"), "a non-zero start limit interval was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("ExecStopPost=/bin/sleep 1\n", "")), "ExecStopPost"),
           "the hold removed was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("/bin/sleep 1", "/bin/sleep 3")), "ExecStopPost"),
           "the hold changed in the unit alone was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("ExecStart=/usr/libexec", "ExecStart=usr/libexec")),
                 "ExecStart"), "a relative ExecStart was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("ExecStart=/usr", "ExecStart=-/usr")), "ExecStart"),
           "a prefix character on ExecStart was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("[Service]\n", "[Service]\nRestart=on-failure\n")),
                 "Restart"), "a Restart key was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("[Service]\n", "[Service]\nKillMode=process\n")),
                 "KillMode"), "a KillMode key was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("PartOf=graphical-session.target\n", "")), "PartOf"),
           "PartOf dropped was NOT named")
    expect(named(mutated(service_file, lambda t: t + "\n[Install]\nWantedBy=default.target\n"), "Install"),
           "an [Install] added to the service unit was NOT named")
    expect(named(mutated(service_file, lambda t: t.replace("[Unit]\n", "[Unit]\nStartLimitBurst=5\n", 1)),
                 "StartLimitBurst"), "a start limit burst key was NOT named")

    expect(named(mutated(AGENT_UNIT, lambda t: t.replace("RuntimeDirectory=yuzu-agent-session\n", "RuntimeDirectory=yuzu-agent\n")),
                 "RuntimeDirectory"), "RuntimeDirectory=yuzu-agent was NOT named")
    expect(named(mutated(AGENT_UNIT, lambda t: t.replace("RuntimeDirectory=yuzu-agent-session\n", "")), "RuntimeDirectory"),
           "RuntimeDirectory dropped was NOT named")
    expect(named(mutated(AGENT_UNIT, lambda t: t.replace("RuntimeDirectoryMode=0755", "RuntimeDirectoryMode=0775")),
                 "RuntimeDirectoryMode"), "a group-writable runtime directory was NOT named")

    expect(named(mutated(CORE_MESON, lambda t: t.replace("install_dir: get_option('libexecdir') / 'yuzu'", "install: true")),
                 "libexecdir"), "the helper not installed under libexecdir/yuzu was NOT named")
    expect(named(mutated(CORE_MESON, lambda t: t.replace("src/session_helper_linux_main.cpp", "src/other.cpp")),
                 "session_helper_linux_main"), "the helper built from another file was NOT named")

    # Packaging: every requirement removed on its own must be named.
    for path, scope, literal, what, count in packaging_requirements("yuzu-session-helper.path", "yuzu-session-helper.service"):
        if scope == "all":
            expect(named(mutated(path, lambda t, lit=literal: t.replace(lit, "", 1) if count == 1 else t.replace(lit, "")), what),
                   f"{what} removed was NOT named")
        else:
            expect(named(mutated(path, lambda t, lit=literal, sc=scope: t.replace(lit, "", 1)), what),
                   f"{what} removed was NOT named")
    server_marker = "=== Building yuzu-agent_"
    expect(named(mutated(DEB_BUILD, lambda t: t.replace(server_marker, 'echo "yuzu-session-helper"\n' + server_marker, 1)),
                 "server package must not carry"), "the helper in the server package was NOT named")
    expect(named(mutated(DEB_BUILD, lambda t: t.replace(server_marker, 'echo "Suggests: zenity"\n' + server_marker, 1)),
                 "server package must not carry"), "Suggests in the server package was NOT named")
    def in_step(old: str, new: str):
        """A mutation of the first runuser step only (a comment may name the same words)."""
        return lambda t: re.sub(r"(?m)^(\s*runuser [^\n]*?)" + re.escape(old), lambda m: m.group(1) + new, t, count=1)

    def last(old: str, new: str):
        return lambda t: t.rpartition(old)[0] + new + t.rpartition(old)[2] if old in t else t

    for script, label in ((DEB_POSTINST, "postinst"), (DEB_PRERM, "prerm")):
        expect(named(mutated(script, in_step("systemctl --user ", "systemctl --user -M alice@ ")), "runuser step must be exactly"),
               f"`--user -M` in the {label} was NOT named")
        expect(named(mutated(script, in_step(" </dev/null || true", " </dev/null")), "runuser step must be exactly"),
               f"a runuser step with no `|| true` in the {label} was NOT named")
        expect(named(mutated(script, lambda t: t.replace(LOOP_GUARD_UID, "true", 1)), "skip uid 0"),
               f"the uid 0 skip removed from the {label} was NOT named")
        expect(named(mutated(script, last('[[ "$COMPONENT" == "yuzu-agent" ]]', '[[ "$COMPONENT" == "yuzu-server" ]]')),
                     "agent package only"), f"the loop guarded for the server in the {label} was NOT named")
        expect(named(mutated(script, in_step("yuzu-session-helper.path", "yuzu-agent.path")), "unit other than"),
               f"another unit started in the {label} was NOT named")
    expect(named(mutated(DEB_POSTINST, in_step("systemctl --user daemon-reload", "systemctl --user start yuzu-session-helper.path")),
                 "the runuser steps must be"), "the postinst steps out of order or missing was NOT named")
    expect(named(mutated(RPM_SPEC, in_step("systemctl --user ", "systemctl --user -M alice@ ")), "runuser step must be exactly"),
           "`--user -M` in the spec was NOT named")
    expect(named(mutated(RPM_SPEC, last("systemctl --user stop", "systemctl --user -M alice@ stop")), "runuser step must be exactly"),
           "`--user -M` in the spec's %preun was NOT named")
    expect(named(mutated(RPM_SPEC, lambda t: t.replace('[ "$1" -eq 0 ] && [ -d /run/systemd/system ]', "[ -d /run/systemd/system ]", 1)),
                 "must sit under"), "the %preun loop running on upgrade was NOT named")

    for key in ("StartLimitIntervalSec=0", "ExecStopPost=/bin/sleep 1"):
        expect(named(mutated(PRE_RELEASE_YML, lambda t, k=key: t.replace(f"grep -qxF '{k}'", "true", 1)),
                     PRE_RELEASE_YML, key), f"a package smoke test with no {key} check was NOT named")

    gone = {k: v for k, v in base.items() if not k.endswith(".path")}
    expect(named(gone, "exactly the files"), "the path unit file gone was NOT named")

    if failures:
        print(f"selftest: {len(failures)} failure(s)", file=sys.stderr)
        return 1
    print("selftest: 0 failure(s)")
    return 0


def main() -> int:
    if "--selftest" in sys.argv[1:]:
        return selftest()
    found = problems(load())
    for message in found:
        print(f"FAIL: {message}", file=sys.stderr)
    if found:
        return 1
    print("test_linux_session_units: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
