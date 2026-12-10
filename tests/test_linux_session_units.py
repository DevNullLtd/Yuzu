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
  * agents/core/meson.build installs the helper program under libexecdir/yuzu.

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
    return found


def load(root: str = REPO_ROOT) -> dict[str, str]:
    files: dict[str, str] = {}
    paths = [RULES, AGENT_UNIT, CORE_MESON]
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
