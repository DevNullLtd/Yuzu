#!/usr/bin/env python3
"""Run a test that starts a real server, only when asked to.

    run_live.py [--need-env VAR]... [--need-tool TOOL]... [--deadline SECS] -- COMMAND...

Skips (77, Meson's skip code) unless YUZU_LIVE_TESTS is set (0 counts as unset) and everything needed is present: the
scripts it runs print SKIP but exit 0, which Meson would report as a pass.

--deadline: stop the command this long after its start, below Meson's own timeout. Meson allows one
second between SIGTERM and SIGKILL, too short for a script that has a stack to stop and a database
to drop. The command runs in a session of its own, so that it can finish even if Meson kills this
wrapper.
"""
import argparse
import os
import shutil
import signal
import subprocess
import sys

MESON_SKIP = 77
OPT_IN = "YUZU_LIVE_TESTS"
CLEANUP_SECS = int(os.environ.get("YUZU_LIVE_CLEANUP_SECS", "90"))


def skip_reason(envs, tools):
    if os.environ.get(OPT_IN) == "0":
        return f"{OPT_IN} is 0"
    for name in (OPT_IN, *envs):
        if not os.environ.get(name):
            return f"{name} is not set"
    for tool in tools:
        if not shutil.which(tool):
            return f"{tool} is not on PATH"
    return None


def signal_all(proc, name):
    """The whole group: bash runs its trap only once its foreground child has ended."""
    if proc.returncode is not None:
        return  # reaped: its number may be another process's by now
    if os.name == "nt":
        proc.terminate()
        return
    try:
        os.killpg(proc.pid, getattr(signal, name))
    except (ProcessLookupError, PermissionError):
        pass  # just ended; macOS answers EPERM for a group with only an unreaped process


def run(cmd, deadline):
    proc = subprocess.Popen(cmd, start_new_session=os.name != "nt")

    def stop(*_):
        signal_all(proc, "SIGTERM")

    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), stop)
    try:
        rc = proc.wait(deadline)
    except subprocess.TimeoutExpired:
        print(f"run_live: stopped after {deadline} s", file=sys.stderr, flush=True)
        stop()
        try:
            proc.wait(CLEANUP_SECS)
        except subprocess.TimeoutExpired:
            print(f"run_live: no exit {CLEANUP_SECS} s later: killed, its server or database may be left",
                  file=sys.stderr, flush=True)
            signal_all(proc, "SIGKILL")
            proc.wait()
        return 1
    return 128 - rc if rc < 0 else rc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--need-env", action="append", default=[])
    ap.add_argument("--need-tool", action="append", default=[])
    ap.add_argument("--deadline", type=float)
    ap.add_argument("command", nargs="+")
    args = ap.parse_args(argv)
    why = skip_reason(args.need_env, args.need_tool)
    if why:
        print(f"SKIP: {why}")
        return MESON_SKIP
    return run(args.command, args.deadline)


if __name__ == "__main__":
    sys.exit(main())
