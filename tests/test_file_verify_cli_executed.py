#!/usr/bin/env python3
"""#7877 item 48 EXECUTED test: --spark-file-path-verify-interval on the real yuzu-agent binary.

usage: test_file_verify_cli_executed.py <path-to-yuzu-agent>

tests/test_file_verify_wiring_lexical.py pins the SOURCE TEXT of the option; it cannot see how
the CLI11 parser treats an environment value. This runs the built agent, so a validator that
silently drops an out-of-range env value, an empty value read as 0, or a lost range check is
caught here. Two probes:

  1. Value handling. `--verify-plugin-signature x` makes the agent stop right after the range
     checks (utility mode), so a value that passes the checks ends with the "requires
     --plugin-trust-bundle" line and a refused value ends with the range line instead.
  2. Effective-state log line. The agent is started against an unreachable server, left for a
     few seconds and killed; its SparkEngine log line must show the value in force.

Works on every OS the agent builds for (the meson entry is Linux-only, as the other executed
tests are; the Windows rig runs this file directly against the Windows agent).
"""
import os
import pathlib
import subprocess
import sys
import tempfile

ENV = "YUZU_AGENT_SPARK_FILE_PATH_VERIFY_INTERVAL"
REG_ENV = "YUZU_AGENT_SPARK_REGISTRY_PATH_VERIFY_INTERVAL"
RANGE_MSG = "must be between 0 and 86400 seconds"
PROBE_MSG = "--verify-plugin-signature requires --plugin-trust-bundle"


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("YUZU_AGENT_SPARK_")}
    env["YUZU_AGENT_LOG_FILE"] = ""
    env.update(extra or {})
    return env


def probe(agent, cli=(), env=None):
    """Run the utility-mode probe; return (rc, combined output)."""
    p = subprocess.run([agent, *cli, "--verify-plugin-signature", "x"], capture_output=True,
                       text=True, env=clean_env(env), timeout=60)
    return p.returncode, p.stdout + p.stderr


def expect_accepted(errs, label, agent, cli=(), env=None):
    rc, out = probe(agent, cli, env)
    if PROBE_MSG not in out or RANGE_MSG in out or rc != 1:
        errs.append(f"{label}: expected accepted (probe line, rc 1), got rc={rc}: {out[-300:]}")


def expect_range_refused(errs, label, agent, got, cli=(), env=None):
    rc, out = probe(agent, cli, env)
    if rc != 1 or RANGE_MSG not in out or f"got {got}" not in out or PROBE_MSG in out:
        errs.append(f"{label}: expected range refusal (rc 1, 'got {got}'), got rc={rc}: {out[-300:]}")
    if "--spark-file-path-verify-interval" not in out or ENV not in out:
        errs.append(f"{label}: refusal does not name the flag and the env var: {out[-300:]}")


def expect_parse_error(errs, label, agent, cli=(), env=None):
    rc, out = probe(agent, cli, env)
    if rc in (0, 1) or PROBE_MSG in out or RANGE_MSG in out:
        errs.append(f"{label}: expected a parser error (rc not 0/1, no probe/range line), "
                    f"got rc={rc}: {out[-300:]}")


def boot_line(agent, tmp, cli=(), env=None, wait=8):
    args = [agent, "--server", "127.0.0.1:1", "--no-tls", "--data-dir", str(tmp / "data"),
            "--plugin-dir", str(tmp / "plugins"), "--log-level", "info", *cli]
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                         env=clean_env(env))
    try:
        out, _ = p.communicate(timeout=wait)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    return [ln for ln in out.splitlines() if "File path verification" in ln]


def main():
    agent = sys.argv[1]
    errs = []

    # 1. Value handling -------------------------------------------------------------------
    expect_accepted(errs, "unset", agent)
    expect_accepted(errs, "env empty counts as unset", agent, env={ENV: ""})
    for v in ("0", "1", "5", "86400"):
        expect_accepted(errs, f"cli {v}", agent, cli=["--spark-file-path-verify-interval", v])
        expect_accepted(errs, f"env {v}", agent, env={ENV: v})
    for v in ("-1", "86401"):
        expect_range_refused(errs, f"cli {v}", agent, v,
                             cli=["--spark-file-path-verify-interval", v])
        expect_range_refused(errs, f"env {v}", agent, v, env={ENV: v})
    # A refusal is not bypassed by --spark-disable.
    expect_range_refused(errs, "env 86401 with --spark-disable", agent, "86401",
                         cli=["--spark-disable"], env={ENV: "86401"})
    # The command line beats the environment, in both directions.
    expect_accepted(errs, "cli 0 beats env 86401", agent,
                    cli=["--spark-file-path-verify-interval", "0"], env={ENV: "86401"})
    expect_range_refused(errs, "cli 86401 beats env 5", agent, "86401",
                         cli=["--spark-file-path-verify-interval", "86401"], env={ENV: "5"})
    # A malformed value is a parser error, never a silent default or a silent off.
    expect_parse_error(errs, "env abc", agent, env={ENV: "abc"})
    expect_parse_error(errs, "env trailing comment", agent, env={ENV: "5 # five"})
    expect_parse_error(errs, "cli abc", agent, cli=["--spark-file-path-verify-interval", "abc"])
    # The File and Registry settings are independent: a bad Registry value does not read as a
    # File refusal, and a bad File value is not excused by a good Registry value.
    rc, out = probe(agent, env={REG_ENV: "86401"})
    if "--spark-registry-path-verify-interval" not in out or "--spark-file-path-verify-interval" in out:
        errs.append(f"registry refusal attributed to the wrong flag: {out[-300:]}")
    expect_range_refused(errs, "file bad, registry good", agent, "86401",
                         env={ENV: "86401", REG_ENV: "0"})

    # 2. Effective-state log line ------------------------------------------------------------
    windows = sys.platform == "win32"
    with tempfile.TemporaryDirectory(prefix="yuzu_test_filever_cli_") as d:
        tmp = pathlib.Path(d)
        (tmp / "data").mkdir()
        (tmp / "plugins").mkdir()
        cases = [
            # (label, cli, env, windows needles, non-windows needles)
            ("default", [], {}, ["every 5000 ms", "floor 5000 ms"], ["every 5000 ms"]),
            ("0", ["--spark-file-path-verify-interval", "0"], {},
             ["OFF (interval 0)"], ["off (Windows only; ignored)"]),
            ("env 0", [], {ENV: "0"}, ["OFF (interval 0)"], ["off (Windows only; ignored)"]),
            ("3 raised", ["--spark-file-path-verify-interval", "3"], {},
             ["every 5000 ms", "raised to the floor"], ["every 5000 ms"]),
            ("7", ["--spark-file-path-verify-interval", "7"], {},
             ["every 7000 ms"], ["every 7000 ms"]),
        ]
        for label, cli, env, win, other in cases:
            lines = boot_line(agent, tmp, cli, env)
            text = "\n".join(lines)
            needles = win if windows else other
            if len(lines) != 1:
                errs.append(f"boot {label}: expected exactly one effective-state line, got "
                            f"{len(lines)}: {text[-300:]}")
            for n in needles:
                if n not in text:
                    errs.append(f"boot {label}: line lacks {n!r}: {text[-300:]}")
            if label == "7" and "raised" in text:
                errs.append(f"boot {label}: a value above the floor must not claim a raise")
        # --spark-disable instantiates no SparkEngine, so no line is logged.
        if boot_line(agent, tmp, ["--spark-disable"]):
            errs.append("boot --spark-disable: a File effective-state line was logged")

    if errs:
        print("FAIL:\n" + "\n".join(errs))
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
