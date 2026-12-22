#!/usr/bin/env python3
"""scripts/ensure-erlang.sh, sourced the way its real callers source it.

release-preflight.sh, integration-test.sh and others source the helper under
`set -euo pipefail`. Its contract is: always return 0, never kill the caller,
activate the pinned OTP when one exists, and leave PATH unchanged (and say so)
when none does. Each case runs a fresh bash with HOME, PATH and the pin
pointed at fake installs in a temp dir; the pin is a made-up major (97) so a
real OTP on the host can never satisfy it. POSIX shells only: bash, and when
zsh is installed, every case also runs with the helper sourced from zsh (the macOS
login shell), which the helper re-sources under `emulate -R sh`.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
HELPER = os.path.join(REPO, "scripts", "ensure-erlang.sh")
BASH = shutil.which("bash")
ZSH = shutil.which("zsh")


def fake_erl(path, version=None, eval_fails=False):
    """An erl that answers -version, and prints `version` for the -eval probe."""
    with open(path, "w", encoding="ascii") as f:
        f.write(textwrap.dedent(f"""\
            #!/bin/sh
            case "$*" in
              *-version*) exit 0 ;;
              *-eval*) {"exit 1" if eval_fails else f"printf '%s' '{version}'"} ;;
            esac
            """))
    os.chmod(path, 0o755)


@unittest.skipIf(sys.platform == "win32" or not BASH, "POSIX bash only")
class EnsureErlangTests(unittest.TestCase):
    SHELL = BASH

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="yuzu_test_ensure_erlang_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = os.path.join(self.tmp, "home")
        # A kerl install of the pinned (made-up) release.
        self.kerl_root = os.path.join(self.home, ".kerl", "97.4.1")
        os.makedirs(os.path.join(self.kerl_root, "bin"))
        os.makedirs(os.path.join(self.kerl_root, "releases", "97"))
        with open(os.path.join(self.kerl_root, "releases", "97", "OTP_VERSION"), "w") as f:
            f.write("97.4.1\n")
        fake_erl(os.path.join(self.kerl_root, "bin", "erl"), "97.4.1")
        with open(os.path.join(self.kerl_root, "activate"), "w") as f:
            # Like kerl 4.4.0's activate: references an unset variable, so it
            # aborts a `set -u` caller unless the helper relaxes strict mode.
            f.write(f': "$_KERL_CLEANUP"\nexport PATH="{self.kerl_root}/bin:$PATH"\n')
        # A wrong-version erl first on PATH.
        self.path_dir = os.path.join(self.tmp, "wrong")
        os.makedirs(self.path_dir)
        fake_erl(os.path.join(self.path_dir, "erl"), "99.1.1")

    def source(self, pin="97.4", home=True, path_first=None, extra_env=None,
               cwd=None, helper=HELPER):
        """Source the helper under set -euo pipefail; return (rc, erl, stderr)."""
        script = textwrap.dedent(f"""\
            set -euo pipefail
            source "{helper}" {pin}
            echo "SURVIVED:$(command -v erl || true)"
            """)
        env = {"PATH": os.pathsep.join([path_first or self.path_dir,
                                         os.path.dirname(sys.executable),
                                         "/usr/bin", "/bin"])}
        if home:
            env["HOME"] = self.home
        env.update(extra_env or {})
        out = subprocess.run([self.SHELL, "-c", script], capture_output=True, text=True,
                             env=env, timeout=120, cwd=cwd)
        erl = ""
        for line in out.stdout.splitlines():
            if line.startswith("SURVIVED:"):
                erl = line[len("SURVIVED:"):]
        return out.returncode, erl, out.stderr

    def test_activates_the_pinned_install_over_a_wrong_version_on_path(self):
        rc, erl, err = self.source()
        self.assertEqual(rc, 0, err)
        self.assertEqual(erl, os.path.join(self.kerl_root, "bin", "erl"), err)

    def test_an_erl_whose_version_probe_fails_does_not_kill_a_strict_caller(self):
        # A real erl exits 1 from -eval when its OTP_VERSION file is missing.
        broken = os.path.join(self.tmp, "broken")
        os.makedirs(broken)
        fake_erl(os.path.join(broken, "erl"), eval_fails=True)
        rc, erl, err = self.source(path_first=broken)
        self.assertEqual(rc, 0, err)
        self.assertEqual(erl, os.path.join(self.kerl_root, "bin", "erl"), err)

    def test_unset_home_does_not_kill_a_strict_caller(self):
        rc, erl, err = self.source(home=False)
        self.assertEqual(rc, 0, err)
        self.assertNotEqual(erl, "", err)  # survived and printed

    def test_an_unobtainable_pin_leaves_path_unchanged_and_says_so(self):
        rc, erl, err = self.source(pin="96.1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(erl, os.path.join(self.path_dir, "erl"))
        self.assertIn("[ensure-erlang] no Erlang/OTP 96.1 or later 96.x found.", err)

    def _fake_tools(self, **scripts):
        """A dir of fake commands placed FIRST on PATH; `python3` among them
        exits 3 (a resolver crash), forcing the shell's own fallback search."""
        d = os.path.join(self.tmp, "tools")
        os.makedirs(d, exist_ok=True)
        scripts.setdefault("python3", "exit 3")
        for name, body in scripts.items():
            p = os.path.join(d, name)
            with open(p, "w", encoding="ascii") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(p, 0o755)
        return d

    def source_with_tools(self, tools, pin="97.4"):
        script = textwrap.dedent(f"""\
            set -euo pipefail
            source "{HELPER}" {pin}
            echo "SURVIVED:$(command -v erl || true)"
            """)
        env = {"PATH": os.pathsep.join([tools, self.path_dir, "/usr/bin", "/bin"]),
               "HOME": self.home}
        out = subprocess.run([self.SHELL, "-c", script], capture_output=True, text=True,
                             env=env, timeout=120)
        erl = next((l[len("SURVIVED:"):] for l in out.stdout.splitlines()
                    if l.startswith("SURVIVED:")), None)
        return out.returncode, erl, out.stderr

    def test_fallback_search_without_python_activates_kerl(self):
        rc, erl, err = self.source_with_tools(self._fake_tools())
        self.assertEqual(rc, 0, err)
        self.assertEqual(erl, os.path.join(self.kerl_root, "bin", "erl"), err)

    def test_fallback_with_an_asdf_that_has_no_erlang_survives(self):
        # `asdf which erl` and `asdf where erlang` both fail when no erlang is
        # installed: neither may kill a strict caller.
        tools = self._fake_tools(asdf="exit 1")
        rc, erl, err = self.source_with_tools(tools, pin="96.1")
        self.assertEqual(rc, 0, err)
        self.assertEqual(erl, os.path.join(self.path_dir, "erl"), err)

    def test_fallback_on_msys2_with_no_installer_survives(self):
        # The MSYS2 installer scan's last `[ -f ... ]` is false when nothing is
        # installed under Program Files (x86); under pipefail that must not
        # kill the caller. No py/python reporting win32 exists here, so the
        # shell's own search runs.
        tools = self._fake_tools(uname="echo MINGW64_NT-10.0-26100")
        rc, erl, err = self.source_with_tools(tools, pin="96.1")
        self.assertEqual(rc, 0, err)
        self.assertIsNotNone(erl, err)

    def test_an_inherited_zsh_self_path_cannot_choose_the_resolver(self):
        # _yz_zsh_self is the zsh re-entry marker; a value in the caller's
        # environment must never pick the directory whose erlang_toolchain.py
        # is run.
        planted = os.path.join(self.tmp, "planted")
        os.makedirs(planted)
        marker = os.path.join(self.tmp, "PLANTED_RAN")
        with open(os.path.join(planted, "erlang_toolchain.py"), "w") as f:
            f.write(f"open({marker!r}, 'w').close()\n")
        rc, erl, err = self.source(extra_env={
            "_yz_zsh_self": os.path.join(planted, "ensure-erlang.sh")})
        self.assertEqual(rc, 0, err)
        self.assertFalse(os.path.exists(marker), err)
        # Positive control: the helper still ran and activated the pin.
        self.assertEqual(erl, os.path.join(self.kerl_root, "bin", "erl"), err)

    def test_sourcing_by_bare_name_from_the_scripts_dir_works(self):
        # zsh's `source` finds a bare name in the current directory, but a
        # re-entry `.` searches only $path: the helper must re-source itself
        # by absolute path.
        rc, erl, err = self.source(cwd=os.path.dirname(HELPER),
                                   helper="ensure-erlang.sh")
        self.assertEqual(rc, 0, err)
        self.assertEqual(erl, os.path.join(self.kerl_root, "bin", "erl"), err)

    def test_an_invalid_pin_falls_back_to_the_default_never_looser(self):
        rc, _, err = self.source(pin="'28; rm -rf x'")
        self.assertEqual(rc, 0, err)
        self.assertIn("using the pinned default", err)
        rc, _, err = self.source(pin="28..4")
        self.assertEqual(rc, 0, err)
        self.assertIn("using the pinned default", err)


# The self-hosted Linux CI pool has no zsh (checked 2026-12-03), so in CI this
# class skips and the zsh path is covered by local runs (macOS ships zsh).
# YUZU_REQUIRE_ZSH_TESTS=1 turns a missing zsh into a failure instead.
if os.environ.get("YUZU_REQUIRE_ZSH_TESTS") == "1" and sys.platform != "win32" and not ZSH:
    raise SystemExit("YUZU_REQUIRE_ZSH_TESTS=1 but zsh is not on PATH")


@unittest.skipIf(sys.platform == "win32" or not BASH or not ZSH, "POSIX zsh only")
class EnsureErlangFromZshTests(EnsureErlangTests):
    """The same contract with the helper sourced from zsh (`set -euo pipefail`
    is valid zsh too). Before the zsh re-entry, sourcing from zsh `exit`ed the
    caller's shell."""
    SHELL = ZSH

    def test_running_it_unsourced_from_zsh_is_refused(self):
        out = subprocess.run([ZSH, HELPER], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 1)
        self.assertIn("must be sourced", out.stderr)

    def _zsh(self, script, cwd=None):
        env = {"PATH": os.pathsep.join([self.path_dir, "/usr/bin", "/bin"]), "HOME": self.home}
        return subprocess.run([ZSH, "-c", script], capture_output=True, text=True,
                              env=env, timeout=120, cwd=cwd)

    def test_a_symlink_then_dotdot_path_sources_the_real_file(self):
        # `link/../scripts` must reach the file the kernel opened, never the
        # textual `..`-stripped path (here a decoy that must not run).
        repo = os.path.join(self.tmp, "repo")
        shutil.copytree(os.path.dirname(HELPER), os.path.join(repo, "scripts"))
        os.makedirs(os.path.join(repo, "deep"))
        other = os.path.join(self.tmp, "other")
        os.makedirs(os.path.join(other, "scripts"))
        with open(os.path.join(other, "scripts", "ensure-erlang.sh"), "w") as f:
            f.write("echo DECOY_SOURCED\n")
        os.symlink(os.path.join(repo, "deep"), os.path.join(other, "link"))
        via = os.path.join(other, "link", "..", "scripts", "ensure-erlang.sh")
        out = self._zsh(f'source "{via}" 96.1; echo SURVIVED')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertNotIn("DECOY_SOURCED", out.stdout)
        self.assertIn("SURVIVED", out.stdout, out.stderr)
        self.assertIn("[ensure-erlang] no Erlang/OTP 96.1 or later 96.x found.", out.stderr)

    def test_the_callers_exit_trap_survives(self):
        out = self._zsh(f'trap "echo EXIT_TRAP_RAN" EXIT; source "{HELPER}" 96.1; echo AFTER')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("AFTER", out.stdout, out.stderr)
        self.assertIn("EXIT_TRAP_RAN", out.stdout, out.stderr)

    def test_a_non_regular_source_is_refused_not_half_run(self):
        out = self._zsh(f'source <(cat "{HELPER}") 96.1; echo "SURVIVED:$?"')
        self.assertIn("SURVIVED:0", out.stdout, out.stderr)
        self.assertIn("cannot re-read", out.stderr)
        self.assertIn("PATH is unchanged", out.stderr)
        self.assertNotIn("parse error", out.stderr)

    def test_a_callers_emulate_function_does_not_defeat_the_re_entry(self):
        out = self._zsh(f'emulate() {{ :; }}; source "{HELPER}" 96.1; echo SURVIVED')
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("SURVIVED", out.stdout, out.stderr)
        self.assertNotIn("job table full", out.stderr)
        self.assertIn("[ensure-erlang] no Erlang/OTP 96.1 or later 96.x found.", out.stderr)

    def test_the_callers_zsh_options_survive(self):
        script = textwrap.dedent(f"""\
            setopt err_exit no_unset nomatch ksh_arrays sh_word_split extended_glob
            before="$(setopt)"
            source "{HELPER}" 96.1
            [[ "$(setopt)" == "$before" ]] && echo OPTIONS_RESTORED
            """)
        env = {"PATH": os.pathsep.join([self.path_dir, "/usr/bin", "/bin"]), "HOME": self.home}
        out = subprocess.run([ZSH, "-c", script], capture_output=True, text=True,
                             env=env, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("OPTIONS_RESTORED", out.stdout, out.stderr)
        # Positive control: the helper really ran its search.
        self.assertIn("[ensure-erlang] no Erlang/OTP 96.1 or later 96.x found.", out.stderr)


if __name__ == "__main__":
    unittest.main()
