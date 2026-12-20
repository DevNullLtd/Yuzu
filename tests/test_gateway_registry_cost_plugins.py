#!/usr/bin/env python3
"""test_gateway_registry_cost_plugins.py -- the plugin list of the gateway registry-cost EUnit suite
(?PLUGINS in gateway/apps/yuzu_gw/test/yuzu_gw_registry_cost_tests.erl) names exactly the directories
of agents/plugins, so the suite always registers an agent with every plugin a full build ships.

Runnable standalone: `python3 tests/test_gateway_registry_cost_plugins.py` (how meson runs it).
"""
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EUNIT = REPO_ROOT / "gateway" / "apps" / "yuzu_gw" / "test" / "yuzu_gw_registry_cost_tests.erl"
PLUGINS = REPO_ROOT / "agents" / "plugins"


def _listed() -> list:
    text = EUNIT.read_text(encoding="utf-8")
    block = text[text.index("-define(PLUGINS,"):text.index("-define(N,")]
    return re.findall(r'<<"([a-z0-9_]+)">>', block)


class RegistryCostPlugins(unittest.TestCase):
    def test_list_names_every_plugin_directory_once(self):
        directories = {p.name for p in PLUGINS.iterdir() if p.is_dir()}
        listed = _listed()
        self.assertEqual(len(listed), len(set(listed)), "a plugin is named twice")
        self.assertEqual(
            sorted(directories - set(listed)), [], "plugin directories missing from ?PLUGINS"
        )
        self.assertEqual(
            sorted(set(listed) - directories), [], "?PLUGINS names a directory that does not exist"
        )


if __name__ == "__main__":
    unittest.main()
