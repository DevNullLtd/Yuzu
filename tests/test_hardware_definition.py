#!/usr/bin/env python3
"""test_hardware_definition.py -- pins the definition YAML contract of the four hardware-estate
actions (chassis, baseboard, swap, machine_id) and of the columns appended to processors and
memory, against the literals below, so a gather block added to an on-demand definition, a
renamed or reordered result column, or a changed platform set fails here rather than only in a
dashboard or in the regenerate-to-pass plugin_doc_gen gate. It compares the YAML with the
literals below. The one C++ it reads is the get_hardware_ci tool description, whose per-OS
sentence it compares with the generated rows of docs/os-capability-matrix.md.

Runnable standalone: `python3 tests/test_hardware_definition.py` (how meson runs it; a bare
pytest-style file with no runner would execute zero assertions and always exit 0).
"""
import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFINITION = REPO_ROOT / "content" / "definitions" / "hardware.yaml"

MCP_TOOLS = REPO_ROOT / "server" / "core" / "src" / "mcp_tools_hardware.cpp"
MATRIX = REPO_ROOT / "docs" / "os-capability-matrix.md"

ALL_OSES = ["windows", "linux", "darwin"]
WINDOWS_LINUX = ["windows", "linux"]

# The four hardware-estate actions: row_kind first (status, then the action's own kind), then the
# column schema every leg fills. Each is on-demand: no gather block until a sync is wired.
ESTATE = {
    "chassis": ["row_kind", "type", "serial", "asset_tag", "source"],
    "baseboard": ["row_kind", "vendor", "product", "serial", "source"],
    "swap": ["row_kind", "device", "total_mb", "used_mb", "source"],
    "machine_id": ["row_kind", "hash_hex", "algorithm", "source"],
}

# processors/memory keep their existing columns and append the identity tail (a value or "-"); the
# platform sets are the ones committed (memory's per-DIMM columns are Windows and Linux; macOS answers
# type and manufacturer on its one total row).
PROCESSORS_COLUMNS = ["index", "model", "cores", "threads", "clock_mhz", "socket_designation", "stepping"]
PROCESSORS_APPENDED = {"socket_designation": ALL_OSES, "stepping": ALL_OSES}
# The platforms each estate action lists: a Mac answers chassis, baseboard and machine_id with one
# unsupported status row, so those three list the OSes that read a value; swap is read on all three.
ESTATE_PLATFORMS = {
    "chassis": WINDOWS_LINUX,
    "baseboard": WINDOWS_LINUX,
    "swap": ALL_OSES,
    "machine_id": WINDOWS_LINUX,
}
MACOS_CPU_TOKENS = (
    "macos:sysctl_hw_physicalcpu:unread",
    "macos:sysctl_hw_logicalcpu:unread",
    "macos:sysctl_machdep_cpu_brand_string:unread",
)
MEMORY_COLUMNS = ["slot", "size_mb", "type", "speed_mhz", "manufacturer", "part_number", "serial"]
MEMORY_APPENDED = {
    "manufacturer": ALL_OSES,
    "part_number": ["windows", "linux"],
    "serial": ["windows", "linux"],
}


def _definitions() -> dict:
    docs = [d for d in yaml.safe_load_all(DEFINITION.read_text(encoding="utf-8")) if d]
    return {d["metadata"]["id"]: d for d in docs}


def _definition(action: str) -> dict:
    return _definitions()[f"device.hardware.{action}"]


def _columns(action: str) -> list:
    return _definition(action)["spec"]["result"]["columns"]


def _documents_by_action() -> dict:
    out = {}
    for chunk in DEFINITION.read_text(encoding="utf-8").split("\n---\n"):
        for action in ESTATE:
            if f"id: device.hardware.{action}\n" in chunk:
                out[action] = chunk
    return out


DEFINITION_TEXT_BY_ACTION = _documents_by_action()


class HardwareEstateDefinitions(unittest.TestCase):
    def test_identity_platforms_and_on_demand_contract(self):
        for action in ESTATE:
            with self.subTest(action=action):
                doc = _definition(action)
                spec = doc["spec"]
                self.assertEqual(doc["metadata"]["id"], f"device.hardware.{action}")
                self.assertEqual(spec["execution"]["plugin"], "hardware")
                self.assertEqual(spec["execution"]["action"], action)
                self.assertEqual(spec["platforms"], ESTATE_PLATFORMS[action])
                self.assertEqual(spec["type"], "question")  # read-only: the catalogue gate relies on it
                self.assertNotIn("gather", spec)  # on-demand until a sync is wired

    def test_row_kind_leads_and_the_columns_match_the_wire_row(self):
        for action, expected in ESTATE.items():
            with self.subTest(action=action):
                self.assertEqual([c["name"] for c in _columns(action)], expected)

    def test_row_kind_values_are_status_then_the_action_kind(self):
        for action in ESTATE:
            with self.subTest(action=action):
                self.assertEqual(_columns(action)[0]["values"], ["status", action])

    def test_every_estate_column_lists_the_platforms_of_its_action(self):
        for action in ESTATE:
            for column in _columns(action):
                with self.subTest(action=action, column=column["name"]):
                    self.assertEqual(column["platforms"], ESTATE_PLATFORMS[action])


    def test_the_linux_leg_is_described_as_read_never_as_planned(self):
        # Only macOS still answers `macos:planned`; a definition that names `linux:planned` describes
        # a leg this build does not have.
        for action in ESTATE:
            with self.subTest(action=action):
                self.assertNotIn("linux:planned", DEFINITION_TEXT_BY_ACTION[action])


class HardwareAppendedColumns(unittest.TestCase):
    def test_processors_columns_end_socket_designation_then_stepping(self):
        self.assertEqual([c["name"] for c in _columns("processors")], PROCESSORS_COLUMNS)

    def test_processors_appended_columns_platform_sets(self):
        by_name = {c["name"]: c for c in _columns("processors")}
        for name, platforms in PROCESSORS_APPENDED.items():
            with self.subTest(column=name):
                self.assertEqual(by_name[name]["platforms"], platforms)

    def test_processors_description_names_the_macos_cpu_tokens(self):
        description = _definition("processors")["metadata"]["description"]
        for token in MACOS_CPU_TOKENS:
            with self.subTest(token=token):
                self.assertIn(token, description)

    def test_memory_columns_end_manufacturer_part_number_serial(self):
        self.assertEqual([c["name"] for c in _columns("memory")], MEMORY_COLUMNS)

    def test_memory_appended_columns_platform_sets(self):
        by_name = {c["name"]: c for c in _columns("memory")}
        for name, platforms in MEMORY_APPENDED.items():
            with self.subTest(column=name):
                self.assertEqual(by_name[name]["platforms"], platforms)


# What each name in the get_hardware_ci sentence is, in the generated matrix: (plugin, action).
CI_SECTION_SOURCE = {
    "chassis": ("hardware", "chassis"),
    "baseboard": ("hardware", "baseboard"),
    "machine_id": ("hardware", "machine_id"),
    "swap": ("hardware", "swap"),
    "partition": ("disk_actions", "partitions"),
    "topology": ("disk_actions", "topology"),
    "volume": ("disk_actions", "volumes"),
    "fc_hba": ("san_inventory", "fc_hba"),
    "iscsi": ("san_inventory", "iscsi"),
}
OS_WORD = {"Windows": "windows", "Linux": "linux", "macOS": "macos"}


def _get_hardware_ci_description() -> str:
    """The tool's description: the adjacent C string literals up to its input schema."""
    text = MCP_TOOLS.read_text(encoding="utf-8")
    start = text.index('{"get_hardware_ci",') + len('{"get_hardware_ci",')
    end = text.index('R"j(', start)
    literals = re.findall(r'"((?:[^"\\]|\\.)*)"', text[start:end])
    return "".join(literals).replace('\\"', '"').replace("\\\\", "\\")


def _read_os_sets() -> dict:
    """(plugin, action) -> the OSes whose generated row says supported or constrained."""
    out: dict = {}
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and cells[2] in OS_WORD.values():
            out.setdefault((cells[0], cells[1]), set())
            if cells[3] in ("supported", "constrained"):
                out[(cells[0], cells[1])].add(cells[2])
    return out


def _os_set(words: str) -> set:
    return {OS_WORD[w] for w in re.findall(r"Windows|Linux|macOS", words)}


class GetHardwareCiPerOsSentence(unittest.TestCase):
    """The sentence naming which OS reads each section is a claim about the capability matrix."""

    def test_each_per_os_fragment_is_present(self):
        text = _get_hardware_ci_description()
        for fragment in (
            "chassis, baseboard and machine_id are read on ",
            "swap is read on ",
            "partition on ",
            "topology on ",
            "fc_hba and iscsi: planned on every OS",
            "volume has rows on ",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, text)

    def test_the_sentence_matches_the_generated_matrix(self):
        text = _get_hardware_ci_description()
        claims = {
            ("chassis", "baseboard", "machine_id"):
                re.search(r"chassis, baseboard and machine_id are read on ([^;]+);", text),
            ("swap",): re.search(r"swap is read on ([^;]+);", text),
            ("partition",): re.search(r"partition on ([^;]+);", text),
            ("topology",): re.search(r"topology on ([^(]+?) \(", text),
            ("volume",): re.search(r"volume has rows on ([^.]+)\.", text),
        }
        matrix = _read_os_sets()
        for names, match in claims.items():
            self.assertIsNotNone(match, names)
            for name in names:
                with self.subTest(section=name):
                    self.assertEqual(_os_set(match.group(1)), matrix[CI_SECTION_SOURCE[name]])
        for name in ("fc_hba", "iscsi"):
            with self.subTest(section=name):
                self.assertEqual(matrix[CI_SECTION_SOURCE[name]], set())  # planned on every OS


if __name__ == "__main__":
    unittest.main()
