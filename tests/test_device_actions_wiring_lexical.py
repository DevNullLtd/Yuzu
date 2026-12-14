#!/usr/bin/env python3
"""#2146 static lexical gate over server/core/src/server.cpp: the device action list stays wired.

`GET /api/v1/hardware/{id}/actions`, the MCP tool `list_device_actions` and the Actions tab read one
catalogue from providers that ServerImpl builds. Nothing exercises ServerImpl's wiring in a unit
test: the route and tool tests install their own closures. A dropped setter leaves the tool
answering "unavailable", and a definition rule changed to another securable would hand
definition-derived parameters to callers without InstructionDefinition:Read, with every unit test
still green. This gate pins those statements lexically.

Required statements (each is one requirement id below):
  * the definition-parameter closure is may_read_hw_definition_parameters over the RBAC read of
    InstructionDefinition:Read;
  * that closure reaches HardwareRoutes::Deps and, with the providers, the MCP server, and the MCP
    setter runs before register_routes;
  * the schema provider answers nullopt, never an empty map, when it cannot read;
  * it reads only enabled definitions, one more than the cap, and returns
    hw_action_schemas_from_read of them, never one definition of several that disagree;
  * the classification, definition-parameter and manifest providers reach HardwareRoutes::Deps, and
    they and the device-OS provider reach the MCP server.

The gate then deletes each required statement in memory, and swaps the securable pair, and requires
the matching row to fail, so a stale pattern cannot pass vacuously.

Lexical only: it cannot see a statement that is present but sits in a branch that never runs.

Usage: python3 -I tests/test_device_actions_wiring_lexical.py
"""
from __future__ import annotations

import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER_CPP = os.path.join(os.path.dirname(HERE), "server", "core", "src", "server.cpp")
TAG = "test_device_actions_wiring_lexical"

# Comment stripping and canonicalisation are the Forensics wiring gate's (loaded by path: -I keeps
# this directory off sys.path).
_spec = importlib.util.spec_from_file_location(
    "forensics_tier_wiring_lexical", os.path.join(HERE, "test_forensics_tier_wiring_lexical.py"))
_gate = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = _gate
_spec.loader.exec_module(_gate)

# (id, pattern over the canonical text, why). Group `k` is the statement the mutation pass deletes.
REQUIRED: list[tuple[str, str, str]] = [
    ("definition-rule",
     r"HardwareRoutes::DefinitionReadFn hw_definition_read_fn=\[this\]\(const auth::Session&session\)"
     r"\{return (?P<k>may_read_hw_definition_parameters\(session,\[this\]\(const std::string&user\)"
     r"\{return rbac_store_&&rbac_store_->is_open\(\)&&rbac_store_->check_permission\(user,"
     r"\"InstructionDefinition\",\"Read\"\);\}\))",
     "definition-derived parameters are gated on InstructionDefinition:Read"),
    ("routes-definition-read",
     r"\.manifest_fn=hw_action_manifest_fn,(?P<k>\.definition_read_fn=hw_definition_read_fn),",
     "HardwareRoutes::Deps receives the definition rule"),
    ("mcp-sources",
     r"mcp_server_->set_hardware_action_sources\(HwActionSources\{\.actions_fn=hw_actions_fn,"
     r".{0,200}?(?P<k>\.schema_fn=hw_action_schema_fn,).{0,200}?\},hw_definition_read_fn\);",
     "the MCP tool receives the route's providers and the definition rule"),
    ("mcp-sources-before-register",
     r"(?P<k>mcp_server_->set_hardware_action_sources\().*mcp_server_->register_routes\(",
     "the MCP setter runs before the MCP routes are registered"),
    ("schema-no-store",
     r"hw_action_schema_fn=.{0,200}?if\(!instruction_store_\)\{.{0,300}?(?P<k>return std::nullopt;)\}",
     "a missing instruction store is reported, not an empty map"),
    ("schema-read-failed",
     r"instruction_store_->query_definitions\(q\);if\(!defs\)\{.{0,300}?(?P<k>return std::nullopt;)\}"
     r"std::vector<HwDefinitionSchema>read;",
     "a failed definition read is reported, not an empty map"),
    ("schema-agreement",
     r"for\(const auto&d:\*defs\)read\.push_back\(\{d\.action,d\.parameter_schema\}\);"
     r"(?P<k>auto schemas=hw_action_schemas_from_read\(read\);).{0,300}?return schemas;",
     "the provider shows only the parameters an action's definitions agree on"),
    ("schema-enabled-only",
     r"InstructionQuery q;q\.plugin_filter=plugin;(?P<k>q\.enabled_only=true;)",
     "a disabled definition has no say in the parameters"),
    ("schema-read-limit",
     r"(?P<k>q\.limit=static_cast<int>\(kHwDefinitionReadCap\)\+ ?1;)"
     r"auto defs=instruction_store_->query_definitions\(q\);",
     "the read asks for one more than the cap, so a truncated set is told apart"),
    ("routes-classify",
     r"\.actions_fn=hw_actions_fn,(?P<k>\.classify_fn=hw_action_classify_fn,)",
     "HardwareRoutes::Deps receives the classification provider"),
    ("routes-schema",
     r"\.actions_fn=hw_actions_fn,\.classify_fn=hw_action_classify_fn,"
     r"(?P<k>\.schema_fn=hw_action_schema_fn,)",
     "HardwareRoutes::Deps receives the definition-parameter provider"),
    ("routes-manifest",
     r"(?P<k>\.manifest_fn=hw_action_manifest_fn,)\.definition_read_fn=",
     "HardwareRoutes::Deps receives the manifest provider"),
    ("mcp-agent-os",
     r"set_hardware_action_sources\(HwActionSources\{.{0,100}?"
     r"(?P<k>\.agent_os_fn=HardwareRoutes::agent_os_from_ci\(hw_ci_detail_fn\),)",
     "the MCP tool picks examples by the device OS"),
    ("mcp-classify",
     r"set_hardware_action_sources\(HwActionSources\{.{0,250}?"
     r"(?P<k>\.classify_fn=hw_action_classify_fn,)",
     "the MCP tool receives the classification provider"),
    ("mcp-manifest",
     r"set_hardware_action_sources\(HwActionSources\{.{0,350}?"
     r"(?P<k>\.manifest_fn=hw_action_manifest_fn,)",
     "the MCP tool receives the manifest provider"),
]


def problems(text: str) -> list[str]:
    return [f"{rid}: {why}" for rid, pattern, why in REQUIRED
            if not re.search(pattern, text, re.DOTALL)]


def main() -> int:
    with open(SERVER_CPP, encoding="utf-8") as fh:
        text = _gate.canonical(fh.read())
    found = problems(text)
    if not found:
        for rid, pattern, _ in REQUIRED:
            m = re.search(pattern, text, re.DOTALL)
            mutated = text[:m.start("k")] + text[m.end("k"):]
            if not any(p.startswith(rid + ":") for p in problems(mutated)):
                found.append(f"{rid}: the gate still passes with its statement deleted")
        swapped = text.replace('"InstructionDefinition","Read"', '"Inventory","Read"')
        if not any(p.startswith("definition-rule:") for p in problems(swapped)):
            found.append("definition-rule: the gate still passes with another securable")
    if found:
        for p in found:
            print(f"{TAG}: {p}", file=sys.stderr)
        print(f"{TAG}: FAILED (if server.cpp was legitimately restructured, update this gate)",
              file=sys.stderr)
        return 1
    print(f"{TAG}: OK ({len(REQUIRED)} statements)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
