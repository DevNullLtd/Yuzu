#!/usr/bin/env python3
"""SAM-34 lexical gate: the per-group collection settings routes stay wired.

Nothing exercises ServerImpl's wiring in a unit test, and the failure modes are silent:

  * httplib dispatches in registration order with full-match regexes, so the bare
    GET /api/v1/inventory/software/collection-settings is taken by the generic
    GET /api/v1/inventory/{a}/{b} unless SoftwareCollectionSettingsRoutes registers first;
  * the PUT needs a step-up classification and a pre-auth body cap (boot refuses an unclassified
    sink route; an uncapped body is buffered ahead of the handler);
  * the OpenAPI literal must name all three paths;
  * /readyz must report a settings store that failed to open.

Each requirement below reads the source text and fails with the requirement id.
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402  (comments stripped, so a comment cannot satisfy a pin)

SRC = Path(__file__).resolve().parent.parent / "server" / "core" / "src"

PUT_PATTERN = r"/api/v1/inventory/software/collection-settings/([a-f0-9]+)"
PATHS = (
    "/inventory/software/collection-settings",
    "/inventory/software/collection-settings/{group_id}",
    "/inventory/software/hosts/{agent_id}/collection-settings",
)


def read(name: str) -> str:
    return (SRC / name).read_text(encoding="utf-8")


def live(name: str) -> str:
    """The file's text with comments and dead preprocessor branches removed (strings kept)."""
    return lexh.live_text(read(name))


def check_order(problems: list) -> None:
    text = read("server.cpp")
    reg = text.find("SoftwareCollectionSettingsRoutes{}.register_routes(")
    rest = text.find("rest_api_v1_->register_routes(")
    if reg < 0:
        problems.append("R1: server.cpp does not register SoftwareCollectionSettingsRoutes")
    elif rest < 0:
        problems.append("R1: server.cpp does not contain rest_api_v1_->register_routes(")
    elif reg > rest:
        problems.append(
            "R1: SoftwareCollectionSettingsRoutes registers later than rest_api_v1_->register_routes; "
            "the generic GET /api/v1/inventory/{a}/{b} would take the bare list path"
        )
    for needle, rid in (
        (".store = software_collection_settings_store_.get()", "R2: routes Deps.store"),
        (".mgmt_store = mgmt_group_store_.get()", "R2: routes Deps.mgmt_store"),
        (".plugin_config_store = plugin_config_store_.get()", "R2: routes Deps.plugin_config_store"),
        ("probe_permission_unavailable_aware", "R2: routes Deps.probe_perm_fn"),
        (".software_collection_settings_store =", "R3: HealthRoutes::Deps store"),
        ("software_collection_settings_store_.reset()", "R4: stop() resets the store"),
    ):
        if needle not in text:
            problems.append(f"{rid} is not wired in server.cpp")
    fail_closed = re.search(
        r"software_collection_settings_store_->is_open\(\)\)\s*\{[^}]*startup_failed_\s*=\s*true",
        text,
    )
    if not fail_closed:
        problems.append("R5: a settings store that fails to open must set startup_failed_")


def check_orphan_owner(problems: list) -> None:
    """#7274: the owner that reaps a deleted group's collection settings is wired at every site.

    Each is a silent failure at run time (a null owner reaps nothing and nothing says so), and
    the Stores constructor makes the omission a compile error only at the two construction sites,
    not at the Deps block or the two handler setters.
    """
    # Comments are stripped first: a comment that names a needle must not satisfy a pin.
    server = live("server.cpp")
    for needle, rid in (
        (".orphan_owner = collection_settings_orphan_owner_.get()", "R10: routes Deps.orphan_owner"),
        ("rest_api_v1_->set_collection_settings_orphan_owner(", "R10: the REST delete handler's owner setter"),
        ("settings_routes_->set_collection_settings_orphan_owner(", "R10: the Settings delete handler's owner setter"),
        # The loop text, not a bare name: kTriggers/kResults also occur in comments and in the
        # unrelated software_export::kResults.
        ("for (const auto trigger : CollectionSettingsOrphanOwner::kTriggers)",
         "R12: the sweep metric's trigger label set is pre-seeded from the owner"),
        ("for (const auto result : CollectionSettingsOrphanOwner::kResults)",
         "R12: the sweep metric's result label set is pre-seeded from the owner"),
    ):
        if needle not in server:
            problems.append(f"{rid} is not wired in server.cpp")
    if not re.search(
        r'metrics_\s*\.\s*counter\(\s*"yuzu_server_collection_settings_orphan_groups_reaped_total"\s*\)',
        server,
    ):
        problems.append("R12: the reaped-groups counter is not pre-seeded in server.cpp")
    if not re.search(
        r"software_collection_settings_api::Stores\{[^}]*collection_settings_orphan_owner_\.get\(\)\s*\}", server
    ):
        problems.append("R10: the MCP software_collection_settings_api::Stores bundle in server.cpp lacks the owner")
    if server.count("->sweep_at_boot()") != 1:
        problems.append("R11: server.cpp must run the orphan boot pass exactly once (found "
                        f"{server.count('->sweep_at_boot()')})")
    reset = server.find("collection_settings_orphan_owner_.reset()")
    store_reset = server.find("software_collection_settings_store_.reset()")
    if reset < 0 or store_reset < 0 or reset > store_reset:
        problems.append("R4: stop() must reset the orphan owner before the settings store and the pool")
    for name in ("rest_api_v1.cpp", "settings_routes.cpp"):
        text = live(name)
        if text.count("sweep_after_group_delete()") != 1:
            problems.append(f"R10: {name} must call the post-delete orphan pass exactly once, at the "
                            "success tail of the group delete")
        # HP-1: the two 404 arms (pre-read and race) and the unconfirmed arm each run the
        # SINGLE-GROUP reap, never the general pass.
        retry = len(re.findall(r"reap_group\(\s*id,\s*CollectionSettingsOrphanOwner::Trigger::kDeleteRetry\s*\)", text))
        if retry != 3:
            problems.append(f"R13: {name} must run reap_group(id, kDeleteRetry) on exactly three arms of the "
                            f"group delete (pre-read 404, race 404, unconfirmed); found {retry}")
    api = live("software_collection_settings_api.cpp")
    if api.count("cleanup_after_put();") != 2:
        problems.append("R10: the settings PUT must run the targeted cleanup after a success and "
                        "after an unconfirmed COMMIT (two call sites)")
    routes = live("software_collection_settings_routes.cpp")
    if not re.search(r"\bdeps\s*\.\s*orphan_owner\b", routes):
        problems.append("R10: software_collection_settings_routes.cpp does not pass deps.orphan_owner "
                        "into api::Stores")
    # A3: neither per-store class may name the other's schema (the reap is the ONE owner that does).
    for name, other in (("management_group_store.cpp", "software_collection_settings_store"),
                        ("management_group_store.hpp", "software_collection_settings_store"),
                        ("software_collection_settings_store.cpp", "management_group_store"),
                        ("software_collection_settings_store.hpp", "management_group_store")):
        if other in live(name):
            problems.append(f"R14: {name} names the other store's schema `{other}`; a cross-schema "
                            "read or write belongs in CollectionSettingsOrphanOwner (ADR-0012 s3)")
    # QE-2: the routes test rig keeps the groups and the settings in separate databases, so the
    # whole-route reap flow (plan test 9) cannot run there; its owner wiring is pinned above and
    # the put-then-reap flow is exercised over ONE database in test_collection_settings_orphan_owner.cpp.


def check_policies(problems: list) -> None:
    step = read("step_up_policy.hpp")
    if not re.search(r'exempt\("PUT",\s*R"\(' + re.escape(PUT_PATTERN) + r'\)"', step):
        problems.append("R6: step_up_policy.hpp lacks the exempt PUT row for collection-settings")
    cap = read("body_cap_policy.hpp")
    if '"/api/v1/inventory/software/collection-settings"' not in cap:
        problems.append("R7: body_cap_policy.hpp lacks the collection-settings prefix row")


def check_openapi_and_health(problems: list) -> None:
    api = read("rest_api_v1.cpp")
    for p in PATHS:
        if f'"{p}"' not in api:
            problems.append(f"R8: the OpenAPI literal does not name {p}")
    health = read("health_routes.cpp")
    if '"software_collection_settings_store"' not in health:
        problems.append("R9: health_routes.cpp lacks the software_collection_settings_store row")


def main() -> int:
    problems: list = []
    check_order(problems)
    check_orphan_owner(problems)
    check_policies(problems)
    check_openapi_and_health(problems)
    for p in problems:
        print(p, file=sys.stderr)
    if problems:
        return 1
    print("collection settings wiring: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
