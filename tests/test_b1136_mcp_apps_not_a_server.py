"""B-1136: `mcp.apps` (OpenClaw's MCP Apps settings object) is not an MCP server.

Decision on the ambiguous name `apps` (conservative, fail-closed): in the legacy
direct-map read, `apps` is dropped only when every key it holds is a vendor MCP Apps
setting (enabled / sandboxOrigin / sandboxPort). An `apps` entry carrying anything else
(command, url, ...) is read as a real legacy server and stays visible. A real server
under `mcp.servers.apps` / `mcpServers.apps` is never touched.
"""
from pathlib import Path

import pytest

from clawseccheck.catalog import UNKNOWN
from clawseccheck.checks import (
    _MCP_VENDOR_OBJECT_KEYS,
    _mcp_servers,
    check_mcp,
    check_mcp_hardening,
)
from clawseccheck.collector import Context


def _names(mcp=None, **top):
    cfg = dict(top)
    if mcp is not None:
        cfg["mcp"] = mcp
    return sorted(_mcp_servers(cfg))


def _ctx(cfg):
    c = Context(home=Path("/nonexistent"), config_found=True, config_parse_error=False)
    c.config = cfg
    return c


APPS = {"enabled": True, "sandboxOrigin": "http://localhost", "sandboxPort": 1}


def test_four_repro_shapes():
    assert _names({"apps": {"enabled": True}}) == []
    assert _names({"servers": {"real": {}}, "apps": {"enabled": True}}) == ["real"]
    assert _names({"sessionIdleTtlMs": 1}) == []
    assert _names({"tool": {"command": "node"}, "apps": {"enabled": True}}) == ["tool"]


def test_full_vendor_apps_object_and_empty_are_not_servers():
    assert _names({"apps": APPS}) == []
    assert _names({}) == []


@pytest.mark.parametrize("spec", [
    {"command": "node"},
    {"url": "https://example.invalid/mcp"},
    {"enabled": True, "command": "node"},  # vendor key beside a server key
])
def test_legacy_server_named_apps_with_server_keys_stays_visible(spec):
    assert _names({"apps": spec}) == ["apps"]


def test_real_servers_named_apps_stay_visible():
    assert _names({"servers": {"apps": {"command": "node"}}}) == ["apps"]
    assert _names({"servers": {"apps": {"command": "node"}}, "apps": APPS}) == ["apps"]
    assert _names(mcpServers={"apps": {"command": "node"}}) == ["apps"]
    assert _names(mcp_servers={"apps": {}}) == ["apps"]


def test_legacy_map_positive_controls():
    assert _names({"a": {"command": "x"}, "b": {"url": "u"}}) == ["a", "b"]
    assert _names({"a": {"command": "x"}, "sessionIdleTtlMs": 5}) == ["a"]


def test_checks_see_no_surface_for_apps_only():
    for cfg in ({"mcp": {"apps": {"enabled": True}}}, {"mcp": {"sessionIdleTtlMs": 1}}, {"mcp": {}}):
        f = check_mcp(_ctx(cfg))
        assert f.status == UNKNOWN and f.not_applicable is True, cfg
        assert check_mcp_hardening(_ctx(cfg)).status == UNKNOWN


def test_check_still_fires_for_tool_beside_apps():
    f = check_mcp(_ctx({"mcp": {"tool": {"command": "node"}, "apps": {"enabled": True}}}))
    assert f.status != UNKNOWN


def test_constant_pinned_against_installed_dist():
    """Local-only: skips when no OpenClaw dist (CI relies on the fixtures above)."""
    import sys
    sys.path[:0] = [str(Path(__file__).parent)]
    import test_schema_grounding as g

    consts = g._require_dist()
    mcp_exprs = g._dist_direct_keys(consts[g.DIST_ROOT_SCHEMA], consts)["mcp"]
    top = {}
    for e in mcp_exprs:
        for k, v in g._dist_direct_keys(e, consts).items():
            top.setdefault(k, []).extend(v)
    assert "apps" in top
    inner = set()
    for e in top["apps"]:
        inner |= set(g._dist_direct_keys(e, consts))
    assert inner == set(_MCP_VENDOR_OBJECT_KEYS["apps"])
