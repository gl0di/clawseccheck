"""B-667 — A1's "sensitive data" leg must know OpenClaw's own tool ids.

`SENSITIVE_TOOL_HINTS` is a generic keyword vocabulary matched as a SUBSTRING of the
joined tool names. OpenClaw's real fs tool ids are `read`/`write`/`edit`/`apply_patch`
(dist `tool-catalog-*.js`), and `"fs_read" in "read"` is False — so a config that wrote
`tools.allow: ["read"]` granted a file-read tool by name and the leg stayed off. Five
configs in the local corpus do exactly that.

The fix is an EXACT-id set, not a wider hint tuple: adding "read" to a substring list
would convict a tool named `thread` or `spreadsheet`. Both halves are pinned below —
the id is seen, and the near-misses are not.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from _distgrounding import (
    _JS_EXTS,
    catalog_category_ids,
    catalog_tool_ids,
    dist_file,
    require_dist,
)

from clawseccheck.checks import _shared
from clawseccheck.checks._shared import (
    SENSITIVE_TOOL_IDS,
    _trifecta_leg_sources,
    _trifecta_legs,
)
from clawseccheck.collector import Context

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def _sensitive(cfg, attestation=None):
    ctx = Context(home=Path("/nonexistent"))
    ctx.config = cfg
    if attestation is not None:
        ctx.attestation = attestation
    return _trifecta_leg_sources(ctx)["sensitive data"]


# ------------------------------------------------------------------ the reported defect

def test_an_allowlisted_read_tool_raises_the_leg():
    assert _sensitive({"tools": {"allow": ["read"]}}) == ["tools.allow entry 'read'"]


def test_the_real_fixture_that_exposed_it_now_reports_the_leg():
    from clawseccheck.collector import collect

    ctx = collect(str(FIXTURES / "bad_b283_fs_unconfined_absent"))
    assert _trifecta_legs(ctx)["sensitive data"] is True


@pytest.mark.parametrize("name", ["memory_get", "memory_search"])
def test_the_other_content_returning_tools_raise_it_too(name):
    assert _sensitive({"tools": {"allow": [name]}}) == [f"tools.allow entry {name!r}"]


# --------------------------------------------------------- the trap a hint list falls in

@pytest.mark.parametrize(
    "name",
    ["thread", "spreadsheet", "unread_messages", "copywriter", "credit", "editorial",
     "already", "readme_writer", "bread"],
)
def test_a_name_merely_containing_an_id_is_not_a_match(name):
    """Exactly why the fix is not `SENSITIVE_TOOL_HINTS + ("read", "write", "edit")`."""
    assert _sensitive({"tools": {"allow": [name]}}) == []


def test_the_excluded_ids_stay_excluded():
    """Mutation tools do not hand existing content back to the model — to edit or patch,
    the model must already hold it. `sessions_history` is "Read *sanitized* session
    history". Each exclusion is a decision, so each is pinned."""
    for name in ("write", "edit", "apply_patch", "sessions_history", "sessions_list"):
        assert _sensitive({"tools": {"allow": [name]}}) == [], name


# ------------------------------------------------------------------------ the fold

def test_the_comparison_uses_openclaws_own_normalization():
    for written in ("Read", "READ", "  read  "):
        assert _sensitive({"tools": {"allow": [written]}}), written


def test_a_namespaced_config_entry_is_not_the_core_tool():
    """OpenClaw's allowlist matcher does not strip namespaces either, so
    `mcp__srv__read` names that server's tool. MCP sensitivity is B229's."""
    assert _sensitive({"tools": {"allow": ["mcp__srv__read"]}}) == []


def test_non_string_entries_are_dropped_not_coerced():
    assert _sensitive({"tools": {"allow": [5, None, {"read": True}]}}) == []


# ------------------------------------------------------------------- the grant fields

def test_also_allow_is_a_grant_field_too():
    assert _sensitive({"tools": {"alsoAllow": ["read"]}}) == ["tools.alsoAllow entry 'read'"]


def test_gateway_tools_allow_is_the_fallback_pair():
    assert _sensitive({"gateway": {"tools": {"allow": ["read"]}}}) == [
        "gateway.tools.allow entry 'read'"
    ]


def test_deny_wins_over_allow():
    """`makeToolPolicyMatcher` tests deny first and returns false on a hit, so a tool in
    both lists is not granted. Found by the C-135 pass on this change."""
    assert _sensitive({"tools": {"allow": ["read"], "deny": ["read"]}}) == []
    assert _sensitive({"tools": {"alsoAllow": ["read"], "deny": ["READ"]}}) == []
    assert _sensitive({"tools": {"allow": ["read"], "deny": ["write"]}}) != []


# ------------------------------------------------------------------- the attestation

def test_an_attested_read_tool_raises_the_leg():
    """`--attest` could previously only ever CLEAR a leg: any roster silenced A1's
    hedges, so declaring a file-read tool truthfully improved the verdict. It is trusted
    symmetrically now."""
    att = {"agents": [{"name": "bot", "tools": ["read"]}]}
    assert _sensitive({}, att) == ["attested agent 'bot' holds 'read'"]


def test_an_attested_namespaced_tool_is_normalized_to_its_verb():
    att = {"agents": [{"name": "bot", "tools": ["mcp__files__read"]}]}
    assert _sensitive({}, att) == ["attested agent 'bot' holds 'mcp__files__read'"]


def test_an_attested_roster_without_a_data_tool_raises_nothing():
    att = {"agents": [{"name": "bot", "tools": ["chat", "message"]}]}
    assert _sensitive({}, att) == []


def test_a_junk_attestation_is_tolerated():
    for att in ({}, {"agents": "nope"}, {"agents": [None, 5]}, {"agents": [{"tools": None}]}):
        assert _sensitive({}, att) == [], att


# ------------------------------------------------------------------------- invariants

def test_the_bool_wrapper_still_mirrors_the_sources():
    """B-493's parity invariant, re-checked on the new sources."""
    for cfg, att in (
        ({"tools": {"allow": ["read"]}}, None),
        ({"tools": {"allow": ["thread"]}}, None),
        ({}, {"agents": [{"name": "a", "tools": ["memory_get"]}]}),
    ):
        ctx = Context(home=Path("/nonexistent"))
        ctx.config = cfg
        if att is not None:
            ctx.attestation = att
        assert _trifecta_legs(ctx) == {
            k: bool(v) for k, v in _trifecta_leg_sources(ctx).items()
        }


def test_the_id_set_and_the_hint_tuple_stay_disjoint_in_kind():
    """A hint is a substring probe and an id is an exact name; putting an id into the
    hint tuple would reintroduce the `thread` false positive this module exists to stop."""
    for tool_id in SENSITIVE_TOOL_IDS:
        assert tool_id not in _shared.SENSITIVE_TOOL_HINTS, tool_id


# --------------------------------------------------------------------- dist grounding
# Local-only: proves the ids are real OpenClaw tools and that the exclusions are
# deliberate rather than typos. Skipped where the dist is absent (CI).

def _catalog_text() -> str:
    """B-728: `files[0]` used to pick a bundle by sort order and a zero match used to read
    as "not installed". One file, chosen by the constant it declares, or a named failure."""
    return dist_file("tool-catalog-*.js", symbol="CORE_TOOL_DEFINITIONS",
                     contains="CORE_TOOL_DEFINITIONS").read_text(
        encoding="utf-8", errors="replace")


# C-472: ONE parser, because two copies of it drifted apart the moment the catalog moved.
# It now lives in `_distgrounding.catalog_tool_ids` / `catalog_category_ids` (shared with
# B-674's grounding test); the record-shape history is written up there.
#
# OpenClaw 2026.8.1 restructured the records. A tool is now
#
#     { id: "write", description: "Create or overwrite files",
#       sectionId: "fs", profiles: ["coding"] }
#
# and `label:` survives only on the 14 CATEGORY records (`agents`, `coding`, `fs`, …).
# The old regex anchored on `id:` + `label:` adjacency, so it stopped matching tools
# entirely and matched categories instead: 14 ids, none of them a tool, while every
# assertion below still read as if it were looking at the tool set. 2026.10.1 then put an
# `executionLocation:` line between `id:` and `description:` on 14 tool records, which an
# adjacency regex on `id` / `description` / `sectionId` read as "not a tool" -- so the
# parser reads each record whole and asks which fields it carries.
#
# `sectionId` is the discriminator, and it is exact rather than convenient: no category
# record carries one. Measured on the installed catalog — 78 distinct ids = 66 tools +
# 14 categories, with ZERO in neither bucket (`nodes` and `sessions` are in both).
_tool_ids = catalog_tool_ids
_category_ids = catalog_category_ids


def test_the_catalog_parse_accounts_for_every_id():
    """The anti-vacuity guard, and deliberately stronger than a size floor.

    A floor (`len(ids) > 20`) only catches a catastrophic reshape; this catches ANY of
    them, because it requires the two record shapes to PARTITION the ids with nothing left
    over. The 2026.8.1 reshape would have failed here immediately, where the floor let a
    parse of 14 categories stand in for the tool set.
    """
    text = _catalog_text()
    tools, categories = _tool_ids(text), _category_ids(text)
    # every `id:` record in either dist spelling (C-811: `{id:`x`,` minified)
    every = {m.group(2) for m in re.finditer(
        r"""(?:^|[{,])\s*id:\s*(["'`])([a-z0-9_]+)\1\s*,""", text, re.M)}
    assert len(tools) > 20, f"only {len(tools)} tool ids — the parse went stale"
    assert categories, "no category records — the parse went stale"
    # NOT asserted: that the two sets are disjoint. Measured — `nodes` and `sessions` are
    # each BOTH a tool and a category, so the catalog shares one id namespace between the
    # two record kinds. An earlier version of this test assumed otherwise and failed on
    # the real catalog; the assumption was mine, not a defect in the parse.
    unaccounted = every - tools - categories
    assert not unaccounted, (
        f"{len(unaccounted)} catalog id(s) match neither record shape: "
        f"{sorted(unaccounted)[:10]} — the catalog changed again, fix the parser"
    )


def test_every_id_is_a_real_core_tool():
    ids = _tool_ids(_catalog_text())
    missing = sorted(SENSITIVE_TOOL_IDS - ids)
    assert not missing, f"not tools OpenClaw defines: {missing}"


def test_the_excluded_tools_still_exist_so_the_exclusion_is_a_choice():
    ids = _tool_ids(_catalog_text())
    for name in ("write", "edit", "apply_patch", "sessions_history"):
        assert name in ids, f"{name} is gone from the catalog — revisit the exclusion"


def test_sessions_history_is_still_described_as_sanitized():
    """The one word the exclusion rests on.

    Searched across the WHOLE dist, not in `tool-catalog-*.js`. OpenClaw 2026.8.2 moved the
    definition into `tool-description-presets-*.js` and left only an IMPORT behind in the
    catalog, so a lookup anchored on that one file found the import line, matched no
    assignment, and reported "the summary constant moved" about a constant that had merely
    changed address. Same class of drift C-472 fixed for 8.1: an anchor on where a thing
    happened to live rather than on the thing.

    The distinction that still matters is DEFINITION vs mention — `= "..."` — so a file that
    only imports or references the name cannot satisfy this.
    """
    # any quoting: the minified dist (C-811) writes the string as a backtick template
    pattern = re.compile(r"""SESSIONS_HISTORY_TOOL_DISPLAY_SUMMARY\s*=\s*(["'`])((?:(?!\1).)*)\1""")
    dist = require_dist()
    found = []
    # B-784: `*.js` alone made this read "the constant is gone" on 2026.9.3, which is the
    # loudest wrong answer this guard has — it names a REMOVAL. The constant was there,
    # in four `.mjs` bundles. Extensions come from _distgrounding so the two cannot drift.
    for path in sorted(p for ext in _JS_EXTS for p in dist.rglob("*" + ext)):
        m = pattern.search(path.read_text(encoding="utf-8", errors="replace"))
        if m:
            found.append((path.name, m.group(2)))
    assert found, (
        "no dist module DEFINES SESSIONS_HISTORY_TOOL_DISPLAY_SUMMARY — the constant is "
        "gone, not merely moved, so re-ground the exclusion")
    for name, summary in found:
        assert "sanitized" in summary.lower(), f"{name}: {summary}"
