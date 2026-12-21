"""CLAWSECCHECK-B-1090 - only the package spec of a runner command is judged for pinning."""
from __future__ import annotations

import pytest

from clawseccheck.checks import _vet_mcp_package_specs, _vet_mcp_server


def _unpinned(cmd, args):
    _d, sus = _vet_mcp_server("s", {"command": cmd, "args": args})
    return [r for r in sus if "is unpinned" in r]


@pytest.mark.parametrize("cmd,args", [
    ("npx", ["-y", "some-mcp@1.2.3", "--port", "8080"]),
    ("npx", ["-y", "@scope/pkg@1.0.0", "--root", "/data"]),
    ("npx", ["-y", "pkg@1.0.0", "serve"]),
    ("npx", ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"]),
    ("uvx", ["pkg@1.0", "serve"]),
    ("npm", ["run", "build"]),
    ("npm", ["test"]),
    ("npm", ["start"]),
    ("pnpm", ["dlx", "pkg@1.0.0", "--flag"]),
    ("npm", ["exec", "pkg@1.0.0", "--", "arg"]),
])
def test_pinned_or_non_package_is_quiet(cmd, args):
    assert not _unpinned(cmd, args)


def test_message_names_package_not_server_arg():
    r = _unpinned("npx", ["-y", "@scope/pkg", "--root", "/data"])
    assert len(r) == 1 and "'npx @scope/pkg'" in r[0] and "/data" not in r[0]


@pytest.mark.parametrize("cmd,args,named", [
    ("npx", ["some-mcp"], "some-mcp"),
    ("npx", ["-y", "@scope/pkg"], "@scope/pkg"),
    ("npx", ["-y", "pkg@latest", "--port", "80"], "pkg@latest"),
    ("npx", ["-p", "pkg", "other-bin"], "pkg"),
    ("npx", ["--package=pkg", "other-bin"], "pkg"),
    ("uvx", ["--from", "pkg", "cmd"], "pkg"),
    ("uvx", ["some-mcp", "serve"], "some-mcp"),
    ("pnpm", ["dlx", "pkg"], "pkg"),
    ("bunx", ["pkg"], "pkg"),
    ("npm", ["exec", "--", "pkg", "x"], "pkg"),
    ("npm", ["install", "pkg"], "pkg"),
    ("pnpm", ["add", "pkg"], "pkg"),
])
def test_unpinned_package_stays_flagged(cmd, args, named):
    r = _unpinned(cmd, args)
    assert len(r) == 1 and f"'{cmd} {named}'" in r[0], r


def test_unparseable_args_yield_nothing():
    assert _vet_mcp_package_specs("npx", []) == []
    assert _vet_mcp_package_specs("npx", ["-y", "--yes"]) == []
    assert _vet_mcp_package_specs("npm", []) == []
    assert _vet_mcp_package_specs("npx", ["-c", "echo hi"]) == []


def test_npx_value_flag_not_a_package():
    assert _vet_mcp_package_specs("npx", ["--registry", "http://r", "pkg@1"]) == ["pkg@1"]


def test_uvx_with_extra_package_is_still_judged_and_the_tool_too():
    # `--with X` installs an extra package: it must stay judged, and the tool positional
    # after it is still the package to run (regression found when checking against dev).
    _d, s = _vet_mcp_server("s", {"command": "uvx", "args": ["--with", "extra", "tool"]})
    msgs = [r for r in s if "unpinned" in r]
    assert any("'uvx extra'" in r for r in msgs), msgs
    _d, s = _vet_mcp_server("s", {"command": "uvx", "args": ["--with", "extra@1.0", "tool@2.0"]})
    assert not [r for r in s if "unpinned" in r], s


# ---- fail-closed follow-up: unknown flags / subcommands never drop a package ----
def test_unknown_flag_then_unpinned_pkg_is_flagged():
    r = _unpinned("npx", ["--some-new-flag", "pkg"])
    assert len(r) == 1 and "'npx pkg'" in r[0]


def test_unknown_flag_value_pkg_judges_both_candidates():
    assert _vet_mcp_package_specs("npx", ["--some-new-flag", "val", "pkg@1.0.0"]) == [
        "val", "pkg@1.0.0"]
    r = _unpinned("npx", ["--some-new-flag", "val", "pkg"])
    assert len(r) == 1 and "'npx val'" in r[0]  # acceptable extra WARN naming the value


def test_unrecognised_npm_subcommand_judges_all_positionals():
    assert _vet_mcp_package_specs("npm", ["frobnicate", "pkg"]) == ["frobnicate", "pkg"]
    assert _unpinned("npm", ["frobnicate", "pkg"])


def test_npm_create_flagged():
    r = _unpinned("npm", ["create", "foo"])
    assert len(r) == 1 and "'npm foo'" in r[0]


def test_uvx_p_is_python_value_flag():
    assert _vet_mcp_package_specs("uvx", ["-p", "3.12", "tool"]) == ["tool"]
    assert _unpinned("uvx", ["-p", "3.12", "tool"])


def test_uvx_w_is_extra_package_flag():
    assert _vet_mcp_package_specs("uvx", ["-w", "extra", "tool"]) == ["extra", "tool"]


def test_npm_run_build_quiet():
    assert not _unpinned("npm", ["run", "build"])
    assert _vet_mcp_package_specs("npm", ["run", "build"]) == []


# ---- round 3: never drop a package ----
def test_unknown_flag_pinned_candidate_does_not_stop_scan():
    assert _vet_mcp_package_specs("npx", ["--new-flag", "pkg@1", "other"]) == ["pkg@1", "other"]
    assert _unpinned("npx", ["--new-flag", "pkg@1", "other"])


@pytest.mark.parametrize("sub", ["update", "up", "link", "rebuild", "outdated", "view", "pack"])
def test_fetching_npm_subcommands_judge_package(sub):
    r = _unpinned("npm", [sub, "pkg"])
    assert len(r) == 1 and "'npm pkg'" in r[0]


def test_unknown_flag_before_npm_subcommand_judges_positionals():
    assert _vet_mcp_package_specs("npm", ["--new-flag", "run", "build"]) == ["run", "build"]
    assert _vet_mcp_package_specs("npm", ["run", "build"]) == []
    assert not _unpinned("npm", ["run", "build"])
