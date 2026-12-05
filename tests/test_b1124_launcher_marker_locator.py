"""B-1124: `find_package_root` follows OpenClaw's git-install launcher marker.

OpenClaw 2026.12.3 moved to a "git-install launcher" layout. The npm package root that PATH
resolves to stays in place (name "openclaw", the OLD version) but gains a
`.openclaw-launcher` marker holding the absolute path of
`~/.openclaw/git-install/openclaw-launcher.mjs`. The launcher runs
`dirname(launcher)/openclaw/dist/...`, and that `openclaw` slot is a symlink to
`releases/<id>/openclaw`, the package actually served. Before this fix the locator returned
the stale npm root, so the installed version read as the old one and every version-gated
check judged against it.

A marker that is present but cannot be verified returns None (UNKNOWN): the marker proves
the npm root is not what runs, so returning it would be a silent false answer.
"""
from __future__ import annotations

import json
from pathlib import Path

from clawseccheck import deptree, openclawdist


def _package(root: Path, name: str = "openclaw", version: str = "2026.12.1") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(json.dumps({"name": name, "version": version}),
                                       encoding="utf-8")
    (root / "openclaw.mjs").write_text("// entry\n", encoding="utf-8")
    return root


def _git_install(tmp_path: Path, *, name: str = "openclaw",
                 version: str = "2026.12.3") -> "tuple[Path, Path]":
    """The real layout: prefix/openclaw-launcher.mjs + prefix/openclaw -> releases/<id>/openclaw."""
    prefix = tmp_path / "home" / ".openclaw" / "git-install"
    release = _package(prefix / "releases" / "61ac94e9" / "openclaw", name, version)
    (prefix / "openclaw").symlink_to(release, target_is_directory=True)
    launcher = prefix / "openclaw-launcher.mjs"
    launcher.write_text("// launcher\n", encoding="utf-8")
    return launcher, release


def _npm_root(tmp_path: Path, marker: "str | None" = None) -> Path:
    root = _package(tmp_path / "npm" / "lib" / "node_modules" / "openclaw")
    if marker is not None:
        (root / deptree.LAUNCHER_MARKER).write_text(marker, encoding="utf-8")
    return root


def _via_path(root: Path):
    return deptree.find_package_root("openclaw", which=lambda _n: str(root / "openclaw.mjs"))


# (a) no marker: unchanged

def test_no_marker_returns_the_root_unchanged(tmp_path):
    root = _npm_root(tmp_path)
    assert _via_path(root) == root
    assert deptree.follow_launcher_marker(root, "openclaw") == root


# (b) marker: the served release, through the slot symlink

def test_marker_redirects_to_the_served_release(tmp_path):
    launcher, release = _git_install(tmp_path)
    root = _npm_root(tmp_path, f"{launcher}\n")
    assert _via_path(root) == release.resolve()


# (c) slot that names itself differently

def test_marker_to_a_slot_with_a_different_name_is_unknown(tmp_path):
    launcher, _release = _git_install(tmp_path, name="not-openclaw")
    root = _npm_root(tmp_path, f"{launcher}\n")
    assert _via_path(root) is None


# (d) malformed markers

def test_relative_marker_is_unknown(tmp_path):
    _git_install(tmp_path)
    root = _npm_root(tmp_path, "home/.openclaw/git-install/openclaw-launcher.mjs\n")
    assert _via_path(root) is None


def test_empty_marker_is_unknown(tmp_path):
    assert _via_path(_npm_root(tmp_path, "")) is None
    assert _via_path(_npm_root(tmp_path, "  \n")) is None


def test_garbage_marker_is_unknown(tmp_path):
    root = _npm_root(tmp_path)
    (root / deptree.LAUNCHER_MARKER).write_bytes(b"\xff\xfe\x00garbage")
    assert _via_path(root) is None


def test_multiline_marker_is_unknown(tmp_path):
    launcher, _release = _git_install(tmp_path)
    root = _npm_root(tmp_path, f"{launcher}\n{launcher}\n")
    assert _via_path(root) is None


def test_marker_pointing_to_a_missing_dir_is_unknown(tmp_path):
    root = _npm_root(tmp_path, str(tmp_path / "nowhere" / "openclaw-launcher.mjs"))
    assert _via_path(root) is None


def test_oversized_marker_is_unknown(tmp_path):
    launcher, _release = _git_install(tmp_path)
    root = _npm_root(tmp_path, str(launcher) + " " * 5000)
    assert _via_path(root) is None


def test_marker_that_is_a_directory_is_unknown(tmp_path):
    root = _npm_root(tmp_path)
    (root / deptree.LAUNCHER_MARKER).mkdir()
    assert _via_path(root) is None


def test_dangling_marker_symlink_is_unknown(tmp_path):
    root = _npm_root(tmp_path)
    (root / deptree.LAUNCHER_MARKER).symlink_to(tmp_path / "missing")
    assert _via_path(root) is None


# (e) the PATH-less conventional-roots fallback follows the marker too

def test_conventional_root_fallback_follows_the_marker(tmp_path):
    launcher, release = _git_install(tmp_path)
    root = _npm_root(tmp_path, f"{launcher}\n")
    found = deptree.find_package_root("openclaw", which=lambda _n: None,
                                      candidate_roots=[root])
    assert found == release.resolve()


def test_conventional_root_fallback_with_a_bad_marker_is_unknown(tmp_path):
    root = _npm_root(tmp_path, "relative/path\n")
    assert deptree.find_package_root("openclaw", which=lambda _n: None,
                                     candidate_roots=[root]) is None


# (f) the version readers see the served release

def test_describe_install_reports_the_served_version(tmp_path):
    launcher, _release = _git_install(tmp_path, version="2026.12.3")
    root = _npm_root(tmp_path, f"{launcher}\n")
    info = openclawdist.describe_install(which=lambda _n: str(root / "openclaw.mjs"))
    assert info is not None
    assert info.version == "2026.12.3"


def test_describe_install_without_a_marker_reports_the_npm_version(tmp_path):
    root = _npm_root(tmp_path)
    info = openclawdist.describe_install(which=lambda _n: str(root / "openclaw.mjs"))
    assert info is not None
    assert info.version == "2026.12.1"


def test_describe_install_with_a_bad_marker_is_none(tmp_path):
    root = _npm_root(tmp_path, "garbage")
    assert openclawdist.describe_install(which=lambda _n: str(root / "openclaw.mjs")) is None
