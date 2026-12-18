"""CLAWSECCHECK-B-1116 - a skill subdirectory the walk cannot enter makes the monitor's tree
fingerprint INCOMPLETE instead of silently dropping it and still claiming completeness."""
from __future__ import annotations

import os
import types
from pathlib import Path

import pytest

from clawseccheck.monitordims import _skills
from clawseccheck.monitordims._skills import _skill_sig

pytestmark = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="chmod 000 does not block a root user",
)


@pytest.fixture(autouse=True)
def _no_b62(monkeypatch):
    # The capability-family lookup needs a full Context; it is not what is under test.
    monkeypatch.setattr(_skills, "_b62_families", lambda name, ctx: frozenset())
    monkeypatch.setattr(_skills, "_scan_truncated_skills", lambda ctx: set())


def _ctx(skill_dir: Path):
    return types.SimpleNamespace(
        installed_skills={"s": "# s\n"},
        installed_skill_dirs={"s": skill_dir},
        limit_hits=[],
    )


def _skill(tmp_path: Path) -> Path:
    d = tmp_path / "s"
    (d / "sub").mkdir(parents=True)
    (d / "a.py").write_text("a\n")
    (d / "sub" / "b.py").write_text("b\n")
    return d


def test_readable_tree_is_complete(tmp_path):
    entry = _skill_sig(_ctx(_skill(tmp_path)))["s"]
    assert entry["tree_complete"] is True


def test_unreadable_subdirectory_makes_the_tree_incomplete(tmp_path):
    d = _skill(tmp_path)
    sub = d / "sub"
    sub.chmod(0o000)
    try:
        entry = _skill_sig(_ctx(d))["s"]
    finally:
        sub.chmod(0o755)
    assert entry["tree_complete"] is False
