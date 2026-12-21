"""B-1137: B174/B194 retired exec flags (gone since OpenClaw 2026.8.1) and B174 targets."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from clawseccheck.catalog import FAIL, PASS, WARN
from clawseccheck.checks import check_install_policy_gate, check_secrets_provider_exec
from clawseccheck.collector import collect

EX = {"source": "exec", "command": "/usr/local/bin/p"}


def _ctx(tmp_path: Path, config: dict, version=None):
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    (home / "openclaw.json").write_text(json.dumps(config), encoding="utf-8")
    (home / "openclaw.json").chmod(0o600)
    ctx = collect(home)
    ctx.installed_dist_version = version
    return ctx


def _ip(cfg):
    return {"security": {"installPolicy": cfg}}


def _hook(**extra):
    return {"source": "exec", "command": "/usr/local/bin/p", **extra}


@pytest.mark.parametrize("version", ["2026.12.16", "2026.8.1"])
@pytest.mark.parametrize("td", [False, True])
def test_b174_retired_flag_passes_on_modern(tmp_path, version, td):
    extra = {"allowInsecurePath": True, "allowSymlinkCommand": True}
    if td:
        extra["trustedDirs"] = ["/usr/local/bin"]
    f = check_install_policy_gate(
        _ctx(tmp_path, _ip({"enabled": True, "exec": _hook(**extra)}), version))
    assert f.status == PASS
    assert "retired" in f.fix


@pytest.mark.parametrize("version", [None, "2026.7.35", "2026.7.1-2"])
def test_b174_flag_unchanged_on_old_or_unknown(tmp_path, version):
    cfg = _ip({"enabled": True, "exec": _hook(allowInsecurePath=True)})
    assert check_install_policy_gate(_ctx(tmp_path, cfg, version)).status == FAIL
    cfg = _ip({"enabled": True, "exec": _hook(allowInsecurePath=True,
                                              trustedDirs=["/usr/local/bin"])})
    assert check_install_policy_gate(_ctx(tmp_path, cfg, version)).status == WARN


@pytest.mark.parametrize("targets", [["plugin"], ["skill"], ["bogus"]])
@pytest.mark.parametrize("hook", [True, False])
def test_b174_narrow_targets_warn(tmp_path, targets, hook):
    cfg = {"enabled": True, "targets": targets}
    if hook:
        cfg["exec"] = _hook(trustedDirs=["/usr/local/bin"])
    assert check_install_policy_gate(_ctx(tmp_path, _ip(cfg))).status == WARN


@pytest.mark.parametrize("targets", [["skill", "plugin"], ["plugin", "skill"], [], "skill", None])
def test_b174_full_or_absent_targets_pass(tmp_path, targets):
    cfg = {"enabled": True, "exec": _hook(trustedDirs=["/usr/local/bin"])}
    if targets is not None:
        cfg["targets"] = targets
    assert check_install_policy_gate(_ctx(tmp_path, _ip(cfg))).status == PASS


def test_b174_narrow_targets_do_not_hide_fail(tmp_path):
    cfg = _ip({"enabled": True, "targets": ["plugin"], "exec": _hook(allowInsecurePath=True)})
    assert check_install_policy_gate(_ctx(tmp_path, cfg)).status == FAIL


def test_b174_disabled_still_warns(tmp_path):
    assert check_install_policy_gate(
        _ctx(tmp_path, _ip({"enabled": False}))).status == WARN


def _sec(**extra):
    return {"secrets": {"providers": {"v": {**EX, **extra}}}}


@pytest.mark.parametrize("version", ["2026.12.16", "2026.8.1"])
@pytest.mark.parametrize("extra", [
    {"allowInsecurePath": True},
    {"allowInsecurePath": True, "trustedDirs": ["/usr/local/bin"]},
    {"allowSymlinkCommand": True},
])
def test_b194_retired_flags_pass_on_modern(tmp_path, version, extra):
    f = check_secrets_provider_exec(_ctx(tmp_path, _sec(**extra), version))
    assert f.status == PASS
    assert "retired" in f.fix


@pytest.mark.parametrize("version", [None, "2026.7.35", "2026.7.1-2"])
def test_b194_flags_unchanged_on_old_or_unknown(tmp_path, version):
    assert check_secrets_provider_exec(
        _ctx(tmp_path, _sec(allowInsecurePath=True), version)).status == FAIL
    assert check_secrets_provider_exec(
        _ctx(tmp_path, _sec(allowSymlinkCommand=True), version)).status == WARN


def _stamped(cfg, stamp):
    cfg = dict(cfg)
    cfg["meta"] = {"lastTouchedVersion": stamp}
    return cfg


@pytest.mark.parametrize("version", [None, "", "2026.7.35-beta.1", "2026.7.35"])
@pytest.mark.parametrize("stamp", ["2026.8.1", "9999.1.1"])
def test_stamp_only_modern_keeps_verdicts(tmp_path, version, stamp):
    """A forgeable config stamp must never clear the retired-flag verdicts."""
    cfg = _stamped(_ip({"enabled": True, "exec": _hook(allowInsecurePath=True)}), stamp)
    assert check_install_policy_gate(_ctx(tmp_path, cfg, version)).status == FAIL
    cfg = _stamped(_ip({"enabled": True, "exec": _hook(
        allowInsecurePath=True, trustedDirs=["/usr/local/bin"])}), stamp)
    assert check_install_policy_gate(_ctx(tmp_path, cfg, version)).status == WARN
    cfg = _stamped(_sec(allowInsecurePath=True), stamp)
    assert check_secrets_provider_exec(_ctx(tmp_path, cfg, version)).status == FAIL
    cfg = _stamped(_sec(allowSymlinkCommand=True), stamp)
    assert check_secrets_provider_exec(_ctx(tmp_path, cfg, version)).status == WARN


@pytest.mark.parametrize("version", ["2026.12.16", "2026.8.1"])
def test_installed_modern_passes_even_with_old_stamp(tmp_path, version):
    cfg = _stamped(_ip({"enabled": True, "exec": _hook(allowInsecurePath=True)}), "2026.7.1")
    assert check_install_policy_gate(_ctx(tmp_path, cfg, version)).status == PASS
