"""B-1138: B4 must not PASS "sandboxed" for a sandbox network OpenClaw rates host access.

Vendor predicate (12.16 triage W1/W9): the network is compared after a JS trim + lowercase;
``host`` and ``container:<id>`` are dangerous on any backend; on backend ``podman`` also
``slirp4netns:allow_host_loopback=true`` (last wins) and ``pasta:`` with ``--map-gw``,
``--map-host-loopback`` / ``-T`` / ``--tcp-ns`` not ``none``. The vendor predicate is total
over strings, so there is deliberately NO UNKNOWN path; a non-string network or backend is
schema-invalid (the vendor throws) and keeps the old verdict. The consent flag
``dangerous_network_mode`` is NOT read: the vendor audit rates these critical anyway.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from clawseccheck import sandboxnet
from clawseccheck.catalog import FAIL, PASS
from clawseccheck.checks import check_sandbox
from clawseccheck.checks import _shared
from clawseccheck.collector import Context


def _ctx(cfg: dict) -> Context:
    c = Context(home=Path("/nonexistent"))
    c.config = cfg
    c.include_host = True
    return c


def _defaults(network, backend=None, **extra) -> dict:
    sb = {"mode": "all", "docker": {"network": network}, **extra}
    if backend is not None:
        sb["backend"] = backend
    return {"agents": {"defaults": {"sandbox": sb}}}


BAD_DEFAULTS = [
    ("host", "docker"), ("HOST", "docker"), (" Host\u00a0", None), ("\ufeffhost", "docker"),
    ("container:abc", "docker"), ("Container:ABC", "podman"),
    ("slirp4netns:allow_host_loopback=true", "podman"),
    ("SLIRP4NETNS:allow_host_loopback=true", " podman "),
    ("slirp4netns:allow_host_loopback=false,allow_host_loopback=true", "podman"),
    ("pasta:--map-gw", "podman"),
    ("pasta:--map-host-loopback,10.0.0.1", "podman"),
    ("pasta:--map-host-loopback=10.0.0.1", "podman"),
    ("pasta:--map-h,10.0.0.1", "podman"),
    ("pasta:-T,auto", "podman"),
    ("PASTA:-T,auto", "podman"),
    ("pasta:-T80", "podman"),
    ("pasta:--tcp-ns,5", "podman"),
    ("pasta:--tcp-n=5", "podman"),
    ("pasta:-T", "podman"),
]

CLEAN_DEFAULTS = [
    ("bridge", "podman"), ("none", "podman"), ("my-net", "podman"),
    ("slirp4netns:allow_host_loopback=false", "podman"),
    ("slirp4netns:allow_host_loopback=true,allow_host_loopback=false", "podman"),
    ("slirp4netns", "podman"), ("pasta", "podman"), ("pasta:", "podman"),
    ("pasta:--map-gw,--no-map-gw", "podman"),
    ("pasta:--no-map-gw", "podman"),
    # the vendor drops an exact --map-gw first, then a --no-map-gw anywhere cancels it
    ("pasta:--no-map-gw,--map-gw", "podman"),
    ("slirp4netns:allow_host_loopback=TRUE", "podman"),  # the value is exact
    ("pasta:-T,none", "podman"), ("pasta:--tcp-ns,none", "podman"),
    ("pasta:--map-host-loopback,none", "podman"),
    ("pasta:--m", "podman"),  # ambiguous prefix: matches nothing
    # a podman-only shape on any other backend is not the vendor's podman verdict
    ("pasta:--map-gw", "docker"), ("pasta:--map-gw", None),
    ("slirp4netns:allow_host_loopback=true", "docker"),
]


@pytest.mark.parametrize("network,backend", BAD_DEFAULTS)
def test_defaults_host_access_network_fails(network, backend):
    f = check_sandbox(_ctx(_defaults(network, backend)))
    assert f.status == FAIL, (network, backend, f.detail)


@pytest.mark.parametrize("network,backend", BAD_DEFAULTS[:7])
def test_consent_flag_does_not_clear_the_finding(network, backend):
    cfg = _defaults(network, backend, dangerous_network_mode=True)
    assert check_sandbox(_ctx(cfg)).status == FAIL


@pytest.mark.parametrize("network,backend", CLEAN_DEFAULTS)
def test_clean_control_networks_pass(network, backend):
    f = check_sandbox(_ctx(_defaults(network, backend)))
    assert f.status == PASS, (network, backend, f.detail)


@pytest.mark.parametrize("bad", [5, True, ["host"], {"a": 1}, None])
def test_non_string_network_keeps_old_verdict(bad):
    assert check_sandbox(_ctx(_defaults(bad, "podman"))).status == PASS


@pytest.mark.parametrize("bad", [5, True, ["podman"], {"a": 1}])
def test_non_string_backend_does_not_crash_or_flag(bad):
    cfg = _defaults("pasta:--map-gw", bad)
    assert check_sandbox(_ctx(cfg)).status == PASS


def test_host_detail_text_is_unchanged():
    f = check_sandbox(_ctx(_defaults("host", "docker")))
    assert f.detail == "agents.defaults.sandbox.docker.network=host (no network isolation)"
    f = check_sandbox(_ctx(_defaults("HOST", "docker")))
    assert f.detail == "agents.defaults.sandbox.docker.network=host (no network isolation)"


def _agent_cfg(defaults_sb: dict, agent_sb: dict, key="list") -> dict:
    agent = {"name": "w", "sandbox": agent_sb}
    if key == "entries":
        return {"agents": {"defaults": {"sandbox": defaults_sb}, "entries": {"w": {"sandbox": agent_sb}}}}
    return {"agents": {"defaults": {"sandbox": defaults_sb}, "list": [agent]}}


@pytest.mark.parametrize("key", ["list", "entries"])
def test_per_agent_own_network_fails(key):
    cfg = _agent_cfg({"mode": "all"}, {"backend": "podman", "docker": {"network": "pasta:--map-gw"}}, key)
    f = check_sandbox(_ctx(cfg))
    assert f.status == FAIL
    assert any("w" in e and "pasta:--map-gw" in e for e in f.evidence)


def test_per_agent_host_in_any_case_fails():
    cfg = _agent_cfg({"mode": "all"}, {"docker": {"network": "HOST"}})
    assert check_sandbox(_ctx(cfg)).status == FAIL


def test_podman_agent_inherits_dangerous_defaults_network():
    cfg = _agent_cfg(
        {"mode": "all", "docker": {"network": "pasta:--map-gw"}},
        {"backend": "podman"},
    )
    f = check_sandbox(_ctx(cfg))
    assert f.status == FAIL
    assert any("agent 'w'" in e for e in f.evidence)


def test_podman_default_inherited_by_docker_agent_reports_once():
    cfg = _agent_cfg(
        {"mode": "all", "backend": "podman", "docker": {"network": "pasta:--map-gw"}},
        {"mode": "all"},
    )
    f = check_sandbox(_ctx(cfg))
    assert f.status == FAIL
    assert not any("agent 'w'" in e for e in f.evidence)


def test_docker_backend_agent_with_pasta_passes():
    cfg = _agent_cfg({"mode": "all"}, {"backend": "docker", "docker": {"network": "pasta:--map-gw"}})
    assert check_sandbox(_ctx(cfg)).status == PASS


def test_shared_scope_discards_agent_network():
    cfg = _agent_cfg(
        {"mode": "all", "scope": "shared"},
        {"backend": "podman", "docker": {"network": "pasta:--map-gw"}},
    )
    assert check_sandbox(_ctx(cfg)).status == PASS


def test_clean_podman_bridge_agent_passes():
    cfg = _agent_cfg({"mode": "all"}, {"backend": "podman", "docker": {"network": "bridge"}})
    assert check_sandbox(_ctx(cfg)).status == PASS


def test_js_whitespace_matches_shared_trim():
    assert sandboxnet._JS_WHITESPACE == _shared._JS_WHITESPACE


def test_the_fix_names_the_consent_flag_as_advice_only():
    f = check_sandbox(_ctx(_defaults("pasta:--map-gw", "podman")))
    assert "dangerous_network_mode" in f.fix


def test_lowercase_t_is_tcp_ports_not_tcp_ns():
    assert check_sandbox(_ctx(_defaults("pasta:-t,80", "podman"))).status == PASS


# OpenClaw 12.17+ resolveSandboxBackendId: built-in backend ids are case-insensitive.
@pytest.mark.parametrize("backend", ["Podman", "PODMAN", " pOdMaN "])
def test_builtin_backend_id_is_case_insensitive(backend):
    f = check_sandbox(_ctx(_defaults("pasta:--map-gw", backend=backend)))
    assert f.status == FAIL


def test_docker_backend_any_case_matches_lowercase():
    assert sandboxnet.backend_id("Docker") == "docker"
    assert sandboxnet.backend_id("SSH") == "ssh"


def test_plugin_backend_id_keeps_its_case():
    assert sandboxnet.backend_id("MyPlugin") == "MyPlugin"
    assert sandboxnet.host_access_reason("pasta:--map-gw", "MyPodman") is None
