"""B-1138: the pasta/slirp4netns port against OpenClaw's own ``network-mode`` module.

The recorded battery always runs; the live half runs the installed vendor function in node
over every combination of a token set, so a change in the vendor parser turns it red.
"""
from __future__ import annotations

import itertools
import json
import shutil
import subprocess

import pytest

from _distgrounding import dist_file, js_exports

from clawseccheck import sandboxnet

# (network, vendor verdict for backend podman), recorded from the 2026.12.20 function.
RECORDED = [
    ("pasta:-t", True), ("pasta:-i", True), ("pasta:-qT", True), ("pasta:--mtu", True),
    ("pasta:-x,-t", True), ("pasta:--m,-i", True),
    ("pasta:,-T1", False), ("pasta:none,-T1", False), ("pasta:eth0,--tcp-n", False),
    ("pasta: --map-gw", False), ("pasta:--,-T1", False), ("pasta:--mtu,-T1", False),
    ("pasta:-Tnone", False), ("pasta:-qTnone", False), ("pasta:-T,none", False),
    ("pasta:--map-gw,--no-map-gw", False), ("pasta:--no-map-gw,--map-gw", False),
    ("pasta:--map-host-loopback", True), ("pasta:--map-host-loopback=none", False),
    ("pasta:--MAP-GW", False), ("pasta :--map-gw", False),
    ("slirp4netns:allow_host_loopback=true", True),
    ("slirp4netns:allow_host_loopback=TRUE", False),
    ("slirp4netns: allow_host_loopback=true", False),
]

_TOKENS = (
    "--map-gw --no-map-gw --map-host-loopback --map-host-loopback=none --tcp-ns --tcp-ns=none "
    "--tcp-n --map-h --map --no-map --m --tcp-ports -T -Tnone -T1 -t -qT -qTnone -dq -i "
    "-ieth0 -x -4 --quiet --mtu --mtu=1 --bogus -- - none 10.0.0.1"
).split() + ["", " --map-gw", "--MAP-GW"]


@pytest.mark.parametrize("network,flagged", RECORDED)
def test_recorded_vendor_verdicts(network, flagged):
    assert (sandboxnet.host_access_reason(network, "podman") is not None) is flagged


@pytest.mark.skipif(shutil.which("node") is None, reason="no node on this machine")
def test_the_port_agrees_with_the_installed_dist(tmp_path):
    module = dist_file("network-mode-*.js", symbol="getBlockedNetworkModeReason",
                       contains="function hasPastaHostAccess(")
    export = js_exports(module.read_text(encoding="utf-8"))["getBlockedNetworkModeReason"]
    cases = ["pasta:" + ",".join(c) for n in (1, 2) for c in itertools.product(_TOKENS, repeat=n)]
    cases += ["pasta:" + ",".join(c)
              for c in itertools.product("--map-gw --no-map-gw -T none -i --bogus --".split(),
                                         repeat=4)]
    cases += [network for network, _ in RECORDED]
    (tmp_path / "cases.json").write_text(json.dumps(cases), encoding="utf-8")
    (tmp_path / "v.mjs").write_text(
        f"import {{{export} as f}} from {json.dumps(module.as_uri())};\n"
        "import fs from 'node:fs';\n"
        "const c = JSON.parse(fs.readFileSync('cases.json', 'utf8'));\n"
        "process.stdout.write(JSON.stringify(c.map(n => f({network: n, backend: 'podman'}))));\n",
        encoding="utf-8")
    out = subprocess.run(["node", "v.mjs"], cwd=tmp_path, capture_output=True, text=True,
                         check=True, timeout=120)
    differ = [c for c, v in zip(cases, json.loads(out.stdout))
              if (v is None) != (sandboxnet.host_access_reason(c, "podman") is None)]
    assert not differ, (len(differ), differ[:10])
