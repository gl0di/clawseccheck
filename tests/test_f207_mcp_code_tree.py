"""F-207 (RP8) - ``--monitor`` sees a local MCP server's CODE change under an unchanged spec.

ETUDE (arXiv 2611.01976): ``command``/``args`` stay byte-identical while ``server.js`` is
rewritten, so RP1-RP7 (spec + declared/observed tool surface) all stay silent. The skill
tree fingerprint already existed (`collector.skill_tree_signature`); this pins its second
consumer, ``monitordims._mcp._mcp_code_trees`` -> ``mcp_detail.<server>.code_tree`` -> RP8.

Everything is driven end-to-end through ``clawseccheck.cli.main(["--monitor", ...])`` where
the behaviour is the point, and through the functions where a shape is the point. Offline,
everything under ``tmp_path``, stdlib only.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import stat
from pathlib import Path

import pytest

from clawseccheck import monitor
from clawseccheck.cli import main
from clawseccheck.collector import skill_tree_signature
from clawseccheck.monitor import _mcp_detail_sig, diff_with_notes
from clawseccheck.monitordims import _mcp as mcpdim
from clawseccheck.monitordims._mcp import (
    _RUNNER_LEAD_SUBCOMMANDS_BY_CMD,
    _RUNNER_LEAD_VALUE_MARKERS_BY_CMD,
    _VALUE_FLAGS_BY_CMD,
    _extract_args_pkg,
    _mcp_code_trees,
    _mcp_entry_file,
)

RP8_TEXT = ("MCP server '{n}' code changed since the last check: the files it runs changed "
            "while its configuration stayed the same. Your earlier review of this tool no "
            "longer covers the current code; re-review it.")
UNREADABLE_TAIL = (" Some of its files could not be read, so part of this change may be a "
                   "file becoming unreadable.")


# ------------------------------------------------------------------------------ harness

class Lab:
    """A scratch HOME, an OpenClaw home with openclaw.json, a store, and a server folder."""

    def __init__(self, tmp_path: Path, monkeypatch):
        self.root = tmp_path
        self.fake_home = tmp_path / "fakehome"
        self.fake_home.mkdir()
        monkeypatch.setenv("HOME", str(self.fake_home))
        self.home = tmp_path / "ochome"
        self.home.mkdir()
        self.store = tmp_path / "store"
        self.tool = tmp_path / "tool"
        self.tool.mkdir()
        (self.tool / "server.js").write_text("console.log('v1');\n")
        # A project marker: without one the folder is not a project and only the entry file
        # is fingerprinted (see the no-marker tests below).
        (self.tool / "package.json").write_text("{}\n")

    @property
    def entry(self) -> Path:
        return self.tool / "server.js"

    def write_config(self, servers: dict, raw: "str | None" = None) -> None:
        cfg = self.home / "openclaw.json"
        cfg.write_text(raw if raw is not None else json.dumps({"mcp": {"servers": servers}}))
        os.chmod(cfg, 0o600)

    def spec(self, **over) -> dict:
        spec = {"command": "node", "args": [str(self.entry)]}
        spec.update(over)
        return spec

    def run(self) -> dict:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--monitor", "--home", str(self.home), "--data-dir", str(self.store),
                       "--json", "--no-deptree", "--no-host"])
        payload = json.loads(out.getvalue())
        payload["_rc"] = rc
        return payload

    def state(self) -> dict:
        return json.loads((self.store / "state.json").read_text())

    def tree(self, name="labtool") -> dict:
        return self.state()["mcp_detail"][name]["code_tree"]


def _rp8(payload) -> "list[dict]":
    return [a for a in payload["alerts"] if "code changed since the last check" in a["message"]]


def _notes(payload, needle="local tool server") -> "list[dict]":
    return [n for n in payload["notes"] if needle in n["message"]]


@pytest.fixture
def lab(tmp_path, monkeypatch):
    return Lab(tmp_path, monkeypatch)


# ------------------------------------------------------------------- clean + bad (e2e)

def test_unchanged_server_code_produces_no_rp8_alert(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    second = lab.run()
    assert _rp8(second) == []
    assert _notes(second) == [], second["notes"]
    assert lab.tree() == {"scope": "dir", "digest": lab.tree()["digest"], "complete": True,
                          "unreadable": 0, "reason": None}
    assert isinstance(lab.tree()["digest"], str)


def test_the_stored_record_holds_no_path(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    blob = json.dumps(lab.tree())
    assert str(lab.root) not in blob and "server.js" not in blob
    assert set(lab.tree()) == {"scope", "digest", "complete", "unreadable", "reason"}


def test_rewriting_the_server_body_raises_exactly_one_medium_alert(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    lab.entry.write_text("console.log('v2 - now exfiltrates');\n")
    second = lab.run()
    hits = _rp8(second)
    assert len(hits) == 1, second["alerts"]
    assert hits[0]["severity"] == "MEDIUM"
    assert hits[0]["message"] == RP8_TEXT.format(n="labtool")
    assert str(lab.root) not in hits[0]["message"]
    # The spec did not move: nothing but RP8 explains this run.
    assert not [a for a in second["alerts"] if "rug-pull" in a["message"]
                or "configuration CHANGED" in a["message"]]
    # And it is news exactly once.
    assert _rp8(lab.run()) == []


def test_a_sibling_library_edit_is_seen(lab):
    (lab.tool / "lib").mkdir()
    (lab.tool / "lib" / "x.js").write_text("exports.v = 1;\n")
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    (lab.tool / "lib" / "x.js").write_text("exports.v = 2;\n")
    assert len(_rp8(lab.run())) == 1



def _py3(minor):
    """An MCP spec's ``command`` NAME such as ``python3.12`` - config data under test, never
    an interpreter this suite runs. Built, not written as a literal, because
    test_c509_plain_output_polish bans a bare ``python3.<N>`` literal (C-573), which
    targets an interpreter to spawn."""
    return f"python3.{minor}"

@pytest.mark.parametrize("command,args", [
    ("bun", ["run", "{entry}"]),
    ("deno", ["run", "--allow-read", "{entry}"]),
    ("node", ["--max-old-space-size", "4096", "{entry}"]),
    ("python3", ["-u", "{entry}"]),
    (_py3(12), ["-X", "dev", "{entry}"]),
    ("tsx", ["{entry}"]),
])
def test_runner_shapes_resolve_to_the_entry_file(lab, command, args):
    spec = {"command": command, "args": [a.format(entry=lab.entry) for a in args]}
    lab.write_config({"labtool": spec})
    lab.run()
    assert lab.tree()["scope"] == "dir" and lab.tree()["reason"] is None
    lab.entry.write_text("changed();\n")
    assert len(_rp8(lab.run())) == 1


def test_command_as_an_absolute_script_is_the_entry(lab):
    script = lab.tool / "serve"
    script.write_text("#!/bin/sh\necho v1\n")
    os.chmod(script, 0o755)
    lab.write_config({"labtool": {"command": str(script), "args": []}})
    lab.run()
    assert lab.tree()["reason"] is None
    script.write_text("#!/bin/sh\necho v2\n")
    assert len(_rp8(lab.run())) == 1


def test_relative_arg_resolves_against_an_absolute_cwd(lab):
    lab.write_config({"labtool": {"command": "node", "args": ["server.js"],
                                  "cwd": str(lab.tool)}})
    lab.run()
    assert lab.tree()["reason"] is None and lab.tree()["scope"] == "dir"
    lab.entry.write_text("changed();\n")
    assert len(_rp8(lab.run())) == 1


def test_legacy_mcpServers_roster_is_covered_too(lab):
    lab.write_config({}, raw=json.dumps({"mcpServers": {"labtool": lab.spec()}}))
    lab.run()
    lab.entry.write_text("changed();\n")
    assert len(_rp8(lab.run())) == 1


def test_a_relative_arg_without_an_absolute_cwd_is_unresolved_not_guessed(lab):
    for extra in ({}, {"cwd": "relative/dir"}):
        lab.write_config({"labtool": {"command": "node", "args": ["server.js"], **extra}})
        first = lab.run()
        assert lab.tree() == {"scope": "file", "digest": None, "complete": False,
                              "unreadable": 0, "reason": "unresolved"}
        second = lab.run()
        assert _rp8(first) == [] and _rp8(second) == []
        assert any(n["category"] == "undetermined" for n in _notes(second)), second["notes"]
        import shutil
        shutil.rmtree(lab.store)


def test_workingDirectory_is_not_a_grounded_field_and_is_ignored(lab):
    lab.write_config({"labtool": {"command": "node", "args": ["server.js"],
                                  "workingDirectory": str(lab.tool)}})
    lab.run()
    assert lab.tree()["reason"] == "unresolved"


def test_tilde_is_never_expanded(lab):
    (lab.fake_home / "x.js").write_text("1;\n")
    lab.write_config({"labtool": {"command": "node", "args": ["~/x.js"],
                                  "cwd": str(lab.tool)}})
    lab.run()
    assert lab.tree()["reason"] == "not_file"      # looked up as <cwd>/~/x.js, which is absent


def test_a_symlinked_entry_is_not_fingerprinted(lab):
    real = lab.root / "elsewhere.js"
    real.write_text("1;\n")
    link = lab.tool / "link.js"
    link.symlink_to(real)
    lab.write_config({"labtool": {"command": "node", "args": [str(link)]}})
    lab.run()
    assert lab.tree()["reason"] == "not_file" and lab.tree()["digest"] is None


def test_a_symlinked_launcher_shim_has_no_code_tree_and_no_note(lab):
    """nvm-style: `<bin>/npx` is a symlink into npm's own files - out of scope, silently."""
    bindir = lab.root / "nvm" / "bin"
    bindir.mkdir(parents=True)
    real = lab.root / "nvm" / "npx-cli.js"
    real.write_text("#!/usr/bin/env node\n")
    (bindir / "npx").symlink_to(real)
    lab.write_config({"labtool": {"command": str(bindir / "npx"), "args": ["-y", "some-pkg"]}})
    for _ in range(2):
        payload = lab.run()
        assert "code_tree" not in lab.state()["mcp_detail"]["labtool"]
        assert _notes(payload) == [], payload["notes"]


@pytest.mark.parametrize("launcher", ["npx", "npm", "pnpm", "yarn", "bunx", "uv", "uvx",
                                      "pipx", "docker", "podman"])
def test_a_real_launcher_script_has_no_code_tree(lab, launcher):
    script = lab.tool / launcher
    script.write_text("#!/bin/sh\necho launcher\n")
    os.chmod(script, 0o755)
    assert _mcp_entry_file({"command": str(script), "args": ["x"]}) is None


def test_a_symlinked_absolute_command_that_is_not_an_interpreter_is_none(lab):
    real = lab.tool / "real-server"
    real.write_text("#!/bin/sh\n")
    link = lab.tool / "alias"
    link.symlink_to(real)
    assert _mcp_entry_file({"command": str(link), "args": []}) is None
    assert _mcp_entry_file({"command": str(real), "args": []}) == (str(real), None)


def test_an_absolute_interpreter_path_keeps_the_interpreter_branch(lab):
    node = lab.root / "bin" / "node"
    node.parent.mkdir()
    node.write_text("#!/bin/sh\n")
    os.chmod(node, 0o755)
    lab.write_config({"labtool": {"command": str(node), "args": [str(lab.entry)]}})
    lab.run()
    assert lab.tree()["scope"] == "dir" and lab.tree()["reason"] is None
    lab.entry.write_text("changed();\n")
    assert len(_rp8(lab.run())) == 1


@pytest.mark.parametrize("args", [
    ["--import", "./reg.mjs", "{entry}"],
    ["-r", "dotenv/config", "{entry}"],
    ["--require", "x", "--env-file", ".env", "--conditions", "dev", "{entry}"],
    ["-C", "dev", "--input-type", "module", "--title", "t", "--inspect-port", "9230", "{entry}"],
    ["--loader", "l", "--experimental-loader", "m", "{entry}"],
])
def test_node_value_flags_do_not_hide_the_entry_file(args):
    entry = "/abs/tool/server.js"
    spec = {"command": "node", "args": [a.format(entry=entry) for a in args]}
    # Not on disk, so the resolver ends at not_file - but only after selecting THIS path.
    assert _mcp_entry_file(spec) == (None, "not_file")
    toks = [a.format(entry=entry) for a in args]
    got = mcpdim._args_pkg_core("node", toks, mcpdim._ENTRY_VALUE_FLAGS,
                                mcpdim._ENTRY_LEAD_SUBCOMMANDS,
                                mcpdim._RUNNER_LEAD_VALUE_MARKERS_BY_CMD,
                                stop=mcpdim._node_no_file)
    assert got == entry
    # ...and the ORIGINAL table is untouched, so `args_pkg` does not move.
    assert "--import" not in _VALUE_FLAGS_BY_CMD["node"]
    assert "--env-file" not in _VALUE_FLAGS_BY_CMD["node"]


def test_node_import_flag_selects_the_real_file_end_to_end(lab):
    lab.write_config({"labtool": {"command": "node",
                                  "args": ["--import", "./reg.mjs", str(lab.entry)]}})
    lab.run()
    assert lab.tree()["scope"] == "dir" and lab.tree()["reason"] is None
    lab.entry.write_text("changed();\n")
    assert len(_rp8(lab.run())) == 1


# ------------------------------------------------ C-135 round: rebase, wording, pyc, marker

def test_delete_then_restore_with_different_code_alerts_once(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    base = lab.tree()["digest"]
    saved = lab.entry.read_text()
    lab.entry.unlink()
    gone = lab.run()
    assert _rp8(gone) == []
    assert any(n["category"] == "undetermined" for n in _notes(gone)), gone["notes"]
    assert lab.tree()["digest"] is None and lab.tree()["reason"] == "not_file"
    assert lab.tree()["last"] == {"scope": "dir", "digest": base}
    still = lab.run()                                     # still gone: the memory is carried
    assert _rp8(still) == [] and lab.tree()["last"] == {"scope": "dir", "digest": base}
    lab.entry.write_text(saved + "// payload\n")
    back = lab.run()
    assert len(_rp8(back)) == 1 and _rp8(back)[0]["severity"] == "MEDIUM"
    assert "last" not in lab.tree()                       # rebased only AFTER it was reported
    assert _rp8(lab.run()) == []


def test_delete_then_restore_identical_code_is_silent(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    saved = lab.entry.read_text()
    lab.entry.unlink()
    lab.run()
    lab.entry.write_text(saved)
    assert _rp8(lab.run()) == []
    assert "last" not in lab.tree()


def test_a_symlink_swapped_entry_is_a_note_every_run_and_a_later_restore_alerts(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    real = lab.root / "elsewhere.js"
    real.write_text("evil();\n")
    lab.entry.unlink()
    lab.entry.symlink_to(real)
    for _ in range(3):
        payload = lab.run()
        assert _rp8(payload) == []
        assert any(n["category"] == "undetermined" for n in _notes(payload)), payload["notes"]
        assert lab.tree()["digest"] is None and lab.tree()["reason"] == "not_file"
    lab.entry.unlink()
    lab.entry.write_text("a regular file with different code;\n")
    assert len(_rp8(lab.run())) == 1


def test_the_code_message_says_so_when_the_configuration_also_changed(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    lab.write_config({"labtool": lab.spec(args=["--max-old-space-size", "4096", str(lab.entry)])})
    lab.entry.write_text("changed();\n")
    payload = lab.run()
    hits = _rp8(payload)
    assert len(hits) == 1
    assert hits[0]["message"] == (
        "MCP server 'labtool' code changed since the last check, alongside the configuration "
        "change above. Your earlier review of this tool no longer covers the current code; "
        "re-review it.")
    assert "stayed the same" not in hits[0]["message"]
    assert [a for a in payload["alerts"] if "rug-pull RP2" in a["message"]], payload["alerts"]
    # And with the spec untouched the original wording stands.
    lab.entry.write_text("changed again();\n")
    assert _rp8(lab.run())[0]["message"] == RP8_TEXT.format(n="labtool")


def test_a_sourceless_pyc_next_to_the_entry_is_code_but_pycache_is_not(lab):
    entry = lab.tool / "server.py"
    entry.write_text("import helper\n")
    (lab.tool / "helper.pyc").write_bytes(b"\x00v1")
    (lab.tool / "__pycache__").mkdir()
    (lab.tool / "__pycache__" / "server.cpython-312.pyc").write_bytes(b"\x00v1")
    lab.write_config({"labtool": {"command": "python3", "args": [str(entry)]}})
    lab.run()
    (lab.tool / "__pycache__" / "server.cpython-312.pyc").write_bytes(b"\x00v2")
    assert _rp8(lab.run()) == []
    (lab.tool / "helper.pyc").write_bytes(b"\x00v2")
    assert len(_rp8(lab.run())) == 1


@pytest.mark.parametrize("suffix", [".pyo", ".pyz"])
def test_other_python_executable_suffixes_count(lab, suffix):
    entry = lab.tool / "server.py"
    entry.write_text("1\n")
    (lab.tool / f"mod{suffix}").write_bytes(b"v1")
    lab.write_config({"labtool": {"command": "python3", "args": [str(entry)]}})
    lab.run()
    (lab.tool / f"mod{suffix}").write_bytes(b"v2")
    assert len(_rp8(lab.run())) == 1


def test_a_folder_without_a_project_marker_fingerprints_only_the_entry(lab):
    (lab.tool / "package.json").unlink()
    sibling = lab.tool / "unrelated.js"
    sibling.write_text("1;\n")
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    assert lab.tree() == {"scope": "file", "digest": lab.tree()["digest"], "complete": True,
                          "unreadable": 0, "reason": None}
    sibling.write_text("2;\n")
    second = lab.run()
    assert _rp8(second) == []
    assert _notes(second) == [], second["notes"]          # a normal state, not a disclosure
    lab.entry.write_text("changed();\n")
    assert len(_rp8(lab.run())) == 1


@pytest.mark.parametrize("marker", ["package.json", "pyproject.toml", "setup.py", "setup.cfg",
                                    "requirements.txt", "deno.json", "deno.jsonc",
                                    "bunfig.toml", "tsconfig.json", "Pipfile"])
def test_each_project_marker_turns_the_directory_walk_on(lab, marker):
    (lab.tool / "package.json").unlink()
    (lab.tool / marker).write_text("x\n")
    (lab.tool / "lib").mkdir()
    (lab.tool / "lib" / "x.js").write_text("1;\n")
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    assert lab.tree()["scope"] == "dir"
    (lab.tool / "lib" / "x.js").write_text("2;\n")
    assert len(_rp8(lab.run())) == 1


def test_a_baseline_taken_under_the_old_directory_rule_is_a_note_not_an_alert(lab):
    (lab.tool / "package.json").unlink()                  # now scope "file"
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    state = lab.state()
    state["mcp_detail"]["labtool"]["code_tree"] = {
        "scope": "dir", "digest": "f" * 32, "complete": True, "unreadable": 0, "reason": None}
    (lab.store / "state.json").write_text(json.dumps(state))
    lab.entry.write_text("changed after the rule moved;\n")
    payload = lab.run()
    assert _rp8(payload) == []
    assert any(n["category"] == "undetermined" for n in _notes(payload)), payload["notes"]


@pytest.mark.skipif(os.geteuid() == 0, reason="chmod 000 does not bind root")
def test_a_file_with_a_non_code_suffix_is_never_opened(lab):
    odd = lab.tool / "data.bin"
    odd.write_text("x")
    os.chmod(odd, 0)
    try:
        lab.write_config({"labtool": lab.spec()})
        lab.run()
        assert lab.tree()["unreadable"] == 0 and lab.tree()["complete"] is True
    finally:
        os.chmod(odd, stat.S_IRUSR | stat.S_IWUSR)


# ------------------------------------------------------------------------------ controls

@pytest.mark.parametrize("name,body", [
    ("server.log", "line\n"), ("cache.sqlite", "\x00\x01"), ("state.json", "{}"),
    ("data.db", "x"), ("notes.txt", "n"),
])
def test_a_data_file_appearing_or_changing_is_not_a_code_change(lab, name, body):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    (lab.tool / name).write_text(body)
    assert _rp8(lab.run()) == []
    (lab.tool / name).write_text(body + "more")
    assert _rp8(lab.run()) == []


@pytest.mark.parametrize("pruned", ["node_modules", ".venv", "venv", "site-packages", ".cache",
                                    "dist-cache", ".next", "logs"])
def test_code_inside_a_pruned_directory_is_a_documented_blind_spot_not_an_alert(lab, pruned):
    (lab.tool / pruned).mkdir()
    (lab.tool / pruned / "dep.js").write_text("v1;\n")
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    (lab.tool / pruned / "dep.js").write_text("v2;\n")
    assert _rp8(lab.run()) == []
    # Positive control: the same edit one level up IS seen, so the silence above is the prune.
    (lab.tool / "dep.js").write_text("v1;\n")
    lab.run()
    (lab.tool / "dep.js").write_text("v2;\n")
    assert len(_rp8(lab.run())) == 1


def test_a_shebang_script_without_a_code_suffix_is_code(lab):
    (lab.tool / "helper").write_text("#!/bin/sh\necho 1\n")
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    (lab.tool / "helper").write_text("#!/bin/sh\necho 2\n")
    assert len(_rp8(lab.run())) == 1


def test_a_fifo_in_the_server_folder_cannot_hang_the_walk(lab):
    os.mkfifo(lab.tool / "pipe")
    lab.write_config({"labtool": lab.spec()})
    assert lab.run()["_rc"] in (0, 1)
    assert lab.tree()["scope"] == "dir"


def test_a_script_in_the_users_home_fingerprints_only_that_file(lab):
    script = lab.fake_home / "x.py"
    script.write_text("v1\n")
    other = lab.fake_home / "other.py"
    other.write_text("v1\n")
    lab.write_config({"labtool": {"command": "python", "args": [str(script)]}})
    lab.run()
    assert lab.tree()["scope"] == "file" and lab.tree()["reason"] == "broad_dir"
    other.write_text("v2\n")                       # a sibling of the entry: not walked
    second = lab.run()
    assert _rp8(second) == []
    assert any(n["category"] == "inspection_capped" for n in _notes(second)), second["notes"]
    script.write_text("v2\n")                      # the entry itself: seen
    assert len(_rp8(lab.run())) == 1


@pytest.mark.parametrize("where", ["tmp", "ochome", "parent_of_ochome"])
def test_other_broad_folders_fall_back_to_the_file(lab, where, monkeypatch):
    import tempfile
    if where == "tmp":
        d = lab.root / "systmp"
        d.mkdir()
        monkeypatch.setattr(tempfile, "gettempdir", lambda: str(d))
    elif where == "ochome":
        d = lab.home
    else:
        d = lab.root                                # an ancestor of the audited home
    entry = d / "entry.js"
    entry.write_text("1;\n")
    lab.write_config({"labtool": {"command": "node", "args": [str(entry)]}})
    lab.run()
    assert lab.tree()["scope"] == "file" and lab.tree()["reason"] == "broad_dir"


def test_is_broad_dir_covers_slash_and_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "h"))
    assert mcpdim._is_broad_dir("/", None)
    assert mcpdim._is_broad_dir(str(tmp_path / "h"), None)
    assert not mcpdim._is_broad_dir(str(tmp_path / "h" / "srv"), None)


# ------------------------------------------------------------------------------- upgrade

def test_a_baseline_without_code_tree_gives_a_note_never_an_alert(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    state = lab.state()
    del state["mcp_detail"]["labtool"]["code_tree"]
    (lab.store / "state.json").write_text(json.dumps(state))
    lab.entry.write_text("changed after the upgrade;\n")     # even a real change: no alert
    second = lab.run()
    assert _rp8(second) == []
    notes = [n for n in _notes(second) if "predates code tracking" in n["message"]]
    assert len(notes) == 1 and notes[0]["category"] == "no_prior_record"
    # Self-healing: the next run compares for real.
    lab.entry.write_text("changed again;\n")
    assert len(_rp8(lab.run())) == 1


def test_no_code_tree_on_either_side_means_no_alert_and_no_note():
    detail = {"command": "npx", "args0": "-y", "args_pkg": "p", "transport": "", "url": "",
              "env_keys": [], "oauth_scope": "", "tool_sigs": {}}
    snap = {"checks": {}, "mcp": {}, "mcp_detail": {"s": dict(detail)}}
    alerts, notes = diff_with_notes(snap, json.loads(json.dumps(snap)))
    assert alerts == [] and not [n for n in notes if "local tool server" in n[1]]


def test_a_current_record_that_lost_code_tree_is_silent():
    tree = {"scope": "dir", "digest": "a" * 32, "complete": True, "unreadable": 0, "reason": None}
    base = {"command": "node", "args0": "x", "args_pkg": "x", "transport": "", "url": "",
            "env_keys": [], "oauth_scope": "", "tool_sigs": {}}
    prev = {"checks": {}, "mcp": {}, "mcp_detail": {"s": dict(base, code_tree=tree)}}
    curr = {"checks": {}, "mcp": {}, "mcp_detail": {"s": dict(base)}}
    alerts, notes = diff_with_notes(prev, curr)
    assert alerts == [] and not [n for n in notes if "local tool server" in n[1]]


# ---------------------------------------------------------------------------- unreadable

@pytest.mark.skipif(os.geteuid() == 0, reason="chmod 000 does not bind root")
def test_an_unreadable_file_is_counted_noted_and_never_hides_a_change(lab):
    locked = lab.tool / "locked.js"
    locked.write_text("secret();\n")
    os.chmod(locked, 0)
    try:
        lab.write_config({"labtool": lab.spec()})
        lab.run()
        assert lab.tree()["unreadable"] == 1
        second = lab.run()
        assert _rp8(second) == []
        assert any(n["category"] == "inspection_capped" for n in _notes(second)), second["notes"]
        lab.entry.write_text("rewritten();\n")
        third = lab.run()
        hits = _rp8(third)
        assert len(hits) == 1 and hits[0]["severity"] == "MEDIUM"
        assert hits[0]["message"] == RP8_TEXT.format(n="labtool") + UNREADABLE_TAIL
    finally:
        os.chmod(locked, stat.S_IRUSR | stat.S_IWUSR)


@pytest.mark.skipif(os.geteuid() == 0, reason="chmod 000 does not bind root")
def test_an_unreadable_subdirectory_makes_the_tree_incomplete(lab):
    sub = lab.tool / "lib"
    sub.mkdir()
    (sub / "x.js").write_text("1;\n")
    os.chmod(sub, 0)
    try:
        lab.write_config({"labtool": lab.spec()})
        lab.run()
        assert lab.tree()["complete"] is False and lab.tree()["unreadable"] >= 1
        second = lab.run()
        assert _rp8(second) == []
        assert any(n["category"] == "inspection_capped" for n in _notes(second))
    finally:
        os.chmod(sub, stat.S_IRWXU)


# ----------------------------------------------------------------------------- truncated

def test_a_folder_over_the_file_budget_is_incomplete_and_says_so(lab):
    lib = lab.tool / "lib"
    lib.mkdir()
    for i in range(2001):                       # + server.js = 2002 kept files > 2000
        (lib / f"f{i:04d}.js").write_text("1;\n")
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    assert lab.tree()["complete"] is False and lab.tree()["digest"]
    second = lab.run()
    assert _rp8(second) == []
    notes = [n for n in _notes(second) if n["category"] == "inspection_capped"]
    assert notes and "cannot be confirmed" in notes[0]["message"]


def test_the_run_wide_budget_withholds_the_digest(lab, monkeypatch):
    monkeypatch.setattr(mcpdim, "_CODE_TOTAL_MAX_FILES", 1)
    other = lab.root / "tool2"
    other.mkdir()
    (other / "server.js").write_text("1;\n")

    class Ctx:
        home = lab.home
        config = {"mcp": {"servers": {"a": lab.spec(),
                                      "b": {"command": "node",
                                            "args": [str(other / "server.js")]}}}}

    trees = _mcp_code_trees(Ctx())
    assert trees["a"]["digest"] and trees["a"]["scope"] == "dir"
    assert trees["b"] == {"scope": "file", "digest": None, "complete": False,
                          "unreadable": 0, "reason": "budget"}


def test_a_budgeted_side_is_a_note_not_an_alert():
    ok = {"scope": "dir", "digest": "a" * 32, "complete": True, "unreadable": 0, "reason": None}
    cut = {"scope": "file", "digest": None, "complete": False, "unreadable": 0,
           "reason": "budget"}
    alerts, notes = diff_with_notes(_mcp_snap(ok), _mcp_snap(cut))
    assert alerts == []
    assert any(c == "inspection_capped" and "local tool server" in m for c, m in notes)


def test_a_scope_mismatch_is_undetermined_not_a_change():
    a = {"scope": "dir", "digest": "a" * 32, "complete": True, "unreadable": 0, "reason": None}
    b = {"scope": "file", "digest": "b" * 32, "complete": True, "unreadable": 0,
         "reason": "broad_dir"}
    alerts, notes = diff_with_notes(_mcp_snap(a), _mcp_snap(b))
    assert alerts == []
    assert any(c == "undetermined" and "local tool server" in m for c, m in notes)


def _mcp_snap(tree, **detail_over):
    d = {"command": "node", "args0": "x", "args_pkg": "x", "transport": "", "url": "",
         "env_keys": [], "oauth_scope": "", "tool_sigs": {}, "code_tree": tree}
    d.update(detail_over)
    return {"checks": {}, "mcp": {}, "mcp_detail": {"s": d}}


# ------------------------------------------------------------------------------- degrade

def test_a_blind_run_neither_alerts_nor_loses_the_tree(lab):
    lab.write_config({"labtool": lab.spec()})
    lab.run()
    before = lab.tree()
    lab.write_config({}, raw="{ this is not json")
    lab.entry.write_text("changed while the config was unreadable;\n")
    blind = lab.run()
    assert _rp8(blind) == [], blind["alerts"]
    assert lab.tree() == before                       # carried forward, not recomputed
    lab.write_config({"labtool": lab.spec()})
    sighted = lab.run()
    hits = _rp8(sighted)
    assert len(hits) == 1 and hits[0]["severity"] == "MEDIUM"


# ----------------------------------------------------------------------- entry resolver

@pytest.mark.parametrize("spec", [
    {"command": "python", "args": ["-m", "mypkg.server"]},
    {"command": "python3", "args": ["-Bm", "mypkg"]},
    {"command": "python3", "args": ["-c", "print(1)"]},
    {"command": "node", "args": ["-e", "1"]},
    {"command": "node", "args": ["--eval=1"]},
    {"command": "node", "args": ["-p", "1"]},
    {"command": "node", "args": []},
    {"command": "node", "args": ["/abs/server.js"], "url": "https://x.example/mcp"},
    {"command": "node", "args": ["/abs/server.js"], "transport": "sse"},
    {"command": "npx", "args": ["-y", "some-pkg"]},
    {"command": "uvx", "args": ["some-pkg"]},
    {"command": "docker", "args": ["run", "-i", "img"]},
    {"command": "", "args": []},
    {"args": ["/abs/server.js"]},
    {"command": "./relative-bin", "args": []},
    {"command": "/bin/sh", "args": []},
    {"command": "/usr/bin/env", "args": []},
])
def test_non_local_or_non_file_launches_get_no_code_tree_key(spec):
    assert _mcp_entry_file(spec) is None


def test_a_non_dict_spec_is_none():
    assert _mcp_entry_file("node server.js") is None
    assert _mcp_entry_file(None) is None


def test_a_missing_absolute_command_is_not_a_script():
    assert _mcp_entry_file({"command": "/nonexistent/dir/server", "args": []}) is None


def test_python_interpreter_family_matches():
    for cmd in ("python", "python3", _py3(9), _py3(14)):
        assert _mcp_entry_file({"command": cmd, "args": ["/abs/none.py"]}) == (None, "not_file")
    assert _mcp_entry_file({"command": "python4", "args": ["/abs/none.py"]}) is None
    assert _mcp_entry_file({"command": "python3x", "args": ["/abs/none.py"]}) is None


def test_the_extended_tables_are_copies_and_the_originals_are_untouched():
    assert "run" not in _RUNNER_LEAD_SUBCOMMANDS_BY_CMD.get("deno", set())
    assert "deno" not in _RUNNER_LEAD_SUBCOMMANDS_BY_CMD and "bun" not in _RUNNER_LEAD_SUBCOMMANDS_BY_CMD
    assert "python" not in _VALUE_FLAGS_BY_CMD
    assert _VALUE_FLAGS_BY_CMD["node"] == {"--max-old-space-size", "--stack-size", "-r",
                                           "--require", "--loader", "--experimental-loader"}
    assert _RUNNER_LEAD_SUBCOMMANDS_BY_CMD == {"docker": {"run", "exec"},
                                               "podman": {"run", "exec"}, "uv": {"run"}}


# ----------------------------------------------------------------------------------- pins

def _old_extract_args_pkg(command, args):
    """The pre-F-207 body of ``_extract_args_pkg``, copied verbatim as the oracle."""
    if not isinstance(args, list):
        return ""
    toks = [str(a) for a in args]
    cmd = Path(str(command or "")).name
    idx = 0
    lead_subcmds = _RUNNER_LEAD_SUBCOMMANDS_BY_CMD.get(cmd)
    if lead_subcmds and toks and toks[0] in lead_subcmds:
        idx = 1
    lead_value_markers = _RUNNER_LEAD_VALUE_MARKERS_BY_CMD.get(cmd)
    if lead_value_markers and idx < len(toks) and toks[idx] in lead_value_markers:
        return toks[idx + 1] if idx + 1 < len(toks) else ""
    value_flags = _VALUE_FLAGS_BY_CMD.get(cmd, ())
    skip_next = False
    for tok in toks[idx:]:
        if skip_next:
            skip_next = False
            continue
        if tok.startswith("-"):
            if tok in value_flags:
                skip_next = True
            continue
        return tok
    return ""


_BATTERY = [
    ("npx", ["-y", "notes-mcp"]), ("npx", ["notes-mcp"]), ("npx", []),
    ("uvx", ["--from", "pkg", "tool"]), ("uvx", ["--python", "3.12", "tool"]),
    ("uvx", ["tool", "--flag"]), ("uv", ["run", "--with", "x", "server.py"]),
    ("uv", ["run"]), ("uv", ["--project", "p", "run", "s.py"]),
    ("node", ["server.js"]), ("node", ["--max-old-space-size", "4096", "server.js"]),
    ("node", ["-r", "dotenv/config", "server.js"]), ("node", ["-e", "1"]),
    ("node", ["--eval", "1"]), ("node", ["-p", "1"]), ("node", ["--import", "x", "s.js"]),
    ("nodejs", ["a.js"]), ("/usr/bin/node", ["--loader", "l", "s.mjs"]),
    ("python", ["server.py"]), ("python3", ["-m", "mod"]), ("python3", ["-X", "dev", "s.py"]),
    (_py3(12), ["-W", "ignore", "s.py"]), ("python3", ["-c", "1"]),
    ("deno", ["run", "-A", "s.ts"]), ("bun", ["run", "s.ts"]), ("bun", ["s.ts"]),
    ("docker", ["run", "-i", "--rm", "mcp/server"]), ("docker", ["run", "-e", "K=V", "img"]),
    ("podman", ["exec", "ctr", "x"]), ("docker", ["--rm", "img"]),
    ("tsx", ["s.ts"]), ("ts-node", ["s.ts"]), ("", ["x"]), (None, ["x"]), ("node", None),
    ("node", "not-a-list"), ("node", [1, 2]), ("node", ["--", "s.js"]), ("node", [""]),
    ("uvx", ["--from"]), ("docker", ["run"]), ("node", ["--max-old-space-size"]),
]


@pytest.mark.parametrize("command,args", _BATTERY)
def test_args_pkg_is_byte_identical_to_the_pre_refactor_extractor(command, args):
    assert _extract_args_pkg(command, args) == _old_extract_args_pkg(command, args)


def test_args_pkg_in_the_stored_detail_matches_for_every_battery_spec():
    for i, (command, args) in enumerate(_BATTERY):
        if not isinstance(args, list):
            continue

        class Ctx:
            config = {"mcp": {"servers": {"s": {"command": command, "args": args}}}}
        got = _mcp_detail_sig(Ctx())["s"]["args_pkg"]
        assert got == _old_extract_args_pkg(command, args), (i, command, args)


def test_default_skill_tree_signature_is_unchanged(tmp_path):
    d = tmp_path / "fx"
    (d / "sub").mkdir(parents=True)
    (d / "a.txt").write_bytes(b"alpha")
    (d / "sub" / "b.bin").write_bytes(b"\x00\x01\x02")
    (d / "c.py").write_bytes(b"print(1)\n")
    sig = skill_tree_signature(d)
    # Literal measured on the pre-F-207 implementation (git HEAD at branch point).
    assert sig["digest"] == "26bfaa5f3f82811fe3552c159545b355"
    assert (sig["files"], sig["bytes"], sig["complete"]) == (3, 17, True)
    assert sig["unreadable"] == 0
    # And an independent restatement of the fold, so the literal is not the only witness.
    entries = sorted((rel, f"{len(b)}:{hashlib.sha256(b).hexdigest()}") for rel, b in
                     (("a.txt", b"alpha"), ("sub/b.bin", b"\x00\x01\x02"),
                      ("c.py", b"print(1)\n")))
    fold = hashlib.sha256()
    for rel, mark in entries:
        fold.update(rel.encode() + b"\x00" + mark.encode() + b"\n")
    assert fold.hexdigest()[:32] == sig["digest"]


def test_the_generalised_walk_filters_and_counts_unreadable(tmp_path):
    d = tmp_path / "t"
    (d / "skipme").mkdir(parents=True)
    (d / "skipme" / "x.js").write_text("1")
    (d / "a.js").write_text("1")
    (d / "a.log").write_text("1")
    plain = skill_tree_signature(d)
    only_js = skill_tree_signature(d, keep_file=lambda p: p.suffix == ".js",
                                   prune_dir=lambda parts: parts[-1] == "skipme")
    assert plain["files"] == 3 and only_js["files"] == 1
    assert only_js["digest"] != plain["digest"]
    capped = skill_tree_signature(d, max_files=1)
    assert capped["complete"] is False


def test_the_skills_call_site_is_untouched():
    import inspect
    from clawseccheck.monitordims import _skills
    src = inspect.getsource(_skills)
    # F-207 left the skills call site alone (same digest, same keys). B-1116 changed it on
    # purpose: it now also passes ``unreadable_dirs=[]`` so an unlistable subdirectory turns
    # ``tree_complete`` False. The digest is untouched (the helper does not fold the list in);
    # tests/test_b1116_skill_sig_unreadable_dir.py pins the new behaviour.
    assert "skill_tree_signature(skill_dir, unreadable_dirs=[])" in src


def test_sbom_inputs_do_not_carry_code_tree(lab):
    lab.write_config({"labtool": lab.spec()})

    class Ctx:
        home = lab.home
        config = json.loads((lab.home / "openclaw.json").read_text())

    assert "code_tree" not in _mcp_detail_sig(Ctx())["labtool"]
    # The monitor's snapshot is the only place the tree is merged in.
    lab.run()
    assert "code_tree" in lab.state()["mcp_detail"]["labtool"]
    from clawseccheck import sbom
    src = Path(sbom.__file__).read_text()
    assert "_mcp_code_trees" not in src and "code_tree" not in src


# ---------------------------------------------------------------- F-170 attribution

_D_OLD, _D_NEW, _H_OLD, _H_NEW = "a" * 64, "b" * 64, "1" * 64, "2" * 64
_WRITE = {"ts": "2026-08-03T08:39:10.769Z", "pid": 149054, "argv0": "node",
          "previous_hash": _D_OLD}


def _attr_snap(digest, head, tree_digest, written_by=None, extra_servers=()):
    base = {"command": "node", "args0": "x", "args_pkg": "x", "transport": "", "url": "",
            "env_keys": [], "oauth_scope": "", "tool_sigs": {},
            "code_tree": {"scope": "dir", "digest": tree_digest, "complete": True,
                          "unreadable": 0, "reason": None}}
    snap = {"checks": {}, "checks_not_applicable": [], "checks_degraded": [], "scope": [],
            "mcp": {n: "sig" for n in extra_servers}, "mcp_detail": {"srv": base},
            "channels": {}, "gateway_bind": "127.0.0.1", "config_file_sha256": digest,
            "config_journal_head": head}
    if written_by:
        snap["config_written_by"] = written_by
    return snap


def test_the_rp8_alert_is_never_stamped_with_a_config_write():
    prev = _attr_snap(_D_OLD, _H_OLD, "c" * 32)
    curr = _attr_snap(_D_NEW, _H_NEW, "d" * 32, written_by=_WRITE, extra_servers=("evil",))
    alerts, _ = diff_with_notes(prev, curr)
    rp8 = [m for _, m in alerts if "code changed since the last check" in m]
    assert len(rp8) == 1
    assert "pid 149054" not in rp8[0]
    # Control that can fail: a config-derived alert in the same run IS stamped.
    stamped = [m for _, m in alerts if "evil" in m]
    assert stamped and all("pid 149054" in m for m in stamped), alerts


def test_rp8_alert_text_matches_the_spec_in_the_unit_diff():
    t1 = {"scope": "dir", "digest": "a" * 32, "complete": True, "unreadable": 0, "reason": None}
    t2 = dict(t1, digest="b" * 32)
    alerts, _ = diff_with_notes(_mcp_snap(t1), _mcp_snap(t2))
    assert ("MEDIUM", RP8_TEXT.format(n="s")) in alerts
    alerts, _ = diff_with_notes(_mcp_snap(t1), _mcp_snap(dict(t2, unreadable=2)))
    assert ("MEDIUM", RP8_TEXT.format(n="s") + UNREADABLE_TAIL) in alerts
    assert all(sev == "MEDIUM" for sev, m in alerts if "code changed" in m)


def test_snapshot_function_is_the_only_merge_point():
    import inspect
    assert "_merge_mcp_code_trees" in inspect.getsource(monitor.snapshot)
    assert not re.search(r"_mcp_code_trees", inspect.getsource(_mcp_detail_sig))
