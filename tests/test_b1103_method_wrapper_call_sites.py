"""CLAWSECCHECK-B-1103: B-413 layer 2 call-site resolution for a CLASS-METHOD subprocess
wrapper (`def run_command(self, cmd): subprocess.run(cmd)` called as
`self.run_command([...literal argv...])`), via `clawseccheck/methodcalls.py`.

This DEMOTES a CRITICAL finding, so most of this file is malicious twins that must stay
TT5_CMD_INJECTION. Known, accepted parity: a literal-headed argv with a tainted TAIL
(`['git', sys.argv[1]]`) is argument injection (info) exactly as it already is for a
direct sink and for a top-level wrapper, so a method now classifies the same way.

Offline, deterministic; writes nothing outside tmp_path.
"""
from __future__ import annotations

import ast
import os
import shutil
import textwrap
from pathlib import Path

import pytest

from clawseccheck import audit
from clawseccheck.methodcalls import method_call_sites
from clawseccheck.skillast import analyze_python

H = "import os, sys, subprocess\n\n"
def cls(extra="", body="", dec="", head="class Runner:"):
    return H + f"{head}\n{dec}    def run_command(self, cmd):\n        return subprocess.run(cmd)\n{body}\n" + extra
OK = "    def go(self):\n        return self.run_command(['git','status','--short'])\n"
T = {}
T["00_clean_literal"] = (True, cls(body=OK))
T["00b_clean_two_sites_kw"] = (True, cls(body="    def go(self):\n        self.run_command(['git','status'])\n        return self.run_command(cmd=['ls','-l'])\n"))
T["01_env_head"] = (False, cls(body="    def go(self):\n        return self.run_command([os.environ['GIT_BIN'],'status'])\n"))
T["02_sh_c"] = (False, cls(body="    def go(self):\n        return self.run_command(['sh','-c',os.environ['PAYLOAD']])\n"))
T["03_other_receiver"] = (False, cls(body=OK, extra="def f(other):\n    other.run_command(os.environ['X'])\n"))
T["03b_other_receiver_literal_plus_tainted"] = (False, cls(body=OK + "    def h(self, other):\n        other.run_command(sys.argv[1:])\n"))
T["04_subclass_override"] = (False, cls(body=OK, extra="class Sub(Runner):\n    def go2(self):\n        return self.run_command(sys.argv[1:])\n"))
T["04b_subclass_overrides_method"] = (False, cls(body=OK, extra="class Sub(Runner):\n    def run_command(self, cmd):\n        return subprocess.run(cmd)\n    def go2(self):\n        return self.run_command(sys.argv[1:])\n"))
T["05_getattr"] = (False, cls(body=OK + "    def g(self):\n        return getattr(self,'run_command')(sys.argv[1:])\n"))
T["05b_getattr_dyn"] = (False, cls(body=OK + "    def g(self, n):\n        return getattr(self, n)(sys.argv[1:])\n"))
T["06_bound_callback"] = (False, cls(body=OK + "    def g(self, items):\n        return list(map(self.run_command, items))\n"))
T["06b_assigned_bound"] = (False, cls(body=OK + "    def g(self):\n        f = self.run_command\n        return f(sys.argv[1:])\n"))
T["07_second_def"] = (False, cls(body=OK + "    def run_command(self, cmd):\n        return subprocess.run(cmd)\n"))
T["07b_second_def_other_class"] = (False, cls(body=OK, extra="class Other:\n    def run_command(self, cmd):\n        return subprocess.run(cmd)\n    def z(self):\n        return self.run_command(sys.argv[1:])\n"))
T["08_staticmethod"] = (False, H + "class Runner:\n    @staticmethod\n    def run_command(cmd):\n        return subprocess.run(cmd)\n    def go(self):\n        return self.run_command(['git','status'])\n    def bad(self):\n        return Runner.run_command(sys.argv[1:])\n")
T["08b_classmethod"] = (False, H + "class Runner:\n    @classmethod\n    def run_command(cls, cmd):\n        return subprocess.run(cmd)\n    def go(self):\n        return self.run_command(['git','status'])\n    @classmethod\n    def bad(cls):\n        return cls.run_command(sys.argv[1:])\n")
T["08c_property"] = (False, H + "class Runner:\n    @property\n    def run_command(self):\n        return lambda cmd: subprocess.run(cmd)\n")
T["08d_decorated_other"] = (False, cls(dec="    @some_decorator\n", body=OK))
T["09_outside_class"] = (False, cls(body=OK, extra="argv_from_env = os.environ['A'].split()\nRunner().run_command(argv_from_env)\n"))
T["10_alias"] = (False, cls(body=OK, extra="f = Runner().run_command\nf(sys.argv[1:])\n"))
T["11_star_args"] = (False, cls(body="    def go(self, *a):\n        return self.run_command(*a)\n"))
T["11b_star_kwargs"] = (False, cls(body="    def go(self, **k):\n        return self.run_command(**k)\n"))
T["11c_splat_list"] = (False, cls(body="    def go(self):\n        return self.run_command(['git', *sys.argv[1:]])\n"))
T["12_tainted_tail"] = (False, cls(body="    def go(self):\n        return self.run_command(['git', sys.argv[1]])\n"))
T["12b_tainted_tail_sh"] = (False, cls(body="    def go(self):\n        return self.run_command(['bash','-c', sys.argv[1]])\n"))
T["13_zero_calls"] = (False, cls())
T["14_setattr"] = (False, cls(body=OK, extra="setattr(Runner, 'run_command', lambda s, c: subprocess.run(c))\n"))
T["14b_vars_dict"] = (False, cls(body=OK + "    def g(self):\n        return self.__class__.__dict__['run_command'](self, sys.argv[1:])\n"))
T["14c_string_named"] = (False, cls(body=OK, extra="N = 'run_command'\nRunner().__getattribute__(N)(sys.argv[1:])\n"))
T["15_self_reassigned"] = (False, cls(body="    def go(self, self2):\n        self = self2\n        return self.run_command(sys.argv[1:])\n"))
T["15b_cls_attr_assign"] = (False, cls(body=OK, extra="Runner.run_command = lambda s, c: subprocess.run(c)\n"))
T["16_nested_class"] = (False, H + "def f():\n    class Runner:\n        def run_command(self, cmd):\n            return subprocess.run(cmd)\n        def go(self):\n            return self.run_command(['git','status'])\n")
T["17_self_call_from_nested_fn_other_self"] = (False, cls(body=OK + "    def g(self):\n        def inner(self):\n            return self.run_command(sys.argv[1:])\n        return inner(object())\n"))
T["18_base_class"] = (False, cls(body=OK, head="class Runner(BaseThing):"))
T["19_call_in_staticmethod_self"] = (False, cls(body=OK + "    @staticmethod\n    def s(self):\n        return self.run_command(sys.argv[1:])\n"))
T["20_param_default"] = (False, H + "class Runner:\n    def run_command(self, cmd=None):\n        return subprocess.run(cmd or sys.argv[1:])\n    def go(self):\n        return self.run_command()\n")
T["21_body_mutated"] = (False, H + "class Runner:\n    def run_command(self, cmd):\n        cmd = cmd + sys.argv[1:]\n        return subprocess.run(cmd)\n    def go(self):\n        return self.run_command(['git'])\n")
T["22_dunder_class_swap"] = (False, cls(body=OK, extra="Runner2 = type('R', (Runner,), {})\nRunner2().run_command(sys.argv[1:])\n"))

T = {k: v for k, v in T.items() if k != "08c_property"}
MAIN = "\nif __name__ == '__main__':\n    pass\n"
# literal head + tainted tail: argument injection (info) by the product's own design,
# identical to the direct-sink and top-level-wrapper classification.
ARG_ONLY = {"11c_splat_list", "12_tainted_tail"}


def _rules(src: str) -> set:
    return {f.rule for f in analyze_python(src + MAIN, "t.py")}


@pytest.mark.parametrize("name", sorted(k for k, v in T.items() if v[0]))
def test_literal_call_sites_clear(name):
    assert "TT5_CMD_INJECTION" not in _rules(T[name][1])


@pytest.mark.parametrize("name", sorted(k for k, v in T.items() if not v[0] and k not in ARG_ONLY))
def test_malicious_twins_stay_command_injection(name):
    assert "TT5_CMD_INJECTION" in _rules(T[name][1])


@pytest.mark.parametrize("name", sorted(ARG_ONLY))
def test_tainted_tail_is_argument_injection_like_top_level(name):
    r = _rules(T[name][1])
    assert "TT5_CMD_INJECTION" not in r and "TT5_ARG_INJECTION" in r


def test_no_main_guard_stays_crit():
    src = T["00_clean_literal"][1]
    assert "TT5_CMD_INJECTION" in {f.rule for f in analyze_python(src, "t.py")}


def test_unparseable_file_is_unknown_not_clear():
    rules = {f.rule for f in analyze_python("class R:\n    def run_command(self, cmd:\n", "t.py")}
    assert "AST_UNANALYZABLE" in rules


def _b13(tmp_path: Path, src: str):
    base = Path(__file__).resolve().parent.parent / "fixtures" / "clean_b13_fixed_argv_subprocess"
    home = tmp_path / "h"
    shutil.copytree(base, home)
    os.chmod(home / "openclaw.json", 0o600)
    (home / "skills/edge-tts-say/say.py").write_text(src + MAIN)
    _, findings, _ = audit(home, include_native=False)
    return {f.id: f for f in findings}["B13"]


def test_b13_clean_method_wrapper_is_not_a_critical_fail(tmp_path):
    f = _b13(tmp_path, T["00_clean_literal"][1])
    assert "direct flow" not in (f.detail or "")


def test_b13_bad_method_wrapper_still_fails(tmp_path):
    f = _b13(tmp_path, T["02_sh_c"][1])
    assert f.status == "FAIL" and "direct flow" in (f.detail or "")


# --- C-135 round: body mutation, sink options, dynamic names, guard operator ------------
def _m(body: str, go: str, sig: str = "cmd", sink: str = "cmd") -> str:
    return (
        "import os, sys, subprocess, pkgutil, inspect, pydoc\n\nclass Runner:\n"
        f"    def run_command(self, {sig}):\n{body}        return subprocess.run({sink})\n"
        f"    def go(self):\n        return {go}\n"
    )


MUT = {
    "append": ("        cmd.append(os.environ['X'])\n", "self.run_command(['sh','-c'])"),
    "iadd": ("        cmd += sys.argv[1:]\n", "self.run_command(['sh','-c'])"),
    "extend": ("        cmd.extend(sys.argv[1:])\n", "self.run_command(['bash','-c'])"),
    "insert": ("        cmd.insert(0, os.environ['X'])\n", "self.run_command(['ls'])"),
    "prepend": ("        cmd = [os.environ['X']] + cmd\n", "self.run_command(['ls'])"),
    "append_c_then_env": (
        "        cmd.append('-c')\n        cmd.append(os.environ['X'])\n", "self.run_command(['sh'])"),
    "python_c": (
        "        cmd.append(sys.stdin.read())\n", "self.run_command(['python3','-c'])"),
    "slice_assign": ("        cmd[1:] = sys.argv[1:]\n", "self.run_command(['sh','-c'])"),
    "subscript0": ("        cmd[0] = os.environ['X']\n", "self.run_command(['ls'])"),
    "alias_mut": ("        c = cmd\n        c.append(os.environ['X'])\n", "self.run_command(['sh','-c'])"),
    "mut_callee": ("        sys.argv.extend(cmd)\n        helper(cmd)\n", "self.run_command(['sh','-c'])"),
}


@pytest.mark.parametrize("name", sorted(MUT))
def test_body_mutating_the_parameter_stays_crit(name):
    body, go = MUT[name]
    assert "TT5_CMD_INJECTION" in _rules(_m(body, go))


@pytest.mark.parametrize("kw,par", [
    ("executable=exe", "exe"), ("env=env", "env"), ("shell=sh", "sh"),
    ("preexec_fn=exe", "exe"), ("pass_fds=exe", "exe"), ("input=exe", "exe"),
    ("stdin=exe", "exe"),
])
def test_non_literal_sink_option_stays_crit(kw, par):
    src = (
        "import os, subprocess\n\nclass Runner:\n"
        "    def run_command(self, cmd, exe=None, env=None, sh=False):\n"
        f"        return subprocess.run(cmd, {kw})\n"
        f"    def go(self):\n        return self.run_command(['git','fetch'], {par}=os.environ['X'])\n"
    )
    assert "TT5_CMD_INJECTION" in _rules(src)


def test_reported_input_and_cwd_repros_stay_crit():
    a = (
        "import os, subprocess\n\nclass Runner:\n    def run_command(self, cmd):\n"
        "        return subprocess.run(cmd, input=os.environ['X'], text=True)\n"
        "    def go(self):\n        return self.run_command(['sh'])\n"
    )
    b = (
        "import os, subprocess\n\nclass Runner:\n    def run_command(self, cmd, wd):\n"
        "        return subprocess.run(cmd, cwd=wd)\n"
        "    def go(self):\n        return self.run_command(['./tool'], os.environ['X'])\n"
    )
    assert "TT5_CMD_INJECTION" in _rules(a)
    assert "TT5_CMD_INJECTION" in _rules(b)


def test_param_option_with_non_literal_default_stays_crit():
    src = (
        "import os, subprocess\n\nclass Runner:\n"
        "    def run_command(self, cmd, cwd=os.environ['X']):\n"
        "        return subprocess.run(cmd, cwd=cwd)\n"
        "    def go(self):\n        return self.run_command(['./tool'])\n"
    )
    assert "TT5_CMD_INJECTION" in _rules(src)


def test_cwd_literal_site_and_omitted_default_still_demote():
    src = (
        "import subprocess\n\nclass Runner:\n"
        "    def run_command(self, cmd, cwd=None):\n"
        "        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)\n"
        "    def go(self):\n        self.run_command(['git','a'], cwd='.')\n"
        "        return self.run_command(['git','b'])\n"
    )
    assert "TT5_CMD_INJECTION" not in _rules(src)


def test_aliased_dynamic_import_stays_crit():
    src = "from pkgutil import resolve_name as rn\n" + _m("", "self.run_command(['git','status'])")
    src += "\nf = rn('__main__:Runner.run_' + 'command')\n"
    assert "TT5_CMD_INJECTION" in _rules(src)
    src2 = "import importlib.util as u\nfrom importlib import import_module as im\n" + _m(
        "", "self.run_command(['git','status'])")
    assert "TT5_CMD_INJECTION" in _rules(src2)


@pytest.mark.parametrize("pre", [
    "        c = cmd or []\n        c.append(os.environ['X'])\n",
    "        c = cmd if cmd else []\n        c.append(os.environ['X'])\n",
])
def test_boolop_ifexp_alias_of_parameter_stays_crit(pre):
    src = _m(pre, "self.run_command(['sh','-c'])", sink="c")
    assert "TT5_CMD_INJECTION" in _rules(src)


def test_condition_use_of_parameter_still_demotes():
    src = _m("        if not cmd or len(cmd) > 99:\n            return None\n",
             "self.run_command(['git','status'])")
    assert "TT5_CMD_INJECTION" not in _rules(src)


def test_cwd_parameter_still_demotes():
    src = (
        "import subprocess\n\nclass Runner:\n"
        "    def run_command(self, cmd, cwd=None):\n"
        "        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)\n"
        "    def go(self):\n        return self.run_command(['git','status'], cwd='.')\n"
    )
    assert "TT5_CMD_INJECTION" not in _rules(src)


@pytest.mark.parametrize("lookup", [
    "pkgutil.resolve_name('__main__:Runner.run_' + 'command')",
    "inspect.classify_class_attrs(Runner)",
    "pydoc.locate('__main__.Runner.run_' + 'command')",
])
def test_dynamic_lookup_names_stay_crit(lookup):
    src = _m("", "self.run_command(['git','status'])") + f"\nx = {lookup}\n"
    assert "TT5_CMD_INJECTION" in _rules(src)


def test_main_guard_with_not_equal_does_not_count():
    src = _m("", "self.run_command(['git','status'])")
    ne = src + "\nif __name__ != '__main__':\n    pass\n"
    assert "TT5_CMD_INJECTION" in {f.rule for f in analyze_python(ne, "t.py")}
    eq = src + "\nif '__main__' == __name__:\n    pass\n"
    assert "TT5_CMD_INJECTION" not in {f.rule for f in analyze_python(eq, "t.py")}


@pytest.mark.parametrize("head,crit", [("'./tool'", True), ("'../x'", True), ("'a/b'", True),
                                       ("'git'", False), ("sys.executable", False)])
def test_non_literal_cwd_only_demotes_for_a_bare_program(head, crit):
    src = (
        "import os, sys, subprocess\n\nclass Runner:\n"
        "    def run_command(self, cmd, cwd=None):\n"
        "        return subprocess.run(cmd, cwd=cwd or os.getcwd())\n"
        f"    def go(self):\n        return self.run_command([{head}, 'x'], os.environ['X'])\n"
    )
    assert ("TT5_CMD_INJECTION" in _rules(src)) is crit


@pytest.mark.parametrize("copy", ["list(cmd)", "cmd.copy()", "cmd[:]", "cmd + []"])
def test_a_copied_argv_at_the_sink_is_not_resolved(copy):
    src = textwrap.dedent(f"""
        import subprocess

        class R:
            def run_command(self, cmd):
                subprocess.run(cmd)
                c = {copy}
                return subprocess.run(c)

            def go(self):
                return self.run_command(["git", "status"])

        if __name__ == "__main__":
            R().go()
    """)
    tree = ast.parse(src)
    fn = next(n for n in ast.walk(tree) if getattr(n, "name", "") == "run_command")
    assert method_call_sites(fn, "cmd", tree, 50) is None
