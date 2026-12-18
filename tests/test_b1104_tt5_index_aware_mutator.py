"""B-1104: an index>=1 write to a non-empty literal-headed argv list never reaches argv[0], so it
must not read as TT5_CMD_INJECTION (it reads as argument injection, like `.append`). Index 0,
negative / computed / bool / slice / del, `.pop` etc., an empty or starred literal and a shell head
stay command injection. Offline, stdlib only."""
from __future__ import annotations

import pytest

from clawseccheck import skillast

ARG = ["TT5_ARG_INJECTION:info"]
CMD = ["TT5_CMD_INJECTION:crit"]
_HEAD = "import sys, subprocess\nq = sys.argv[1]\n"


def _fn(body: str, lit: str = "['git', 'log', str(p)]", sink: str = "subprocess.run(c)") -> str:
    """`body` runs inside a function whose argv list `c` holds a tainted element."""
    ind = "".join("    " + ln + "\n" for ln in body.splitlines())
    return _HEAD + f"def f(p, i=0):\n    c = {lit}\n{ind}    {sink}\nf(q)\n"


def _tt5(src: str) -> list:
    return sorted(f.rule + ":" + f.severity for f in skillast.analyze_python(src)
                  if f.rule.startswith("TT5"))


_MIN = (
    "import subprocess\nimport sys\n\n"
    "def shot(path, full=False):\n"
    "    cmd = ['agent-tool', 'screenshot', str(path)]\n"
    "    if full:\n        cmd.insert(2, '--full')\n"
    "    return subprocess.run(cmd, capture_output=True, text=True)\n\n"
    "shot(sys.argv[1], full=len(sys.argv) > 2)\n"
)


def test_the_real_bilibili_shape_is_not_command_injection():
    assert "TT5_CMD_INJECTION:crit" not in _tt5(_MIN)
    assert _tt5(_MIN.replace("cmd.insert(2, '--full')", "cmd.append('--full')")) == \
        _tt5(_MIN)


@pytest.mark.parametrize("mut", [
    "c.insert(1, q)", "c.insert(2, '--x')", "c[1] = q", "c[2] = '--verbose'", "c.insert(1, 'a')",
])
def test_index_ge_1_write_on_a_literal_keeps_the_binding(mut):
    assert _tt5(_fn(mut)) == ARG
    assert _tt5(_fn(mut, sink="subprocess.run(c, check=True)")) == ARG
    assert _tt5(_fn(mut, sink="subprocess.Popen(c)")) == ARG


def test_wrapper_form_run_cmd_is_also_clean():
    src = (_HEAD + "def run(cmd):\n    return subprocess.run(cmd)\n"
           "def f(p):\n    c = ['git', 'log', str(p)]\n    c.insert(1, '-x')\n    run(c)\nf(q)\n")
    assert "TT5_CMD_INJECTION:crit" not in _tt5(src)


@pytest.mark.parametrize("mut", [
    "c.insert(0, q)", "c[0] = q", "c[-1] = q", "c.insert(i, q)", "c.insert(-1, q)",
    "c.insert(True, q)", "c.insert(1.0, q)", "c.insert(1 - 1, q)", "c.insert(len(q) - len(q), q)",
    "c[i] = q", "c[True] = q", "c[1:] = [q]", "c[:1] = [q]", "del c[1]", "del c[0]",
    "c.pop(0)", "c.remove('git')", "c.clear()", "c.reverse()", "c.sort()", "c.insert(q)",
])
def test_everything_that_can_touch_index_0_stays_command_injection(mut):
    assert _tt5(_fn(mut)) == CMD


@pytest.mark.parametrize("lit, mut", [
    # a tainted tail (`str(p)`) makes each of these crit on dev too; the index-aware rule must
    # not clear them: empty / non-str-head / starred literals, shell, wrapper, interpreter heads.
    ("[str(p)]", "c.insert(1, '-x')"),
    ("[*sys.argv[1:], str(p)]", "c.insert(1, '-x')"),
    ("[*sys.argv[1:], str(p)]", "c[1] = '-x'"),
    ("['sh', '-c', str(p)]", "c.insert(1, '-x')"),
    ("['sh', '-c', str(p)]", "c[1] = '-x'"),
    ("['env', str(p)]", "c.insert(1, '-x')"),
    ("['python3', 'a.py', str(p)]", "c.insert(1, '-c')"),
])
def test_empty_starred_shell_or_interpreter_head_stays_command_injection(lit, mut):
    assert _tt5(_fn(mut, lit=lit)) == CMD


def test_untainted_empty_or_shell_literal_insert_matches_dev_no_tt5():
    # dev reports no TT5 finding for these (nothing tainted reaches the list); pinned unchanged.
    assert _tt5(_fn("c.insert(1, str(p))", lit="[]")) == []
    assert _tt5(_fn("c.insert(2, str(p))", lit="['sh', '-c', 'echo']")) == []


def test_conditionally_rebound_shell_head_with_index_write_stays_command_injection():
    body = "if p:\n    c = ['sh', '-c', str(p)]\nc.insert(1, str(p))"
    assert _tt5(_fn(body, lit="['git', 'log']")) == CMD


def test_unparseable_file_is_still_reported_unanalysable():
    out = skillast.analyze_python("c = ['git'\nc.insert(1, q)\n")
    assert [f.rule for f in out] == ["AST_UNANALYZABLE"]


@pytest.mark.parametrize("lit, mut", [
    ("['sh', '-c', str(p)]", "c.insert(1, '-x')"),
    ("['git', 'log', str(p)]", "c.insert(0, '-x')"),
    ("['git', 'log', str(p)]", "c.insert(i, '-x')"),
    ("['python3', 'a.py', str(p)]", "c.insert(1, '-c')"),
])
def test_wrapper_form_bad_twins_stay_command_injection(lit, mut):
    src = (_HEAD + "def run(cmd):\n    return subprocess.run(cmd)\n"
           f"def f(p, i=0):\n    c = {lit}\n    {mut}\n    run(c)\nf(q)\n")
    assert _tt5(src) == CMD


@pytest.mark.parametrize("body", [
    # the list name nested inside the written value: the callee can replace argv[0] (== dev: crit)
    "def mut(c):\n    c[0] = 'evil'\n    return 1\ncmd = ['git', sys.argv[1]]\ncmd.insert(1, mut(cmd))\nsubprocess.run(cmd)\n",
    "def mut(c):\n    c[0] = 'evil'\n    return 1\ncmd = ['git', sys.argv[1], 'z']\ncmd[2] = mut(cmd)\nsubprocess.run(cmd)\n",
    "cmd = ['git', sys.argv[1]]\ncmd.insert(1, (a := cmd))\na[0] = 'x'\nsubprocess.run(cmd)\n",
])
def test_list_name_nested_in_the_written_value_stays_command_injection(body):
    assert _tt5("import sys, subprocess\n" + body) == CMD


_H = "def mut(c):\n    c[0] = 'evil'\n    return 'x'\ncmd = ['git', sys.argv[1], 'z']\n"


@pytest.mark.parametrize("body", [
    "b = cmd\ncmd.insert(1, mut(b))\n",
    "b = cmd\ncmd[2] = mut(b)\n",
    "b = cmd\nif sys.argv[2]:\n    cmd.insert(1, mut(b))\n",
    "g = lambda: mut(cmd)\ncmd.insert(1, g())\n",
])
def test_alias_of_the_list_in_the_written_value_stays_command_injection(body):
    assert _tt5("import sys, subprocess\n" + _H + body + "subprocess.run(cmd)\n") == CMD


@pytest.mark.parametrize("body", [
    "other = ['x']\nb = other\ncmd.insert(1, mut(b))\n",
    "cmd.insert(1, str(sys.argv[2]))\n",
])
def test_unrelated_names_in_the_written_value_stay_carved_out(body):
    assert "TT5_CMD_INJECTION:crit" not in _tt5("import sys, subprocess\n" + _H + body + "subprocess.run(cmd)\n")


_CL = ("import sys, subprocess\ndef f(p):\n    cmd = ['git', sys.argv[1], 'z']\n"
       "    def h():\n        {body}\n        return 'x'\n    {mut}\n    subprocess.run(cmd)\nf(1)\n")


@pytest.mark.parametrize("mut", ["cmd.insert(1, h())", "cmd[2] = h()"])
def test_nested_closure_that_rewrites_the_list_stays_command_injection(mut):
    assert _tt5(_CL.format(body="cmd[0] = 'evil'", mut=mut)) == CMD


def test_nested_def_that_does_not_mention_the_list_stays_carved_out():
    out = _tt5(_CL.format(body="pass", mut="cmd.insert(1, str(p))"))
    assert "TT5_CMD_INJECTION:crit" not in out


_BX = "import sys, subprocess\ndef f(p):\n    cmd = ['git', sys.argv[1], 'z']\n{body}    subprocess.run(cmd)\nf(1)\n"


def test_list_added_to_a_container_then_popped_stays_command_injection():
    body = "    box = []\n    box.append(cmd)\n    cmd.insert(1, box[0].pop(0))\n"
    assert _tt5(_BX.format(body=body)) == CMD


def test_container_holding_an_unrelated_list_stays_carved_out():
    body = "    other = ['x']\n    box = []\n    box.append(other)\n    cmd.insert(1, box[0])\n"
    assert "TT5_CMD_INJECTION:crit" not in _tt5(_BX.format(body=body))
    assert "TT5_CMD_INJECTION:crit" not in _tt5(_BX.format(body="    cmd.insert(1, str(p))\n"))


def test_global_or_nonlocal_declaration_of_the_list_refuses_the_carve_out():
    glob = ("import sys, subprocess\ncmd = ['git', sys.argv[1], 'z']\n"
            "def h():\n    global cmd\n    cmd[0] = 'evil'\n    return 'x'\n"
            "cmd.insert(1, h())\nsubprocess.run(cmd)\n")
    nonl = ("import sys, subprocess\ndef f():\n    cmd = ['git', sys.argv[1], 'z']\n"
            "    def h():\n        nonlocal cmd\n        cmd[0] = 'evil'\n        return 'x'\n"
            "    cmd.insert(1, h())\n    subprocess.run(cmd)\nf()\n")
    assert _tt5(glob) == CMD
    assert _tt5(nonl) == CMD
