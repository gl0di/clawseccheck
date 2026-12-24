"""CLAWSECCHECK-B-1103: call-site view of a CLASS-METHOD subprocess wrapper.

B-413 layer 2 (`skillast._param_argv_call_sites`) clears `def run(cmd): subprocess.run(cmd)`
when every intra-file call binds `cmd` to a fixed argv, but only for a bare top-level
function. The same idiom as a method (`def run_command(self, cmd): ...` called as
`self.run_command(["git", "status"])`) is common in real scripts. This leaf module owns
the narrow, SOUND subset of it. It returns the expressions bound to `param_name` at every
call, or None (the caller stays CRITICAL). It decides no verdict: the caller hands the
expressions to the unchanged `_all_call_sites_bind_fixed_argv`.

This is a demotion of a CRITICAL finding, so every shape that is not provably "the
only way this method is ever reached is `self.<name>(...)` from a sibling method of the
same plain class" returns None:

  * `fn` is a plain def directly in a module-level class; no decorator on it, `*args` or
    `**kwargs`; the class has no bases/keywords/decorators, and no class in the file names
    it in its bases (a subclass could override it or call it with another argument);
  * the method name is defined exactly once in the whole file (no second def/class of that
    name, no bare Name of it -- a class-body alias -- and no string that contains it);
  * EVERY `ast.Attribute` with that attr is the `func` of a Call whose receiver is the bare
    first parameter of an undecorated method of that same class, and whose nearest
    enclosing scope is that method (no lambda/nested def), and the parameter is never
    rebound there. A call on another receiver, a bound-method value (`map(self.m, xs)`,
    `f = self.m`), a store (`self.m = ...`), `Runner().m(...)` all bail;
  * the file holds none of a CLOSED list of dynamic-attribute names (getattr/setattr/vars/
    type/eval/exec/`__dict__`/resolve_name/getmembers/locate/import_module/...) that
    could reach the method by a computed name. The list is best-effort, not exhaustive;
  * the method body only READS the wrapped parameter (passes it to a subprocess sink, indexes
    it, joins/measures it). Any rebinding, augmented assignment, subscript store, mutating
    method (append/extend/insert/...), alias, or hand-off to another callee keeps it crit,
    since a call site proves the argv only at ENTRY, not at the sink;
  * every subprocess sink in the body passes `executable=`/`env=`/`shell=`/`preexec_fn=`/
    `pass_fds=`/`input=`/`stdin=`/`cwd=` only as a literal, or as a plain parameter of the
    method whose EVERY call-site argument (or default, when a site omits it) is a literal
    (shell only None/False). A non-literal `cwd=` is the one exception: it is accepted only
    when every call site's argv head is a bare program name or `sys.executable`, since cwd
    can only choose WHICH program runs for a path-like head (`./tool`); `args=` only the wrapped parameter; no `**`, no extra
    positional;
  * the file has an `if __name__ == "__main__":` guard. This is only a heuristic for a
    script-shaped file. It does NOT prevent a call from another file: an importer can still
    call the method, and a per-file walk cannot see that. This is the same limit top-level
    wrappers already have, not a mitigation of it. Zero call sites stay crit;
  * no call site uses `*`/`**` unpacking, or relies on the parameter's default.

Stdlib only, never executes anything.
"""
from __future__ import annotations

import ast

_DYNAMIC_NAMES = frozenset({
    "getattr", "setattr", "delattr", "vars", "dir", "type", "eval", "exec", "compile",
    "globals", "locals", "__import__", "getmembers", "getattr_static", "methodcaller",
    "attrgetter", "__getattr__", "__getattribute__", "__setattr__", "__dict__",
    "__init_subclass__", "__set_name__", "__class_getitem__",
    "resolve_name", "classify_class_attrs", "getmembers_static", "locate", "import_module",
    "import_string",
})
_SINKS = frozenset({
    "run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput",
})
_READ_CALLS = frozenset({"len", "list", "tuple", "str", "repr", "print", "join", "format"})
_READ_ATTRS = frozenset({"copy", "index", "count"})
_STRICT_KW = frozenset({
    "executable", "env", "shell", "preexec_fn", "pass_fds", "args", "input", "stdin", "cwd",
})


def _fname(call: ast.Call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None


def _is_sink(n: ast.AST) -> bool:
    return isinstance(n, ast.Call) and _fname(n) in _SINKS


def _lit(v: ast.AST) -> bool:
    return isinstance(v, ast.Constant) or (
        isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name)
        and v.value.id == "subprocess" and v.attr in ("PIPE", "DEVNULL", "STDOUT")
    )


def _direct_test(parent: dict, n: ast.AST) -> bool:
    """True iff `n` (through BoolOp/not) is directly the test of an if/while/assert."""
    q = n
    while isinstance(parent.get(q), (ast.BoolOp, ast.UnaryOp)):
        q = parent[q]
    p = parent.get(q)
    return isinstance(p, (ast.If, ast.While, ast.Assert, ast.IfExp)) and p.test is q


def _body_only_reads(fn: ast.AST, param: str):
    """None unless `param` is only READ in `fn` and every sink option is proven. On success
    returns {option parameter name: keyword} that call sites must bind to a literal."""
    parent: dict = {}
    for p in ast.walk(fn):
        for c in ast.iter_child_nodes(p):
            parent[c] = p
    params = {x.arg for x in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)}
    stored = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)}
    opts: dict = {}
    for n in ast.walk(fn):
        if _is_sink(n):
            if len(n.args) > 1 or any(isinstance(a, ast.Starred) for a in n.args):
                return None
            # Every sink in the body must receive the parameter itself: a copy or a derived
            # argv (``list(cmd) + x``) is not what the call sites prove.
            if n.args and not (isinstance(n.args[0], ast.Name) and n.args[0].id == param):
                return None
            if not n.args and not any(k.arg == "args" for k in n.keywords):
                return None
            for k in n.keywords:
                if k.arg is None:
                    return None
                if k.arg == "args":
                    fine = isinstance(k.value, ast.Name) and k.value.id == param
                elif k.arg not in _STRICT_KW:
                    continue
                elif k.arg == "cwd" and not _lit(k.value):
                    opts[None] = "cwd"  # call sites must then name a bare program (see below)
                    fine = True
                elif isinstance(k.value, ast.Name) and k.value.id in params - {param}:
                    fine = k.value.id not in stored
                    opts[k.value.id] = k.arg
                else:
                    fine = _lit(k.value) and (
                        k.arg != "shell" or k.value.value in (None, False)
                    )
                if not fine:
                    return None
        if not (isinstance(n, ast.Name) and n.id == param):
            continue
        if not isinstance(n.ctx, ast.Load):
            return None
        p = parent.get(n)
        if isinstance(p, ast.keyword):
            p = parent.get(p)
            ok = _is_sink(p)
        elif isinstance(p, ast.Call):
            ok = n in p.args and (_is_sink(p) or _fname(p) in _READ_CALLS)
        elif isinstance(p, ast.Attribute):
            ok = p.attr in _READ_ATTRS and isinstance(parent.get(p), ast.Call)
        elif isinstance(p, ast.Subscript):
            ok = p.value is n and isinstance(p.ctx, ast.Load)
        elif isinstance(p, (ast.BoolOp, ast.UnaryOp, ast.IfExp)):
            ok = _direct_test(parent, n)
        elif isinstance(p, (ast.comprehension, ast.For)):
            ok = p.iter is n
        else:
            ok = isinstance(p, (ast.Compare, ast.BinOp, ast.FormattedValue, ast.If,
                                ast.While, ast.Assert, ast.Expr))
        if not ok:
            return None
    return opts


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _has_main_guard(tree: ast.AST) -> bool:
    for n in getattr(tree, "body", []):
        if (
            isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
            and len(n.test.ops) == 1 and isinstance(n.test.ops[0], ast.Eq)
        ):
            t = n.test
            names = [t.left, *t.comparators]
            if any(isinstance(x, ast.Name) and x.id == "__name__" for x in names) and any(
                isinstance(x, ast.Constant) and x.value == "__main__" for x in names
            ):
                return True
    return False


def _rebinds(method: ast.AST, name: str) -> bool:
    for n in ast.walk(method):
        if isinstance(n, ast.Name) and n.id == name and not isinstance(n.ctx, ast.Load):
            return True
        if isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names:
            return True
        for field in ("name", "asname", "rest"):
            if getattr(n, field, None) == name and not isinstance(n, _SCOPES):
                return True
    return False


def method_call_sites(fn: ast.AST, param_name: str, tree: ast.AST, max_sites: int):
    """Expressions bound to `param_name` at every `self.<fn.name>(...)` call, or None."""
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.decorator_list:
        return None
    body = getattr(tree, "body", [])
    cls = next((c for c in body if isinstance(c, ast.ClassDef) and fn in c.body), None)
    if cls is None or cls.bases or cls.keywords or cls.decorator_list:
        return None
    a = fn.args
    if a.vararg or a.kwarg or not _has_main_guard(tree):
        return None
    positional = [x.arg for x in (*a.posonlyargs, *a.args)]
    kwonly = {x.arg for x in a.kwonlyargs}
    opts = _body_only_reads(fn, param_name) if positional else None
    if opts is None or param_name == positional[0]:
        return None
    pos_index = positional.index(param_name) - 1 if param_name in positional else None
    if pos_index is None and param_name not in kwonly:
        return None
    name = fn.name
    parent: dict = {}
    for p in ast.walk(tree):
        for c in ast.iter_child_nodes(p):
            parent[c] = p
    for n in ast.walk(tree):
        if isinstance(n, ast.ClassDef) and any(
            isinstance(x, ast.Name) and x.id == cls.name
            for b in (*n.bases, *(k.value for k in n.keywords))
            for x in ast.walk(b)
        ):
            return None  # a subclass of this class exists in the file
        if (
            isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and n.name == name and n is not fn
        ) or (isinstance(n, ast.Name) and (n.id == name or n.id in _DYNAMIC_NAMES)):
            return None
        if isinstance(n, ast.Attribute) and n.attr in _DYNAMIC_NAMES:
            return None
        if isinstance(n, (ast.Import, ast.ImportFrom)) and any(
            x.name.rsplit(".", 1)[-1] in _DYNAMIC_NAMES or x.asname in _DYNAMIC_NAMES
            for x in n.names
        ):
            return None
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and name in n.value:
            return None
    calls = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Attribute) and n.attr == name):
            continue
        call = parent.get(n)
        if not (isinstance(call, ast.Call) and call.func is n):
            return None  # bound-method value, store, or other non-call reference
        recv = n.value
        scope = parent.get(call)
        while scope is not None and not isinstance(scope, _SCOPES):
            scope = parent.get(scope)
        if not (
            isinstance(recv, ast.Name)
            and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            and scope in cls.body and not scope.decorator_list
            and scope.args.args and scope.args.args[0].arg == recv.id
            and not scope.args.posonlyargs
            and not _rebinds(scope, recv.id)
        ):
            return None
        if any(isinstance(x, ast.Starred) for x in call.args) or any(
            k.arg is None for k in call.keywords
        ):
            return None
        calls.append(call)
    if not calls or len(calls) > max_sites:
        return None  # zero call sites stay crit
    defaults = dict(zip(reversed(positional), reversed(a.defaults)))
    defaults.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None})
    for opt, kwname in opts.items():
        if opt is None:
            continue
        idx = positional.index(opt) - 1 if opt in positional else None
        for call in calls:
            v = next((k.value for k in call.keywords if k.arg == opt), None)
            if v is None and idx is not None and 0 <= idx < len(call.args):
                v = call.args[idx]
            if v is None:
                v = defaults.get(opt)  # the site omits it: the default binds
            if v is None or not _lit(v) or (
                kwname == "shell" and getattr(v, "value", True) not in (None, False)
            ):
                return None
    bound = []
    for call in calls:
        kw = next((k.value for k in call.keywords if k.arg == param_name), None)
        if kw is not None:
            bound.append(kw)
        elif pos_index is not None and pos_index < len(call.args):
            bound.append(call.args[pos_index])
        else:
            return None  # relies on the parameter's default
    if None in opts and not all(_bare_program(b) for b in bound):
        return None  # a non-literal cwd can pick which relative program runs
    return bound


def _bare_program(argv: ast.AST) -> bool:
    """argv head is a bare program name (no path separator, not relative) or sys.executable."""
    if not isinstance(argv, (ast.List, ast.Tuple)) or not argv.elts:
        return False
    h = argv.elts[0]
    if isinstance(h, ast.Constant) and isinstance(h.value, str):
        return bool(h.value) and "/" not in h.value and "\\" not in h.value and h.value[0] != "."
    return (
        isinstance(h, ast.Attribute) and h.attr == "executable"
        and isinstance(h.value, ast.Name) and h.value.id == "sys"
    )
