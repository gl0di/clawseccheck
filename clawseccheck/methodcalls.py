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
  * every subprocess sink in the body passes only literal `executable=`/`env=`/`shell=`/
    `preexec_fn=`/`pass_fds=`/`args=` (shell only None/False), no `**` and no extra
    positional (cwd= may be any value);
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
_STRICT_KW = frozenset({"executable", "env", "shell", "preexec_fn", "pass_fds", "args"})


def _fname(call: ast.Call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else None


def _is_sink(n: ast.AST) -> bool:
    return isinstance(n, ast.Call) and _fname(n) in _SINKS


def _body_only_reads(fn: ast.AST, param: str) -> bool:
    """True iff `param` is only read in `fn` and no sink call passes an unproven option."""
    parent: dict = {}
    for p in ast.walk(fn):
        for c in ast.iter_child_nodes(p):
            parent[c] = p
    for n in ast.walk(fn):
        if _is_sink(n):
            if len(n.args) > 1 or any(isinstance(a, ast.Starred) for a in n.args):
                return False
            for k in n.keywords:
                if k.arg is None:
                    return False
                if k.arg == "args":
                    fine = isinstance(k.value, ast.Name) and k.value.id == param
                else:
                    fine = isinstance(k.value, ast.Constant) and k.value.value in (None, False)
                if k.arg in _STRICT_KW and not fine:
                    return False
        if not (isinstance(n, ast.Name) and n.id == param):
            continue
        if not isinstance(n.ctx, ast.Load):
            return False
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
        else:
            ok = isinstance(p, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.BinOp,
                                ast.FormattedValue, ast.If, ast.IfExp, ast.comprehension,
                                ast.For, ast.While, ast.Assert, ast.Expr))
            if isinstance(p, (ast.comprehension, ast.For)) and p.iter is not n:
                ok = False
        if not ok:
            return False
    return True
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
    if not positional or param_name == positional[0] or not _body_only_reads(fn, param_name):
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
    bound = []
    for call in calls:
        kw = next((k.value for k in call.keywords if k.arg == param_name), None)
        if kw is not None:
            bound.append(kw)
        elif pos_index is not None and pos_index < len(call.args):
            bound.append(call.args[pos_index])
        else:
            return None  # relies on the parameter's default
    return bound
