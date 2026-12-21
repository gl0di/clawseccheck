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
  * the file holds no dynamic attribute machinery (getattr/setattr/vars/type/eval/exec/
    `__dict__`/...) that could reach the method by a computed name;
  * the file is a script (has an `if __name__ == "__main__":` guard), because a call from
    ANOTHER file cannot be seen by a per-file walk; zero call sites stay crit;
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
})
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _has_main_guard(tree: ast.AST) -> bool:
    for n in getattr(tree, "body", []):
        if isinstance(n, ast.If) and isinstance(n.test, ast.Compare):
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
    if not positional or param_name == positional[0]:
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
