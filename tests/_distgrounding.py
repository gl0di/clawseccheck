"""B-728 — one dist locator with THREE outcomes, because ``skip`` was answering two questions.

Every module that grounds a claim against the installed OpenClaw dist had written its own
locator, and each one collapsed two different states into a single stand-down::

    files = sorted(OPENCLAW_DIST.glob(pattern))
    if not files:
        pytest.skip("installed OpenClaw dist not found")

"OpenClaw is not installed" and "OpenClaw IS installed and this anchor no longer matches"
are different answers, and only the first is a reason to stand down. Bundle filenames are
content-hashed and rotate heavily per release (``docs/CHECK_AUTHORING.md``; 2026.9.1
rotated ~65% of them), so the second is the EXPECTED outcome of an upgrade — which means
that line turned the guard off at exactly the moment it was needed, and printed a false
cause on the way out. A guard able to disable itself and misreport why is worse than no
guard: the run stays green and the reason in the log sends the reader to the wrong place.

Three outcomes, and every caller gets all three:

==============================================  ==========================================
dist directory absent                           ``pytest.skip`` — the one honest stand-down
dist present, zero matches                      FAIL, naming the symbol to re-locate
more than one match where one file is needed    FAIL — picking the first is a coin toss
==============================================  ==========================================

The third is not hypothetical either. ``test_state_schema_grounding.py``'s docstring
records 2026.9.1 moving ``OPENCLAW_STATE_SCHEMA_SQL`` into a different bundle while KEEPING
a file the old glob still matched, so the glob resolved happily to a module that no longer
defined the schema. That module's ``_find_state_schema_defining_js`` is this one's
exemplar, and its lesson is baked in here as ``contains=``: anchoring on a CONSTANT rather
than a filename is strictly stronger, and it also turns a coin toss into a determinate
choice (measured on 2026.9.1: ``agent-id-*.js`` matches four files, exactly one of which
declares ``normalizeAgentIdStrict``).

The second in-tree exemplar is ``test_schema_grounding.py::_require_dist``, whose
anti-vacuity assertion (B-251) is the same idea one level up: a layer that can silently see
nothing must say so rather than grade everything against an empty schema.

WHAT A GREEN GROUNDING TEST MEANS — read this before citing one as evidence. It means the
citation is **live**, not that it is **correct**. These helpers prove a symbol still exists
where a docstring says it does; nothing here can prove the docstring describes what that
symbol actually DOES. A claim about vendor BEHAVIOUR is grounded by EXECUTING the vendor
over a case battery (``test_toolgrant_battery.py``'s per-cell differential against the
pinned vendor answers, ``test_b666_read_reach.py``), never by a successful grep. A locator that resolves is the
precondition for evidence, not the evidence.
"""
from __future__ import annotations

import functools
import os
import re
from pathlib import Path

import pytest

from _realhome import REAL_HOME

#: CLAWSECCHECK-C-583. Test-only: extract a candidate OpenClaw tarball anywhere and point
#: this at its ``dist/`` to ground against it — no fake-``$HOME`` symlink needed. This is
#: the ONLY place that reads it: ``test_schema_grounding.py`` and
#: ``test_state_schema_grounding.py`` both import :data:`OPENCLAW_DIST` below rather than
#: reading the environment themselves, so there is exactly one place a future reader has
#: to check for how the dist path can be steered — and exactly one place `clawseccheck/`
#: would have to import from to stop being test-only, which
#: ``test_the_override_is_test_only_and_unread_by_the_package`` (test_b728_dist_locator.py)
#: asserts it never does.
DIST_OVERRIDE_ENV = "CSC_OPENCLAW_DIST"


#: The npm global package root the default dist lives under (before C-583 this was the
#: whole default). Since OpenClaw 2026.12.3 it may carry a launcher marker that names the
#: package actually served (B-1124); see :func:`_openclaw_dist_root`.
NPM_OPENCLAW_ROOT = REAL_HOME / ".npm-global" / "lib" / "node_modules" / "openclaw"


def _openclaw_dist_root(env: "dict[str, str] | None" = None,
                        npm_root: "Path | None" = None) -> Path:
    """:data:`OPENCLAW_DIST`'s value: the real installed dist, or the test-only override.

    ``env`` defaults to the real environment; a test passes a plain ``dict`` so both
    branches are exercised without reloading this module (an env var is read once, at
    import, like ``REAL_HOME`` itself). An override that is SET but empty (an exported,
    blanked shell var) is treated as unset rather than resolving to ``Path("")`` — cwd —
    which would ground against whatever directory happened to be current instead of
    failing loudly or falling back.

    ``REAL_HOME``, never ``Path.home()``, for the fallback — ``conftest`` redirects
    ``$HOME`` for the session, so ``Path.home()`` would find no dist and skip every
    grounding test vacuously (B-519).

    B-1124: when the npm root carries OpenClaw's launcher marker (the 2026.12.3
    git-install layout), the default follows it through the SAME helper the package uses
    (``deptree.follow_launcher_marker``), so this grounds against the build that is
    served rather than the stale npm copy left behind. No marker, or a marker that cannot
    be verified: the old npm-root default. ``npm_root`` is injectable for tests.
    """
    if env is None:
        env = os.environ
    override = env.get(DIST_OVERRIDE_ENV)
    if override:
        return Path(override)
    from clawseccheck.deptree import follow_launcher_marker  # noqa: PLC0415

    root = NPM_OPENCLAW_ROOT if npm_root is None else Path(npm_root)
    followed = follow_launcher_marker(root, "openclaw")
    return (followed if followed is not None else root) / "dist"


#: When :data:`DIST_OVERRIDE_ENV` is unset and the npm root has no launcher marker,
#: byte-identical to the path this was hard-coded to before CLAWSECCHECK-C-583.
OPENCLAW_DIST = _openclaw_dist_root()


def require_dist() -> Path:
    """The installed dist directory, or the one honest skip.

    Local-only: absent in CI (B-106 — CI checks out only the skill tree) and on any machine
    without OpenClaw. This is the ONLY condition under which a grounding test may stand
    down; every other failure to locate something is a finding, not an excuse.
    """
    if not OPENCLAW_DIST.is_dir():
        pytest.skip(
            f"OpenClaw is not installed at {OPENCLAW_DIST} — dist grounding is local-only"
        )
    return OPENCLAW_DIST


#: The bundle EXTENSION is not part of a citation. OpenClaw 2026.9.3 recompiled the dist
#: chunks from ``.js`` to ``.mjs`` — 8.2, 9.1 and 9.2 all shipped ``.js`` — with no change
#: behind the rename, and that alone blinded 26 grounding tests in one release (B-784).
#: Every caller was wrong in the same way, so the extension is normalised HERE rather than
#: restated in ten call sites: a pattern's trailing spelling names the family, not the file.
#:
#: This is deliberately narrower than re-anchoring the locator on the symbol alone. That is
#: already available as ``contains=`` and is strictly stronger (see the module docstring);
#: what the 9.3 rename showed is that the FILENAME half of the pair must not carry a
#: build-output detail that the vendor flips wholesale.
_JS_EXTS = (".js", ".mjs")


def _spellings(pattern: str) -> "list[str]":
    """``pattern`` under every JS bundle extension, or unchanged if it names none."""
    for ext in _JS_EXTS:
        if pattern.endswith(ext):
            stem = pattern[: -len(ext)]
            return [stem + e for e in _JS_EXTS]
    return [pattern]


def _matches(pattern: str, symbol: str, contains: str | None) -> list:
    dist = require_dist()
    spellings = _spellings(pattern)
    named = sorted({p for spelling in spellings for p in dist.glob(spelling)})
    if contains is None:
        found = named
    else:
        found = [
            p for p in named
            if contains in p.read_text(encoding="utf-8", errors="replace")
        ]
    if found:
        return found

    if contains is not None and named:
        raise AssertionError(
            f"{len(named)} file(s) under {dist} match {pattern!r} "
            f"({', '.join(p.name for p in named)}) but none declares {contains!r}. The "
            f"dist IS installed, so this is a symbol that moved or was renamed, not a "
            f"missing install — re-locate {symbol!r} with "
            f"`grep -rl {symbol!r} {dist}/*` and re-ground this citation."
        )
    raise AssertionError(
        f"nothing under {dist} matches any of {spellings!r}. The dist IS installed, so this "
        f"is a bundle that was renamed (filenames are content-hashed and rotate per "
        f"release), not a missing install — re-locate {symbol!r} with "
        f"`grep -rl {symbol!r} {dist}/*` and re-ground this citation. Standing down "
        f"here would turn the guard off at exactly the moment it is needed."
    )


#: Vendor-sealed helper bundles, which a locator by DECLARATION must skip by name.
#: OpenClaw 2026.9.7 ships ``dist/package-update-activation-recovery.mjs``: 66 MB, unhashed,
#: ``export {}`` only, and no relative import at all. The update path copies it beside the
#: install and runs it under a recovery ``node`` command (``distWorkerPath`` in
#: ``package-update-activation-*.mjs``), so it is a dependency-closure of the whole codebase
#: and re-declares nearly every vendor function. Counted as a declarer it turns every
#: "declared in exactly one bundle" lookup into a coin toss between the real module and a
#: snapshot of it. It is skipped by NAME because a structural filter ("has no relative
#: import") was tried and rejected: the synthetic bundles the unit tests build have none
#: either. ``test_every_sealed_bundle_is_import_free_in_the_installed_dist`` checks each
#: listed name against the real dist, so a second such helper is noticed, not swallowed.
#:
#: OpenClaw 2026.11.5 adds a second, ``dist/managed-handoff-runtime.mjs`` (6.6 MB, unhashed,
#: ZERO relative imports, one ``export {}``): ``runtime-process-manifest-*.mjs`` names it
#: ``runtimeProcessEntrypoint("infra/update-managed-service-handoff-sealed", ...)``, the
#: sealed runtime of the update's managed-service handoff -- the same dependency-closure kind.
#: Its ``resolveAgentWorkspaceDir`` is the ``agent-scope-config`` function with un-minified
#: locals (same statements, same order; compared 2026-11-18), a copy and not a second site.
SEALED_BUNDLES = frozenset({
    "package-update-activation-recovery.mjs",
    "managed-handoff-runtime.mjs",
})


def declaration_regex(declaration: str) -> "re.Pattern[str]":
    """The regex for a top-level ``declaration`` in EITHER dist spelling (C-811).

    OpenClaw 2026.11.11 ships its dist minified: whitespace stripped, every statement of a
    module on one line, ``//#region src/x.ts`` turned into ``//!src/x.ts``. A declaration
    that used to start a line (``^function X(`` / ``^const X = ``) now sits after a ``;`` or
    a ``}`` mid-line. The anchor is therefore "starts a STATEMENT", not "starts a line": the
    declaration must follow the start of a line, ``;``, ``{`` or ``}`` (whitespace between
    allowed), and a space in ``declaration`` matches any whitespace -- required between two
    word characters (``function X``), optional elsewhere (``X = `` vs ``X=``). What this gives
    up is the old indentation tell between a top-level and a NESTED declaration, so the
    callers ask :func:`js_is_top_level` (bracket depth 0, not inside a string or comment)
    of every hit. Measured: 2026.11.12's ``tool-resolution-*.mjs`` declares a nested
    ``function resolveConfiguredToolPolicies(`` after a ``;`` inside another function -- the
    11.7 dist indented it, which the old ``^`` anchor excluded, and so must this one.
    """
    out = []
    i = 0
    while i < len(declaration):
        c = declaration[i]
        if c.isspace():
            j = i
            while j < len(declaration) and declaration[j].isspace():
                j += 1
            prev = declaration[i - 1] if i else ""
            nxt = declaration[j] if j < len(declaration) else ""
            word = re.compile(r"[\w$]")
            out.append(r"\s+" if word.match(prev or " ") and word.match(nxt or " ") else r"\s*")
            i = j
            continue
        out.append(re.escape(c))
        i += 1
    return re.compile(r"(?:^|(?<=[;{}]))" + "".join(out), re.M)


@functools.lru_cache(maxsize=None)
def _declaring_bundles(dist: Path, declaration: str) -> "tuple[Path, ...]":
    """Every top-level bundle under ``dist`` with a statement STARTING with ``declaration``
    (:func:`declaration_regex`: either dist spelling).

    Bytes and a cheap prefilter before the regex: the dist is ~370 MB, and a multi-line
    regex over a 70 MB file is ~25x slower than the test that rules almost every bundle out.
    The prefilter is the declaration's longest whitespace-free run, which both spellings
    carry verbatim."""
    rx = declaration_regex(declaration)
    needle = max(declaration.split(), key=len).encode()
    found = []
    for path in sorted({p for ext in _JS_EXTS for p in dist.glob("*" + ext)}):
        if path.name in SEALED_BUNDLES:
            continue
        data = path.read_bytes()
        if needle not in data:
            continue
        text = data.decode("utf-8", "replace")
        if any(js_is_top_level(text, m.start()) for m in rx.finditer(text)):
            found.append(path)
    return tuple(found)


def dist_declaring(declaration: str, *, symbol: str) -> Path:
    """The ONE top-level dist bundle that DECLARES ``symbol`` -- located by content, not name.

    ``declaration`` is the literal text a line of that bundle starts with
    (``"function collectConfiguredModelRefs("``). This is the locator for a symbol whose
    host bundle has rotated or been merged away more than once, where a filename glob keeps
    going stale: the declaration line is the shape, the hash and the file are not.
    :data:`SEALED_BUNDLES` are skipped. Zero matches is a finding (the dist IS installed),
    never a skip; two or more is a coin toss and fails the same way :func:`dist_file` does.
    """
    dist = require_dist()
    found = _declaring_bundles(dist, declaration)
    if not found:
        raise AssertionError(
            f"no bundle under {dist} declares {declaration!r} (sealed helpers skipped: "
            f"{sorted(SEALED_BUNDLES)}). The dist IS installed, so {symbol!r} moved, was "
            f"renamed or was inlined -- re-locate it with `grep -rlE '{declaration}' "
            f"{dist}/*` and re-ground this citation; do not stand down."
        )
    if len(found) != 1:
        raise AssertionError(
            f"{len(found)} bundles under {dist} declare {declaration!r} "
            f"({', '.join(p.name for p in found)}), but this citation for {symbol!r} needs "
            f"exactly one -- taking the first would be a coin toss. If one is a vendor-sealed "
            f"helper, add its name to SEALED_BUNDLES with the evidence."
        )
    return found[0]


def dist_files(pattern: str, *, symbol: str, contains: str | None = None) -> list:
    """Every dist file matching ``pattern`` (and declaring ``contains``, when given).

    At least one, guaranteed: zero is an ``AssertionError`` naming ``symbol``, never a
    skip. Use this where the citation legitimately spans several bundles; use
    :func:`dist_file` where exactly one file must be chosen.
    """
    return _matches(pattern, symbol, contains)


def dist_file(pattern: str, *, symbol: str, contains: str | None = None) -> Path:
    """The ONE dist file this citation names — never ``sorted(...)[0]``.

    More than one match is an ``AssertionError``, because choosing the first is a coin
    toss and the loser is silent. Narrow with ``contains=`` (anchor on the symbol, not the
    filename) rather than trusting sort order.
    """
    found = _matches(pattern, symbol, contains)
    if len(found) != 1:
        raise AssertionError(
            f"{len(found)} files under {OPENCLAW_DIST} match {pattern!r}"
            + (f" and declare {contains!r}" if contains else "")
            + f" ({', '.join(p.name for p in found)}), but this citation for {symbol!r} "
            f"needs exactly one — taking the first would be a coin toss. Narrow it with "
            f"contains=<a constant the right bundle declares>, or split the citation."
        )
    return found[0]


def dist_text(pattern: str, *, symbol: str, contains: str | None = None) -> str:
    """The matching dist files' text, joined. See :func:`dist_files` for the guarantees."""
    return "\n".join(
        p.read_text(encoding="utf-8", errors="replace")
        for p in _matches(pattern, symbol, contains)
    )


# --------------------------------------------------------------- the tool-catalog records
def catalog_text() -> str:
    """The text of the ONE bundle that declares ``CORE_TOOL_DEFINITIONS``. Located by
    declaration, not filename: OpenClaw 2026.12.17/18 moved the table (and the profile
    map) out of ``tool-catalog-*`` into one of two ``core-tool-facts-*`` bundles."""
    return dist_declaring("const CORE_TOOL_DEFINITIONS =",
                          symbol="CORE_TOOL_DEFINITIONS").read_text(
        encoding="utf-8", errors="replace")


# C-472 / C-683: ONE parser for ``CORE_TOOL_DEFINITIONS``, shared by every test that grounds
# a tool id against it (B-667, B-674) -- two private copies had already drifted apart once.
#
# A tool record is ``{ id, [executionLocation,] description, sectionId, profiles, ... }`` and
# a CATEGORY record is ``{ id, label }``. OpenClaw 2026.10.1 inserted an ``executionLocation``
# line BETWEEN ``id`` and ``description`` on 14 tool records (``read``, ``write``, ``edit``,
# ``exec``, ``ls``, ``apply_patch``, ``browser``, ``computer``, ``portal``, ``presence``,
# ``process``, ``sessions_send``, ``sessions_spawn``, ``skill_workshop``), so the earlier
# ``id`` / ``description`` / ``sectionId`` ADJACENCY regex stopped seeing those tools. The
# parser therefore reads each record as a unit -- its ``id:`` line up to its closing brace --
# and asks what the record CARRIES, not which line follows which. A record that carries
# neither ``sectionId`` nor ``label`` is returned as neither, and the callers' partition
# assertion (every ``id:`` in the file is a tool or a category) turns that into a red test.
_CATALOG_RECORD_RE = re.compile(
    r'\n\t*\{\n\t*id: "([a-z0-9_]+)",(.*?)\n\t*\},?(?=\n)', re.S)
_CATALOG_SECTION_RE = re.compile(r'\n\t*sectionId: "([a-z0-9_]+)"')


# C-744: OpenClaw 2026.10.5 rewrote ``CORE_TOOL_DEFINITIONS`` from one object literal per tool
# into ``...coreTools("<section>", { <defaults> }, [["<id>", "<description>", { <overrides> }?], ...])``
# calls, with ``sectionId`` and the section's defaults merged in by a function. Every adjacency or
# "record carries sectionId" regex went blind at once (0 tools). ``catalog_tool_records`` reads the
# NEW form structurally -- bracket-aware, string-aware, not a regex over the layout -- and
# returns ``{id: {"sectionId", "profiles"}}`` with the same merge ``coreTools`` does (an
# override replaces the default). It returns ``{}`` for the old form, so callers fall back.

#: Previous significant characters after which a ``/`` opens a REGEX literal, not a division.
_JS_REGEX_PREV = set("(,=:[!&|?{};+-*%<>~^")
_JS_REGEX_KEYWORDS = frozenset({"return", "typeof", "case", "in", "of", "void", "delete",
                                "throw", "new", "else", "do", "instanceof", "yield", "await"})


def _js_skip_template(text: str, i: int) -> int:
    """Index just past the template literal opening at *i*, ``${...}`` (and templates nested
    inside it) stepped over. The minified dist (2026.11.11) writes EVERY string as a template,
    so ``${n?`${n}.${i}`:i}`` -- a template inside a template -- is ordinary there."""
    i += 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "`":
            return i + 1
        if c == "$" and text.startswith("{", i + 1):
            i = _js_matching(text, i + 1) + 1
            continue
        i += 1
    raise AssertionError("unterminated template literal in the dist")


def _js_skip_string(text: str, i: int) -> int:
    """Index just past the string literal opening at *i* (``"``, ``'`` or a backtick)."""
    q = text[i]
    if q == "`":
        return _js_skip_template(text, i)
    i += 1
    while i < len(text) and text[i] != q:
        i += 2 if text[i] == "\\" else 1
    return i + 1


def _js_skip_regex(text: str, i: int) -> int:
    """Index just past the regex literal opening at *i* (``/``), flags included."""
    i += 1
    in_class = False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "\n":
            raise AssertionError("unterminated regex literal in the dist")
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            i += 1
            while i < len(text) and (text[i].isalnum() or text[i] in "_$"):
                i += 1
            return i
        i += 1
    raise AssertionError("unterminated regex literal in the dist")


def _js_tokens(text: str, i: int = 0):
    """Yield ``(index, char)`` for every character of *text* from *i* that is CODE: string,
    template, comment and regex-literal bodies are stepped over (their opening index is not
    yielded either). The one place the dist's lexical layer is modelled, so the bracket
    matcher and the top-level splitter cannot disagree about what is a bracket."""
    prev = ""        # previous significant code char
    word = ""        # identifier the previous significant char ended, if any
    n = len(text)
    while i < n:
        c = text[i]
        if c in "\"'`":
            i = _js_skip_string(text, i)
            prev, word = '"', ""
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            assert j >= 0, "unterminated block comment in the dist"
            i = j + 2
            continue
        if c == "/" and (prev == "" or prev in _JS_REGEX_PREV or word in _JS_REGEX_KEYWORDS):
            i = _js_skip_regex(text, i)
            prev, word = '"', ""
            continue
        if not c.isspace():
            if c.isalnum() or c in "_$":
                word = word + c if (prev.isalnum() or prev in "_$") and i and not text[i - 1].isspace() else c
            else:
                word = ""
            prev = c
        yield i, c
        i += 1


def _js_split_top(text: str) -> "list[str]":
    """Split *text* on commas that sit at bracket depth 0 (strings stepped over)."""
    parts, depth, start = [], 0, 0
    for i, c in _js_tokens(text):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _js_matching(text: str, i: int) -> int:
    """Index of the bracket closing the one that opens at *i*."""
    depth = 0
    for j, c in _js_tokens(text, i):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return j
    raise AssertionError("unbalanced bracket in the dist")


def js_is_top_level(text: str, pos: int) -> bool:
    """Whether *pos* is CODE at bracket depth 0 of *text* -- not nested in a function body,
    object or call, and not inside a string, template, comment or regex literal. The
    minified dist's replacement for "the line starts with it" (which an indented nested
    declaration never did)."""
    depth = 0
    for j, c in _js_tokens(text):
        if j >= pos:
            return j == pos and depth == 0
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
    return False


# --------------------------------------------------------------------------------------
# C-811: format-agnostic readers (the 2026.11.11 dist is minified)
# --------------------------------------------------------------------------------------
def js_function_text(text: str, name: str) -> str:
    """The whole text of the ONE top-level ``function name(...) {...}`` declared in *text*,
    in either dist spelling (spaced and line-broken, or minified onto one line).

    Located by :func:`declaration_regex` and closed by bracket matching, not by layout: the
    old ``^function name\\(.*?\\n}\\n`` read needed the closing brace alone on a line, which
    the minified dist never writes. Zero or several declarations is an ``AssertionError``
    -- several used to be invisible (the first one won)."""
    hits = [m for m in declaration_regex(f"function {name}(").finditer(text)
            if js_is_top_level(text, m.start() + len(m.group(0)) - len(m.group(0).lstrip()))]
    assert len(hits) == 1, (
        f"{len(hits)} declarations of function {name} in this bundle -- needs exactly one")
    m = hits[0]
    start = m.start() + len(m.group(0)) - len(m.group(0).lstrip())
    params_open = m.end() - 1
    params_close = _js_matching(text, params_open)
    body_open = params_close + 1
    while body_open < len(text) and text[body_open].isspace():
        body_open += 1
    assert text.startswith("{", body_open), f"function {name}: no body after its parameters"
    return text[start:_js_matching(text, body_open) + 1]


_JS_EXPORT_RE = re.compile(r"(?:^|(?<=[;}\s]))export\s*\{([^{}]*)\}")


def js_exports(text: str) -> "dict[str, str]":
    """``{local name: exported name}`` over every ``export { a as b, c }`` statement in
    *text*, spaced or minified (``export{a as b,c};``), anywhere on a line. A bare ``c``
    maps to itself."""
    out: "dict[str, str]" = {}
    for stmt in _JS_EXPORT_RE.findall(text):
        for part in stmt.split(","):
            bits = part.split()
            if len(bits) == 3 and bits[1] == "as":
                out[bits[0]] = bits[2]
            elif len(bits) == 1:
                out[bits[0]] = bits[0]
    return out


_JS_REGION_RE = re.compile(r"^//(?:#region |!)(\S+)[^\n]*\n", re.M)
_JS_REGION_END_RE = re.compile(r"^//#endregion\b|^//!|(?:^|(?<=[;}]))export\s*\{", re.M)


def js_regions(text: str) -> "list[tuple[str, str]]":
    """``[(source path, region text)]`` for each source module bundled into *text*.

    The unminified dist brackets each with ``//#region src/x.ts`` ... ``//#endregion``; the
    minified one (2026.11.11) only opens each with ``//!src/x.ts`` -- the region then runs to
    the next ``//!`` opener or the bundle's trailing ``export{...}``. Both shapes return the
    same thing: the code of that one module, marker lines excluded."""
    out = []
    for m in _JS_REGION_RE.finditer(text):
        end = _JS_REGION_END_RE.search(text, m.end())
        out.append((m.group(1), text[m.end():end.start() if end else len(text)]))
    return out


def js_lit(value: str) -> str:
    """A regex fragment matching the JS string literal *value* in any quoting: ``"v"``,
    ``'v'`` or a plain template ``\u0060v\u0060`` (the minified dist's spelling)."""
    v = re.escape(value)
    return f'(?:"{v}"|\'{v}\'|`{v}`)'


_PROFILES_FIELD_RE = re.compile(r"profiles:\s*\[([^\]]*)\]")
#: C-811: the minified dist (2026.11.11) writes every string as a backtick template, so a
#: profile / tool-id literal is matched in any of the three quotings (same quote both ends).
_PROFILE_LIT_RE = re.compile(r"""(["'`])([a-z]+)\1""")
_TOOL_ID_LIT_RE = re.compile(r"""(["'`])[a-z0-9_]+\1""")
#: A CATEGORY record ``{ id: "x", label: ... }`` in either layout (spaced, or ``{id:`x`,label:``).
_CATALOG_CATEGORY_RE = re.compile(r"""\{\s*id:\s*(["'`])([a-z0-9_]+)\1\s*,\s*label:""")


def catalog_tool_records(text: str) -> "dict[str, dict]":
    """``{tool id: {"sectionId": str, "profiles": [str, ...]}}`` for the ``coreTools(...)`` form."""
    head = re.search(r"CORE_TOOL_DEFINITIONS\s*=\s*\[", text)
    if head is None:
        return {}
    end = _js_matching(text, head.end() - 1)
    body = text[head.end():end]
    out: "dict[str, dict]" = {}
    for call in re.finditer(r"\.\.\.coreTools\(", body):
        close = _js_matching(body, call.end() - 1)
        args = _js_split_top(body[call.end():close])
        assert len(args) == 3, f"coreTools call with {len(args)} args -- the builder changed"
        section = args[0].strip("\"'`")
        dm = _PROFILES_FIELD_RE.search(args[1])
        default_profiles = [m[1] for m in _PROFILE_LIT_RE.findall(dm.group(1))] if dm else []
        assert args[2].startswith("[") and args[2].endswith("]"), "coreTools tools arg moved"
        for entry in _js_split_top(args[2][1:-1]):
            assert entry.startswith("[") and entry.endswith("]"), entry[:60]
            fields = _js_split_top(entry[1:-1])
            if not _TOOL_ID_LIT_RE.fullmatch(fields[0]):
                # an id spelled as an IMPORTED identifier (`AUTOMATIONS_TOOL_NAME`): the old
                # one-literal-per-tool parser never saw those either (66 tools on 2026.10.4),
                # and resolving it would need the sibling bundle -- left out, as before
                continue
            tool_id = fields[0][1:-1]
            profiles = default_profiles
            # the per-tool overrides are the entry's trailing OBJECT field: ``[id, {..}]``
            # (the builder is ``([n, r]) => ({..., ...t, ...r})``) or, with a description,
            # ``[id, "desc", {..}]`` -- read by shape, not by position
            if len(fields) > 1 and fields[-1].startswith("{"):
                om = _PROFILES_FIELD_RE.search(fields[-1])
                if om:
                    profiles = [m[1] for m in _PROFILE_LIT_RE.findall(om.group(1))]
            out[tool_id] = {"sectionId": section, "profiles": profiles}
    return out


def catalog_tool_sections(text: str) -> "dict[str, str]":
    """``{tool id: sectionId}`` for the TOOL records -- the ones carrying ``sectionId``.

    No category record carries one (measured on 2026.10.1: 66 tool records, 14 category
    records, none in neither bucket); ``nodes`` and ``sessions`` are each both a tool and a
    category, which is why the discriminator is the field and not the id.
    """
    records = catalog_tool_records(text)
    if records:     # the 2026.10.5 ``coreTools(...)`` form
        return {tool_id: rec["sectionId"] for tool_id, rec in records.items()}
    return {
        m.group(1): s.group(1)
        for m in _CATALOG_RECORD_RE.finditer(text)
        for s in [_CATALOG_SECTION_RE.search(m.group(2))] if s
    }


def catalog_tool_ids(text: str) -> set:
    """Ids of TOOL records (the ones carrying ``sectionId``)."""
    return set(catalog_tool_sections(text))


def catalog_category_ids(text: str) -> set:
    """Ids of CATEGORY records (the ones carrying ``label``)."""
    return {m.group(2) for m in _CATALOG_CATEGORY_RE.finditer(text)}
