"""C-811: the dist readers in ``_distgrounding`` accept BOTH dist spellings.

OpenClaw 2026.11.11 ships its dist minified (one line per module, no whitespace, every string a
template literal, ``//!src/x.ts`` instead of ``//#region``). The readers were ported to read
code structurally instead of by layout. A port that only ever says "found" proves nothing, so
every reader here is pinned in both directions: it finds the declaration in the spaced form AND
the minified form, and it REFUSES the shapes the old line-start anchor refused (a nested
namesake, a declaration inside a string, a longer identifier, two declarations).
These run on synthetic text only -- no installed OpenClaw needed.
"""
from __future__ import annotations

import pytest

import _distgrounding
from _distgrounding import (
    declaration_regex,
    dist_declaring,
    js_exports,
    js_function_text,
    js_is_top_level,
    js_lit,
    js_regions,
)

SPACED = (
    'import { l as isRecord } from "./record-coerce-AAAAAAAA.mjs";\n'
    "//#region src/commands/finder.ts\n"
    "function find(e) {\n"
    "\tif (!isRecord(e)) return;\n"
    "\tconst t = [];\n"
    '\tif (t.length === 0) return;\n'
    '\treturn { message: `Bad: ${t.join(", ")}` };\n'
    "}\n"
    "//#endregion\n"
    "export { find as t };\n"
)
MINIFIED = (
    'import{l as isRecord}from"./record-coerce-AAAAAAAA.mjs";\n'
    "//!src/commands/finder.ts\n"
    "function find(e){if(!isRecord(e))return;const t=[];if(t.length===0)return;"
    "return{message:`Bad: ${t.join(`, `)}`}}export{find as t};"
)


@pytest.mark.parametrize("text", [SPACED, MINIFIED], ids=["spaced", "minified"])
def test_function_text_reads_the_whole_function_in_either_spelling(text):
    body = js_function_text(text, "find")
    assert body.startswith("function find(e)")
    assert body.endswith("}")
    assert "t.join(" in body and "export" not in body


@pytest.mark.parametrize("text", [SPACED, MINIFIED], ids=["spaced", "minified"])
def test_exports_parse_in_either_spelling(text):
    assert js_exports(text) == {"find": "t"}


@pytest.mark.parametrize("text", [SPACED, MINIFIED], ids=["spaced", "minified"])
def test_regions_parse_in_either_spelling(text):
    regions = js_regions(text)
    assert [path for path, _ in regions] == ["src/commands/finder.ts"]
    code = regions[0][1]
    assert code.lstrip().startswith("function find(") and "export" not in code


def test_nested_namesake_is_not_a_top_level_declaration():
    # 2026.11.12 tool-resolution-*.mjs: a nested `function resolveConfiguredToolPolicies(`
    # after a `;` inside another function -- the old `^` anchor excluded it by indentation.
    text = "function outer(){const a=1;function inner(t){return t}return inner(a)}"
    m = declaration_regex("function inner(").search(text)
    assert m is not None, "the regex itself must see it -- the depth check is what refuses it"
    assert js_is_top_level(text, m.start()) is False
    with pytest.raises(AssertionError, match="0 declarations"):
        js_function_text(text, "inner")


@pytest.mark.parametrize("text", [
    "const s=`function find(e){}`;",                 # inside a template literal
    'const s="function find(e){}";',                 # inside a string
    "/* function find(e){} */const x=1;",            # inside a block comment
    "const re=/;function find(e){}/;",               # inside a regex literal
], ids=["template", "string", "comment", "regex"])
def test_declaration_inside_non_code_is_refused(text):
    m = declaration_regex("function find(").search(text)
    assert m is None or js_is_top_level(text, m.start()) is False


@pytest.mark.parametrize("text", [
    "const sensitiveX=1;",
    "xconst sensitive=1;",
    "a.function find(e){}",
], ids=["longer-identifier", "identifier-prefix", "member"])
def test_declaration_regex_refuses_a_different_identifier(text):
    decl = "const sensitive = " if "sensitive" in text else "function find("
    assert declaration_regex(decl).search(text) is None


@pytest.mark.parametrize("text", [
    "x;const sensitive = new Set([])", "x;const sensitive=new Set([])", "const sensitive=1",
], ids=["spaced", "minified", "line-start"])
def test_declaration_regex_accepts_both_spacings(text):
    assert declaration_regex("const sensitive = ").search(text)


def test_two_top_level_declarations_fail_loudly():
    with pytest.raises(AssertionError, match="2 declarations"):
        js_function_text("function f(){}function f(){}", "f")


def test_nested_templates_and_regex_literals_do_not_unbalance_the_matcher():
    text = "function f(e,n,i){const a=`${n?`${n}.${i}`:i}`;return /[})]/g.test(a)?{b:1}:e/2}"
    assert js_function_text(text, "f") == text


def test_js_lit_matches_every_quoting_and_only_that_value():
    import re
    rx = re.compile(js_lit("auto"))
    for spelling in ('"auto"', "'auto'", "`auto`"):
        assert rx.fullmatch(spelling)
    assert not rx.search("`autonomous`")


def test_dist_declaring_skips_a_bundle_that_only_nests_the_name(tmp_path, monkeypatch):
    (tmp_path / "real-AAAAAAAA.mjs").write_text(
        "function helper(){}function target(e){return e}export{target as t};", encoding="utf-8")
    (tmp_path / "nested-BBBBBBBB.mjs").write_text(
        "function outer(){const a=1;function target(t){return t}return target(a)}",
        encoding="utf-8")
    monkeypatch.setattr(_distgrounding, "OPENCLAW_DIST", tmp_path)
    _distgrounding._declaring_bundles.cache_clear()
    try:
        assert dist_declaring("function target(", symbol="target").name == "real-AAAAAAAA.mjs"
    finally:
        _distgrounding._declaring_bundles.cache_clear()


def test_dist_declaring_still_fails_on_two_top_level_declarers(tmp_path, monkeypatch):
    for name in ("a-AAAAAAAA.mjs", "b-BBBBBBBB.mjs"):
        (tmp_path / name).write_text("const z=1;function target(e){return e}", encoding="utf-8")
    monkeypatch.setattr(_distgrounding, "OPENCLAW_DIST", tmp_path)
    _distgrounding._declaring_bundles.cache_clear()
    try:
        with pytest.raises(AssertionError, match="2 bundles"):
            dist_declaring("function target(", symbol="target")
    finally:
        _distgrounding._declaring_bundles.cache_clear()
