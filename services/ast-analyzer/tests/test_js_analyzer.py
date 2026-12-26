"""Unit tests for the JavaScript entity extractor and its wiring into
analyze_source's language dispatch."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
if str(SERVICE_DIR) not in sys.path:
    sys.path.insert(0, str(SERVICE_DIR))

from ast_analyzer import AnalysisError, analyze_source  # noqa: E402
from ast_analyzer.js_analyzer import analyze_js_source  # noqa: E402


def _entities_by_qualname(result: dict) -> dict:
    return {e["qualname"]: e for e in result["entities"]}


class LanguageDispatchTests(unittest.TestCase):
    def test_explicit_language_javascript(self) -> None:
        result = analyze_source("function f() {}", language="javascript")
        self.assertEqual(result["language"], "javascript")
        self.assertEqual(result["entity_count"], 1)

    def test_language_aliases(self) -> None:
        for alias in ("javascript", "js", "jsx", "JS", " Js "):
            result = analyze_source("function f() {}", language=alias)
            self.assertEqual(result["language"], "javascript", msg=alias)
        for alias in ("python", "py", "PY"):
            result = analyze_source("def f():\n    pass\n", language=alias)
            self.assertEqual(result["language"], "python", msg=alias)

    def test_language_inferred_from_filename(self) -> None:
        for ext in (".js", ".jsx", ".mjs", ".cjs", ".JS"):
            result = analyze_source("const f = () => {}", filename=f"app{ext}")
            self.assertEqual(result["language"], "javascript", msg=ext)
        result = analyze_source("x = 1", filename="app.py")
        self.assertEqual(result["language"], "python")

    def test_default_language_is_python_when_unresolvable(self) -> None:
        # No language, no filename, and a filename with no/unknown
        # extension must all keep behaving exactly as every existing
        # caller already depends on: plain Python.
        self.assertEqual(analyze_source("x = 1")["language"], "python")
        self.assertEqual(analyze_source("x = 1", filename="notes")["language"], "python")

    def test_invalid_language_rejected(self) -> None:
        with self.assertRaises(AnalysisError) as ctx:
            analyze_source("x = 1", language="ruby")
        self.assertEqual(ctx.exception.code, "invalid_request")

    def test_language_must_be_string_or_none(self) -> None:
        with self.assertRaises(AnalysisError):
            analyze_source("x = 1", language=123)


class FunctionAndClassTests(unittest.TestCase):
    def test_function_declaration(self) -> None:
        result = analyze_js_source(b"function add(a, b) {\n  return a + b;\n}\n", "function add(a, b) {\n  return a + b;\n}\n", "f.js")
        self.assertEqual(result["entity_count"], 1)
        entity = result["entities"][0]
        self.assertEqual(entity["kind"], "function")
        self.assertEqual(entity["qualname"], "add")
        self.assertFalse(entity["is_async"])
        self.assertNotIn("exported", entity)

    def test_async_generator_function_declaration(self) -> None:
        src = "async function* gen() {\n  yield 1;\n}\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        self.assertEqual(result["entities"][0]["qualname"], "gen")
        self.assertTrue(result["entities"][0]["is_async"])

    def test_exported_function_and_class(self) -> None:
        src = (
            "export function topLevel() {}\n"
            "export default class Widget extends Base {\n"
            "  constructor() { super(); }\n"
            "}\n"
        )
        result = analyze_js_source(src.encode(), src, None)
        by_name = _entities_by_qualname(result)
        self.assertTrue(by_name["topLevel"]["exported"])
        self.assertTrue(by_name["Widget"]["exported"])
        self.assertEqual(by_name["Widget.constructor"]["kind"], "method")

    def test_class_methods_static_async_generator_accessor(self) -> None:
        src = (
            "class Widget {\n"
            "  static count = 0;\n"
            "  async render() { return 1; }\n"
            "  get value() { return this._v; }\n"
            "  set value(v) { this._v = v; }\n"
            "  static async *gen() { yield 1; }\n"
            "  plain() {}\n"
            "}\n"
        )
        result = analyze_js_source(src.encode(), src, None)
        by_name = _entities_by_qualname(result)
        # "count" is a field (no parens), never reported as a method/entity.
        self.assertNotIn("Widget.count", by_name)
        self.assertTrue(by_name["Widget.render"]["is_async"])
        # get/set accessors share a qualname, so both must be present as
        # distinct entities rather than one overwriting the other.
        accessors = {e["accessor"] for e in result["entities"] if e["qualname"] == "Widget.value"}
        self.assertEqual(accessors, {"get", "set"})
        gen = by_name["Widget.gen"]
        self.assertTrue(gen["is_static"])
        self.assertTrue(gen["is_async"])
        self.assertTrue(gen["is_generator"])
        self.assertFalse(by_name["Widget.plain"]["is_static"])

    def test_nested_function_qualname(self) -> None:
        src = "function outer() {\n  function inner() {}\n  return inner;\n}\n"
        result = analyze_js_source(src.encode(), src, None)
        by_name = _entities_by_qualname(result)
        self.assertIn("outer.inner", by_name)
        self.assertEqual(by_name["outer.inner"]["parent"], "outer")


class VariableAssignedFunctionTests(unittest.TestCase):
    def test_const_arrow_with_block_body(self) -> None:
        src = "const helper = (x, y) => {\n  return x + y;\n};\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        entity = result["entities"][0]
        self.assertEqual(entity["qualname"], "helper")
        self.assertTrue(entity["is_arrow"])

    def test_const_concise_arrow(self) -> None:
        src = "const double = x => x * 2;\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        self.assertEqual(result["entities"][0]["qualname"], "double")

    def test_let_function_expression(self) -> None:
        src = "let handler = function (req, res) {\n  res.end();\n};\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        self.assertEqual(result["entities"][0]["qualname"], "handler")

    def test_commonjs_export_assignment(self) -> None:
        src = (
            "exports.legacyHandler = function (req, res) {\n  res.send('ok');\n};\n"
            "module.exports.another = (req, res) => res.end();\n"
        )
        result = analyze_js_source(src.encode(), src, None)
        by_name = _entities_by_qualname(result)
        self.assertIn("exports.legacyHandler", by_name)
        self.assertIn("module.exports.another", by_name)

    def test_ordinary_property_assignment_is_not_misreported_as_export(self) -> None:
        # Only a `module.`/`exports.`-rooted chain is treated as a CommonJS
        # export; an arbitrary object's property assignment must not be.
        src = "state.value = () => 1;\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 0)

    def test_non_function_assignment_yields_no_entity(self) -> None:
        src = "const PI = 3.14159;\nlet name = 'asm-recon';\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 0)


class ImportTests(unittest.TestCase):
    def test_default_named_namespace_and_bare_imports(self) -> None:
        src = (
            "import React from 'react';\n"
            "import { useState, useEffect as useEff } from 'react-dom';\n"
            "import * as path from 'path';\n"
            "import './styles.css';\n"
        )
        result = analyze_js_source(src.encode(), src, None)
        modules = {i["module"]: i["import_type"] for i in result["imports"]}
        self.assertEqual(
            modules,
            {
                "react": "static",
                "react-dom": "static",
                "path": "static",
                "./styles.css": "side_effect",
            },
        )

    def test_dynamic_import_in_await_expression(self) -> None:
        src = "async function load() {\n  const mod = await import('./lazy.js');\n  return mod;\n}\n"
        result = analyze_js_source(src.encode(), src, None)
        imports = [i for i in result["imports"] if i["import_type"] == "dynamic_import"]
        self.assertEqual(len(imports), 1)
        self.assertEqual(imports[0]["module"], "./lazy.js")
        # The outer function must still be reported too - the dynamic
        # import is nested inside its body.
        self.assertIn("load", _entities_by_qualname(result))

    def test_require_call(self) -> None:
        src = "const axios = require('axios');\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(len(result["imports"]), 1)
        self.assertEqual(result["imports"][0], {
            "kind": "import",
            "name": "axios",
            "qualname": "axios",
            "parent": None,
            "line": 1,
            "col": 14,
            "end_line": 1,
            "end_col": 30,
            "import_type": "require",
            "module": "axios",
            "alias": None,
        })

    def test_require_call_nested_in_expression_is_still_found(self) -> None:
        src = "const handlers = [require('./a'), require('./b')];\n"
        result = analyze_js_source(src.encode(), src, None)
        modules = sorted(i["module"] for i in result["imports"])
        self.assertEqual(modules, ["./a", "./b"])

    def test_re_export_and_export_list(self) -> None:
        src = (
            "const helper = () => 1;\n"
            "export { helper };\n"
            "export * from './reexported';\n"
        )
        result = analyze_js_source(src.encode(), src, None)
        reexports = [i for i in result["imports"] if i["import_type"] == "re_export"]
        self.assertEqual(len(reexports), 1)
        self.assertEqual(reexports[0]["module"], "./reexported")


class FalsePositiveAvoidanceTests(unittest.TestCase):
    def test_commented_out_code_is_not_reported(self) -> None:
        src = "// function shouldNotAppear() {}\n/* class AlsoHidden {} */\nconst x = 1;\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 0)

    def test_keyword_like_text_inside_strings_is_not_reported(self) -> None:
        src = "const s = \"function alsoShouldNotAppear() {}\";\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 0)

    def test_regex_literal_is_not_mistaken_for_division_or_comment(self) -> None:
        # The "/" before "not" must be lexed as a regex literal (previous
        # significant token is "="), not as division, and must not eat the
        # rest of the line the way a line comment would.
        src = "function f() {\n  const re = /not\\/a\\/comment/;\n  return re;\n}\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        self.assertEqual(result["entities"][0]["qualname"], "f")

    def test_division_after_identifier_is_not_mistaken_for_regex(self) -> None:
        # Previous significant token is an identifier, so "/" here must be
        # division; if it were mis-lexed as a regex start, the unterminated
        # "pattern" would swallow the rest of the function body and the
        # closing brace below would never be matched correctly.
        src = "function f(a, b) {\n  const ratio = a / b;\n  return ratio;\n}\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        self.assertEqual(result["entities"][0]["end_line"], 4)

    def test_template_literal_with_interpolation_does_not_confuse_brace_matching(self) -> None:
        src = "function f(name) {\n  return `hello ${name} {not a brace}`;\n}\n"
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        self.assertEqual(result["entities"][0]["end_line"], 3)

    def test_jsx_body_does_not_break_extraction(self) -> None:
        src = (
            "function Component() {\n"
            "  return <div className=\"x\">{value}</div>;\n"
            "}\n"
        )
        result = analyze_js_source(src.encode(), src, None)
        self.assertEqual(result["entity_count"], 1)
        self.assertEqual(result["entities"][0]["qualname"], "Component")


class RobustnessTests(unittest.TestCase):
    def test_unterminated_function_does_not_crash_or_hang(self) -> None:
        src = "function f() {\n  const x = 1;\n"  # missing closing brace
        result = analyze_js_source(src.encode(), src, None)
        # Best-effort: still reports the function, with some end position,
        # rather than raising or looping forever.
        self.assertEqual(result["entity_count"], 1)

    def test_unterminated_string_does_not_crash_or_hang(self) -> None:
        src = "const s = \"never closed\nfunction f() {}\n"
        result = analyze_js_source(src.encode(), src, None)
        # Whatever this parses to, it must complete, not raise or hang.
        self.assertIsInstance(result["entity_count"], int)

    def test_unicode_source_byte_offsets(self) -> None:
        src = "function café() {\n  return '\u00e9';\n}\n"
        result = analyze_js_source(src.encode("utf-8"), src, None)
        entity = result["entities"][0]
        span = result["source_map"]["spans"][0]
        self.assertEqual(span["start_offset"], entity["col"])
        # "café" has one 2-byte UTF-8 character, so the byte length exceeds
        # the character length - a real check that offsets are byte-based.
        self.assertGreater(result["source_map"]["byte_length"], len(src))

    def test_source_hash_matches_python_path_convention(self) -> None:
        import hashlib

        src = "function f() {}\n"
        result = analyze_js_source(src.encode(), src, None)
        expected = "sha256:" + hashlib.sha256(src.encode()).hexdigest()
        self.assertEqual(result["source_hash"], expected)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
