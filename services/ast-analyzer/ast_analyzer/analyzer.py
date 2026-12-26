"""Python and JavaScript AST entity extraction and SourceMap generation.

Contract (version 1):

* ``entities`` contains deterministic ``class``, ``function``, ``method`` and
  ``import`` records. Spans use 1-based lines and 0-based UTF-8 byte columns.
  For Python sources these match Python's ``ast`` module directly; for
  JavaScript sources (see ``js_analyzer.py``) they are produced by a
  dedicated lightweight lexer, since Python's own ``ast`` module cannot
  parse JS. ``end_line``/``end_col`` are exclusive at the end column.
* ``source_map`` maps every entity to byte offsets in the UTF-8 source:
  ``line_starts`` is indexed by (line - 1), and each span carries
  ``start_offset`` / ``end_offset``.
* ``source_hash`` is ``"sha256:" + sha256(source.encode("utf-8"))``.
* Sources larger than ``MAX_SOURCE_BYTES`` (1 MiB) are rejected.
* ``language`` selects which analyzer runs: ``"python"`` (default) or
  ``"javascript"`` (aliases: ``"js"``, ``"jsx"``). When omitted, the
  language is inferred from ``filename``'s extension when possible
  (``.js``/``.jsx``/``.mjs``/``.cjs`` -> javascript, anything else,
  including no filename at all -> python, preserving every existing
  caller's behavior unchanged).
"""
from __future__ import annotations

import ast
import hashlib
from typing import Any

from .js_analyzer import analyze_js_source

SERVICE_NAME = "ast-analyzer"
ANALYSIS_VERSION = 1
MAX_SOURCE_BYTES = 1024 * 1024
MAX_FILENAME_CHARS = 512

_JS_ALIASES = {"javascript", "js", "jsx"}
_PY_ALIASES = {"python", "py"}
_JS_EXTENSIONS = (".js", ".jsx", ".mjs", ".cjs")


def _resolve_language(language: Any, filename: str | None) -> str:
    """Returns "python" or "javascript", raising AnalysisError for any
    other explicitly requested language. An unset/falsy language infers
    from the filename extension, defaulting to "python" when that doesn't
    resolve either - the behavior every existing caller already depends on."""
    if language is not None:
        if not isinstance(language, str):
            raise AnalysisError("invalid_request", "params.language must be a string or null")
        normalized = language.strip().lower()
        if normalized in _JS_ALIASES:
            return "javascript"
        if normalized in _PY_ALIASES:
            return "python"
        raise AnalysisError(
            "invalid_request",
            f"params.language must be one of python/javascript, got {language!r}",
        )
    if filename and filename.lower().endswith(_JS_EXTENSIONS):
        return "javascript"
    return "python"


class AnalysisError(Exception):
    """A structured, client-safe analysis failure."""

    def __init__(self, code: str, message: str, **details: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details

    def to_error(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        payload.update(self.details)
        return payload


class _EntityCollector(ast.NodeVisitor):
    """Collects definitions and imports with qualified names and spans."""

    def __init__(self) -> None:
        self.entities: list[dict[str, Any]] = []
        self._scopes: list[tuple[str, str]] = []

    @property
    def _parent(self) -> str | None:
        return self._scopes[-1][0] if self._scopes else None

    @property
    def _parent_kind(self) -> str | None:
        return self._scopes[-1][1] if self._scopes else None

    def _qualname(self, name: str) -> str:
        parent = self._parent
        return f"{parent}.{name}" if parent else name

    @staticmethod
    def _span(node: ast.AST) -> tuple[int, int, int, int]:
        line = int(getattr(node, "lineno", 1) or 1)
        col = int(getattr(node, "col_offset", 0) or 0)
        end_line_raw = getattr(node, "end_lineno", None)
        end_line = int(end_line_raw) if end_line_raw is not None else line
        end_col_raw = getattr(node, "end_col_offset", None)
        end_col = int(end_col_raw) if end_col_raw is not None else col
        return line, col, end_line, end_col

    def _base_entity(self, kind: str, name: str, qualname: str, node: ast.AST) -> dict[str, Any]:
        line, col, end_line, end_col = self._span(node)
        return {
            "kind": kind,
            "name": name,
            "qualname": qualname,
            "parent": self._parent,
            "line": line,
            "col": col,
            "end_line": end_line,
            "end_col": end_col,
        }

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802 (ast API)
        qualname = self._qualname(node.name)
        self.entities.append(self._base_entity("class", node.name, qualname, node))
        self._scopes.append((qualname, "class"))
        self.generic_visit(node)
        self._scopes.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef, is_async: bool) -> None:
        qualname = self._qualname(node.name)
        kind = "method" if self._parent_kind == "class" else "function"
        entity = self._base_entity(kind, node.name, qualname, node)
        entity["is_async"] = is_async
        self.entities.append(entity)
        self._scopes.append((qualname, kind))
        self.generic_visit(node)
        self._scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._visit_function(node, False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._visit_function(node, True)

    def visit_Import(self, node: ast.Import) -> None:  # noqa: N802
        line, col, end_line, end_col = self._span(node)
        parent = self._parent
        for alias in node.names:
            self.entities.append(
                {
                    "kind": "import",
                    "name": alias.name,
                    "qualname": alias.name,
                    "parent": parent,
                    "line": line,
                    "col": col,
                    "end_line": end_line,
                    "end_col": end_col,
                    "import_type": "import",
                    "module": alias.name,
                    "alias": alias.asname,
                    "level": 0,
                }
            )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:  # noqa: N802
        line, col, end_line, end_col = self._span(node)
        parent = self._parent
        level = int(node.level or 0)
        module = "." * level + (node.module or "")
        for alias in node.names:
            name = alias.name
            if module.endswith("."):
                qualname = f"{module}{name}"
            elif module:
                qualname = f"{module}.{name}"
            else:
                qualname = name
            self.entities.append(
                {
                    "kind": "import",
                    "name": name,
                    "qualname": qualname,
                    "parent": parent,
                    "line": line,
                    "col": col,
                    "end_line": end_line,
                    "end_col": end_col,
                    "import_type": "from",
                    "module": module,
                    "alias": alias.asname,
                    "level": level,
                }
            )


def _line_layout(encoded: bytes) -> tuple[list[int], int]:
    raw_lines = encoded.splitlines(keepends=True)
    line_starts: list[int] = []
    offset = 0
    for raw in raw_lines:
        line_starts.append(offset)
        offset += len(raw)
    return line_starts, len(encoded)


def _offset_for(line_starts: list[int], total_bytes: int, line: int, col: int) -> int:
    if total_bytes <= 0:
        return 0
    if line <= 0:
        return 0
    if line > len(line_starts):
        return total_bytes
    offset = line_starts[line - 1] + max(col, 0)
    if offset < 0:
        return 0
    if offset > total_bytes:
        return total_bytes
    return offset


def _build_source_map(
    encoded: bytes, filename: str | None, entities: list[dict[str, Any]]
) -> dict[str, Any]:
    line_starts, total_bytes = _line_layout(encoded)
    spans: list[dict[str, Any]] = []
    for entity in entities:
        start = _offset_for(line_starts, total_bytes, entity["line"], entity["col"])
        end = _offset_for(line_starts, total_bytes, entity["end_line"], entity["end_col"])
        if end < start:
            end = start
        spans.append(
            {
                "kind": entity["kind"],
                "qualname": entity["qualname"],
                "line": entity["line"],
                "col": entity["col"],
                "end_line": entity["end_line"],
                "end_col": entity["end_col"],
                "start_offset": start,
                "end_offset": end,
            }
        )
    return {
        "version": ANALYSIS_VERSION,
        "filename": filename,
        "line_count": len(line_starts),
        "byte_length": total_bytes,
        "line_starts": line_starts,
        "spans": spans,
    }


def analyze_source(source: Any, filename: Any = None, language: Any = None) -> dict[str, Any]:
    """Parse one source string (Python or JavaScript) and return entities
    plus SourceMap. See the module docstring for the language/filename
    resolution rule and the shared result contract."""
    if not isinstance(source, str):
        raise AnalysisError("invalid_request", "params.source must be a string")
    if filename is not None:
        if not isinstance(filename, str):
            raise AnalysisError("invalid_request", "params.filename must be a string or null")
        if len(filename) > MAX_FILENAME_CHARS:
            raise AnalysisError(
                "invalid_request",
                f"params.filename must be at most {MAX_FILENAME_CHARS} characters",
            )
    encoded = source.encode("utf-8")
    if len(encoded) > MAX_SOURCE_BYTES:
        raise AnalysisError(
            "source_too_large",
            f"source is {len(encoded)} bytes; limit is {MAX_SOURCE_BYTES} bytes",
            max_bytes=MAX_SOURCE_BYTES,
        )

    resolved_language = _resolve_language(language, filename)
    if resolved_language == "javascript":
        return analyze_js_source(encoded, source, filename)

    try:
        tree = ast.parse(source, filename=filename or "<memory>", mode="exec")
    except SyntaxError as exc:
        details: dict[str, Any] = {}
        if exc.lineno is not None:
            details["line"] = int(exc.lineno)
            offset = exc.offset if exc.offset is not None else 1
            details["col"] = max(int(offset) - 1, 0)
        raise AnalysisError("syntax_error", exc.msg or "invalid syntax", **details) from None
    except ValueError as exc:
        raise AnalysisError("syntax_error", str(exc)) from None
    except RecursionError:
        raise AnalysisError("analysis_failed", "source nesting is too deep") from None

    collector = _EntityCollector()
    try:
        collector.visit(tree)
    except RecursionError:
        raise AnalysisError("analysis_failed", "source nesting is too deep") from None

    entities = collector.entities
    entities.sort(
        key=lambda e: (
            e["line"],
            e["col"],
            e["end_line"],
            e["end_col"],
            e["kind"],
            e["qualname"],
            e.get("alias") or "",
        )
    )
    source_hash = "sha256:" + hashlib.sha256(encoded).hexdigest()
    return {
        "language": "python",
        "analysis_version": ANALYSIS_VERSION,
        "filename": filename,
        "source_hash": source_hash,
        "entity_count": len(entities),
        "entities": entities,
        "imports": [e for e in entities if e["kind"] == "import"],
        "source_map": _build_source_map(encoded, filename, entities),
    }
