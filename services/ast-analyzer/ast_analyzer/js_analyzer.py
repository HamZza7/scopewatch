"""JavaScript/JSX entity extraction via a lightweight, hand-rolled lexer.

This is deliberately NOT a full ECMAScript parser. The AST analyzer is a
static, sandboxed utility for understanding what a target serves - not a JS
engine, and pulling in a third-party JS parser would add a dependency (and
its own parsing bugs/CVEs) to a service whose whole design point is a
minimal, network-free, auditable surface (see server.py's module docstring).

Instead this module tokenizes just enough to skip past strings, comments,
template literals and regex literals reliably - the classic hard part of
"parsing" JS with regexes - and then recognizes a deliberately limited set
of high-signal, unambiguous surface patterns:

* function declarations, including ``async``/generator (``function*``)
* class declarations, and the methods/accessors inside their body
* a variable assigned a function or arrow expression
  (``const f = () => {}``, ``exports.f = function () {}``)
* ES module imports (static, bare, dynamic ``import(...)``) and
  ``export ... from '...'`` re-exports
* CommonJS ``require('...')`` calls

Anything outside that set (destructuring-heavy declarations, decorators,
TypeScript generics, etc.) is simply not reported as an entity. The design
goal is zero false positives in exchange for high-but-incomplete recall,
mirroring the Python analyzer's own "deterministic, never guesses" contract.
"""
from __future__ import annotations

from typing import Any

ANALYSIS_VERSION = 1

# A conservative subset of reserved words. Used only to decide "is this
# token a keyword for the regex-vs-division heuristic", never to validate
# syntax, so an incomplete list only ever costs a missed entity - it can
# never corrupt one.
_JS_KEYWORDS = frozenset(
    {
        "async", "await", "break", "case", "catch", "class", "const",
        "continue", "debugger", "default", "delete", "do", "else", "export",
        "extends", "finally", "for", "function", "get", "if", "import", "in",
        "instanceof", "let", "new", "of", "return", "set", "static", "super",
        "switch", "this", "throw", "try", "typeof", "var", "void", "while",
        "with", "yield", "null", "true", "false",
        # Contextual keywords: not reserved in the ECMAScript grammar (so a
        # variable may legally be named "from" or "as"), but always
        # recognized as such by this lexer's own fixed import/export
        # patterns - the only place that checks for them.
        "from", "as",
    }
)

# Keywords after which a following "/" cannot be a division operator (an
# operand hasn't been produced yet), so it must start a regex literal.
_KEYWORDS_BEFORE_REGEX = frozenset(
    {
        "return", "typeof", "instanceof", "in", "of", "new", "delete", "void",
        "throw", "else", "do", "yield", "case", "await", "default",
    }
)

# Punctuation after which a following "/" cannot be division either.
_PUNCT_BEFORE_REGEX = frozenset(
    {
        "(", "{", "[", ",", ";", ":", "=", "=>", "+", "-", "*", "%", "&", "|",
        "^", "!", "~", "<", ">", "<=", ">=", "==", "===", "!=", "!==", "&&",
        "||", "??", "?", "?.", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
        "<<", ">>", ">>>", "...", "**",
    }
)

# Longest-match-first punctuation table.
_PUNCTS = sorted(
    [
        "...", "=>", "===", "!==", "**=", "<<=", ">>=", ">>>=", "&&=", "||=",
        "??=", ">>>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++",
        "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
        "**", "{", "}", "(", ")", "[", "]", ";", ",", "<", ">", "+", "-",
        "*", "/", "%", "&", "|", "^", "!", "~", "?", ":", "=", ".",
    ],
    key=len,
    reverse=True,
)

_IDENT_START = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$"
)
_IDENT_CONT = _IDENT_START | frozenset("0123456789")
_DIGITS = frozenset("0123456789")


class JSSyntaxError(Exception):
    """Raised for input the lexer cannot tokenize at all (never for merely
    unrecognized higher-level constructs - those are just not reported)."""


class _Tok:
    __slots__ = ("kind", "value", "line", "col", "end_line", "end_col")

    def __init__(self, kind: str, value: str, line: int, col: int, end_line: int, end_col: int) -> None:
        self.kind = kind
        self.value = value
        self.line = line
        self.col = col
        self.end_line = end_line
        self.end_col = end_col

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"_Tok({self.kind!r}, {self.value!r}, {self.line}:{self.col})"


def _tokenize(source: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    i = 0
    n = len(source)
    line = 1
    col = 0

    def pos_after(start_i: int, end_i: int) -> tuple[int, int]:
        """Returns (line, col) at end_i, given the current (line, col) is
        valid at start_i. Walks the consumed slice once."""
        nonlocal line, col
        for k in range(start_i, end_i):
            if source[k] == "\n":
                line += 1
                col = 0
            else:
                col += 1
        return line, col

    # (kind, value) of the last token that can conclude an expression, used
    # only for the regex-vs-division heuristic below.
    prev: tuple[str, str] | None = None

    while i < n:
        ch = source[i]
        start_line, start_col = line, col

        if ch in " \t\r\f\v\n":
            pos_after(i, i + 1)
            i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            j = n if j == -1 else j
            pos_after(i, j)
            i = j
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            j = source.find("*/", i + 2)
            end = n if j == -1 else j + 2
            pos_after(i, end)
            i = end
            continue

        if ch in "'\"":
            j = i + 1
            while j < n and source[j] != ch:
                if source[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if source[j] == "\n":
                    break
                j += 1
            end = min(j + 1, n)
            # The token's value is the literal's *content*, unquoted: every
            # caller that reads a string token (import/require module
            # paths) wants the module path itself, not the surrounding
            # quote characters.
            inner_end = end - 1 if end > i + 1 and source[end - 1] == ch else end
            value = source[i + 1 : inner_end]
            pos_after(i, end)
            tokens.append(_Tok("string", value, start_line, start_col, line, col))
            i = end
            prev = ("string", "")
            continue

        if ch == "`":
            j = i + 1
            depth = 0
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if depth == 0 and source[j] == "`":
                    j += 1
                    break
                if source[j] == "$" and j + 1 < n and source[j + 1] == "{":
                    depth += 1
                    j += 2
                    continue
                if source[j] == "}" and depth > 0:
                    depth -= 1
                    j += 1
                    continue
                j += 1
            end = min(j, n)
            pos_after(i, end)
            tokens.append(_Tok("template", source[i:end], start_line, start_col, line, col))
            i = end
            prev = ("template", "")
            continue

        if ch == "/":
            allow_regex = prev is None or (
                prev[0] == "punct" and prev[1] in _PUNCT_BEFORE_REGEX
            ) or (
                prev[0] == "keyword" and prev[1] in _KEYWORDS_BEFORE_REGEX
            )
            if allow_regex:
                j = i + 1
                in_class = False
                closed = False
                while j < n:
                    c2 = source[j]
                    if c2 == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if c2 == "\n":
                        break
                    if c2 == "[":
                        in_class = True
                    elif c2 == "]":
                        in_class = False
                    elif c2 == "/" and not in_class:
                        j += 1
                        closed = True
                        break
                    j += 1
                if closed:
                    while j < n and source[j].isalpha():
                        j += 1
                    end = j
                    pos_after(i, end)
                    tokens.append(_Tok("regex", source[i:end], start_line, start_col, line, col))
                    i = end
                    prev = ("regex", "")
                    continue
            # Falls through to the punctuation table as division.

        if ch in _IDENT_START:
            j = i + 1
            while j < n and source[j] in _IDENT_CONT:
                j += 1
            word = source[i:j]
            pos_after(i, j)
            i = j
            kind = "keyword" if word in _JS_KEYWORDS else "ident"
            tokens.append(_Tok(kind, word, start_line, start_col, line, col))
            prev = (kind, word)
            continue

        if ch in _DIGITS or (ch == "." and i + 1 < n and source[i + 1] in _DIGITS):
            j = i
            if source[j] == "0" and j + 1 < n and source[j + 1] in "xXoObB":
                j += 2
                while j < n and (source[j].isalnum()):
                    j += 1
            else:
                while j < n and source[j] in _DIGITS:
                    j += 1
                if j < n and source[j] == ".":
                    j += 1
                    while j < n and source[j] in _DIGITS:
                        j += 1
                if j < n and source[j] in "eE":
                    j += 1
                    if j < n and source[j] in "+-":
                        j += 1
                    while j < n and source[j] in _DIGITS:
                        j += 1
            if j < n and source[j] == "n":
                j += 1
            pos_after(i, j)
            i = j
            prev = ("number", "")
            continue

        matched_punct = None
        for p in _PUNCTS:
            if source.startswith(p, i):
                matched_punct = p
                break
        if matched_punct is None:
            # An unrecognized single character (stray unicode, etc.): skip
            # it as an opaque one-character token rather than aborting the
            # whole analysis over one odd byte.
            matched_punct = ch
        end_i = i + len(matched_punct)
        pos_after(i, end_i)
        i = end_i
        tokens.append(_Tok("punct", matched_punct, start_line, start_col, line, col))
        prev = ("punct", matched_punct)

    return tokens


class _Cursor:
    """A simple, bounds-checked index into a token list."""

    def __init__(self, tokens: list[_Tok]) -> None:
        self.tokens = tokens
        self.i = 0

    def peek(self, offset: int = 0) -> _Tok | None:
        j = self.i + offset
        if 0 <= j < len(self.tokens):
            return self.tokens[j]
        return None

    def at_end(self) -> bool:
        return self.i >= len(self.tokens)

    def advance(self) -> _Tok | None:
        tok = self.peek()
        if tok is not None:
            self.i += 1
        return tok

    def is_punct(self, value: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok is not None and tok.kind == "punct" and tok.value == value

    def is_keyword(self, value: str, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok is not None and tok.kind == "keyword" and tok.value == value

    def is_ident(self, offset: int = 0) -> bool:
        tok = self.peek(offset)
        return tok is not None and tok.kind == "ident"


def _skip_balanced(cur: _Cursor, open_p: str, close_p: str) -> None:
    """Consumes tokens from an opening punctuation (already positioned on
    it) through its matching close, tracking nesting depth. If the input
    never closes it, consumes to end of input rather than looping forever
    or raising - a truncated/malformed snippet still yields whatever
    entities were found before it."""
    if not cur.is_punct(open_p):
        return
    depth = 0
    while not cur.at_end():
        tok = cur.advance()
        if tok.kind == "punct" and tok.value == open_p:
            depth += 1
        elif tok.kind == "punct" and tok.value == close_p:
            depth -= 1
            if depth == 0:
                return


def _skip_parens(cur: _Cursor) -> None:
    _skip_balanced(cur, "(", ")")


def _skip_braces(cur: _Cursor) -> _Tok | None:
    """Like _skip_balanced for '{'/'}' but returns the closing '}' token
    (or the last token consumed, if the input never closes), so callers can
    read its end position for a span."""
    if not cur.is_punct("{"):
        return None
    depth = 0
    last = None
    while not cur.at_end():
        tok = cur.advance()
        last = tok
        if tok.kind == "punct" and tok.value == "{":
            depth += 1
        elif tok.kind == "punct" and tok.value == "}":
            depth -= 1
            if depth == 0:
                return tok
    return last


def _string_literal_value(tok: _Tok) -> str | None:
    if tok.kind != "string":
        return None
    return tok.value


class _EntityCollector:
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

    def _emit(
        self,
        kind: str,
        name: str,
        start: _Tok,
        end: _Tok,
        *,
        exported: bool = False,
        **extra: Any,
    ) -> dict[str, Any]:
        entity: dict[str, Any] = {
            "kind": kind,
            "name": name,
            "qualname": self._qualname(name),
            "parent": self._parent,
            "line": start.line,
            "col": start.col,
            "end_line": end.end_line,
            "end_col": end.end_col,
        }
        if exported:
            entity["exported"] = True
        entity.update(extra)
        self.entities.append(entity)
        return entity

    def _emit_import(
        self,
        *,
        module: str,
        start: _Tok,
        end: _Tok,
        import_type: str,
        name: str | None = None,
        alias: str | None = None,
    ) -> None:
        qualname = name or module
        self.entities.append(
            {
                "kind": "import",
                "name": name or module,
                "qualname": self._qualname(qualname) if name else qualname,
                "parent": self._parent,
                "line": start.line,
                "col": start.col,
                "end_line": end.end_line,
                "end_col": end.end_col,
                "import_type": import_type,
                "module": module,
                "alias": alias,
            }
        )


def _collect(cur: _Cursor, collector: _EntityCollector, *, in_class_body: bool) -> None:
    """Walks tokens from the cursor's current position until a matching
    top-level '}' (or end of input) is reached, recognizing declarations at
    this nesting level and recursing into nested blocks it understands
    (function/class bodies) so qualnames nest correctly."""
    pending_export = False
    while not cur.at_end():
        tok = cur.peek()
        if tok.kind == "punct" and tok.value == "}":
            return  # caller consumes the closing brace itself
        if tok.kind == "punct" and tok.value == "{":
            # An opaque nested block (if/for/try/object literal/...): walk
            # into it at the same collection logic so a function or class
            # declared inside still gets reported, then continue after it.
            cur.advance()
            _collect(cur, collector, in_class_body=False)
            if cur.is_punct("}"):
                cur.advance()
            pending_export = False
            continue

        if tok.kind == "keyword" and tok.value == "export":
            nxt = cur.peek(1)
            if nxt is not None and nxt.kind == "keyword" and nxt.value == "default":
                cur.advance()  # export
                cur.advance()  # default
            else:
                cur.advance()  # export
            pending_export = True
            # export { a, b } [from '...'];  /  export * from '...';
            if cur.is_punct("{") or cur.is_punct("*"):
                start_tok = tok
                if cur.is_punct("{"):
                    _skip_balanced(cur, "{", "}")
                    end_tok = cur.tokens[cur.i - 1] if cur.i > 0 else tok
                else:
                    cur.advance()  # '*'
                    if cur.is_keyword("as"):
                        cur.advance()
                        if cur.is_ident():
                            cur.advance()
                    end_tok = cur.tokens[cur.i - 1] if cur.i > 0 else tok
                if cur.is_keyword("from") and cur.peek(1) is not None and cur.peek(1).kind == "string":
                    cur.advance()
                    mod_tok = cur.advance()
                    collector._emit_import(
                        module=_string_literal_value(mod_tok) or "",
                        start=start_tok,
                        end=mod_tok,
                        import_type="re_export",
                    )
                pending_export = False
                continue
            continue

        if tok.kind == "keyword" and tok.value == "import":
            start_tok = tok
            nxt = cur.peek(1)
            if nxt is not None and nxt.kind == "punct" and nxt.value == "(":
                _try_dynamic_import_call(cur, collector)
                pending_export = False
                continue
            cur.advance()  # import
            if cur.peek() is not None and cur.peek().kind == "string":
                mod_tok = cur.advance()
                collector._emit_import(
                    module=_string_literal_value(mod_tok) or "",
                    start=start_tok,
                    end=mod_tok,
                    import_type="side_effect",
                )
                pending_export = False
                continue
            default_name = None
            if cur.is_ident():
                default_name = cur.advance().value
                if cur.is_punct(","):
                    cur.advance()
            if cur.is_punct("*"):
                cur.advance()
                if cur.is_keyword("as") and cur.is_ident(1):
                    cur.advance()
                    default_name = default_name or cur.advance().value
            elif cur.is_punct("{"):
                _skip_balanced(cur, "{", "}")
            if cur.is_keyword("from") and cur.peek(1) is not None and cur.peek(1).kind == "string":
                cur.advance()
                mod_tok = cur.advance()
                collector._emit_import(
                    module=_string_literal_value(mod_tok) or "",
                    start=start_tok,
                    end=mod_tok,
                    import_type="static",
                    name=default_name,
                )
            pending_export = False
            continue

        if tok.kind == "ident" and tok.value == "require":
            nxt = cur.peek(1)
            if nxt is not None and nxt.kind == "punct" and nxt.value == "(":
                _try_require_call(cur, collector)
                continue
            cur.advance()
            pending_export = False
            continue

        if tok.kind == "keyword" and tok.value == "class":
            start_tok = tok
            cur.advance()
            name_tok = cur.peek()
            name = name_tok.value if name_tok is not None and name_tok.kind == "ident" else None
            if name is not None:
                cur.advance()
            # Skip "extends Base" (and any trailing expression before '{').
            while not cur.at_end() and not cur.is_punct("{"):
                cur.advance()
            exported = pending_export
            pending_export = False
            if name is None:
                # Anonymous class expression: nothing to name it by; still
                # walk its body for nested entities but emit no entity of
                # our own for it.
                if cur.is_punct("{"):
                    cur.advance()
                    collector._scopes.append((collector._parent or "<anonymous class>", "class"))
                    _collect(cur, collector, in_class_body=True)
                    if cur.is_punct("}"):
                        cur.advance()
                    collector._scopes.pop()
                continue
            qualname = collector._qualname(name)
            if cur.is_punct("{"):
                open_tok = cur.peek()
                cur.advance()
                collector._scopes.append((qualname, "class"))
                _collect(cur, collector, in_class_body=True)
                close_tok = cur.peek() if cur.is_punct("}") else open_tok
                if cur.is_punct("}"):
                    cur.advance()
                collector._scopes.pop()
                collector._emit("class", name, start_tok, close_tok, exported=exported)
            else:
                collector._emit("class", name, start_tok, start_tok, exported=exported)
            continue

        if tok.kind == "keyword" and tok.value in ("function",) or (
            tok.kind == "keyword" and tok.value == "async" and cur.is_keyword("function", 1)
        ):
            start_tok = tok
            is_async = tok.value == "async"
            if is_async:
                cur.advance()  # async
            cur.advance()  # function
            if cur.is_punct("*"):
                cur.advance()
            name_tok = cur.peek()
            name = name_tok.value if name_tok is not None and name_tok.kind == "ident" else None
            if name is not None:
                cur.advance()
            if cur.is_punct("("):
                _skip_parens(cur)
            exported = pending_export
            pending_export = False
            if cur.is_punct("{"):
                cur.advance()
                if name is not None:
                    collector._scopes.append((collector._qualname(name), "function"))
                close_tok = _consume_body_recursively(cur, collector)
                if name is not None:
                    collector._scopes.pop()
            else:
                close_tok = start_tok
            if name is not None:
                collector._emit("function", name, start_tok, close_tok, exported=exported, is_async=is_async)
            continue

        if in_class_body and tok.kind in ("ident", "keyword"):
            method = _try_class_method(cur, collector)
            if method is not None:
                continue

        if tok.kind == "keyword" and tok.value in ("const", "let", "var"):
            start_tok = tok
            cur.advance()
            exported = pending_export
            pending_export = False
            if cur.is_ident():
                name_tok = cur.advance()
                name = name_tok.value
                if cur.is_punct("="):
                    cur.advance()
                    entity_end = _try_function_or_arrow_value(cur, collector, name, start_tok, exported)
                    if entity_end is None:
                        # Not a function/arrow value: skip to the statement
                        # end so we don't misinterpret its tokens.
                        _skip_to_statement_end(cur, collector)
                else:
                    _skip_to_statement_end(cur, collector)
            else:
                _skip_to_statement_end(cur, collector)
            continue

        if tok.kind == "ident" and cur.is_punct(".", 1):
            # module.exports.foo = function(...) {} / exports.foo = (...) => {}
            handled = _try_member_assignment(cur, collector)
            if handled:
                continue

        cur.advance()
        pending_export = False


def _try_class_method(cur: _Cursor, collector: _EntityCollector) -> dict[str, Any] | None:
    """Attempts to parse a class-body member starting at the cursor:
    ``[static] [async] [get|set] [*] name ( ... ) { ... }`` or the same
    shape ending in ``;`` (a field, not a method - returns handled=True but
    emits nothing.) Returns None (parsing nothing, cursor untouched) if the
    shape doesn't match, so the caller falls through to generic handling."""
    save = cur.i
    start_tok = cur.peek()
    is_static = False
    is_async = False
    accessor = None  # "get" / "set"
    is_generator = False

    if cur.is_keyword("static"):
        is_static = True
        cur.advance()
    if cur.is_keyword("async"):
        is_async = True
        cur.advance()
    if cur.is_punct("*"):
        is_generator = True
        cur.advance()
    if (cur.is_keyword("get") or cur.is_keyword("set")) and (
        cur.peek(1) is not None and (cur.peek(1).kind in ("ident", "keyword")) and not cur.is_punct("(", 1)
    ):
        accessor = cur.advance().value
    if cur.is_punct("*"):
        is_generator = True
        cur.advance()

    name_tok = cur.peek()
    if name_tok is None or name_tok.kind not in ("ident", "keyword"):
        cur.i = save
        return None
    # A bare identifier followed by '=' or ';' or ':' is a field, not a
    # method; only "(" after the name makes this a method we understand.
    if not cur.is_punct("(", 1):
        cur.i = save
        return None

    name = name_tok.value
    cur.advance()  # name
    _skip_parens(cur)
    if not cur.is_punct("{"):
        # A method signature with no body (ambient/declare-only, or this
        # wasn't really a method) - nothing reliable to report.
        cur.i = save
        return None
    cur.advance()  # '{'
    collector._scopes.append((collector._qualname(name), "method"))
    close_tok = _consume_body_recursively(cur, collector)
    collector._scopes.pop()
    collector._emit(
        "method",
        name,
        start_tok,
        close_tok,
        is_async=is_async,
        is_static=is_static,
        is_generator=is_generator,
        **({"accessor": accessor} if accessor else {}),
    )
    return {"name": name}


def _consume_body_recursively(cur: _Cursor, collector: _EntityCollector) -> _Tok:
    """cur.i is positioned just past an opening '{'. Recurses with the real
    collector so nested entities are reported, then returns the closing
    '}' (or the last token, if the input never closes)."""
    _collect(cur, collector, in_class_body=False)
    if cur.is_punct("}"):
        return cur.advance()
    return cur.tokens[cur.i - 1] if cur.i > 0 else cur.peek()


def _try_function_or_arrow_value(
    cur: _Cursor, collector: _EntityCollector, name: str, start_tok: _Tok, exported: bool
) -> _Tok | None:
    """cur is positioned right after a '=' that followed `const/let/var
    NAME`. If the right-hand side is a function expression or arrow
    function, consumes it, emits a "function" entity for NAME, and returns
    the closing token. Otherwise returns None without consuming anything
    further (the caller skips the statement generically)."""
    is_async = False
    if cur.is_keyword("async") and (cur.is_keyword("function", 1) or cur.is_punct("(", 1) or cur.is_ident(1)):
        is_async = True
        cur.advance()

    if cur.is_keyword("function"):
        cur.advance()
        if cur.is_punct("*"):
            cur.advance()
        if cur.is_ident():
            cur.advance()  # ignore any inner name; NAME from the binding wins
        if cur.is_punct("("):
            _skip_parens(cur)
        if cur.is_punct("{"):
            cur.advance()
            collector._scopes.append((collector._qualname(name), "function"))
            close_tok = _consume_body_recursively(cur, collector)
            collector._scopes.pop()
            collector._emit("function", name, start_tok, close_tok, exported=exported, is_async=is_async)
            return close_tok
        return start_tok

    if cur.is_punct("("):
        paren_start = cur.i
        _skip_parens(cur)
        if cur.is_punct("=>"):
            cur.advance()
            if cur.is_punct("{"):
                cur.advance()
                collector._scopes.append((collector._qualname(name), "function"))
                close_tok = _consume_body_recursively(cur, collector)
                collector._scopes.pop()
            else:
                # Concise arrow body (an expression, not a block): its end
                # is wherever the statement ends: best-effort stop at the
                # next top-level ';' or ',' or closing bracket.
                close_tok = _skip_to_statement_end(cur, collector)
            collector._emit("function", name, start_tok, close_tok, exported=exported, is_async=is_async, is_arrow=True)
            return close_tok
        cur.i = paren_start
        return None

    if cur.is_ident() and cur.is_punct("=>", 1):
        cur.advance()  # single bare-identifier arrow param
        cur.advance()  # '=>'
        if cur.is_punct("{"):
            cur.advance()
            collector._scopes.append((collector._qualname(name), "function"))
            close_tok = _consume_body_recursively(cur, collector)
            collector._scopes.pop()
        else:
            close_tok = _skip_to_statement_end(cur, collector)
        collector._emit("function", name, start_tok, close_tok, exported=exported, is_async=is_async, is_arrow=True)
        return close_tok

    return None


def _try_member_assignment(cur: _Cursor, collector: _EntityCollector) -> bool:
    """Recognizes ``a.b[.c...] = function (...) {}`` / ``= (...) => {}``,
    the common CommonJS ``module.exports.foo = ...`` / ``exports.foo = ...``
    pattern, and reports it as a function entity named by the dotted
    chain. Returns False (consuming nothing) if the shape doesn't match."""
    save = cur.i
    start_tok = cur.peek()
    parts = [cur.advance().value]
    while cur.is_punct(".") and cur.peek(1) is not None and cur.peek(1).kind in ("ident", "keyword"):
        cur.advance()
        parts.append(cur.advance().value)
    if not cur.is_punct("=") or cur.is_punct("==") or cur.is_punct("=>"):
        cur.i = save
        return False
    # Only treat this as an export-style assignment when it starts with a
    # recognizable CommonJS export root, to avoid misreporting an ordinary
    # property assignment (`state.value = () => {}`) as a named export.
    if parts[0] not in ("exports", "module") or len(parts) < 2:
        cur.i = save
        return False
    cur.advance()  # '='
    name = ".".join(parts)
    entity_end = _try_function_or_arrow_value(cur, collector, name, start_tok, False)
    if entity_end is None:
        cur.i = save
        return False
    return True


def _try_dynamic_import_call(cur: _Cursor, collector: _EntityCollector) -> bool:
    """cur is positioned on an 'import' keyword immediately followed by
    '('. Consumes the whole call and, when its sole argument is a plain
    string literal, emits a "dynamic_import" entity. Always consumes the
    call (even when the argument isn't a bare string literal), so callers
    never need to fall back to a generic skip afterward."""
    start_tok = cur.peek()
    cur.advance()  # 'import'
    paren_start = cur.i
    _skip_parens(cur)
    inner = cur.tokens[paren_start + 1 : cur.i - 1]
    if len(inner) == 1 and inner[0].kind == "string":
        end_tok = cur.tokens[cur.i - 1]
        collector._emit_import(
            module=_string_literal_value(inner[0]) or "",
            start=start_tok,
            end=end_tok,
            import_type="dynamic_import",
        )
    return True


def _try_require_call(cur: _Cursor, collector: _EntityCollector) -> bool:
    """Same shape as _try_dynamic_import_call for a CommonJS ``require(...)``
    call; cur is positioned on the 'require' identifier."""
    start_tok = cur.peek()
    cur.advance()  # 'require'
    paren_start = cur.i
    _skip_parens(cur)
    inner = cur.tokens[paren_start + 1 : cur.i - 1]
    if len(inner) == 1 and inner[0].kind == "string":
        end_tok = cur.tokens[cur.i - 1]
        collector._emit_import(
            module=_string_literal_value(inner[0]) or "",
            start=start_tok,
            end=end_tok,
            import_type="require",
        )
    return True


def _skip_to_statement_end(cur: _Cursor, collector: _EntityCollector | None = None) -> _Tok:
    """Advances past tokens up to (and including) the next top-level ';',
    or until a top-level ',' / closing bracket / end of input, tracking
    nested (), [], {} so a function/object literal inside the expression
    doesn't prematurely end the skip. Returns the last token consumed.

    When collector is given, a dynamic ``import(...)`` or ``require(...)``
    call encountered anywhere in the skipped expression (``const mod =
    await import("...")``, a ``.then(() => import("..."))`` callback, and
    so on) is still recognized and reported - the whole point of being a
    full expression parser's low-cost stand-in here is to not lose exactly
    this common pattern just because it wasn't the toplevel form."""
    depth = 0
    last = cur.peek()
    while not cur.at_end():
        tok = cur.peek()
        if depth == 0 and tok.kind == "punct" and tok.value in (";", ",", "}"):
            if tok.value == ";":
                cur.advance()
                return tok
            return last
        if collector is not None and tok.kind == "keyword" and tok.value == "import":
            nxt = cur.peek(1)
            if nxt is not None and nxt.kind == "punct" and nxt.value == "(":
                _try_dynamic_import_call(cur, collector)
                last = cur.tokens[cur.i - 1] if cur.i > 0 else last
                continue
        if collector is not None and tok.kind == "ident" and tok.value == "require":
            nxt = cur.peek(1)
            if nxt is not None and nxt.kind == "punct" and nxt.value == "(":
                _try_require_call(cur, collector)
                last = cur.tokens[cur.i - 1] if cur.i > 0 else last
                continue
        if tok.kind == "punct" and tok.value in ("(", "{", "["):
            depth += 1
        elif tok.kind == "punct" and tok.value in (")", "}", "]"):
            if depth == 0:
                return last
            depth -= 1
        last = cur.advance()
    return last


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


def _build_source_map(encoded: bytes, filename: str | None, entities: list[dict[str, Any]]) -> dict[str, Any]:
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


def analyze_js_source(encoded: bytes, source: str, filename: str | None) -> dict[str, Any]:
    """Tokenizes and extracts entities from one JavaScript/JSX source
    string. Never raises for merely-unrecognized constructs; a genuinely
    unlexable byte sequence still yields whatever was tokenized before it
    (the lexer's single-character fallback means it effectively cannot get
    stuck). filename/encoded are expected to already be validated by the
    caller (ast_analyzer.analyzer.analyze_source), matching the Python path's
    contract."""
    tokens = _tokenize(source)
    collector = _EntityCollector()
    cur = _Cursor(tokens)
    _collect(cur, collector, in_class_body=False)

    entities = collector.entities
    entities.sort(
        key=lambda e: (
            e["line"],
            e["col"],
            e["end_line"],
            e["end_col"],
            e["kind"],
            e["qualname"],
        )
    )
    import hashlib

    source_hash = "sha256:" + hashlib.sha256(encoded).hexdigest()
    return {
        "language": "javascript",
        "analysis_version": ANALYSIS_VERSION,
        "filename": filename,
        "source_hash": source_hash,
        "entity_count": len(entities),
        "entities": entities,
        "imports": [e for e in entities if e["kind"] == "import"],
        "source_map": _build_source_map(encoded, filename, entities),
    }
