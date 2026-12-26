"""Unit and UDS protocol tests for the AST/SourceMap analyzer."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
if str(SERVICE_DIR) not in sys.path:
    sys.path.insert(0, str(SERVICE_DIR))

from ast_analyzer import MAX_SOURCE_BYTES, AnalysisError, analyze_source  # noqa: E402
from ast_analyzer.server import AstServer, handle_request  # noqa: E402

SOURCE_LINES = [
    "import os, sys as system",
    "from pkg.sub import thing as alias, other",
    "from . import local",
    "from ..pkg import rel",
    "",
    "class Outer(Base):",
    "    def method(self, x):",
    "        def inner():",
    "            return x",
    "        return inner()",
    "",
    "    async def fetch(self):",
    "        pass",
    "",
    "    class Inner:",
    "        def run(self):",
    "            pass",
    "",
    "async def atop():",
    "    pass",
    "",
]
SOURCE = "\n".join(SOURCE_LINES).rstrip("\n") + "\n"
SOURCE_LINES = SOURCE.splitlines()


def find_entity(result: dict, *, qualname: str, kind: str) -> dict:
    matches = [e for e in result["entities"] if e["qualname"] == qualname and e["kind"] == kind]
    if len(matches) != 1:
        raise AssertionError(f"expected one {kind} {qualname!r}, got {matches}")
    return matches[0]


class AnalyzeSourceTests(unittest.TestCase):
    def test_entities_and_spans(self) -> None:
        result = analyze_source(SOURCE, filename="example.py")
        self.assertEqual(result["language"], "python")
        self.assertEqual(result["filename"], "example.py")
        self.assertEqual(result["source_hash"], "sha256:" + hashlib.sha256(SOURCE.encode("utf-8")).hexdigest())
        self.assertEqual(result["entity_count"], len(result["entities"]))

        kinds = [e["kind"] for e in result["entities"]]
        self.assertEqual(kinds.count("import"), 6)
        self.assertEqual(kinds.count("class"), 2)
        self.assertEqual(kinds.count("method"), 3)
        self.assertEqual(kinds.count("function"), 2)
        self.assertEqual(len(result["imports"]), 6)

        # Import entities.
        imp_os = find_entity(result, qualname="os", kind="import")
        self.assertEqual(imp_os["name"], "os")
        self.assertEqual(imp_os["module"], "os")
        self.assertEqual(imp_os["alias"], None)
        self.assertEqual(imp_os["import_type"], "import")
        self.assertEqual(imp_os["level"], 0)
        self.assertEqual((imp_os["line"], imp_os["col"]), (1, 0))
        self.assertEqual((imp_os["end_line"], imp_os["end_col"]), (1, len(SOURCE_LINES[0])))
        self.assertIsNone(imp_os["parent"])

        imp_sys = find_entity(result, qualname="sys", kind="import")
        self.assertEqual(imp_sys["alias"], "system")
        imp_other = find_entity(result, qualname="pkg.sub.other", kind="import")
        self.assertEqual(imp_other["module"], "pkg.sub")
        self.assertEqual(imp_other["name"], "other")
        self.assertEqual(imp_other["alias"], None)
        self.assertEqual(imp_other["import_type"], "from")
        self.assertEqual((imp_other["line"], imp_other["col"], imp_other["end_line"]), (2, 0, 2))
        self.assertEqual(imp_other["end_col"], len(SOURCE_LINES[1]))
        imp_thing = find_entity(result, qualname="pkg.sub.thing", kind="import")
        self.assertEqual(imp_thing["alias"], "alias")
        imp_local = find_entity(result, qualname=".local", kind="import")
        self.assertEqual((imp_local["module"], imp_local["level"]), (".", 1))
        imp_rel = find_entity(result, qualname="..pkg.rel", kind="import")
        self.assertEqual((imp_rel["module"], imp_rel["level"]), ("..pkg", 2))

        # Class and function hierarchy.
        outer = find_entity(result, qualname="Outer", kind="class")
        self.assertEqual(outer["parent"], None)
        self.assertEqual((outer["line"], outer["col"]), (6, 0))
        self.assertEqual((outer["end_line"], outer["end_col"]), (17, len(SOURCE_LINES[16])))
        self.assertNotIn("is_async", outer)

        method = find_entity(result, qualname="Outer.method", kind="method")
        self.assertEqual(method["parent"], "Outer")
        self.assertFalse(method["is_async"])
        self.assertEqual((method["line"], method["col"]), (7, 4))
        self.assertEqual((method["end_line"], method["end_col"]), (10, len(SOURCE_LINES[9])))

        inner = find_entity(result, qualname="Outer.method.inner", kind="function")
        self.assertEqual(inner["parent"], "Outer.method")
        self.assertFalse(inner["is_async"])
        self.assertEqual((inner["line"], inner["col"]), (8, 8))
        self.assertEqual((inner["end_line"], inner["end_col"]), (9, len(SOURCE_LINES[8])))

        fetch = find_entity(result, qualname="Outer.fetch", kind="method")
        self.assertTrue(fetch["is_async"])
        self.assertEqual((fetch["line"], fetch["col"]), (12, 4))
        self.assertEqual((fetch["end_line"], fetch["end_col"]), (13, len(SOURCE_LINES[12])))

        inner_cls = find_entity(result, qualname="Outer.Inner", kind="class")
        self.assertEqual(inner_cls["parent"], "Outer")
        self.assertEqual((inner_cls["line"], inner_cls["col"]), (15, 4))
        self.assertEqual(inner_cls["end_line"], 17)

        run = find_entity(result, qualname="Outer.Inner.run", kind="method")
        self.assertEqual(run["parent"], "Outer.Inner")
        self.assertEqual((run["line"], run["col"]), (16, 8))

        atop = find_entity(result, qualname="atop", kind="function")
        self.assertIsNone(atop["parent"])
        self.assertTrue(atop["is_async"])
        self.assertEqual((atop["line"], atop["col"]), (19, 0))
        self.assertEqual(atop["end_line"], 20)

        # Deterministic source order.
        positions = [(e["line"], e["col"], e["end_line"], e["end_col"]) for e in result["entities"]]
        self.assertEqual(positions, sorted(positions))

    def test_source_map_offsets(self) -> None:
        result = analyze_source(SOURCE, filename="example.py")
        sm = result["source_map"]
        encoded = SOURCE.encode("utf-8")
        self.assertEqual(sm["version"], 1)
        self.assertEqual(sm["filename"], "example.py")
        self.assertEqual(sm["line_count"], len(SOURCE_LINES))
        self.assertEqual(sm["byte_length"], len(encoded))
        self.assertEqual(len(sm["spans"]), len(result["entities"]))

        expected_starts = []
        offset = 0
        for raw in encoded.splitlines(keepends=True):
            expected_starts.append(offset)
            offset += len(raw)
        self.assertEqual(sm["line_starts"], expected_starts)

        outer_span = next(s for s in sm["spans"] if s["qualname"] == "Outer" and s["kind"] == "class")
        sliced = encoded[outer_span["start_offset"]:outer_span["end_offset"]].decode("utf-8")
        self.assertTrue(sliced.startswith("class Outer(Base):"))
        self.assertTrue(sliced.endswith("pass"))
        self.assertEqual(outer_span["start_offset"], sm["line_starts"][5])

        method_span = next(s for s in sm["spans"] if s["qualname"] == "Outer.method")
        sliced = encoded[method_span["start_offset"]:method_span["end_offset"]].decode("utf-8")
        self.assertTrue(sliced.startswith("def method(self, x):"))
        self.assertTrue(sliced.endswith("return inner()"))
        self.assertEqual(method_span["start_offset"], sm["line_starts"][6] + 4)

    def test_unicode_byte_offsets(self) -> None:
        source = 'emoji = "\U0001f600"\ndef caf\u00e9():\n    pass\n'
        result = analyze_source(source)
        func = find_entity(result, qualname="caf\u00e9", kind="function")
        encoded = source.encode("utf-8")
        self.assertEqual(func["line"], 2)
        self.assertEqual(func["col"], 0)
        self.assertEqual(func["end_line"], 3)
        self.assertEqual(func["end_col"], len(b"    pass"))
        sm = result["source_map"]
        self.assertEqual(sm["line_starts"][1], len('emoji = "\U0001f600"\n'.encode("utf-8")))
        span = sm["spans"][0]
        self.assertEqual(span["start_offset"], sm["line_starts"][1])
        self.assertEqual(
            encoded[span["start_offset"]:span["end_offset"]].decode("utf-8"),
            "def caf\u00e9():\n    pass",
        )

    def test_syntax_errors(self) -> None:
        with self.assertRaises(AnalysisError) as ctx:
            analyze_source("def broken(:\n    pass\n", filename="bad.py")
        err = ctx.exception
        self.assertEqual(err.code, "syntax_error")
        self.assertIn("line", err.to_error())
        self.assertGreaterEqual(err.to_error()["line"], 1)
        self.assertGreaterEqual(err.to_error()["col"], 0)

        with self.assertRaises(AnalysisError) as ctx:
            analyze_source("if True:\nprint('bad indent')\n")
        self.assertEqual(ctx.exception.code, "syntax_error")

        with self.assertRaises(AnalysisError) as ctx:
            analyze_source("x = 1\x00\n")
        self.assertEqual(ctx.exception.code, "syntax_error")
        payload = ctx.exception.to_error()
        self.assertEqual(payload["code"], "syntax_error")
        self.assertTrue(payload["message"])

    def test_size_limit_and_validation(self) -> None:
        with self.assertRaises(AnalysisError) as ctx:
            analyze_source("x" * (MAX_SOURCE_BYTES + 1))
        self.assertEqual(ctx.exception.code, "source_too_large")
        self.assertEqual(ctx.exception.to_error()["max_bytes"], MAX_SOURCE_BYTES)

        exact = "#" + "a" * (MAX_SOURCE_BYTES - 1)
        self.assertEqual(len(exact.encode("utf-8")), MAX_SOURCE_BYTES)
        result = analyze_source(exact)
        self.assertEqual(result["entity_count"], 0)
        self.assertEqual(result["entities"], [])
        self.assertEqual(result["source_map"]["spans"], [])

        # Multi-byte characters count against the byte limit, not char count.
        multibyte = "\u00e9" * (MAX_SOURCE_BYTES // 2 + 1)
        with self.assertRaises(AnalysisError) as ctx:
            analyze_source(multibyte)
        self.assertEqual(ctx.exception.code, "source_too_large")

        for bad in (None, 123, b"x=1"):
            with self.assertRaises(AnalysisError) as ctx:
                analyze_source(bad)
            self.assertEqual(ctx.exception.code, "invalid_request")
        with self.assertRaises(AnalysisError) as ctx:
            analyze_source("x=1", filename=123)
        self.assertEqual(ctx.exception.code, "invalid_request")
        with self.assertRaises(AnalysisError) as ctx:
            analyze_source("x=1", filename="f" * 513)
        self.assertEqual(ctx.exception.code, "invalid_request")

    def test_empty_source_and_comments(self) -> None:
        result = analyze_source("")
        self.assertEqual(result["entity_count"], 0)
        self.assertEqual(result["source_hash"], "sha256:" + hashlib.sha256(b"").hexdigest())
        self.assertEqual(result["source_map"]["line_count"], 0)
        self.assertEqual(result["source_map"]["line_starts"], [])
        self.assertEqual(result["source_map"]["byte_length"], 0)
        self.assertEqual(result["imports"], [])

        comment = analyze_source("# only a comment\n")
        self.assertEqual(comment["entity_count"], 0)
        self.assertEqual(comment["source_map"]["line_count"], 1)
        self.assertEqual(comment["source_map"]["line_starts"], [0])


class DispatcherTests(unittest.TestCase):
    def test_handle_request(self) -> None:
        health = handle_request({"id": "h1", "method": "health"})
        self.assertEqual(health["id"], "h1")
        self.assertTrue(health["ok"])
        self.assertEqual(health["result"]["status"], "ok")
        self.assertEqual(health["result"]["service"], "ast-analyzer")

        ok = handle_request({"id": 7, "method": "analyze", "params": {"source": "def f():\n    pass\n"}})
        self.assertEqual(ok["id"], 7)
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["result"]["entity_count"], 1)

        bad = handle_request({"id": "x", "method": "analyze", "params": {"source": "def f(:"}})
        self.assertEqual(bad["id"], "x")
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"]["code"], "syntax_error")

        self.assertEqual(handle_request({"id": 1, "method": "nope"})["error"]["code"], "method_not_found")
        self.assertEqual(handle_request({"id": 2, "method": "analyze"})["error"]["code"], "invalid_request")
        self.assertEqual(handle_request({"id": 3, "method": "analyze", "params": []})["error"]["code"], "invalid_request")
        self.assertEqual(handle_request(["not", "an", "object"])["error"]["code"], "invalid_request")
        self.assertIsNone(handle_request([1])["id"])


class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.socket_path = Path(self.tmp.name) / "ast.sock"
        self.server = AstServer(self.socket_path, socket_mode=0o600)
        await self.server.start()
        self.addAsyncCleanup(self.server.close)

    async def _connect(self):
        reader, writer = await asyncio.open_unix_connection(str(self.socket_path))
        self.addAsyncCleanup(self._close_writer, writer)
        return reader, writer

    @staticmethod
    async def _close_writer(writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    async def _roundtrip(self, reader, writer, payload) -> dict:
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        writer.write(data + b"\n")
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=5)
        return json.loads(line.decode("utf-8"))

    async def test_socket_mode_and_requests(self) -> None:
        self.assertEqual(stat.S_IMODE(os.stat(self.socket_path).st_mode), 0o600)
        reader, writer = await self._connect()

        health = await self._roundtrip(reader, writer, {"id": "h", "method": "health"})
        self.assertEqual(health, {
            "id": "h",
            "ok": True,
            "result": {"service": "ast-analyzer", "status": "ok", "version": "1.0.0"},
        })

        response = await self._roundtrip(reader, writer, {
            "id": "a1",
            "method": "analyze",
            "params": {"source": "import os\nclass A:\n    def m(self):\n        pass\n", "filename": "a.py"},
        })
        self.assertEqual(response["id"], "a1")
        self.assertTrue(response["ok"])
        self.assertEqual(response["result"]["filename"], "a.py")
        self.assertEqual(
            [(e["kind"], e["qualname"]) for e in response["result"]["entities"]],
            [("import", "os"), ("class", "A"), ("method", "A.m")],
        )

        # Same connection remains usable for a second request.
        response2 = await self._roundtrip(reader, writer, {"id": "a2", "method": "analyze", "params": {"source": "x = 1\n"}})
        self.assertTrue(response2["ok"])
        self.assertEqual(response2["id"], "a2")

        # Unknown method and invalid params produce structured errors.
        unknown = await self._roundtrip(reader, writer, {"id": 9, "method": "exec", "params": {}})
        self.assertEqual(unknown["error"]["code"], "method_not_found")
        self.assertEqual(unknown["id"], 9)
        invalid = await self._roundtrip(reader, writer, {"id": 10, "method": "analyze", "params": {"source": 5}})
        self.assertEqual(invalid["error"]["code"], "invalid_request")

        # Malformed JSON line does not kill the connection or server.
        broken = await self._roundtrip(reader, writer, b"{not json")
        self.assertFalse(broken["ok"])
        self.assertEqual(broken["error"]["code"], "invalid_json")
        self.assertIsNone(broken["id"])
        after = await self._roundtrip(reader, writer, {"id": "after", "method": "health"})
        self.assertTrue(after["ok"])
        self.assertEqual(after["id"], "after")

        # Non-object JSON request.
        arr = await self._roundtrip(reader, writer, [1, 2, 3])
        self.assertEqual(arr["error"]["code"], "invalid_request")

    async def test_concurrent_clients(self) -> None:
        async def call(i: int) -> dict:
            reader, writer = await self._connect()
            try:
                return await self._roundtrip(reader, writer, {
                    "id": f"c{i}",
                    "method": "analyze",
                    "params": {"source": f"def f{i}():\n    pass\n"},
                })
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        responses = await asyncio.gather(*(call(i) for i in range(5)))
        for i, response in enumerate(responses):
            self.assertEqual(response["id"], f"c{i}")
            self.assertTrue(response["ok"])
            self.assertEqual(response["result"]["entities"][0]["name"], f"f{i}")

    async def test_request_too_large(self) -> None:
        small = AstServer(Path(self.tmp.name) / "small.sock", max_line_bytes=256)
        await small.start()
        self.addAsyncCleanup(small.close)
        reader, writer = await asyncio.open_unix_connection(str(small.socket_path))
        self.addAsyncCleanup(self._close_writer, writer)
        writer.write(b'{"id":"big","method":"analyze","params":{"source":"' + b"x" * 300 + b'"}}\n')
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=5)
        response = json.loads(line)
        self.assertEqual(response["error"]["code"], "request_too_large")
        self.assertFalse(response["ok"])
        # Server closes an oversized connection because framing is lost.
        eof = await asyncio.wait_for(reader.readline(), timeout=5)
        self.assertEqual(eof, b"")

    async def test_socket_file_safety(self) -> None:
        # Second server refuses to clobber an active socket.
        second = AstServer(self.socket_path)
        with self.assertRaises(RuntimeError):
            await second.start()

        # Non-socket path is never unlinked.
        regular = Path(self.tmp.name) / "regular.sock"
        regular.write_text("keep me", encoding="utf-8")
        third = AstServer(regular)
        with self.assertRaises(RuntimeError):
            await third.start()
        self.assertEqual(regular.read_text(encoding="utf-8"), "keep me")


class CliTests(unittest.IsolatedAsyncioTestCase):
    async def test_module_cli_serves_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            socket_path = Path(tmp) / "cli.sock"
            proc = subprocess.Popen(
                [sys.executable, "-m", "ast_analyzer.server", "--socket", str(socket_path)],
                cwd=str(SERVICE_DIR),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                reader = writer = None
                deadline = asyncio.get_running_loop().time() + 10.0
                while asyncio.get_running_loop().time() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        self.fail(f"server exited early rc={proc.returncode} out={out!r} err={err!r}")
                    try:
                        reader, writer = await asyncio.open_unix_connection(str(socket_path))
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        await asyncio.sleep(0.05)
                self.assertIsNotNone(reader, "server did not create socket in time")
                writer.write(b'{"id":"cli","method":"health"}\n')
                await writer.drain()
                line = await asyncio.wait_for(reader.readline(), timeout=5)
                response = json.loads(line)
                self.assertEqual(response["id"], "cli")
                self.assertTrue(response["ok"])
                self.assertEqual(response["result"]["service"], "ast-analyzer")
                writer.close()
                await writer.wait_closed()
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    proc.kill()
                    proc.communicate()
                    raise
            self.assertEqual(proc.returncode, 0)
            self.assertFalse(socket_path.exists())


if __name__ == "__main__":
    unittest.main()
