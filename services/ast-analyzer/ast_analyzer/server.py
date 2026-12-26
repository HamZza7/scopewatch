"""Newline-delimited JSON server for the AST analyzer over AF_UNIX.

The service only binds an AF_UNIX socket (``--socket``). It never creates
INET sockets; kernel-level isolation (systemd ``PrivateNetwork=yes``,
``RestrictAddressFamilies=AF_UNIX``) is the primary enforcement boundary.

Protocol: one UTF-8 JSON object per line.

Request:  {"id": <json>, "method": "analyze"|"health", "params": {...}}
Response: {"id": <json>, "ok": true, "result": {...}}
          {"id": <json>, "ok": false, "error": {"code": "...", "message": "..."}}
"""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import stat
import sys
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .analyzer import SERVICE_NAME, AnalysisError, analyze_source

logger = logging.getLogger("ast_analyzer.server")

# Escaped JSON for a 1 MiB source can exceed 1 MiB; leave generous headroom.
MAX_LINE_BYTES = 8 * 1024 * 1024
DEFAULT_SOCKET_MODE = 0o660


def error_response(
    request_id: Any, code: str, message: str, **details: Any
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    for key, value in details.items():
        if key not in ("code", "message"):
            error[key] = value
    return {"id": request_id, "ok": False, "error": error}


def handle_request(request: Any) -> dict[str, Any]:
    """Pure request dispatcher shared by the server and unit tests."""
    if not isinstance(request, dict):
        return error_response(None, "invalid_request", "request must be a JSON object")
    request_id = request.get("id")
    method = request.get("method")
    if method == "health":
        return {
            "id": request_id,
            "ok": True,
            "result": {
                "status": "ok",
                "service": SERVICE_NAME,
                "version": __version__,
            },
        }
    if method == "analyze":
        params = request.get("params")
        if not isinstance(params, dict):
            return error_response(request_id, "invalid_request", "params must be a JSON object")
        try:
            result = analyze_source(
                params.get("source"),
                filename=params.get("filename"),
                language=params.get("language"),
            )
        except AnalysisError as exc:
            return {"id": request_id, "ok": False, "error": exc.to_error()}
        return {"id": request_id, "ok": True, "result": result}
    return error_response(request_id, "method_not_found", "unknown method")


class JsonLineServer:
    """Minimal AF_UNIX NDJSON server with bounded line length."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        dispatch: Callable[[Any], dict[str, Any]],
        *,
        max_line_bytes: int = MAX_LINE_BYTES,
        socket_mode: int = DEFAULT_SOCKET_MODE,
    ) -> None:
        self.socket_path = os.fspath(socket_path)
        self._dispatch = dispatch
        self.max_line_bytes = max_line_bytes
        self.socket_mode = socket_mode
        self._server: asyncio.AbstractServer | None = None
        self._writers: set[asyncio.StreamWriter] = set()

    async def _prepare_socket_path(self) -> None:
        path = self.socket_path
        if not os.path.lexists(path):
            return
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISSOCK(info.st_mode):
            raise RuntimeError(f"refusing to remove non-socket path: {path}")
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(path), timeout=0.5
            )
        except (ConnectionRefusedError, FileNotFoundError):
            os.unlink(path)
            return
        except OSError as exc:
            raise RuntimeError(f"cannot probe existing socket {path}: {exc}") from exc
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        raise RuntimeError(f"socket already in use: {path}")

    async def start(self) -> None:
        if self._server is not None:
            return
        parent = Path(self.socket_path).parent
        if str(parent):
            parent.mkdir(parents=True, exist_ok=True)
        await self._prepare_socket_path()
        self._server = await asyncio.start_unix_server(
            self._handle_connection,
            path=self.socket_path,
            limit=self.max_line_bytes,
        )
        os.chmod(self.socket_path, self.socket_mode)
        logger.info("listening on unix socket %s", self.socket_path)

    async def close(self) -> None:
        for writer in list(self._writers):
            writer.close()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        try:
            if os.path.lexists(self.socket_path) and stat.S_ISSOCK(
                os.stat(self.socket_path, follow_symlinks=False).st_mode
            ):
                os.unlink(self.socket_path)
        except OSError:
            pass

    def _process_line(self, line: bytes) -> dict[str, Any]:
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError:
            return error_response(None, "invalid_json", "request is not valid UTF-8")
        try:
            request = json.loads(text)
        except json.JSONDecodeError as exc:
            return error_response(
                None, "invalid_json", f"invalid JSON: {exc.msg}", line=exc.lineno, col=exc.colno
            )
        try:
            response = self._dispatch(request)
        except Exception:  # pragma: no cover - defensive boundary
            logger.exception("request dispatch failed")
            request_id = request.get("id") if isinstance(request, dict) else None
            return error_response(request_id, "internal_error", "internal error")
        if not isinstance(response, dict):
            logger.error("dispatcher returned non-object response")
            return error_response(None, "internal_error", "internal error")
        return response

    async def _safe_send(self, writer: asyncio.StreamWriter, response: dict[str, Any]) -> bool:
        try:
            payload = json.dumps(
                response,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8") + b"\n"
            writer.write(payload)
            await writer.drain()
        except (ConnectionError, OSError, ValueError):
            return False
        return True

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._writers.add(writer)
        try:
            while True:
                try:
                    line = await reader.readline()
                except ValueError:
                    await self._safe_send(
                        writer,
                        error_response(
                            None,
                            "request_too_large",
                            f"request line exceeds {self.max_line_bytes} bytes",
                        ),
                    )
                    break
                except (ConnectionError, OSError):
                    break
                if not line:
                    break
                if len(line) > self.max_line_bytes:
                    await self._safe_send(
                        writer,
                        error_response(
                            None,
                            "request_too_large",
                            f"request line exceeds {self.max_line_bytes} bytes",
                        ),
                    )
                    break
                if not line.strip():
                    continue
                response = self._process_line(line)
                if not await self._safe_send(writer, response):
                    break
        except asyncio.CancelledError:
            raise
        finally:
            self._writers.discard(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass


class AstServer(JsonLineServer):
    def __init__(
        self,
        socket_path: str | os.PathLike[str],
        *,
        socket_mode: int = DEFAULT_SOCKET_MODE,
        max_line_bytes: int = MAX_LINE_BYTES,
    ) -> None:
        super().__init__(
            socket_path,
            handle_request,
            max_line_bytes=max_line_bytes,
            socket_mode=socket_mode,
        )


async def run_server(socket_path: str, socket_mode: int = DEFAULT_SOCKET_MODE) -> None:
    server = AstServer(socket_path, socket_mode=socket_mode)
    await server.start()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):  # pragma: no cover
            pass
    try:
        await stop.wait()
    finally:
        await server.close()


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="ast_analyzer.server",
        description="ASM AST/SourceMap analyzer over an AF_UNIX NDJSON socket",
    )
    parser.add_argument("--socket", required=True, help="AF_UNIX socket path")
    parser.add_argument(
        "--socket-mode",
        default="0660",
        help="octal permissions for the socket path (default 0660)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        socket_mode = int(args.socket_mode, 8)
    except ValueError:
        print("--socket-mode must be an octal mode such as 0660", file=sys.stderr)
        return 2
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )
    try:
        asyncio.run(run_server(args.socket, socket_mode))
    except KeyboardInterrupt:  # pragma: no cover
        return 0
    except Exception as exc:  # pragma: no cover - CLI boundary
        logger.error("server failed: %s", exc)
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
