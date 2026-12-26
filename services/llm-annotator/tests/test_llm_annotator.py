"""Unit and UDS protocol tests for the evidence-gated LLM annotator."""
from __future__ import annotations

import asyncio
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

from llm_annotator import (  # noqa: E402
    MAX_CLAIMS,
    MAX_EVIDENCE_ITEMS,
    MAX_EVIDENCE_PER_CLAIM,
    AnnotationError,
    annotate,
    route_score,
)
from llm_annotator.server import AnnotatorServer, handle_request  # noqa: E402


def ev(evidence_id: str, source: str = "http_probe", **extra) -> dict:
    item = {"id": evidence_id, "source": source}
    item.update(extra)
    return item


def claim(claim_id: str, text: str, evidence: list[str], **extra) -> dict:
    item = {"id": claim_id, "text": text, "evidence": evidence}
    item.update(extra)
    return item


class AnnotatorTests(unittest.TestCase):
    def test_priority_card_all_claims_supported(self) -> None:
        params = {
            "asset_id": " asset-1 ",
            "finding_id": " finding-1 ",
            "claims": [
                claim("c1", "Admin panel is exposed", ["e1", "e2"], confidence=0.01, verified=False),
                claim("c2", "TLS certificate is expired", ["e1", "e2", "e3", "e4"], severity="critical"),
            ],
            "evidence": [
                ev("e1", "http_probe", asset_id="asset-1", summary="GET /admin -> 200"),
                ev("e2", "tls_probe", asset_id="asset-1", summary="cert expired"),
                ev("e3", "dns_probe", asset_id="asset-1"),
                # Fourth evidence reuses HTTP probe; distinct evidence is 4.
                ev("e4", "http_probe", asset_id="asset-1"),
            ],
        }
        card = annotate(params)
        self.assertEqual(card["card_version"], 1)
        self.assertEqual(card["asset_id"], "asset-1")
        self.assertEqual(card["finding_id"], "finding-1")
        self.assertEqual(len(card["supported_claims"]), 2)
        self.assertEqual(card["dropped_claims"], [])
        self.assertEqual(
            card["supported_claims"][0],
            {
                "id": "c1",
                "text": "Admin panel is exposed",
                "evidence_ids": ["e1", "e2"],
                "sources": ["http_probe", "tls_probe"],
            },
        )
        self.assertEqual(card["score"], 1.0)
        self.assertEqual(
            card["score_breakdown"],
            {
                "coverage": 1.0,
                "source_diversity": 1.0,
                "evidence_strength": 1.0,
                "weights": {
                    "coverage": 0.45,
                    "source_diversity": 0.30,
                    "evidence_strength": 0.25,
                },
                "supported_claims": 2,
                "total_claims": 2,
                "distinct_sources": 3,
                "distinct_evidence": 4,
            },
        )
        self.assertEqual(card["routing"], "analyst_review_priority")
        self.assertTrue(card["human_review_required"])
        self.assertIs(card["auto_confirmed"], False)

        # Model-provided confidence/verified/severity flags have no effect.
        baseline = annotate(
            {
                "asset_id": "asset-1",
                "finding_id": "finding-1",
                "claims": [
                    claim("c1", "Admin panel is exposed", ["e1", "e2"]),
                    claim("c2", "TLS certificate is expired", ["e1", "e2", "e3", "e4"]),
                ],
                "evidence": params["evidence"],
            }
        )
        self.assertEqual(card, baseline)

    def test_mixed_claims_reasons_and_formula(self) -> None:
        params = {
            "asset_id": "asset-9",
            "claims": [
                claim("c1", "supported one", ["ev1", "ev1"]),
                claim("c2", "supported two", ["ev1", "ev2", "ev2"]),
                claim("c3", "no evidence", []),
                claim("c4", "untrusted source", ["ev3"]),
                claim("c5", "unknown evidence", ["ev1", "ev999"]),
                claim("c6", "wrong asset", ["ev4"]),
                claim("c7", "mixed trusted and untrusted", ["ev1", "ev3"]),
            ],
            "evidence": [
                ev("ev1", "http_probe", asset_id="asset-9"),
                ev("ev2", "tls_probe", asset_id="asset-9"),
                ev("ev3", "llm_generated", asset_id="asset-9", trusted=True),
                ev("ev4", "http_probe", asset_id="other-asset"),
            ],
        }
        card = annotate(params)
        self.assertEqual([c["id"] for c in card["supported_claims"]], ["c1", "c2"])
        self.assertEqual(card["supported_claims"][0]["evidence_ids"], ["ev1"])
        self.assertEqual(card["supported_claims"][0]["sources"], ["http_probe"])
        self.assertEqual(card["supported_claims"][1]["evidence_ids"], ["ev1", "ev2"])
        self.assertEqual(card["supported_claims"][1]["sources"], ["http_probe", "tls_probe"])

        dropped = {c["id"]: c for c in card["dropped_claims"]}
        self.assertEqual(list(dropped), ["c3", "c4", "c5", "c6", "c7"])
        self.assertEqual(dropped["c3"]["reason"], "no_evidence")
        self.assertEqual(dropped["c4"]["reason"], "untrusted_source")
        self.assertEqual(dropped["c5"]["reason"], "unknown_evidence")
        self.assertEqual(dropped["c5"]["evidence_ids"], ["ev1", "ev999"])
        self.assertEqual(dropped["c6"]["reason"], "asset_mismatch")
        self.assertEqual(dropped["c7"]["reason"], "untrusted_source")
        self.assertEqual(dropped["c7"]["evidence_ids"], ["ev1", "ev3"])

        # 0.45 * 2/7 + 0.30 * 2/3 + 0.25 * 2/4 = 0.453571... -> 0.4536
        self.assertEqual(card["score"], 0.4536)
        self.assertEqual(card["score_breakdown"]["coverage"], 0.2857)
        self.assertEqual(card["score_breakdown"]["source_diversity"], 0.6667)
        self.assertEqual(card["score_breakdown"]["evidence_strength"], 0.5)
        self.assertEqual(card["score_breakdown"]["supported_claims"], 2)
        self.assertEqual(card["score_breakdown"]["total_claims"], 7)
        self.assertEqual(card["score_breakdown"]["distinct_sources"], 2)
        self.assertEqual(card["score_breakdown"]["distinct_evidence"], 2)
        self.assertEqual(card["routing"], "analyst_review")
        self.assertTrue(card["human_review_required"])
        self.assertFalse(card["auto_confirmed"])

    def test_untrusted_flags_and_source_normalization(self) -> None:
        params = {
            "asset_id": "a1",
            "claims": [
                claim("c_untrusted_flag", "claims trusted but source is not allowed", ["u1"]),
                claim("c_veto", "trusted source explicitly vetoed", ["t1"]),
                claim("c_ok", "trusted source with mixed case", ["t2"]),
                claim("c_missing_ev", "unknown reference", ["missing"]),
            ],
            "evidence": [
                ev("u1", "random_scraper", trusted=True, verified=True),
                ev("t1", "http_probe", trusted=False),
                ev("t2", "HTTP_Probe"),
            ],
        }
        card = annotate(params)
        dropped = {c["id"]: c for c in card["dropped_claims"]}
        self.assertEqual(dropped["c_untrusted_flag"]["reason"], "untrusted_source")
        self.assertEqual(dropped["c_veto"]["reason"], "untrusted_source")
        self.assertEqual(dropped["c_missing_ev"]["reason"], "unknown_evidence")
        self.assertEqual(len(card["supported_claims"]), 1)
        supported = card["supported_claims"][0]
        self.assertEqual(supported["id"], "c_ok")
        self.assertEqual(supported["sources"], ["http_probe"])
        # 1/4 coverage, 1 source, 1 evidence: 0.1125 + 0.10 + 0.0625 = 0.275
        self.assertEqual(card["score"], 0.275)
        self.assertEqual(card["routing"], "suppressed")
        self.assertFalse(card["human_review_required"])
        self.assertFalse(card["auto_confirmed"])

    def test_suppressed_and_empty_cards(self) -> None:
        suppressed = annotate(
            {
                "asset_id": "a1",
                "claims": [
                    claim("c1", "only supported claim", ["e1"]),
                    claim("c2", "unsupported", []),
                    claim("c3", "unsupported too", []),
                ],
                "evidence": [ev("e1", "http_probe")],
            }
        )
        # coverage 1/3, sources 1, evidence 1 -> 0.15 + 0.1 + 0.0625 = 0.3125
        self.assertEqual(suppressed["score"], 0.3125)
        self.assertEqual(suppressed["routing"], "suppressed")
        self.assertFalse(suppressed["human_review_required"])
        self.assertFalse(suppressed["auto_confirmed"])

        empty = annotate({"asset_id": "a1", "claims": [], "evidence": []})
        self.assertEqual(empty["score"], 0.0)
        self.assertEqual(empty["routing"], "suppressed")
        self.assertFalse(empty["human_review_required"])
        self.assertFalse(empty["auto_confirmed"])
        self.assertEqual(empty["supported_claims"], [])
        self.assertEqual(empty["dropped_claims"], [])
        self.assertEqual(empty["score_breakdown"]["supported_claims"], 0)
        self.assertEqual(empty["score_breakdown"]["total_claims"], 0)

        # Claims without evidence are all dropped and score zero.
        all_dropped = annotate(
            {"asset_id": "a1", "claims": [claim("c1", "no evidence", [])], "evidence": []}
        )
        self.assertEqual(all_dropped["score"], 0.0)
        self.assertEqual(all_dropped["routing"], "suppressed")
        self.assertEqual([c["id"] for c in all_dropped["dropped_claims"]], ["c1"])

    def test_review_card_formula(self) -> None:
        card = annotate(
            {
                "asset_id": "a1",
                "claims": [claim("c1", "single claim with one trusted source", ["e1"])],
                "evidence": [ev("e1", "tls_probe")],
            }
        )
        # 0.45*1 + 0.30*(1/3) + 0.25*(1/4) = 0.45 + 0.10 + 0.0625 = 0.6125
        self.assertEqual(card["score"], 0.6125)
        self.assertEqual(card["routing"], "analyst_review")
        self.assertTrue(card["human_review_required"])
        self.assertFalse(card["auto_confirmed"])

    def test_duplicate_evidence_does_not_inflate(self) -> None:
        params = {
            "asset_id": "a1",
            "claims": [claim("c1", "one evidence id repeated", ["e1", "e1", "e1"])],
            "evidence": [
                ev("e1", "http_probe", asset_id="a1", summary="same"),
                ev("e1", "http_probe", asset_id="a1", summary="same"),
                ev("e1", "http_probe", asset_id="a1", summary="same"),
            ],
        }
        card = annotate(params)
        self.assertEqual(card["score_breakdown"]["distinct_evidence"], 1)
        self.assertEqual(card["score_breakdown"]["distinct_sources"], 1)
        self.assertEqual(card["score"], 0.6125)
        self.assertEqual(card["routing"], "analyst_review")

        conflicting = {
            "asset_id": "a1",
            "claims": [claim("c1", "text", ["e1"])],
            "evidence": [ev("e1", "http_probe"), ev("e1", "tls_probe")],
        }
        with self.assertRaises(AnnotationError) as ctx:
            annotate(conflicting)
        self.assertEqual(ctx.exception.code, "invalid_request")
        self.assertIn("conflicting", ctx.exception.message)

    def test_source_and_evidence_clamping(self) -> None:
        # Five distinct sources and five distinct evidence still clamp to 1.0.
        evidence = [
            ev(f"e{i}", source)
            for i, source in enumerate(
                ["dns_probe", "tcp_probe", "tls_probe", "http_probe", "banner_grab"]
            )
        ]
        card = annotate(
            {
                "asset_id": "a1",
                "claims": [claim("c1", "many sources", [e["id"] for e in evidence])],
                "evidence": evidence,
            }
        )
        self.assertEqual(card["score"], 1.0)
        self.assertEqual(card["score_breakdown"]["distinct_sources"], 5)
        self.assertEqual(card["score_breakdown"]["distinct_evidence"], 5)
        self.assertEqual(card["score_breakdown"]["source_diversity"], 1.0)
        self.assertEqual(card["score_breakdown"]["evidence_strength"], 1.0)
        self.assertEqual(card["routing"], "analyst_review_priority")

    def test_route_thresholds(self) -> None:
        cases = [
            (0.0, "suppressed"),
            (0.3999, "suppressed"),
            (0.40, "analyst_review"),
            (0.6125, "analyst_review"),
            (0.7499, "analyst_review"),
            (0.75, "analyst_review_priority"),
            (1.0, "analyst_review_priority"),
        ]
        for score, expected in cases:
            with self.subTest(score=score):
                self.assertEqual(route_score(score), expected)

    def test_default_claim_ids_and_optional_finding(self) -> None:
        card = annotate(
            {
                "asset_id": "a1",
                "claims": [{"text": "no explicit id", "evidence": ["e1"]}],
                "evidence": [ev("e1", "http_probe")],
            }
        )
        self.assertIsNone(card["finding_id"])
        self.assertEqual(card["supported_claims"][0]["id"], "claim-1")

    def test_validation_errors(self) -> None:
        valid_claim = claim("c1", "text", ["e1"])
        valid_ev = ev("e1", "http_probe")
        bad_params = [
            None,
            [],
            {},
            {"asset_id": "", "claims": [], "evidence": []},
            {"asset_id": "   ", "claims": [], "evidence": []},
            {"asset_id": 5, "claims": [], "evidence": []},
            {"asset_id": "a" * 257, "claims": [], "evidence": []},
            {"asset_id": "a1", "finding_id": 5, "claims": [], "evidence": []},
            {"asset_id": "a1", "finding_id": "f" * 257, "claims": [], "evidence": []},
            {"asset_id": "a1", "claims": "not-a-list", "evidence": []},
            {"asset_id": "a1", "claims": None, "evidence": []},
            {"asset_id": "a1", "claims": [], "evidence": "not-a-list"},
            {"asset_id": "a1", "claims": [], "evidence": [1]},
            {"asset_id": "a1", "claims": [], "evidence": [{"source": "http_probe"}]},
            {"asset_id": "a1", "claims": [], "evidence": [{"id": "e1"}]},
            {"asset_id": "a1", "claims": [], "evidence": [ev("e1", "")]},
            {"asset_id": "a1", "claims": [], "evidence": [ev("e1", "x" * 129)]},
            {"asset_id": "a1", "claims": [], "evidence": [ev("e1", "http_probe", asset_id="")]},
            {"asset_id": "a1", "claims": [], "evidence": [ev("e1", "http_probe", asset_id=5)]},
            {"asset_id": "a1", "claims": [], "evidence": [ev("e1", "http_probe", summary="")]},
            {"asset_id": "a1", "claims": [], "evidence": [ev("e1", "http_probe", summary="x" * 4097)]},
            {"asset_id": "a1", "claims": [1], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "evidence": []}], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "text": "", "evidence": []}], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "text": "   ", "evidence": []}], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "text": "x" * 4097, "evidence": []}], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": 5, "text": "x", "evidence": []}], "evidence": []},
            {"asset_id": "a1", "claims": [claim("c1", "x", []), claim("c1", "y", [])], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "text": "x", "evidence": "e1"}], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "text": "x", "evidence": [5]}], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "text": "x", "evidence": [""]}], "evidence": []},
            {"asset_id": "a1", "claims": [{"id": "c1", "text": "x", "evidence": ["e" * 257]}], "evidence": []},
        ]
        for index, params in enumerate(bad_params):
            with self.subTest(index=index):
                with self.assertRaises(AnnotationError) as ctx:
                    annotate(params)
                self.assertEqual(ctx.exception.code, "invalid_request")

        with self.assertRaises(AnnotationError) as ctx:
            annotate(
                {
                    "asset_id": "a1",
                    "claims": [{"text": "x", "evidence": []}] * (MAX_CLAIMS + 1),
                    "evidence": [],
                }
            )
        self.assertEqual(ctx.exception.code, "invalid_request")

        with self.assertRaises(AnnotationError) as ctx:
            annotate(
                {
                    "asset_id": "a1",
                    "claims": [],
                    "evidence": [ev(f"e{i}") for i in range(MAX_EVIDENCE_ITEMS + 1)],
                }
            )
        self.assertEqual(ctx.exception.code, "invalid_request")

        with self.assertRaises(AnnotationError) as ctx:
            annotate(
                {
                    "asset_id": "a1",
                    "claims": [claim("c1", "too many refs", [f"e{i}" for i in range(MAX_EVIDENCE_PER_CLAIM + 1)])],
                    "evidence": [valid_ev],
                }
            )
        self.assertEqual(ctx.exception.code, "invalid_request")

        # Basic valid params still work after the validation matrix.
        result = annotate({"asset_id": "a1", "claims": [valid_claim], "evidence": [valid_ev]})
        self.assertEqual(result["score"], 0.6125)
        self.assertFalse(result["auto_confirmed"])


class DispatcherTests(unittest.TestCase):
    def test_handle_request(self) -> None:
        health = handle_request({"id": "h", "method": "health"})
        self.assertEqual(health["id"], "h")
        self.assertTrue(health["ok"])
        self.assertEqual(health["result"]["service"], "llm-annotator")
        self.assertEqual(health["result"]["status"], "ok")

        ok = handle_request(
            {
                "id": 1,
                "method": "annotate",
                "params": {
                    "asset_id": "a1",
                    "claims": [claim("c1", "claim", ["e1"])],
                    "evidence": [ev("e1", "http_probe")],
                },
            }
        )
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["id"], 1)
        self.assertEqual(ok["result"]["routing"], "analyst_review")
        self.assertFalse(ok["result"]["auto_confirmed"])

        bad = handle_request({"id": 2, "method": "annotate", "params": {}})
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"]["code"], "invalid_request")

        self.assertEqual(handle_request({"id": 3, "method": "nope"})["error"]["code"], "method_not_found")
        self.assertEqual(handle_request({"id": 4, "method": "annotate"})["error"]["code"], "invalid_request")
        self.assertEqual(handle_request("nope")["error"]["code"], "invalid_request")
        self.assertIsNone(handle_request("nope")["id"])


class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.socket_path = Path(self.tmp.name) / "llm.sock"
        self.server = AnnotatorServer(self.socket_path, socket_mode=0o600)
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

    async def test_socket_mode_requests_and_errors(self) -> None:
        self.assertEqual(stat.S_IMODE(os.stat(self.socket_path).st_mode), 0o600)
        reader, writer = await self._connect()

        health = await self._roundtrip(reader, writer, {"id": "h", "method": "health"})
        self.assertEqual(
            health,
            {
                "id": "h",
                "ok": True,
                "result": {"service": "llm-annotator", "status": "ok", "version": "1.0.0"},
            },
        )

        annotate_req = {
            "id": "a1",
            "method": "annotate",
            "params": {
                "asset_id": "asset-1",
                "finding_id": "f1",
                "claims": [claim("c1", "TLS certificate expired", ["e1"])],
                "evidence": [ev("e1", "tls_probe", asset_id="asset-1")],
            },
        }
        response = await self._roundtrip(reader, writer, annotate_req)
        self.assertTrue(response["ok"])
        self.assertEqual(response["id"], "a1")
        self.assertEqual(response["result"]["score"], 0.6125)
        self.assertEqual(response["result"]["routing"], "analyst_review")
        self.assertFalse(response["result"]["auto_confirmed"])

        # Same connection remains usable; untrusted evidence is dropped.
        response2 = await self._roundtrip(
            reader,
            writer,
            {
                "id": "a2",
                "method": "annotate",
                "params": {
                    "asset_id": "asset-1",
                    "claims": [claim("c1", "claim", ["u1"])],
                    "evidence": [ev("u1", "untrusted")],
                },
            },
        )
        self.assertTrue(response2["ok"])
        self.assertEqual(response2["result"]["routing"], "suppressed")
        self.assertEqual(response2["result"]["dropped_claims"][0]["reason"], "untrusted_source")
        self.assertEqual(response2["result"]["auto_confirmed"], False)

        unknown = await self._roundtrip(reader, writer, {"id": 9, "method": "confirm", "params": {}})
        self.assertEqual(unknown["error"]["code"], "method_not_found")
        invalid = await self._roundtrip(reader, writer, {"id": 10, "method": "annotate", "params": []})
        self.assertEqual(invalid["error"]["code"], "invalid_request")

        broken = await self._roundtrip(reader, writer, b"{not json")
        self.assertFalse(broken["ok"])
        self.assertEqual(broken["error"]["code"], "invalid_json")
        self.assertIsNone(broken["id"])
        after = await self._roundtrip(reader, writer, {"id": "after", "method": "health"})
        self.assertTrue(after["ok"])
        self.assertEqual(after["id"], "after")

    async def test_concurrent_clients(self) -> None:
        async def call(i: int) -> dict:
            reader, writer = await asyncio.open_unix_connection(str(self.socket_path))
            try:
                return await self._roundtrip(
                    reader,
                    writer,
                    {
                        "id": f"c{i}",
                        "method": "annotate",
                        "params": {
                            "asset_id": f"asset-{i}",
                            "claims": [claim("c1", "claim", [f"e{i}"])],
                            "evidence": [ev(f"e{i}", "http_probe")],
                        },
                    },
                )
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
            self.assertEqual(response["result"]["asset_id"], f"asset-{i}")
            self.assertEqual(response["result"]["score"], 0.6125)

    async def test_request_too_large(self) -> None:
        small = AnnotatorServer(Path(self.tmp.name) / "small.sock", max_line_bytes=256)
        await small.start()
        self.addAsyncCleanup(small.close)
        reader, writer = await asyncio.open_unix_connection(str(small.socket_path))
        self.addAsyncCleanup(self._close_writer, writer)
        writer.write(b'{"id":"big","method":"annotate","params":{"claims":"' + b"x" * 400 + b'"}}\n')
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=5)
        response = json.loads(line)
        self.assertEqual(response["error"]["code"], "request_too_large")
        eof = await asyncio.wait_for(reader.readline(), timeout=5)
        self.assertEqual(eof, b"")

    async def test_socket_file_safety(self) -> None:
        second = AnnotatorServer(self.socket_path)
        with self.assertRaises(RuntimeError):
            await second.start()

        regular = Path(self.tmp.name) / "regular.sock"
        regular.write_text("keep me", encoding="utf-8")
        third = AnnotatorServer(regular)
        with self.assertRaises(RuntimeError):
            await third.start()
        self.assertEqual(regular.read_text(encoding="utf-8"), "keep me")


class CliTests(unittest.IsolatedAsyncioTestCase):
    async def test_module_cli_serves_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            socket_path = Path(tmp) / "cli.sock"
            proc = subprocess.Popen(
                [sys.executable, "-m", "llm_annotator.server", "--socket", str(socket_path)],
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
                self.assertEqual(response["result"]["service"], "llm-annotator")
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
