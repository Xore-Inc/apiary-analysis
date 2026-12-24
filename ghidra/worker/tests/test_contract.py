#!/usr/bin/env python3
"""contract/ describes what the worker really reads and writes."""

import importlib.util
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hermetic  # noqa: F401 - closes every live default (#4172)
from jsonschema import Draft202012Validator

os.environ["GHIDRA_SAMPLE_STORE_DIR"] = tempfile.mkdtemp(prefix="sample-store-")
HERE = Path(__file__).resolve()
CONTRACT = HERE.parents[3] / "contract"
SHA = "a" * 64

spec = importlib.util.spec_from_file_location("worker", HERE.parents[1] / "ghidra-worker.py")
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

DOC = json.loads((CONTRACT / "runs.json").read_text())
RUNS = {r["route"]: r for r in DOC["runs"]}


class Client:
    """A Ghidra service that found one function."""

    def analyze(self, sample):
        return "0" * 32

    def wait(self, job):
        return {"analyzer_version": "12.0", "artifact_schema_version": "2.1", "sha256": SHA}

    def collect(self, job):
        return {
            "functions": [{"address": "0x401000", "name": "main", "size": 12}],
            "strings": ["hello"],
            "imports": ["kernel32.dll!CreateProcessA"],
        }

    def deep_dive(self, job, functions):
        return {
            "functions_deepened": 1,
            "functions_deepened_truncated": False,
            "types": [],
            "globals": [],
            "annotations": {"entries": {}, "revision": 0},
            "memory_map": [],
        }

    def _request(self, method, path):
        return {
            "nodes": ["0x401000", "0x402000"],
            "edges": [{"from": "0x401000", "to": "0x402000"}],
        }


def fake_dot(command, **_):
    if command[0] != "dot":  # the free GPU memory is asked for the same way
        raise FileNotFoundError(command[0])
    Path(command[-1]).write_text("<svg/>")


class ContractTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.sample = self.dir / "sample"
        self.sample.write_bytes(b"not a program")

    def check(self, route, result):
        schema = json.loads((CONTRACT / RUNS[route]["result"]["schema"]).read_text())
        Draft202012Validator.check_schema(schema)
        written = json.loads(json.dumps(result))
        errors = [
            f"{e.json_path}: {e.message}" for e in Draft202012Validator(schema).iter_errors(written)
        ]
        self.assertEqual(errors, [])
        self.assertEqual(set(written) - set(schema["properties"]), set(), "fields not described")
        self.assertEqual(written["contract_version"], DOC["version"])
        return schema

    def test_a_full_ghidra_result(self):
        with (
            patch.object(worker, "STATICTOOLS_API_BASE", ""),
            patch.object(worker, "gpu_queue_busy", return_value=False),
            patch.object(worker, "RESULTS_DIR", self.dir),
            patch.object(worker, "_grant_backend_read"),
            patch.object(worker.subprocess, "run", fake_dot),
        ):
            result = worker.analyse_one(Client(), SHA, self.sample, worker.now())
        # drain_ghidra_one() takes it out before the result is written.
        result.pop("revdeck_deferred")
        schema = self.check("ghidra", result)
        self.assertEqual(set(schema["properties"]) - set(result), {"error"})
        files = {a["name"].replace("{sha256}", SHA) for a in RUNS["ghidra"]["artifacts"]}
        self.assertLessEqual({result["report_pdf"], result["call_graph_svg"]}, files)
        for name in (result["report_pdf"], result["call_graph_svg"]):
            self.assertTrue((self.dir / name).is_file(), name)

    def test_transcripts_and_the_queue_file(self):
        with (
            patch.object(worker, "RESULTS_DIR", self.dir),
            patch.object(worker, "REVDECK_RESULTS_DIR", str(self.dir)),
            patch.object(worker, "REQUEST_DIR", self.dir),
            patch.object(worker, "_grant_backend_read"),
        ):
            for target, route in (("embedded", "ghidra"), ("standalone", "revdeck")):
                name = worker._transcript_artifact_path(target, SHA).name.replace(SHA, "{sha256}")
                self.assertIn(name, [a["name"] for a in RUNS[route]["artifacts"]])
            (self.dir / f"{SHA}.request").touch()
            worker.write_status()
        (status,) = DOC["status"]
        schema = json.loads((CONTRACT / status["schema"]).read_text())
        written = json.loads((self.dir / status["name"]).read_text())
        Draft202012Validator(schema).validate(written)
        self.assertEqual(set(written), set(schema["properties"]))
        self.assertEqual(written["queued"], 1)

    def test_failed_runs(self):
        self.check("ghidra", worker.ghidra_failure_result(SHA, worker.now(), "no answer"))
        self.check("revdeck", worker.revdeck_failure_result(SHA, worker.now(), "no answer"))

    def test_static_tools_results(self):
        answers = {
            "/v1/lief-parse": ({"format": "ELF"}, "ok", ""),
            "/v1/fuzzy-hash": ({"ssdeep": "3:abc:def", "tlsh": None}, "ok", ""),
            "/v1/capa": ({"unsupported": "not a program"}, "unsupported", "not a program"),
        }
        failed = (None, "transient_failure", "no answer")
        for known, status, coverage in ((answers, "ok", "partial"), ({}, "error", "none")):
            with patch.object(
                worker, "_statictools_call", lambda path, _, known=known: known.get(path, failed)
            ):
                result = worker.statictools_payload(SHA, self.sample, worker.now())
            self.check("statictools", result)
            self.assertEqual((result["exit_status"], result["static_coverage"]), (status, coverage))
            self.assertIsNone(result["capa_capabilities"])

    def test_the_schema_refuses_what_a_reader_could_not_use(self):
        good = worker.ghidra_failure_result(SHA, worker.now(), "no answer")
        schema = json.loads((CONTRACT / "ghidra-result.schema.json").read_text())
        for change in ({"version": 8}, {"functions": None}, {"exit_status": "done"}):
            self.assertFalse(Draft202012Validator(schema).is_valid({**good, **change}), change)
        good.pop("error")
        self.assertFalse(Draft202012Validator(schema).is_valid(good))

    def test_every_request_state_is_described(self):
        source = (HERE.parents[1] / "ghidra-worker.py").read_text()
        endings = set(re.findall(r'"(?:\.request|\{STATICTOOLS_SUFFIX\})?(\.[a-z-]+)"', source))
        used = endings & {".running", ".failed", ".invalid", ".missing-sample", ".cancelled"}
        for route, run in RUNS.items():
            queued = run["request"]["name"].removeprefix("{sha256}")
            self.assertEqual({queued} | {queued + e for e in used}, set(run["states"]), route)

    def test_a_request_ends_in_a_described_state_and_unknown_options_are_refused(self):
        run = RUNS["statictools"]
        suffix = run["request"]["name"].removeprefix("{sha256}")
        with (
            patch.object(worker, "REQUEST_DIR", self.dir / "requests"),
            patch.object(worker, "RESULTS_DIR", self.dir / "results"),
            patch.object(worker, "resolve_key", side_effect=self.resolve),
            patch.object(worker, "_grant_backend_read"),
        ):
            (self.dir / "requests").mkdir()
            for key in (SHA, "b" * 64, "not-a-hash"):
                (self.dir / "requests" / f"{key}{suffix}").touch()
            (self.dir / "requests" / f"{'c' * 64}{suffix}").write_text('{"network": "tor"}')
            worker.drain_statictools()
        left = {p.name.partition(".")[0]: p.name for p in (self.dir / "requests").iterdir()}
        self.assertEqual(set(left), {"b" * 64, "c" * 64, "not-a-hash"})
        self.assertEqual(left["c" * 64], "c" * 64 + suffix + ".invalid")
        for key, name in left.items():
            self.assertEqual(run["states"][name.removeprefix(key)], "failed")
        name = run["result"]["name"].replace("{sha256}", SHA)
        self.check("statictools", json.loads((self.dir / "results" / name).read_text()))

    def test_a_request_that_is_no_plain_file_does_not_stop_the_queue(self):
        spool = self.dir / "requests"
        spool.mkdir()
        (spool / f"{SHA}.request").symlink_to(self.dir / "gone")
        (spool / f"{'b' * 64}.request").symlink_to(self.sample)
        (spool / f"{'c' * 64}.request").mkdir()
        with (
            patch.object(worker, "REVDECK_REQUEST_DIR", str(spool)),
            patch.object(worker, "REVDECK_RESULTS_DIR", str(self.dir / "results")),
        ):
            worker.drain_revdeck()
        left = sorted(p.name for p in spool.iterdir())
        self.assertEqual(left, [f"{k}.request.invalid" for k in (SHA, "b" * 64, "c" * 64)])

    def test_every_route_refuses_options(self):
        for name in ("drain", "drain_revdeck", "drain_statictools"):
            self.assertIn("request_problem", getattr(worker, name).__code__.co_names, name)
        self.assertEqual({str(r["request"]["options"]) for r in RUNS.values()}, {"{}"})

    def resolve(self, key):
        return (SHA, self.sample) if key == SHA else None


if __name__ == "__main__":
    unittest.main()
