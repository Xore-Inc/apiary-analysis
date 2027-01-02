"""APIARY#5521: the load executes the reputation policy the ingest pipeline reads,
when lookup results changed and not for a feed alone."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "urf", ROOT / "feeds" / "upstream-reputation-feeds.py"
)
urf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(urf)


class Es:
    def __init__(self):
        self.executed: list[str] = []

    def req(self, method, path, body=None, timeout=0):
        if path.endswith("/_execute?wait_for_completion=true"):
            self.executed.append(path.split("/")[3])
        return {}

    def bulk(self, index, docs):
        return len(list(docs))


def test_new_lookup_results_refresh_the_policy_the_pipeline_reads(monkeypatch, tmp_path):
    monkeypatch.setattr(urf, "require", lambda es, names: True)
    export = tmp_path / "reputation" / "export"
    export.mkdir(parents=True)
    (export / "abuseipdb.jsonl").write_text(
        json.dumps({"indicator": "192.0.2.1", "source": "abuseipdb"}) + "\n"
    )
    es = Es()
    urf.load(str(tmp_path), es, "lookups")
    assert es.executed == ["apiary-reputation-v2"]
