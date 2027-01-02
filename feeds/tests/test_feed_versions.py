"""analysis#135: every changed list has its own version and folder, in the order
of time, also when two come within one minute."""

from __future__ import annotations

import datetime as real_dt
import importlib.util
import json
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "urf", ROOT / "feeds" / "upstream-reputation-feeds.py"
)
urf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(urf)
K = urf.K


@pytest.fixture
def clock(monkeypatch):
    at = [real_dt.datetime(2026, 12, 1, 5, 32, 10, tzinfo=real_dt.UTC)]

    class Fixed(real_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return at[0]

    fake = types.SimpleNamespace(datetime=Fixed, UTC=real_dt.UTC, timedelta=real_dt.timedelta)
    monkeypatch.setattr(urf, "dt", fake)
    monkeypatch.setattr(K, "dt", fake)
    return at


def exits(monkeypatch, *addresses: str) -> None:
    body = "\n".join(addresses).encode()
    monkeypatch.setitem(urf.FEEDS, "cins-army", {**urf.FEEDS["cins-army"], "min_rows": 1})
    monkeypatch.setattr(urf, "http_feed", lambda *a, **k: urf.Resp(200, {}, body))


def returns(body: bytes):
    return lambda *args, **kwargs: body


def listed(root: Path, source: str, version: str) -> set[str]:
    rows = json.loads((root / "upstream" / source / version / "iocs.json").read_text())
    return {r["value"] for r in rows}


def test_two_lists_within_one_minute_are_two_versions(monkeypatch, tmp_path, clock):
    a, b, c = "1.1.1.1", "2.2.2.2", "3.3.3.3"
    versions = []
    for now in ((a, b), (a, c), (a, b)):
        exits(monkeypatch, *now)
        versions.append(urf.fetch_feed(str(tmp_path), "cins-army", set(), ""))
    assert versions == sorted(set(versions)) and len(versions) == 3
    assert [listed(tmp_path, "cins-army", v) for v in versions] == [{a, b}, {a, c}, {a, b}]
    assert K.current_version(str(tmp_path), "cins-army") == versions[-1]
    folders = sorted(p.name for p in (tmp_path / "upstream" / "cins-army").iterdir())
    assert urf.fetch_feed(str(tmp_path), "cins-army", set(), "") == versions[-1] + " (unchanged)"
    assert sorted(p.name for p in (tmp_path / "upstream" / "cins-army").iterdir()) == folders
    # the next minute sorts after every one of this minute
    clock[0] += real_dt.timedelta(minutes=1)
    exits(monkeypatch, c)
    assert urf.fetch_feed(str(tmp_path), "cins-army", set(), "") > versions[-1]


def test_the_newest_five_are_kept_and_a_name_is_not_used_twice(monkeypatch, tmp_path, clock):
    versions = []
    for n in range(1, 9):
        exits(monkeypatch, f"1.1.1.{n}")
        versions.append(urf.fetch_feed(str(tmp_path), "cins-army", set(), ""))
    assert len(set(versions)) == 8 and versions == sorted(versions)
    kept = sorted(
        p.name
        for p in (tmp_path / "upstream" / "cins-army").iterdir()
        if p.is_dir() and not p.is_symlink()
    )
    assert kept == versions[-urf.KEEP_VERSIONS :]


def test_the_abusech_exports_get_their_own_folder_too(monkeypatch, tmp_path, clock):
    row = '"2026-12-01 05:00:00","1","{}","domain","t","","","m","","75","","","0","r"\n'
    versions = []
    for name in ("a.example.net", "b.example.net"):
        body = row.format(name).encode()
        monkeypatch.setattr(K, "http_get_retry", returns(body))
        versions.append(K.fetch_abusech(str(tmp_path), "threatfox", "k" * 20))
    assert versions[0] < versions[1]
    assert [listed(tmp_path, "threatfox", v) for v in versions] == [
        {"a.example.net"},
        {"b.example.net"},
    ]
