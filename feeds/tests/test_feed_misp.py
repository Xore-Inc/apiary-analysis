"""analysis#86 and #88: which attributes of a MISP event count, and what a
refresh that could not read every event may change. The feed is a stand-in."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "urf", ROOT / "feeds" / "upstream-reputation-feeds.py"
)
urf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(urf)
K = urf.K

BASE = "https://feed.example/"
SOURCE = "misp-circl"
NOW = 1_900_000_000


def domain(name: str, to_ids=True, **more) -> dict:
    return {"type": "domain", "value": name, "to_ids": to_ids, **more}


def event(uuid: str, ts: int, attributes=(), objects=(), **more) -> dict:
    return {
        "Event": {
            "uuid": uuid,
            "timestamp": str(ts),
            "Attribute": list(attributes),
            "Object": list(objects),
            **more,
        }
    }


def names(rows) -> set[tuple[str, str]]:
    return {(r["pulse_id"], r["value"]) for r in rows}


def test_detection_and_deletion_flags_are_read_as_flags_not_as_text():
    shared = "shared.example.net"
    a = event("a", NOW, objects=[{"deleted": True, "Attribute": [domain(shared)]}])
    b = event("b", NOW, [domain(shared, "1", deleted="0")])
    assert names(urf.misp_rows(a, BASE) + urf.misp_rows(b, BASE)) == {("b", shared)}
    assert urf.misp_rows(event("b", NOW, [domain(shared, "0")]), BASE) == []
    assert urf.misp_rows(event("b", NOW, [domain(shared, "False")]), BASE) == []
    assert urf.misp_rows(event("b", NOW, [domain(shared)], deleted="1"), BASE) == []
    assert (
        urf.misp_rows(
            event("b", NOW, objects=[{"deleted": "1", "Attribute": [domain(shared)]}]), BASE
        )
        == []
    )


def test_every_reason_for_leaving_an_attribute_out_is_counted():
    counts: dict[str, int] = {}
    rows = urf.misp_rows(
        event(
            "a",
            NOW,
            [
                domain("native.example.net", True, deleted=False),
                domain("one.example.net", 1, deleted=0),
                domain("text.example.net", "true", deleted="false"),
                domain("context.example.net", False),
                {"type": "domain", "value": "noflag.example.net"},
                domain("two.example.net", 2),
                domain("word.example.net", True, deleted="perhaps"),
                domain("gone.example.net", True, deleted=1),
                {"type": "filename", "value": "a.dll", "to_ids": True},
                domain("not a domain", True),
            ],
        ),
        BASE,
        counts,
    )
    assert {r["value"] for r in rows} == {
        "native.example.net",
        "one.example.net",
        "text.example.net",
    }
    assert counts == {
        "context": 1,
        "no_detection_flag": 1,
        "malformed_flag": 2,
        "deleted": 1,
        "unsupported": 1,
        "invalid_value": 1,
    }


class Feed:
    """The manifest and event files of a stand-in feed; `broken` replaces the
    answer for one event: bytes, an HTTP status, or an exception."""

    def __init__(self, monkeypatch):
        self.events: dict[str, dict] = {}
        self.broken: dict[str, object] = {}
        self.asked: list[str] = []
        monkeypatch.setitem(urf.FEEDS, SOURCE, {**urf.FEEDS[SOURCE], "misp": BASE, "min_rows": 2})
        monkeypatch.setattr(urf, "http", self.http)
        monkeypatch.setattr(urf, "http_feed", self.http)
        monkeypatch.setattr(urf.time, "time", lambda: NOW + 100.0)

    def put(self, uuid: str, ts: int, *hosts: str) -> None:
        self.events[uuid] = event(uuid, ts, [domain(h) for h in hosts])

    def http(self, url, headers=None, timeout=0, **_):
        name = url.removeprefix(BASE)
        if name == "manifest.json":
            manifest = {u: {"timestamp": e["Event"]["timestamp"]} for u, e in self.events.items()}
            return urf.Resp(200, {}, json.dumps(manifest).encode())
        uuid = name.removesuffix(".json")
        self.asked.append(uuid)
        answer = self.broken.get(uuid, json.dumps(self.events[uuid]).encode())
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return urf.Resp(answer, {}, b"")
        return urf.Resp(200, {}, answer)


def run(root: Path) -> str:
    return urf.fetch_feed(str(root), SOURCE, set(), "")


def listed(root: Path) -> set[str]:
    current = root / "upstream" / SOURCE / "current"
    return {r["value"] for r in json.loads((current / "iocs.json").read_text())}


def cached(root: Path) -> set[str]:
    return {p.name for p in (root / "upstream" / SOURCE / "_events").iterdir()}


@pytest.fixture
def feed(monkeypatch):
    f = Feed(monkeypatch)
    f.put("a", NOW, "a.example.net")
    f.put("b", NOW, "b.example.net")
    f.put("c", NOW, "c.example.net")
    return f


@pytest.mark.parametrize(
    "answer",
    [
        OSError("TimeoutError"),
        503,
        404,
        b'{"Event": {"uuid": "c", "timest',
        json.dumps(event("other", NOW + 5)).encode(),
        json.dumps(event("c", NOW)).encode(),
        json.dumps(
            {"Event": {"uuid": "c", "timestamp": str(NOW + 5), "Attribute": ["x"]}}
        ).encode(),
        b"[]",
    ],
)
def test_an_event_that_could_not_be_read_keeps_the_whole_list(feed, tmp_path, answer):
    run(tmp_path)
    assert listed(tmp_path) == {"a.example.net", "b.example.net", "c.example.net"}
    version = K.current_version(str(tmp_path), SOURCE)
    feed.put("c", NOW + 5, "new.example.net")
    feed.broken["c"] = answer
    for _ in range(2):  # a bad answer is not cached: it is asked for again
        with pytest.raises(ValueError, match="1 of 3 events not read"):
            run(tmp_path)
    assert feed.asked.count("c") == 3
    assert K.current_version(str(tmp_path), SOURCE) == version
    assert listed(tmp_path) == {"a.example.net", "b.example.net", "c.example.net"}
    assert f"c.{NOW}.json" in cached(tmp_path)

    feed.broken.clear()
    run(tmp_path)
    assert listed(tmp_path) == {"a.example.net", "b.example.net", "new.example.net"}
    assert cached(tmp_path) == {f"a.{NOW}.json", f"b.{NOW}.json", f"c.{NOW + 5}.json"}


def test_only_a_complete_manifest_without_the_event_withdraws_it(feed, tmp_path):
    run(tmp_path)
    del feed.events["c"]
    run(tmp_path)
    assert listed(tmp_path) == {"a.example.net", "b.example.net"}
    assert cached(tmp_path) == {f"a.{NOW}.json", f"b.{NOW}.json"}


def test_a_run_that_runs_out_of_time_keeps_what_it_has_fetched(feed, tmp_path, monkeypatch):
    run(tmp_path)
    feed.put("c", NOW + 5, "new.example.net")
    monkeypatch.setattr(urf, "MISP_BUDGET_S", -1)
    with pytest.raises(ValueError, match="1 of 3 events not read"):
        run(tmp_path)
    assert listed(tmp_path) == {"a.example.net", "b.example.net", "c.example.net"}


def test_a_first_version_grows_over_runs_and_is_published_only_complete(feed, tmp_path):
    feed.broken["c"] = OSError("TimeoutError")
    with pytest.raises(ValueError):
        run(tmp_path)
    assert K.current_version(str(tmp_path), SOURCE) is None
    feed.broken.clear()
    feed.asked.clear()
    run(tmp_path)
    assert feed.asked == ["c"]
    assert len(listed(tmp_path)) == 3


def test_a_cached_event_that_cannot_be_read_is_fetched_again(feed, tmp_path):
    run(tmp_path)
    (tmp_path / "upstream" / SOURCE / "_events" / f"c.{NOW}.json").write_text("{")
    feed.asked.clear()
    run(tmp_path)
    assert feed.asked == ["c"]
    assert len(listed(tmp_path)) == 3


def test_a_changed_reading_of_unchanged_events_is_one_new_list(feed, tmp_path, monkeypatch):
    monkeypatch.setattr(urf, "MISP_PARSER_REVISION", 1, raising=False)
    run(tmp_path)
    assert run(tmp_path).endswith("(unchanged)")
    monkeypatch.setattr(urf, "MISP_PARSER_REVISION", 2)
    assert not run(tmp_path).endswith("(unchanged)")
    assert run(tmp_path).endswith("(unchanged)")
