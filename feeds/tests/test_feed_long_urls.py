"""analysis#126: a web address is kept whole or left out and counted, never cut.
The limit is the backend's: 2048 bytes."""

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

HEAD = "http://phish.example.net/"


def url(size: int, last: str = "a", fill: str = "x") -> str:
    """An address of `size` bytes that ends in `last`."""
    room = size - len(HEAD) - len(last.encode())
    return HEAD + fill * (room // len(fill.encode())) + "x" * (room % len(fill.encode())) + last


def openphish(urls: list[str]) -> tuple[list[str], dict]:
    left_out: dict[str, int] = {}
    rows = urf.parse_openphish("\n".join(urls), left_out)
    return [r["value"] for r in rows if r["type"] == "url"], left_out


def misp(urls: list[str]) -> tuple[list[str], dict]:
    left_out: dict[str, int] = {}
    attributes = [{"type": "url", "value": u, "to_ids": True} for u in urls]
    rows = urf.misp_rows({"uuid": "u", "Attribute": attributes}, "https://feed.example/", left_out)
    return [r["value"] for r in rows], left_out


@pytest.mark.parametrize("read", [openphish, misp])
def test_long_addresses_are_kept_whole_or_not_at_all(read):
    two = [url(2048, "a"), url(2048, "b")]
    assert read(two) == (two, {})
    at_limit = url(2048, "é")
    assert len(at_limit.encode()) == 2048
    assert read([at_limit]) == ([at_limit], {})
    for over in (url(2049), url(2049, "é"), url(2047, "a", "é") + "é"):
        assert len(over.encode()) > 2048
        assert read([over]) == ([], {"url_too_long": 1})
    # many characters of two bytes: the limit counts bytes
    assert read([url(2100, "a", "é")]) == ([], {"url_too_long": 1})


def test_the_domain_of_a_left_out_address_is_still_listed():
    rows = urf.parse_openphish(url(3000))
    assert [(r["type"], r["value"]) for r in rows] == [("domain", "phish.example.net")]


def test_the_list_says_how_many_addresses_were_too_long(monkeypatch, tmp_path):
    monkeypatch.setitem(urf.FEEDS, "openphish", {**urf.FEEDS["openphish"], "min_rows": 1})
    body = "\n".join([url(100), url(3000), url(4000)]).encode()
    monkeypatch.setattr(urf, "http_feed", lambda *a, **k: urf.Resp(200, {}, body))
    version = urf.fetch_feed(str(tmp_path), "openphish", set(), "")
    manifest = tmp_path / "upstream" / "openphish" / version / "manifest.json"
    assert json.loads(manifest.read_text())["counts"]["url_too_long"] == 2


def test_a_bar_inside_an_address_does_not_cut_it():
    """Only the composite MISP types ("ip-dst|port") join two values with a bar."""
    address = HEAD + "a|b"
    assert misp([address]) == ([address], {})
