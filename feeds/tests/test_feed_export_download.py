"""APIARY#5466: the URLhaus export against a local stand-in that breaks off,
changes between two parts, ignores Range, or never ends. Nothing here reaches a
real service."""

from __future__ import annotations

import importlib.util
import socket
import threading
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("uks", ROOT / "feeds" / "upstream-knowledge-sync.py")
uks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uks)

KEY = "k3y" * 10
ROW = '"{n}","2026-12-04 10:00:00","http://192.0.2.1/file{n}","online","","malware_download","elf","https://urlhaus.abuse.ch/url/{n}/","r"\n'


def export(first: int = 0, rows: int = 2000) -> bytes:
    return "".join(ROW.format(n=n) for n in range(first, first + rows)).encode()


class StandIn:
    """Answers each request with the next entry of `script`, the last one again
    when the script is used up. An entry: status, headers, body, and how many
    bytes of the body are really sent before the connection closes."""

    def __init__(self, *script: dict):
        self.script = list(script)
        self.requests: list[dict[str, str]] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                raw = b""
                while b"\r\n\r\n" not in raw:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                lines = raw.decode("latin-1").split("\r\n")[1:]
                self.requests.append(
                    {k.lower(): v for k, _, v in (ln.partition(": ") for ln in lines if ln)}
                )
                a = self.script[min(len(self.requests), len(self.script)) - 1]
                body = a.get("body", b"")
                headers = {"Connection": "close", **a.get("headers", {})}
                if a.get("length", True):
                    headers.setdefault("Content-Length", str(len(body)))
                head = f"HTTP/1.1 {a.get('status', 200)} x\r\n"
                head += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
                try:
                    conn.sendall(head.encode() + b"\r\n" + body[: a.get("send", len(body))])
                except OSError:
                    pass


def full(body: bytes, etag: str = '"v1"', **more) -> dict:
    return {"headers": {"ETag": etag} if etag else {}, "body": body, **more}


def part(body: bytes, start: int, etag: str = '"v1"', **more) -> dict:
    return {
        "status": 206,
        "headers": {"ETag": etag, "Content-Range": f"bytes {start}-{len(body) - 1}/{len(body)}"},
        "body": body[start:],
        **more,
    }


class Clock:
    def __init__(self):
        self.now = 1000.0
        self.pauses: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.pauses.append(s)
        self.now += s


@pytest.fixture
def serve(monkeypatch):
    clock = Clock()
    servers: list[StandIn] = []
    monkeypatch.setattr(uks, "_sleep", clock.sleep)
    monkeypatch.setattr(uks, "_clock", clock, raising=False)
    real = urllib.request.build_opener()

    def start(*script):
        server = StandIn(*script)
        servers.append(server)

        class Rewritten:
            def open(self, req, timeout=None):
                assert req.full_url.startswith("https://urlhaus-api.abuse.ch/")
                local = urllib.request.Request(
                    f"http://127.0.0.1:{server.port}/export", headers=dict(req.header_items())
                )
                return real.open(local, timeout=10)

        monkeypatch.setattr(uks, "_OPENER", Rewritten())
        return server, clock

    yield start
    for server in servers:
        server.sock.close()


def stored(root: Path) -> list[str]:
    import json

    current = root / "upstream" / "urlhaus" / "current"
    return [r["value"] for r in json.loads((current / "iocs.json").read_text())]


def values(data: bytes) -> list[str]:
    return [r["value"] for r in uks.parse_urlhaus(data.decode())]


def test_a_cut_off_export_is_continued_from_the_last_byte(serve, tmp_path):
    body = export()
    server, clock = serve(full(body, send=5000), part(body, 5000, send=7000), part(body, 12000))
    uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert stored(tmp_path) == values(body)
    assert [r.get("range") for r in server.requests] == [None, "bytes=5000-", "bytes=12000-"]
    assert [r.get("if-range") for r in server.requests] == [None, '"v1"', '"v1"']
    assert max(clock.pauses) < uks.EXPORT_START_PAUSE_S


@pytest.mark.parametrize("etag", ["", 'W/"v1"'])
def test_without_a_confirmed_version_it_starts_again_and_the_old_list_stays(serve, tmp_path, etag):
    old, new = export(), export(5000)
    serve(full(old))
    uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    kept = uks.current_version(str(tmp_path), "urlhaus")
    server, clock = serve(full(new, etag=etag, send=5000))
    with pytest.raises(OSError, match="urlhaus: .*cut off"):
        uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert uks.current_version(str(tmp_path), "urlhaus") == kept
    assert stored(tmp_path) == values(old)
    assert len(server.requests) == uks.EXPORT_STARTS
    assert not any("range" in r for r in server.requests)
    # URLhaus: not more often than every 5 minutes.
    assert clock.pauses == [uks.EXPORT_START_PAUSE_S] * (uks.EXPORT_STARTS - 1)


def test_a_file_that_changed_between_two_parts_is_taken_whole(serve, tmp_path):
    old, new = export(), export(5000)
    server, _ = serve(full(old, send=5000), full(new, etag='"v2"'))
    uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert stored(tmp_path) == values(new)
    assert server.requests[1]["if-range"] == '"v1"'


def test_a_server_that_ignores_range_does_not_double_the_start(serve, tmp_path):
    body = export()
    serve(full(body, send=5000), full(body))
    uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert stored(tmp_path) == values(body)


@pytest.mark.parametrize(
    "answer",
    [
        lambda body: part(body, 5000, etag='"v2"'),
        lambda body: part(body, 4000),
        lambda body: {
            "status": 206,
            "headers": {
                "ETag": '"v1"',
                "Content-Range": f"bytes 5000-{len(body)}/{len(body) + 1}",
            },
            "body": body[5000:] + b"x",
        },
        lambda body: {"status": 416},
    ],
)
def test_a_continuation_of_something_else_is_not_appended(serve, tmp_path, answer):
    body = export()
    server, clock = serve(full(body, send=5000), answer(body), full(body))
    uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert stored(tmp_path) == values(body)
    assert "range" not in server.requests[2]
    assert clock.now - 1000 >= uks.EXPORT_START_PAUSE_S


def test_an_export_without_a_declared_end_is_refused(serve, tmp_path):
    server, _ = serve(full(export(), length=False))
    with pytest.raises(OSError, match="declares no length"):
        uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert len(server.requests) == 1
    assert uks.current_version(str(tmp_path), "urlhaus") is None


def test_the_download_ends_at_its_size_and_time_limits(serve, tmp_path, monkeypatch):
    monkeypatch.setattr(uks, "EXPORT_MAX_BYTES", 1000, raising=False)
    server, _ = serve(full(export()))
    with pytest.raises(OSError, match="larger than"):
        uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert len(server.requests) == 1

    monkeypatch.setattr(uks, "EXPORT_MAX_BYTES", 1 << 30)
    monkeypatch.setattr(uks, "EXPORT_DEADLINE_S", 100, raising=False)
    server, _ = serve(full(export(), etag="", send=5000))
    with pytest.raises(OSError, match="time limit"):
        uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    # the next start would be 300 s later, past the limit
    assert len(server.requests) == 1


def test_a_slow_down_answer_is_obeyed_and_a_refused_key_is_not_repeated(serve, tmp_path):
    body = export()
    server, clock = serve({"status": 429, "headers": {"Retry-After": "400"}}, full(body))
    uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert clock.pauses == [400]

    server, _ = serve({"status": 403})
    with pytest.raises(ValueError, match="HTTP 403"):
        uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert len(server.requests) == 1


def test_the_log_gives_numbers_and_never_the_key(serve, tmp_path, capsys):
    body = export()
    serve(full(body, send=5000), part(body, 5000))
    uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    err = capsys.readouterr().err
    assert f"5000 of {len(body)} bytes" in err and f"{len(body)} of {len(body)} bytes" in err
    assert KEY not in err and "abuse.ch/" not in err


@pytest.mark.parametrize("new_version_each_time", [False, True])
def test_a_continuation_answered_with_the_whole_file_counts_as_a_start(
    serve, tmp_path, new_version_each_time
):
    """A server that ignores Range, or a file that changes under every request,
    must not be downloaded from the first byte over and over."""
    body = export()
    etags = [f'"v{n}"' if new_version_each_time else '"v1"' for n in range(20)]
    server, _ = serve(*[full(body, etag=etag, send=5000) for etag in etags])
    with pytest.raises(OSError, match="incomplete"):
        uks.fetch_abusech(str(tmp_path), "urlhaus", KEY)
    assert len(server.requests) == uks.EXPORT_STARTS
