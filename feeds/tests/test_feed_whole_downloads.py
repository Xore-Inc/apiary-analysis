"""analysis#144: a download that ends early never passes as whole, whatever way
it is read and however its length is told. A local stand-in answers; nothing
here reaches a real service."""

from __future__ import annotations

import gzip
import importlib.util
import io
import json
import os
import socket
import sys
import tarfile
import threading
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
# the rule script imports its Sigma half from beside itself
sys.path.insert(0, str(ROOT / "feeds"))


def module(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "feeds" / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


urf = module("urf_whole", "upstream-reputation-feeds.py")
rules = module("rules_whole", "upstream-rule-feeds.py")
uks = urf.K
KEY = "k3y" * 10


class StandIn:
    """Answers a path with its entry of `answers`: the body, how many bytes of it
    are sent before the connection closes, and how the length is told."""

    def __init__(self):
        self.answers: dict[str, tuple[bytes, str, int | None]] = {}
        self.asked: list[str] = []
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
                while b"\r\n\r\n" not in raw and (chunk := conn.recv(4096)):
                    raw += chunk
                path = raw.split(b" ")[1].decode()
                self.asked.append(path)
                body, told, send = self.answers[path.rsplit("/", 1)[1]]
                head = "HTTP/1.1 200 x\r\nConnection: close\r\n"
                wire = body if send is None else body[:send]
                if told == "announced":
                    head += f"Content-Length: {len(body)}\r\n"
                elif told == "chunked":
                    head += "Transfer-Encoding: chunked\r\n"
                    wire = f"{len(body):x}\r\n".encode() + wire
                    if send is None:
                        wire += b"\r\n0\r\n\r\n"
                try:
                    conn.sendall(head.encode() + b"\r\n" + wire)
                except OSError:
                    pass


@pytest.fixture
def serve(monkeypatch):
    server = StandIn()
    real = urllib.request.build_opener()

    class Rewritten:
        def open(self, req, timeout=None):
            name = urllib.parse.urlsplit(req.full_url).path.rsplit("/", 1)[1]
            return real.open(f"http://127.0.0.1:{server.port}/{name}", timeout=10)

    for mod in (uks, rules):
        monkeypatch.setattr(mod, "_OPENER", Rewritten())
    monkeypatch.setattr(uks, "_sleep", lambda s: None)
    monkeypatch.setattr(urf, "_sleep", lambda s: None)

    def put(url: str, body: bytes, told: str = "announced", send: int | None = None):
        server.answers[url.rsplit("/", 1)[1]] = (body, told, send)

    put.asked = server.asked
    yield put
    server.sock.close()


def status(root: Path, source: str) -> dict:
    return json.loads((root / "status" / f"{source}.json").read_text())


def current(root: Path, source: str) -> str | None:
    return uks.current_version(str(root), source)


HOW = ("announced", "chunked", "unframed")


def addresses(n: int) -> bytes:
    return "".join(f"8.{i // 250}.{i % 250}.1\n" for i in range(n)).encode()


def lists(source: str, rows: int) -> dict[str, bytes]:
    """The files of a reputation feed as it serves them, `rows` rows each."""
    urls = urf.FEEDS[source]["urls"]
    meta = json.dumps({"type": "metadata", "records": rows}) + "\n"
    if source == "spamhaus-drop":
        v4 = "".join(f'{{"cidr":"8.{i}.0.0/24","sblid":"SBL1"}}\n' for i in range(rows))
        v6 = "".join(f'{{"cidr":"2a00:{i:x}::/48","sblid":"SBL2"}}\n' for i in range(rows))
        old = "; merged into drop\n; EOF\n"
        bodies = [v4 + meta, v6 + meta, old]
    elif source == "spamhaus-asndrop":
        bodies = ["".join(f'{{"asn":{64500 + i}}}\n' for i in range(rows)) + meta]
    elif source == "sslbl":
        ja3 = "".join(f"{i:032x},2020-01-01,2020-01-02,m\n" for i in range(rows))
        certs = "".join(f"2020-01-01,{i:040x},m\n" for i in range(rows))
        ips = "# header\n# ATTENTION: This list has been deprecated\n#\n"
        bodies = [ja3 + f"# END ({rows}) entries", certs + f"# END ({rows}) entries", ips]
    elif source == "feodo-tracker":
        bodies = [json.dumps([{"ip_address": f"8.8.{i}.1"} for i in range(rows)], indent=1)]
    else:
        bodies = [addresses(rows).decode()]
    return {url: body.encode() for url, body in zip(urls, bodies, strict=True)}


def fetch(root: Path, source: str) -> int:
    key = root / "key"
    key.write_text(KEY)
    return urf.main(
        ["fetch", "--root", str(root), "--sources", source, "--abusech-key-file", str(key)]
    )


def list_in_use(root: Path, source: str) -> bytes:
    return (root / "upstream" / source / current(root, source) / "iocs.json").read_bytes()


def stays(root: Path, source: str, run) -> dict:
    """Runs `run`; the list in use and the time it was last good stay."""
    version, listed = current(root, source), list_in_use(root, source)
    good = status(root, source)["synced_at"]
    assert run() == 2
    now = status(root, source)
    assert now["status"] == "failed" and now["synced_at"] == good, now
    assert current(root, source) == version and list_in_use(root, source) == listed
    return now


@pytest.fixture(autouse=True)
def small_lists(monkeypatch, tmp_path):
    monkeypatch.setattr(urf, "KEY_DIR", str(tmp_path))  # no list of own addresses from the host
    for source, spec in urf.FEEDS.items():
        monkeypatch.setitem(urf.FEEDS, source, {**spec, "min_rows": 1})


@pytest.mark.parametrize("how", HOW)
def test_a_cut_off_list_is_refused_and_the_one_in_use_stays(serve, tmp_path, how):
    ((url, body),) = lists("cins-army", 40).items()
    serve(url, body, how)
    assert fetch(tmp_path, "cins-army") == (0 if how != "unframed" else 2)
    if how == "unframed":
        # nothing in a plain list says where it ends: not even a whole one counts
        assert "without a length" in status(tmp_path, "cins-army")["last_error"]
        serve(url, body)
        assert fetch(tmp_path, "cins-army") == 0
    serve(url, lists("cins-army", 60)[url], how, send=len(body))
    said = stays(tmp_path, "cins-army", lambda: fetch(tmp_path, "cins-army"))
    assert "cut off" in said["last_error"] or "without a length" in said["last_error"]


@pytest.mark.parametrize("source", ["spamhaus-drop", "spamhaus-asndrop", "sslbl", "feodo-tracker"])
def test_a_list_with_an_end_of_its_own_needs_no_length(serve, tmp_path, source):
    for url, body in lists(source, 20).items():
        serve(url, body, "unframed")
    assert fetch(tmp_path, source) == 0, status(tmp_path, source)
    more = lists(source, 30)
    for url, body in more.items():
        serve(url, body, "unframed")
    first = next(iter(more))
    # cut at the end of a line, where what is there still reads as rows
    at = more[first].rindex(b"\n", 0, len(more[first]) * 2 // 3) + 1
    serve(first, more[first], "unframed", send=at)
    stays(tmp_path, source, lambda: fetch(tmp_path, source))
    serve(first, more[first], "unframed")
    assert fetch(tmp_path, source) == 0


def threatfox(names: int) -> bytes:
    row = '"2026-12-01 05:00:00","{n}","h{n}.example.net","domain","t","","","m","","75","","","0","r"\n'
    return "".join(row.format(n=n) for n in range(names)).encode()


def knowledge(root: Path, source: str) -> int:
    key = root / "key"
    key.write_text(KEY)
    argv = ["fetch", "--root", str(root), "--sources", source, "--abusech-key-file", str(key)]
    return uks.main(argv)


@pytest.mark.parametrize("how", HOW)
def test_a_cut_off_abusech_export_is_refused(serve, tmp_path, how):
    url = uks.ABUSECH_EXPORTS["threatfox"]
    serve(url, threatfox(20))
    assert knowledge(tmp_path, "threatfox") == 0
    longer = threatfox(40)
    serve(url, longer, how, send=longer.rindex(b"\n", 0, len(longer) * 2 // 3) + 1)
    serve.asked.clear()
    stays(tmp_path, "threatfox", lambda: knowledge(tmp_path, "threatfox"))
    # a cut answer is asked for again; one without a length would stay without one
    assert len(serve.asked) == (1 if how == "unframed" else uks.FEED_ATTEMPTS)


def epss(day: str, rows: int) -> bytes:
    text = f"#model_version:v1,score_date:{day}T00:00:00+0000\ncve,epss,percentile\n"
    text += "".join(f"CVE-2020-{i:05d},0.{i:05d},0.5\n" for i in range(1, rows))
    return gzip.compress(text.encode(), mtime=0)


def test_a_cut_off_gzip_file_sent_without_a_length_fails_the_source(serve, tmp_path):
    serve(uks.EPSS_URL, epss("2026-12-01", 101000))
    assert knowledge(tmp_path, "epss") == 0
    body = epss("2026-12-02", 102000)
    serve(uks.EPSS_URL, body, "unframed", send=len(body) // 2)
    good = status(tmp_path, "epss")["synced_at"]
    assert knowledge(tmp_path, "epss") == 2
    assert status(tmp_path, "epss")["status"] == "failed"
    assert status(tmp_path, "epss")["synced_at"] == good


@pytest.mark.parametrize("how", ["announced", "chunked"])
def test_a_large_download_that_ends_early_is_not_put_in_place(serve, tmp_path, how):
    url = "https://github.com/x/y/releases/download/v/list.zip"
    body = os.urandom(3 << 20)
    serve(url, body, how, send=2 << 20)
    target = str(tmp_path / "list.zip")
    with pytest.raises(OSError, match="cut off"):
        uks.http_get_to(url, str(tmp_path), target)
    assert not os.path.exists(target)
    serve(url, body, how)
    assert uks.http_get_to(url, str(tmp_path), target)[1] == len(body)


def tree(names: int) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tf:
        for n in range(names):
            data = os.urandom(20000)
            info = tarfile.TarInfo(f"repo-x/yara/r{n}.yar")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


@pytest.mark.parametrize("how", HOW)
def test_a_cut_off_rule_archive_fails_the_source(serve, monkeypatch, tmp_path, how):
    cfg = {**rules.YARA_SOURCES["signature-base"], "subdir": "yara"}
    monkeypatch.setitem(rules.YARA_SOURCES, "signature-base", cfg)

    def run(sha: str, body: bytes, send=None) -> int:
        serve("https://api.github.com/x/" + cfg["branch"], json.dumps({"sha": sha}).encode())
        serve("https://codeload.github.com/x/" + sha, body, how, send)
        return rules.main(["yara-fetch", "--root", str(tmp_path), "--sources", "signature-base"])

    assert run("a" * 40, tree(3)) == 0
    version = current(tmp_path, "signature-base")
    good = status(tmp_path, "signature-base")["synced_at"]
    body = tree(6)
    assert run("b" * 40, body, send=len(body) // 2) == 2
    now = status(tmp_path, "signature-base")
    assert now["status"] == "failed" and now["synced_at"] == good
    assert current(tmp_path, "signature-base") == version
