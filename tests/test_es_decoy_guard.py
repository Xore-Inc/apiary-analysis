"""The guard against our own Elasticsearch decoy stays as it is (APIARY-4012).

The decoy looks like a real cluster. A script that takes an address from outside
carries a copy of the guard block; its behaviour is tested in APIARY, where the
block comes from (scripts/lib/es_decoy_guard.py, es-decoy-guard.sh). Here: the
copies equal that block, the tools call it before they send anything, and every
script that takes a store address or sends requests to one is listed.
"""

import hashlib
import http.server
import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BEGIN, END = "# --- es decoy guard (#4012) ---", "# --- end es decoy guard ---"
# To change the block, change it in APIARY first and take the new hash from there.
PYTHON = "faa75e559428f5546a0f43d04a5b7da22764f3e5b873352cb16db6f8058139cd"
SHELL = "043252dbc87fe9cb9c52721aa43bd1702b57b47fb85ee19be360a9dc73954860"

GUARDED = {
    "feeds/sigma_feeds.py": PYTHON,
    "feeds/upstream-knowledge-sync.py": PYTHON,
    "ghidra/benchmarks/probe-real-session-fetch.sh": SHELL,
    "llm-bench/llmbench/__main__.py": PYTHON,
    "ml-worker/benchmarks/disposition_corpus.py": PYTHON,
}
SERVICE = "a service: the address is in its stack or unit, on the internal network"
OTHERS = {
    "auth-events-worker/worker.py": SERVICE,
    "llm-worker/worker.py": SERVICE,
    "ml-worker/worker.py": SERVICE,
    "vault-worker/worker.py": SERVICE,
    "ghidra/worker/ghidra-worker.py": SERVICE,
    "ghidra/worker/gpu-queue-drain.py": SERVICE,
    "ghidra/worker/report_llm.py": SERVICE,
    "ghidra/worker/gpu_queue.py": "a library: its callers pass the address",
    "ghidra/worker/sigma_events.py": "a library: its callers pass the address",
    "gpu-queue/gpu_queue.py": "a library: its callers pass the address",
    "llm-worker/gpu_queue.py": "a library: its callers pass the address",
    "llm-bench/llmbench/lease.py": "a library: its callers pass the address",
    "llm-bench/llmbench/es.py": "a library: __main__.py checks the address first",
    "feeds/upstream-reputation-feeds.py": "its client comes from upstream-knowledge-sync.py",
}
# An address from outside, a client, or a request path of the Elasticsearch API.
TALKS_TO_A_STORE = re.compile(
    r"ES_HOST|ES_URL|ELASTICSEARCH_URL|--es(-host|-url)?\b|\bes_(host|url)\b"
    r"|\b(Async)?Elasticsearch\(|\bOpenSearch\(|:9200\b"
    r"|/_(alias(es)?|bulk|cat|cluster|count|create|data_stream|delete_by_query|doc|enrich|ilm"
    r"|index_template|ingest|mapping|mget|msearch|nodes|pit|query|refresh|reindex|search|security"
    r"|settings|snapshot|sql|tasks|update|update_by_query)\b"
)


def scripts() -> list[str]:
    command = ["git", "ls-files", "--cached", "--others", "--exclude-standard", "*.py", "*.sh"]
    names = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
    return [n for n in names.stdout.split() if "tests" not in Path(n).parts and "test_" not in n]


def test_every_copy_is_the_reviewed_block_and_is_called():
    for name, block in GUARDED.items():
        text = (ROOT / name).read_text()
        start = text.index(BEGIN)
        end = text.index(END, start) + len(END)
        assert hashlib.sha256(text[start:end].encode()).hexdigest() == block, name
        assert re.search(r"refuse_es_decoy\(|es_refuse_decoy ", text[end:]), f"{name}: no call"


def test_every_script_that_talks_to_a_store_is_listed():
    found = {n for n in scripts() if TALKS_TO_A_STORE.search((ROOT / n).read_text())}
    assert found == GUARDED.keys() | OTHERS.keys(), "add the guard, or list it with the reason"


@pytest.mark.parametrize(
    "line",
    [
        'client = Elasticsearch(sys.argv[1], basic_auth=("a", "b"))',
        'urlopen(f"{base}/{index}/_search")',
        'curl -s "$1/_bulk" --data-binary @-',
        'requests.get(target + "/_cat/indices")',
    ],
)
def test_a_script_without_a_known_address_name_is_found_too(line):
    assert TALKS_TO_A_STORE.search(line)


TOOLS = {
    "disposition_corpus": (
        "ml-worker",
        "{python} -m benchmarks.disposition_corpus --es-host {url} --username u --password p"
        " --output {tmp}/out.jsonl --report {tmp}/report.json",
    ),
    "llm-bench build": (
        "llm-bench",
        "{python} -m llmbench build event --es-host {url} --out {tmp}/suite.json",
    ),
    "llm-bench run": (
        "llm-bench",
        "{python} -m llmbench run event --es-host {url} --suite-file {tmp}/none --models none"
        " --ollama http://127.0.0.1:1 --out {tmp}/run",
    ),
    "probe-real-session-fetch": ("ghidra/benchmarks", "bash probe-real-session-fetch.sh"),
}


@pytest.mark.parametrize("tool", TOOLS)
def test_a_tool_stops_at_the_decoy_before_it_sends_anything(tool, tmp_path):
    seen = []

    class Decoy(http.server.BaseHTTPRequestHandler):
        def answer(self):
            seen.append((self.command, self.path, self.headers.get("Authorization")))
            body = json.dumps(
                {"cluster_name": "nexusai-logging-prod", "version": {"number": "7.17.9"}}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_PUT = do_HEAD = answer

        def log_message(self, *_):
            pass

    # Stands in for `docker run ... image@sha256:... command`: runs the command here.
    docker = tmp_path / "docker"
    docker.write_text('#!/bin/bash\nwhile [[ $1 != *@sha256:* ]]; do shift; done\nshift\n"$@"\n')
    docker.chmod(0o755)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Decoy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_port}"
        where, command = TOOLS[tool]
        words = [w.format(python=sys.executable, url=url, tmp=tmp_path) for w in command.split()]
        env = os.environ | {
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "PROBE_REAL_SESSION_ES_HOST": url,
            "GPU_QUEUE_TRANSPORT": "direct",
            "ES_USERNAME": "u",
            "ES_PASSWORD": "p",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        done = subprocess.run(
            words, cwd=ROOT / where, env=env, capture_output=True, text=True, timeout=60
        )
    finally:
        server.shutdown()
        server.server_close()
    assert done.returncode != 0
    assert "multipot decoy (#4012)" in done.stderr
    assert seen == [("GET", "/", None)]
    assert [p.name for p in tmp_path.iterdir()] == ["docker"]
