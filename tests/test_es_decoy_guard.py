"""The guard against our own Elasticsearch decoy stays as it is (APIARY-4012).

The decoy looks like a real cluster. A script that takes an address from outside
carries a copy of the guard block; its behaviour is tested in APIARY, where the
block comes from (scripts/lib/es_decoy_guard.py). Here: the copies equal that
block, they are called, and every script that takes a store address is listed.
"""

import hashlib
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BEGIN, END = "# --- es decoy guard (#4012) ---", "# --- end es decoy guard ---"
# To change the block, change it in APIARY first and take the new hash from there.
BLOCK_SHA256 = "faa75e559428f5546a0f43d04a5b7da22764f3e5b873352cb16db6f8058139cd"

GUARDED = {"feeds/sigma_feeds.py", "feeds/upstream-knowledge-sync.py"}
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
    "llm-bench/llmbench/__main__.py": "internal network by default; --es-host is issue 70",
    "ghidra/benchmarks/probe-real-session-fetch.sh": "internal network by default; issue 70",
    "ml-worker/benchmarks/disposition_corpus.py": "not guarded yet, issue 70",
}
TAKES_ADDRESS = re.compile(
    r"ES_HOST|ES_URL|ELASTICSEARCH_URL|--es(-host|-url)?\b|\bes_(host|url)\b"
)


def scripts() -> list[str]:
    command = ["git", "ls-files", "--cached", "--others", "--exclude-standard", "*.py", "*.sh"]
    names = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
    return [n for n in names.stdout.split() if "tests" not in Path(n).parts and "test_" not in n]


def test_every_copy_is_the_reviewed_block_and_is_called():
    for name in GUARDED:
        text = (ROOT / name).read_text()
        start = text.index(BEGIN)
        end = text.index(END, start) + len(END)
        assert hashlib.sha256(text[start:end].encode()).hexdigest() == BLOCK_SHA256, name
        assert "refuse_es_decoy(" in text[end:], f"{name} never calls it"


def test_every_script_that_takes_a_store_address_is_listed():
    found = {n for n in scripts() if TAKES_ADDRESS.search((ROOT / n).read_text())}
    assert found == GUARDED | OTHERS.keys(), "add the guard, or list the script with the reason"
