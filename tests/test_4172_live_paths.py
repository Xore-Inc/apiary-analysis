"""#4172: a worker started by CI never runs on a live path or on the live job queue.

APIARY's CI also stops any test that touches one (scripts/live_path_guard.py there);
this repository's CI runs on GitHub's machines, which have none of these paths.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "ghidra/worker/ghidra-worker.py"
PUBLISHER = ROOT / "github/process-github-requests.sh"

needs_a_user = pytest.mark.skipif(
    os.geteuid() == 0, reason="without the refusal this would run as root"
)


def run(argv, **env):
    return subprocess.run(
        argv,
        env={"PATH": os.environ["PATH"], "CI": "true", **env},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@needs_a_user
def test_the_ghidra_worker_refuses_its_default_paths():
    result = run([sys.executable, str(WORKER)])
    assert result.returncode == 1, result.stderr
    assert "refusing live paths under CI=true (#4172)" in result.stderr


@needs_a_user
def test_the_publisher_refuses_its_default_settings_file():
    result = run(["bash", str(PUBLISHER)])
    assert result.returncode == 78, result.stderr
    assert "(#4172): /etc/honeypot-github.env" in result.stderr


def test_the_publisher_refuses_a_live_spool(tmp_path):
    result = run(["bash", str(PUBLISHER)], GITHUB_ANALYSIS_ENV_FILE=str(tmp_path / "none.env"))
    assert result.returncode == 78, result.stderr
    assert "(#4172): /var/lib/honeypot-github" in result.stderr


@pytest.mark.parametrize("copy", ["gpu-queue", "ghidra/worker", "llm-worker"])
def test_the_queue_client_refuses_anything_but_a_local_stand_in(copy):
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); import gpu_queue\n"
        "gpu_queue._raw_request('https://elasticsearch:9200', 'GET', '/x', None)"
    )
    result = run([sys.executable, "-c", code, str(ROOT / copy)])
    assert "refusing the live job queue under CI=true" in result.stderr
