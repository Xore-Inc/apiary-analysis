"""Analyse one program through the worker's own client: smoke_ghidra.py <service> <program>"""

import importlib.util
import sys
from pathlib import Path

WORKER = Path(__file__).resolve().parents[1] / "ghidra/worker/ghidra-worker.py"
sys.path.insert(0, str(WORKER.parent))
spec = importlib.util.spec_from_file_location("worker", WORKER)
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)

client = worker.GhidraClient(sys.argv[1])
job = client.analyze(Path(sys.argv[2]))
client.wait(job)
parts = client.collect(job)
deep = client.deep_dive(job, parts["functions"])
print({k: len(parts[k]) for k in ("functions", "strings", "imports")}, deep["functions_deepened"])
if not all(parts[k] for k in ("functions", "strings", "imports")) or not deep["functions_deepened"]:
    sys.exit("the analysis came back incomplete")
