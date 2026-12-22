"""The copies in pinned/ are the ones SOURCE.json names."""

import hashlib
import json
from pathlib import Path

PINNED = Path(__file__).resolve().parents[1] / "pinned"


def test_copies_match_their_source():
    rows = json.loads((PINNED / "SOURCE.json").read_text())
    assert {p.name for p in PINNED.iterdir()} == {"SOURCE.json", *rows}
    for name, row in rows.items():
        assert hashlib.sha256((PINNED / name).read_bytes()).hexdigest() == row["sha256"], name
