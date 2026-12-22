"""What APIARY's port guard learns from this repository."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_every_published_port_stays_on_the_host():
    """Swarm publishes on every address. APIARY's guard closes a port to all but
    the host itself only when it is listed here."""
    doc = json.loads((ROOT / "platform.json").read_text())
    published = {f"{port['proto']} {port['port']}" for port in doc["ports"]}
    assert published == set(doc["loopback_only"])
