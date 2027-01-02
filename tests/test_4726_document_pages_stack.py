"""APIARY-4726: what the service that opens visitors' documents can reach."""

from pathlib import Path

import yaml

STACK = Path(__file__).resolve().parents[1] / "stacks/document-pages/stack.yml"


def test_the_service_reads_captures_and_nothing_else():
    stack = yaml.safe_load(STACK.read_text())
    (service,) = stack["services"].values()
    writable = [m["target"] for m in service["volumes"] if not m.get("read_only")]
    assert writable == ["/tmp", "/pages"]
    roots = service["environment"]["PAGES_PAYLOAD_ROOTS"].split(":")
    mounted = [m["target"] for m in service["volumes"] if m.get("read_only")]
    roots += service["environment"]["PAGES_ANY_NAME_ROOTS"].split(":")
    assert all(any(root.startswith(target) for target in mounted) for root in roots)
    # Files that Zeek cuts out of traffic, under names of its own (analysis#140).
    assert {
        "type": "bind",
        "source": "/opt/stacks/apiary/logs/zeek-proxy-extract",
        "target": "/payloads/zeek",
        "read_only": True,
    } in service["volumes"]
    # The backend's state belongs to nobody, the user that draws.
    assert "dashboard-state" not in stack["volumes"]
    assert service["read_only"] and service["cap_drop"] == ["ALL"]
    assert "ports" not in service and "secrets" not in service


def test_it_has_no_way_out():
    stack = yaml.safe_load(STACK.read_text())
    (network,) = stack["networks"].values()
    assert network["internal"] and "attachable" not in network
