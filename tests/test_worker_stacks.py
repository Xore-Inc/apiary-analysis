"""What the stacks of the three Python workers have to keep."""

import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKERS = ("ml-worker", "auth-events-worker", "llm-worker")


def stack(name):
    return yaml.safe_load((ROOT / "stacks" / name / "stack.yml").read_text())


@pytest.mark.parametrize("name", WORKERS)
def test_one_writer_on_the_analysis_host(name):
    for service, spec in stack(name)["services"].items():
        deploy = spec["deploy"]
        assert deploy["replicas"] == 1, service
        assert "node.labels.sensor == true" in deploy["placement"]["constraints"], service
        assert deploy["update_config"]["order"] == "stop-first", service


@pytest.mark.parametrize("name", WORKERS)
def test_elasticsearch_over_the_overlay_with_a_secret(name):
    doc = stack(name)
    assert doc["networks"]["es"] == {"external": True, "name": "apiary-es"}
    for service, spec in doc["services"].items():
        env = spec["environment"]
        assert env["ES_HOST"] == "https://elasticsearch:9200", service
        assert "ES_PASSWORD" not in env, service
        assert env["ES_PASSWORD_FILE"] == "/run/secrets/es_password", service
        assert spec["read_only"] is True, service
        assert spec["cap_drop"] == ["ALL"], service


@pytest.mark.parametrize("name", WORKERS)
def test_every_elasticsearch_client_gets_the_certificate_and_login(name):
    calls = re.findall(r"Elasticsearch\([^\n]*", (ROOT / name / "worker.py").read_text())
    assert calls
    assert all("**es_auth_kwargs()" in call for call in calls), calls


def test_our_home_network_stays_out_of_git():
    worker = stack("ml-worker")["services"]["ml-worker"]
    assert "ML_HOME_NET" not in worker["environment"]
    assert "/run/secrets/ml_home_net" in " ".join(worker["entrypoint"])


def test_llm_worker_reads_captures_with_the_approved_model():
    worker = stack("llm-worker")["services"]["llm-worker"]
    env = worker["environment"]
    assert (env["LLM_DRY_RUN"], env["LLM_ALLOW_CAPTURED_DATA"]) == ("false", "true")
    approved = json.loads((ROOT / "ghidra/models/approved-models.json").read_text())
    model = approved["slots"]["sessions"]["artifact"]
    assert env["LLM_MODEL"] == model["tag"]
    assert env["LLM_EXPECTED_MODEL_DIGEST"] == model["digest"]
    # The worker refuses any other model, so an old digest stops it silently.
    canary = yaml.safe_load((ROOT / "llm-worker/docker-compose.synthetic-canary.yml").read_text())
    pinned = canary["services"]["llm-worker"]["environment"]["LLM_EXPECTED_MODEL_DIGEST"]
    assert pinned == model["digest"]
    assert worker["networks"] == ["es", "ollama"]
    mounts = {m["target"]: m for m in worker["volumes"]}
    for root in ("/payloads/cowrie", "/payloads/scripts"):
        assert mounts[root]["read_only"] is True, root


def test_auth_events_worker_joins_only_keycloaks_front_network():
    """APIARY's Keycloak stack keeps its database on another one."""
    doc = stack("auth-events-worker")
    keycloak = {"external": True, "name": "keycloak_egress"}
    assert {k: v for k, v in doc["networks"].items() if k != "es"} == {"keycloak": keycloak}
    env = doc["services"]["auth-events-worker"]["environment"]
    assert env["KEYCLOAK_ISSUER_URL"] == "http://keycloak:8080/realms/apiary"
