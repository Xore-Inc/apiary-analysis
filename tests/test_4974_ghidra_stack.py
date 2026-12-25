"""#4974 (epic #3587): the Ghidra tooling as the swarm stack `ghidra`.

Pins what the cutover relies on: the four services, the Compose volumes by
name, the host ports, and the llm stack's overlay for the model. APIARY's
port guard keeps those ports loopback-only.
"""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
STACK = ROOT / "stacks/ghidra/stack.yml"


class GhidraStackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = yaml.safe_load(STACK.read_text())
        cls.services = cls.doc["services"]

    def test_four_services(self) -> None:
        self.assertEqual(
            set(self.services), {"ghidra", "statictools", "revdeck", "ollama-loopback"}
        )

    def test_host_ports(self) -> None:
        published = {}
        for name, svc in self.services.items():
            for p in svc["ports"]:
                self.assertEqual(p["mode"], "host", name)
                published[name] = (p.get("protocol", "tcp"), p["published"])
        self.assertEqual(
            published,
            {
                "ghidra": ("tcp", 9090),
                "statictools": ("tcp", 9091),
                "revdeck": ("tcp", 19500),
                "ollama-loopback": ("tcp", 11434),
            },
        )

    def test_ghidra_service_tokens(self) -> None:
        """#3974: the service gets every client's token, a client only its own."""
        service, revdeck = self.services["ghidra"], self.services["revdeck"]
        self.assertEqual([s["source"] for s in service["secrets"]], ["service_tokens"])
        self.assertEqual([s["source"] for s in revdeck["secrets"]], ["revdeck_token"])
        for svc, variable in (
            (service, "GHIDRA_SERVICE_TOKENS_FILE"),
            (revdeck, "GHIDRA_SERVICE_TOKEN_FILE"),
        ):
            (secret,) = svc["secrets"]
            self.assertEqual(svc["environment"][variable], f"/run/secrets/{secret['target']}")
            self.assertEqual(secret["mode"], 0o400)
        self.assertEqual(service["secrets"][0]["uid"], "65532")
        self.assertEqual(revdeck["secrets"][0]["uid"], "10001")

    def test_existing_volumes_kept_by_name(self) -> None:
        vols = self.doc["volumes"]
        self.assertEqual(
            {v["name"] for v in vols.values()},
            {"ghidra_ghidra_projects", "ghidra_revdeck2_data", "ghidra_revdeck2_logs"},
        )
        self.assertTrue(all(v.get("external") is True for v in vols.values()))
        self.assertNotIn("ghidra_ollama_models", STACK.read_text())

    def test_model_comes_from_the_llm_stack(self) -> None:
        self.assertEqual(self.doc["networks"]["llm"], {"external": True, "name": "llm_ollama"})
        self.assertEqual(
            self.services["ollama-loopback"]["command"],
            ["TCP4-LISTEN:11434,fork,reuseaddr", "TCP4:ollama:11434"],
        )
        env = self.services["revdeck"]["environment"]
        self.assertEqual(env["API_BASE"], "http://ollama:11434/v1")
        self.assertEqual(env["GHIDRA_API_BASE"], "http://ghidra:9090")
        self.assertNotIn("API_KEY", env)

    def test_pinned_to_the_homeserver(self) -> None:
        for name, svc in self.services.items():
            self.assertIn(
                "node.hostname == supermicro", svc["deploy"]["placement"]["constraints"], name
            )
            self.assertEqual(svc["deploy"]["labels"]["apiary.pause"], "unit", name)


if __name__ == "__main__":
    unittest.main()
