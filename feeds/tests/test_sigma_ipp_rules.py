#!/usr/bin/env python3
"""Our own rules for the printer decoy (APIARY#4469).

The conversion needs pySigma: tests/sigma.sh runs this file in the Sigma image."""

import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sigma_feeds", HERE.parent / "sigma_feeds.py")
feeds = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feeds)
HAS_SIGMA = importlib.util.find_spec("sigma") is not None

RULES = {
    "ipp_document_sent_to_print.yml": ("Print\\-Job", "Send\\-Document"),
    "ipp_printer_asked_to_fetch.yml": ("Print\\-URI", "Send\\-URI"),
}
TARGET = {"product": "apiary", "service": "ipp"}


class IppRulesTest(unittest.TestCase):
    def test_target_is_the_printer_decoy(self):
        self.assertEqual(
            [(t["name"], t["filter"]) for t in feeds.targets_for(TARGET)],
            [("ipp", {"term": {"event.sensor": "ipp-printer"}})],
        )

    @unittest.skipUnless(HAS_SIGMA, "pySigma is only in the Sigma image")
    def test_the_rules_convert_for_the_recorded_fields(self):
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.collection import SigmaCollection

        for name, values in RULES.items():
            rule = SigmaCollection.from_yaml(
                (HERE.parent / "sigma-rules" / name).read_text()
            ).rules[0]
            backend = LuceneBackend(
                processing_pipeline=feeds.pipeline_for(feeds.targets_for(TARGET)[0])
            )
            query = backend.convert_rule(rule)[0]
            self.assertIn("honeypot.operation:", query)
            self.assertIn("honeypot.suppressed_print_operations:", query)
            for value in values:
                self.assertIn(value, query)


if __name__ == "__main__":
    unittest.main()
