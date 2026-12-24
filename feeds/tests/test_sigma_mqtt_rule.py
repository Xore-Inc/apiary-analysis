#!/usr/bin/env python3
"""Our MQTT rule reports a subscription to the whole topic tree, once per
session (APIARY#4485).

The conversion needs pySigma: tests/sigma.sh runs this file in the Sigma image."""

import importlib.util
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sigma_feeds", HERE.parent / "sigma_feeds.py")
feeds = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feeds)
HAS_SIGMA = importlib.util.find_spec("sigma") is not None

RULE = HERE.parent / "sigma-rules" / "mqtt_broad_subscription.yml"


def target():
    (found,) = feeds.targets_for({"product": "apiary", "service": "mqtt"})
    return found


def hit(doc_id, uid):
    zeek = {"uid": uid, "topics": ["#"], "granted_qos_level": 128}
    return {"_index": "zeek-v1-mqtt_subscribe-x", "_id": doc_id, "_source": {"zeek": zeek}}


class MqttRuleTest(unittest.TestCase):
    def test_target_reads_subscribe_requests_only(self):
        self.assertEqual(target()["index"], "zeek-v1-*")
        self.assertIn(
            {"term": {"zeek.action": "MQTT::SUBSCRIBE"}}, target()["filter"]["bool"]["filter"]
        )

    def test_one_detection_per_session(self):
        q = {"rule": {"id": "r"}, "one_per": target()["one_per"]}
        first = feeds.detection_id(q, hit("1", "Ca"))
        self.assertEqual(first, feeds.detection_id(q, hit("2", "Ca")))
        self.assertNotEqual(first, feeds.detection_id(q, hit("3", "Cb")))
        # Other targets keep one detection per event.
        self.assertNotEqual(
            feeds.detection_id({"rule": {"id": "r"}}, hit("1", "Ca")),
            feeds.detection_id({"rule": {"id": "r"}}, hit("2", "Ca")),
        )

    def test_the_detection_says_what_was_asked_and_answered(self):
        q = {"rule": {"id": "r"}, "target": "mqtt", "query": "q", "one_per": "zeek.uid"}
        _, doc = feeds.detection_doc(q, hit("1", "Ca"), "custom")
        self.assertEqual(doc["excerpt"], {"zeek.topics": ["#"], "zeek.granted_qos_level": 128})

    def test_only_wide_filters_are_listed(self):
        listed = re.findall(r"^      - '(.+)'$", RULE.read_text(), re.M)
        self.assertEqual(listed, ["#", "+/#", "+/+/#", "$SYS/#"])
        self.assertIn("level: informational", RULE.read_text())

    @unittest.skipUnless(HAS_SIGMA, "pySigma is only in the Sigma image")
    def test_the_rule_converts(self):
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.collection import SigmaCollection

        rule = SigmaCollection.from_yaml(RULE.read_text()).rules[0]
        backend = LuceneBackend(processing_pipeline=feeds.pipeline_for(target()))
        query = backend.convert_rule(rule)[0]
        self.assertIn("zeek.topics:", query)


if __name__ == "__main__":
    unittest.main()
