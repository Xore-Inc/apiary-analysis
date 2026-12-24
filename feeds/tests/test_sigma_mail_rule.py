#!/usr/bin/env python3
"""Our own mail rule travels with the feed code and reads the mail decoy's
envelope lines (APIARY#3489).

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

RULE = HERE.parent / "sigma-rules" / "smtp_address_command_substitution.yml"

HITS = (
    'rcpt to: <"a$(curl${ifs}probe.example.net)"@example.org>',
    "mail from:<`id`@example.org>",
    "rcpt to:<${run{id}}@example.org>",
)
NORMAL = (
    "mail from:<alice@example.org> size=1024",
    "rcpt to:<bob.o-neil+x$y@example.org>",
    "rcpt to:<bob@example.org> orcpt=rfc822;bob@example.org",
)


class Urf:
    """A host with no downloaded release."""

    def current_dir(self, *_):
        return None


class MailRuleTest(unittest.TestCase):
    def test_target_is_the_mail_decoy(self):
        targets = feeds.targets_for({"product": "apiary", "service": "smtp"})
        self.assertEqual(
            [(t["name"], t["filter"]) for t in targets],
            [("smtp", {"term": {"event.sensor": "mailoney"}})],
        )

    def test_the_rule_is_loaded_and_installed(self):
        rules = feeds.load_rules("/nonexistent", Urf())
        self.assertEqual(
            [(package, name, origin) for package, name, _, origin in rules],
            [("apiary_repo", RULE.name, "apiary/custom")],
        )
        installer = (HERE.parent / "install-upstream-feeds.sh").read_text()
        self.assertIn('"$here"/sigma-rules/*.yml', installer)

    def test_the_patterns_tell_an_injection_from_an_address(self):
        patterns = re.findall(r"^      - '(.+)'$", RULE.read_text(), re.M)
        self.assertTrue(patterns)
        for line in HITS:
            self.assertTrue(any(p in line for p in patterns), line)
        for line in NORMAL:
            self.assertFalse(any(p in line for p in patterns), line)

    @unittest.skipUnless(HAS_SIGMA, "pySigma is only in the Sigma image")
    def test_the_rule_converts_for_the_recorded_line(self):
        from sigma.backends.elasticsearch import LuceneBackend
        from sigma.collection import SigmaCollection

        rule = SigmaCollection.from_yaml(RULE.read_text()).rules[0]
        target = feeds.targets_for({"product": "apiary", "service": "smtp"})[0]
        backend = LuceneBackend(processing_pipeline=feeds.pipeline_for(target))
        query = backend.convert_rule(rule)[0]
        self.assertEqual(query, r"process.command_line:(*$\(* OR *$\{* OR *`*)")


if __name__ == "__main__":
    unittest.main()
