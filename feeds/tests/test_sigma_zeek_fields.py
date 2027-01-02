#!/usr/bin/env python3
"""Zeek's values lie in one flattened field, where a wildcard searches the whole
record and a regular expression matches nothing (#5128). The rules read copies
instead, and a rule that would still need such a search is refused.

The conversions need pySigma: tests/sigma.sh runs this file in the Sigma image."""

import argparse
import datetime as dt
import importlib.util
import json
import tempfile
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


feeds = load("sigma_feeds", HERE.parent / "sigma_feeds.py")
HAS_SIGMA = importlib.util.find_spec("sigma") is not None

RULE = """
title: t
id: 11111111-2222-3333-4444-555555555555
logsource: {%s}
detection:
  sel:
    %s
  condition: sel
level: high
"""


def convert(logsource, item):
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.collection import SigmaCollection

    rule = SigmaCollection.from_yaml(RULE % (logsource, item)).rules[0]
    source = {k: getattr(rule.logsource, k) for k in ("product", "category", "service")}
    target = feeds.targets_for(source)[0]
    return LuceneBackend(processing_pipeline=feeds.pipeline_for(target)).convert_rule(rule)[0]


@unittest.skipUnless(HAS_SIGMA, "pySigma is only in the Sigma image")
class ConversionTest(unittest.TestCase):
    def test_patterns_read_the_copies(self):
        for logsource, item, query in (
            ("category: proxy", "c-uri|contains: abc", "zeek_kw.uri:*abc*"),
            ("category: proxy", "cs-host|re: '.{150}'", "zeek_kw.host:/.*(.{150}).*/"),
            ("category: proxy", "cs-method: GET", "zeek_kw.method:GET"),
            ("category: dns", "query|endswith: .test", "zeek_kw.query:*.test"),
            ("product: zeek, service: smb_files", "name|endswith: .exe", "zeek_kw.name:*.exe"),
        ):
            with self.subTest(item=item):
                self.assertEqual(convert(logsource, item), query)

    def test_a_network_is_compared_with_an_address_field(self):
        query = convert("product: zeek, service: rdp", "id.orig_h|cidr: 10.0.0.0/8")
        self.assertTrue(query.startswith("zeek_kw.src_ip:"), query)

    def test_exact_values_still_read_the_record(self):
        x509 = "product: zeek, service: x509"
        self.assertEqual(
            convert(x509, "certificate.serial: 8BB00EE"), "zeek.certificate.serial:8BB00EE"
        )
        self.assertIn("zeek.san.dns", convert(x509, "san.dns: null"))

    def test_a_search_the_record_cannot_answer_is_refused(self):
        from sigma.exceptions import SigmaError

        for logsource, item in (
            ("product: zeek, service: x509", "certificate.subject|contains: abc"),
            ("product: zeek, service: x509", "certificate.subject|re: 'a.c'"),
            ("product: zeek, service: tunnel", "tunnel_host|cidr: 10.0.0.0/8"),
            ("category: proxy", "request_body_len|gt: 1000"),
        ):
            with self.subTest(item=item), self.assertRaisesRegex(SigmaError, "flattened"):
                convert(logsource, item)

    def test_a_refused_rule_is_quarantined_and_not_activated(self):
        rules = [("p", "r.yml", RULE % ("product: zeek, service: x509", "certificate.subject|re: 'a.c'"), "x")]  # fmt: skip
        with tempfile.TemporaryDirectory() as root, patch.object(feeds, "load_rules", lambda *_: rules):  # fmt: skip
            manifest = feeds.sigma_build(root)
            self.assertEqual((manifest["queries"], manifest["quarantined"]), (0, 1))
            left = next(Path(root).rglob("quarantine.jsonl")).read_text()
        self.assertIn("flattened", json.loads(left)["reason"])


class Es:
    """Answers like the cluster, from lists."""

    def __init__(self, events=(), detections=(), mapped=("zeek_kw.uri",)):
        self.events, self.detections, self.mapped = list(events), list(detections), mapped
        self.written = []

    def req(self, method, path, body=None, ndjson=None, timeout=0):
        if "_field_caps" in path:
            return {"fields": {f: {"wildcard": {}} for f in self.mapped}}
        if "_bulk" in path:
            self.written += [json.loads(line) for line in ndjson.splitlines()]
            return {}
        if "_delete_by_query" in path or method == "DELETE" or path == "/_search/scroll":
            return {}
        rows = self.detections if feeds.DETECTIONS_INDEX in urllib.parse.urlsplit(path).path else self.events  # fmt: skip
        ids = next((f["ids"]["values"] for f in body["query"]["bool"]["filter"] if "ids" in f), None)  # fmt: skip
        if ids is None:
            rows = [r for r in rows if r.get("match", True)]
        else:
            rows = [r for r in rows if r["_id"] in ids]
        return {"hits": {"hits": rows}, "_scroll_id": "s"}


QUERY = {
    "rule": {"id": "r1", "title": "t"},
    "target": "zeek-http",
    "index": "zeek-v1-*",
    "filter": feeds.zeek_filter("http"),
    "query": "zeek_kw.uri:*x*",
}


class RunTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        release = Path(tmp.name, "sigma/releases/v1")
        release.mkdir(parents=True)
        (release / "queries.json").write_text(json.dumps([QUERY] * 20))
        (release / "manifest.json").write_text(json.dumps({"version": "v1"}))
        (release.parents[1] / "current").symlink_to("releases/v1")

    def test_without_the_mapping_nothing_is_skipped_silently(self):
        report = feeds.sigma_run(self.root, Es(mapped=()))
        self.assertEqual(report["error_count"], 20)
        self.assertIn("not mapped: zeek_kw.uri", report["errors"][0]["error"])
        state = json.loads(Path(self.root, "sigma/run-state.json").read_text())
        self.assertEqual(state["behind"], {"r1|zeek-http": report["since"].replace("+00:00", "Z")})

    def test_only_events_with_the_copies_are_judged(self):
        self.assertIn({"range": {"zeek_kw.schema": {"gte": 2}}}, QUERY["filter"]["bool"]["filter"])

    def test_recheck_marks_what_no_longer_matches_and_adds_what_was_missed(self):
        def detection(event):
            hit = {"_index": "i", "_id": event}
            return {"_id": feeds.detection_id(QUERY, hit), "_source": {"event": {"index": "i", "id": event}}}  # fmt: skip

        events = [
            {"_index": "i", "_id": "yes"},
            {"_index": "i", "_id": "no", "match": False},
            {"_index": "i", "_id": "new"},
        ]
        for apply in (False, True):
            es = Es(events, [detection(e) for e in ("yes", "no", "gone")])
            with patch.object(feeds, "_urf") as urf:
                urf.return_value.active_release.return_value = ("", {"version": "v1"})
                urf.return_value.read_json.return_value = [QUERY]
                row = feeds.sigma_recheck(self.root, es, apply=apply)["rules"][0]
            counts = [row[k] for k in ("before", "kept", "withdrawn", "event_gone")]
            self.assertEqual(counts, [3, 1, 1, 1])
            self.assertEqual((row["events_matching"], row["added"]), (2, 1))
            stored = [w["index"]["_id"] for w in es.written if "index" in w]
            self.assertEqual(stored, [detection("new")["_id"]] if apply else [])
            marked = [w["update"]["_id"] for w in es.written if "update" in w]
            self.assertEqual(marked, [detection("no")["_id"]] if apply else [])

    def test_a_recheck_that_marks_is_logged_with_the_account_even_if_it_fails(self):
        def run(account, broken=False):
            def recheck(root, es, days, apply, changed):
                changed |= {"withdrawn": 3, "added": 1}
                if broken:
                    raise ValueError("marking failed")
                return {}

            a = argparse.Namespace(cmd="sigma-recheck", root=self.root, days=60, apply=True, account=account)  # fmt: skip
            with patch.object(feeds, "sigma_recheck", recheck), patch.object(feeds, "Es"), patch.object(feeds, "_urf"):  # fmt: skip
                return feeds.run(a)

        log = Path(self.root) / "sigma" / "actions.log"
        self.assertEqual(run(" "), 2)
        self.assertFalse(log.exists())
        self.assertEqual(run("someone"), 0)
        with self.assertRaises(ValueError):
            run("someone", broken=True)
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        self.assertEqual([r["result"] for r in rows], ["ok", "failed: ValueError: marking failed"])
        for row in rows:
            self.assertEqual((row["account"], row["action"]), ("someone", "sigma-recheck"))
            self.assertEqual(row["count"], {"withdrawn": 3, "added": 1})
            self.assertIn(feeds.DETECTIONS_INDEX, row["target"])


class Rules:
    """Searches per rule: refused while its name is in `down`, else `answers`."""

    def __init__(self):
        self.down, self.answers, self.since, self.stored = set(), {}, {}, {}

    def req(self, method, path, body=None, ndjson=None, timeout=0):
        if "_delete_by_query" in path:
            return {}
        if "_bulk" in path:
            items, lines = [], [json.loads(line) for line in ndjson.splitlines()]
            for action, doc in zip(lines[::2], lines[1::2], strict=True):
                op, meta = next(iter(action.items()))
                there = meta["_id"] in self.stored
                if op == "create" and there:
                    items.append({op: {"status": 409, "error": {"type": "version_conflict"}}})
                    continue
                self.stored[meta["_id"]] = doc
                items.append({op: {"status": 201}})
            return {"errors": False, "items": items}
        name = body["query"]["bool"]["filter"][1]["query_string"]["query"]
        self.since[name] = body["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"]
        if name in self.down:
            raise urllib.error.HTTPError(path, 500, "down", {}, None)
        return self.answers.get(name, {"hits": {"hits": []}})


class WindowTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        release = Path(tmp.name, "sigma/releases/v1")
        release.mkdir(parents=True)
        queries = [{"rule": {"id": n, "title": n}, "target": "t", "index": "i", "query": n} for n in ("a", "b")]  # fmt: skip
        (release / "queries.json").write_text(json.dumps(queries))
        (release / "manifest.json").write_text(json.dumps({"version": "v1"}))
        (release.parents[1] / "current").symlink_to("releases/v1")
        self.es = Rules()

    def run_at(self, minute):
        clock = dt.datetime(2027, 1, 2, 12, tzinfo=dt.UTC) + dt.timedelta(minutes=minute)

        class Clock(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return clock

        with patch.object(feeds.dt, "datetime", Clock):
            return feeds.sigma_run(self.root, self.es)

    def status(self):
        return json.loads(Path(self.root, "status/sigma-run.json").read_text())

    def test_a_failed_rule_searches_what_it_missed_and_holds_up_no_other(self):
        self.run_at(0)
        self.es.down = {"b"}
        first = self.run_at(15)
        missed = self.es.since["b"]
        self.assertEqual((first["error_count"], first["behind"]), (1, 1))
        self.assertEqual(self.status()["status"], "failed")
        self.run_at(30)
        self.assertEqual(self.es.since["b"], missed)
        self.assertGreater(self.es.since["a"], missed)
        self.es.down = set()
        self.assertEqual(self.run_at(45)["behind"], 0)
        self.assertEqual(self.es.since["b"], missed)
        self.assertEqual(self.status()["status"], "ok")
        self.run_at(60)
        self.assertEqual(self.es.since["b"], self.es.since["a"])

    def test_a_rule_that_never_works_goes_back_two_days_at_most(self):
        self.es.down = {"b"}
        self.run_at(0)
        self.run_at(5 * 1440)
        self.assertEqual(self.es.since["b"], "2027-01-05T11:59:00+00:00")
        self.assertEqual(self.status()["status"], "failed")
        self.assertIn("1 behind", self.status()["last_error"])

    def test_an_answer_from_some_shards_only_is_a_failure(self):
        self.es.answers["b"] = {"_shards": {"failed": 1}, "hits": {"hits": []}}
        self.assertEqual(self.run_at(0)["behind"], 1)

    def test_a_catch_up_with_a_full_page_goes_on_from_the_last_hit(self):
        self.es.down = {"b"}
        self.run_at(0)
        self.es.down = set()
        at = int(dt.datetime(2027, 1, 2, 11, tzinfo=dt.UTC).timestamp() * 1000)
        hit = {"_index": "i", "_id": "1", "_source": {"@timestamp": at}, "sort": [at]}
        self.es.answers["b"] = {"hits": {"hits": [hit]}}
        with patch.object(feeds, "MAX_HITS_PER_RULE", 1):
            self.assertEqual(self.run_at(15)["behind"], 1)
            self.run_at(30)
        self.assertEqual(self.es.since["b"], "2027-01-02T11:00:00+00:00")

    def test_detected_at_stays_the_first_time(self):
        hit = {"_index": "i", "_id": "1", "_source": {"@timestamp": "2027-01-02T11:58:00Z"}}
        self.es.answers["a"] = {"hits": {"hits": [hit]}}
        self.assertEqual(self.run_at(0)["stored"], 1)
        (doc,) = self.es.stored.values()
        doc["detected_at"] = "first"
        self.assertEqual(self.run_at(15)["stored"], 0)
        self.assertEqual([d["detected_at"] for d in self.es.stored.values()], ["first"])


if __name__ == "__main__":
    unittest.main()
