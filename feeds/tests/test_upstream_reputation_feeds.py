"""feeds/upstream-reputation-feeds.py (#4339 feeds-2): feed parsers, the lookup
rules (hashes, IPs and domains only; never the fleet, private ranges or our own
domains; cache, budget, backoff, rejected keys) and key handling."""

from __future__ import annotations

import email.utils
import http.client
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "urf2", ROOT / "feeds" / "upstream-reputation-feeds.py"
)
urf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(urf)
K = urf.K
# Never the host's own-address files (#4172).
urf.KEY_DIR = tempfile.mkdtemp(prefix="feeds-keys-")
# Without an own list nothing is looked up.
Path(urf.KEY_DIR, "feeds-own-ips").write_text("9.9.9.9\n")

OWN = urf.networks("203.0.113.9,9.9.9.9")[0]
SHA = "ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354"


def test_only_public_addresses_are_lookupable():
    assert urf.lookupable_ip("8.8.8.8", OWN)
    assert urf.lookupable_ip("2606:4700:4700::1111", OWN)
    for bad in (
        "10.1.2.3",
        "192.168.0.7",
        "172.16.5.5",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::5",
        "9.9.9.9",
        "203.0.113.5",
        "not-an-ip",
        "",
        "8.8.8.8/32",
    ):
        assert not urf.lookupable_ip(bad, OWN), bad


def test_hashes_and_domains_are_validated_and_own_domains_excluded():
    owns = {"fleet.example"}
    assert urf.lookupable("sha256", SHA, set(), owns)
    assert not urf.lookupable("sha256", SHA[:-1], set(), owns)
    assert not urf.lookupable(
        "sha256", SHA.upper(), set(), owns
    )  # callers lowercase; an unnormalised value is refused
    assert urf.lookupable("domain", "evil.example.net", set(), owns)
    assert not urf.lookupable("domain", "honeypot.fleet.example", set(), owns)
    assert not urf.lookupable("domain", "fleet.example", set(), owns)
    assert not urf.lookupable("domain", "printer.local", set(), owns)
    assert not urf.lookupable("domain", "1.2.3.4", set(), owns)
    assert not urf.lookupable(
        "url", "http://evil.example.net/x", set(), owns
    )  # URLs are never looked up
    assert not urf.lookupable("md5", "d41d8cd98f00b204e9800998ecf8427e", set(), owns)


def test_no_provider_has_a_write_or_submit_endpoint():
    """Every request the providers can build is a GET of a read endpoint."""
    banned = (
        "/scan",
        "/submit",
        "/upload",
        "analyze.php",
        "action=getfile",
        "/files?",
        "/urls",
        "/quick-scan",
        "/submit/",
    )
    for name, spec in urf.PROVIDERS.items():
        for itype in spec["types"]:
            value = {"ip": "8.8.8.8", "sha256": SHA, "domain": "evil.example.net"}[itype]
            url, headers = urf.prepared(name, itype, value, "k" * 16)
            assert url.startswith("https://"), (name, url)
            path = url.split("://", 1)[1].split("/", 1)[1]
            assert not any(b.lstrip("/") in path for b in banned), (name, url)
            assert "api.virustotal" not in url or "/api/v3/" in url
    url, _ = urf.prepared("virustotal", "sha256", SHA, "k" * 16)
    assert url.endswith("/files/" + SHA)
    url, _ = urf.prepared("urlscan", "ip", "8.8.8.8", "k" * 16)
    assert "/api/v1/search/" in url and "/scan" not in url
    try:
        urf.prepared("abuseipdb", "sha256", SHA, "k" * 16)
    except ValueError:
        pass
    else:
        raise AssertionError("abuseipdb must not accept a hash")


def test_parsers():
    assert urf.parse_iplist("# c\n1.2.3.4\n5.6.7.0/24 ; x\nbad\n2001:db8::1\n") == [
        {"type": "ip", "value": "1.2.3.4"},
        {"type": "cidr", "value": "5.6.7.0/24"},
        {"type": "ip", "value": "2001:db8::1"},
    ]
    rows = urf.parse_dshield("# x\n156.225.1.0\t156.225.1.255\t24\t309\tOCTL\tHK\ta@b\n")
    assert rows[0]["value"] == "156.225.1.0/24" and "attacks:309" in rows[0]["tags"]
    rows = urf.parse_spamhaus(
        '{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}\n{"type":"metadata","copyright":"x"}\n; c\n2.26.75.0/24 ; SBL698389\n'
    )
    assert [r["value"] for r in rows] == ["1.10.16.0/20", "2.26.75.0/24"]
    rows = urf.parse_feodo(
        json.dumps(
            [
                {
                    "ip_address": "162.243.103.246",
                    "port": 8080,
                    "status": "offline",
                    "malware": "Emotet",
                    "first_seen": "2022-06-04 21:24:53",
                    "last_online": "2026-03-07",
                }
            ]
        )
    )
    assert rows[0]["malware"] == "Emotet" and rows[0]["type"] == "ip"
    ja3 = "# c\nb386946a5a44d1ddcc843bc75336dfce,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex\n"
    certs = "# c\n2026-12-02 10:33:06,50651a66977ae38a8f2c99440d2d80d11f691eb4,PureRAT C&C\n"
    ips = "# c\n2025-01-03 11:30:00,5.6.7.8,443\n"
    rows = urf.parse_sslbl(ja3, certs, ips)
    assert {r["type"] for r in rows} == {"ja3", "cert_sha1", "ip"}
    rows = urf.parse_openphish(
        "https://a.evil.example/p/1\nhttps://a.evil.example/p/2\nhttp://1.2.3.4/x\nnot a url\n"
    )
    assert [r["type"] for r in rows] == ["url", "url", "domain", "url"] or sorted(
        r["type"] for r in rows
    ).count("domain") == 1


def test_misp_event_rows_link_the_event_as_a_pulse():
    event = {
        "Event": {
            "uuid": "u-1",
            "info": "Campaign X",
            "date": "2026-11-01",
            "Orgc": {"name": "ORG"},
            "Tag": [{"name": "tlp:white"}, {"name": "type:OSINT"}],
            "Attribute": [
                {
                    "type": "ip-dst",
                    "value": "5.6.7.8",
                    "to_ids": True,
                    "category": "Network activity",
                },
                {"type": "ip-dst", "value": "5.6.7.9", "to_ids": False},
                {"type": "sha256", "value": SHA.upper(), "to_ids": True},
                {"type": "filename", "value": "a.dll", "to_ids": True},
            ],
            "Object": [
                {"Attribute": [{"type": "domain", "value": "Evil.Example.NET", "to_ids": True}]}
            ],
        }
    }
    rows = urf.misp_rows(event, "https://feed.example/")
    kinds = {(r["type"], r["value"]) for r in rows}
    assert kinds == {("ip", "5.6.7.8"), ("sha256", SHA), ("domain", "evil.example.net")}
    assert all(
        r["pulse_id"] == "u-1"
        and r["pulse_name"] == "Campaign X"
        and r["pulse_url"] == "https://feed.example/u-1.json"
        for r in rows
    )
    assert "tlp:white" not in rows[0]["tags"]


def test_feed_rows_covering_private_space_or_the_fleet_are_dropped():
    assert urf.private_overlap({"type": "cidr", "value": "10.0.0.0/8"}, set())
    assert urf.private_overlap({"type": "cidr", "value": "0.0.0.0/8"}, set())
    assert urf.private_overlap({"type": "ip", "value": "192.168.1.1"}, set())
    assert urf.private_overlap({"type": "cidr", "value": "203.0.113.0/24"}, set())
    assert urf.private_overlap({"type": "cidr", "value": "9.9.8.0/22"}, OWN)
    assert urf.private_overlap({"type": "ip", "value": "9.9.9.9"}, OWN)
    assert not urf.private_overlap({"type": "cidr", "value": "1.10.16.0/20"}, OWN)
    assert not urf.private_overlap({"type": "sha256", "value": SHA}, OWN)


def test_index_fields_type_every_matchable_indicator():
    f = K.ioc_index_fields
    assert f({"type": "ip", "value": "1.2.3.4"}) == {"network": "1.2.3.4/32"}
    assert f({"type": "ip:port", "value": "1.2.3.4:443"}) == {"network": "1.2.3.4/32"}
    assert f({"type": "cidr", "value": "5.6.7.0/24"}) == {"network": "5.6.7.0/24"}
    assert f({"type": "sha256", "value": SHA.upper()}) == {"sha256": SHA}
    assert f({"type": "url", "value": "https://A.Evil.example/x"}) == {"domain": "a.evil.example"}
    assert f({"type": "url", "value": "http://1.2.3.4/x"}) == {}
    assert f({"type": "url", "value": "http://[bad/x"}) == {}, (
        "a malformed captured URL must not fail the load"
    )
    assert f({"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"}) == {}
    docs = dict(
        K.ioc_docs([{"type": "ip", "value": "1.2.3.4", "verdict": "suspicious"}], "cins-army", "v1")
    )
    (doc,) = docs.values()
    assert (
        doc["verdict"] == "suspicious"
        and doc["source"] == "cins-army"
        and doc["ioc_version"] == "v1"
        and doc["network"] == "1.2.3.4/32"
    )


def test_keys_are_read_as_one_token_and_never_echoed():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x-api-key"
        p.write_text("abcDEF123456\n")
        p.chmod(stat.S_IRUSR | stat.S_IWUSR)
        assert urf.read_key("x-api-key", d) == "abcDEF123456"
        p.write_text("two words here\n")
        assert urf.read_key("x-api-key", d) is None
        p.write_text("abcdefgh\r\nX-Evil: 1\n")
        assert urf.read_key("x-api-key", d) is None
        assert urf.read_key("absent", d) is None
        p.write_text("abcDEF123456\n")
        assert urf.key_fingerprint("x-api-key", d) and "abcDEF" not in urf.key_fingerprint(
            "x-api-key", d
        )


class Fake:
    """Replaces urf.http: records every request, answers from `script`."""

    def __init__(self, script):
        self.script, self.calls = script, []

    def __call__(self, url, headers=None, timeout=60, keyed=False, data=None, limit=0):
        self.calls.append((url, dict(headers or {}), data))
        status, body, hdr = self.script(url, len(self.calls))
        return urf.Resp(
            status, hdr, json.dumps(body).encode() if not isinstance(body, bytes) else body
        )


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def run_pass(root, key_dir, cands, fake, clock, only=None, max_seconds=3600):
    old = urf.http
    urf.http = fake
    try:
        cpath = os.path.join(root, "cands.json")
        Path(cpath).write_text(json.dumps({"candidates": cands}))
        return urf.lookup_pass(
            root, cpath, max_seconds, only, key_dir, sleep=clock.sleep, clock=clock
        )
    finally:
        urf.http = old


def keydir(d, **names):
    kd = Path(d) / "keys"
    kd.mkdir(exist_ok=True)
    for n, v in names.items():
        (kd / n).write_text(v + "\n")
    return str(kd)


def test_a_pass_looks_up_only_allowed_indicators_caches_and_never_sends_a_secret_in_the_url():
    clock = Clock()
    cands = [
        {"type": "ip", "value": "8.8.4.4", "priority": 5},
        {"type": "ip", "value": "10.0.0.5", "priority": 99},
        {"type": "ip", "value": "203.0.113.9", "priority": 99},
        {"type": "sha256", "value": SHA, "priority": 1},
        {"type": "domain", "value": "evil.example.net", "priority": 1},
        {"type": "url", "value": "http://evil.example.net/a", "priority": 100},
    ]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(
            d,
            **{
                "abuseipdb-api-key": "ABUSE-KEY-0001",
                "virustotal-api-key": "VT-KEY-000002",
                "malshare-api-key": "MALSHARE-KEY-3",
            },
        )

        def script(url, n):
            host = urlsplit(url).hostname
            if host == "api.abuseipdb.com":
                return (
                    200,
                    {
                        "data": {
                            "abuseConfidenceScore": 90,
                            "totalReports": 12,
                            "numDistinctUsers": 4,
                            "isWhitelisted": False,
                        }
                    },
                    {"x-ratelimit-remaining": "499"},
                )
            if host == "www.virustotal.com" and "/files/" in url:
                return (
                    200,
                    {
                        "data": {
                            "attributes": {
                                "last_analysis_stats": {
                                    "malicious": 40,
                                    "suspicious": 0,
                                    "harmless": 0,
                                    "undetected": 20,
                                },
                                "tags": ["peexe"],
                            }
                        }
                    },
                    {},
                )
            if host == "www.virustotal.com" and url.endswith("/overall_quotas"):
                return 200, _allowance(10), {}
            if host == "malshare.com":
                return 200, {"SHA256": SHA, "F_TYPE": "PE32", "SOURCES": ["a"]}, {}
            if host == "internetdb.shodan.io":
                return (
                    200,
                    {
                        "ports": [22, 80],
                        "tags": ["scanner"],
                        "vulns": ["CVE-2021-44228"],
                        "hostnames": [],
                        "cpes": [],
                    },
                    {},
                )
            raise AssertionError("unexpected provider call " + url.split("?")[0])

        fake = Fake(script)
        root = os.path.join(d, "k")
        os.makedirs(root)
        rep = run_pass(
            root, kd, cands, fake, clock, only={"abuseipdb", "virustotal", "malshare", "internetdb"}
        )
        urls = [c[0] for c in fake.calls]
        joined = " ".join(urls)
        assert "10.0.0.5" not in joined and "203.0.113.9" not in joined, (
            "fleet / private addresses are never sent"
        )
        assert "evil.example.net/a" not in joined and "http%3A" not in joined, "URLs are never sent"
        assert not any("scan" in u for u in urls)
        paths = [urlsplit(u).path for u in urls]
        assert "/api/v3/files/" + SHA in paths
        assert not any("ip_addresses" in p or "/domains/" in p for p in paths), (
            "VirusTotal is asked about files only"
        )
        assert any(
            urlsplit(u).hostname == "malshare.com" and "action=details" in u and SHA in u
            for u in urls
        ) and not any("getfile" in u for u in urls)
        assert all(c[2] is None for c in fake.calls), "every call is a GET, no body"
        # VirusTotal's allowance endpoint names the account by its key; no
        # other request carries one in its URL.
        keyless = [u for u in urls if not u.endswith("/overall_quotas")]
        assert len(urls) - len(keyless) == 1
        for secret in ("ABUSE-KEY-0001", "VT-KEY-000002"):
            assert not any(secret in u for u in keyless), "keys travel in headers, not URLs"
        assert any("ABUSE-KEY-0001" in v for c in fake.calls for v in c[1].values())
        dump = (
            json.dumps(rep)
            + "".join(Path(root, "status", f).read_text() for f in os.listdir(Path(root, "status")))
            + "".join(
                Path(root, "reputation", "export", f).read_text()
                for f in os.listdir(Path(root, "reputation", "export"))
            )
        )
        for secret in ("ABUSE-KEY-0001", "VT-KEY-000002", "MALSHARE-KEY-3"):
            assert secret not in dump, "no key in a report, status file or export"
        # results are normalised and exported with their source and version
        rows = [
            json.loads(ln)
            for ln in Path(root, "reputation", "export", "abuseipdb.jsonl").read_text().splitlines()
        ]
        assert (
            rows[0]["indicator"] == "8.8.4.4"
            and rows[0]["verdict"] == "malicious"
            and rows[0]["source"] == "abuseipdb"
            and rows[0]["source_version"] == "v2"
        )
        # cache: a second pass looks nothing up again
        n_before = len(fake.calls)
        run_pass(
            root, kd, cands, fake, clock, only={"abuseipdb", "virustotal", "malshare", "internetdb"}
        )
        assert len(fake.calls) == n_before
        # quota and counts reach the status file the freshness panel reads
        st = json.loads(Path(root, "status", "abuseipdb.json").read_text())
        assert (
            st["kind"] == "lookup"
            and st["status"] == "ok"
            and st["quota"]["used"] == 1
            and st["quota"]["limit"] == 500
            and st["counts"]["cached"] == 1
        )
        assert (
            st["stale_after_hours"] == urf.LOOKUP_STALE_HOURS
            and st["licence"]["name"]
            and st["version"] == "v2"
            and st["synced_at"]
        )


def test_budget_backoff_and_rejected_keys():
    clock = Clock()
    cands = [{"type": "ip", "value": f"8.8.{i}.{i}", "priority": 100 - i} for i in range(1, 30)]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(
            d,
            **{
                "abuseipdb-api-key": "ABUSE-KEY-0001",
                "crowdsec-api-key": "CROWD-KEY-0002",
                "greynoise-api-key": "GREY-KEY-00003",
            },
        )
        root = os.path.join(d, "k")
        os.makedirs(root)
        saved = dict(urf.PROVIDERS["abuseipdb"])
        urf.PROVIDERS["abuseipdb"]["limit"] = 3
        try:
            fake = Fake(
                lambda url, n: (
                    200,
                    {"data": {"abuseConfidenceScore": 1, "totalReports": 0, "numDistinctUsers": 0}},
                    {},
                )
            )
            run_pass(root, kd, cands, fake, clock, only={"abuseipdb"})
            assert len(fake.calls) == 3, "the daily budget is a hard stop"
            # next pass the same UTC day: nothing more
            run_pass(root, kd, cands, fake, clock, only={"abuseipdb"})
            assert len(fake.calls) == 3
            clock.t += 86400
            run_pass(root, kd, cands, fake, clock, only={"abuseipdb"})
            assert len(fake.calls) == 6
        finally:
            urf.PROVIDERS["abuseipdb"].update(saved)
        # 429 -> exponential backoff, honouring Retry-After, no hammering
        fake = Fake(lambda url, n: (429, {"message": "slow"}, {"retry-after": "7200"}))
        run_pass(root, kd, cands, fake, clock, only={"crowdsec"})
        assert len(fake.calls) == 1, (
            "a rate-limited provider is left alone for the rest of the pass"
        )
        st = json.loads(Path(root, "status", "crowdsec.json").read_text())
        assert st["quota"]["backoff_until"]
        # 401 -> the key is rejected, and not retried until the key file changes
        fake = Fake(lambda url, n: (401, {"message": "bad key"}, {}))
        run_pass(root, kd, cands, fake, clock, only={"greynoise"})
        assert len(fake.calls) == 1
        st = json.loads(Path(root, "status", "greynoise.json").read_text())
        assert (
            st["status"] == "failed"
            and "rejected" in st["last_error"]
            and "GREY-KEY" not in json.dumps(st)
        )
        run_pass(root, kd, cands, fake, clock, only={"greynoise"})
        assert len(fake.calls) == 1
        (Path(kd) / "greynoise-api-key").write_text("GREY-KEY-NEWONE\n")
        os.utime(Path(kd) / "greynoise-api-key", (clock.t + 5, clock.t + 5))
        fake2 = Fake(lambda url, n: (404, {"message": "IP not observed"}, {}))
        run_pass(root, kd, cands, fake2, clock, only={"greynoise"})
        assert fake2.calls, "a new key file is tried again"


def test_a_monthly_budget_is_spread_over_days_and_a_spent_one_is_not_a_failure():
    # #4468: crowdsec's free key is 120 lookups a month. 25/day spent it in five
    # days, then every attempt drew a 429 and the freshness alarm called it failed.
    assert urf.PROVIDERS["crowdsec"]["window"] == "month"
    assert urf.PROVIDERS["crowdsec"]["limit"] < 120
    clock = Clock()
    cands = [{"type": "ip", "value": f"8.8.{i}.{i}", "priority": 100 - i} for i in range(1, 40)]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"crowdsec-api-key": "CROWD-KEY-0002"})
        root = os.path.join(d, "k")
        os.makedirs(root)
        saved = dict(urf.PROVIDERS["crowdsec"])
        urf.PROVIDERS["crowdsec"].update(limit=6, day_cap=2, interval=0.0)
        try:
            ok = Fake(lambda url, n: (404, {"message": "IP not observed"}, {}))
            run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 2, "the day cap spreads the month"
            run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 2
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["status"] == "ok" and st["quota"]["day_cap"] == 2
            for _ in range(2):  # days 2 and 3 of the month
                clock.t += 86400
                run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 6, "the month's budget is a hard stop"
            clock.t += 86400
            run_pass(root, kd, cands, ok, clock, only={"crowdsec"})
            assert len(ok.calls) == 6
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["quota"]["used"] == 6 and st["quota"]["remaining"] == 0
            assert st["status"] in ("ok", "unchanged") and st["status"] != "failed"
        finally:
            urf.PROVIDERS["crowdsec"].update(saved)


def test_repeated_429_on_a_spent_budget_is_unchanged_not_failed_but_other_429s_still_are():
    clock = Clock()
    cands = [{"type": "ip", "value": f"8.8.{i}.{i}", "priority": 100 - i} for i in range(1, 10)]
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"crowdsec-api-key": "CROWD-KEY-0002"})
        root = os.path.join(d, "k")
        os.makedirs(root)
        saved = dict(urf.PROVIDERS["crowdsec"])
        urf.PROVIDERS["crowdsec"].update(limit=1000, day_cap=None, interval=0.0)
        try:
            rate = Fake(lambda url, n: (429, {"message": "slow"}, {"retry-after": "30"}))
            for _ in range(4):
                run_pass(root, kd, cands, rate, clock, only={"crowdsec"}, max_seconds=5)
                clock.t += 60
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["status"] == "failed", "429s with budget left are a real failure"
            # the same 429s once the provider's month is used up: not a failure
            db = urf.open_db(root)
            db.execute(
                "INSERT OR REPLACE INTO usage(source, day, n) VALUES('crowdsec', ?, 5000)",
                (urf.day_of(clock.t),),
            )
            db.commit()
            run_pass(root, kd, cands, rate, clock, only={"crowdsec"}, max_seconds=5)
            st = json.loads(Path(root, "status", "crowdsec.json").read_text())
            assert st["status"] == "unchanged" and "quota used up" in st["last_error"]
            assert "lookups resume" in st["last_error"] and st["synced_at"]
        finally:
            urf.PROVIDERS["crowdsec"].update(saved)


def test_a_provider_that_refuses_for_longer_than_an_answer_lasts_is_not_healthy():
    # #100: Pulsedive refused every lookup for ten days (HTTP 429, six hours'
    # back-off each time) and its row said "unchanged" all along.
    spec = urf.PROVIDERS["pulsedive"]
    assert (spec["window"], spec["day_cap"] * 30 <= spec["limit"] < 500) == ("month", True)
    clock = Clock()
    refuse = Fake(lambda url, n: (429, {"error": "limit"}, {"retry-after": "21600"}))
    answer = Fake(lambda url, n: (404, {"error": "Indicator not found."}, {}))
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"pulsedrive-api-key": "PULSE-KEY-0003"})
        root = os.path.join(d, "k")
        os.makedirs(root)

        def day(fake, n):
            """One day of passes with work waiting; the row at its end."""
            cands = [{"type": "ip", "value": f"8.9.{n}.{i}", "priority": i} for i in range(1, 30)]
            for _ in range(4):
                run_pass(root, kd, cands, fake, clock, only={"pulsedive"}, max_seconds=100)
                clock.t += 6 * 3600 + 60
            return json.loads(Path(root, "status", "pulsedive.json").read_text())

        first = day(answer, 0)
        assert first["status"] == "ok" and first["last_answer_at"]
        rows = [day(refuse, n) for n in range(1, 10)]
        assert "failed" not in [r["status"] for r in rows[:6]], "an answer is good for 7 days"
        assert rows[-1]["status"] == "failed"
        assert rows[-1]["last_error"].startswith(f"no answer since {first['last_answer_at']}")
        # A miss is an answer: the clock starts again.
        again = day(answer, 10)
        assert again["status"] == "ok" and again["last_answer_at"] > first["last_answer_at"]


def test_our_own_spent_budget_and_an_idle_provider_are_not_silence():
    spec = {"ttl": 7 * 86400}
    st = {"fails": 5, "last_ok": 1000.0, "last_error": "rate limited"}
    late = 1000.0 + 8 * 86400
    assert urf.not_answering(st, spec, {"remaining": 3}, 1, late)
    assert not urf.not_answering(st, spec, {"remaining": 0}, 1, late)
    assert not urf.not_answering(st, spec, {"remaining": 3}, 0, late)
    assert not urf.not_answering({**st, "fails": 0}, spec, {"remaining": 3}, 1, late)
    assert "never" in urf.not_answering({**st, "last_ok": 0}, spec, {"remaining": 3}, 1, late)


def test_missing_key_is_disabled_not_failed():
    clock = Clock()
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d)
        root = os.path.join(d, "k")
        os.makedirs(root)
        fake = Fake(lambda url, n: (200, {}, {}))
        run_pass(
            root, kd, [{"type": "ip", "value": "8.8.4.4", "priority": 1}], fake, clock, only={"otx"}
        )
        assert not fake.calls
        assert json.loads(Path(root, "status", "otx.json").read_text())["status"] == "disabled"


def test_validate_reports_each_key_without_printing_it():
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001", "otx-missing": "x"})
        seen = []

        def script(url, n):
            seen.append(url)
            return 401, {}, {}

        old = urf.http
        urf.http = Fake(script)
        try:
            row = urf.validate_one("abuseipdb", kd)
            assert row["result"] == "invalid" and "ABUSE" not in json.dumps(row)
            assert urf.validate_one("otx", kd)["result"] == "missing"
            assert urf.validate_one("internetdb", kd)["result"] == "no-key-needed"
            urf.http = Fake(lambda url, n: (429, {}, {"retry-after": "60"}))
            assert urf.validate_one("abuseipdb", kd)["result"] == "rate-limited"
            urf.http = Fake(lambda url, n: (200, {"data": {}}, {}))
            assert urf.validate_one("abuseipdb", kd)["result"] == "valid"
        finally:
            urf.http = old
        assert all(urlsplit(u).hostname == "api.abuseipdb.com" and "ABUSE" not in u for u in seen)


def test_an_answer_carries_the_providers_own_dates_and_never_ours():
    def j(o):
        return urf.Resp(200, {}, json.dumps(o).encode())

    abuse = {"data": {"abuseConfidenceScore": 90, "lastReportedAt": "2026-12-20T10:00:00+02:00"}}
    assert urf.p_abuseipdb("ip", "192.0.2.1", j(abuse))["seen_at"] == "2026-12-20T08:00:00Z"
    noise = {"noise": True, "classification": "malicious", "last_seen": "2026-12-19"}
    assert urf.p_greynoise("ip", "192.0.2.1", j(noise))["seen_at"] == "2026-12-19T00:00:00Z"
    # A pulse is published, which says nothing about when the indicator was at work.
    pulses = [{"id": "1", "created": "2026-11-01T00:00:00.1"}, {"id": "2", "created": "2026-12-01"}]
    otx = urf.p_otx("ip", "192.0.2.1", j({"pulse_info": {"count": 2, "pulses": pulses}}))
    assert (otx["seen_at"], otx["published_at"]) == ("", "2026-12-01T00:00:00Z")
    for bad in (None, "", "yesterday", 5, "2999-01-01", "0001-01-01T00:00:00"):
        assert urf.provider_time(bad) == "", bad


def test_a_stored_answer_keeps_the_version_it_was_fetched_with(monkeypatch):
    clock = Clock()

    def script(url, n):
        return 200, {"data": {"abuseConfidenceScore": 90, "lastReportedAt": "2026-12-20"}}, {}

    def exported(d):
        path = Path(d) / "reputation" / "export" / "abuseipdb.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()]

    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
        cands = [{"type": "ip", "value": "8.8.4.4", "priority": 5}]
        run_pass(d, kd, cands, Fake(script), clock, ["abuseipdb"])
        (before,) = exported(d)
        assert before["source_version"] == urf.PROVIDERS["abuseipdb"]["api"]
        assert (before["seen_at"], before["published_at"]) == ("2026-12-20T00:00:00Z", "")
        monkeypatch.setitem(urf.PROVIDERS["abuseipdb"], "api", "v99")
        db = urf.open_db(d)
        urf.export_cache(d, db, clock())
        assert exported(d) == [before]
        # One stored before versions were kept has none, never today's.
        doc = json.loads(db.execute("SELECT doc FROM cache").fetchone()[0])
        del doc["source_version"]
        db.execute("UPDATE cache SET doc=?", (json.dumps(doc),))
        urf.export_cache(d, db, clock())
        assert exported(d)[0]["source_version"] == ""
        db.close()


class LoadEs:
    """Records every request; `missing` indices answer 404."""

    def __init__(self, missing=()):
        self.calls, self.docs, self.missing = [], [], missing

    def req(self, method, path, body=None, **kw):
        if any(path.startswith(f"/{index}/") for index in self.missing):
            raise urf.urllib.error.HTTPError(path, 404, "missing", {}, None)
        self.calls.append((path.split("?")[0], body))
        return {}

    def bulk(self, index, docs, batch=2000):
        docs = [doc for _, doc in docs]
        self.docs += docs
        return len(docs)


def load_feeds(es, *sources):
    with tempfile.TemporaryDirectory() as d:
        for source in sources:
            sdir, vdir = K.version_dir(d, source, "v2")
            rows = [{"type": "ip", "value": "192.0.2.1"}]
            Path(vdir, "iocs.json").write_text(json.dumps(rows))
            K.write_manifest(d, vdir, {"source": source, "version": "v2"})
            K.switch_current(sdir, "v2")
        return urf.load(d, es, "feeds")


def test_only_a_maintained_list_withdraws_and_its_rows_are_copied_before_they_go():
    es = LoadEs()
    load_feeds(es, "spamhaus-drop", "blocklist-de", "misp-circl")
    copies = [body for path, body in es.calls if path == "/_reindex"]
    assert len(copies) == 1, "a list that drops rows by age withdraws nothing"
    assert copies[0]["dest"] == {"index": urf.ENDED_INDEX}
    gone = copies[0]["source"]["query"]
    assert gone["bool"]["filter"] == [{"term": {"source": "spamhaus-drop"}}]
    assert gone["bool"]["must_not"] == [{"term": {"ioc_version": "v2"}}]
    # Copied first, then deleted, and exactly the same rows.
    paths = [path for path, _ in es.calls]
    deleted = paths.index(f"/{urf.IOC_INDEX}/_delete_by_query", paths.index("/_reindex"))
    assert es.calls[deleted][1] == {"query": gone}
    assert [d["source"] for d in es.docs if d.get("maintained")] == ["spamhaus-drop"]


def test_without_the_index_for_ended_rows_the_load_goes_on_and_copies_nothing():
    es = LoadEs(missing=(urf.ENDED_INDEX,))
    report = load_feeds(es, "spamhaus-drop")
    assert urf.ENDED_INDEX in report["spamhaus-drop"]["ended"]
    paths = [path for path, _ in es.calls]
    assert "/_reindex" not in paths
    assert f"/{urf.IOC_INDEX}/_delete_by_query" in paths


def test_provider_parsers_map_to_the_four_verdicts():
    R = urf.Resp

    def j(o, s=200):
        return R(s, {}, json.dumps(o).encode())

    assert (
        urf.p_greynoise(
            "ip", "1.2.3.4", j({"noise": True, "riot": False, "classification": "malicious"})
        )["verdict"]
        == "malicious"
    )
    assert (
        urf.p_greynoise(
            "ip",
            "1.2.3.4",
            j({"noise": False, "riot": True, "classification": "benign", "name": "Google"}),
        )["verdict"]
        == "benign"
    )
    assert urf.p_greynoise("ip", "1.2.3.4", j({}, 404))["found"] is False
    assert (
        urf.p_virustotal(
            "sha256",
            SHA,
            j(
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 0}
                        }
                    }
                }
            ),
        )["verdict"]
        == "suspicious"
    )
    assert (
        urf.p_virustotal(
            "ip",
            "1.2.3.4",
            j(
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}
                        }
                    }
                }
            ),
        )["verdict"]
        == "benign"
    )
    otx = urf.p_otx(
        "ip",
        "1.2.3.4",
        j(
            {
                "pulse_info": {
                    "count": 2,
                    "pulses": [
                        {
                            "id": "p1",
                            "name": "Campaign",
                            "tags": ["rat"],
                            "malware_families": ["Emotet"],
                        }
                    ],
                }
            }
        ),
    )
    assert (
        otx["verdict"] == "suspicious"
        and otx["pulses"][0]["id"] == "p1"
        and "Emotet" in otx["malware"]
    )
    assert (
        urf.p_crowdsec(
            "ip",
            "1.2.3.4",
            j(
                {
                    "reputation": "malicious",
                    "scores": {"overall": {"total": 4}},
                    "behaviors": [{"label": "SSH Bruteforce"}],
                }
            ),
        )["verdict"]
        == "malicious"
    )
    assert (
        urf.p_pulsedive("ip", "1.2.3.4", j({"risk": "high", "threats": [{"name": "Mirai"}]}))[
            "verdict"
        ]
        == "malicious"
    )
    assert (
        urf.p_internetdb("ip", "1.2.3.4", j({"ports": [22], "tags": ["malware"], "vulns": []}))[
            "verdict"
        ]
        == "malicious"
    )
    assert (
        urf.p_hybrid(
            "sha256", SHA, j({"verdict": "malicious", "threat_score": 100, "vx_family": "Wanna"})
        )["verdict"]
        == "malicious"
    )
    assert urf.p_hybrid("sha256", SHA, j({}, 404))["found"] is False
    # A score the service does not send is left out of the sentence; 0 is a score.
    clean = {"verdict": "no specific threat"}
    for answer, end in (
        (clean, "'no specific threat'"),
        ({**clean, "threat_score": None}, "'no specific threat'"),
        ({**clean, "threat_score": 0}, "'no specific threat', threat score 0"),
        ({**clean, "threat_score": 42}, "'no specific threat', threat score 42"),
    ):
        got = urf.p_hybrid("sha256", SHA, j(answer))
        assert got["summary"] == f"Hybrid Analysis verdict {end}"
        assert got["verdict"] == "benign"
        assert got["score"] == got["details"]["threat_score"] == answer.get("threat_score")
    assert (
        urf.p_malshare("sha256", SHA, j({"SHA256": SHA, "F_TYPE": "PE32"}))["verdict"]
        == "malicious"
    )
    assert (
        urf.p_urlscan(
            "ip",
            "1.2.3.4",
            j({"total": 2, "results": [{"verdicts": {"overall": {"malicious": True}}}]}),
        )["verdict"]
        == "malicious"
    )
    assert (
        urf.p_abuseipdb("ip", "1.2.3.4", j({"data": {"abuseConfidenceScore": 30}}))["verdict"]
        == "suspicious"
    )


def test_malshare_unknown_user_is_a_rejected_key():
    r = urf.Resp(400, {}, b"User specified in `api_key` GET variable does not exist")
    assert urf.rejected_key("malshare", r)
    assert not urf.rejected_key("otx", r)
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"malshare-api-key": "MALSHARE-KEY-3"})
        old = urf.http
        urf.http = Fake(
            lambda url, n: (400, b"User specified in `api_key` GET variable does not exist", {})
        )
        try:
            assert urf.validate_one("malshare", kd)["result"] == "invalid"
        finally:
            urf.http = old


def test_a_feed_download_retries_a_stall_or_a_5xx_but_not_a_4xx():
    """#4632: one 300 s read timeout on drop_v4.json cost spamhaus-drop the day and
    tripped the freshness alarm. A feed download is retried within the run."""
    pauses: list[float] = []
    old_http, old_sleep = urf.http, urf._sleep
    urf._sleep = pauses.append
    try:
        answers = iter([OSError("TimeoutError"), urf.Resp(502, {}, b""), urf.Resp(200, {}, b"ok")])

        def flaky(url, headers=None, timeout=60, keyed=False, data=None, limit=0):
            a = next(answers)
            if isinstance(a, Exception):
                raise a
            return a

        urf.http = flaky
        r = urf.http_feed("https://www.spamhaus.org/drop/drop_v4.json")
        assert r.status == 200 and r.body == b"ok"
        assert pauses == [urf.FEED_RETRY_PAUSE_S, 2 * urf.FEED_RETRY_PAUSE_S]

        # A 404 is not transient: returned at once, no pause.
        pauses.clear()
        urf.http = lambda *a, **k: urf.Resp(404, {}, b"")
        assert urf.http_feed("https://www.spamhaus.org/drop/drop_v4.json").status == 404
        assert pauses == []

        # Every attempt stalls: the last transport error is raised after
        # FEED_ATTEMPTS tries, and its text still carries no URL.
        calls = []

        def stall(url, **k):
            calls.append(url)
            raise OSError("TimeoutError")

        urf.http = stall
        try:
            urf.http_feed("https://www.spamhaus.org/drop/drop_v4.json")
            raise AssertionError("expected OSError")
        except OSError as e:
            assert "spamhaus" not in str(e)
        assert len(calls) == urf.FEED_ATTEMPTS
    finally:
        urf.http, urf._sleep = old_http, old_sleep


def test_a_feed_body_cut_off_midway_is_retried(monkeypatch):
    """#74: IncompleteRead is not an OSError and escaped the retry."""

    class Body(io.BytesIO):
        status, headers = 200, {}

        def __init__(self, cut):
            super().__init__(b"ok")
            self.cut = cut

        def read(self, *a):
            if self.cut:
                raise http.client.IncompleteRead(b"o", 1)
            return super().read(*a)

    bodies = iter([Body(True), Body(False)])

    class Opener:
        def open(self, req, data=None, timeout=None):
            return next(bodies)

    pauses: list[float] = []
    monkeypatch.setattr(urf, "_sleep", pauses.append)
    monkeypatch.setattr(urf.K, "_OPENER", Opener())
    assert urf.http_feed("https://www.spamhaus.org/drop/drop_v4.json").body == b"ok"
    assert pauses == [urf.FEED_RETRY_PAUSE_S]


def _ips(start, count, priority):
    return [{"type": "ip", "value": f"8.8.{start}.{i}", "priority": priority} for i in range(count)]


def _found_nothing():
    return Fake(lambda url, n: (404, {}, {}))


def _asked(fake):
    return [urlsplit(url).query.split("ipAddress=")[1].split("&")[0] for url, _, _ in fake.calls]


def test_a_share_of_the_budget_goes_to_the_longest_waiting_and_either_order_borrows():
    # APIARY#4657: by priority alone a quiet address is never reached while busy
    # ones keep arriving.
    saved = dict(urf.PROVIDERS["abuseipdb"])
    urf.PROVIDERS["abuseipdb"].update(limit=10, interval=0.0)
    try:
        for share, quiet in (("0", 0), ("0.2", 2), ("1", 10)):
            clock = Clock()
            with tempfile.TemporaryDirectory() as d:
                kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
                db = urf.open_db(d)
                urf.enqueue(db, _ips(1, 20, 1), clock.t - 3600, set(), set(), {"abuseipdb"})
                urf.enqueue(db, _ips(2, 20, 100), clock.t, set(), set(), {"abuseipdb"})
                db.close()
                fake = _found_nothing()
                urf.http, old = fake, urf.http
                try:
                    urf.lookup_pass(
                        d,
                        None,
                        3600,
                        {"abuseipdb"},
                        kd,
                        sleep=clock.sleep,
                        clock=clock,
                        shares=urf.wait_shares(share),
                    )
                finally:
                    urf.http = old
                asked = _asked(fake)
                assert len(asked) == 10, "the same budget whatever the share"
                assert sum(a.startswith("8.8.1.") for a in asked) == quiet, share
        # Nothing has waited longer than anything else: the whole budget is used.
        clock = Clock()
        with tempfile.TemporaryDirectory() as d:
            kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
            fake = _found_nothing()
            run_pass(d, kd, _ips(2, 20, 100), fake, clock, only={"abuseipdb"})
            assert len(fake.calls) == 10
    finally:
        urf.PROVIDERS["abuseipdb"].update(saved)


def test_shares_are_configurable_per_provider():
    shares = urf.wait_shares("0.1,crowdsec=0.5")
    assert shares["abuseipdb"] == 0.1 and shares["crowdsec"] == 0.5
    assert urf.wait_shares("")["otx"] == urf.WAIT_SHARE
    for bad in ("2", "nobody=0.1", "x", "-0.1"):
        try:
            urf.wait_shares(bad)
        except ValueError:
            continue
        raise AssertionError(bad)


def test_expiry_writes_no_verdict_and_is_counted():
    clock = Clock()
    with tempfile.TemporaryDirectory() as d:
        db = urf.open_db(d)
        urf.enqueue(db, _ips(1, 3, 1), clock.t, set(), set(), {"abuseipdb"})
        later = clock.t + 8 * 86400
        urf.enqueue(db, [], later, set(), set(), {"abuseipdb"})
        urf.enqueue(db, [], later, set(), set(), {"abuseipdb"})
        assert urf.used(db, "abuseipdb:expired", "week", later) == 3
        assert db.execute("SELECT COUNT(*) FROM queue").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM cache").fetchone()[0] == 0


class Composite:
    """Answers composite pages over a fixed list of addresses."""

    def __init__(self, ips):
        self.ips, self.bodies = ips, []

    def req(self, method, path, body):
        self.bodies.append(body)
        if "v" not in body["aggs"]:  # what the addresses did
            return {"aggregations": {}}
        agg = body["aggs"]["v"]["composite"]
        rest = [i for i in self.ips if i > agg.get("after", {}).get("ip", "")]
        page = rest[: agg["size"]]
        out = {"buckets": [{"key": {"ip": i}, "doc_count": 1} for i in page]}
        if page:
            out["after_key"] = {"ip": page[-1]}
        return {"aggregations": {"v": out}}


def test_the_rare_sweep_reads_a_closed_slice_page_by_page_and_then_the_next():
    es = Composite([f"8.8.4.{i}" for i in range(1, 6)])
    now = 1_800_000_000.0
    seen, cursor = [], {}
    for _ in range(3):
        page, cursor = urf.rare_addresses(es, cursor, 2, now)
        seen += [b["key"]["ip"] for b in page]
    assert seen == es.ips and cursor["after"] is None
    ranges = [b["query"]["bool"]["filter"][0]["range"]["@timestamp"] for b in es.bodies]
    assert ranges == [{"gte": urf.iso(now - 86400), "lt": urf.iso(now - 900)}] * 3
    _, later = urf.rare_addresses(es, cursor, 2, now + 3600)
    assert later["from"] == cursor["to"] and later["to"] == urf.iso(now + 2700)
    # A cursor left behind for weeks starts no further back than the queue keeps.
    _, stale = urf.rare_addresses(es, {"to": urf.iso(now - 90 * 86400)}, 2, now)
    assert stale["from"] == urf.iso(now - 7 * 86400)
    # No closed time since the last slice: no search.
    before = len(es.bodies)
    assert urf.rare_addresses(es, {"to": urf.iso(now - 900)}, 2, now)[0] == []
    assert len(es.bodies) == before


def test_the_sweep_moves_on_only_after_its_addresses_are_queued():
    clock = Clock()
    cursor = {"from": "a", "to": "b", "after": {"ip": "8.8.1.0"}}
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
        cpath = Path(d, "candidates.json")
        cpath.write_text(json.dumps({"candidates": _ips(1, 2, 1), "rare_cursor": cursor}))
        real = urf.enqueue

        def dies(*a, **k):
            raise OSError("restart")

        urf.enqueue = dies
        try:
            urf.lookup_pass(d, str(cpath), 0, None, kd, sleep=clock.sleep, clock=clock)
        except OSError:
            pass
        finally:
            urf.enqueue = real
        assert not Path(d, "rare-cursor.json").exists()
        urf.lookup_pass(d, str(cpath), 0, None, kd, sleep=clock.sleep, clock=clock)
        assert json.loads(Path(d, "rare-cursor.json").read_text()) == cursor


def test_candidates_holds_the_quiet_page_before_the_busiest_list():
    class Es(Composite):
        def req(self, method, path, body):
            if "v" not in body["aggs"]:  # what the addresses did
                return {"aggregations": {}}
            aggs = body["aggs"]["v"]
            if "composite" in aggs:
                return super().req(method, path, body)
            busy = [{"key": "8.8.4.1", "doc_count": 900}]
            return {
                "aggregations": {
                    "v": {"buckets": busy if aggs["terms"]["field"] == "source.ip" else []}
                }
            }

    old = urf.K.es_from_env
    urf.K.es_from_env = lambda: Es(["10.0.0.1", "8.8.4.1", "8.8.4.2"])
    try:
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "candidates.json")
            assert urf.main(["candidates", "--root", d, "--out", out]) == 0
            data = json.loads(Path(out).read_text())
    finally:
        urf.K.es_from_env = old
    assert [(c["value"], c["priority"]) for c in data["candidates"]] == [
        ("8.8.4.1", 1),
        ("8.8.4.2", 1),
        ("8.8.4.1", 900),
    ]
    assert data["rare_cursor"]["after"] is None


def _allowance(n):
    return {"data": {"api_requests_daily": {"user": {"allowed": n, "used": 0}}}}


def _sha(i):
    return f"{i:064x}"


def _vt(d, fake, cands, clock):
    kd = keydir(d, **{"virustotal-api-key": "VT-KEY-000002"})
    saved = urf.PROVIDERS["virustotal"]["interval"]
    urf.PROVIDERS["virustotal"]["interval"] = 0.0
    try:
        run_pass(d, kd, cands, fake, clock, only={"virustotal"})
    finally:
        urf.PROVIDERS["virustotal"]["interval"] = saved
    return json.loads(Path(d, "status", "virustotal.json").read_text())


def _files(fake):
    return [urlsplit(u).path.rsplit("/", 1)[1] for u, _, _ in fake.calls if "/files/" in u]


def _vt_answers(allowance):
    def script(url, n):
        if url.endswith("/overall_quotas"):
            return allowance
        return 404, {}, {}

    return Fake(script)


def _hashes(clock, count):
    return [
        {"type": "sha256", "value": _sha(i), "priority": 1000 - i, "first_seen": clock.t - 1000 + i}
        for i in range(count)
    ]


def test_virustotal_stops_at_the_providers_allowance_newest_unknown_first():
    clock = Clock()
    with tempfile.TemporaryDirectory() as d:
        db = urf.open_db(d)
        # Another source already knows the newest file.
        db.execute(
            "INSERT INTO cache VALUES(?,?,?,?,?,?,?,?)",
            ("malshare", _sha(19), "sha256", clock.t, clock.t + 99999, 1, "malicious", "{}"),
        )
        db.commit()
        db.close()
        fake = _vt_answers((200, _allowance(10), {}))
        st = _vt(d, fake, _hashes(clock, 20), clock)
        assert _files(fake) == [_sha(i) for i in range(18, 8, -1)]
        assert st["quota"]["limit"] == 10 and st["quota"]["limit_from"] == "provider"
        assert st["quota"]["remaining"] == 0 and st["types"] == ["sha256"]
        # Same day, same candidates: nothing more, and no file is asked twice.
        _vt(d, fake, _hashes(clock, 20), clock)
        assert len(_files(fake)) == 10
        assert sum(u.endswith("/overall_quotas") for u, _, _ in fake.calls) == 1
        clock.t += 86400
        _vt(d, fake, _hashes(clock, 0), clock)
        assert len(set(_files(fake))) == len(_files(fake)) == 20


def test_virustotal_follows_a_changed_allowance_and_assumes_ten_without_an_answer():
    for answer, limit, origin in (
        ((200, _allowance(3), {}), 3, "provider"),
        ((200, _allowance(100000), {}), 480, "provider"),
        ((403, {}, {}), 10, "assumed"),
        ((200, {"data": "unexpected"}, {}), 10, "assumed"),
    ):
        clock = Clock()
        with tempfile.TemporaryDirectory() as d:
            fake = _vt_answers(answer)
            st = _vt(d, fake, _hashes(clock, 20), clock)
            assert (st["quota"]["limit"], st["quota"]["limit_from"]) == (limit, origin), answer
            assert len(_files(fake)) == min(limit, 20)
            assert "VT-KEY" not in json.dumps(st)


def test_queued_addresses_and_names_end_unlooked_up_without_a_verdict():
    clock = Clock()
    with tempfile.TemporaryDirectory() as d:
        db = urf.open_db(d)
        for value, itype in (("8.8.4.4", "ip"), ("evil.example.net", "domain")):
            db.execute(
                "INSERT INTO queue VALUES(?,?,?,?,?,0,0)",
                ("virustotal", value, itype, 5.0, clock.t),
            )
        db.execute(
            "INSERT INTO cache VALUES(?,?,?,?,?,?,?,?)",
            ("virustotal", "8.8.8.8", "ip", clock.t, clock.t + 999, 1, "clean", "{}"),
        )
        db.commit()
        db.close()
        fake = _vt_answers((200, _allowance(10), {}))
        _vt(d, fake, _ips(1, 2, 1), clock)
        assert _files(fake) == [] and all(u.endswith("/overall_quotas") for u, _, _ in fake.calls)
        db = urf.open_db(d)
        assert db.execute("SELECT COUNT(*) FROM queue").fetchone()[0] == 0
        assert db.execute("SELECT indicator, verdict FROM cache").fetchall() == [
            ("8.8.8.8", "clean")
        ]


def test_a_failed_allowance_request_reports_nothing_of_its_url(capsys):
    def fails(url, **_):
        raise ValueError("bad request " + url)

    clock = Clock()
    with tempfile.TemporaryDirectory() as d:
        db = urf.open_db(d)
        old, urf.http = urf.http, fails
        try:
            urf.read_allowance(db, "virustotal", "VT-KEY-000002", clock.t)
        finally:
            urf.http = old
        assert urf.daily_limit(db, "virustotal", clock.t) == (10, "assumed")
        out = capsys.readouterr()
        assert "VT-KEY" not in out.out + out.err + "".join(db.iterdump())


def test_the_server_a_download_address_names_is_looked_up():
    """APIARY#4541: only source addresses were queued, so the servers that
    captured download addresses point at were never looked up."""

    class Es(Composite):
        def req(self, method, path, body):
            if "v" not in body["aggs"]:  # what the addresses did
                return {"aggregations": {}}
            aggs = body["aggs"]["v"]
            if "composite" in aggs:
                return super().req(method, path, body)
            urls = [
                ("http://8.8.4.9/x.sh", 3),
                ("tftp://8.8.4.9:69/x", 2),
                ("https://[2001:4860:4860::8888]/y", 1),
                ("http://bait.example.test/z", 4),  # a name, not an address
                ("http://10.0.0.5/inside", 5),  # private
                ("http://8.8.4.77/ours", 5),  # one of our own addresses
                ("http://[broken", 1),
                ("/just/a/path", 9),
            ]
            if aggs["terms"]["field"] == "honeypot.url":
                asked.append(body["query"]["bool"]["filter"])
            buckets = [{"key": u, "doc_count": n} for u, n in urls]
            return {
                "aggregations": {
                    "v": {"buckets": buckets if aggs["terms"]["field"] == "honeypot.url" else []}
                }
            }

    asked: list = []
    old = urf.K.es_from_env, os.environ.get("APIARY_OWN_IPS")
    urf.K.es_from_env = lambda: Es([])
    os.environ["APIARY_OWN_IPS"] = "8.8.4.77"
    try:
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "candidates.json")
            assert urf.main(["candidates", "--root", d, "--out", out]) == 0
            data = json.loads(Path(out).read_text())
    finally:
        urf.K.es_from_env = old[0]
        if old[1] is None:
            del os.environ["APIARY_OWN_IPS"]
        else:
            os.environ["APIARY_OWN_IPS"] = old[1]
    assert data["candidates"] == [
        {"type": "ip", "value": "8.8.4.9", "priority": 50, "worth": 4},
        {"type": "ip", "value": "2001:4860:4860::8888", "priority": 50, "worth": 4},
    ]
    # Downloads only: other decoys write the address they were asked for into
    # the same field.
    assert {"term": {"event.sensor": "cowrie"}} in asked[0]
    assert {
        "terms": {
            "honeypot.eventid": [
                "cowrie.session.file_download",
                "cowrie.session.file_download.failed",
            ]
        }
    } in asked[0]


def _run_file(d, name, carried=(), contacted=()):
    Path(d, name).write_text(
        json.dumps(
            {
                "iocs": {"static_remote_ips": list(carried)},
                "network_summary": {"remote_ips": list(contacted)},
                "stdout": "never leaves the file",
            }
        )
    )


def test_only_addresses_leave_the_sandbox_results_and_a_scan_leaves_no_targets():
    """APIARY#4541: the hosts a detonated sample carries or contacts were never
    queued. A scanning sample reaches thousands of addresses: its victims."""
    with tempfile.TemporaryDirectory() as d:
        runs = Path(d, "export")
        runs.mkdir()
        _run_file(runs, "a.json", ["8.8.4.20"], ["8.8.4.21", "8.8.4.20", "192.168.1.1", "x"])
        _run_file(runs, "scan.json", ["8.8.4.22"], [f"8.8.5.{i}" for i in range(21)])
        _run_file(runs, "status.json", ["8.8.4.23"])
        _run_file(runs, "old.json", ["8.8.4.24"])
        os.utime(runs / "old.json", (0, 0))
        at = int(time.time()) - 3600
        for name in ("a.json", "scan.json"):
            os.utime(runs / name, (at, at))
        # A result with an empty part still gives the other one.
        (runs / "half.json").write_text('{"iocs": null, "network_summary": {"remote_ips": []}}')
        (runs / "broken.json").write_text("{")
        (runs / "list.json").write_text("[1]")
        Path(d, "outside").write_text('{"iocs": {"static_remote_ips": ["8.8.4.25"]}}')
        (runs / "link.json").symlink_to(Path(d, "outside"))
        out = os.path.join(d, "sandbox-addresses.json")
        assert urf.main(["sandbox-addresses", "--out", out, str(runs), d + "/missing"]) == 0
        assert json.loads(Path(out).read_text()) == {
            "carried": {"8.8.4.20": [1, at], "8.8.4.22": [1, at]},
            "contacted": {"8.8.4.20": [1, at], "8.8.4.21": [1, at]},
        }


def test_candidates_takes_the_sandbox_addresses_from_that_file(monkeypatch):
    class Es(Composite):
        def req(self, method, path, body):
            if "v" not in body["aggs"]:  # what the addresses did
                return {"aggregations": {}}
            aggs = body["aggs"]["v"]
            if "composite" in aggs:
                return super().req(method, path, body)
            busy = [{"key": "8.8.4.21", "doc_count": 900}]
            return {
                "aggregations": {
                    "v": {"buckets": busy if aggs["terms"]["field"] == "source.ip" else []}
                }
            }

    monkeypatch.setattr(urf.K, "es_from_env", lambda: Es([]))
    monkeypatch.setenv("APIARY_OWN_IPS", "8.8.4.77")
    with tempfile.TemporaryDirectory() as d:
        Path(d, "sandbox-addresses.json").write_text(
            json.dumps(
                {
                    "carried": {"8.8.4.20": [2, 500], "8.8.4.77": [1, 500]},
                    "contacted": {
                        "8.8.4.21": [3, 700],
                        "8.8.4.20": [1, 900],
                        "10.0.0.1": [9, 900],
                    },
                }
            )
        )
        out = os.path.join(d, "candidates.json")
        assert urf.main(["candidates", "--root", d, "--out", out]) == 0
        got = [
            (c["value"], c["priority"], c.get("last_seen"))
            for c in json.loads(Path(out).read_text())["candidates"]
        ]
    # The queue keeps the last entry it is given: it must be the highest and latest.
    assert got == [("8.8.4.21", 900, None), ("8.8.4.20", 100, 900), ("8.8.4.21", 900, 700)]


RANGES = urf.networks("9.9.9.16/29, 2a00:1450:4001::/64")[0]


def test_a_range_of_ours_counts_whole_and_a_zone_is_refused():
    for ours in ("9.9.9.18", "9.9.9.23", "2a00:1450:4001::7", "2A00:1450:4001:0::7"):
        assert not urf.lookupable_ip(ours, RANGES), ours
    assert urf.lookupable_ip("9.9.9.24", RANGES)
    assert urf.lookupable_ip("2a00:1450:4001:1::7", RANGES)
    # What stands behind the % is free text and would travel along.
    assert not urf.lookupable_ip("2606:4700:4700::1111%eth0", RANGES)
    server = urf.download_server("http://[2a00:1450:4001::7%25eth0]/x")
    assert not server or not urf.lookupable_ip(server, RANGES)
    assert urf.public_addresses(["2a00:1450:4001::7%eth0", "2606:4700:4700::1111%a"]) == []
    # An IPv4 address of ours in an IPv6 form.
    assert not urf.lookupable_ip("2002:909:912::1", RANGES)
    assert not urf.lookupable_ip("2001:0:909:912::1", RANGES)
    # One way of writing an address.
    assert urf.public_address("2606:4700:4700:0::1111", RANGES) == "2606:4700:4700::1111"
    # A list row inside a range of ours would mark us.
    assert urf.private_overlap({"type": "ip", "value": "9.9.9.20"}, RANGES)


def _own_dir(monkeypatch, tmp_path, content):
    for name in ("HONEYPOT_SELF_IPS", "ES_HOME_NET", "PUBLIC_IP", "APIARY_OWN_IPS"):
        monkeypatch.delenv(name, raising=False)
    keys = tmp_path / "own"
    keys.mkdir()
    if content == "a folder":  # what Docker makes of a missing file
        (keys / "feeds-own-ips").mkdir()
    elif content is not None:
        (keys / "feeds-own-ips").write_text(content)
    monkeypatch.setattr(urf, "KEY_DIR", str(keys))


@pytest.mark.parametrize("content", [None, "", "\n", "nonsense\n", "a folder"])
def test_without_an_own_list_nothing_is_asked_and_it_says_so(
    monkeypatch, tmp_path, capsys, content
):
    _own_dir(monkeypatch, tmp_path, content)
    asked = []
    monkeypatch.setattr(urf, "http", lambda *a, **k: asked.append(a))
    monkeypatch.setattr(urf.K, "es_from_env", lambda: asked.append("store"))
    cands = tmp_path / "cands.json"
    cands.write_text(
        json.dumps({"candidates": [{"type": "ip", "value": "8.8.8.8", "priority": 1}]})
    )
    root = tmp_path / "root"
    root.mkdir()
    assert urf.main(["lookup", "--root", str(root), "--candidates", str(cands)]) == 2
    out = str(root / "c.json")
    assert urf.main(["candidates", "--root", str(root), "--out", out]) == 2
    assert asked == [] and not os.path.exists(out)
    assert "nothing is looked up" in capsys.readouterr().err
    rows = [json.loads(f.read_text()) for f in (root / "status").glob("*.json")]
    assert {r["source"] for r in rows} == set(urf.PROVIDERS)
    assert all(r["status"] == "failed" and "nothing is looked up" in r["last_error"] for r in rows)


@pytest.mark.parametrize(
    "text, why",
    [
        ("9.9.9.0/24\n8.8.8.8 # the other host\n", ""),
        ("\ufeff9.9.9.9\n", ""),
        ("9.9.9.9\nother-host 8.8.8.8\n", "feeds-own-ips line 2 is neither an address nor a range"),
        ("9.9.9.9\n8.8.8.8/33\n", "feeds-own-ips line 2 is neither an address nor a range"),
        ("192.168.7.0/24\n10.9.0.0/24\nfd00::/8\n", "there is no public address"),
    ],
)
def test_an_own_list_is_read_completely_or_nothing_is_asked(monkeypatch, tmp_path, text, why):
    for name in urf.OWN_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(urf, "KEY_DIR", str(tmp_path))
    (tmp_path / "feeds-own-ips").write_text(text, encoding="utf-8")
    problem = urf.own_problem()
    assert why in problem and bool(problem) == bool(why)
    assert "8.8.8.8" not in problem, "the entry may be one of ours"
    if not why:
        assert not urf.lookupable_ip("9.9.9.9", urf.own_addresses())


def test_a_misspelled_own_domain_makes_the_list_count_as_not_set(monkeypatch, tmp_path):
    monkeypatch.setattr(urf, "KEY_DIR", str(tmp_path))
    monkeypatch.delenv("APIARY_OWN_DOMAINS", raising=False)
    (tmp_path / "feeds-own-domains").write_text("*.Decoy.net # ours\nother.org\n")
    assert urf.own_domains() == {"decoy.net", "other.org"}
    (tmp_path / "feeds-own-domains").write_text("decoy.net\nhttps://other.org\n")
    assert urf.own_domains() == set()


def test_our_ipv4_address_inside_an_ipv6_one_is_ours():
    own = urf.networks("9.9.9.9")[0]
    for text in (
        "::9.9.9.9",
        "::ffff:0:9.9.9.9",
        "64:ff9b:1::909:909",
        "2a00:1450:4001::5efe:9.9.9.9",
        "2a00:1450:4001::200:5efe:9.9.9.9",
        "2002:909:909::1",
    ):
        assert not urf.lookupable_ip(text, own), text
    # Written another way, or not given out: never an address to ask about.
    assert not urf.lookupable_ip("::8.8.8.8", own) and not urf.lookupable_ip("4000::1", own)
    assert urf.lookupable_ip("2a00:1450:4001::5efe:8.8.8.8", own)


VECTORS = json.loads((ROOT / "feeds" / "tests" / "own-name-vectors.json").read_text())


@pytest.mark.parametrize("case", VECTORS["names"], ids=lambda case: case["name"])
def test_a_name_that_says_a_name_or_address_of_ours_is_not_asked_about(case):
    own, bad = urf.networks("\n".join(VECTORS["own_addresses"]))
    assert not bad
    assert urf.names_us(case["name"], set(VECTORS["own_domains"]), own) == case["ours"]


@pytest.mark.parametrize("case", VECTORS["addresses"], ids=lambda case: case["address"])
def test_an_address_of_ours_is_ours_inside_another_one(case):
    own, _ = urf.networks("\n".join(VECTORS["own_addresses"]))
    assert urf.is_ours(urf.ipaddress.ip_address(case["address"]), own) == case["ours"]


def test_a_candidate_is_text():
    assert not urf.lookupable("ip", {"9.9.9.9": 1}, OWN, set())


def test_without_our_own_domains_no_domain_is_asked_about():
    assert not urf.lookupable_domain("evil.example.net", set(), OWN)


def test_one_source_gets_only_so_many_servers_in_and_weight_is_by_sources(monkeypatch, tmp_path):
    flood = [(f"http://8.8.5.{i}/x", ["198.18.0.1"], 45) for i in range(60)]
    flood += [(f"http://8.8.4.9/{i}", ["198.18.0.2"], 45) for i in range(5)]
    flood += [("http://8.8.4.10/x", ["198.18.0.3", "198.18.0.4", "198.18.0.5"], 3)]

    class Es(Composite):
        def req(self, method, path, body):
            if "v" not in body["aggs"]:  # what the addresses did
                return {"aggregations": {}}
            aggs = body["aggs"]["v"]
            if "composite" in aggs:
                return super().req(method, path, body)
            buckets = [
                {
                    "key": url,
                    "doc_count": n,
                    "from": {"buckets": [{"key": s, "doc_count": n} for s in sources]},
                    "sources": {"value": len(sources)},
                }
                for url, sources, n in flood
            ]
            field = aggs["terms"]["field"]
            return {"aggregations": {"v": {"buckets": buckets if field == "honeypot.url" else []}}}

    monkeypatch.setattr(urf.K, "es_from_env", lambda: Es([]))
    out = tmp_path / "candidates.json"
    assert urf.main(["candidates", "--root", str(tmp_path), "--out", str(out)]) == 0
    got = {c["value"]: c["priority"] for c in json.loads(out.read_text())["candidates"]}
    assert sum(ip.startswith("8.8.5.") for ip in got) == urf.SERVERS_PER_SOURCE
    assert (got["8.8.4.9"], got["8.8.4.10"]) == (50, 150)


def test_a_sample_carries_only_so_many_addresses_and_a_pipe_holds_nothing(tmp_path, monkeypatch):
    runs = tmp_path / "export"
    runs.mkdir()
    _run_file(runs, "many.json", [f"8.8.{n // 250}.{n % 250 + 1}" for n in range(300)])
    _run_file(runs, "ours.json", ["9.9.9.9", "8.8.8.8"])
    os.mkfifo(runs / "pipe.json")
    try:
        urf.read_result(str(runs), "pipe.json")
    except OSError:
        pass
    out = tmp_path / "observed" / "sandbox-addresses.json"
    out.parent.mkdir()
    args = ["sandbox-addresses", "--out", str(out), str(runs)]
    assert urf.main(args) == 0
    first = json.loads(out.read_text())
    # 20 of the many, and of the other file the one that is not ours.
    assert len(first["carried"]) == urf.CARRIED_ADDRESSES + 1
    assert "9.9.9.9" not in out.read_text()
    cache = out.parent / urf.SANDBOX_CACHE
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600
    # The next pass reads no file again that has not changed.
    read = []
    real = urf.read_result
    monkeypatch.setattr(urf, "read_result", lambda d, name: read.append(name) or real(d, name))
    assert urf.main(args) == 0
    assert (json.loads(out.read_text()), read) == (first, [])
    _run_file(runs, "ours.json", ["8.8.8.8", "8.8.4.4"])
    assert urf.main(args) == 0
    assert read == ["ours.json"] and "8.8.4.4" in out.read_text()


def test_the_installer_keeps_ranges_and_stops_without_an_address(tmp_path):
    text = (ROOT / "feeds" / "install-upstream-feeds.sh").read_text()
    block = text[text.index("own_ips=$({") : text.index("own_domains=$(")]
    tools = tmp_path / "bin"
    tools.mkdir()

    def run(addresses, settings):
        for name, body in (("ip", addresses), ("sudo", settings)):
            (tools / name).write_text(f"#!/bin/sh\ncat <<'X'\n{body}\nX\n")
            (tools / name).chmod(0o755)
        return subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + block + "printf '%s' \"$own_ips\""],
            env={"PATH": f"{tools}:/usr/bin:/bin"},
            capture_output=True,
            text=True,
            timeout=20,
        )

    got = run(
        "2: e inet 8.8.4.5/24 scope global e\n2: e inet6 2a00:1450:4001::5/128 scope global",
        'ES_HOME_NET="9.9.9.16/29, 9.9.9.40"\nPUBLIC_IP=9.9.9.41\nOTHER=1.1.1.1',
    )
    assert got.returncode == 0, got.stderr
    assert set(got.stdout.split()) == {
        "8.8.4.5",
        "2a00:1450:4001::5/64",
        "9.9.9.16/29",
        "9.9.9.40",
        "9.9.9.41",
    }
    nets, bad = urf.networks(got.stdout)
    assert len(nets) == 5 and not bad
    assert run("192.168.7.5/24", "ES_HOME_NET=10.9.0.0/24").returncode == 1
    assert run("", "OTHER=1").returncode == 1


def _expired(db, source, value, itype, verdict, now):
    db.execute(
        "INSERT INTO cache VALUES(?,?,?,?,?,?,?,?)",
        (source, value, itype, 0, now - 1, 1, verdict, "{}"),
    )


def test_outdated_warnings_go_first_up_to_a_third_of_the_budget_latest_seen_first():
    """APIARY#4541: an expired "malicious" waited in line like any address; all of
    them together must not take the budget of the new ones."""
    clock = Clock()
    saved = dict(urf.PROVIDERS["abuseipdb"])
    urf.PROVIDERS["abuseipdb"].update(limit=9, interval=0.0)
    try:
        with tempfile.TemporaryDirectory() as d:
            kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
            db = urf.open_db(d)
            warned = []
            for i in range(5):
                _expired(db, "abuseipdb", f"8.8.1.{i}", "ip", "malicious", clock.t)
                seen = clock.t - 1000 + i  # the last one was seen last
                warned.append(
                    {"type": "ip", "value": f"8.8.1.{i}", "priority": 1, "last_seen": seen}
                )
            _expired(db, "abuseipdb", "8.8.3.1", "ip", "benign", clock.t)
            quiet = [{"type": "ip", "value": "8.8.3.1", "priority": 2}]
            urf.enqueue(db, warned + quiet + _ips(2, 20, 100), clock.t, set(), set(), {"abuseipdb"})
            db.commit()
            db.close()
            fake = _found_nothing()
            urf.http, old = fake, urf.http
            try:
                urf.lookup_pass(
                    d,
                    None,
                    3600,
                    {"abuseipdb"},
                    kd,
                    sleep=clock.sleep,
                    clock=clock,
                    shares=urf.wait_shares("0"),
                )
            finally:
                urf.http = old
            asked = _asked(fake)
    finally:
        urf.PROVIDERS["abuseipdb"] = saved
    assert asked[:3] == ["8.8.1.4", "8.8.1.3", "8.8.1.2"], asked
    assert len(asked) == 9 and all(a.startswith("8.8.2.") for a in asked[3:]), asked


def test_warnings_waiting_alone_are_still_served_within_their_third():
    clock = Clock()
    saved = dict(urf.PROVIDERS["abuseipdb"])
    urf.PROVIDERS["abuseipdb"].update(limit=9, interval=0.0)
    try:
        with tempfile.TemporaryDirectory() as d:
            kd = keydir(d, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
            db = urf.open_db(d)
            for i in range(5):
                _expired(db, "abuseipdb", f"8.8.1.{i}", "ip", "suspicious", clock.t)
            urf.enqueue(db, _ips(1, 5, 1), clock.t, set(), set(), {"abuseipdb"})
            db.commit()
            db.close()
            fake = _found_nothing()
            urf.http, old = fake, urf.http
            try:
                # The default share: its slot finds nothing else to take.
                urf.lookup_pass(d, None, 3600, {"abuseipdb"}, kd, sleep=clock.sleep, clock=clock)
            finally:
                urf.http = old
            assert len(_asked(fake)) == 3
    finally:
        urf.PROVIDERS["abuseipdb"] = saved


def test_candidates_says_when_each_value_was_seen_last(monkeypatch):
    class Es(Composite):
        def req(self, method, path, body):
            if "v" not in body["aggs"]:  # what the addresses did
                return {"aggregations": {}}
            aggs = body["aggs"]["v"]
            if "composite" in aggs:
                return super().req(method, path, body)
            if aggs["terms"]["field"] != "source.ip":
                return {"aggregations": {"v": {"buckets": []}}}
            assert body["aggs"]["v"]["aggs"]["last"] == {"max": {"field": "@timestamp"}}
            bucket = {"key": "8.8.4.21", "doc_count": 3, "last": {"value": 1_800_000_000_000}}
            return {"aggregations": {"v": {"buckets": [bucket]}}}

    monkeypatch.setattr(urf.K, "es_from_env", lambda: Es([]))
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "candidates.json")
        assert urf.main(["candidates", "--root", d, "--out", out]) == 0
        (got,) = json.loads(Path(out).read_text())["candidates"]
    assert got["last_seen"] == 1_800_000_000


def test_a_candidate_with_a_figure_that_is_none_is_left_out(tmp_path):
    good = {"type": "ip", "value": "8.8.8.8", "priority": 2, "last_seen": 1.5}
    bad = [{**good, "priority": "2"}, {**good, "last_seen": None}, {**good, "last_seen": [1]}]
    path = tmp_path / "cands.json"
    path.write_text(json.dumps({"candidates": [*bad, {**good, "priority": float("inf")}, good]}))
    assert urf.read_candidates(str(path)) == [good]


def test_the_listed_networks_load_as_rows_of_their_own_kind(monkeypatch):
    """APIARY#4541: a network (ASN) had no reputation at all."""
    lines = [
        json.dumps({"asn": 64500 + i, "rir": "arin", "cc": "US", "asname": f"NET-{i}"})
        for i in range(60)
    ]
    lines += [json.dumps({"type": "metadata", "copyright": "x"}), "not json", '{"asn":"9"}']
    body = "\n".join(lines).encode()
    monkeypatch.setattr(urf, "http_feed", lambda *a, **k: urf.Resp(200, {}, body))
    with tempfile.TemporaryDirectory() as d:
        version = urf.fetch_feed(d, "spamhaus-asndrop", set(), "")
        rows = json.loads(Path(d, "upstream", "spamhaus-asndrop", version, "iocs.json").read_text())
    assert len(rows) == 60
    assert {r["type"] for r in rows} == {"asn"}
    first = next(r for r in rows if r["value"] == "64500")
    assert first["verdict"] == "malicious"
    assert first["threat"] == "network on Spamhaus ASN-DROP: NET-0"
    assert first["tags"] == ["arin", "US"]
    # What `load` writes: the kind and the bare number the backend asks for, and
    # no key an event-tagging policy matches on.
    docs = [doc for _, doc in urf.K.ioc_docs(rows, "spamhaus-asndrop", "v1")]
    doc = next(d for d in docs if d["value"] == "64500")
    assert (doc["type"], doc["source"], doc["verdict"]) == ("asn", "spamhaus-asndrop", "malicious")
    assert not {"network", "sha256", "domain", "ja3", "cert_sha1"} & set(doc)


def _drop_lists(monkeypatch, *counts):
    """The three files of spamhaus-drop with so many rows each, or with exactly
    the rows of a range."""
    nets = [
        [
            {"cidr": f"{8 + f}.{n // 200}.{n % 200}.0/24", "sblid": "SBL1"}
            for n in (range(count) if isinstance(count, int) else count)
        ]
        for f, count in enumerate(counts)
    ]
    bodies = {
        url: "\n".join(map(json.dumps, rows)).encode()
        for url, rows in zip(urf.FEEDS["spamhaus-drop"]["urls"], nets, strict=True)
    }
    monkeypatch.setattr(urf, "http_feed", lambda url, **k: urf.Resp(200, {}, bodies[url]))


def test_a_second_list_of_the_same_minute_withdraws_what_the_first_alone_held(monkeypatch):
    """analysis#135, as far as the load: with one version name for both, the
    rows of the first list stayed behind as active."""
    monkeypatch.setattr(urf.time, "time", lambda: urf.parse_ts("2026-12-01T00:00:00Z"))
    with tempfile.TemporaryDirectory() as d:
        loads = []
        # one entry of the first file is replaced
        for first_file in (range(180), range(1, 181)):
            _drop_lists(monkeypatch, first_file, 60, 40)
            version = urf.fetch_feed(d, "spamhaus-drop", frozenset(), "")
            es = LoadEs()
            urf.load(d, es, "feeds")
            held = {
                doc["network"]
                for doc in es.docs
                if doc.get("source") == "spamhaus-drop" and "network" in doc
            }
            loads.append((version, es, held))
        (first, _, before), (second, es, after) = loads
        assert first != second
        assert (len(before - after), len(after - before)) == (1, 1)
        assert {doc["ioc_version"] for doc in es.docs if "ioc_version" in doc} == {second}
        # everything of another version is copied as ended, then removed
        gone = next(body for path, body in es.calls if path == "/_reindex")["source"]["query"]
        assert gone["bool"]["must_not"] == [{"term": {"ioc_version": second}}]
        assert urf.fetch_feed(d, "spamhaus-drop", frozenset(), "") == second + " (unchanged)"


@pytest.mark.parametrize(
    "short",
    [(110, 60, 40), (80, 60, 40), (180, 60, 0)],
)
def test_a_list_that_is_suddenly_short_takes_nothing_off(monkeypatch, tmp_path, short):
    root = str(tmp_path)

    def fetch():
        return urf.fetch_feed(root, "spamhaus-drop", frozenset(), "")

    _drop_lists(monkeypatch, 180, 60, 40)
    first = fetch()
    held = tmp_path / "upstream" / "spamhaus-drop" / urf.SHRUNK_FILE
    monkeypatch.setattr(urf, "now_s", lambda: "2026-12-01T00:00:00Z")
    clock = [urf.parse_ts("2026-12-01T00:00:00Z")]
    monkeypatch.setattr(urf.time, "time", lambda: clock[0])
    _drop_lists(monkeypatch, *short)
    for _ in range(2):
        with pytest.raises(ValueError, match="refused unless a later answer lacks the same"):
            fetch()
    assert K.current_version(root, "spamhaus-drop") == first
    # The whole list is back: nothing is remembered.
    _drop_lists(monkeypatch, 180, 60, 40)
    assert fetch().endswith("(unchanged)") and not held.exists()
    # As short twice, half a day apart: that is the list now.
    _drop_lists(monkeypatch, *short)
    with pytest.raises(ValueError):
        fetch()
    clock[0] += urf.SHRINK_AGAIN_S
    assert not fetch().endswith("(unchanged)")
    assert not held.exists()


def test_a_list_may_lose_some_rows_at_once(monkeypatch, tmp_path):
    _drop_lists(monkeypatch, 180, 60, 40)
    urf.fetch_feed(str(tmp_path), "spamhaus-drop", frozenset(), "")
    _drop_lists(monkeypatch, 150, 50, 30)
    assert not urf.fetch_feed(str(tmp_path), "spamhaus-drop", frozenset(), "").endswith(")")


def _drop_over_time(monkeypatch, tmp_path):
    """A first version, and a way to give the next answer half a day later."""
    root = str(tmp_path)
    clock = [urf.parse_ts("2026-12-01T00:00:00Z")]
    monkeypatch.setattr(urf.time, "time", lambda: clock[0])
    monkeypatch.setattr(urf, "now_s", lambda: urf.iso(clock[0]))

    def answer(*counts) -> bool:
        """Whether the answer became the list."""
        _drop_lists(monkeypatch, *counts)
        clock[0] += urf.SHRINK_AGAIN_S
        try:
            return not urf.fetch_feed(root, "spamhaus-drop", frozenset(), "").endswith(")")
        except ValueError:
            return False

    assert answer(180, 60, 40)
    return answer


def test_a_second_different_loss_is_not_confirmed_by_the_first(monkeypatch, tmp_path):
    answer = _drop_over_time(monkeypatch, tmp_path)
    assert not answer(180, 30, 40)
    assert not answer(180, 60, 20), "another file is short"
    assert answer(180, 60, 20)


def test_as_many_rows_but_others_are_missing(monkeypatch, tmp_path):
    answer = _drop_over_time(monkeypatch, tmp_path)
    assert not answer(range(80, 180), 60, 40)
    assert not answer(range(100), 60, 40), "the other half is gone"
    assert answer(range(100), 60, 40)


def test_the_same_loss_with_a_few_changed_rows_is_confirmed(monkeypatch, tmp_path):
    answer = _drop_over_time(monkeypatch, tmp_path)
    assert not answer(range(100), 60, 40)
    assert answer(range(2, 104), 60, 40)


def test_a_loss_against_another_version_starts_anew(monkeypatch, tmp_path):
    answer = _drop_over_time(monkeypatch, tmp_path)
    assert not answer(100, 60, 40)
    assert answer(180, 60, 45)
    assert not answer(100, 60, 45)
    assert answer(100, 60, 45)


def test_without_the_old_file_the_counts_must_be_equal(monkeypatch, tmp_path):
    answer = _drop_over_time(monkeypatch, tmp_path)
    cur = K.current_version(str(tmp_path), "spamhaus-drop")
    for raw in (tmp_path / "upstream" / "spamhaus-drop" / cur).glob("raw-*"):
        raw.unlink()
    assert not answer(180, 60, 10)
    assert not answer(180, 60, 11)
    assert answer(180, 60, 11)


def test_only_a_real_network_number_becomes_a_row():
    lines = [{"asn": n} for n in (-7, 0, 1 << 32, 10**30, True, "64500")]
    lines += [{"asn": (1 << 32) - 1, "rir": {"a": 1}, "cc": "NL"}, {"asn": 64500, "cc": "x" * 21}]
    rows = urf.parse_asndrop("\n".join(json.dumps(line) for line in lines))
    assert [(r["value"], r["tags"]) for r in rows] == [("4294967295", ["NL"]), ("64500", [])]


# -- analysis#87: Retry-After -----------------------------------------------


def _refused_once(header: str, status: int = 429, clock: Clock | None = None):
    """One crowdsec lookup sent at T and answered 12 s later with `header`.
    Returns (T, the clock, the hold kept, the published hold, the calls)."""
    clock = clock or Clock()
    sent = clock.t
    saved = dict(urf.PROVIDERS["crowdsec"])
    urf.PROVIDERS["crowdsec"].update(limit=1000, day_cap=None, interval=0.0)

    def script(url, n):
        clock.t += 12
        return status, {"message": "slow"}, {"retry-after": header}

    fake = Fake(script)
    try:
        with tempfile.TemporaryDirectory() as d:
            kd = keydir(d, **{"crowdsec-api-key": "CROWD-KEY-0001"})
            root = os.path.join(d, "k")
            os.makedirs(root)
            cands = [{"type": "ip", "value": "8.8.4.4", "priority": 1}]
            run_pass(root, kd, cands, fake, clock, only={"crowdsec"}, max_seconds=5)
            published = json.loads(Path(root, "status", "crowdsec.json").read_text())["quota"]
            db = urf.open_db(root)
            kept = urf.get_state(db, "crowdsec")["backoff_until"]
            db.close()
            # a restart before the time is up asks nothing
            if kept - clock.t > 2:
                clock.t = kept - 1
                run_pass(root, kd, cands, fake, clock, only={"crowdsec"}, max_seconds=0.5)
    finally:
        urf.PROVIDERS["crowdsec"].update(saved)
    return sent, clock, kept, published["backoff_until"], len(fake.calls)


def _http_date(ts: float) -> str:
    return email.utils.formatdate(ts, usegmt=True)


def test_a_retry_after_in_seconds_or_as_a_date_counts_from_the_answer():
    start = Clock().t
    for header in ("90", _http_date(start + 102)):
        sent, _, kept, published, calls = _refused_once(header)
        assert (kept - sent, calls) == (102, 1), header
        assert published == urf.iso(sent + 102)
    # the older forms of a date, both read as GMT
    at = urf.dt.datetime.fromtimestamp(start + 3000, urf.dt.UTC)
    for header in (at.strftime("%A, %d-%b-%y %H:%M:%S GMT"), at.strftime("%a %b %e %H:%M:%S %Y")):
        sent, _, kept, _, _ = _refused_once(header)
        assert kept - sent == 3000, header


def test_a_useless_retry_after_gets_a_bounded_wait_and_an_absurd_one_a_limited_hold():
    start = Clock().t
    for header in ("", "soon", "0", "-5", "²", _http_date(start - 3600)):
        sent, _, kept, _, _ = _refused_once(header)
        assert 0 < kept - sent <= 6 * 3600, header
    for header in ("9999999999", "Fri, 31 Dec 9999 23:59:59 GMT", "1" * 5000):
        sent, _, kept, _, _ = _refused_once(header)
        assert kept - sent <= urf.RETRY_AFTER_MAX_S + 12, header[:40]


def test_the_published_hold_is_the_one_that_applies_over_the_day_boundary():
    day = 86400
    midnight = Clock().t // day * day + day
    for wait in (10799, 10800):
        for before_midnight in (6 * 3600, 3600):
            clock = Clock()
            clock.t = midnight - before_midnight
            sent, _, kept, published, calls = _refused_once(str(wait), clock=clock)
            # three hours or more close the day (#4468)
            until = max(kept, midnight) if wait >= 10800 and before_midnight > 12 else kept
            assert kept - sent == wait + 12 and calls == 1
            assert published == urf.iso(until), (wait, before_midnight)


def test_a_503_with_a_retry_after_is_not_asked_again_earlier():
    for header in ("3000", _http_date(Clock().t + 3012)):
        sent, _, kept, _, calls = _refused_once(header, status=503)
        assert (kept - sent, calls) == (3012, 1), header


def test_one_providers_retry_after_holds_no_other_provider_back():
    clock = Clock()

    def script(url, n):
        if "crowdsec" in url:
            return 429, {"message": "slow"}, {"retry-after": "3000"}
        return 404, {}, {}

    fake = Fake(script)
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d, **{"crowdsec-api-key": "CROWD-KEY-0001"})
        both = {"crowdsec", "internetdb"}
        for ip in ("8.8.4.4", "8.8.8.8"):
            cands = [{"type": "ip", "value": ip, "priority": 1}]
            run_pass(d, kd, cands, fake, clock, only=both, max_seconds=30)
            clock.t += 600
        asked = [url for url, _, _ in fake.calls]
        assert sum("crowdsec" in url for url in asked) == 1
        assert sum("internetdb" in url for url in asked) == 2


# -- analysis#128: when look-ups go on -------------------------------------------

DAY = 86400


def _said(tmp_path, ts: float, spent: dict[int, int], limit: int = 10, window: str = "week"):
    """greynoise's row at `ts` after three refusals, with so many look-ups spent
    so many days ago; the last error of the row."""
    saved = dict(urf.PROVIDERS["greynoise"])
    urf.PROVIDERS["greynoise"].update(limit=limit, window=window, day_cap=None, interval=0.0)
    try:
        root = str(tmp_path)
        db = urf.open_db(root)
        for ago, n in spent.items():
            db.execute(
                "INSERT INTO usage(source, day, n) VALUES('greynoise', ?, ?)",
                (urf.day_of(ts - ago * DAY), n),
            )
        urf.set_state(db, "greynoise", fails=3, exhausted_day=urf.day_of(ts), last_ok=ts)
        urf.finish_pass(root, db, {}, {}, ts)
        db.commit()
        db.close()
        return json.loads((tmp_path / "status" / "greynoise.json").read_text())["last_error"]
    finally:
        urf.PROVIDERS["greynoise"].update(saved)


@pytest.mark.parametrize(
    "spent,limit,days",
    [
        ({0: 10}, 10, 7),
        ({6: 4, 0: 6}, 10, 1),
        ({1: 4, 0: 6}, 10, 6),
        ({5: 3, 4: 3, 0: 4}, 5, 3),
    ],
)
def test_the_weekly_allowance_names_the_day_enough_has_dropped_out(tmp_path, spent, limit, days):
    ts = Clock().t
    assert _said(tmp_path, ts, spent, limit).endswith(
        f"lookups resume {urf.day_of(ts + days * DAY)}"
    )


def test_the_day_and_month_allowances_end_where_they_did(tmp_path):
    december = urf.parse_ts("2026-12-30T12:00:00Z")
    (tmp_path / "m").mkdir()
    assert _said(tmp_path / "m", december, {0: 10}, window="month").endswith("resume 2027-01-01")
    (tmp_path / "d").mkdir()
    assert _said(tmp_path / "d", december, {0: 10}, window="day").endswith("resume 2026-12-31")


def test_a_refusal_with_allowance_left_names_no_date(tmp_path):
    said = _said(tmp_path, Clock().t, {0: 3})
    assert "refused" in said and "not known" in said and "resume" not in said
    assert not re.search(r"\d{4}-\d\d-\d\d", said)


def test_the_named_day_is_the_day_the_first_lookup_goes_out(tmp_path):
    clock = Clock()
    said = _said(tmp_path, clock.t, {4: 10})
    named = urf.parse_ts(said.rsplit(" ", 1)[1] + "T00:00:00Z")
    kd = keydir(str(tmp_path), **{"greynoise-api-key": "GREY-KEY-0001"})
    saved = dict(urf.PROVIDERS["greynoise"])
    urf.PROVIDERS["greynoise"].update(limit=10, day_cap=None, interval=0.0)
    fake = Fake(lambda url, n: (404, {"message": "not observed"}, {}))
    cands = [{"type": "ip", "value": "8.8.4.4", "priority": 1}]
    try:
        clock.t = named - 60
        run_pass(str(tmp_path), kd, cands, fake, clock, only={"greynoise"}, max_seconds=5)
        assert not [c for c in fake.calls if "8.8.4.4" in c[0]]
        clock.t = named + 60
        run_pass(str(tmp_path), kd, cands, fake, clock, only={"greynoise"}, max_seconds=5)
        assert [c for c in fake.calls if "8.8.4.4" in c[0]]
    finally:
        urf.PROVIDERS["greynoise"].update(saved)


# -- analysis#136: a partial pass leaves the other providers' status alone ------


def test_a_pass_for_one_provider_writes_no_other_providers_status():
    clock = Clock()
    cands = [{"type": "ip", "value": "8.8.4.4", "priority": 5}]
    fake = Fake(lambda url, n: (404, {}, {}))
    with tempfile.TemporaryDirectory() as d:
        kd = keydir(d)
        run_pass(d, kd, cands, fake, clock)
        sdir = Path(d) / "status"
        before = {p.name: p.read_bytes() for p in sdir.glob("*.json")}
        assert {f"{name}.json" for name in urf.PROVIDERS} <= set(before)
        clock.t += 3600
        # greynoise has no key here and was asked for: it is still reported
        report = run_pass(d, kd, cands, fake, clock, only={"internetdb", "greynoise"})
        assert report["providers"]["greynoise"] == "disabled"
        after = {p.name: p.read_bytes() for p in sdir.glob("*.json")}
        changed = {name for name in before if after[name] != before[name]}
        assert changed == {"internetdb.json", "greynoise.json"}
        clock.t += 3600
        run_pass(d, kd, cands, fake, clock)
        renewed = {p.name: p.read_bytes() for p in sdir.glob("*.json")}
        assert all(renewed[f"{name}.json"] != after[f"{name}.json"] for name in urf.PROVIDERS)


DAY_MS = 86400 * 1000


def _did(**kinds):
    """The answer to what addresses did: kind -> {address: (events, days apart)}."""

    def buckets(kind):
        return [
            {
                "key": ip,
                "doc_count": n,
                "first": {"value": 1_800_000_000_000 - days * DAY_MS},
                "last": {"value": 1_800_000_000_000},
            }
            for ip, (n, days) in kinds.get(kind, {}).items()
        ]

    return {
        "aggregations": {
            "seen": {"buckets": buckets("seen")},
            "signed_in": {"ip": {"buckets": buckets("signed_in")}},
            "left_files": {"ip": {"buckets": buckets("left_files")}},
        }
    }


def test_what_an_address_did_comes_before_how_often_it_was_seen(monkeypatch, tmp_path):
    """Look-ups went to the busiest first, so an address that signed in once
    waited behind thousands of scanners until its request was dropped."""
    did = _did(
        seen={
            "8.8.1.1": (90000, 0.9),
            "8.8.1.2": (70, 1),
            "8.8.1.3": (3, 0),
            "8.8.1.4": (4, 2),
            "8.8.1.9": (50, 3),
        },
        signed_in={"8.8.1.3": (1, 0), "8.8.1.9": (1, 0)},
        left_files={"8.8.1.4": (1, 0)},
    )
    busy = [("8.8.1.1", 90000), ("8.8.1.2", 70), ("8.8.1.5", 20)]

    class Es(Composite):
        def req(self, method, path, body):
            aggs = body["aggs"]
            if "v" not in aggs:
                asked.append((path, body))
                return did
            if "composite" in aggs["v"]:
                return super().req(method, path, body)
            found = busy if aggs["v"]["terms"]["field"] == "source.ip" else []
            return {
                "aggregations": {"v": {"buckets": [{"key": k, "doc_count": n} for k, n in found]}}
            }

    asked: list = []
    monkeypatch.setattr(urf.K, "es_from_env", lambda: Es(["8.8.1.3", "8.8.1.5", "8.8.1.6"]))
    monkeypatch.setenv("APIARY_OWN_IPS", "8.8.1.9")
    out = tmp_path / "candidates.json"
    assert urf.main(["candidates", "--root", str(tmp_path), "--out", str(out)]) == 0

    fake, clock = _found_nothing(), Clock()
    monkeypatch.setattr(urf, "http", fake)
    kd = keydir(tmp_path, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
    urf.lookup_pass(
        str(tmp_path), str(out), 9000, {"abuseipdb"}, kd, clock.sleep, clock, urf.wait_shares("0")
    )
    got = _asked(fake)
    assert got[:4] == ["8.8.1.4", "8.8.1.3", "8.8.1.2", "8.8.1.1"]
    # Nobody is left out for being worth little, and never one of ours.
    assert sorted(got) == ["8.8.1.1", "8.8.1.2", "8.8.1.3", "8.8.1.4", "8.8.1.5", "8.8.1.6"]
    assert {"term": {"honeypot.internal_probe": True}} in asked[0][1]["query"]["bool"]["must_not"]


def test_worth_orders_the_same_requests_and_changes_no_answer(monkeypatch, tmp_path):
    """Same records, once without their worth as before and once with it: the
    same requests are queued, the same number is sent and every address that
    was asked about in both has the same answer."""
    with_worth = _ips(1, 200, 1)
    for i, c in enumerate(with_worth):
        c["worth"] = (0, 0, 0, 1, 2, 4)[i % 6]
    plain = [{k: v for k, v in c.items() if k != "worth"} for c in with_worth]
    results = []
    for name, cands in (("plain", plain), ("worth", with_worth)):
        root = tmp_path / name
        root.mkdir()
        db = urf.open_db(str(root))
        urf.enqueue(db, cands, 1_800_000_000, set(), set(), None)
        queued = set(db.execute("SELECT source, indicator, itype, queued_at FROM queue"))
        order = []
        while row := urf.next_queued(db, "abuseipdb", urf.BUSIEST_FIRST, 1_800_000_000)[0]:
            order.append(row[0])
            db.execute("DELETE FROM queue WHERE source='abuseipdb' AND indicator=?", (row[0],))
        results.append((queued, order))
        db.close()
    (queued, order), (queued_worth, order_worth) = results
    assert queued == queued_worth
    assert sorted(order) == sorted(order_worth) and order != order_worth
    value = {c["value"]: c["worth"] for c in with_worth}
    assert [value[ip] for ip in order_worth] == sorted(value.values(), reverse=True)


def test_an_address_worth_little_still_gets_its_turn(tmp_path):
    """Thirty addresses that did something and ten busy ones that didn't are
    queued at once, with a budget for twenty look-ups: a fifth goes to the ten."""
    clock = Clock()
    cands = [{**c, "worth": 2} for c in _ips(1, 30, 1)] + _ips(2, 10, 500)
    path = tmp_path / "candidates.json"
    path.write_text(json.dumps({"candidates": cands}))
    fake = _found_nothing()
    kd = keydir(tmp_path, **{"abuseipdb-api-key": "ABUSE-KEY-0001"})
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(urf, "http", fake)
        patch.setitem(urf.PROVIDERS["abuseipdb"], "limit", 20)
        urf.lookup_pass(str(tmp_path), str(path), 9000, {"abuseipdb"}, kd, clock.sleep, clock, None)
    got = _asked(fake)
    assert len(got) == 20, "the budget is what it was"
    assert sum(ip.startswith("8.8.2.") for ip in got) == 4


def test_worth_never_reaches_the_place_of_an_outdated_warning():
    for worth in (7, 99, 2.5, -3):
        got = urf.priority_for({}, {"priority": 10**15, "worth": worth}, 0)
        assert 0 <= got < urf.WARNED, worth
