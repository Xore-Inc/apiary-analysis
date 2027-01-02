#!/usr/bin/env python3
"""Reputation feeds and lookup services (#4339 follow-up, "feeds-2").

Builds on feeds/upstream-knowledge-sync.py (same versioned store
`DIR/upstream/<source>/<version>/`, manifests, status files, ES helpers) and
adds two kinds of upstream source:

  feeds     downloads, one version per change: abuse.ch Feodo Tracker and
            SSLBL (with the abuse.ch Auth-Key), Spamhaus DROP/EDROP/ASN-DROP, FireHOL
            level1, ET compromised IPs, blocklist.de, CINS Army, the Tor exit
            list, DShield, OpenPhish community, and the CIRCL and Botvrij.eu
            MISP OSINT feeds. Each is parsed into indicator rows
            (ip / cidr / domain / url / sha256 / ja3 / cert_sha1) that
            `load` puts in apiary-knowledge-ioc-v1, the table the ingest
            pipeline `apiary-reputation-enrich` matches events against.
  lookups   per-indicator reputation from AbuseIPDB, AlienVault OTX, CrowdSec
            CTI, GreyNoise Community, VirusTotal (public), Hybrid Analysis,
            MalShare, Pulsedive, URLScan and Shodan InternetDB.

Lookup rules (enforced here, not by convention):

  * only IP addresses, SHA-256 hashes and (where the service is lookup-only)
    domain names are ever sent. There is no code path that uploads a file or
    submits a URL for scanning: only the read endpoints below are called
    (VirusTotal GET /ip_addresses|files|domains, URLScan GET /search, Hybrid
    Analysis GET /overview, Pulsedive indicator.php, MalShare details, ...);
  * never the fleet's own addresses, private / reserved ranges, or the fleet's
    own domains (`lookupable_*`), checked again at the moment of the call;
  * results are cached in SQLite with a TTL per source (a shorter one for
    "not found"); a fresh cache entry is never looked up again;
  * a persistent queue per provider with a daily (or weekly) budget, a pacing
    interval, exponential backoff on 429 / 5xx / timeouts (Retry-After
    honoured) and a stop on a rejected key until the key file changes;
  * keys are read from root 0600 files, only ever placed in a request header
    or, for the two providers that accept nothing else (MalShare, Pulsedive),
    in the query string of one HTTPS request; never in argv, logs, status
    files or error text (messages are built without the URL).

Commands:

  validate  [--key-dir D]            one harmless call per key, valid / invalid
                                     / rate-limited, no key in the output
  fetch     --root R [--sources ..]  feeds into R/upstream/<source>/<version>/
  sandbox-addresses --out FILE DIR.. (host, no network) the public addresses the
                                     sandbox result files name, nothing else
  candidates --out FILE              (ES client network) public source IPs,
                                     the servers captured download URLs name,
                                     the addresses sandbox runs carry or contact,
                                     payload hashes and DNS-decoy domains seen
  lookup    --root R --candidates F  (host with internet) queue pass, writes
                                     R/reputation/export/*.jsonl + status files
  load      --root R                 (ES client network) feeds -> ioc index,
                                     lookups -> reputation index, meta rows,
                                     enrich policies executed

Exit status: 0 done, 2 a fetch / load step failed.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import email.utils
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import re
import sqlite3
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException

HERE = os.path.dirname(os.path.abspath(__file__))


def _sibling():
    spec = importlib.util.spec_from_file_location(
        "upstream_knowledge_sync", os.path.join(HERE, "upstream-knowledge-sync.py")
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules["upstream_knowledge_sync"] = mod
    spec.loader.exec_module(mod)
    return mod


K = _sibling()

USER_AGENT = "apiary-reputation-feeds/1"
KEY_DIR = "/etc/apiary"
IOC_INDEX = K.IOC_INDEX
# #4706: lists whose maintainer takes an entry off when it is no longer true.
# Being on one is a current statement, and leaving it is a withdrawal. Every
# other list drops its entries by age, so there neither says anything.
MAINTAINED = ("spamhaus-drop", "spamhaus-asndrop", "tor-exit")
# What a maintained list withdrew, for the reputation page only.
ENDED_INDEX = "apiary-knowledge-ioc-ended-v1"
ENDED_KEEP_DAYS = 90
# A maintained list that loses more than this share at once is not believed
# until the same entries are missing again this much later: every row it lost
# would read as taken off by its publisher.
SHRINK_SHARE = 1 / 3
SHRINK_AGAIN_S = 12 * 3600
# "The same entries": the two losses differ in at most this share of all they
# name. A list that changes by the hour is never twice exactly alike.
SHRINK_CHANGED = 1 / 10
SHRUNK_FILE = "shrunk.json"
REP_INDEX = "apiary-knowledge-reputation-v1"
META_INDEX = K.META_INDEX
POLICIES = (
    "apiary-ioc-ip-v1",
    "apiary-ioc-sha256-v1",
    "apiary-ioc-ja3-v1",
    "apiary-ioc-certsha1-v1",
    "apiary-reputation-v2",
)
KEEP_VERSIONS = K.KEEP_VERSIONS
MAX_DOWNLOAD = 160 << 20

# ---------------------------------------------------------------------------
# Feeds (downloads)
# ---------------------------------------------------------------------------

ABUSECH_LICENCE = {
    "name": "abuse.ch terms of use (CC0 data, fair use)",
    "url": "https://abuse.ch/terms-of-use/",
    "notice": "IOC data by abuse.ch.",
}

# source -> definition. `verdict` is what a match means for an event; `urls`
# are fetched in order; `stale` is the window in hours (daily feeds 36).
FEEDS: dict[str, dict] = {
    "feodo-tracker": {
        "upstream": "abuse.ch Feodo Tracker botnet C2 IP blocklist",
        "verdict": "malicious",
        "stale": 36,
        "auth": "abusech",
        "urls": ["https://feodotracker.abuse.ch/downloads/ipblocklist.json"],
        "parser": "feodo",
        "min_rows": 0,
        "licence": {**ABUSECH_LICENCE, "notice": "Feodo Tracker by abuse.ch."},
    },
    "sslbl": {
        "upstream": "abuse.ch SSL Blacklist (JA3 fingerprints, certificate SHA-1, botnet C2 IPs)",
        "verdict": "malicious",
        "stale": 36,
        "auth": "abusech",
        "urls": [
            "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
            "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
            "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        ],
        "parser": "sslbl",
        "min_rows": 10,
        "licence": {**ABUSECH_LICENCE, "notice": "SSLBL by abuse.ch."},
    },
    "spamhaus-drop": {
        "upstream": "Spamhaus DROP (EDROP is merged into DROP since 2024)",
        "verdict": "malicious",
        "stale": 36,
        "urls": [
            "https://www.spamhaus.org/drop/drop_v4.json",
            "https://www.spamhaus.org/drop/drop_v6.json",
            "https://www.spamhaus.org/drop/edrop.txt",
        ],
        "parser": "spamhaus",
        "min_rows": 100,
        "licence": {
            "name": "Spamhaus DROP terms (free to use to protect your own networks; no redistribution)",
            "url": "https://www.spamhaus.org/drop/",
            "notice": "The Spamhaus Project SLU, DROP list.",
        },
    },
    "spamhaus-asndrop": {
        "upstream": "Spamhaus ASN-DROP (whole networks, by AS number)",
        "verdict": "malicious",
        "stale": 36,
        "urls": ["https://www.spamhaus.org/drop/asndrop.json"],
        "parser": "asndrop",
        "min_rows": 50,
        "licence": {
            "name": "Spamhaus DROP terms of use (free of charge; credit Spamhaus)",
            "url": "https://www.spamhaus.org/drop/terms/",
            "notice": "The Spamhaus Project SLU, ASN-DROP list.",
        },
    },
    "firehol-level1": {
        "upstream": "FireHOL level1 netset (dshield, feodo, fullbogons, spamhaus_drop)",
        "verdict": "malicious",
        "stale": 36,
        "urls": [
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
        ],
        "parser": "netset",
        "min_rows": 500,
        "licence": {
            "name": "FireHOL blocklist-ipsets (each list keeps the terms of its sources)",
            "url": "https://github.com/firehol/blocklist-ipsets",
            "notice": "FireHOL IP lists, http://iplists.firehol.org/",
        },
    },
    "et-compromised": {
        "upstream": "Emerging Threats compromised IPs",
        "verdict": "malicious",
        "stale": 36,
        "urls": ["https://rules.emergingthreats.net/blockrules/compromised-ips.txt"],
        "parser": "iplist",
        "min_rows": 50,
        "licence": {
            "name": "Emerging Threats Open (BSD)",
            "url": "https://rules.emergingthreats.net/OPEN_download_instructions.html",
            "notice": "Proofpoint Emerging Threats Open.",
        },
    },
    "blocklist-de": {
        "upstream": "blocklist.de all attacker IPs (last 48 h)",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://lists.blocklist.de/lists/all.txt"],
        "parser": "iplist",
        "min_rows": 1000,
        "licence": {
            "name": "blocklist.de export terms (free use, no abuse of the service)",
            "url": "https://www.blocklist.de/en/export.html",
            "notice": "blocklist.de",
        },
    },
    "cins-army": {
        "upstream": "CINS Army list (CI Army bad guys)",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://cinsscore.com/list/ci-badguys.txt"],
        "parser": "iplist",
        "min_rows": 1000,
        "licence": {
            "name": "CINS Score free list (free use)",
            "url": "https://cinsscore.com/",
            "notice": "Collective Intelligence Network Security.",
        },
    },
    "tor-exit": {
        "upstream": "Tor Project bulk exit list",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://check.torproject.org/torbulkexitlist"],
        "parser": "iplist",
        "min_rows": 200,
        "tags": ["tor-exit", "anonymizer"],
        "licence": {
            "name": "Tor Project public relay data (CC0 1.0)",
            "url": "https://metrics.torproject.org/",
            "notice": "The Tor Project.",
        },
    },
    "dshield": {
        "upstream": "DShield / SANS ISC recommended block list",
        "verdict": "suspicious",
        "stale": 36,
        "urls": ["https://feeds.dshield.org/block.txt"],
        "parser": "dshield",
        "min_rows": 5,
        "licence": {
            "name": "DShield data, CC BY-NC-SA 2.5 (attribution, non-commercial)",
            "url": "https://isc.sans.edu/dshield/license.html",
            "notice": "DShield.org / SANS Internet Storm Center.",
        },
    },
    "openphish": {
        "upstream": "OpenPhish community phishing URLs",
        "verdict": "malicious",
        "stale": 36,
        "urls": ["https://openphish.com/feed.txt"],
        "parser": "openphish",
        "min_rows": 10,
        "tags": ["phishing"],
        "licence": {
            "name": "OpenPhish community feed (free, non-commercial use)",
            "url": "https://openphish.com/phishing_feeds.html",
            "notice": "OpenPhish community feed.",
        },
    },
    "misp-circl": {
        "upstream": "CIRCL OSINT feed (MISP)",
        "verdict": "suspicious",
        "stale": 36,
        "misp": "https://www.circl.lu/doc/misp/feed-osint/",
        "urls": [],
        "parser": "misp",
        "min_rows": 100,
        "licence": {
            "name": "CIRCL OSINT feed (TLP:CLEAR / white events, attribution to CIRCL and the event authors)",
            "url": "https://www.circl.lu/doc/misp/feed-osint/",
            "notice": "CIRCL OSINT feed, https://www.circl.lu/",
        },
    },
    "misp-botvrij": {
        "upstream": "Botvrij.eu OSINT feed (MISP)",
        "verdict": "suspicious",
        "stale": 36,
        "misp": "https://www.botvrij.eu/data/feed-osint/",
        "urls": [],
        "parser": "misp",
        "min_rows": 50,
        "licence": {
            "name": "Botvrij.eu terms (free to use, no resale of the data)",
            "url": "https://www.botvrij.eu/",
            "notice": "Copyright cudeso.be, Botvrij.eu.",
        },
    },
}
FEED_SCHEDULE = dict.fromkeys(FEEDS, "daily")
MISP_RECENT_DAYS = 900
MISP_MAX_EVENTS = 500
# One run downloads for at most this long; what it fetched stays in the event
# cache, so a slow server only delays the first complete version by a few runs.
MISP_BUDGET_S = 600
# An event with more indicators than this is a bulk list (one CIRCL event holds
# 270k domains), not an incident: it is recorded as skipped, not loaded.
MISP_MAX_EVENT_ROWS = 20000
# Part of the digest of a MISP list: a changed reading of the same events (which
# attributes count, how a value is kept) is a new list.
MISP_PARSER_REVISION = 2

LOOKUP_HOSTS = {
    "api.abuseipdb.com",
    "otx.alienvault.com",
    "cti.api.crowdsec.net",
    "api.greynoise.io",
    "www.virustotal.com",
    "hybrid-analysis.com",
    "malshare.com",
    "pulsedive.com",
    "urlscan.io",
    "internetdb.shodan.io",
    "feodotracker.abuse.ch",
    "sslbl.abuse.ch",
    "www.spamhaus.org",
    "rules.emergingthreats.net",
    "lists.blocklist.de",
    "cinsscore.com",
    "check.torproject.org",
    "feeds.dshield.org",
    "openphish.com",
    "www.circl.lu",
    "www.botvrij.eu",
}
K.ALLOWED_HOSTS.update(LOOKUP_HOSTS)


def now_s() -> str:
    return K.now()


def parse_ts(text: str) -> float:
    try:
        return dt.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return 0.0


def iso(ts: float) -> str:
    return (
        dt.datetime.fromtimestamp(ts, dt.UTC)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


# ---- tiny HTTP layer ------------------------------------------------------


class Resp:
    def __init__(self, status: int, headers: dict, body: bytes, length_told: bool = True):
        self.status, self.headers, self.body = status, headers, body
        self.length_told = length_told

    def json(self):
        return json.loads(self.body.decode("utf-8", "replace"))


class _Refuse(urllib.request.HTTPRedirectHandler):
    """Keyed calls never follow a redirect: a key must not leave for another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_KEYED = urllib.request.build_opener(_Refuse)


def http(
    url: str,
    headers: dict | None = None,
    timeout: int = 60,
    keyed: bool = False,
    data: bytes | None = None,
    limit: int = MAX_DOWNLOAD,
) -> Resp:
    """One HTTPS request; a 4xx/5xx answer is returned, not raised. A transport
    problem raises a URLError/OSError whose text never contains the URL."""
    K.checked_url(url)
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, **(headers or {})}, data=data
    )
    opener = _KEYED if keyed else K._OPENER
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = K.read_whole(resp, limit + 1)
            if len(body) > limit:
                raise OSError("download larger than the allowed size")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return Resp(resp.status, headers, body, K.length_told(resp))
    except urllib.error.HTTPError as e:
        try:
            body = e.read(1 << 20)
        except (OSError, HTTPException):
            body = b""
        return Resp(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body)
    except K.CutOff:
        raise  # its text says what happened and names no URL
    except (urllib.error.URLError, TimeoutError, OSError, HTTPException) as e:
        # HTTPException: a body cut off midway (IncompleteRead) is retried too (#74).
        reason = getattr(e, "reason", e)
        raise OSError(f"{type(reason).__name__}") from None


# A feed download is one request a day. One stalled connection or one 5xx
# from a CDN edge used to cost the whole day and tripped the freshness alarm
# (#4632: spamhaus-drop, a 300 s read timeout; #4571: urlhaus, one 502).
# So a feed download is retried a few times within the run, each attempt with
# a shorter timeout. Lookups keep their own queue backoff and never use this.
FEED_ATTEMPTS = 3
FEED_TIMEOUT_S = 120
FEED_RETRY_PAUSE_S = 30
FEED_TRANSIENT_STATUS = {429, 500, 502, 503, 504}
_sleep = time.sleep


def http_feed(url: str, headers: dict | None = None, timeout: int = FEED_TIMEOUT_S) -> Resp:
    """`http()` for a feed download: a transport error (timeout, reset) or a
    transient status is retried up to FEED_ATTEMPTS times with a growing pause.
    Returns the last answer, or raises the last transport error."""
    last_err: OSError | None = None
    for attempt in range(1, FEED_ATTEMPTS + 1):
        try:
            r = http(url, headers=headers, timeout=timeout)
        except OSError as e:
            last_err, r = e, None
        if r is not None and r.status not in FEED_TRANSIENT_STATUS:
            return r
        if attempt == FEED_ATTEMPTS:
            break
        why = f"HTTP {r.status}" if r is not None else str(last_err)
        print(
            f"upstream-reputation-feeds: {os.path.basename(urllib.parse.urlsplit(url).path)}"
            f" attempt {attempt}/{FEED_ATTEMPTS} failed ({why}), retrying",
            file=sys.stderr,
        )
        _sleep(FEED_RETRY_PAUSE_S * attempt)
    if r is not None:
        return r
    raise last_err or OSError("no answer")


# ---- address rules --------------------------------------------------------

_NON_PUBLIC = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "2001:db8::/32",
        "64:ff9b::/96",
        "::ffff:0:0/96",
        # An IPv4 address in an IPv6 form (6to4, Teredo): it can be one of ours.
        "2002::/16",
        "2001::/32",
    )
]

# What is given out for use on the Internet; every other IPv6 address is some
# other writing of an IPv4 one or not reached from outside.
GLOBAL_IPV6 = ipaddress.ip_network("2000::/3")

# The fleet's own addresses, each a network: a range counts whole.
Own = frozenset[ipaddress.IPv4Network | ipaddress.IPv6Network]


def networks(text: str, where: str = "") -> tuple[Own, list[str]]:
    """The addresses and ranges in a list (commas, blanks or lines between them,
    `#` starts a comment), and where an entry is neither. The entry itself is
    never named: it may be one of ours."""
    out, bad = set(), []
    for number, line in enumerate(text.removeprefix("\ufeff").splitlines(), 1):
        # Our settings write a list as `[!192.0.2.1, "198.51.100.0/24"]` too.
        for part in re.split(r"[\s,]+", re.sub(r"[][\"'!]", "", line.split("#", 1)[0])):
            try:
                if part:
                    out.add(ipaddress.ip_network(part, strict=False))
            except ValueError:
                bad.append(f"{where} line {number} is neither an address nor a range")
    return frozenset(out), bad


def is_own(ip, own: Own) -> bool:
    return any(ip.version == net.version and ip in net for net in own)


def carried(ip) -> list:
    """The IPv4 addresses an IPv6 address may carry: its last 32 bits (ISATAP,
    NAT64, mapped), and those of 6to4 and Teredo."""
    if ip.version == 4:
        return []
    n = int(ip)
    inside = [n & 0xFFFFFFFF]
    if n >> 112 == 0x2002:
        inside.append(n >> 80 & 0xFFFFFFFF)
    if n >> 96 == 0x20010000:
        inside += [n >> 64 & 0xFFFFFFFF, ~n & 0xFFFFFFFF]
    return [ipaddress.IPv4Address(part) for part in inside]


def is_ours(ip, own: Own) -> bool:
    """Ours as it is, or as the IPv4 address inside an IPv6 one."""
    return any(is_own(one, own) for one in [ip, *carried(ip)])


def is_public(net) -> bool:
    """Whether a network holds addresses that are reached from outside."""
    if net.version == 6 and not net.overlaps(GLOBAL_IPV6):
        return False
    return not any(net.version == n.version and net.subnet_of(n) for n in _NON_PUBLIC)


def own_file(name: str) -> tuple[str, str]:
    """(content, what is wrong with the file). A file that is not there has no
    content; whether that is wrong, the caller says."""
    try:
        with open(os.path.join(KEY_DIR, name), encoding="utf-8") as f:  # operator files
            return f.read(), ""
    except FileNotFoundError:
        return "", ""
    except (OSError, UnicodeDecodeError) as e:
        return "", f"{name} cannot be read ({type(e).__name__})"


OWN_FILES = ("feeds-own-ips", "feeds-own-ips.extra")


OWN_SETTINGS = ("HONEYPOT_SELF_IPS", "ES_HOME_NET", "PUBLIC_IP", "APIARY_OWN_IPS")


def own_lists() -> tuple[Own, list[str]]:
    """The fleet's own addresses: HONEYPOT_SELF_IPS / ES_HOME_NET / PUBLIC_IP /
    APIARY_OWN_IPS, /etc/apiary/feeds-own-ips and .extra; and what is wrong with
    them."""
    # feeds-own-ips is written by install-upstream-feeds.sh (stacks' .env + this
    # host's addresses); feeds-own-ips.extra is the operator's own list (the VPS's
    # public addresses, ...) and is never overwritten.
    known, problems = set(), []
    for name in OWN_SETTINGS:
        nets, bad = networks(os.environ.get(name, ""), name)
        known |= nets
        problems += bad
    for name in OWN_FILES:
        text, problem = own_file(name)
        nets, bad = networks(text, name)
        known |= nets
        problems += [problem] if problem else bad
    return frozenset(known), problems


def own_addresses() -> Own:
    return own_lists()[0]


def own_problem() -> str:
    """Why nothing may be asked about: without the list of our own addresses,
    or with an entry in it that nobody can read, nobody can say that an address
    is not ours. Empty when all is well."""
    own, problems = own_lists()
    if not problems and not any(map(is_public, own)):
        problems = ["there is no public address in the list of our own addresses"]
    if problems:
        return f"nothing is looked up: {'; '.join(problems)} (feeds/install-upstream-feeds.sh writes it to {KEY_DIR})"
    return ""


def own_domains() -> set[str]:
    """Our own domains. A list with an entry that is no domain name counts as
    no list: a misspelled one would match nothing and let the name through."""
    raw = (
        os.environ.get("APIARY_OWN_DOMAINS", "")
        + "\n"
        + own_file("feeds-own-domains")[0].removeprefix("\ufeff")
    )
    names = re.split(r"[\s,]+", re.sub(r"#.*", "", raw))
    known = {d.lower().removeprefix("*.").strip(".") for d in names if d}
    return known if all(map(DOMAIN.match, known)) else set()


def public_address(text: str, own: Own) -> str | None:
    """An address that may be asked about, as it is always written; None for
    one of ours, a private or reserved one, one with a zone (what stands behind
    the % is free text) and anything that is no address."""
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if getattr(ip, "scope_id", None) is not None or ip.is_multicast or ip.is_unspecified:
        return None
    if is_ours(ip, own) or any(ip in net for net in _NON_PUBLIC if net.version == ip.version):
        return None
    if ip.version == 6 and ip not in GLOBAL_IPV6:
        return None
    return str(ip)


def lookupable_ip(text: str, own: Own) -> bool:
    return public_address(text, own) is not None


SHA256 = re.compile(r"^[0-9a-f]{64}$")
DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$"
)
INTERNAL_TLDS = {
    "local",
    "localhost",
    "internal",
    "lan",
    "home",
    "corp",
    "intranet",
    "arpa",
    "invalid",
    "test",
    "example",
    "onion",
}


def written_in(name: str) -> list:
    """The addresses a name writes out, as providers name their lines and as the
    parsers of addresses read them: four numbers in either order (decimal, octal,
    or two hex digits each), one number (decimal, hex, twelve digits), the last
    two or three numbers in one, or an IPv6 address with dashes. The same rule as
    apiary-backend's own_addresses.rs; both read tests/own-name-vectors.json."""
    whole = []

    def numbers(parts: list[str], base: int, top: int = 256) -> list[int]:
        digits = {8: "[0-7]+", 10: "[0-9]+", 16: "[0-9a-f]+"}[base]
        if not all(re.fullmatch(digits, part) for part in parts):
            return []
        read = [int(part[-40:], base) for part in parts]
        return read if all(n < top for n in read) else []

    parts = [part.removeprefix("0x") for part in re.split(r"[._-]", name)]
    bare = [re.sub(r"^[a-z]+", "", part) for part in parts]
    fours = []
    for at in range(len(parts) - 3):
        four = parts[at : at + 4]
        fours.append(numbers(bare[at : at + 4], 10))
        if all(len(part) > 1 and part[0] == "0" for part in four):
            fours.append(numbers(four, 8))
        if all(len(part) <= 2 for part in four):
            fours.append(numbers(four, 16))
    whole += [int.from_bytes(bytes(four), "big") for four in fours if four]
    whole += [int(part, 16) for part in parts if re.fullmatch("[0-9a-f]{8}", part)]
    for part in bare:
        whole += [n for n in numbers([part], 10, 1 << 32) if n >= 1 << 24]
        if len(part) == 12:
            padded = numbers([part[k : k + 3] for k in range(0, 12, 3)], 10)
            whole += [int.from_bytes(bytes(padded), "big")] if padded else []
    for size, top in ((2, 1 << 24), (3, 1 << 16)):
        for at in range(len(bare) - size + 1):
            head = numbers(bare[at : at + size - 1], 10)
            rest = numbers([bare[at + size - 1]], 10, top)
            if head and rest and rest[0] > 255:
                whole.append(int.from_bytes(bytes(head), "big") << 8 * (5 - size) | rest[0])
    found = [
        ipaddress.IPv4Address(four)
        for n in whole
        for four in (n.to_bytes(4, "big"), n.to_bytes(4, "little"))
    ]
    for label in name.split("."):
        try:
            found.append(ipaddress.IPv6Address(label.replace("-", ":")))
        except ValueError:
            continue
    return found


def names_us(name: str, owns: set[str], own: Own) -> bool:
    """Whether a name is ours, or says one of our names or addresses: whoever
    asks our DNS decoy chooses the name."""
    if any(f".{o}." in f".{name}." for o in owns):
        return True
    return any(is_ours(ip, own) for ip in written_in(name))


def lookupable_domain(text: str, owns: set[str], own: Own) -> bool:
    if not owns:  # nobody can say that it is not ours
        return False
    d = text.strip().lower().strip(".")
    if not DOMAIN.match(d) or d.rsplit(".", 1)[-1] in INTERNAL_TLDS:
        return False
    try:
        ipaddress.ip_address(d)
        return False
    except ValueError:
        pass
    return not names_us(d, owns, own)


def lookupable(itype: str, value: str, own: Own, domains: set[str]) -> bool:
    if not isinstance(value, str):
        return False
    if itype == "ip":
        return lookupable_ip(value, own)
    if itype == "sha256":
        return bool(SHA256.match(value))
    if itype == "domain":
        return lookupable_domain(value, domains, own)
    return False


def read_key(name: str, key_dir: str = KEY_DIR) -> str | None:
    """The key in /etc/apiary/<name>, or None. Refuses anything that is not one
    printable token (a newline or space would be header injection)."""
    try:
        with K.confined_open(
            key_dir, os.path.join(key_dir, os.path.basename(name))
        ) as f:  # operator-owned 0600 secret, confined to the key directory
            key = f.read().strip()
    except (OSError, ValueError):
        return None
    if not key or not re.fullmatch(r"[\x21-\x7e]{8,512}", key):
        return None
    return key


def key_fingerprint(name: str, key_dir: str = KEY_DIR) -> str:
    """Changes when the key file does; reveals nothing of the key."""
    try:
        st = os.stat(os.path.join(key_dir, name))
    except OSError:
        return ""
    return f"{int(st.st_mtime)}:{st.st_size}"


# ---- parsers (pure) -------------------------------------------------------


def _clean_lines(text: str):
    for raw in text.splitlines():
        line = raw.strip()
        if line and not line.startswith(("#", ";", "//")):
            yield line


def net_row(token: str, **extra) -> dict | None:
    token = token.strip()
    try:
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            if net.num_addresses == 1:
                return {"type": "ip", "value": str(net.network_address), **extra}
            return {"type": "cidr", "value": str(net), **extra}
        return {"type": "ip", "value": str(ipaddress.ip_address(token)), **extra}
    except ValueError:
        return None


def parse_iplist(text: str) -> list[dict]:
    rows = []
    for line in _clean_lines(text):
        row = net_row(re.split(r"[\s;,#]", line, maxsplit=1)[0])
        if row:
            rows.append(row)
    return rows


def parse_dshield(text: str) -> list[dict]:
    rows = []
    for line in _clean_lines(text):
        f = line.split("\t")
        if len(f) < 4 or not f[2].isdigit():
            continue
        row = net_row(
            f"{f[0]}/{f[2]}",
            reference="https://isc.sans.edu/",
            threat="attacks",
            tags=[f"attacks:{f[3]}"] + ([f"as:{f[4]}"] if len(f) > 4 and f[4] != "-" else []),
        )
        if row:
            rows.append(row)
    return rows


def parse_spamhaus(text: str) -> list[dict]:
    rows = []
    for line in _clean_lines(text):
        if line.startswith("{"):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if not isinstance(d, dict) or "cidr" not in d:
                continue
            row = net_row(
                d["cidr"],
                reference=f"https://www.spamhaus.org/sbl/query/{d.get('sblid', '')}",
                threat="hijacked netblock",
                tags=[t for t in (d.get("sblid"), d.get("rir")) if t],
            )
        else:
            tok, _, sbl = line.partition(";")
            row = net_row(
                tok,
                reference=f"https://www.spamhaus.org/sbl/query/{sbl.strip()}",
                threat="hijacked netblock",
                tags=[sbl.strip()] if sbl.strip() else [],
            )
        if row:
            rows.append(row)
    return rows


def parse_asndrop(text: str) -> list[dict]:
    """One JSON object a line; the value is the AS number alone."""
    rows = []
    for line in _clean_lines(text):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict) or type(d.get("asn")) is not int:
            continue
        if not 0 < d["asn"] < 1 << 32:
            continue
        rows.append(
            {
                "type": "asn",
                "value": str(d["asn"]),
                "threat": f"network on Spamhaus ASN-DROP: {str(d.get('asname', ''))[:120]}",
                "tags": [
                    t
                    for t in (d.get("rir"), d.get("cc"))
                    if isinstance(t, str) and 0 < len(t) <= 20
                ],
                "reference": "https://www.spamhaus.org/drop/",
            }
        )
    return rows


def parse_feodo(text: str) -> list[dict]:
    data = json.loads(text)
    rows = []
    for d in data if isinstance(data, list) else []:
        row = net_row(
            str(d.get("ip_address", "")),
            malware=d.get("malware") or "",
            threat="botnet C2",
            first_seen=d.get("first_seen") or "",
            last_seen=d.get("last_online") or "",
            status=d.get("status") or "",
            reference=f"https://feodotracker.abuse.ch/browse/host/{d.get('ip_address')}/",
            tags=[
                t
                for t in (
                    f"port:{d.get('port')}" if d.get("port") else "",
                    f"as:{d.get('as_name')}" if d.get("as_name") else "",
                )
                if t
            ],
        )
        if row:
            rows.append(row)
    return rows


def parse_sslbl(ja3: str, certs: str, ips: str) -> list[dict]:
    rows = []
    for r in csv.reader(_clean_lines(ja3), skipinitialspace=True):
        if len(r) >= 4 and re.fullmatch(r"[0-9a-f]{32}", r[0].lower()):
            rows.append(
                {
                    "type": "ja3",
                    "value": r[0].lower(),
                    "first_seen": r[1],
                    "last_seen": r[2],
                    "malware": r[3],
                    "threat": "malicious TLS client",
                    "reference": f"https://sslbl.abuse.ch/ja3-fingerprints/{r[0].lower()}/",
                }
            )
    for r in csv.reader(_clean_lines(certs), skipinitialspace=True):
        if len(r) >= 3 and re.fullmatch(r"[0-9a-f]{40}", r[1].lower()):
            rows.append(
                {
                    "type": "cert_sha1",
                    "value": r[1].lower(),
                    "first_seen": r[0],
                    "malware": r[2],
                    "threat": "botnet C2 certificate",
                    "reference": f"https://sslbl.abuse.ch/ssl-certificates/sha1/{r[1].lower()}/",
                }
            )
    for r in csv.reader(_clean_lines(ips), skipinitialspace=True):
        if len(r) >= 3:
            row = net_row(
                r[1],
                first_seen=r[0],
                threat="botnet C2",
                tags=[f"port:{r[2]}"],
                reference="https://sslbl.abuse.ch/ssl-certificates/",
            )
            if row:
                rows.append(row)
    return rows


# The longest address the backend asks about (reputation.rs URL_MAX), in bytes. A
# longer one is left out and counted: a cut one would be an address no source
# named, and two that begin alike would be one (#126).
URL_BYTES = 2048


def parse_openphish(text: str, left_out: dict[str, int] | None = None) -> list[dict]:
    rows, seen = [], set()
    for line in _clean_lines(text):
        if not line.startswith(("http://", "https://")):
            continue
        if len(line.encode()) <= URL_BYTES:
            rows.append(
                {
                    "type": "url",
                    "value": line,
                    "threat": "phishing",
                    "tags": ["phishing"],
                    "reference": "https://openphish.com/",
                }
            )
        elif left_out is not None:
            left_out["url_too_long"] = left_out.get("url_too_long", 0) + 1
        host = (urllib.parse.urlsplit(line).hostname or "").lower()
        if host and host not in seen and DOMAIN.match(host):
            seen.add(host)
            rows.append(
                {
                    "type": "domain",
                    "value": host,
                    "threat": "phishing",
                    "tags": ["phishing"],
                    "reference": "https://openphish.com/",
                }
            )
    return rows


MISP_TYPES = {
    "ip-src": "ip",
    "ip-dst": "ip",
    "ip-src|port": "ip",
    "ip-dst|port": "ip",
    "domain": "domain",
    "hostname": "domain",
    "domain|ip": "domain",
    "url": "url",
    "sha256": "sha256",
    "ja3-fingerprint-md5": "ja3",
    "x509-fingerprint-sha1": "cert_sha1",
}


def misp_flag(value) -> bool | None:
    """A MISP boolean in the forms feeds write it (true, 1, "1", "false"). Absent
    is not set; anything else is None and the attribute is left out (#86)."""
    if value is None:
        return False
    if isinstance(value, int):
        return bool(value) if value in (0, 1) else None
    if isinstance(value, str) and value.lower() in ("0", "1", "true", "false"):
        return value.lower() in ("1", "true")
    return None


def _dicts(value) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        raise ValueError("not a list of objects")
    return value


def misp_attributes(e: dict):
    """(attribute, deleted) of an event and of its objects: what a deleted event
    or object holds is deleted with it (#86)."""
    gone = misp_flag(e.get("deleted"))
    for a in _dicts(e.get("Attribute")):
        yield a, (gone, misp_flag(a.get("deleted")))
    for o in _dicts(e.get("Object")):
        removed = misp_flag(o.get("deleted"))
        for a in _dicts(o.get("Attribute")):
            yield a, (gone, removed, misp_flag(a.get("deleted")))


def misp_rows(event: dict, base: str, left_out: dict[str, int] | None = None) -> list[dict]:
    """Detection-worthy (to_ids) indicators of one MISP event, each linked to the
    event as its "pulse": id, title, author, link. `left_out` counts by reason
    the attributes that give none."""
    e = event.get("Event", event)
    uuid, info = e.get("uuid", ""), (e.get("info") or "")[:300]
    orgc = ((e.get("Orgc") or {}).get("name") or "")[:120]
    tags = [
        t.get("name", "")[:80]
        for t in (e.get("Tag") or [])
        if t.get("name") and not t["name"].startswith("tlp:")
    ][:8]
    left_out = {} if left_out is None else left_out

    def leave(why: str) -> None:
        left_out[why] = left_out.get(why, 0) + 1

    rows = []
    for a, deleted in misp_attributes(e):
        t = MISP_TYPES.get(a.get("type", ""))
        to_ids = misp_flag(a.get("to_ids"))
        if True in deleted:
            leave("deleted")
            continue
        if None in deleted or to_ids is None:
            leave("malformed_flag")
            continue
        if not t:
            leave("unsupported")
            continue
        if not to_ids:
            leave("context" if "to_ids" in a else "no_detection_flag")
            continue
        value = str(a.get("value", "")).strip()
        if "|" in a.get("type", ""):
            value = value.split("|")[0]
        value = value.lower() if t in ("domain", "sha256", "ja3", "cert_sha1") else value
        common = {
            "first_seen": e.get("date", ""),
            "pulse_id": uuid,
            "pulse_name": info,
            "pulse_author": orgc,
            "pulse_url": f"{base}{uuid}.json",
            "reference": f"{base}{uuid}.json",
            "tags": tags,
            "threat": (a.get("category") or "")[:80],
        }
        if t == "ip":
            row = net_row(value, **common)
        elif t == "domain" and DOMAIN.match(value):
            row = {"type": "domain", "value": value, **common}
        elif t == "sha256" and SHA256.match(value):
            row = {"type": "sha256", "value": value, **common}
        elif t == "url" and value.startswith(("http://", "https://")):
            if len(value.encode()) > URL_BYTES:
                leave("url_too_long")
                continue
            row = {"type": "url", "value": value, **common}
        elif t == "ja3" and re.fullmatch(r"[0-9a-f]{32}", value):
            row = {"type": "ja3", "value": value, **common}
        elif t == "cert_sha1" and re.fullmatch(r"[0-9a-f]{40}", value):
            row = {"type": "cert_sha1", "value": value, **common}
        else:
            row = None
        if row:
            rows.append(row)
        else:
            leave("invalid_value")
    return rows


def read_misp_event(data: bytes, uuid: str, ts: int, base: str):
    """(rows, left out by reason) of one event file, or None when it is not the
    event the manifest names, is older than it says, or cannot be read."""
    try:
        doc = json.loads(data)
        e = doc.get("Event", doc)
        if str(e.get("uuid", "")).lower() != uuid.lower() or int(e.get("timestamp") or ts) < ts:
            return None
        left_out: dict[str, int] = {}
        return misp_rows(e, base, left_out), left_out
    except (ValueError, TypeError, AttributeError):
        return None


def dedupe(rows: list[dict]) -> list[dict]:
    out, seen = [], set()
    for r in rows:
        k = (r["type"], r["value"], r.get("pulse_id", ""))
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out


def private_overlap(row: dict, own: Own) -> bool:
    """A feed row that covers a private range or one of the fleet's own
    addresses is dropped: it would mark the fleet itself."""
    if row["type"] not in ("ip", "cidr"):
        return False
    try:
        net = ipaddress.ip_network(row["value"], strict=False)
    except ValueError:
        return True
    if any(net.overlaps(p) for p in _NON_PUBLIC if p.version == net.version):
        return True
    return any(net.overlaps(mine) for mine in own if mine.version == net.version)


# ---- fetch ------------------------------------------------------------------


def abusech_headers(path: str) -> dict:
    key = read_key(os.path.basename(path), os.path.dirname(path) or KEY_DIR)
    return {"Auth-Key": key} if key else {}


def fetch_misp(root: str, source: str, d: dict) -> tuple[list[dict], list[dict], str]:
    """The MISP feed's manifest and its recent events. Event files are cached under
    upstream/<source>/_events (by uuid and timestamp) so a daily run downloads only
    what changed.

    A refresh that could not read every event the manifest names is no version
    (#88): the one in use stays with its age, what was read stays cached for the
    next run, and an event counts as withdrawn only when a complete manifest no
    longer names it."""
    base = d["misp"]
    mresp = http_feed(base + "manifest.json", timeout=300)
    if mresp.status != 200:
        raise ValueError(f"manifest HTTP {mresp.status}")
    manifest = mresp.json()
    cutoff = time.time() - MISP_RECENT_DAYS * 86400
    recent = sorted(
        (
            (int(v.get("timestamp", 0)), k)
            for k, v in manifest.items()
            if int(v.get("timestamp", 0)) >= cutoff
        ),
        reverse=True,
    )[:MISP_MAX_EVENTS]
    cache = os.path.join(root, "upstream", source, "_events")
    os.makedirs(K.confined(root, cache), exist_ok=True)
    rows, files, fetched, oversized = [], [], 0, []
    missed = {"not downloaded in time": 0, "download failed": 0, "invalid": 0}
    left_out: dict[str, int] = {}
    started = time.time()
    for ts, uuid in recent:
        K.safe_name(uuid)
        path = os.path.join(cache, f"{uuid}.{ts}.json")
        data, read = b"", None
        if os.path.exists(K.confined(root, path)):
            with K.confined_open(root, path, "rb") as fh:
                data = fh.read()
            read = read_misp_event(data, uuid, ts, base)
        if read is None:
            if time.time() - started > MISP_BUDGET_S:
                missed["not downloaded in time"] += 1
                continue
            try:
                r = http(f"{base}{uuid}.json", timeout=45)
            except OSError:
                r = None
            if r is None or r.status != 200:
                missed["download failed"] += 1
                continue
            data = r.body
            read = read_misp_event(data, uuid, ts, base)
            if read is None:
                missed["invalid"] += 1
                continue
            with K.confined_open(root, path, "wb") as f:
                f.write(data)
            fetched += 1
        event_rows, event_left_out = read
        for why, n in event_left_out.items():
            left_out[why] = left_out.get(why, 0) + n
        files.append((uuid, ts, K.sha256_bytes(data)))
        if len(event_rows) > MISP_MAX_EVENT_ROWS:
            oversized.append(uuid)
            continue
        rows.extend(event_rows)
    if n := sum(missed.values()):
        why = ", ".join(f"{count} {reason}" for reason, count in missed.items() if count)
        raise ValueError(
            f"incomplete refresh, {n} of {len(recent)} events not read ({why}); the list in use stays"
        )
    keep = {f"{u}.{t}.json" for u, t, _ in files}
    for old in os.listdir(K.confined(root, cache)):
        if old not in keep:
            os.unlink(K.confined(root, os.path.join(cache, old)))
    digest = hashlib.sha256(
        "\n".join(
            [f"parser {MISP_PARSER_REVISION}", *(f"{u} {t} {h}" for u, t, h in sorted(files))]
        ).encode()
    ).hexdigest()
    manifest_entry = {
        "name": "manifest.json",
        "sha256": K.sha256_bytes(mresp.body),
        "bytes": len(mresp.body),
        "url": base + "manifest.json",
        "verified": "none-offered",
    }
    events_entry = {
        "name": "events",
        "sha256": digest,
        "events": len(files),
        "downloaded_this_run": fetched,
        "left_out": left_out,
        "skipped_oversized": oversized,
        "url": base + "<uuid>.json",
        "verified": "none-offered",
    }
    return dedupe(rows), [manifest_entry, events_entry], digest


def _entries(rows: list[dict]) -> set[str]:
    return {f"{r['type']} {r['value']}" for r in rows}


def shrunk(
    root: str,
    source: str,
    cur: str,
    prev: dict,
    rows: list[dict],
    files: list,
    per_file: list[list[dict]],
) -> dict[str, dict]:
    """What an answer has lost of the version in use, when that is more than a
    list loses at once: for the whole list ("") and for each file, the rows
    before and now and the entries that are gone (None where the old file is not
    kept). Empty when all is well."""
    vdir = os.path.join(root, "upstream", source, cur)
    try:
        known = K.read_json(root, os.path.join(vdir, "iocs.json"))
    except (OSError, ValueError):
        return {}
    lost: dict[str, dict] = {}
    before, now = _entries(known), _entries(rows)
    gone = before - now
    if len(gone) > len(before) * SHRINK_SHARE:
        lost[""] = {"was": len(before), "now": len(before) - len(gone), "gone": sorted(gone)}
    had = {f["name"]: f.get("rows") or 0 for f in prev.get("files", [])}
    for i, f in enumerate(files[: len(per_file)]):
        was, name = had.get(f["name"], 0), f["name"]
        if was - f["rows"] <= was * SHRINK_SHARE:
            continue
        try:
            with K.confined_open(root, os.path.join(vdir, "raw-" + K.safe_name(name)), "rb") as fh:
                old = parse_spamhaus(fh.read().decode("utf-8", "replace"))
            gone = sorted(_entries(old) - _entries(per_file[i]))
        except OSError:
            gone = None
        lost[name] = {"was": was, "now": f["rows"], "gone": gone}
    return lost


def same_loss(first: dict, now: dict) -> bool:
    if first.get("gone") is None or now["gone"] is None:
        return (first.get("was"), first.get("now")) == (now["was"], now["now"])
    a, b = set(first["gone"]), set(now["gone"])
    return len(a ^ b) <= len(a | b) * SHRINK_CHANGED


def refuse_shrunk(root: str, source: str, cur: str, lost: dict[str, dict]) -> None:
    """Refuses an answer that lost so much, until one a good while later has
    lost the same of the same version. Any other loss starts the wait anew."""
    path = os.path.join(root, "upstream", source, SHRUNK_FILE)
    there = os.path.exists(K.confined(root, path))
    if lost:
        held = read_json_file(K.confined(root, path)) if there else {}
        scopes = held.get("lost") or {}
        first = parse_ts(str(held.get("at", "")))
        same = (
            bool(first)
            and held.get("version") == cur
            and scopes.keys() == lost.keys()
            and all(same_loss(scopes[k], lost[k]) for k in lost)
        )
        if not same or time.time() - first < SHRINK_AGAIN_S:
            why = "; ".join(
                f"{name or 'the list'} has {x['now']} rows, it had {x['was']}"
                for name, x in lost.items()
            )
            if not same:
                note = {"at": now_s(), "version": cur, "lost": lost}
                K.write_file(root, path, json.dumps(note).encode())
            raise ValueError(f"{why}: refused unless a later answer lacks the same entries")
    if there:
        os.unlink(K.confined(root, path))


def says_where_it_ends(parser: str, text: str) -> bool:
    """Whether a list sent without a length shows by itself that it is whole
    (#144): the closing line of its format, with the count it names."""
    if parser == "feodo":
        return True  # one JSON array: a cut one does not parse
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return False
    if parser == "sslbl":
        rows = sum(not line.startswith("#") for line in lines)
        if end := re.fullmatch(r"# END \((\d+)\) entries", lines[-1]):
            return rows == int(end[1])
        return rows == 0 and "deprecated" in text  # the retired address list
    if parser in ("spamhaus", "asndrop"):
        if lines[-1] == "; EOF":
            return True
        try:
            end = json.loads(lines[-1])
        except ValueError:
            return False
        rows = sum(line.startswith("{") for line in lines[:-1])
        return (
            isinstance(end, dict) and end.get("type") == "metadata" and end.get("records") == rows
        )
    return False  # a plain list of lines has no end of its own


def fetch_feed(root: str, source: str, own: Own, abusech_key_path: str) -> str:
    d = FEEDS[source]
    raws: list[tuple[str, Resp]] = []
    published = ""
    per_file: list[list[dict]] = []
    left_out: dict[str, int] = {}
    if d.get("misp"):
        rows, files, content_hash = fetch_misp(root, source, d)
        urls = [d["misp"] + "manifest.json"]
    else:
        headers = abusech_headers(abusech_key_path) if d.get("auth") == "abusech" else {}
        for url in d["urls"]:
            r = http_feed(url, headers=headers)
            name = os.path.basename(urllib.parse.urlsplit(url).path)
            if r.status != 200:
                raise ValueError(f"{name}: HTTP {r.status}")
            text = r.body.decode("utf-8", "replace")
            if not r.length_told and not says_where_it_ends(d["parser"], text):
                raise ValueError(
                    f"{name}: sent without a length, and nothing in it shows that it is whole"
                )
            raws.append((url, r))
            published = published or r.headers.get("last-modified", "")
        texts = [r.body.decode("utf-8", "replace") for _, r in raws]
        p = d["parser"]
        if p == "iplist":
            rows = parse_iplist(texts[0])
        elif p == "netset":
            rows = parse_iplist(texts[0])
        elif p == "dshield":
            rows = parse_dshield(texts[0])
        elif p == "spamhaus":
            per_file = [parse_spamhaus(text) for text in texts]
            rows = [row for part in per_file for row in part]
        elif p == "asndrop":
            rows = parse_asndrop(texts[0])
        elif p == "feodo":
            rows = parse_feodo(texts[0])
        elif p == "sslbl":
            rows = parse_sslbl(*texts)
        elif p == "openphish":
            rows = parse_openphish(texts[0], left_out)
        else:
            raise ValueError(f"no parser {p}")
        rows = dedupe(rows)
        urls = [u for u, _ in raws]
        files = [
            {
                "name": os.path.basename(urllib.parse.urlsplit(u).path) or "feed",
                "sha256": K.sha256_bytes(r.body),
                "bytes": len(r.body),
                "url": u,
                "verified": "none-offered",
            }
            for u, r in raws
        ]
        for f, part in zip(files, per_file, strict=False):
            f["rows"] = len(part)
        content_hash = hashlib.sha256("".join(f["sha256"] for f in files).encode()).hexdigest()
    dropped = [r for r in rows if private_overlap(r, own)]
    rows = [r for r in rows if not private_overlap(r, own)]
    for r in rows:
        r.setdefault("verdict", d["verdict"])
        if d.get("tags"):
            r["tags"] = sorted(set(r.get("tags") or []) | set(d["tags"]))
    if len(rows) < d["min_rows"]:
        raise ValueError(
            f"only {len(rows)} usable rows (expected at least {d['min_rows']}), refusing"
        )
    cur = K.current_version(root, source)
    if cur:
        try:
            prev = K.read_manifest(root, os.path.join(root, "upstream", source, cur))
        except (OSError, ValueError):
            prev = {}
        unchanged = prev.get("content_sha256") == content_hash
        if source in MAINTAINED:
            lost = {} if unchanged else shrunk(root, source, cur, prev, rows, files, per_file)
            refuse_shrunk(root, source, cur, lost)
        if unchanged:
            return cur + " (unchanged)"
    with K.publishing(root, source):
        version, sdir, vdir = K.new_version(root, source)
        for (_u, r), f in zip(
            raws, [x for x in files if "bytes" in x and x.get("name") != "events"], strict=False
        ):
            if len(r.body) <= 8 << 20:
                K.write_file(root, os.path.join(vdir, "raw-" + K.safe_name(f["name"])), r.body)
        entry = K.write_file(
            root, os.path.join(vdir, "iocs.json"), json.dumps(rows, sort_keys=True).encode()
        )
        kinds: dict[str, int] = {}
        for r in rows:
            kinds[r["type"]] = kinds.get(r["type"], 0) + 1
        K.write_manifest(
            root,
            vdir,
            {
                "source": source,
                "kind": "ioc",
                "upstream": d["upstream"],
                "version": version,
                "upstream_release": version,
                "upstream_published_at": published,
                "retrieved_at": now_s(),
                "urls": urls,
                "files": [*files, {**entry, "verified": "parsed"}],
                "content_sha256": content_hash,
                "licence": d["licence"],
                "verdict": d["verdict"],
                "counts": {
                    "iocs": len(rows),
                    "dropped_private_or_own": len(dropped),
                    **left_out,
                    **{f"type_{k}": v for k, v in sorted(kinds.items())},
                },
            },
        )
        K.switch_current(sdir, version)
        K.prune(root, source)
    return version


def write_status(
    root: str,
    source: str,
    status: str,
    version: str | None = None,
    error: str = "",
    extra: dict | None = None,
) -> dict:
    info = FEEDS.get(source) or {}
    K.STALE_AFTER_HOURS.setdefault(source, info.get("stale", 36))
    K.SCHEDULE.setdefault(source, FEED_SCHEDULE.get(source, ""))
    return K.write_status(
        root, source, status, version, error, {"owner": "reputation", **(extra or {})}
    )


def cmd_fetch(a) -> int:
    own = own_addresses()
    sources = (
        [s.strip() for s in a.sources.split(",") if s.strip()]
        if a.sources != "all"
        else list(FEEDS)
    )
    failed, done = False, {}
    for source in sources:
        if source not in FEEDS:
            print(f"unknown feed {source}", file=sys.stderr)
            return 2
        try:
            version = fetch_feed(a.root, source, own, a.abusech_key_file)
        except (ValueError, OSError, KeyError, json.JSONDecodeError, urllib.error.URLError) as e:
            write_status(a.root, source, "failed", error=f"{type(e).__name__}: {e}"[:300])
            print(
                f"upstream-reputation-feeds: fetch {source} failed: {type(e).__name__}: {e}",
                file=sys.stderr,
            )
            done[source], failed = "failed", True
            continue
        unchanged = version.endswith(" (unchanged)")
        write_status(
            a.root,
            source,
            "unchanged" if unchanged else "ok",
            version.replace(" (unchanged)", ""),
            extra={"kind": "ioc"},
        )
        done[source] = version
    print(json.dumps({"fetched": done}))
    return 2 if failed else 0


# ---------------------------------------------------------------------------
# Lookup providers
# ---------------------------------------------------------------------------


def _clip(text, n=300):
    return str(text or "")[:n]


def provider_time(text) -> str:
    """A provider's own time as UTC, or "" for none, a malformed one or one in the future."""
    try:
        at = dt.datetime.fromisoformat(str(text or "").strip().replace("Z", "+00:00"))
    except ValueError:
        return ""
    ts = (at if at.tzinfo else at.replace(tzinfo=dt.UTC)).timestamp()
    return iso(ts) if 0 < ts <= time.time() + 86400 else ""


def _verdict_from_counts(mal: int, susp: int, harmless: int) -> str:
    if mal >= 5:
        return "malicious"
    if mal >= 1 or susp >= 2:
        return "suspicious"
    return "benign" if harmless > 0 else "unknown"


def _doc(
    found: bool,
    verdict: str,
    score=None,
    summary: str = "",
    tags=None,
    malware=None,
    pulses=None,
    ports=None,
    cves=None,
    reference: str = "",
    details=None,
    seen_at="",
    published_at="",
) -> dict:
    """seen_at: when the provider itself last saw the indicator at work;
    published_at: when what it says was published. Neither is the time we asked
    (#4706): a new answer with an old sighting is not a new sighting."""
    return {
        "found": found,
        "seen_at": provider_time(seen_at),
        "published_at": provider_time(published_at),
        "verdict": verdict,
        "score": score,
        "summary": _clip(summary, 480),
        "tags": sorted({str(t)[:60] for t in (tags or [])})[:20],
        "malware": sorted({str(t)[:80] for t in (malware or [])})[:10],
        "pulses": (pulses or [])[:10],
        "ports": ports or [],
        "cves": (cves or [])[:30],
        "reference": reference,
        "details": details or {},
    }


def p_abuseipdb(itype, value, r: Resp):
    d = r.json().get("data", {})
    score = d.get("abuseConfidenceScore", 0)
    verdict = (
        "benign"
        if d.get("isWhitelisted")
        else "malicious"
        if score >= 75
        else "suspicious"
        if score >= 25
        else "benign"
    )
    return _doc(
        True,
        verdict,
        score,
        f"{score}% abuse confidence, {d.get('totalReports', 0)} reports from {d.get('numDistinctUsers', 0)} users",
        tags=[d.get("usageType") or "", "tor" if d.get("isTor") else ""],
        reference=f"https://www.abuseipdb.com/check/{value}",
        details={
            "reports": d.get("totalReports"),
            "distinct_users": d.get("numDistinctUsers"),
            "last_reported_at": d.get("lastReportedAt"),
            "isp": _clip(d.get("isp"), 120),
            "country": d.get("countryCode"),
            "usage_type": d.get("usageType"),
            "max_age_days": 90,
        },
        seen_at=d.get("lastReportedAt"),
    )


def p_otx(itype, value, r: Resp):
    j = r.json()
    info = j.get("pulse_info") or {}
    count = int(info.get("count") or 0)
    pulses = [
        {
            "id": p.get("id", ""),
            "name": _clip(p.get("name"), 160),
            "author": _clip(
                (p.get("author") or {}).get("username")
                if isinstance(p.get("author"), dict)
                else p.get("author_name"),
                60,
            ),
            "url": f"https://otx.alienvault.com/pulse/{p.get('id', '')}",
        }
        for p in (info.get("pulses") or [])[:10]
    ]
    fam = [
        m
        for p in (info.get("pulses") or [])
        for m in (p.get("malware_families") or [])
        if isinstance(m, str)
    ] + [
        (m.get("display_name") or m.get("id") or "")
        for p in (info.get("pulses") or [])
        for m in (p.get("malware_families") or [])
        if isinstance(m, dict)
    ]
    tags = [t for p in (info.get("pulses") or [])[:5] for t in (p.get("tags") or [])]
    verdict = "malicious" if count >= 5 else "suspicious" if count >= 1 else "unknown"
    kind = {"ip": "IPv4", "sha256": "file", "domain": "domain"}[itype]
    return _doc(
        True,
        verdict,
        min(100, count * 10) if count else 0,
        f"member of {count} OTX pulse(s)",
        tags=tags,
        malware=fam,
        pulses=pulses,
        reference=f"https://otx.alienvault.com/indicator/{'ip' if itype == 'ip' else 'file' if itype == 'sha256' else 'domain'}/{value}",
        details={
            "pulse_count": count,
            "reputation": j.get("reputation"),
            "country": j.get("country_code"),
            "asn": _clip(j.get("asn"), 80),
            "indicator_kind": kind,
        },
        published_at=max(
            (str(p.get("created") or "") for p in (info.get("pulses") or [])), default=""
        ),
    )


def p_crowdsec(itype, value, r: Resp):
    if r.status == 404:
        return _doc(
            False,
            "unknown",
            summary="not known to CrowdSec CTI",
            reference=f"https://app.crowdsec.net/cti/{value}",
        )
    j = r.json()
    rep = (j.get("reputation") or "unknown").lower()
    verdict = {
        "malicious": "malicious",
        "suspicious": "suspicious",
        "safe": "benign",
        "known": "benign",
    }.get(rep, "unknown")
    overall = (j.get("scores") or {}).get("overall") or {}
    behaviors = [
        b.get("label") or b.get("name") for b in (j.get("behaviors") or []) if isinstance(b, dict)
    ]
    cls = [
        c.get("label") or c.get("name")
        for c in ((j.get("classifications") or {}).get("classifications") or [])
        if isinstance(c, dict)
    ]
    return _doc(
        True,
        verdict,
        (overall.get("total") or 0) * 20 if overall.get("total") is not None else None,
        f"CrowdSec reputation {rep}, background noise {j.get('background_noise_score', 0)}/10",
        tags=behaviors + cls,
        cves=j.get("cves") or [],
        reference=f"https://app.crowdsec.net/cti/{value}",
        details={
            "reputation": rep,
            "scores_overall": overall,
            "background_noise_score": j.get("background_noise_score"),
            "mitre_techniques": [
                m.get("name") for m in (j.get("mitre_techniques") or []) if isinstance(m, dict)
            ][:10],
            "first_seen": ((j.get("history") or {}).get("first_seen")),
            "last_seen": ((j.get("history") or {}).get("last_seen")),
        },
        seen_at=(j.get("history") or {}).get("last_seen"),
    )


def p_greynoise(itype, value, r: Resp):
    if r.status == 404:
        return _doc(
            False,
            "unknown",
            summary="not observed scanning, not in RIOT",
            reference=f"https://viz.greynoise.io/ip/{value}",
        )
    j = r.json()
    cls = (j.get("classification") or "unknown").lower()
    if j.get("riot"):
        verdict = "benign"
    elif cls == "malicious":
        verdict = "malicious"
    elif cls == "benign":
        verdict = "benign"
    else:
        verdict = "suspicious" if j.get("noise") else "unknown"
    return _doc(
        True,
        verdict,
        None,
        f"GreyNoise {cls}{', internet scanner' if j.get('noise') else ''}{', RIOT: ' + _clip(j.get('name'), 60) if j.get('riot') else ''}",
        tags=(["noise"] if j.get("noise") else []) + (["riot"] if j.get("riot") else []),
        reference=j.get("link") or f"https://viz.greynoise.io/ip/{value}",
        details={
            "classification": cls,
            "noise": j.get("noise"),
            "riot": j.get("riot"),
            "name": _clip(j.get("name"), 120),
            "last_seen": j.get("last_seen"),
        },
        seen_at=j.get("last_seen"),
    )


def p_virustotal(itype, value, r: Resp):
    base = {"ip": "ip-address", "sha256": "file", "domain": "domain"}[itype]
    ref = f"https://www.virustotal.com/gui/{base}/{value}"
    if r.status == 404:
        return _doc(False, "unknown", summary="not known to VirusTotal", reference=ref)
    a = (r.json().get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    mal, susp, harm = (
        int(st.get("malicious", 0)),
        int(st.get("suspicious", 0)),
        int(st.get("harmless", 0)),
    )
    total = sum(int(v) for v in st.values()) or 0
    ptc = a.get("popular_threat_classification") or {}
    names = [x.get("value") for x in (ptc.get("popular_threat_name") or []) if isinstance(x, dict)]
    return _doc(
        True,
        _verdict_from_counts(mal, susp, harm),
        round(100 * mal / total) if total else None,
        f"{mal} of {total} engines flag it malicious ({susp} suspicious)",
        tags=(a.get("tags") or []) + [ptc.get("suggested_threat_label") or ""],
        malware=names,
        reference=ref,
        details={
            "malicious": mal,
            "suspicious": susp,
            "harmless": harm,
            "undetected": st.get("undetected"),
            "reputation": a.get("reputation"),
            "as_owner": _clip(a.get("as_owner"), 100),
            "type": a.get("type_description"),
            "last_analysis_date": a.get("last_analysis_date"),
        },
    )


def p_hybrid(itype, value, r: Resp):
    ref = f"https://www.hybrid-analysis.com/sample/{value}"
    if r.status == 404:
        return _doc(False, "unknown", summary="no Hybrid Analysis report", reference=ref)
    j = r.json()
    v = (j.get("verdict") or "").lower()
    verdict = (
        "malicious"
        if v == "malicious"
        else "suspicious"
        if v == "suspicious"
        else "benign"
        if v in ("whitelisted", "no specific threat")
        else "unknown"
    )
    score = j.get("threat_score")
    return _doc(
        True,
        verdict,
        score,
        f"Hybrid Analysis verdict '{v or 'none'}'"
        + (f", threat score {score}" if score is not None else ""),
        tags=j.get("tags") or [],
        malware=[j.get("vx_family") or ""],
        reference=ref,
        details={
            "verdict": v,
            "threat_score": score,
            "av_detect": j.get("av_detect"),
            "type": _clip(j.get("type_short") or j.get("type"), 60),
            "last_multi_scan": j.get("last_multi_scan"),
        },
    )


def p_malshare(itype, value, r: Resp):
    ref = f"https://malshare.com/sample.php?action=detail&hash={value}"
    try:
        j = r.json()
    except ValueError:
        j = {}
    if r.status != 200 or not isinstance(j, dict) or not j.get("SHA256"):
        return _doc(False, "unknown", summary="not in MalShare", reference=ref)
    return _doc(
        True,
        "malicious",
        100,
        f"collected malware sample ({_clip(j.get('F_TYPE'), 60)})",
        reference=ref,
        details={
            "file_type": _clip(j.get("F_TYPE"), 60),
            "sources": len(j.get("SOURCES") or []) if isinstance(j.get("SOURCES"), list) else None,
        },
    )


def p_pulsedive(itype, value, r: Resp):
    ref = f"https://pulsedive.com/indicator/?ioc={urllib.parse.quote(value)}"
    if r.status == 404:
        return _doc(False, "unknown", summary="not known to Pulsedive", reference=ref)
    j = r.json()
    risk = (j.get("risk") or "unknown").lower()
    verdict = {
        "critical": "malicious",
        "high": "malicious",
        "medium": "suspicious",
        "low": "benign",
        "none": "benign",
    }.get(risk, "unknown")
    threats = [t.get("name") for t in (j.get("threats") or []) if isinstance(t, dict)]
    feeds = [f.get("name") for f in (j.get("feeds") or []) if isinstance(f, dict)]
    return _doc(
        True,
        verdict,
        {"critical": 100, "high": 80, "medium": 50, "low": 20, "none": 0}.get(risk),
        f"Pulsedive risk {risk}",
        tags=feeds,
        malware=threats,
        reference=ref,
        details={
            "risk": risk,
            "risk_recommended": j.get("risk_recommended"),
            "threats": threats[:10],
            "feeds": feeds[:10],
            "seen": j.get("stamp_seen"),
        },
        seen_at=j.get("stamp_seen"),
    )


def p_urlscan(itype, value, r: Resp):
    j = r.json()
    res = j.get("results") or []
    bad = [x for x in res if ((x.get("verdicts") or {}).get("overall") or {}).get("malicious")]
    q = {"ip": f'ip:"{value}"', "domain": f'domain:"{value}"'}[itype]
    return _doc(
        bool(res),
        "malicious" if bad else "unknown",
        min(100, 25 * len(bad)) if bad else None,
        f"{j.get('total', len(res))} public scans, {len(bad)} flagged malicious",
        reference="https://urlscan.io/search/#" + urllib.parse.quote(q),
        tags=[
            t
            for x in res[:5]
            for t in (((x.get("verdicts") or {}).get("overall") or {}).get("tags") or [])
        ],
        details={
            "total": j.get("total"),
            "malicious": len(bad),
            "latest": (res[0].get("task") or {}).get("time") if res else None,
        },
    )


def p_internetdb(itype, value, r: Resp):
    ref = f"https://www.shodan.io/host/{value}"
    if r.status == 404:
        return _doc(False, "unknown", summary="no Shodan InternetDB data", reference=ref)
    j = r.json()
    tags = j.get("tags") or []
    verdict = (
        "malicious"
        if "malware" in tags
        else "suspicious"
        if set(tags) & {"compromised", "scanner", "honeypot", "c2", "doublepulsar"}
        else "unknown"
    )
    ports = [int(p) for p in (j.get("ports") or []) if isinstance(p, int)]
    return _doc(
        True,
        verdict,
        None,
        f"{len(ports)} open ports, {len(j.get('vulns') or [])} known CVEs",
        tags=tags,
        ports=sorted(ports),
        cves=sorted(j.get("vulns") or []),
        reference=ref,
        details={"hostnames": (j.get("hostnames") or [])[:10], "cpes": (j.get("cpes") or [])[:10]},
    )


# name -> provider spec. `request(itype, value, key) -> (url, headers, keyed_in_url)`; `validate` is the one harmless call.
# `limit`/`window` are the budget we allow ourselves (below the provider's own free limit), `interval` the pacing in seconds.
PROVIDERS: dict[str, dict] = {
    "abuseipdb": {
        "key": "abuseipdb-api-key",
        "types": ("ip",),
        "interval": 1.5,
        "limit": 500,
        "window": "day",
        "ttl": 3 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "v2",
        "upstream": "AbuseIPDB (check API, free plan 1000 checks/day)",
        "parse": p_abuseipdb,
        "licence": {
            "name": "AbuseIPDB API terms (non-commercial use of the free plan, attribution)",
            "url": "https://www.abuseipdb.com/terms",
        },
        "request": lambda t, v, k: (
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(v)}&maxAgeInDays=90",
            {"Key": k, "Accept": "application/json"},
        ),
        "validate": ("ip", "8.8.8.8"),
    },
    "otx": {
        "key": "alienvault-api-key",
        "types": ("ip", "sha256", "domain"),
        "interval": 1.2,
        "limit": 1500,
        "window": "day",
        "ttl": 3 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v1",
        "upstream": "AlienVault OTX (indicator general API, pulses)",
        "parse": p_otx,
        "licence": {
            "name": "AlienVault OTX terms of use",
            "url": "https://otx.alienvault.com/assets/static/external_api.html",
        },
        "request": lambda t, v, k: (
            f"https://otx.alienvault.com/api/v1/indicators/{ {'ip': 'IPv4', 'sha256': 'file', 'domain': 'domain'}[t] }/{urllib.parse.quote(v)}/general",
            {"X-OTX-API-KEY": k, "Accept": "application/json"},
        ),
        "validate_url": "https://otx.alienvault.com/api/v1/users/me",
        "validate_header": "X-OTX-API-KEY",
    },
    "crowdsec": {
        "key": "crowdsec-api-key",
        "types": ("ip",),
        "interval": 2.0,
        # #4468: the free key is 120 lookups a MONTH (docs.crowdsec.net/u/cti_api/intro;
        # an older plan was 50 a day). The 25/day this carried spent the month in
        # five days and then drew a 429 on every attempt for three weeks. The
        # budget is monthly and below the quota (headroom for `validate`), and
        # day_cap spreads it so the top of the queue is looked up every day
        # rather than all of it on the first.
        "limit": 100,
        "window": "month",
        "day_cap": 4,
        "ttl": 5 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "v2",
        "upstream": "CrowdSec CTI (smoke API, free plan)",
        "parse": p_crowdsec,
        "licence": {
            "name": "CrowdSec CTI terms (free plan: non-commercial, attribution)",
            "url": "https://www.crowdsec.net/terms-and-conditions",
        },
        "request": lambda t, v, k: (
            f"https://cti.api.crowdsec.net/v2/smoke/{urllib.parse.quote(v)}",
            {"x-api-key": k, "Accept": "application/json"},
        ),
        "validate": ("ip", "8.8.8.8"),
        "not_found_ok": True,
    },
    "greynoise": {
        "key": "greynoise-api-key",
        "types": ("ip",),
        "interval": 3.0,
        "limit": 40,
        "window": "week",
        "ttl": 7 * 86400,
        "neg_ttl": 7 * 86400,
        "api": "v3",
        "upstream": "GreyNoise Community (50 lookups per week)",
        "parse": p_greynoise,
        "licence": {
            "name": "GreyNoise Community API terms (non-commercial)",
            "url": "https://www.greynoise.io/terms",
        },
        "request": lambda t, v, k: (
            f"https://api.greynoise.io/v3/community/{urllib.parse.quote(v)}",
            {"key": k, "Accept": "application/json"},
        ),
        "validate_url": "https://api.greynoise.io/ping",
        "validate_header": "key",
        "not_found_ok": True,
    },
    "virustotal": {
        "key": "virustotal-api-key",
        "types": ("sha256",),
        "interval": 15.5,
        # A ceiling of our own. What counts is the key's daily allowance, which
        # the pass reads from the provider once a day (quota_url); until it has
        # an answer it assumes `assumed`. The account id in that URL is the key
        # itself: never log or store the URL.
        "limit": 480,
        "assumed": 10,
        "quota_url": "https://www.virustotal.com/api/v3/users/{key}/overall_quotas",
        # Newest files first, those another source already knows last.
        "newest_first": True,
        "window": "day",
        "ttl": 7 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v3",
        "upstream": "VirusTotal public API (file checksums only; lookups, never uploads)",
        "parse": p_virustotal,
        "licence": {
            "name": "VirusTotal API terms (public API: non-commercial, no automated bulk submission)",
            "url": "https://docs.virustotal.com/docs/terms-of-service",
        },
        "request": lambda t, v, k: (
            f"https://www.virustotal.com/api/v3/files/{urllib.parse.quote(v)}",
            {"x-apikey": k, "Accept": "application/json"},
        ),
        # The EICAR test file's checksum.
        "validate": ("sha256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
        "not_found_ok": True,
    },
    "hybrid-analysis": {
        "key": "hybrid-api-key",
        "types": ("sha256",),
        "interval": 3.0,
        "limit": 200,
        "window": "day",
        "ttl": 14 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v2",
        "upstream": "Hybrid Analysis (overview by hash; nothing is submitted)",
        "parse": p_hybrid,
        "licence": {
            "name": "Hybrid Analysis API terms (non-commercial use)",
            "url": "https://www.hybrid-analysis.com/terms",
        },
        "request": lambda t, v, k: (
            f"https://hybrid-analysis.com/api/v2/overview/{urllib.parse.quote(v)}",
            {"api-key": k, "User-Agent": "Falcon Sandbox", "Accept": "application/json"},
        ),
        "validate_url": "https://hybrid-analysis.com/api/v2/key/current",
        "validate_header": "api-key",
        "validate_ua": "Falcon Sandbox",
        "not_found_ok": True,
    },
    "malshare": {
        "key": "malshare-api-key",
        "types": ("sha256",),
        "interval": 1.5,
        "limit": 400,
        "window": "day",
        "ttl": 14 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "api.php",
        "upstream": "MalShare (details by hash; no sample is downloaded)",
        "parse": p_malshare,
        "licence": {
            "name": "MalShare API terms (free API key, 2000 requests/day)",
            "url": "https://malshare.com/doc.php",
        },
        "request": lambda t, v, k: (
            f"https://malshare.com/api.php?api_key={urllib.parse.quote(k)}&action=details&hash={urllib.parse.quote(v)}",
            {"Accept": "application/json"},
        ),
        "validate_url": "https://malshare.com/api.php?api_key={key}&action=getlimit",
        "key_in_url": True,
        "not_found_ok": True,
    },
    "pulsedive": {
        "key": "pulsedrive-api-key",
        "types": ("ip", "domain"),
        "interval": 3.0,
        # #100: the free plan is 50 lookups a day AND 500 a month. 40 a day spent the
        # month in under two weeks, and every attempt after that drew a 429. Like
        # crowdsec: a monthly budget below the quota, spread over the days.
        "limit": 450,
        "window": "month",
        "day_cap": 15,
        "ttl": 7 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "indicator.php",
        "upstream": "Pulsedive (indicator lookup; analyze is never called)",
        "parse": p_pulsedive,
        "licence": {
            "name": "Pulsedive API terms (free plan: non-commercial)",
            "url": "https://pulsedive.com/legal/terms",
        },
        "request": lambda t, v, k: (
            f"https://pulsedive.com/api/indicator.php?indicator={urllib.parse.quote(v)}&key={urllib.parse.quote(k)}",
            {"Accept": "application/json"},
        ),
        "validate_url": "https://pulsedive.com/api/indicator.php?indicator=8.8.8.8&key={key}",
        "key_in_url": True,
        "not_found_ok": True,
    },
    "urlscan": {
        "key": "urlscan-api-key",
        "types": ("ip", "domain"),
        "interval": 2.5,
        "limit": 150,
        "window": "day",
        "ttl": 7 * 86400,
        "neg_ttl": 3 * 86400,
        "api": "v1",
        "upstream": "URLScan.io (search API only; nothing is ever scanned or submitted)",
        "parse": p_urlscan,
        "licence": {
            "name": "urlscan.io terms (free plan, public results)",
            "url": "https://urlscan.io/terms/",
        },
        "request": lambda t, v, k: (
            "https://urlscan.io/api/v1/search/?size=20&q="
            + urllib.parse.quote({"ip": f'ip:"{v}"', "domain": f'domain:"{v}"'}[t]),
            {"API-Key": k, "Accept": "application/json"},
        ),
        "validate_url": "https://urlscan.io/user/quotas/",
        "validate_header": "API-Key",
    },
    "internetdb": {
        "key": None,
        "types": ("ip",),
        "interval": 1.2,
        "limit": 1000,
        "window": "day",
        "ttl": 2 * 86400,
        "neg_ttl": 2 * 86400,
        "api": "v1",
        "upstream": "Shodan InternetDB (open ports, CVEs, tags per IP; no key)",
        "parse": p_internetdb,
        "licence": {
            "name": "Shodan InternetDB (free, non-commercial use)",
            "url": "https://internetdb.shodan.io/",
        },
        "request": lambda t, v, k: (
            f"https://internetdb.shodan.io/{urllib.parse.quote(v)}",
            {"Accept": "application/json"},
        ),
    },
}
LOOKUP_STALE_HOURS = 6


def prepared(name: str, itype: str, value: str, key: str | None) -> tuple[str, dict]:
    """The one request a lookup makes. Only these read endpoints exist."""
    spec = PROVIDERS[name]
    if itype not in spec["types"]:
        raise ValueError(f"{name} does not look up {itype}")
    return spec["request"](itype, value, key)


# ---- validate ---------------------------------------------------------------


def rejected_key(name: str, r: Resp) -> bool:
    """MalShare answers an unknown key with HTTP 400 and a plain sentence."""
    return name == "malshare" and r.status == 400 and b"does not exist" in r.body[:300]


def rate_info(headers: dict) -> dict:
    return {
        k: v[:40]
        for k, v in headers.items()
        if re.search(r"ratelimit|rate-limit|retry-after|x-api-quota|quota", k)
    }


def validate_one(name: str, key_dir: str) -> dict:
    spec = PROVIDERS[name]
    if spec["key"] is None:
        return {"provider": name, "result": "no-key-needed"}
    key = read_key(spec["key"], key_dir)
    if key is None:
        return {
            "provider": name,
            "result": "missing",
            "detail": f"no usable key file {spec['key']}",
        }
    if "validate_url" in spec:
        url = spec["validate_url"].replace("{key}", urllib.parse.quote(key))
        headers = {"Accept": "application/json"}
        if spec.get("validate_header"):
            headers[spec["validate_header"]] = key
        if spec.get("validate_ua"):
            headers["User-Agent"] = spec["validate_ua"]
    else:
        itype, value = spec["validate"]
        url, headers = prepared(name, itype, value, key)
    try:
        r = http(url, headers=headers, timeout=45, keyed=True)
    except OSError as e:
        return {"provider": name, "result": "error", "detail": f"transport {e}"}
    out = {"provider": name, "http": r.status, "rate": rate_info(r.headers)}
    if r.status == 200 or (r.status == 404 and spec.get("not_found_ok")):
        out["result"] = "valid"
        try:
            j = r.json() if r.status == 200 else {}
        except ValueError:
            j = {}
        if name == "urlscan" and isinstance(j, dict):
            lim = {}
            for scope, acts in (j.get("limits") or {}).items():
                if isinstance(acts, dict) and scope in ("search", "public"):
                    lim[scope] = {k: v for k, v in acts.items() if isinstance(v, dict)}
            out["quota"] = {
                k: {kk: vv for kk, vv in v.items() if kk in ("day", "hour", "minute")}
                for k, v in lim.items()
                if k == "search"
            } or None
        if name == "malshare" and isinstance(j, dict):
            out["quota"] = {"limit": j.get("LIMIT"), "remaining": j.get("REMAINING")}
        if name == "hybrid-analysis" and isinstance(j, dict):
            out["quota"] = {"auth_level": j.get("auth_level_name"), "limits": j.get("limits")}
        if name == "otx" and isinstance(j, dict):
            out["quota"] = {"account": "ok"}
    elif r.status in (401, 403) or rejected_key(name, r):
        out["result"] = "invalid"
        if r.status == 400:
            out["detail"] = "provider: no such API user"
    elif r.status == 429:
        out["result"] = "rate-limited"
    elif r.status == 402:
        out["result"] = "rate-limited"
        out["detail"] = "payment/quota exhausted"
    else:
        out["result"] = "error"
    return out


def cmd_validate(a) -> int:
    rows = [validate_one(n, a.key_dir) for n in PROVIDERS if not a.only or n in a.only.split(",")]
    for row in rows:
        quota = f" quota={json.dumps(row['quota'], sort_keys=True)}" if row.get("quota") else ""
        rate = f" rate={json.dumps(row['rate'], sort_keys=True)}" if row.get("rate") else ""
        print(
            f"{row['provider']:16s} {row['result']:13s} http={row.get('http', '-')}{rate}{quota} {row.get('detail', '')}".rstrip()
        )
    if a.json:
        out = os.path.abspath(a.json)
        with K.confined_open(os.path.dirname(out), out, "w") as f:  # operator-chosen evidence file
            json.dump({"checked_at": now_s(), "keys": rows}, f, indent=1, sort_keys=True)
    return 0


# ---------------------------------------------------------------------------
# Lookup pass: cache, queue, budgets, backoff
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache(source TEXT, indicator TEXT, itype TEXT, looked_up_at REAL, expires_at REAL, found INTEGER, verdict TEXT, doc TEXT, PRIMARY KEY(source, indicator));
CREATE TABLE IF NOT EXISTS usage(source TEXT, day TEXT, n INTEGER, PRIMARY KEY(source, day));
CREATE TABLE IF NOT EXISTS state(source TEXT PRIMARY KEY, backoff_until REAL DEFAULT 0, fails INTEGER DEFAULT 0, key_fp TEXT DEFAULT '', key_status TEXT DEFAULT '', last_error TEXT DEFAULT '', last_ok REAL DEFAULT 0, last_pass REAL DEFAULT 0, exhausted_day TEXT DEFAULT '', rate TEXT DEFAULT '{}', lookups_total INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS queue(source TEXT, indicator TEXT, itype TEXT, priority REAL, queued_at REAL, attempts INTEGER DEFAULT 0, next_try REAL DEFAULT 0, PRIMARY KEY(source, indicator));
CREATE INDEX IF NOT EXISTS queue_busiest ON queue(source, priority DESC, queued_at);
CREATE INDEX IF NOT EXISTS queue_oldest ON queue(source, queued_at, priority DESC);
"""


def open_db(root: str) -> sqlite3.Connection:
    d = os.path.join(root, "reputation")
    os.makedirs(K.confined(root, d), exist_ok=True)
    db = sqlite3.connect(K.confined(root, os.path.join(d, "lookups.sqlite")), timeout=60)
    db.executescript(SCHEMA)
    return db


def day_of(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%d")


def used(db, source: str, window: str, ts: float) -> int:
    if window == "month":
        # Calendar month, UTC. A provider whose cycle is anniversary-based would
        # answer 429 a little early or late; that is handled as an exhausted day.
        row = db.execute(
            "SELECT COALESCE(SUM(n), 0) FROM usage WHERE source=? AND day LIKE ?",
            (source, day_of(ts)[:8] + "%"),
        ).fetchone()
        return int(row[0])
    total = 0
    for i in range(7 if window == "week" else 1):
        row = db.execute(
            "SELECT n FROM usage WHERE source=? AND day=?", (source, day_of(ts - i * 86400))
        ).fetchone()
        total += int(row[0]) if row else 0
    return total


def bump(db, source: str, ts: float) -> None:
    db.execute(
        "INSERT INTO usage(source, day, n) VALUES(?,?,1) ON CONFLICT(source, day) DO UPDATE SET n=n+1",
        (source, day_of(ts)),
    )


STATE_COLUMNS = (
    "backoff_until",
    "fails",
    "key_fp",
    "key_status",
    "last_error",
    "last_ok",
    "last_pass",
    "exhausted_day",
    "rate",
    "lookups_total",
)


def set_state(db, source: str, **kw) -> None:
    db.execute("INSERT OR IGNORE INTO state(source) VALUES(?)", (source,))
    for k, v in kw.items():
        if k not in STATE_COLUMNS:
            raise ValueError(f"no state column {k}")
        db.execute(f"UPDATE state SET {k}=? WHERE source=?", (v, source))  # noqa: S608 - k is checked against STATE_COLUMNS above


def get_state(db, source: str) -> dict:
    db.execute("INSERT OR IGNORE INTO state(source) VALUES(?)", (source,))
    cur = db.execute("SELECT * FROM state WHERE source=?", (source,))
    return dict(zip([c[0] for c in cur.description], cur.fetchone(), strict=False))


def read_candidates(path: str) -> list[dict]:
    with K.confined_open(
        os.path.dirname(os.path.abspath(path)), os.path.abspath(path)
    ) as f:  # the candidates step's own output
        data = json.load(f)
    return [
        c
        for c in data.get("candidates", [])
        if c.get("type") in ("ip", "sha256", "domain")
        and c.get("value")
        and all(
            isinstance(c.get(k, 0), int | float) and math.isfinite(c.get(k, 0))
            for k in ("priority", "last_seen", "first_seen", "worth")
        )
    ]


# Share of each provider's budget that goes to the longest-waiting item instead
# of the busiest one (APIARY#4657). Either order takes whatever the queue holds,
# so no budget is lost when one of them has nothing of its own. The usage table
# counts these lookups under "<source>:waiting".
WAIT_SHARE = 0.2


def wait_shares(text: str) -> dict[str, float]:
    """ "0.2,crowdsec=0.3" -> the share per provider; a bare number is the
    default for all of them."""
    shares = dict.fromkeys(PROVIDERS, WAIT_SHARE)
    named = {}
    for part in filter(None, (p.strip() for p in text.split(","))):
        name, _, value = part.rpartition("=")
        share = float(value)
        if not 0 <= share <= 1 or name and name not in PROVIDERS:
            raise ValueError(f"not a share of a known provider: {part!r}")
        if name:
            named[name] = share
        else:
            shares = dict.fromkeys(PROVIDERS, share)
    return {**shares, **named}


def cursor_path(candidates_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(candidates_path)), "rare-cursor.json")


def read_json_file(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    try:
        with K.confined_open(os.path.dirname(path), path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_cursor(candidates_path: str) -> None:
    """Moves the rare sweep on. Only call after its candidates are committed to
    the queue: a run that dies before that reads the same page again."""
    cursor = read_json_file(os.path.abspath(candidates_path)).get("rare_cursor")
    if not cursor:
        return
    path = cursor_path(candidates_path)
    with K.confined_open(os.path.dirname(path), path + ".tmp", "w") as f:
        json.dump(cursor, f)
    os.replace(path + ".tmp", path)


# An indicator whose outdated answer was a warning is queued with this plus the
# time it was last seen, so it can be told apart and taken in that order
# (APIARY#4541). Above any event count and any timestamp. Such warnings are
# looked up before anything else, but together they take at most this share of a
# service's budget.
WARNED = 1e12
WARNED_SHARE = 3


# What an indicator is worth looking up for, highest first: it left a file or is
# one, it signed in, it came back another day. The parts add up, and any of them
# comes before how often it was seen. Together they stay below WARNED.
LEFT_FILES, SIGNED_IN, CAME_BACK = 4, 2, 1
WORTH = 1e9


def priority_for(spec: dict, candidate: dict, ts: float) -> float:
    if spec.get("newest_first"):
        return float(candidate.get("first_seen") or ts)
    worth = min(max(int(candidate.get("worth", 0)), 0), LEFT_FILES + SIGNED_IN + CAME_BACK)
    return worth * WORTH + min(float(candidate.get("priority", 1)), WORTH - 1)


def enqueue(
    db,
    candidates: list[dict],
    ts: float,
    own: Own,
    domains: set[str],
    only: set[str] | None,
) -> int:
    """Puts every uncached (provider, indicator) pair a provider can look up in
    the queue. A candidate that is not lookupable is never queued."""
    n = 0
    for name, spec in PROVIDERS.items():
        if only and name not in only:
            continue
        for c in candidates:
            t, v = (
                c["type"],
                c["value"].strip().lower() if c["type"] != "ip" else c["value"].strip(),
            )
            if t not in spec["types"] or not lookupable(t, v, own, domains):
                continue
            hit = db.execute(
                "SELECT expires_at, verdict FROM cache WHERE source=? AND indicator=?", (name, v)
            ).fetchone()
            if hit and hit[0] > ts:
                continue
            priority = priority_for(spec, c, ts)
            if hit and hit[1] in ("malicious", "suspicious"):
                priority = WARNED + float(c.get("last_seen") or ts)
            db.execute(
                "INSERT INTO queue(source, indicator, itype, priority, queued_at, next_try) VALUES(?,?,?,?,?,0) "
                "ON CONFLICT(source, indicator) DO UPDATE SET priority=excluded.priority",
                (name, v, t, priority, ts),
            )
            n += 1
    # Expiry only drops the request. It never writes a verdict. The number
    # dropped unserved is kept per day under "<source>:expired".
    old = ts - 7 * 86400
    db.execute(
        "INSERT INTO usage(source, day, n) SELECT source || ':expired', ?, COUNT(*) FROM queue "
        "WHERE queued_at < ? GROUP BY source "
        "ON CONFLICT(source, day) DO UPDATE SET n=n+excluded.n",
        (day_of(ts), old),
    )
    db.execute("DELETE FROM queue WHERE queued_at < ?", (old,))
    db.commit()
    return n


def daily_limit(db, name: str, ts: float) -> tuple[int, str]:
    """The window's budget and where it comes from: our own figure, or the
    provider's allowance where it can be asked (never above our figure)."""
    spec = PROVIDERS[name]
    if "quota_url" not in spec:
        return spec["limit"], "configured"
    row = db.execute(
        "SELECT n FROM usage WHERE source=? AND day>=? AND n>=0 ORDER BY day DESC LIMIT 1",
        (f"{name}:allowed", day_of(ts - 7 * 86400)),
    ).fetchone()
    if row:
        return min(int(row[0]), spec["limit"]), "provider"
    return min(spec["assumed"], spec["limit"]), "assumed"


def read_allowance(db, name: str, key: str, ts: float) -> None:
    """Asks the provider for the daily allowance, once a day. The answer (or
    -1 when there is none) is kept under "<source>:allowed". Nothing of the
    request is ever reported: its URL holds the key."""
    source, day = f"{name}:allowed", day_of(ts)
    if db.execute("SELECT 1 FROM usage WHERE source=? AND day=?", (source, day)).fetchone():
        return
    allowed = -1
    try:
        url = PROVIDERS[name]["quota_url"].replace("{key}", urllib.parse.quote(key, safe=""))
        r = http(
            url, headers={"x-apikey": key, "Accept": "application/json"}, timeout=45, keyed=True
        )
        if r.status == 200:
            quota = r.json()["data"]["api_requests_daily"]
            value = quota.get("user", quota)["allowed"]
            if isinstance(value, int) and value >= 0:
                allowed = value
    except Exception:  # noqa: BLE001, S110 - an exception text may name the URL
        pass
    db.execute("INSERT INTO usage(source, day, n) VALUES(?,?,?)", (source, day, allowed))
    db.commit()


# The longest hold a Retry-After sets: one monthly allowance. A later date is a
# fault of the answer, not a reason to stop for years.
RETRY_AFTER_MAX_S = 31 * 86400


def retry_after(header: str, received: float) -> float | None:
    """Seconds to wait, counted from when the answer was received (RFC 9110
    10.2.3: seconds or a date); None when the header asks for no wait at all."""
    text = header.strip()
    if re.fullmatch(r"[0-9]{1,18}", text):
        wait = float(text)
    else:
        try:
            at = email.utils.parsedate_to_datetime(text)
            # The old asctime form names no zone; every HTTP date is GMT.
            wait = (at if at.tzinfo else at.replace(tzinfo=dt.UTC)).timestamp() - received
        except (TypeError, ValueError, OverflowError):
            return None
    return min(wait, RETRY_AFTER_MAX_S) if wait > 0 else None


def hold_until(st: dict, ts: float) -> float:
    """When the provider is asked again at the earliest: the back-off, and the end
    of the day when the provider closed it."""
    closed = st["exhausted_day"] == day_of(ts)
    return max(st["backoff_until"], ts // 86400 * 86400 + 86400 if closed else 0)


def quota_exhausted(db, name: str, ts: float) -> bool:
    """Out of budget for now: the window's limit is spent, or the provider said so today."""
    spec = PROVIDERS[name]
    return used(db, name, spec["window"], ts) >= daily_limit(db, name, ts)[0] or get_state(
        db, name
    )["exhausted_day"] == day_of(ts)


def resumes(db, name: str, ts: float) -> str | None:
    """The first UTC day a look-up goes out again, from the same counts the pass
    uses (#128): the first on which the window's use is below the limit, and not
    before a back-off ends. None when our own count has allowance left, so the
    provider refused: nothing tells when it stops doing that."""
    window = PROVIDERS[name]["window"]
    limit = daily_limit(db, name, ts)[0]
    if used(db, name, window, ts) < limit:
        return None
    midnight = ts // 86400 * 86400
    for ahead in range(1, 33):
        at = midnight + ahead * 86400
        if used(db, name, window, at) < limit:
            return day_of(max(at, get_state(db, name)["backoff_until"]))
    return None


def quota_row(db, name: str, ts: float) -> dict:
    spec = PROVIDERS[name]
    st = get_state(db, name)
    u = used(db, name, spec["window"], ts)
    limit, limit_from = daily_limit(db, name, ts)
    try:
        rate = json.loads(st["rate"] or "{}")
    except ValueError:
        rate = {}
    return {
        "window": spec["window"],
        "limit": limit,
        **({"limit_from": limit_from} if "quota_url" in spec else {}),
        **({"day_cap": spec["day_cap"]} if spec.get("day_cap") else {}),
        "used": u,
        "remaining": max(0, limit - u),
        "interval_s": spec["interval"],
        "provider_limit": rate or None,
        "backoff_until": iso(hold_until(st, ts)) if st["backoff_until"] > ts else None,
    }


def do_lookup(
    db,
    name: str,
    itype: str,
    value: str,
    key: str | None,
    ts: float,
    own: Own,
    domains: set[str],
) -> tuple[str, dict | None, Resp | None]:
    """One lookup. Returns (outcome, doc, response): ok, rate, auth, retry, skip."""
    spec = PROVIDERS[name]
    if not lookupable(itype, value, own, domains):
        return (
            "skip",
            None,
            None,
        )  # checked again here: never the fleet, private ranges or our own domains
    url, headers = prepared(name, itype, value, key)
    bump(db, name, ts)  # counted when sent, not when answered
    try:
        r = http(url, headers=headers, timeout=45, keyed=True)
    except OSError:
        return "retry", None, None
    if r.status in (401, 403) or rejected_key(name, r):
        return "auth", None, r
    if r.status in (429, 402) or (
        r.status == 200
        and name == "malshare"
        and b"limit" in r.body[:200].lower()
        and b"SHA256" not in r.body[:400]
    ):
        return "rate", None, r
    if r.status >= 500:
        return "retry", None, r
    if r.status == 404 or r.status == 200:
        try:
            doc = spec["parse"](itype, value, r)
        except (ValueError, KeyError, TypeError, AttributeError):
            return "retry", None, r
        return "ok", {**doc, "source_version": spec["api"]}, r
    return "retry", None, r


_PICK = (
    "SELECT indicator, itype, priority FROM queue WHERE source=? AND next_try<=? "
    "AND priority<1e12 ORDER BY "
)
WARNED_FIRST = (
    "SELECT indicator, itype, priority FROM queue WHERE source=? AND next_try<=? "
    "AND priority>=1e12 ORDER BY priority DESC LIMIT 1"
)
BUSIEST_FIRST = _PICK + "priority DESC, queued_at ASC LIMIT 1"
# Of those queued at the same time the ones worth least come first: what did
# something has the rest of the budget, and nobody else would get a turn.
OLDEST_FIRST = _PICK + "queued_at ASC, priority >= 1e9 ASC, priority DESC LIMIT 1"
# priority is the first sighting here; what another source already found is last.
NEWEST_UNKNOWN_FIRST = (
    "SELECT indicator, itype, priority FROM queue WHERE source=? AND next_try<=? "
    "AND priority<1e12 ORDER BY "
    "EXISTS(SELECT 1 FROM cache c WHERE c.indicator=queue.indicator AND c.source<>queue.source "
    "AND c.found=1), priority DESC, queued_at DESC LIMIT 1"
)


def warned_allowed(db, name: str, ts: float) -> bool:
    """Whether outdated warnings may still take a lookup of this service: they
    have used less than their share of its window's (and day's) budget."""
    spec, counter = PROVIDERS[name], f"{name}:warned"
    if used(db, counter, spec["window"], ts) >= daily_limit(db, name, ts)[0] // WARNED_SHARE:
        return False
    cap = spec.get("day_cap")
    return not cap or used(db, counter, "day", ts) < max(1, cap // WARNED_SHARE)


def next_queued(db, name: str, order: str, ts: float) -> tuple[tuple | None, bool]:
    """The next entry of `name` and whether it is an outdated warning: those
    first while their share lasts, except in the slot of the longest waiting,
    which takes one only when nothing else waits."""
    allowed = warned_allowed(db, name, ts)
    if allowed and order != OLDEST_FIRST:
        row = db.execute(WARNED_FIRST, (name, ts)).fetchone()
        if row:
            return row, True
    row = db.execute(order, (name, ts)).fetchone()
    if row or not allowed:
        return row, False
    row = db.execute(WARNED_FIRST, (name, ts)).fetchone()
    return row, bool(row)


def lookup_pass(
    root: str,
    candidates_path: str | None,
    max_seconds: float,
    only: set[str] | None,
    key_dir: str = KEY_DIR,
    sleep=time.sleep,
    clock=time.time,
    shares: dict[str, float] | None = None,
) -> dict:
    db = open_db(root)
    own, domains = own_addresses(), own_domains()
    t0 = clock()
    shares = wait_shares("") if shares is None else shares
    if candidates_path and os.path.exists(candidates_path):
        enqueue(db, read_candidates(candidates_path), t0, own, domains, only)
        if not only:  # a partial pass has not queued them for every provider
            save_cursor(candidates_path)
    for name, spec in PROVIDERS.items():
        # A request of a kind this provider is no longer asked about ends here,
        # not looked up. It never becomes a verdict; cached answers stay.
        marks = ",".join("?" * len(spec["types"]))
        db.execute(
            f"DELETE FROM queue WHERE source=? AND itype NOT IN ({marks})",  # noqa: S608 - only ? marks
            (name, *spec["types"]),
        )
    db.commit()
    deadline = t0 + max_seconds
    active: dict[str, str | None] = {}
    report: dict = {}
    for name, spec in PROVIDERS.items():
        if only and name not in only:
            continue
        st = get_state(db, name)
        if spec["key"] is None:
            active[name] = None
            continue
        fp = key_fingerprint(spec["key"], key_dir)
        key = read_key(spec["key"], key_dir)
        if key is None:
            set_state(
                db,
                name,
                key_status="missing",
                last_error=f"no key file {spec['key']}",
                last_pass=t0,
            )
            report[name] = "disabled"
            continue
        if st["key_status"] == "invalid" and st["key_fp"] == fp:
            report[name] = "key rejected earlier, waiting for a new key file"
            set_state(db, name, last_pass=t0)
            continue
        if st["key_fp"] != fp:
            set_state(db, name, key_fp=fp, key_status="", fails=0)
        active[name] = key
        if "quota_url" in spec:
            read_allowance(db, name, key, t0)
    done = dict.fromkeys(active, 0)
    next_ok = dict.fromkeys(active, 0.0)
    while True:
        ts = clock()
        if ts >= deadline:
            break
        pick = None
        wait = None
        for name in active:
            spec = PROVIDERS[name]
            st = get_state(db, name)
            if st["backoff_until"] > ts:
                continue
            if used(db, name, spec["window"], ts) >= daily_limit(db, name, ts)[0] or st[
                "exhausted_day"
            ] == day_of(ts):
                continue
            if spec.get("day_cap") and used(db, name, "day", ts) >= spec["day_cap"]:
                continue
            window = spec["window"]
            waiting = not spec.get("newest_first") and used(
                db, f"{name}:waiting", window, ts
            ) < shares[name] * (used(db, name, window, ts) + 1)
            order = OLDEST_FIRST if waiting else BUSIEST_FIRST
            if spec.get("newest_first"):
                order = NEWEST_UNKNOWN_FIRST
            row, warned = next_queued(db, name, order, ts)
            if not row:
                continue
            due = next_ok[name]
            if due <= ts:
                pick = (name, row, waiting and not warned, warned)
                break
            wait = due if wait is None else min(wait, due)
        if not pick:
            if wait is None or wait >= deadline:
                break
            sleep(max(0.0, wait - ts))
            continue
        name, (value, itype, _), waiting, warned = pick
        spec = PROVIDERS[name]
        hit = db.execute(
            "SELECT expires_at FROM cache WHERE source=? AND indicator=?", (name, value)
        ).fetchone()
        if hit and hit[0] > ts:
            db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
            db.commit()
            continue
        outcome, doc, resp = do_lookup(db, name, itype, value, active[name], ts, own, domains)
        received = clock()
        asked_wait = (
            retry_after(resp.headers.get("retry-after", ""), received) if resp is not None else None
        )
        if waiting and outcome != "skip":
            bump(db, f"{name}:waiting", ts)
        if warned and outcome != "skip":
            bump(db, f"{name}:warned", ts)
        next_ok[name] = clock() + spec["interval"]
        if resp is not None:
            ri = rate_info(resp.headers)
            if ri:
                set_state(db, name, rate=json.dumps(ri, sort_keys=True))
        if outcome == "ok":
            ttl = spec["ttl"] if doc["found"] else spec["neg_ttl"]
            db.execute(
                "INSERT OR REPLACE INTO cache VALUES(?,?,?,?,?,?,?,?)",
                (
                    name,
                    value,
                    itype,
                    ts,
                    ts + ttl,
                    1 if doc["found"] else 0,
                    doc["verdict"],
                    json.dumps(doc, sort_keys=True),
                ),
            )
            db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
            set_state(
                db,
                name,
                fails=0,
                last_ok=ts,
                last_error="",
                key_status="valid" if active[name] else "",
            )
            db.execute("UPDATE state SET lookups_total=lookups_total+1 WHERE source=?", (name,))
            done[name] += 1
        elif outcome == "skip":
            db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
        elif outcome == "auth":
            set_state(
                db, name, key_status="invalid", last_error=f"key rejected (HTTP {resp.status})"
            )
            active.pop(name)
        elif outcome == "rate":
            st = get_state(db, name)
            fails = st["fails"] + 1
            wait_s = math.ceil(asked_wait or min(6 * 3600, 60 * 2**fails))
            if wait_s >= 3600 * 3 or resp is not None and resp.status == 402:
                set_state(db, name, exhausted_day=day_of(received))
            set_state(
                db,
                name,
                fails=fails,
                backoff_until=received + wait_s,
                last_error=f"rate limited (HTTP {resp.status if resp is not None else '?'}), backing off {wait_s}s",
            )
        else:  # retry: this indicator or the provider failed for now
            st = get_state(db, name)
            fails = st["fails"] + 1
            q = db.execute(
                "SELECT attempts FROM queue WHERE source=? AND indicator=?", (name, value)
            ).fetchone()
            attempts = (q[0] if q else 0) + 1
            if attempts >= 6:
                db.execute("DELETE FROM queue WHERE source=? AND indicator=?", (name, value))
            else:
                db.execute(
                    "UPDATE queue SET attempts=?, next_try=? WHERE source=? AND indicator=?",
                    (attempts, ts + min(6 * 3600, 600 * 2**attempts), name, value),
                )
            code = resp.status if resp is not None else "transport"
            until = ts + min(3600, 30 * 2 ** min(fails, 7))
            if asked_wait and resp.status == 503:
                until = max(until, received + math.ceil(asked_wait))
            set_state(
                db,
                name,
                fails=fails,
                backoff_until=until,
                last_error=f"HTTP {code}, backing off",
            )
        db.commit()
    for name in active:
        set_state(db, name, last_pass=clock())
    db.commit()
    try:
        return finish_pass(root, db, report, done, clock(), only)
    finally:
        db.commit()
        db.close()


def export_cache(root: str, db, ts: float) -> dict[str, int]:
    out = os.path.join(root, "reputation", "export")
    os.makedirs(K.confined(root, out), exist_ok=True)
    counts: dict[str, int] = {}
    for name in PROVIDERS:
        path = os.path.join(out, f"{name}.jsonl")
        n = 0
        with K.confined_open(root, path + ".tmp", "w") as f:
            for value, itype, looked, expires, doc in db.execute(
                "SELECT indicator, itype, looked_up_at, expires_at, doc FROM cache WHERE source=? AND expires_at > ?",
                (name, ts - 30 * 86400),
            ):
                d = json.loads(doc)
                d.update(
                    {
                        "source": name,
                        "indicator": value,
                        "indicator_type": itype,
                        "looked_up_at": iso(looked),
                        "expires_at": iso(expires),
                        # An answer stored without its version (before #94) has none.
                        "source_version": d.get("source_version", ""),
                        "pulse_ids": [x["id"] for x in d.get("pulses") or []],
                        "pulse_names": [x.get("name", "") for x in d.get("pulses") or []],
                    }
                )
                f.write(json.dumps(d, sort_keys=True) + "\n")
                n += 1
        os.replace(K.confined(root, path + ".tmp"), K.confined(root, path))
        counts[name] = n
    return counts


def not_answering(st: dict, spec: dict, quota: dict, waiting: int, ts: float) -> str:
    """Why a provider with work waiting counts as not answering, or "" (#100). A
    refused lookup is not a failed pass, so days of refusals looked healthy. The
    clock is the last answer, a miss included. Our own spent budget is no silence
    of the provider's; idle is none either."""
    if not waiting or quota["remaining"] == 0 or st["fails"] < 3:
        return ""
    if not st["last_ok"]:
        return f"has never answered; {st['last_error']}"
    if ts - st["last_ok"] <= spec["ttl"]:
        return ""
    return f"no answer since {iso(st['last_ok'])}; {st['last_error']}"


def finish_pass(
    root: str, db, report: dict, done: dict, ts: float, only: set[str] | None = None
) -> dict:
    exported = export_cache(root, db, ts)
    for name, spec in PROVIDERS.items():
        # A provider a partial pass left out keeps the status of its own last pass (#136).
        if only and name not in only:
            continue
        st = get_state(db, name)
        has_key = spec["key"] is None or st["key_status"] != "missing"
        queue_n = db.execute("SELECT COUNT(*) FROM queue WHERE source=?", (name,)).fetchone()[0]
        oldest = db.execute("SELECT MIN(queued_at) FROM queue WHERE source=?", (name,)).fetchone()[
            0
        ]
        quota = quota_row(db, name, ts)
        if not has_key:
            status, err = "disabled", st["last_error"]
        elif st["key_status"] == "invalid":
            status, err = "failed", st["last_error"]
        elif silent := not_answering(st, spec, quota, queue_n, ts):
            status, err = "failed", silent
        elif st["fails"] >= 3 and quota_exhausted(db, name, ts):
            # #4468: repeated 429s on a spent budget are the provider working as
            # limited, not a failure. The pass had nothing it was allowed to
            # fetch ("unchanged"), so the freshness alarm stays quiet; the note
            # says why and until when. Any other run of failures is still "failed".
            status = "unchanged"
            count = f"{quota['used']}/{quota['limit']} per {spec['window']}"
            day = resumes(db, name, ts)
            err = (
                f"quota used up ({count}); lookups resume {day}"
                if day
                else f"the provider refused more lookups ({count} used); "
                "when it allows them again is not known"
            )
        elif st["fails"] >= 3:
            status, err = "failed", st["last_error"]
        else:
            status, err = "ok", ""
        row = {
            "owner": "reputation",
            "kind": "lookup",
            "source": name,
            "upstream": spec["upstream"],
            "version": spec["api"],
            "upstream_release": spec["api"],
            "schedule": "queue pass every 15 min",
            "stale_after_hours": LOOKUP_STALE_HOURS,
            "licence": spec["licence"],
            "status": status,
            "last_attempt_at": iso(ts),
            "last_answer_at": iso(st["last_ok"]) if st["last_ok"] else None,
            "last_error": err[:300],
            "quota": quota,
            "counts": {
                "cached": exported.get(name, 0),
                "queued": queue_n,
                "looked_up_total": st["lookups_total"],
                "looked_up_this_pass": done.get(name, 0),
                "oldest_queued_hours": round((ts - oldest) / 3600) if oldest else 0,
                "expired_unserved_7d": used(db, f"{name}:expired", "week", ts),
            },
            "ttl_hours": round(spec["ttl"] / 3600),
            "types": list(spec["types"]),
        }
        if status in ("ok", "unchanged"):
            row["synced_at"] = iso(ts)
        write_lookup_status(root, name, row)
    return {"looked_up": done, "providers": report, "exported": exported}


def write_lookup_status(root: str, name: str, row: dict) -> None:
    path = os.path.join(root, "status", f"{K.safe_name(name)}.json")
    os.makedirs(K.confined(root, os.path.dirname(path)), exist_ok=True)
    prev: dict = {}
    if os.path.exists(K.confined(root, path)):
        try:
            with K.confined_open(root, path) as f:
                prev = json.load(f)
        except (OSError, ValueError):
            prev = {}
    if "synced_at" not in row and prev.get("synced_at"):
        row["synced_at"] = prev["synced_at"]  # moves only on a successful pass
    with K.confined_open(root, path + ".tmp", "w") as f:
        json.dump({**prev, **row}, f, indent=1, sort_keys=True)
    os.replace(K.confined(root, path + ".tmp"), K.confined(root, path))


def refused_without_own_list(root: str | None = None, only: set[str] | None = None) -> bool:
    """Says that nothing is asked, on the job's output and at every provider."""
    why = own_problem()
    if not why:
        if not own_domains():
            print("no usable list of our own domains: no domain is looked up", file=sys.stderr)
        return False
    print(why, file=sys.stderr)
    for name in PROVIDERS if root else ():
        if not only or name in only:
            row = {
                "owner": "reputation",
                "kind": "lookup",
                "source": name,
                "status": "failed",
                "last_attempt_at": now_s(),
                "last_error": why,
            }
            write_lookup_status(root, name, row)
    return True


def cmd_lookup(a) -> int:
    only = set(a.only.split(",")) if a.only else None
    if refused_without_own_list(a.root, only):
        return 2
    rep = lookup_pass(
        a.root,
        a.candidates,
        a.max_seconds,
        only,
        a.key_dir,
        shares=wait_shares(a.wait_share),
    )
    print(json.dumps(rep, sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# Elasticsearch side: candidates and load
# ---------------------------------------------------------------------------

EVENT_INDICES = (
    "honeypot-v2-*,suricata-v2-*,zeek-v1-*,zeek-proxy-v1-*,huginn-v1-*,traefik-v1-*,portbridge-v2-*"
)


LAST_SEEN = {"last": {"max": {"field": "@timestamp"}}}


def last_seen(bucket: dict) -> dict:
    """The candidate field saying when a bucket's value was seen last."""
    ms = (bucket.get("last") or {}).get("value")
    return {"last_seen": ms / 1000} if ms else {}


DOWNLOAD_SCHEMES = ("http", "https", "ftp", "tftp")
DOWNLOAD_EVENTS = ("cowrie.session.file_download", "cowrie.session.file_download.failed")
FILE_EVENTS = ("cowrie.session.file_download", "cowrie.session.file_upload")
# Addresses from the sandbox result files, and their weight as candidates: what a
# sample carries weighs like a captured payload; what a run tried to reach waits
# at the back (much of that is the guest system's own traffic).
SANDBOX_ADDRESSES = (("carried", 50), ("contacted", 1))
SANDBOX_FILE = "sandbox-addresses.json"
# The contacted addresses of a run are kept only up to this many. A larger number
# is taken to be a scanning sample's targets or the guest system's own traffic,
# neither of them hosts the sample depends on.
SCAN_ADDRESSES = 20
# What a file carries is written by whoever made it: at most this many of its
# addresses, so that one sample does not fill the small budgets.
CARRIED_ADDRESSES = 20
# At most this many download servers for one source address in a pass, for the
# same reason: a session can name any number of them.
SERVERS_PER_SOURCE = 10
SANDBOX_CACHE = "sandbox-addresses-cache.json"
SANDBOX_RESULT_MAX = 32 << 20
SANDBOX_DAYS = 30


def download_server(url: str) -> str | None:
    """The address a captured download URL names, or None: a host name is left
    out (only a literal address is queued from a URL)."""
    try:
        parts = urllib.parse.urlsplit(url.strip())
        if parts.scheme.lower() not in DOWNLOAD_SCHEMES or not parts.hostname:
            return None
        return str(ipaddress.ip_address(parts.hostname))
    except ValueError:
        return None


def public_addresses(values, own: Own = frozenset()) -> list[str]:
    """The public addresses among `values`, each once and in their order."""
    if not isinstance(values, list):
        return []
    found = (public_address(str(v), own) for v in values)
    return list(dict.fromkeys(ip for ip in found if ip))


def read_result(d: str, name: str) -> tuple[os.stat_result, dict] | None:
    """One sandbox result file. The folder belongs to the sandbox, this runs as
    root: only a plain file is opened, what was opened is what is checked, and a
    pipe put in its place does not hold the job."""
    fd = os.open(
        os.path.join(d, os.path.basename(name)),
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
    )
    with open(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size > SANDBOX_RESULT_MAX:
            return None
        data = f.read(SANDBOX_RESULT_MAX + 1)
    if len(data) > SANDBOX_RESULT_MAX:
        return None
    return st, json.loads(data)


def result_addresses(run: dict) -> dict[str, list[str]]:
    carried = public_addresses((run.get("iocs") or {}).get("static_remote_ips"))
    contacted = public_addresses((run.get("network_summary") or {}).get("remote_ips"))
    return {
        "carried": carried[:CARRIED_ADDRESSES],
        "contacted": contacted if len(contacted) <= SCAN_ADDRESSES else [],
    }


def sandbox_addresses(
    dirs: list[str], now: float, own: Own = frozenset(), known: dict | None = None
) -> tuple[dict[str, dict[str, list]], dict]:
    """The public addresses the sandbox result files of the last days name, with
    the number of runs naming each and the newest of those files' times. Only
    addresses and these two figures leave this function. `known` is what the
    last pass read, by file with its time and size; the second value is that for
    the next one."""
    out: dict[str, dict[str, list]] = {kind: {} for kind, _ in SANDBOX_ADDRESSES}
    read: dict = {}
    for d in dirs:
        try:
            entries = sorted(os.scandir(d), key=lambda x: x.name)
        except OSError as e:
            print(f"sandbox results {d} not readable ({e.strerror}), skipped", file=sys.stderr)
            continue
        for entry in entries:
            if not entry.name.endswith(".json") or entry.name == "status.json":
                continue
            try:
                st = entry.stat(follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or st.st_mtime < now - SANDBOX_DAYS * 86400:
                    continue
                key = [st.st_mtime_ns, st.st_size]
                before = (known or {}).get(entry.path)
                if isinstance(before, dict) and before.get("file") == key:
                    found = before
                else:
                    result = read_result(d, entry.name)
                    if result is None:
                        continue
                    st = result[0]
                    key = [st.st_mtime_ns, st.st_size]
                    found = {"file": key, **result_addresses(result[1])}
            except (OSError, ValueError, AttributeError, RecursionError):
                continue
            # Kept for the next pass without our own addresses too.
            found = {
                "file": key,
                **{kind: public_addresses(found.get(kind), own) for kind in out},
            }
            read[entry.path] = found
            for kind in out:
                for ip in found[kind]:
                    n, seen = out[kind].get(ip, (0, 0))
                    out[kind][ip] = [n + 1, max(seen, int(st.st_mtime))]
    return out, read


def cmd_sandbox_addresses(a) -> int:
    out = os.path.abspath(a.out)
    root = os.path.dirname(out)
    cache = os.path.join(root, SANDBOX_CACHE)
    try:
        with K.confined_open(root, cache) as f:
            known = json.load(f)
    except (OSError, ValueError):
        known = {}
    found, read = sandbox_addresses(
        a.dirs, time.time(), own_addresses(), known if isinstance(known, dict) else {}
    )
    with K.confined_open(root, out, "w") as f:
        json.dump(found, f)
    with K.confined_open(root, cache, "w") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(read, f)
    print(json.dumps({"sandbox_addresses": {k: len(v) for k, v in found.items()}}))
    return 0


def addresses_by_worth(es, size: int) -> dict[str, tuple[int, dict]]:
    """The addresses of the last seven days that signed in, left a file or came
    back a day or more later: what each is worth, and its bucket."""
    source = {"terms": {"field": "source.ip", "size": size}, "aggs": LAST_SEEN}
    found = es.req(
        "POST",
        "/honeypot-v2-*/_search",
        {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [{"range": {"@timestamp": {"gte": "now-7d"}}}],
                    "must_not": [{"term": {"honeypot.internal_probe": True}}],
                }
            },
            "aggs": {
                "left_files": {
                    "filter": {"terms": {"honeypot.eventid": list(FILE_EVENTS)}},
                    "aggs": {"ip": source},
                },
                "signed_in": {
                    "filter": {"term": {"honeypot.eventid": "cowrie.login.success"}},
                    "aggs": {"ip": source},
                },
                "seen": {
                    "terms": source["terms"],
                    "aggs": {"first": {"min": {"field": "@timestamp"}}, **LAST_SEEN},
                },
            },
        },
    ).get("aggregations", {})
    came_back = [
        b
        for b in found.get("seen", {}).get("buckets", [])
        if ((b.get("last") or {}).get("value") or 0) - ((b.get("first") or {}).get("value") or 0)
        >= 86400 * 1000
    ]
    worth: dict[str, tuple[int, dict]] = {}
    for value, buckets in (
        (CAME_BACK, came_back),
        (SIGNED_IN, found.get("signed_in", {}).get("ip", {}).get("buckets", [])),
        (LEFT_FILES, found.get("left_files", {}).get("ip", {}).get("buckets", [])),
    ):
        for b in buckets:
            ip = str(b["key"])
            have, first = worth.get(ip, (0, b))
            worth[ip] = (have | value, first)
    return worth


def rare_addresses(es, cursor: dict, size: int, ts: float) -> tuple[list[dict], dict]:
    """One page of every address seen in a closed time slice, so an address too
    quiet for the busiest list is still queued once. Returns the page's buckets
    and the cursor to keep once they are queued. A slice starts where the last
    one ended, is read page by page and never reaches further back than the
    queue keeps a request."""
    after = cursor.get("after")
    if after:
        start, end = cursor["from"], cursor["to"]
    else:
        last = parse_ts(cursor["to"]) if cursor.get("to") else ts - 86400
        first, until = max(last, ts - 7 * 86400), ts - 900
        if until <= first:
            return [], cursor
        start, end = iso(first), iso(until)
    composite = {"size": size, "sources": [{"ip": {"terms": {"field": "source.ip"}}}]}
    if after:
        composite["after"] = after
    res = es.req(
        "POST",
        f"/{EVENT_INDICES}/_search",
        {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [{"range": {"@timestamp": {"gte": start, "lt": end}}}],
                    "must_not": [{"term": {"honeypot.internal_probe": True}}],
                }
            },
            "aggs": {"v": {"composite": composite, "aggs": LAST_SEEN}},
        },
    )
    page = res["aggregations"]["v"]
    more = page.get("after_key") if len(page["buckets"]) == size else None
    return page["buckets"], {"from": start, "to": end, "after": more}


def cmd_candidates(a) -> int:
    if refused_without_own_list():
        return 2
    es = K.es_from_env()
    own, domains = own_addresses(), own_domains()
    base = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [{"range": {"@timestamp": {"gte": "now-7d"}}}],
                "must_not": [{"term": {"honeypot.internal_probe": True}}],
            }
        },
    }
    ips = es.req(
        "POST",
        f"/{EVENT_INDICES}/_search",
        {
            **base,
            "aggs": {"v": {"terms": {"field": "source.ip", "size": a.ips}, "aggs": LAST_SEEN}},
        },
    )
    hashes = es.req(
        "POST",
        f"/{EVENT_INDICES},extracted-files-v1-*/_search",
        {
            "size": 0,
            "query": {"range": {"@timestamp": {"gte": "now-30d"}}},
            "aggs": {
                "v": {
                    "terms": {"field": "file.hash.sha256", "size": a.hashes},
                    "aggs": {"first": {"min": {"field": "@timestamp"}}, **LAST_SEEN},
                }
            },
        },
    )
    dom = es.req(
        "POST",
        "/honeypot-v2-*/_search",
        {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": "now-7d"}}},
                        {"term": {"event.sensor": "dns-honeypot"}},
                    ]
                }
            },
            "aggs": {
                "v": {"terms": {"field": "honeypot.query", "size": a.domains}, "aggs": LAST_SEEN}
            },
        },
    )
    urls = es.req(
        "POST",
        "/honeypot-v2-*/_search",
        {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": "now-7d"}}},
                        # Downloads only: other decoys write the address they
                        # were asked for into the same field.
                        {"term": {"event.sensor": "cowrie"}},
                        {"terms": {"honeypot.eventid": list(DOWNLOAD_EVENTS)}},
                        {"exists": {"field": "honeypot.url"}},
                    ],
                    "must_not": [{"term": {"honeypot.internal_probe": True}}],
                }
            },
            "aggs": {
                "v": {
                    "terms": {"field": "honeypot.url", "size": a.urls},
                    "aggs": {
                        "last": {"max": {"field": "@timestamp"}},
                        "from": {"terms": {"field": "source.ip", "size": 10}},
                        "sources": {"cardinality": {"field": "source.ip"}},
                    },
                }
            },
        },
    )
    rare, cursor = (
        rare_addresses(es, read_json_file(cursor_path(a.out)), a.rare, time.time())
        if a.rare
        else ([], {})
    )
    worth = addresses_by_worth(es, a.seen)
    cands = []
    # One that is in neither list below still gets its place by its worth.
    for ip, (_, b) in worth.items():
        if lookupable_ip(ip, own):
            cands.append({"type": "ip", "value": ip, "priority": b["doc_count"], **last_seen(b)})
    # The quiet ones first: where an address is in both lists, the busiest list
    # sets its priority.
    for b in rare:
        ip = str(b["key"]["ip"])
        if lookupable_ip(ip, own):
            cands.append({"type": "ip", "value": ip, "priority": b["doc_count"], **last_seen(b)})
    for b in ips["aggregations"]["v"]["buckets"]:
        if lookupable_ip(str(b["key"]), own):
            cands.append(
                {"type": "ip", "value": str(b["key"]), "priority": b["doc_count"], **last_seen(b)}
            )
    for b in hashes["aggregations"]["v"]["buckets"]:
        v = str(b["key"]).lower()
        if SHA256.match(v):
            first = (b.get("first") or {}).get("value")  # milliseconds
            cands.append(
                {
                    "type": "sha256",
                    "value": v,
                    "priority": b["doc_count"] * 50,
                    "worth": LEFT_FILES,  # a captured payload outranks a scanner
                    **({"first_seen": first / 1000} if first else {}),
                    **last_seen(b),
                }
            )
    for b in dom.get("aggregations", {}).get("v", {}).get("buckets", []):
        v = str(b["key"]).lower().strip(".")
        if lookupable_domain(v, domains, own):
            cands.append({"type": "domain", "value": v, "priority": b["doc_count"], **last_seen(b)})
    # The servers downloads are fetched from (APIARY#4541): few, and worth more
    # than a scanner, like a captured payload. Last, so their priority holds.
    # They weigh by how many sources named them, not by how often one did, and
    # one source gets only so many of them in.
    named: dict[str, set[str]] = {}
    namers: dict[str, set[str]] = {}
    servers: dict[str, int] = {}
    seen: dict[str, float] = {}  # when each of them was named last
    for b in urls.get("aggregations", {}).get("v", {}).get("buckets", []):
        ip = download_server(str(b["key"]))
        if ip and lookupable_ip(ip, own):
            sources = [str(x["key"]) for x in (b.get("from") or {}).get("buckets", [])] or [""]
            for source in sources:
                of_source = named.setdefault(source, set())
                if len(of_source) < SERVERS_PER_SOURCE:
                    of_source.add(ip)
            if not any(ip in named[source] for source in sources):
                continue
            namers.setdefault(ip, set()).update(sources)
            many = int((b.get("sources") or {}).get("value") or 1)
            servers[ip] = max(servers.get(ip, 0), 50 * max(many, len(namers[ip])))
            seen[ip] = max(seen.get(ip, 0), ((b.get("last") or {}).get("value") or 0) / 1000)
    # What detonated samples carry or tried to reach, as `sandbox-addresses`
    # wrote it: this job never sees a result document.
    try:
        with K.confined_open(a.root, os.path.join(a.root, SANDBOX_FILE)) as f:
            runs = json.load(f)
    except (OSError, ValueError):
        runs = {}
    for kind, weight in SANDBOX_ADDRESSES:
        for ip, (n, at) in runs.get(kind, {}).items():
            if lookupable_ip(ip, own):
                servers[ip] = max(servers.get(ip, 0), n * weight)
                seen[ip] = max(seen.get(ip, 0), at)
    # The queue keeps the last entry given for an address: one that is also a
    # source keeps the higher priority and the later time.
    best: dict[str, int] = {}
    for c in cands:
        if c["type"] == "ip":
            best[c["value"]] = max(best.get(c["value"], 0), c["priority"])
            seen[c["value"]] = max(seen.get(c["value"], 0), c.get("last_seen", 0))
    for ip, p in servers.items():
        last = {"last_seen": seen[ip]} if seen.get(ip) else {}
        cands.append({"type": "ip", "value": ip, "priority": max(p, best.get(ip, 0)), **last})
    for c in cands:
        if c["type"] == "ip":
            value = worth.get(c["value"], (0, {}))[0]
            if c["value"] in servers:
                value |= LEFT_FILES
            if value:
                c["worth"] = value
    out = {"generated_at": now_s(), "candidates": cands}
    if cursor:
        out["rare_cursor"] = cursor
    with K.confined_open(a.root, a.out, "w") as f:
        json.dump(out, f)
    print(
        json.dumps(
            {
                "candidates": {
                    t: sum(1 for c in cands if c["type"] == t) for t in ("ip", "sha256", "domain")
                }
            }
        )
    )
    return 0


def require(es, indices) -> bool:
    try:
        K.require_indices(es, indices)
        return True
    except RuntimeError:
        return False


def keep_ended(es, source: str, gone: dict, version: str) -> None:
    """Copies the rows a maintained list took off to an index of their own, with
    the time, before the load deletes them (#4706). They match nothing any more.
    A row that is listed again stays here; the reader lets the listing win."""
    es.req(
        "POST",
        "/_reindex?refresh=true",
        {
            "conflicts": "proceed",
            "source": {"index": IOC_INDEX, "query": gone},
            "dest": {"index": ENDED_INDEX},
            "script": {
                "source": "ctx._source.ended_at = params.at; ctx._source.ended_in = params.version",
                "params": {"at": now_s(), "version": version},
            },
        },
        timeout=1800,
    )
    es.req(
        "POST",
        f"/{ENDED_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
        {
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"source": source}},
                        {"range": {"ended_at": {"lt": f"now-{ENDED_KEEP_DAYS}d"}}},
                    ]
                }
            }
        },
        timeout=1800,
    )


def load(root: str, es, mode: str = "all") -> dict:
    """mode: all, feeds (the indicator catalog), lookups (the lookup results) or
    status (freshness rows only). Enrich policies are executed for what changed."""
    report: dict = {}
    statuses = {
        s: st
        for s, st in K.read_statuses([os.path.join(root, "status")]).items()
        if st.get("owner") == "reputation"
    }
    ioc_ok = mode in ("all", "feeds") and require(es, (IOC_INDEX,))
    ended_ok = ioc_ok and require(es, (ENDED_INDEX,))
    rep_ok = mode in ("all", "lookups") and require(es, (REP_INDEX,))
    if mode != "status":
        for source in FEEDS:
            fdir = K.current_dir(root, source)
            if not (fdir and ioc_ok):
                continue
            man = K.read_manifest(root, fdir)
            rows = K.read_json(root, os.path.join(fdir, "iocs.json"))
            if source in MAINTAINED:
                rows = [{**r, "maintained": True} for r in rows]
            n = es.bulk(IOC_INDEX, K.ioc_docs(rows, source, man["version"]))
            es.req("POST", f"/{IOC_INDEX}/_refresh")
            gone = {
                "bool": {
                    "filter": [{"term": {"source": source}}],
                    "must_not": [{"term": {"ioc_version": man["version"]}}],
                }
            }
            report[source] = {"version": man["version"], "rows": n}
            if source in MAINTAINED:
                if ended_ok:
                    keep_ended(es, source, gone, man["version"])
                else:
                    report[source]["ended"] = f"not kept: there is no index {ENDED_INDEX}"
            es.req(
                "POST",
                f"/{IOC_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
                {"query": gone},
                timeout=1800,
            )
            es.req(
                "PUT",
                f"/{META_INDEX}/_doc/{source}?refresh=true",
                K.meta_doc(man, statuses.get(source), n),
            )
        exdir = os.path.join(root, "reputation", "export")
        if rep_ok and os.path.isdir(K.confined(root, exdir)):
            for name in PROVIDERS:
                path = os.path.join(exdir, f"{name}.jsonl")
                if not os.path.exists(K.confined(root, path)):
                    continue
                with K.confined_open(root, path) as f:
                    docs = [
                        (f"{name}:{json.loads(ln)['indicator']}", json.loads(ln))
                        for ln in f
                        if ln.strip()
                    ]
                n = es.bulk(REP_INDEX, iter(docs))
                es.req("POST", f"/{REP_INDEX}/_refresh")
                es.req(
                    "POST",
                    f"/{REP_INDEX}/_delete_by_query?refresh=true&conflicts=proceed",
                    {
                        "query": {
                            "bool": {
                                "filter": [
                                    {"term": {"source": name}},
                                    {"range": {"expires_at": {"lt": "now-30d"}}},
                                ]
                            }
                        }
                    },
                )
                report[f"lookup:{name}"] = {"rows": n}
    for source, st in statuses.items():
        fields = {
            k: v
            for k, v in st.items()
            if k in K.STATUS_FIELDS or k in ("quota", "ttl_hours", "types", "owner")
        }
        if source in report:
            fields.pop("version", None)
            fields = {
                k: v
                for k, v in fields.items()
                if k
                in (
                    "status",
                    "last_attempt_at",
                    "synced_at",
                    "last_error",
                    "schedule",
                    "stale_after_hours",
                )
            }
        es.req(
            "POST",
            f"/{META_INDEX}/_update/{urllib.parse.quote(K.safe_name(source), safe='')}?refresh=true",
            {"doc": fields, "doc_as_upsert": True},
        )
    if mode != "status":
        feeds_changed = any(not k.startswith("lookup:") and k != "policies" for k in report)
        lookups_changed = any(k.startswith("lookup:") and v.get("rows") for k, v in report.items())
        for policy in POLICIES:
            if (policy == "apiary-reputation-v2" and not lookups_changed) or (
                policy != "apiary-reputation-v2" and not feeds_changed
            ):
                continue
            try:
                es.req(
                    "POST",
                    f"/_enrich/policy/{policy}/_execute?wait_for_completion=true",
                    timeout=1800,
                )
                report.setdefault("policies", []).append(policy)
            except urllib.error.HTTPError as e:
                report.setdefault("policy_errors", []).append(f"{policy}: HTTP {e.code}")
    return report


def cmd_load(a) -> int:
    print(json.dumps(load(a.root, K.es_from_env(), a.mode), sort_keys=True))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate")
    v.add_argument("--key-dir", default=KEY_DIR)
    v.add_argument("--only", default="")
    v.add_argument("--json", default="")
    f = sub.add_parser("fetch")
    f.add_argument("--root", required=True)
    f.add_argument("--sources", default="all")
    f.add_argument("--abusech-key-file", default=os.path.join(KEY_DIR, "abusech-auth-key"))
    c = sub.add_parser("candidates")
    c.add_argument("--root", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--ips", type=int, default=1500)
    c.add_argument("--hashes", type=int, default=500)
    c.add_argument("--domains", type=int, default=150)
    c.add_argument("--urls", type=int, default=2000, help="captured download URLs read for servers")
    c.add_argument("--seen", type=int, default=20000, help="addresses read for what they did")
    c.add_argument("--rare", type=int, default=200, help="quiet addresses per run; 0: none")
    sa = sub.add_parser("sandbox-addresses")
    sa.add_argument("--out", required=True)
    sa.add_argument("dirs", nargs="+", help="sandbox result directories")
    lk = sub.add_parser("lookup")
    lk.add_argument("--root", required=True)
    lk.add_argument("--candidates", default="")
    lk.add_argument("--max-seconds", type=float, default=840)
    lk.add_argument("--only", default="")
    lk.add_argument("--key-dir", default=KEY_DIR)
    lk.add_argument(
        "--wait-share",
        default=os.environ.get("APIARY_LOOKUP_WAIT_SHARE", ""),
        help='share for the longest-waiting items, for example "0.2,crowdsec=0.3"',
    )
    ld = sub.add_parser("load")
    ld.add_argument("--root", required=True)
    ld.add_argument("--mode", choices=("all", "feeds", "lookups", "status"), default="all")
    a = p.parse_args(argv)
    try:
        return {
            "validate": cmd_validate,
            "fetch": cmd_fetch,
            "candidates": cmd_candidates,
            "sandbox-addresses": cmd_sandbox_addresses,
            "lookup": cmd_lookup,
            "load": cmd_load,
        }[a.cmd](a)
    except (urllib.error.URLError, ValueError, RuntimeError, OSError, sqlite3.Error) as e:
        print(
            f"upstream-reputation-feeds: {a.cmd} failed: {type(e).__name__}: {e}", file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
