"""Sigma half of feeds/upstream-rule-feeds.py (#4339).

SigmaHQ release packages (core+ and the emerging-threats add-on, DRL 1.1) are
converted with pySigma's Elasticsearch Lucene backend to queries over the
event indices APIARY actually has. A rule is mapped to a target only when
every field it uses has a home there; otherwise it is "not applicable" (its
log source is not collected, e.g. Windows endpoint telemetry), and a rule
whose log source we do collect but that pySigma cannot convert is
quarantined with the error. The scheduled run executes the active queries
over the newest window and stores each hit, with the rule's metadata, in
apiary-detections-v1 (one document per rule and event, so re-runs are
idempotent).

pySigma is imported lazily: the YARA half runs in the scanner image, which
does not carry it.

Targets (index pattern, extra filter, Sigma field -> our field):

  zeek-http   zeek-v1-*  event.category:http   webserver, proxy, zeek/http
  zeek-dns    zeek-v1-*  event.category:dns    dns, zeek/dns
  zeek-<svc>  zeek-v1-*  event.category:<svc>  zeek/<service> (raw zeek names)
  zeek-conn   zeek-v1-*  event.category:conn   firewall
  traefik     traefik-v1-*                     webserver
  shell       honeypot-v2-*                    linux process_creation
                                               (cowrie: CommandLine only)
  smtp        honeypot-v2-*  mail decoy        apiary/smtp (our own rules in
                                               sigma-rules/: Smtp* fields)
  ipp         honeypot-v2-*  printer decoy     apiary/ipp (our own rules in
                                               sigma-rules/: Ipp* fields)
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import io
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))

# `zeek` is one flattened field. Elasticsearch finds exact values in it, but a
# wildcard there silently searches every value of the record, a regular
# expression matches nothing, and an address range is compared as text (#5128).
# The ingest pipeline copies these values into fields of their own
# (elasticsearch-setup.sh in APIARY), marked by zeek_kw.schema.
ZEEK_COPY = {
    f: f"zeek_kw.{f}"
    for f in (
        "method",
        "uri",
        "host",
        "user_agent",
        "referrer",
        "status_code",
        "username",
        "password",
        "resp_mime_types",
        "orig_mime_types",
        "query",
        "answers",
        "qtype_name",
        "rcode_name",
        "operation",
        "service",
        "name",
        "path",
    )
}
ZEEK_COPY_SCHEMA = 2
# source.ip, or the address Zeek saw where the pipeline removed a private one:
# without it "not a private source" would match exactly those events.
ZEEK_SOURCE = "zeek_kw.src_ip"
FLATTENED = ("zeek.", "honeypot.", "portbridge.", "huginn.", "traefik.")

ZEEK_CONN = {
    "src_ip": "source.ip",
    "dst_ip": "destination.ip",
    "src_port": "source.port",
    "dst_port": "destination.port",
    "id.orig_h": "source.ip",
    "id.resp_h": "destination.ip",
    "id.orig_p": "source.port",
    "id.resp_p": "destination.port",
}
ZEEK_HTTP = {
    "cs-method": ZEEK_COPY["method"],
    "c-uri": ZEEK_COPY["uri"],
    "cs-uri": ZEEK_COPY["uri"],
    "cs-uri-query": ZEEK_COPY["uri"],
    "cs-uri-stem": ZEEK_COPY["uri"],
    "cs-user-agent": ZEEK_COPY["user_agent"],
    "c-useragent": ZEEK_COPY["user_agent"],
    "cs-referer": ZEEK_COPY["referrer"],
    "sc-status": ZEEK_COPY["status_code"],
    "cs-host": ZEEK_COPY["host"],
    "c-ip": ZEEK_SOURCE,
    "dst_ip": "destination.ip",
    "src_ip": ZEEK_SOURCE,
    "dst_port": "destination.port",
    "method": ZEEK_COPY["method"],
    "uri": ZEEK_COPY["uri"],
    "user_agent": ZEEK_COPY["user_agent"],
    "host": ZEEK_COPY["host"],
    "status_code": ZEEK_COPY["status_code"],
    "referrer": ZEEK_COPY["referrer"],
    "request_body_len": "zeek.request_body_len",
    "response_body_len": "zeek.response_body_len",
    "resp_mime_types": ZEEK_COPY["resp_mime_types"],
    "orig_mime_types": ZEEK_COPY["orig_mime_types"],
    "username": ZEEK_COPY["username"],
    "password": ZEEK_COPY["password"],
}
ZEEK_DNS = {
    "query": ZEEK_COPY["query"],
    "answer": ZEEK_COPY["answers"],
    "answers": ZEEK_COPY["answers"],
    "record_type": ZEEK_COPY["qtype_name"],
    "qtype_name": ZEEK_COPY["qtype_name"],
    "rcode_name": ZEEK_COPY["rcode_name"],
    "src_ip": ZEEK_SOURCE,
    "dst_ip": "destination.ip",
    "c-dns": ZEEK_COPY["query"],
    "r-dns": ZEEK_COPY["query"],
}
# Any other Zeek log: these fields, and zeek.<field> for the rest.
ZEEK_OTHER = {**ZEEK_CONN, **ZEEK_COPY, "src_ip": ZEEK_SOURCE, "id.orig_h": ZEEK_SOURCE}
TRAEFIK = {
    "cs-method": "http.request.method",
    "c-uri": "url.path",
    "cs-uri-stem": "url.path",
    "cs-user-agent": "user_agent.original",
    "c-useragent": "user_agent.original",
    "sc-status": "http.response.status_code",
    "c-ip": "source.ip",
    "cs-host": "url.domain",
}
SHELL = {"CommandLine": "process.command_line"}
MQTT = {"Topic": "zeek.topics"}
# The ingest pipeline copies the envelope line here; honeypot.* is flattened.
SMTP = {
    "SmtpCommand": "process.command_line",
    "SmtpEvent": "honeypot.event",
    "SmtpAfterMessage": "honeypot.after_message",
}

IPP = {
    "IppOperation": "honeypot.operation",
    "IppEvent": "honeypot.event",
    # The prints the decoy counted in a summary and did not write one by one.
    "IppCountedPrint": "honeypot.suppressed_print_operations",
}

DETECTIONS_INDEX = "apiary-detections-v1"
MAX_HITS_PER_RULE = 500


def now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _urf():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "urf", os.path.join(HERE, "upstream-rule-feeds.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------
# targets (pure, unit-tested)
# --------------------------------------------------------------------------


def zeek_filter(category: str) -> dict:
    """The events of one Zeek log that carry the copies the rules read."""
    copied = {"range": {"zeek_kw.schema": {"gte": ZEEK_COPY_SCHEMA}}}
    return {"bool": {"filter": [{"term": {"event.category": category}}, copied]}}


def targets_for(logsource: dict) -> list[dict]:
    """The event targets a Sigma log source maps to (empty: not collected)."""
    product = (logsource.get("product") or "").lower()
    category = (logsource.get("category") or "").lower()
    service = (logsource.get("service") or "").lower()
    out = []
    if product == "apiary" and service == "smtp":
        out.append(
            {
                "name": "smtp",
                "index": "honeypot-v2-*",
                "filter": {"term": {"event.sensor": "mailoney"}},
                "fields": SMTP,
            }
        )
    elif product == "apiary" and service == "ipp":
        out.append(
            {
                "name": "ipp",
                "index": "honeypot-v2-*",
                "filter": {"term": {"event.sensor": "ipp-printer"}},
                "fields": IPP,
            }
        )
    elif product == "apiary" and service == "mqtt":
        # Zeek writes a subscribe record when the broker's acknowledgment is
        # seen. A session with several of them is one finding.
        out.append(
            {
                "name": "mqtt",
                "index": "zeek-v1-*",
                "filter": {
                    "bool": {
                        "filter": [
                            {"term": {"event.category": "mqtt_subscribe"}},
                            {"term": {"zeek.action": "MQTT::SUBSCRIBE"}},
                        ]
                    }
                },
                "fields": MQTT,
                "one_per": "zeek.uid",
            }
        )
    elif product == "zeek" and service:
        svc = re.sub(r"[^a-z0-9_]", "", service)
        fields = ZEEK_HTTP if svc == "http" else ZEEK_DNS if svc == "dns" else None
        out.append(
            {
                "name": f"zeek-{svc}",
                "index": "zeek-v1-*",
                "filter": zeek_filter(svc),
                "fields": fields,
            }
        )
    elif category in ("webserver", "proxy") and product in ("", "apache", "nginx", "iis", "zeek"):
        out.append(
            {
                "name": "zeek-http",
                "index": "zeek-v1-*",
                "filter": zeek_filter("http"),
                "fields": ZEEK_HTTP,
            }
        )
        if category == "webserver":
            out.append(
                {"name": "traefik", "index": "traefik-v1-*", "filter": None, "fields": TRAEFIK}
            )
    elif category == "dns" and product in ("", "zeek"):
        out.append(
            {
                "name": "zeek-dns",
                "index": "zeek-v1-*",
                "filter": zeek_filter("dns"),
                "fields": ZEEK_DNS,
            }
        )
    elif category == "firewall":
        out.append(
            {
                "name": "zeek-conn",
                "index": "zeek-v1-*",
                "filter": {"term": {"event.category": "conn"}},
                "fields": ZEEK_CONN,
            }
        )
    elif category == "process_creation" and product == "linux":
        out.append(
            {
                "name": "shell",
                "index": "honeypot-v2-*",
                "filter": {"exists": {"field": "process.command_line"}},
                "fields": SHELL,
            }
        )
    return out


def pipeline_for(target: dict):
    """A pySigma pipeline that maps a rule's fields to the target's. It fails on
    a field the target lacks, and on a pattern, range or network in a flattened
    field, which Elasticsearch would answer wrongly instead of refusing."""
    from sigma.processing.conditions import (
        DetectionItemProcessingCondition,
        ExcludeFieldCondition,
    )
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import (
        AddFieldnamePrefixTransformation,
        DetectionItemFailureTransformation,
        FieldMappingTransformation,
    )
    from sigma.types import SigmaBool, SigmaExists, SigmaNull, SigmaNumber, SigmaString

    class PatternInFlattened(DetectionItemProcessingCondition):
        def match(self, detection_item) -> bool:
            return str(detection_item.field or "").startswith(FLATTENED) and any(
                v.contains_special()
                if isinstance(v, SigmaString)
                else not isinstance(v, (SigmaBool, SigmaExists, SigmaNull, SigmaNumber))
                for v in detection_item.value
            )

    fields = target.get("fields")
    items = []
    if fields:
        items.append(
            ProcessingItem(
                identifier="apiary-unmapped-field",
                transformation=DetectionItemFailureTransformation(
                    f"field has no counterpart in {target['name']}"
                ),
                field_name_conditions=[ExcludeFieldCondition(fields=list(fields))],
            )
        )
        items.append(
            ProcessingItem(
                identifier="apiary-field-map", transformation=FieldMappingTransformation(fields)
            )
        )
    else:
        items.append(
            ProcessingItem(
                identifier="apiary-field-map", transformation=FieldMappingTransformation(ZEEK_OTHER)
            )
        )
        items.append(
            ProcessingItem(
                identifier="apiary-zeek-prefix",
                transformation=AddFieldnamePrefixTransformation("zeek."),
                field_name_conditions=[ExcludeFieldCondition(fields=list(ZEEK_OTHER.values()))],
            )
        )
    items.append(
        ProcessingItem(
            identifier="apiary-flattened-field",
            transformation=DetectionItemFailureTransformation(
                f"pattern, range or network in a flattened field of {target['name']}"
            ),
            detection_item_conditions=[PatternInFlattened()],
        )
    )
    return ProcessingPipeline(name=f"apiary-{target['name']}", priority=20, items=items)


def has_keyword_detection(rule) -> bool:
    """Field-less (keyword) detections would search every field of an index."""

    def walk(item):
        from sigma.rule import SigmaDetection, SigmaDetectionItem

        if isinstance(item, SigmaDetectionItem):
            return item.field is None
        if isinstance(item, SigmaDetection):
            return any(walk(x) for x in item.detection_items)
        return False

    return any(walk(d) for d in rule.detection.detections.values())


def attack_ids(tags) -> list[str]:
    out = []
    for t in tags or []:
        s = str(t)
        m = re.match(r"(?i)^attack\.(t\d{4}(?:\.\d{3})?)$", s)
        if m:
            out.append(m.group(1).upper())
    return out


def rule_meta(rule, package: str, release: str, path: str) -> dict:
    return {
        "id": str(rule.id or ""),
        "title": rule.title,
        "level": str(rule.level.name.lower()) if rule.level else "",
        "status": str(rule.status.name.lower()) if rule.status else "",
        "author": rule.author or "",
        "description": (rule.description or "")[:1000],
        "references": [str(r) for r in (rule.references or [])][:10],
        "tags": [str(t) for t in (rule.tags or [])],
        "attack": attack_ids(rule.tags),
        "falsepositives": [str(f) for f in (rule.falsepositives or [])][:5],
        "license": "DRL 1.1",
        "source": "sigmahq",
        "package": package,
        "release": release,
        "path": path,
        "logsource": {
            k: v
            for k, v in (
                ("product", rule.logsource.product),
                ("category", rule.logsource.category),
                ("service", rule.logsource.service),
            )
            if v
        },
    }


# --------------------------------------------------------------------------
# fetch (host)
# --------------------------------------------------------------------------


def sigma_fetch(root: str, force: bool = False) -> str:
    urf = _urf()
    rel = urf.gh_json(f"/repos/{urf.SIGMA_REPO}/releases/latest")
    version = urf.safe_name(rel["tag_name"])
    if not force and urf.current_version(root, "sigmahq") == version:
        return version + " (unchanged)"
    assets = {a["name"]: a for a in rel.get("assets") or []}
    sdir = os.path.join(root, "upstream", "sigmahq")
    vdir = os.path.join(sdir, version)
    files, counts = [], {}
    for name in urf.SIGMA_PACKAGES:
        a = assets.get(name)
        if not a:
            raise ValueError(f"SigmaHQ {version}: no asset {name}")
        data = urf.http_get(a["browser_download_url"])
        digest = urf.asset_digest(a)
        if not digest or urf.sha256_bytes(data) != digest:
            raise ValueError(f"SigmaHQ {version}: {name} does not match its release digest")
        package = urf.safe_name(name.replace(".zip", "").replace("+", "_plus"))
        n = 0
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for member in zf.namelist():
                if (
                    not member.endswith((".yml", ".yaml"))
                    or ".." in member
                    or member.startswith("/")
                ):
                    continue
                flat = "__".join(
                    urf.safe_name(re.sub(r"[^A-Za-z0-9._+-]", "_", p))
                    for p in member.split("/")
                    if p
                )
                urf.write_file(root, os.path.join(vdir, "rules", package, flat), zf.read(member))
                n += 1
        counts[package] = n
        files.append(
            {
                "name": name,
                "sha256": digest,
                "bytes": len(data),
                "url": a["browser_download_url"],
                "verified": "release-digest",
            }
        )
    urf.write_json(
        root,
        os.path.join(vdir, "manifest.json"),
        {
            "source": "sigmahq",
            "kind": "sigma",
            "upstream": urf.SIGMA_REPO,
            "version": version,
            "upstream_release": version,
            "upstream_published_at": rel.get("published_at", ""),
            "retrieved_at": now(),
            "files": files,
            "licence": urf.SIGMA_LICENCE,
            "counts": counts,
        },
    )
    urf.switch_link(root, os.path.join(sdir, "current"), version)
    return version


# --------------------------------------------------------------------------
# build (sigma image, network none)
# --------------------------------------------------------------------------


def load_rules(root: str, urf) -> list[tuple[str, str, str, str]]:
    """[(package, path, yaml text, origin)] of the current SigmaHQ release,
    the rules kept in this repository (sigma-rules/ next to this file) and the
    apiary/custom Sigma rules written on the host (DIR/custom-sigma/*.yml)."""
    out = []
    vdir = urf.current_dir(root, "sigmahq")
    if vdir:
        rdir = os.path.join(vdir, "rules")
        for package in sorted(os.listdir(rdir)):
            for name in sorted(os.listdir(os.path.join(rdir, package))):
                with urf.confined_open(root, os.path.join(rdir, package, name)) as f:
                    out.append((package, name, f.read(), "sigmahq"))
    ours = os.path.join(HERE, "sigma-rules")
    for name in sorted(os.listdir(ours)) if os.path.isdir(ours) else []:
        with open(os.path.join(ours, name), encoding="utf-8") as f:
            out.append(("apiary_repo", name, f.read(), "apiary/custom"))
    cdir = os.path.join(root, "custom-sigma")
    for name in sorted(os.listdir(cdir)) if os.path.isdir(cdir) else []:
        if name.endswith((".yml", ".yaml")):
            with urf.confined_open(root, os.path.join(cdir, name)) as f:
                out.append(("apiary_custom", name, f.read(), "apiary/custom"))
    return out


def sigma_build(root: str) -> dict:
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    from sigma.rule import SigmaRule

    urf = _urf()
    man_up = {}
    vdir = urf.current_dir(root, "sigmahq")
    if vdir:
        man_up = urf.read_json(root, os.path.join(vdir, "manifest.json"))
    release = man_up.get("version", "")
    queries, quarantine, not_applicable, seen = [], [], 0, set()
    by_target: dict[str, int] = {}
    for package, path, text, origin in load_rules(root, urf):
        try:
            coll = SigmaCollection.from_yaml(text)
        except (SigmaError, ValueError) as e:
            quarantine.append(
                {"package": package, "path": path, "reason": f"does not parse: {e}"[:400]}
            )
            continue
        for rule in coll.rules:
            if not isinstance(rule, SigmaRule):
                continue  # correlation rules: no single-event query
            rid = str(rule.id or path)
            if rid in seen:
                continue  # core+ and the add-on can overlap
            seen.add(rid)
            targets = targets_for(
                {
                    "product": rule.logsource.product,
                    "category": rule.logsource.category,
                    "service": rule.logsource.service,
                }
            )
            if not targets:
                not_applicable += 1
                continue
            if has_keyword_detection(rule):
                quarantine.append(
                    {
                        "package": package,
                        "path": path,
                        "rule_id": rid,
                        "title": rule.title,
                        "reason": "keyword (field-less) detection: would search every field",
                    }
                )
                continue
            meta = rule_meta(rule, package, release if origin == "sigmahq" else "custom", path)
            if origin != "sigmahq":
                meta.update({"source": "apiary/custom", "license": "APIARY (project licence)"})
            converted, errors = 0, []
            for target in targets:
                try:
                    backend = LuceneBackend(processing_pipeline=pipeline_for(target))
                    out = backend.convert_rule(SigmaRule.from_dict(rule.to_dict()))
                except (SigmaError, ValueError, TypeError, KeyError, NotImplementedError) as e:
                    errors.append(f"{target['name']}: {e}"[:300])
                    continue
                for q in out:
                    queries.append(
                        {
                            "rule": meta,
                            "target": target["name"],
                            "index": target["index"],
                            "filter": target["filter"],
                            "one_per": target.get("one_per"),
                            "query": q,
                        }
                    )
                    converted += 1
                    by_target[target["name"]] = by_target.get(target["name"], 0) + 1
            if not converted:
                quarantine.append(
                    {
                        "package": package,
                        "path": path,
                        "rule_id": rid,
                        "title": rule.title,
                        "reason": "; ".join(errors)[:600],
                    }
                )
    digest = hashlib.sha256(json.dumps(queries, sort_keys=True, default=str).encode()).hexdigest()[
        :10
    ]
    version = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%MZ") + "-" + digest
    rdir = os.path.join(root, "sigma", "releases", version)
    urf.write_json(root, os.path.join(rdir, "queries.json"), queries)
    with urf.confined_open(root, os.path.join(rdir, "quarantine.jsonl"), "w") as f:
        for q in quarantine:
            f.write(json.dumps(q, sort_keys=True) + "\n")
    import importlib.metadata as md

    manifest = {
        "kind": "sigma",
        "version": version,
        "built_at": now(),
        "upstream_release": release,
        "licence": urf.SIGMA_LICENCE,
        "active": len({q["rule"]["id"] for q in queries}),
        "queries": len(queries),
        "by_target": by_target,
        "quarantined": len(quarantine),
        "not_applicable": not_applicable,
        "pysigma": md.version("pysigma"),
        "backend": "pysigma-backend-elasticsearch " + md.version("pysigma-backend-elasticsearch"),
        "upstream_counts": man_up.get("counts", {}),
    }
    urf.write_json(root, os.path.join(rdir, "manifest.json"), manifest)
    return manifest


def sigma_status(root: str) -> dict:
    urf = _urf()
    _, man = urf.active_release(root, "sigma")
    return urf.write_status(
        root,
        "sigma-active",
        "ok",
        man["version"],
        stale_after_hours=204,
        schedule="weekly build",
        extra={
            "kind": "sigma-active",
            "upstream": "Sigma active set (runner)",
            "upstream_release": man.get("upstream_release", ""),
            "retrieved_at": man["built_at"],
            "licence": man.get("licence", {}),
            "counts": {
                "active": man["active"],
                "queries": man["queries"],
                "quarantined": man["quarantined"],
                "not_applicable": man["not_applicable"],
            },
        },
    )


# --------------------------------------------------------------------------
# run (sigma image, apiary-es)
# --------------------------------------------------------------------------


# --- es decoy guard (#4012) ---
def refuse_es_decoy(url):
    """Exit if `url` answers as the multipot decoy, never as the real cluster.

    Port 9200 on the WireGuard side (and public 9200 on the VPS) belongs to the
    multipot Elasticsearch decoy: Elasticsearch 7.17.9, cluster
    `nexusai-logging-prod`. It is meant to fool attackers and it fools tools
    and agents just as well. The real cluster only answers on the apiary-es overlay,
    https://elasticsearch:9200, and wants credentials. The probe sends none, so a
    secured cluster answers 401 and passes; only an open endpoint that
    announces the decoy's banner is refused. The decoy is plain HTTP, so an https
    URL is never probed (no certificate checks to bypass). Copy kept identical in every
    script that takes an ES URL (scripts/tests/test_4012_es_decoy_guard.py).
    """
    import json as _json
    import urllib.parse as _up
    import urllib.request as _rq

    parts = _up.urlsplit(url)
    if parts.scheme != "http":
        return  # the decoy is plain HTTP; the real cluster and its shim are https
    host = parts.netloc.rsplit("@", 1)[-1]  # urllib cannot carry userinfo; never log or send it
    try:
        with _rq.urlopen(f"http://{host}/", timeout=5) as resp:
            doc = _json.load(resp)
    except Exception:  # noqa: BLE001 -- unreachable, 401, not JSON: not the decoy
        return
    version = doc.get("version") if isinstance(doc, dict) else None
    number = version.get("number") if isinstance(version, dict) else None
    if number == "7.17.9" or (
        isinstance(doc, dict) and doc.get("cluster_name") == "nexusai-logging-prod"
    ):
        raise SystemExit(
            f"refusing {host}: it answers as Elasticsearch 7.17.9, cluster 'nexusai-logging-prod', "
            "which is the multipot decoy (#4012), not the real cluster. The real cluster is only "
            "reached on the apiary-es overlay, https://elasticsearch:9200, with credentials "
            "(docs/elasticsearch-security.md)."
        )


# --- end es decoy guard ---


class Es:
    def __init__(self):
        url = os.environ.get("ES_URL", "https://elasticsearch:9200").rstrip("/")
        refuse_es_decoy(url)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or parts.hostname != "elasticsearch":
            raise ValueError(
                "refusing Elasticsearch URL: only https://elasticsearch:<port> on the client network"
            )
        self.url = url
        cred = ""
        rc = os.environ.get("ES_CURLRC", "")
        if rc:
            with open(rc, encoding="utf-8") as f:  # the runner's 0600 curl config
                m = re.search(r'user\s*=\s*"([^"]+)"', f.read())
            cred = m.group(1) if m else ""
        self.auth = "Basic " + base64.b64encode(cred.encode()).decode()
        ca = os.environ.get("ES_CA") or None
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
        if ca:
            ctx.check_hostname = False
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    def req(self, method: str, path: str, body=None, ndjson: str | None = None, timeout: int = 120):
        if not path.startswith("/") or "://" in path:
            raise ValueError("bad path")
        data = (
            ndjson.encode()
            if ndjson is not None
            else (json.dumps(body).encode() if body is not None else None)
        )
        r = urllib.request.Request(
            self.url + path,
            method=method,
            data=data,
            headers={
                "Content-Type": "application/x-ndjson"
                if ndjson is not None
                else "application/json",
                "Authorization": self.auth,
            },
        )
        with self.opener.open(r, timeout=timeout) as resp:
            return json.load(resp)


EXCERPT_FIELDS = (
    "source.ip",
    "destination.port",
    "session.id",
    "network.community_id",
    "event.sensor",
    "event.category",
    "process.command_line",
    "url.path",
    "user_agent.original",
    "zeek.uri",
    "zeek.method",
    "zeek.user_agent",
    "zeek.host",
    "zeek.query",
    "zeek.topics",
    "zeek.granted_qos_level",
    "http.request.method",
)


def _get(doc: dict, dotted: str):
    """A dotted field from _source, also when a flattened object keeps a
    dotted key itself (zeek's "id.orig_h")."""
    parts = dotted.split(".")
    cur, i = doc, 0
    while i < len(parts):
        if not isinstance(cur, dict):
            return None
        rest = ".".join(parts[i:])
        if rest in cur:
            return cur[rest]
        if parts[i] not in cur:
            return None
        cur, i = cur[parts[i]], i + 1
    return cur


def detection_id(q: dict, hit: dict) -> str:
    """One detection per rule and event; per rule and value of the target's
    one_per field (a session) where it has one."""
    group = _get(hit.get("_source") or {}, q["one_per"]) if q.get("one_per") else None
    key = group or f"{hit['_index']}|{hit['_id']}"
    return hashlib.sha256(f"{q['rule']['id']}|{key}".encode()).hexdigest()[:32]


def detection_doc(q: dict, hit: dict, release: str) -> tuple[str, dict]:
    src = hit.get("_source") or {}
    did = detection_id(q, hit)
    excerpt = {f: v for f in EXCERPT_FIELDS if (v := _get(src, f)) not in (None, "", [], {})}
    doc = {
        "@timestamp": src.get("@timestamp"),
        "detected_at": now(),
        "detection": {
            "engine": "sigma",
            "target": q["target"],
            "query": q["query"][:4000],
            "release": release,
        },
        "rule": {
            k: q["rule"].get(k)
            for k in (
                "id",
                "title",
                "level",
                "status",
                "author",
                "description",
                "references",
                "tags",
                "attack",
                "falsepositives",
                "license",
                "source",
                "package",
                "release",
                "logsource",
            )
        },
        "event": {
            "index": hit["_index"],
            "id": hit["_id"],
            "sensor": _get(src, "event.sensor"),
            "category": _get(src, "event.category"),
        },
        "session": {"id": _get(src, "session.id")},
        "source": {"ip": _get(src, "source.ip")},
        "destination": {"port": _get(src, "destination.port")},
        "network": {"community_id": _get(src, "network.community_id")},
        "excerpt": excerpt,
        "threat": {"technique": {"id": q["rule"].get("attack", [])}},
    }
    return did, doc


def query_filters(q: dict, rng: dict) -> list[dict]:
    text = {"query": q["query"], "analyze_wildcard": False, "allow_leading_wildcard": True}
    return [rng, {"query_string": text}, *([q["filter"]] if q.get("filter") else [])]


def unmapped_copies(es: Es, queries: list[dict]) -> set[str]:
    """The copies the queries read that no Zeek index has. A search on a field
    that does not exist finds nothing and does not say so (#5128)."""
    used = {f for q in queries for f in re.findall(r"zeek_kw\.\w+", q["query"])}
    if not used:
        return set()
    caps = es.req(
        "GET",
        f"/zeek-v1-*/_field_caps?fields={','.join(sorted(used))}&ignore_unavailable=true&allow_no_indices=true",
    )
    searchable = ("keyword", "wildcard", "ip")
    return {f for f in used if not set(caps.get("fields", {}).get(f, {})) & set(searchable)}


def store(es: Es, q: dict, hits: list[dict], release: str, op: str = "create") -> tuple[int, str]:
    """Write a rule's detections: how many were written, and the first error or
    nothing. `create` leaves a stored detection as it is, so `detected_at` stays
    the time it was first found; `index` writes it anew."""
    lines = []
    for h in hits:
        did, doc = detection_doc(q, h, release)
        lines += [json.dumps({op: {"_id": did}}), json.dumps(doc)]
    out = es.req("POST", f"/{DETECTIONS_INDEX}/_bulk", ndjson="\n".join(lines) + "\n")
    items = [i.get(op, {}) for i in out.get("items", [])]
    there = sum(op == "create" and i.get("status") == 409 for i in items)
    bad = [i for i in items if i.get("error") and not (op == "create" and i.get("status") == 409)]
    return len(hits) - there - len(bad), json.dumps(bad[0])[:300] if bad else ""


def _time(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def rule_key(q: dict) -> str:
    return f"{q['rule']['id']}|{q['target']}"


def cut_short(res: dict) -> str:
    """Why an answered search did not cover everything, or nothing."""
    if res.get("timed_out"):
        return "search timed out"
    failed = (res.get("_shards") or {}).get("failed")
    return f"{failed} shards failed" if failed else ""


def sigma_run(
    root: str,
    es: Es,
    lookback_min: int = 1440,
    lag_s: int = 60,
    overlap_s: int = 300,
    dry_run: bool = False,
) -> dict:
    """Run every active query over the events since the last run.

    A query that fails keeps its own window start in the run state (`behind`)
    and searches from there until it works again, at most two days back. The
    other queries are not held up."""
    urf = _urf()
    rdir, man = urf.active_release(root, "sigma")
    queries = urf.read_json(root, os.path.join(rdir, "queries.json"))
    state_path = os.path.join(root, "sigma", "run-state.json")
    state = urf.read_json(root, state_path) if os.path.exists(state_path) else {}
    end = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=lag_s)
    if state.get("until"):
        start = _time(state["until"]) - dt.timedelta(seconds=overlap_s)
    else:
        start = end - dt.timedelta(minutes=lookback_min)
    oldest = end - dt.timedelta(days=2)
    start = max(start, oldest)
    was_behind = state.get("behind") or {}
    behind: dict[str, dt.datetime] = {}
    stored, rules_hit, errors = 0, {}, []

    def keep(q: dict, since: dt.datetime) -> None:
        key = rule_key(q)
        behind[key] = min(since, behind.get(key, since))

    def failed(q: dict, since: dt.datetime, error: str) -> None:
        keep(q, since)
        errors.append({"rule": q["rule"]["id"], "target": q["target"], "error": error})

    unmapped = unmapped_copies(es, queries)
    for q in queries:
        missed = was_behind.get(rule_key(q))
        since = max(min(_time(missed), start), oldest) if missed else start
        rng = {"range": {"@timestamp": {"gte": since.isoformat(), "lt": end.isoformat()}}}
        lost = sorted(f for f in unmapped if f in q["query"])
        if lost:
            failed(q, since, f"not mapped: {', '.join(lost)}; run elasticsearch-setup.sh")
            continue
        body = {
            "size": MAX_HITS_PER_RULE,
            "query": {"bool": {"filter": query_filters(q, rng)}},
            "sort": [{"@timestamp": "asc"}],
        }
        try:
            res = es.req(
                "POST", f"/{q['index']}/_search?ignore_unavailable=true&allow_no_indices=true", body
            )
        except urllib.error.HTTPError as e:
            failed(q, since, f"HTTP {e.code}")
            continue
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            failed(q, since, str(e)[:200])
            continue
        hits = (res.get("hits") or {}).get("hits") or []
        if partial := cut_short(res):
            failed(q, since, partial)
        elif missed and len(hits) >= MAX_HITS_PER_RULE:
            # More than one run takes: go on from the last hit next time.
            # The sort value, milliseconds: _source keeps whatever format was sent.
            last = dt.datetime.fromtimestamp(hits[-1]["sort"][0] / 1000, dt.UTC)
            if last > since:
                keep(q, last)
        if not hits:
            continue
        if dry_run:
            stored += len(hits)
            rules_hit[q["rule"]["id"]] = rules_hit.get(q["rule"]["id"], 0) + len(hits)
            continue
        new, error = store(es, q, hits, man["version"])
        if error:
            failed(q, since, error)
        stored += new
        rules_hit[q["rule"]["id"]] = rules_hit.get(q["rule"]["id"], 0) + len(hits)
    if not dry_run:
        # Retention: detections are derived data; the events they point at
        # follow their own ILM. Default 90 days (DETECTIONS_RETENTION_DAYS).
        days = int(os.environ.get("DETECTIONS_RETENTION_DAYS", "90"))
        try:
            es.req(
                "POST",
                f"/{DETECTIONS_INDEX}/_delete_by_query?conflicts=proceed",
                {"query": {"range": {"@timestamp": {"lt": f"now-{days}d"}}}},
            )
        except (urllib.error.URLError, OSError) as e:
            errors.append({"rule": "", "error": f"retention: {e}"[:200]})
    report = {
        "release": man["version"],
        "since": start.isoformat(),
        "until": end.isoformat(),
        "queries": len(queries),
        "stored": stored,
        "rules_hit": len(rules_hit),
        "errors": errors[:20],
        "error_count": len(errors),
        "behind": len(behind),
        "ran_at": now(),
    }
    if dry_run:
        report["dry_run"] = True
        report["hits_by_rule"] = {
            next(q["rule"]["title"] for q in queries if q["rule"]["id"] == k): v
            for k, v in rules_hit.items()
        }
        return report
    # The position moves on for all: what did not run has its own in `behind`.
    urf.write_json(
        root,
        state_path,
        {
            "until": end.isoformat().replace("+00:00", "Z"),
            "behind": {k: v.isoformat().replace("+00:00", "Z") for k, v in behind.items()},
            "release": man["version"],
            "last": report,
        },
    )
    problems = [f"{len(errors)} queries failed"] if errors else []
    if behind:
        first = min(behind.values()).isoformat(timespec="seconds").replace("+00:00", "Z")
        problems.append(f"{len(behind)} behind, the oldest since {first}")
    urf.write_status(
        root,
        "sigma-run",
        "failed" if problems else "ok",
        man["version"],
        error="; ".join(problems),
        stale_after_hours=2,
        schedule="every 15 min",
        extra={
            "kind": "sigma-run",
            "upstream": "Sigma scheduled run",
            "counts": {
                "stored": stored,
                "rules_hit": len(rules_hit),
                "queries": len(queries),
                "errors": len(errors),
                "behind": len(behind),
            },
            "window_until": report["until"],
        },
    )
    return report


def scroll(es: Es, index: str, body: dict):
    """Every hit of a search, a page at a time. The search is always closed: a
    node keeps at most 500 of them open, and every rule opens some."""
    res = es.req(
        "POST", f"/{index}/_search?scroll=5m&ignore_unavailable=true&allow_no_indices=true", body
    )
    sid = res.get("_scroll_id")
    try:
        while hits := (res.get("hits") or {}).get("hits"):
            yield from hits
            res = es.req("POST", "/_search/scroll", {"scroll": "5m", "scroll_id": sid})
            sid = res.get("_scroll_id", sid)
    finally:
        try:
            es.req("DELETE", "/_search/scroll", {"scroll_id": sid})
        except urllib.error.HTTPError as e:
            if e.code != 404:  # Elasticsearch had closed it already
                raise


def record_action(
    root: str, account: str, action: str, target: str, count: dict, result: str
) -> dict:
    """Who changed what: one line per action in <root>/sigma/actions.log."""
    row = {"time": now(), "account": account, "action": action, "target": target}
    row |= {"count": count, "result": result}
    os.makedirs(os.path.join(root, "sigma"), exist_ok=True)
    with open(os.path.join(root, "sigma", "actions.log"), "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")
    return row


def sigma_recheck(
    root: str, es: Es, days: int = 30, apply: bool = False, changed: dict | None = None
) -> dict:
    """Judge the stored detections again with the active queries.

    A detection whose event is still there but no longer matches gets
    detection.withdrawn_at and a reason; nothing is deleted. A detection whose
    event is gone cannot be judged and stays as it is. Of the matching events
    without a detection the newest are stored, as many as sigma-run would.
    `changed` counts what was written, also when a later rule fails.
    """
    changed = {} if changed is None else changed
    changed |= {"withdrawn": 0, "added": 0}
    urf = _urf()
    rdir, man = urf.active_release(root, "sigma")
    queries = urf.read_json(root, os.path.join(rdir, "queries.json"))
    if unmapped := unmapped_copies(es, queries):
        raise ValueError(f"not mapped: {', '.join(sorted(unmapped))}; run elasticsearch-setup.sh")
    rng = {
        "range": {
            "@timestamp": {
                "gte": f"now-{days}d",
                "lt": (dt.datetime.now(dt.UTC) - dt.timedelta(minutes=30)).isoformat(),
            }
        }
    }
    rows = []
    for q in queries:
        mine = [
            rng,
            {"term": {"rule.id": q["rule"]["id"]}},
            {"term": {"detection.target": q["target"]}},
        ]
        active = {
            h["_id"]: h["_source"]["event"]
            for h in scroll(
                es,
                DETECTIONS_INDEX,
                {
                    "size": 5000,
                    "_source": ["event.index", "event.id"],
                    "query": {
                        "bool": {
                            "filter": mine,
                            "must_not": [{"exists": {"field": "detection.withdrawn_at"}}],
                        }
                    },
                },
            )
        }
        found = {
            detection_id(q, h): h["_id"]
            for h in scroll(
                es,
                q["index"],
                {
                    "size": 5000,
                    "_source": False,
                    "sort": [{"@timestamp": "desc"}],
                    "query": {"bool": {"filter": query_filters(q, rng)}},
                },
            )
        }
        missing = [event for did, event in found.items() if did not in active]
        lost = {did: ev for did, ev in active.items() if did not in found}
        there = set()
        ids = sorted({ev["id"] for ev in lost.values()})
        for i in range(0, len(ids), 1000):
            # Only an event with the copies can be judged by a query that reads them.
            f = [
                {"ids": {"values": ids[i : i + 1000]}},
                *([q["filter"]] if q.get("filter") else []),
            ]
            there |= {
                (h["_index"], h["_id"])
                for h in scroll(
                    es,
                    q["index"],
                    {"size": 1000, "_source": False, "query": {"bool": {"filter": f}}},
                )
            }
        withdraw = [d for d, ev in lost.items() if (ev["index"], ev["id"]) in there]
        if apply:
            mark = {
                "withdrawn_at": now(),
                "withdrawn_reason": f"the event does not match the query of release {man['version']}",
            }
            for i in range(0, len(withdraw), 1000):
                lines = "".join(
                    json.dumps({"update": {"_id": d}})
                    + "\n"
                    + json.dumps({"doc": {"detection": mark}})
                    + "\n"
                    for d in withdraw[i : i + 1000]
                )
                out = es.req("POST", f"/{DETECTIONS_INDEX}/_bulk", ndjson=lines)
                if out.get("errors"):
                    raise ValueError(f"marking failed for rule {q['rule']['id']}")
                changed["withdrawn"] += len(withdraw[i : i + 1000])
            for i in range(0, len(missing[:MAX_HITS_PER_RULE]), 100):
                f = [
                    *query_filters(q, rng),
                    {"ids": {"values": missing[:MAX_HITS_PER_RULE][i : i + 100]}},
                ]
                page = {"size": 100, "query": {"bool": {"filter": f}}}
                res = es.req("POST", f"/{q['index']}/_search?ignore_unavailable=true", page)
                error = store(es, q, res["hits"]["hits"], man["version"], op="index")[1]
                if error:
                    raise ValueError(f"storing failed for rule {q['rule']['id']}: {error}")
                changed["added"] += len(res["hits"]["hits"])
        if active or found:
            rows.append(
                {
                    "rule": q["rule"].get("title"),
                    "target": q["target"],
                    "before": len(active),
                    "kept": len(active) - len(lost),
                    "withdrawn": len(withdraw),
                    "event_gone": len(lost) - len(withdraw),
                    "events_matching": len(found),
                    "added": min(len(missing), MAX_HITS_PER_RULE),
                }
            )
    return {"release": man["version"], "days": days, "applied": apply, "rules": rows}


# --------------------------------------------------------------------------
# coverage + custom rules (#4146 path)
# --------------------------------------------------------------------------


def _match_value(value, sval) -> bool:
    from sigma.types import (
        SigmaCIDRExpression,
        SigmaCompareExpression,
        SigmaNull,
        SigmaNumber,
        SigmaRegularExpression,
        SigmaString,
    )

    if isinstance(sval, SigmaNull):
        return value in (None, "")
    if value is None:
        return False
    values = value if isinstance(value, list) else [value]
    for v in values:
        if isinstance(sval, SigmaString):
            rx = str(sval.to_regex().regexp)
            if re.fullmatch(rx, str(v), re.IGNORECASE | re.DOTALL):
                return True
        elif isinstance(sval, SigmaRegularExpression):
            if re.search(str(sval.regexp), str(v)):
                return True
        elif isinstance(sval, SigmaNumber):
            try:
                if float(v) == float(sval.number):
                    return True
            except (TypeError, ValueError):
                pass
        elif isinstance(sval, SigmaCompareExpression):
            try:
                n, ref = float(v), float(sval.number.number)
            except (TypeError, ValueError, AttributeError):
                continue
            op = sval.op.name
            if (
                (op == "LT" and n < ref)
                or (op == "LTE" and n <= ref)
                or (op == "GT" and n > ref)
                or (op == "GTE" and n >= ref)
            ):
                return True
        elif isinstance(sval, SigmaCIDRExpression):
            import ipaddress

            try:
                if ipaddress.ip_address(str(v)) in ipaddress.ip_network(
                    str(sval.cidr), strict=False
                ):
                    return True
            except ValueError:
                pass
        elif str(sval).lower() == str(v).lower():
            return True
    return False


def _eval(node, event: dict) -> bool:
    from sigma.conditions import (
        ConditionAND,
        ConditionFieldEqualsValueExpression,
        ConditionNOT,
        ConditionOR,
        ConditionValueExpression,
    )

    if isinstance(node, ConditionAND):
        return all(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _match_value(event.get(node.field), node.value)
    if isinstance(node, ConditionValueExpression):
        return any(
            _match_value(v, node.value) for v in event.values() if isinstance(v, (str, int, float))
        )
    return False


def rule_fires(rule, events: list[dict]) -> list[int]:
    """Indices of the events (flat dicts with Sigma field names) the rule fires on."""
    hits = []
    for cond in rule.detection.parsed_condition:
        tree = cond.parsed
        for i, ev in enumerate(events):
            if i not in hits and _eval(tree, ev):
                hits.append(i)
    return hits


def logsource_matches(rule, logsource: dict | None) -> bool:
    """A rule applies to events of `logsource` unless it names a different
    product, category or service (a missing field must not make a rule with
    a negated filter fire on unrelated telemetry)."""
    if not logsource:
        return True
    for key in ("product", "category", "service"):
        want = (logsource.get(key) or "").lower()
        have = (getattr(rule.logsource, key) or "").lower()
        if have and want != have:
            return False
    return True


def sigma_coverage(
    root: str, events: list[dict], logsource: dict | None = None, upstream_only: bool = True
) -> dict:
    """Which upstream Sigma rules (all of the current SigmaHQ release, whatever
    their ES target) for the events' log source fire on them."""
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    from sigma.rule import SigmaRule

    urf = _urf()
    fired = []
    for package, path, text, origin in load_rules(root, urf):
        if upstream_only and origin != "sigmahq":
            continue
        try:
            coll = SigmaCollection.from_yaml(text)
        except (SigmaError, ValueError):
            continue
        for rule in coll.rules:
            if not isinstance(rule, SigmaRule) or not logsource_matches(rule, logsource):
                continue
            try:
                hits = rule_fires(rule, events)
            except (SigmaError, ValueError, TypeError, AttributeError, re.error):
                continue
            if hits:
                fired.append(
                    {
                        "id": str(rule.id),
                        "title": rule.title,
                        "level": rule.level.name.lower() if rule.level else "",
                        "package": package,
                        "path": path,
                        "events": len(hits),
                    }
                )
    vdir = urf.current_dir(root, "sigmahq")
    release = urf.read_json(root, os.path.join(vdir, "manifest.json"))["version"] if vdir else ""
    return {"release": release, "covered": bool(fired), "rules": fired[:50]}


def write_custom_sigma(
    root: str, rule_yaml: str, provenance: dict, own_events: list[dict], other_events: list[dict]
) -> dict:
    """The gate for a generated Sigma rule: no upstream rule fires on the run's
    events; the rule parses, fires on its own events, fires on no other run's
    events, and is not an upstream rule's logic. Then DIR/custom-sigma/<id>.yml."""
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    from sigma.rule import SigmaRule

    urf = _urf()
    try:
        rules = [r for r in SigmaCollection.from_yaml(rule_yaml).rules if isinstance(r, SigmaRule)]
    except (SigmaError, ValueError) as e:
        return {"created": False, "reason": f"does not parse: {e}"[:300]}
    if len(rules) != 1:
        return {"created": False, "reason": f"expected one rule, got {len(rules)}"}
    rule = rules[0]
    ls = {
        "product": rule.logsource.product,
        "category": rule.logsource.category,
        "service": rule.logsource.service,
    }
    cov = sigma_coverage(root, own_events, ls)
    if cov["covered"]:
        return {
            "created": False,
            "reason": "covered by upstream",
            "covered_by": cov["rules"][:10],
            "release": cov["release"],
        }
    if not rule_fires(rule, own_events):
        return {"created": False, "reason": "does not fire on its own run's events"}
    fp = rule_fires(rule, other_events)
    if fp:
        return {"created": False, "reason": f"fires on {len(fp)} event(s) of other runs"}
    import yaml  # pySigma's dependency

    doc = yaml.safe_load(rule_yaml)
    doc.setdefault("custom", {})
    doc["custom"].update(
        {
            "apiary_source": "apiary/custom",
            "generated_by": provenance.get("generated_by", ""),
            "generated_at": provenance.get("generated_at") or now(),
            "run": provenance.get("run", ""),
            "coverage_release": cov["release"],
        }
    )
    rid = urf.safe_name(str(rule.id or hashlib.sha256(rule_yaml.encode()).hexdigest()[:32]))
    out = os.path.join(root, "custom-sigma", f"{rid}.yml")
    os.makedirs(urf.confined(root, os.path.dirname(out)), exist_ok=True)
    with urf.confined_open(root, out, "w") as f:
        yaml.safe_dump(doc, f, sort_keys=False)
    return {"created": True, "path": out, "rule_id": rid, "release": cov["release"]}


# --------------------------------------------------------------------------
# CLI (wired into upstream-rule-feeds.py)
# --------------------------------------------------------------------------


def add_commands(sub) -> None:
    for name in ("sigma-fetch", "sigma-build", "sigma-rollback", "sigma-status", "sigma-run"):
        sp = sub.add_parser(name)
        sp.add_argument("--root", required=True)
        if name == "sigma-fetch":
            sp.add_argument("--force", action="store_true")
        if name == "sigma-run":
            sp.add_argument("--lookback-min", type=int, default=1440)
            sp.add_argument(
                "--dry-run", action="store_true", help="search only, store nothing, keep the window"
            )
    sr = sub.add_parser("sigma-recheck")
    sr.add_argument("--root", required=True)
    sr.add_argument("--days", type=int, default=30)
    sr.add_argument("--apply", action="store_true", help="mark; without it only the counts")
    sr.add_argument("--account", default="", help="who does this, for the log; needed by --apply")
    sa = sub.add_parser("sigma-activate")
    sa.add_argument("--root", required=True)
    sa.add_argument("--release", required=True)
    sc = sub.add_parser("sigma-coverage")
    sc.add_argument("--root", required=True)
    sc.add_argument(
        "--events", required=True, help="JSON lines, one event per line, Sigma field names"
    )
    sc.add_argument("--product", default="")
    sc.add_argument("--category", default="")
    sc.add_argument("--service", default="")


def run(a) -> int:
    urf = _urf()
    if a.cmd == "sigma-recheck":
        if a.apply and not a.account.strip():
            print("sigma-recheck: --apply needs --account NAME, for the log", file=sys.stderr)
            return 2
        changed: dict = {}
        result = "stopped"
        try:
            print(json.dumps(sigma_recheck(a.root, Es(), a.days, a.apply, changed)))
            result = "ok"
        except Exception as e:
            result = f"failed: {type(e).__name__}: {e}"[:300]
            raise
        finally:
            if a.apply:
                target = f"{DETECTIONS_INDEX}, last {a.days} days"
                row = record_action(a.root, a.account.strip(), a.cmd, target, changed, result)
                print(json.dumps(row), file=sys.stderr)
        return 0
    if a.cmd == "sigma-fetch":
        try:
            version = sigma_fetch(a.root, a.force)
        except (
            urllib.error.URLError,
            ValueError,
            RuntimeError,
            OSError,
            zipfile.BadZipFile,
            KeyError,
        ) as e:
            urf.write_status(
                a.root,
                "sigmahq",
                "failed",
                error=str(e),
                stale_after_hours=204,
                schedule="weekly",
                extra={
                    "kind": "sigma-source",
                    "upstream": urf.SIGMA_REPO,
                    "licence": urf.SIGMA_LICENCE,
                },
            )
            print(f"upstream-rule-feeds: sigma-fetch failed: {e}", file=sys.stderr)
            return 2
        v = version.replace(" (unchanged)", "")
        man = urf.read_json(a.root, os.path.join(a.root, "upstream", "sigmahq", v, "manifest.json"))
        urf.write_status(
            a.root,
            "sigmahq",
            "unchanged" if version.endswith("(unchanged)") else "ok",
            v,
            stale_after_hours=204,
            schedule="weekly",
            extra={
                "kind": "sigma-source",
                "upstream": urf.SIGMA_REPO,
                "licence": urf.SIGMA_LICENCE,
                "upstream_release": v,
                "upstream_published_at": man.get("upstream_published_at", ""),
                "retrieved_at": man.get("retrieved_at", ""),
                "counts": man.get("counts", {}),
            },
        )
        print(json.dumps({"fetched": {"sigmahq": version}}))
        return 0
    if a.cmd == "sigma-build":
        try:
            man = sigma_build(a.root)
        except Exception as e:  # noqa: BLE001 -- recorded as the source's failure, then re-raised as exit 2
            urf.write_status(
                a.root,
                "sigma-active",
                "failed",
                error=f"build: {e}",
                stale_after_hours=204,
                schedule="weekly build",
                extra={"kind": "sigma-active"},
            )
            print(f"upstream-rule-feeds: sigma-build failed: {e}", file=sys.stderr)
            return 2
        print(json.dumps(man))
        return 0
    if a.cmd == "sigma-activate":
        urf.activate(a.root, "sigma", a.release)
        print(json.dumps(sigma_status(a.root)))
        return 0
    if a.cmd == "sigma-rollback":
        print(json.dumps({"current": urf.rollback(a.root, "sigma"), **sigma_status(a.root)}))
        return 0
    if a.cmd == "sigma-status":
        print(json.dumps(sigma_status(a.root)))
        return 0
    if a.cmd == "sigma-run":
        print(json.dumps(sigma_run(a.root, Es(), a.lookback_min, dry_run=a.dry_run)))
        return 0
    if a.cmd == "sigma-coverage":
        with open(a.events, encoding="utf-8") as f:  # operator-provided event file
            events = [json.loads(line) for line in f if line.strip()]
        ls = {
            k: v
            for k, v in (("product", a.product), ("category", a.category), ("service", a.service))
            if v
        }
        print(json.dumps(sigma_coverage(a.root, events, ls or None)))
        return 0
    return 2
