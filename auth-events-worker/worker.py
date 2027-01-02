#!/usr/bin/env python3
"""
auth-events-worker — Keycloak/gateway authentication-failure telemetry
(#1066, #981 follow-up).

Polls Keycloak's admin events API for LOGIN_ERROR events across every
realm client (Kibana, EveBox, Arkime, TANNER, RevDeck, Dockge, the Traefik
dashboard, and apiary-dashboard's own native OIDC), and writes redacted
structured docs to Elasticsearch for the dashboard's /auth-events page to
read. Elasticsearch is the transport, same architecture as ml-worker --
the dashboard never talks to Keycloak directly.

Redaction (#981's own explicit constraint: "without logging
tokens/codes/cookies"): only an explicit allowlist of fields from each
Keycloak event is stored. Verified live against real LOGIN_ERROR events
(2026-08-09) that none of Keycloak's own field names carry a replayable
credential -- `code_id`/`selected_credential_id` are Keycloak's own
internal correlation UUIDs, not the actual authorization code or
credential value -- but the allowlist stays explicit rather than "store
whatever Keycloak sends" so a future Keycloak version adding a more
sensitive detail key doesn't silently start leaking it.

Progress (#4692): the events are read in time windows, oldest first. A window
counts only when Keycloak's answer holds all of it and Elasticsearch has
acknowledged every one of its events; then, and only then, the checkpoint moves
to its end. Whatever stops a cycle, the next one starts at the last confirmed
window. The place inside the overlap is kept beside the checkpoint, so a
process that is restarted again and again still gets through it. The event id is
the document id, so reading a window again never stores an event twice.
"""

import argparse
import json
import os
import random
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import requests
from elasticsearch import Elasticsearch, NotFoundError, TransportError
from elasticsearch.helpers import streaming_bulk
from loguru import logger

# ---------------------------------------------------------------------------
# Configuration (all overridable via env vars, matching ml-worker's convention)
# ---------------------------------------------------------------------------
ES_HOST = os.getenv("ES_HOST", "http://elasticsearch:9200")
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "60"))  # seconds

# #2219: Keycloak cuts every answer at `max` rows without saying so. An answer
# with this many rows may therefore be cut, and its window is halved.
PAGE_SIZE = int(os.getenv("AUTH_EVENTS_PAGE_SIZE", "1000"))
# An event appears only once its sign-in request is stored, a moment after its
# own time: every cycle reads this much before the checkpoint again.
OVERLAP_MS = int(os.getenv("AUTH_EVENTS_OVERLAP_SECONDS", "600")) * 1000
MAX_WINDOW_MS = 24 * 3600 * 1000
# A long backlog is caught up in cycles of about this length: each has a fresh
# token (they live five minutes) and shows its progress.
CYCLE_SECONDS = 30
BULK_ITEMS = 500
BULK_BYTES = 2 * 1024 * 1024
WRITE_ATTEMPTS = 4

KEYCLOAK_ISSUER_URL = os.getenv(
    "KEYCLOAK_ISSUER_URL", ""
)  # e.g. https://auth.honeypot.example/realms/apiary
KEYCLOAK_REALM = os.getenv("KEYCLOAK_REALM", "apiary")
KEYCLOAK_CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID", "auth-events-poller")
KEYCLOAK_CLIENT_SECRET_FILE = os.getenv("KEYCLOAK_CLIENT_SECRET_FILE", "/run/secrets/client-secret")

EVENTS_INDEX = "auth-failure-events"
STATE_INDEX = "auth-events-worker-state"
STATE_DOC_ID = "checkpoint"
PROGRESS_DOC_ID = "progress"

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# #787: a hung cycle (confirmed live -- a Keycloak connection failure right
# as urllib3's connection pool held a now-dead socket) left the process
# technically running but silently dead: no further cycles, no further
# logs, forever, with nothing to detect or restart it (no healthcheck was
# ever wired up for this worker). Same heartbeat-file pattern llm-worker's
# own healthcheck() already uses -- the loop below writes this on every
# cycle attempt, success or caught failure; --healthcheck fails once it
# goes stale for longer than a few missed polls, which is what actually
# catches "the loop stopped iterating" instead of just "the process exited."
STATUS_PATH = Path(
    os.getenv(
        "AUTH_EVENTS_STATUS_PATH",
        str(Path(tempfile.gettempdir()) / "auth-events-worker-status.json"),
    )
)

# Explicit allowlist -- see module docstring. Anything Keycloak's `details`
# object carries outside this list is dropped, not stored.
DETAILS_ALLOWLIST = {
    "auth_method",
    "auth_type",
    "redirect_uri",
    "code_id",
    "username",
    "selected_credential_id",
}


def es_auth_kwargs(env=None) -> dict:
    """#3981: this worker's own Elasticsearch user and the APIARY CA.

    ES_USERNAME with ES_PASSWORD or ES_PASSWORD_FILE, and ES_CA_CERT (a PEM
    path) for an https ES_HOST. All optional: nothing set = anonymous, as on
    an unsecured cluster. Half a credential refuses to start.
    """
    env = os.environ if env is None else env
    user = env.get("ES_USERNAME", "").strip()
    password = env.get("ES_PASSWORD", "").strip()
    password_file = env.get("ES_PASSWORD_FILE", "").strip()
    if password and password_file:
        raise SystemExit("set ES_PASSWORD or ES_PASSWORD_FILE, not both")
    if password_file:
        with open(password_file, encoding="utf-8") as fh:
            password = fh.read().strip()
    if bool(user) != bool(password):
        raise SystemExit("ES_USERNAME and ES_PASSWORD(_FILE) must be set together")
    kwargs: dict = {}
    if user:
        kwargs["basic_auth"] = (user, password)
    ca = env.get("ES_CA_CERT", "").strip()
    if ca:
        kwargs["ca_certs"] = ca
    return kwargs


def read_client_secret() -> str:
    with open(KEYCLOAK_CLIENT_SECRET_FILE) as f:
        return f.read().strip()


def fetch_admin_token(client_secret: str) -> str:
    resp = requests.post(
        f"{KEYCLOAK_ISSUER_URL}/protocol/openid-connect/token",
        data={
            "grant_type": "client_credentials",
            "client_id": KEYCLOAK_CLIENT_ID,
            "client_secret": client_secret,
        },
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def issuer_base() -> str:
    # KEYCLOAK_ISSUER_URL is .../realms/<realm> (the OIDC issuer) -- the
    # admin REST API lives under .../admin/realms/<realm>, a sibling path
    # under the same host, not a suffix of the issuer path itself.
    root = KEYCLOAK_ISSUER_URL.split("/realms/")[0]
    return f"{root}/admin/realms/{KEYCLOAK_REALM}"


def ensure_index(es: Elasticsearch, index: str, mapping: dict) -> None:
    if not es.indices.exists(index=index):
        es.indices.create(index=index, body=mapping)
        logger.info(f"Created index {index}")


class Unconfirmed(Exception):
    """A window that is not completely read or not completely stored."""


@dataclass
class Progress:
    """What this process has done. Totals only: no event, no name, no address."""

    last_contact_ms: int | None = None  # Keycloak answered
    confirmed_ms: int | None = None  # everything up to here is stored
    items: Counter = field(default_factory=Counter)

    def report(self, now_ms: int) -> dict:
        def iso(ms: int | None) -> str | None:
            return None if ms is None else datetime.fromtimestamp(ms / 1000, tz=UTC).isoformat()

        return {
            "last_contact_at": iso(self.last_contact_ms),
            "confirmed_until": iso(self.confirmed_ms),
            "oldest_unconfirmed_age_seconds": None
            if self.confirmed_ms is None
            else max(0, (now_ms - self.confirmed_ms) // 1000),
            "events_stored_total": self.items["stored"],
            "events_already_stored_total": self.items["already_stored"],
            "events_reduced_total": self.items["reduced"],
            "events_retried_total": self.items["retried"],
            "events_unconfirmed_total": self.items["unconfirmed"],
        }


def now_ms() -> int:
    return int(time.time() * 1000)


def load_checkpoint(es: Elasticsearch) -> tuple[int, int | None]:
    """Everything up to the first time (epoch millis) is stored; the second is
    where a cycle that did not end goes on. Only an answer that says the document
    does not exist means a first run. Anything else, a document without a usable
    time included, ends the cycle and leaves what is stored: taking it for a
    first run would skip a backlog older than a day."""
    try:
        state = es.get(index=STATE_INDEX, id=STATE_DOC_ID)["_source"]
    except NotFoundError as exc:
        # A 404 also comes for a missing index, or from something in between.
        if not (isinstance(exc.body, dict) and exc.body.get("found") is False):
            raise
        # Start from 24h ago, not the epoch -- avoids a first-run flood from
        # Keycloak's full 90-day event retention (eventsExpiration in
        # apiary-realm.json) landing in ES all at once.
        return now_ms() - 24 * 3600 * 1000, None
    confirmed = state["last_time_ms"]
    if type(confirmed) is not int or confirmed < 0:  # a bool is an int to isinstance
        raise Unconfirmed("the stored position is not a time")
    place, written = state.get("next_ms"), state.get("next_at_ms")
    # A place counts for the checkpoint it was written with: whoever sets the
    # checkpoint by hand wants everything behind it read again.
    if (
        state.get("next_of_ms") != confirmed
        or not (isinstance(place, int) and isinstance(written, int))
        or not confirmed - OVERLAP_MS <= place <= confirmed + 1
    ):
        return confirmed, None
    # What was read soon after it happened may have grown since. The overlap of
    # the next poll still reaches it, but not when this one comes much later.
    if place > written - OVERLAP_MS and not 0 <= now_ms() - written <= OVERLAP_MS // 2:
        return confirmed, None
    return confirmed, place


def save_checkpoint(es: Elasticsearch, last_time_ms: int, next_ms: int | None = None) -> None:
    place = {}
    if next_ms is not None:
        place = {"next_ms": next_ms, "next_of_ms": last_time_ms, "next_at_ms": now_ms()}
    es.index(index=STATE_INDEX, id=STATE_DOC_ID, document={"last_time_ms": last_time_ms} | place)


def redact(event: dict) -> dict:
    details = event.get("details") or {}
    return {
        "@timestamp": datetime.fromtimestamp(event["time"] / 1000, tz=UTC).isoformat(),
        "event_id": event["id"],
        "type": event.get("type", "LOGIN_ERROR"),
        "realm": KEYCLOAK_REALM,
        "client_id": event.get("clientId"),
        "user_id": event.get("userId"),
        "ip_address": event.get("ipAddress"),
        "error": event.get("error"),
        "details": {k: v for k, v in details.items() if k in DETAILS_ALLOWLIST},
    }


def reduced(doc: dict) -> dict:
    """The event without the fields a visitor can shape: what is stored when
    Elasticsearch refuses the whole one. One odd event must neither vanish nor
    hold back all that follow."""
    return {k: doc[k] for k in ("@timestamp", "event_id", "type", "realm")} | {"reduced": True}


def fetch_window(token: str, start_ms: int, end_ms: int) -> list[dict] | None:
    """The redacted events from start_ms to end_ms, both included. None when
    the answer is full: rows may be missing, so the caller asks for less.

    One answer per window instead of pages: events share a millisecond, and
    Keycloak orders by time alone, so a row at the border of two pages can be
    in neither."""
    resp = requests.get(
        f"{issuer_base()}/events",
        params={
            "type": "LOGIN_ERROR",
            "dateFrom": start_ms,
            "dateTo": end_ms,
            "first": 0,
            "max": PAGE_SIZE,
        },
        headers={"Authorization": f"Bearer {token}"},
        timeout=15,
    )
    resp.raise_for_status()
    events = resp.json()
    if not isinstance(events, list):
        raise ValueError(
            f"unexpected non-list response from Keycloak events API: {type(events).__name__}"
        )
    if any(not start_ms <= e["time"] <= end_ms for e in events):
        raise ValueError("Keycloak answered with events outside the requested window")
    if len(events) >= PAGE_SIZE:
        return None
    return [redact(e) for e in events]


def write_events(es: Elasticsearch, docs: list[dict], items: Counter) -> None:
    """Stores every document or raises Unconfirmed. An item counts as stored
    when its own result says so, not when the request as a whole succeeded."""
    pending = {doc["event_id"]: doc for doc in docs}
    causes: Counter = Counter()
    for attempt in range(WRITE_ATTEMPTS):
        if not pending:
            return
        if attempt:
            items["retried"] += len(pending)
            time.sleep(random.uniform(0.5, 1) * 2 ** (attempt - 1))  # noqa: S311 -- jitter
        causes.clear()
        actions = [
            # `create`: an event that is already there answers 409 and stays.
            {"_op_type": "create", "_index": EVENTS_INDEX, "_id": event_id, "_source": doc}
            for event_id, doc in pending.items()
        ]
        try:
            for ok, item in streaming_bulk(
                es,
                actions,
                chunk_size=BULK_ITEMS,
                max_chunk_bytes=BULK_BYTES,
                raise_on_error=False,
                raise_on_exception=False,
            ):
                result = item["create"]
                event_id, status = result["_id"], result["status"]
                if ok or status == 409:
                    doc = pending.pop(event_id)
                    items["already_stored" if not ok else "stored"] += 1
                    items["reduced"] += bool(ok and doc.get("reduced"))
                    continue
                causes[status] += 1
                # The item itself was refused, not the request around it.
                if status == 400 and "exception" not in result:
                    pending[event_id] = reduced(pending[event_id])
        except TransportError as exc:
            causes[type(exc).__name__] += 1
    if pending:
        items["unconfirmed"] += len(pending)
        raise Unconfirmed(
            f"{len(pending)} of {len(docs)} event(s) not stored after {WRITE_ATTEMPTS} "
            f"attempts, by cause: {dict(causes)}"
        )


def run_cycle(es: Elasticsearch, token: str, progress: Progress) -> bool:
    """Reads, stores and confirms window after window up to now. False when
    the cycle's time is over before that; the next one goes on from there, also
    within the overlap: it is read once for a poll, however full it is."""
    deadline = time.monotonic() + CYCLE_SECONDS
    end = now_ms()
    confirmed, place = load_checkpoint(es)
    progress.confirmed_ms = confirmed
    start = confirmed - OVERLAP_MS
    if start > end:
        raise Unconfirmed("the checkpoint lies in the future")
    if place is not None:
        start = place
    size = MAX_WINDOW_MS
    while start <= end:
        stop = min(end, start + size - 1)
        docs = fetch_window(token, start, stop)
        progress.last_contact_ms = now_ms()
        write_status(True, progress)
        if docs is None:
            if start == stop:
                raise Unconfirmed(f"{PAGE_SIZE} or more events within one millisecond")
            size = (stop - start + 1) // 2
            continue
        write_events(es, docs, progress.items)
        start = stop + 1
        confirmed = max(confirmed, stop)
        save_checkpoint(es, confirmed, start if start <= end else None)
        progress.confirmed_ms = confirmed
        if len(docs) < PAGE_SIZE // 4:
            size = min(size * 2, MAX_WINDOW_MS)
        if time.monotonic() > deadline:
            break
    return start > end


def write_status(ok: bool, progress: Progress) -> None:
    payload = {"ok": ok, "updated_at": datetime.now(UTC).isoformat(), **progress.report(now_ms())}
    temporary = STATUS_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload), encoding="utf-8")
    temporary.replace(STATUS_PATH)


def publish(es: Elasticsearch, complete: bool, progress: Progress) -> None:
    """The totals beside the checkpoint: the last contact with Keycloak and the
    confirmed progress are two numbers, so a poll that works but stores nothing
    is seen."""
    report = progress.report(now_ms()) | {"complete": complete}
    try:
        es.index(index=STATE_INDEX, id=PROGRESS_DOC_ID, document=report)
    except Exception as exc:
        logger.warning(f"Progress not published: {type(exc).__name__}")


def healthcheck() -> int:
    try:
        status = json.loads(STATUS_PATH.read_text(encoding="utf-8"))
        updated = datetime.fromisoformat(str(status["updated_at"]))
        max_age = max(90, POLL_INTERVAL * 3)
        return 0 if (datetime.now(UTC) - updated).total_seconds() <= max_age else 1
    except (OSError, ValueError, KeyError, TypeError):
        return 1


def run_worker() -> None:
    logger.remove()
    logger.add(lambda msg: print(msg, end=""), level=LOG_LEVEL)

    if not KEYCLOAK_ISSUER_URL:
        raise SystemExit("KEYCLOAK_ISSUER_URL is required")

    es = Elasticsearch(ES_HOST, request_timeout=30, **es_auth_kwargs())
    for _ in range(30):
        try:
            if es.ping():
                break
        except Exception:
            pass
        logger.info("Waiting for Elasticsearch...")
        time.sleep(10)
    else:
        raise SystemExit("Elasticsearch never became reachable")

    ensure_index(
        es,
        EVENTS_INDEX,
        {
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "event_id": {"type": "keyword"},
                    "type": {"type": "keyword"},
                    "realm": {"type": "keyword"},
                    "client_id": {"type": "keyword"},
                    "user_id": {"type": "keyword"},
                    "ip_address": {"type": "ip"},
                    "error": {"type": "keyword"},
                    "details": {"type": "object", "enabled": True},
                }
            }
        },
    )
    ensure_index(es, STATE_INDEX, {"mappings": {"properties": {"last_time_ms": {"type": "long"}}}})

    client_secret = read_client_secret()
    logger.info(f"auth-events-worker starting, polling every {POLL_INTERVAL}s")

    progress = Progress()
    while True:
        cycle_start = time.monotonic()
        stored, complete, ok = progress.items["stored"], False, True
        try:
            complete = run_cycle(es, fetch_admin_token(client_secret), progress)
        except Exception as exc:
            ok = False
            logger.error(f"Cycle failed, checkpoint kept: {exc}")
        write_status(ok, progress)
        publish(es, complete, progress)
        if new := progress.items["stored"] - stored:
            logger.info(f"Stored {new} new LOGIN_ERROR event(s)")
        if ok and not complete:
            logger.warning(
                f"Catching up, confirmed until {progress.report(now_ms())['confirmed_until']}"
            )
            continue
        time.sleep(max(0, POLL_INTERVAL - (time.monotonic() - cycle_start)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--healthcheck", action="store_true", help="check the bounded status heartbeat"
    )
    args = parser.parse_args()
    if args.healthcheck:
        sys.exit(healthcheck())
    run_worker()
