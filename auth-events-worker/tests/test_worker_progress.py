"""The checkpoint moves only over what is completely read and stored (#4692).

Keycloak is a stand-in for requests.get. Elasticsearch is a small HTTP server
that the real client and its bulk helper talk to, so the answers per item are
read from the wire as in production. All events are made up.
"""

import json
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from elasticsearch import ApiError, Elasticsearch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import worker  # noqa: E402

MINUTE = 60_000
HOUR = 60 * MINUTE
MIDNIGHT = int(datetime(2026, 8, 21, tzinfo=UTC).timestamp() * 1000)


def event(event_id: str, time_ms: int, **more) -> dict:
    return {"id": event_id, "time": time_ms, "type": "LOGIN_ERROR", "details": {}, **more}


class Keycloak:
    """Answers a window newest first and cuts it at `max` without a word."""

    def __init__(self, events=()):
        self.events: list[dict] = list(events)
        self.calls: list[tuple[int, int]] = []
        self.fail_after: int | None = None

    def get(self, url, params, headers, timeout):
        if self.fail_after is not None and len(self.calls) >= self.fail_after:
            raise worker.requests.ConnectionError("gone")
        self.calls.append((params["dateFrom"], params["dateTo"]))
        rows = [e for e in self.events if params["dateFrom"] <= e["time"] <= params["dateTo"]]
        rows.sort(key=lambda e: -e["time"])
        return self.answer(rows[: params["max"]])

    @staticmethod
    def answer(rows):
        class Answer:
            def raise_for_status(self):
                pass

            def json(self):
                return json.loads(json.dumps(rows))

        return Answer()


class Store:
    """The documents, and what the next bulk items or requests answer."""

    es: Elasticsearch

    def __init__(self):
        self.docs: dict[str, dict[str, dict]] = {}
        self.bulks: list[list[str]] = []
        self.bytes: list[int] = []
        self.refuse = lambda event_id, doc: None  # status for one item
        self.break_state: list[tuple[int, dict]] = []  # answers to the next reads of it
        self.break_save = 0  # status for writes of the checkpoint

    def ids(self) -> set[str]:
        return set(self.docs.get(worker.EVENTS_INDEX, {}))

    def checkpoint(self) -> int | None:
        doc = self.docs.get(worker.STATE_INDEX, {}).get(worker.STATE_DOC_ID)
        return doc["last_time_ms"] if doc else None

    def bulk(self, body: bytes) -> dict:
        lines = [json.loads(line) for line in body.splitlines()]
        items, ids = [], []
        for action, doc in zip(lines[::2], lines[1::2], strict=True):
            index, event_id = action["create"]["_index"], action["create"]["_id"]
            ids.append(event_id)
            stored = self.docs.setdefault(index, {})
            if event_id in stored:
                status = 409
            else:
                status = self.refuse(event_id, doc) or 201
            if status == 201:
                stored[event_id] = doc
            result = {"_index": index, "_id": event_id, "status": status}
            if status != 201:
                result["error"] = {"type": "made_up", "reason": "made up"}
            items.append({"create": result})
        self.bulks.append(ids)
        self.bytes.append(len(body))
        return {
            "took": 1,
            "errors": any(i["create"]["status"] != 201 for i in items),
            "items": items,
        }


@pytest.fixture
def store(monkeypatch, tmp_path):
    store = Store()

    class Handler(BaseHTTPRequestHandler):
        def reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("X-Elastic-Product", "Elasticsearch")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            _, index, _, doc_id = self.path.split("/")
            if doc_id == worker.STATE_DOC_ID and store.break_state:
                return self.reply(*store.break_state.pop(0))
            doc = store.docs.get(index, {}).get(doc_id)
            answer = {"_index": index, "_id": doc_id, "found": doc is not None}
            if doc is None:
                return self.reply(404, answer)
            return self.reply(200, answer | {"_source": doc})

        def do_PUT(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.path.startswith("/_bulk"):
                return self.reply(200, store.bulk(body))
            _, index, _, doc_id = self.path.split("?")[0].split("/")
            if doc_id == worker.STATE_DOC_ID and store.break_save:
                return self.reply(store.break_save, {"error": {"type": "made_up"}, "status": 1})
            store.docs.setdefault(index, {})[doc_id] = json.loads(body)
            return self.reply(200, {"result": "updated"})

        do_POST = do_PUT

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    store.es = Elasticsearch(f"http://127.0.0.1:{server.server_port}", max_retries=0)
    monkeypatch.setattr(worker, "STATUS_PATH", tmp_path / "status.json")
    monkeypatch.setattr(worker.time, "sleep", lambda seconds: None)
    yield store
    store.es.close()
    server.shutdown()
    server.server_close()


@pytest.fixture
def run(monkeypatch, store):
    """One cycle of a process that has just started: nothing in memory."""

    def cycle(keycloak, now, *, checkpoint=None, progress=None):
        monkeypatch.setattr(worker.requests, "get", keycloak.get)
        monkeypatch.setattr(worker, "now_ms", lambda: now)
        if checkpoint is not None:
            worker.save_checkpoint(store.es, checkpoint)
        return worker.run_cycle(store.es, "token", progress or worker.Progress())

    return cycle


def test_a_backlog_of_days_is_read_once_and_whole(run, store, monkeypatch):
    # Bursts and quiet hours, many events within one millisecond.
    monkeypatch.setattr(worker, "PAGE_SIZE", 50)
    start = MIDNIGHT - 72 * HOUR
    events = [event(f"burst-{i}", start + 5 * HOUR + i // 7) for i in range(900)]
    events += [event(f"quiet-{i}", start + i * HOUR) for i in range(72)]
    keycloak = Keycloak(events)
    assert run(keycloak, MIDNIGHT, checkpoint=start) is True
    assert store.ids() == {e["id"] for e in events}
    assert store.checkpoint() == MIDNIGHT
    assert sum(len(ids) for ids in store.bulks) == len(events), "each event sent once"
    assert len(keycloak.calls) < 150


def test_one_failed_item_between_others_holds_the_checkpoint(run, store):
    events = [event(name, MIDNIGHT + 1000) for name in ("a", "b", "c")]
    store.refuse = lambda event_id, doc: 503 if event_id == "b" else None
    progress = worker.Progress()
    with pytest.raises(worker.Unconfirmed) as error:
        run(Keycloak(events), MIDNIGHT + MINUTE, checkpoint=MIDNIGHT, progress=progress)
    assert "1 of 3" in str(error.value) and "'b'" not in str(error.value)
    assert store.checkpoint() == MIDNIGHT
    assert store.ids() == {"a", "c"}
    assert store.bulks == [["a", "b", "c"]] + [["b"]] * (worker.WRITE_ATTEMPTS - 1)
    report = progress.report(MIDNIGHT + 5 * MINUTE)
    assert (report["events_stored_total"], report["events_unconfirmed_total"]) == (2, 1)
    # Contact is newer than progress: a poll that works is not a poll that stores.
    assert report["last_contact_at"] > report["confirmed_until"]
    assert report["oldest_unconfirmed_age_seconds"] == 300

    store.refuse = lambda event_id, doc: None
    assert run(Keycloak(events), MIDNIGHT + 2 * MINUTE) is True
    assert store.ids() == {"a", "b", "c"}
    assert store.checkpoint() == MIDNIGHT + 2 * MINUTE


def test_an_item_that_fails_once_is_sent_again_alone(run, store):
    events = [event(name, MIDNIGHT + 1000) for name in ("a", "b", "c")]
    answers = iter([429])
    store.refuse = lambda event_id, doc: next(answers, None) if event_id == "b" else None
    progress = worker.Progress()
    assert run(Keycloak(events), MIDNIGHT + MINUTE, checkpoint=MIDNIGHT, progress=progress)
    assert store.bulks == [["a", "b", "c"], ["b"]]
    assert (progress.items["stored"], progress.items["retried"]) == (3, 1)


def test_an_item_without_an_answer_is_not_taken_for_stored(run, store, monkeypatch):
    # Only the first item of every request is answered for.
    whole = store.bulk

    def cut(body):
        answer = whole(body)
        return {**answer, "items": answer["items"][:1]}

    monkeypatch.setattr(store, "bulk", cut)
    events = [event(name, MIDNIGHT + 1000) for name in ("a", "b", "c")]
    assert run(Keycloak(events), MIDNIGHT + MINUTE, checkpoint=MIDNIGHT) is True
    assert store.bulks == [["a", "b", "c"], ["b", "c"], ["c"]]
    many = [event(f"n{i}", MIDNIGHT + 2 * MINUTE) for i in range(worker.WRITE_ATTEMPTS + 1)]
    with pytest.raises(worker.Unconfirmed):
        run(Keycloak(many), MIDNIGHT + 3 * MINUTE)
    assert store.checkpoint() == MIDNIGHT + MINUTE


def test_a_restart_between_write_and_checkpoint_stores_nothing_twice(run, store, monkeypatch):
    events = [event(f"e{i}", MIDNIGHT + i) for i in range(5)]

    def killed(*_):
        raise KeyboardInterrupt

    worker.save_checkpoint(store.es, MIDNIGHT)
    with monkeypatch.context() as patch:
        patch.setattr(worker, "save_checkpoint", killed)
        with pytest.raises(KeyboardInterrupt):
            run(Keycloak(events), MIDNIGHT + MINUTE)
    assert (len(store.ids()), store.checkpoint()) == (5, MIDNIGHT)
    progress = worker.Progress()
    assert run(Keycloak(events), MIDNIGHT + 2 * MINUTE, progress=progress) is True
    assert len(store.ids()) == 5
    assert (progress.items["stored"], progress.items["already_stored"]) == (0, 5)
    assert store.checkpoint() == MIDNIGHT + 2 * MINUTE


def test_a_restart_in_the_middle_of_a_backlog_goes_on_from_there(run, store, monkeypatch):
    monkeypatch.setattr(worker, "PAGE_SIZE", 10)
    events = [event(f"e{i}", MIDNIGHT + i * MINUTE) for i in range(60)]
    keycloak = Keycloak(events)
    keycloak.fail_after = 8
    with pytest.raises(worker.requests.ConnectionError):
        run(keycloak, MIDNIGHT + 2 * HOUR, checkpoint=MIDNIGHT - 1)
    reached = store.checkpoint()
    assert MIDNIGHT < reached < MIDNIGHT + HOUR
    assert {e["id"] for e in events if e["time"] <= reached} <= store.ids()
    again = Keycloak(events)
    assert run(again, MIDNIGHT + 2 * HOUR) is True
    assert again.calls[0][0] == reached + 1
    assert store.ids() == {e["id"] for e in events}


def test_late_events_below_the_newest_one_are_still_stored(run, store):
    # The research note's case: 30 and 20 first, then 10 and another at 20.
    # The day changes in between.
    base = MIDNIGHT - 25
    first = [event("at-30", base + 30), event("at-20", base + 20)]
    assert run(Keycloak(first), MIDNIGHT + 1000, checkpoint=base) is True
    late = [event("at-10", base + 10), event("another-at-20", base + 20)]
    assert run(Keycloak(first + late), MIDNIGHT + MINUTE) is True
    assert store.ids() == {"at-30", "at-20", "at-10", "another-at-20"}
    assert len({worker.redact(e)["@timestamp"][:10] for e in first}) == 2


def test_a_full_answer_is_never_taken_for_a_whole_one(run, store, monkeypatch):
    monkeypatch.setattr(worker, "PAGE_SIZE", 3)
    one_moment = [event(f"e{i}", MIDNIGHT + 5000) for i in range(3)]
    before = [event("before", MIDNIGHT + 10)]
    with pytest.raises(worker.Unconfirmed):
        run(Keycloak(before + one_moment), MIDNIGHT + MINUTE, checkpoint=MIDNIGHT)
    assert store.ids() == {"before"}
    assert MIDNIGHT <= store.checkpoint() < MIDNIGHT + 5000


def test_a_server_that_ignores_the_window_moves_nothing(run, store, monkeypatch):
    keycloak = Keycloak()
    monkeypatch.setattr(
        keycloak, "get", lambda *a, **k: Keycloak.answer([event("x", MIDNIGHT - 48 * HOUR)])
    )
    with pytest.raises(ValueError, match="outside the requested window"):
        run(keycloak, MIDNIGHT + MINUTE, checkpoint=MIDNIGHT)
    assert (store.ids(), store.checkpoint()) == (set(), MIDNIGHT)


def test_an_event_the_store_refuses_is_kept_without_what_the_visitor_wrote(run, store):
    events = [event("a", MIDNIGHT + 1), event("odd", MIDNIGHT + 2, ipAddress="not an address")]
    store.refuse = lambda event_id, doc: 400 if doc.get("ip_address") else None
    progress = worker.Progress()
    assert run(Keycloak(events), MIDNIGHT + MINUTE, checkpoint=MIDNIGHT, progress=progress)
    assert store.docs[worker.EVENTS_INDEX]["odd"] == {
        "@timestamp": "2026-08-21T00:00:00.002000+00:00",
        "event_id": "odd",
        "type": "LOGIN_ERROR",
        "realm": "apiary",
        "reduced": True,
    }
    assert progress.items["reduced"] == 1
    assert store.checkpoint() == MIDNIGHT + MINUTE


def test_only_a_missing_checkpoint_is_a_first_run(run, store):
    keycloak = Keycloak()
    assert run(keycloak, MIDNIGHT) is True
    assert keycloak.calls[0][0] == MIDNIGHT - 24 * HOUR - worker.OVERLAP_MS


def answered(code: int, **body) -> tuple[int, dict]:
    return code, body


FAILED_READS = {
    "not ready": answered(503, error={"type": "made_up"}, status=503),
    "no index": answered(404, error={"type": "index_not_found_exception"}, status=404),
    "a 404 from in between": answered(404, message="no such route"),
    "a position that is a boolean": answered(200, found=True, _source={"last_time_ms": True}),
    "a position with a fraction": answered(200, found=True, _source={"last_time_ms": 1.5}),
    "a position that is text": answered(200, found=True, _source={"last_time_ms": "123"}),
    "a position before 1970": answered(200, found=True, _source={"last_time_ms": -1}),
    "no position": answered(200, found=True, _source={}),
}


@pytest.mark.parametrize("failure", FAILED_READS.values(), ids=FAILED_READS)
def test_a_failed_read_of_the_position_skips_no_event(run, store, failure):
    # The worker was down for three days. Two reads in a row fail, then one works.
    missed = event("48-hours-old", MIDNIGHT - 48 * HOUR)
    keycloak = Keycloak([missed])
    worker.save_checkpoint(store.es, MIDNIGHT - 72 * HOUR)
    for _ in range(2):
        store.break_state = [failure]
        with pytest.raises((ApiError, worker.Unconfirmed, KeyError)):
            run(keycloak, MIDNIGHT)
        assert store.checkpoint() == MIDNIGHT - 72 * HOUR
        assert (keycloak.calls, store.ids()) == ([], set())
    assert run(keycloak, MIDNIGHT) is True
    assert store.ids() == {"48-hours-old"}


def test_a_position_that_cannot_be_saved_leaves_no_gap_and_no_second_copy(run, store):
    events = [event(f"e{i}", MIDNIGHT - (48 - i) * HOUR) for i in range(48)]
    worker.save_checkpoint(store.es, MIDNIGHT - 72 * HOUR)
    store.break_save = 503
    progress = worker.Progress()
    for _ in range(2):
        with pytest.raises(ApiError, match="503"):
            run(Keycloak(events), MIDNIGHT, progress=progress)
        assert store.checkpoint() == MIDNIGHT - 72 * HOUR
    # Nothing counts as confirmed that a later process would not know of.
    assert progress.confirmed_ms == MIDNIGHT - 72 * HOUR
    store.break_save = 0
    assert run(Keycloak(events), MIDNIGHT, progress=progress) is True
    assert store.ids() == {e["id"] for e in events}
    assert progress.items["stored"] == len(events)
    assert store.checkpoint() == MIDNIGHT


def test_a_failing_store_is_asked_once_a_poll(store, monkeypatch, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("made-up")
    monkeypatch.setattr(worker, "KEYCLOAK_ISSUER_URL", "http://keycloak.test/realms/apiary")
    monkeypatch.setattr(worker, "KEYCLOAK_CLIENT_SECRET_FILE", str(secret))
    monkeypatch.setattr(worker, "fetch_admin_token", lambda secret: "token")
    monkeypatch.setattr(worker, "Elasticsearch", lambda *a, **k: store.es)
    monkeypatch.setattr(worker, "ensure_index", lambda *a: None)
    monkeypatch.setattr(store.es, "ping", lambda: True)
    pauses = []

    def pause(seconds):
        pauses.append(seconds)
        if len(pauses) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(worker.time, "sleep", pause)
    store.break_state = [FAILED_READS["no index"]] * 3
    with pytest.raises(KeyboardInterrupt):
        worker.run_worker()
    assert all(worker.POLL_INTERVAL - 5 < seconds <= worker.POLL_INTERVAL for seconds in pauses)
    assert json.loads(worker.STATUS_PATH.read_text())["ok"] is False


def test_nothing_unlisted_leaves_the_answer(run, store, monkeypatch):
    # The buffer, every request body and the logs: redacted before all three.
    secret = "made-up-secret"
    events = [event("a", MIDNIGHT + 1, details={"username": "nobody", "auth_token": secret})]
    buffered, sent, lines = [], [], []
    write, bulk = worker.write_events, store.bulk
    monkeypatch.setattr(
        worker,
        "write_events",
        lambda es, docs, items: (buffered.extend(docs), write(es, docs, items)),
    )
    monkeypatch.setattr(store, "bulk", lambda body: (sent.append(body), bulk(body))[1])
    handler = worker.logger.add(lines.append, level="TRACE")
    store.refuse = lambda event_id, doc: 503
    with pytest.raises(worker.Unconfirmed) as error:
        run(Keycloak(events), MIDNIGHT + MINUTE, checkpoint=MIDNIGHT)
    worker.logger.remove(handler)
    assert buffered[0]["details"] == {"username": "nobody"}
    assert secret not in repr((buffered, sent, lines, str(error.value)))
    assert "nobody" not in repr((lines, str(error.value)))


def test_requests_are_bounded_in_items_and_bytes(run, store, monkeypatch):
    monkeypatch.setattr(worker, "BULK_ITEMS", 20)
    monkeypatch.setattr(worker, "BULK_BYTES", 4000)
    small = [event(f"s{i}", MIDNIGHT + 1) for i in range(50)]
    big = [event(f"b{i}", MIDNIGHT + 2, details={"username": "x" * 1500}) for i in range(6)]
    assert run(Keycloak(small + big), MIDNIGHT + MINUTE, checkpoint=MIDNIGHT) is True
    assert max(map(len, store.bulks)) <= 20
    assert max(store.bytes) <= 4000
    assert len(store.ids()) == 56


def test_a_long_backlog_ends_its_cycle_and_goes_on(run, store, monkeypatch):
    monkeypatch.setattr(worker, "CYCLE_SECONDS", -1)
    keycloak = Keycloak([event("last", MIDNIGHT - 1)])
    cycles = 1
    run(keycloak, MIDNIGHT, checkpoint=MIDNIGHT - 72 * HOUR)
    while store.checkpoint() < MIDNIGHT:
        before = store.checkpoint()
        run(keycloak, MIDNIGHT)
        assert store.checkpoint() > before, "every cycle confirms something"
        cycles += 1
    assert cycles > 2
    assert store.ids() == {"last"}
    status = json.loads(worker.STATUS_PATH.read_text())
    assert worker.healthcheck() == 0 and status["last_contact_at"]


def test_progress_is_published_without_identities(store):
    progress = worker.Progress(last_contact_ms=MIDNIGHT, confirmed_ms=MIDNIGHT - HOUR)
    worker.publish(store.es, False, progress)
    published = store.docs[worker.STATE_INDEX][worker.PROGRESS_DOC_ID]
    assert set(published) == {
        "last_contact_at",
        "confirmed_until",
        "oldest_unconfirmed_age_seconds",
        "events_stored_total",
        "events_already_stored_total",
        "events_reduced_total",
        "events_retried_total",
        "events_unconfirmed_total",
        "complete",
    }
    assert store.checkpoint() is None, "beside the checkpoint, not over it"


def test_a_full_overlap_does_not_hold_the_checkpoint(run, store, monkeypatch):
    now = MIDNIGHT + 2 * HOUR
    checkpoint = now - 5 * MINUTE
    dense = [event(f"d{i}", checkpoint - 10 * MINUTE + i * 50) for i in range(12_000)]
    later = [event(f"n{i}", checkpoint + 1000 + i * 1000) for i in range(100)]
    keycloak = Keycloak(dense + later)
    clock = [0.0]
    answer = keycloak.get

    def slow(*args, **kwargs):
        clock[0] += 3
        return answer(*args, **kwargs)

    keycloak.get = slow
    monkeypatch.setattr(worker.time, "monotonic", lambda: clock[0])
    progress = worker.Progress()
    worker.save_checkpoint(store.es, checkpoint)
    cycles = 1
    while not run(keycloak, now, progress=progress):
        cycles += 1
        assert cycles < 20
    assert cycles > 1, "the overlap takes longer than one cycle"
    assert store.checkpoint() == now
    assert store.ids() == {e["id"] for e in dense + later}
    # The next poll reads the overlap before the new checkpoint again.
    keycloak.calls.clear()
    keycloak.events.append(event("late", now - 9 * MINUTE))
    run(keycloak, now + MINUTE, progress=progress)
    assert keycloak.calls[0][0] == now - worker.OVERLAP_MS
    assert "late" in store.ids()


def test_a_cycle_that_failed_goes_on_where_it_was_unless_the_checkpoint_moved(run, store):
    now = MIDNIGHT + 240 * HOUR
    keycloak = Keycloak([event("a", MIDNIGHT + 30 * HOUR)])
    progress = worker.Progress()
    keycloak.fail_after = 3
    with pytest.raises(worker.requests.ConnectionError):
        run(keycloak, now, checkpoint=MIDNIGHT, progress=progress)
    keycloak.fail_after = None
    done = store.checkpoint()
    assert MIDNIGHT < done < now
    run(keycloak, now, progress=progress)
    assert keycloak.calls[3][0] == done + 1
    keycloak.calls.clear()
    run(keycloak, now, checkpoint=MIDNIGHT, progress=progress)
    assert keycloak.calls[0][0] == MIDNIGHT - worker.OVERLAP_MS
    assert store.ids() == {"a"}


def test_a_process_restarted_in_every_cycle_still_moves_on(run, store, monkeypatch):
    now = MIDNIGHT + 2 * HOUR
    checkpoint = now - 5 * MINUTE
    dense = [event(f"d{i}", checkpoint - 10 * MINUTE + i * 50) for i in range(12_000)]
    keycloak = Keycloak([*dense, event("n", checkpoint + 1000)])
    monkeypatch.setattr(worker, "CYCLE_SECONDS", -1)  # one window for each process
    worker.save_checkpoint(store.es, checkpoint)
    for _ in range(60):
        if run(keycloak, now):
            break
    assert store.checkpoint() == now
    assert store.ids() == {e["id"] for e in keycloak.events}


def test_a_place_counts_only_while_nothing_behind_it_can_have_changed(run, store, monkeypatch):
    now = MIDNIGHT + 2 * HOUR
    checkpoint = now - 5 * MINUTE
    keycloak = Keycloak([event("a", now)])

    def starts_at(place, *, of=checkpoint, written=now, at=now):
        monkeypatch.setattr(worker, "now_ms", lambda: written)
        worker.save_checkpoint(store.es, of, place)
        store.docs[worker.STATE_INDEX][worker.STATE_DOC_ID]["last_time_ms"] = checkpoint
        keycloak.calls.clear()
        run(keycloak, at)
        return keycloak.calls[0][0]

    overlap = checkpoint - worker.OVERLAP_MS
    assert starts_at(checkpoint + 1) == checkpoint + 1
    # Set by hand, outside the overlap, or read long ago while it was new.
    assert starts_at(checkpoint, of=checkpoint - 1) == overlap
    assert starts_at(checkpoint + 2) == overlap
    assert starts_at(overlap - 1) == overlap
    assert starts_at(checkpoint + 1, at=now + HOUR) == overlap
    assert starts_at(checkpoint + 1, written=now + MINUTE) == overlap
    # What was old when it was read does not change any more.
    late = now + 24 * HOUR
    assert starts_at(checkpoint + 1, written=now + HOUR, at=late) == checkpoint + 1
    # An end that was reached leaves no place.
    assert "next_ms" not in store.docs[worker.STATE_INDEX][worker.STATE_DOC_ID]


def test_a_checkpoint_in_the_future_is_an_error(run, store):
    with pytest.raises(worker.Unconfirmed):
        run(Keycloak([]), MIDNIGHT, checkpoint=MIDNIGHT + 24 * HOUR)
