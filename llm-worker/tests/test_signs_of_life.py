"""A long cycle is not a hang (#62), and a failed read of the session position
is not a first run (#96).

The clock is made up: every model call and store write takes the time the test
gives it, and meanwhile the health check runs as often as the stack asks it to.
Three failures in a row replace the worker, as Docker would.
"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import worker  # noqa: E402
from elasticsearch import NotFoundError  # noqa: E402
from test_session_repeats import Store  # noqa: E402
from test_worker import config  # noqa: E402

STACK = Path(__file__).resolve().parents[2] / "stacks/llm-worker/stack.yml"


def stack_seconds(name):
    (line,) = [x for x in STACK.read_text().splitlines() if x.strip().startswith(f"{name}:")]
    return int(line.split(":")[1].strip().removesuffix("s"))


INTERVAL, RETRIES = stack_seconds("interval"), stack_seconds("retries")


class Replaced(BaseException):
    """Docker stopped the worker; nothing in it may catch that."""


class Docker:
    """The clock, and the health check the stack runs beside it."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.now = datetime(2027, 1, 2, 12, tzinfo=UTC)
        self.next_check = self.now + timedelta(seconds=INTERVAL)
        self.failed = 0
        self.output = io.StringIO()

    def utcnow(self):
        return self.now

    def passes(self, seconds):
        end = self.now + timedelta(seconds=seconds)
        while self.next_check <= end:
            self.now = self.next_check
            self.next_check += timedelta(seconds=INTERVAL)
            with contextlib.redirect_stdout(self.output):
                code = worker.healthcheck(self.cfg)
            self.failed = self.failed + 1 if code else 0
            if self.failed >= RETRIES:
                raise Replaced(self.output.getvalue().splitlines()[-1])
        self.now = end


class Answer:
    is_redirect = is_permanent_redirect = False

    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        pass

    def json(self):
        return self.body


class Server:
    """The model server behind the worker's own client. `takes` says for each
    chat call how long it is silent, or an exception it ends with."""

    def __init__(self, docker, takes=()):
        self.docker = docker
        self.takes = list(takes)
        self.calls = []

    def get(self, url, **_):
        return Answer({"models": [{"name": "qwen3.5:4b", "digest": "a" * 64}]})

    def post(self, url, timeout, **_):
        seconds = self.takes.pop(0) if self.takes else 5
        self.calls.append(seconds)
        if isinstance(seconds, Exception):
            self.docker.passes(timeout - 1)
            raise seconds
        self.docker.passes(seconds)
        annotation = {
            "summary": "A script was run.",
            "intent": "payload-deployment",
            "mitre_attack": [],
            "iocs": [],
            "severity": "high",
            "confidence": "high",
        }
        return Answer({"message": {"content": json.dumps(annotation)}, "prompt_eval_count": 1})


class SlowStore(Store):
    def __init__(self, docker):
        super().__init__()
        self.docker = docker
        self.write_takes = 0.0

    def _write(self, *args, **kwargs):
        stored = super()._write(*args, **kwargs)
        self.docker.passes(self.write_takes)
        return stored

    def ping(self):
        return True


def missing(body=None, status=404):
    return NotFoundError("404", meta=MagicMock(status=status), body=body)


class Case(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        self.cfg = config(
            enabled=True,
            dry_run=False,
            session_enabled=True,
            max_jobs_per_cycle=20,
            max_sessions_per_cycle=200,
        )
        self.docker = Docker(self.cfg)
        self.server = Server(self.docker)
        self.store = SlowStore(self.docker)
        client = worker.OllamaClient(self.cfg)
        client.http = self.server
        self.worker = worker.LLMWorker(self.cfg, es=self.store, model=client)
        self.worker.ensure_indices = lambda: None
        for patcher in (
            patch.object(worker, "STATUS_PATH", self.dir / "llm-worker-status.json"),
            patch.object(worker, "utcnow", self.docker.utcnow),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def waiting(self, number, command):
        accumulator = worker.SessionAccumulator(
            f"s{number}", commands=[command] * 5, closed=True, command_count=5
        )
        document = accumulator.document()
        document["last_seen"] = (self.docker.now - timedelta(hours=1)).isoformat()
        self.store.index(worker.STATE_INDEX, accumulator.state_id, document)
        self.store.refresh()

    def main(self, cycles=1):
        """main()'s own loop for `cycles` cycles, the pauses between included."""
        pauses = []

        def pause(seconds):
            pauses.append(seconds)
            self.docker.passes(seconds)
            self.store.refresh()
            if len(pauses) == cycles:
                raise KeyboardInterrupt

        with (
            patch.object(worker.Config, "from_env", return_value=self.cfg),
            patch.object(worker, "LLMWorker", return_value=self.worker),
            patch.object(worker, "compose_route_preflight"),
            patch.object(worker, "es_preflight"),
            patch.object(worker, "configure_logging"),
            patch.object(worker, "gpu_queue_counts", return_value=(0, 0)),
            patch.object(worker.time, "sleep", pause),
            patch.object(sys, "argv", ["worker.py"]),
            contextlib.suppress(KeyboardInterrupt),
        ):
            worker.main()

    def after_a_good_cycle(self):
        worker.write_status({}, True)
        self.docker.passes(60)

    def status(self):
        return json.loads(worker.STATUS_PATH.read_text())


class LongCycleTests(Case):
    def test_200_sessions_in_one_cycle_stay_healthy(self):
        started = self.docker.now
        self.after_a_good_cycle()
        # 20 transcripts of their own, asked about at 95 s each, and 180 repeats
        # that take a few seconds of store work each: far beyond one allowance.
        for number in range(200):
            self.waiting(number, f"echo {'x' * (number % 20 + 1)}")
        self.server.takes = [95] * 20
        self.store.write_takes = 1.0
        self.main()
        status = self.status()
        self.assertEqual((status["ok"], status["sessions"]), (True, 200))
        self.assertEqual(len(self.server.calls), 20)
        # Longer than the model calls alone: the repeats took store time too.
        self.assertGreater((self.docker.now - started).total_seconds(), 60 + 20 * 95 + 180)

    def test_the_first_cycle_has_no_result_yet_and_stays_healthy(self):
        for number in range(3):
            self.waiting(number, f"echo {'x' * (number + 1)}")
        self.server.takes = [110] * 3
        self.main()
        self.assertEqual(self.status()["sessions"], 3)

    def test_a_second_attempt_after_a_timeout_stays_healthy(self):
        self.waiting(1, "id")
        self.server.takes = [requests.Timeout("made up"), 115]
        self.main()
        self.assertEqual(self.status()["sessions"], 1)

    def test_a_failed_cycle_before_does_not_end_a_running_one(self):
        self.waiting(1, "id")
        self.server.takes = [110]
        worker.write_status({"stage_errors": {"daily_report": "ModelResponseError"}}, False)
        self.docker.passes(60)
        self.main()
        self.assertTrue(self.status()["ok"])

    def test_many_events_to_collect_stay_healthy(self):
        self.after_a_good_cycle()
        for number in range(1000):
            self.store.index(
                "honeypot-v2-cowrie",
                f"e{number}",
                {
                    "@timestamp": (self.docker.now - timedelta(seconds=1000 - number)).isoformat(),
                    "honeypot": {
                        "session": f"s{number % 7}",
                        "eventid": "cowrie.command.input",
                        "input": f"echo {number}",
                    },
                },
            )
        self.store.refresh()
        self.store.write_takes = 0.5
        self.main()
        self.assertEqual(self.status()["events"], 1000)

    def test_many_payloads_that_are_analysed_already_stay_healthy(self):
        self.after_a_good_cycle()
        payloads = self.dir / "payloads"
        payloads.mkdir()
        for number in range(600):
            (payloads / f"p{number}").write_text(f"#!/bin/sh\necho {number}\n")

        def slow_yes(**_):
            self.docker.passes(1)
            return True

        self.store.exists = slow_yes
        cfg = config(enabled=True, dry_run=False, payload_enabled=True, payload_roots=(payloads,))
        self.worker.config = self.docker.cfg = self.cfg = cfg
        self.main()
        self.assertEqual(self.status()["payloads"], 0)
        self.assertEqual(self.server.calls, [])


class HangTests(Case):
    def test_a_call_that_never_returns_is_noticed(self):
        self.after_a_good_cycle()
        self.waiting(1, "id")
        self.server.takes = [3600]
        started = self.docker.now
        with self.assertRaises(Replaced) as replaced:
            self.main()
        noticed = (self.docker.now - started).total_seconds()
        # Not before the call's own limit, and soon after it.
        self.assertGreater(noticed, worker.MODEL_CHAT_TIMEOUT)
        self.assertLessEqual(
            noticed,
            worker.MODEL_CHAT_TIMEOUT + worker.SIGN_MARGIN + (RETRIES + 1) * INTERVAL,
        )
        self.assertIn("last sign of life", str(replaced.exception))

    def test_a_worker_that_stops_between_cycles_is_noticed(self):
        self.main()
        with self.assertRaises(Replaced):
            self.docker.passes(600)


class FailingCycleTests(Case):
    def test_three_failed_cycles_in_a_row_are_counted_and_replace_nothing(self):
        self.cfg = self.docker.cfg = self.worker.config = config(
            enabled=True, dry_run=False, session_enabled=True, poll_interval=300
        )
        self.worker.collect_session_events = MagicMock(side_effect=RuntimeError("made up"))
        self.main(cycles=3)
        status = self.status()
        self.assertEqual(
            (status["ok"], status["failed_cycles"], status["last_failure"]),
            (False, 3, "session_events:RuntimeError"),
        )
        self.assertIn(
            "3 cycle(s) in a row failed: session_events:RuntimeError",
            self.docker.output.getvalue(),
        )

    def test_a_cycle_that_raises_is_counted_and_a_good_one_ends_the_row(self):
        self.worker.run_once = MagicMock(
            side_effect=[OSError("made up"), OSError("made up"), {"events": 0}]
        )
        seen = []
        write = worker.write_status

        def keep(result, ok=True):
            write(result, ok)
            status = self.status()
            seen.append((status["failed_cycles"], status.get("last_failure")))

        with patch.object(worker, "write_status", keep):
            self.main(cycles=3)
        self.assertEqual(seen, [(1, "cycle:OSError"), (2, "cycle:OSError"), (0, None)])


class StackTests(unittest.TestCase):
    def test_the_stack_states_no_limit_of_its_own(self):
        """The stack asks the worker, which reads the limit of the call in hand."""
        self.assertIn('test: ["CMD", "python", "worker.py", "--healthcheck"]', STACK.read_text())


class SessionPositionTests(Case):
    def position(self):
        return self.worker.load_checkpoint("sessions")

    def test_only_a_missing_document_is_a_first_run(self):
        self.store.get = MagicMock(side_effect=missing({"found": False}))
        self.assertEqual(self.position(), (self.docker.now - timedelta(seconds=3600)).isoformat())

    def test_a_failed_read_keeps_the_position(self):
        events = []
        self.store.search = lambda **k: events.append(k) or {"hits": {"hits": []}}
        for failure in (
            missing({"error": {"type": "index_not_found_exception"}}),
            missing("no such route"),
        ):
            self.store.get = MagicMock(side_effect=failure)
            with self.assertRaises(NotFoundError):
                self.worker.collect_session_events()
        for broken in ({}, {"last_processed": ""}, {"last_processed": 5}):
            self.store.get = MagicMock(return_value={"_source": broken})
            with self.assertRaises(ValueError):
                self.worker.collect_session_events()
        self.assertEqual((events, self.store.writes), ([], []))


if __name__ == "__main__":
    unittest.main()
