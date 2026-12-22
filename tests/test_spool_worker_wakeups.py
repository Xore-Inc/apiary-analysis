#!/usr/bin/env python3
"""#4459: a spool worker that finds its lock busy must not lose the wake-up.

#4443 showed the failure on the Linux sandbox worker: a path unit on the
directory (PathChanged) does not fire again for a file that is already there,
and a service that exits 0 on a busy `flock -n` leaves such a file for good.
These checks cover the Ghidra worker: PathExistsGlob, bounded lock wait, rescan
after a drain.
"""

import fcntl
import importlib.util
import pathlib
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _directives(rel, key):
    out = []
    for line in (ROOT / rel).read_text().splitlines():
        if line.startswith(f"{key}="):
            out.append(line.split("=", 1)[1])
    return out


def test_ghidra_path_unit_globs_both_spools_and_keeps_the_action_marker_watch():
    unit = "ghidra/worker/honeypot-ghidra-worker.path"
    assert _directives(unit, "PathExistsGlob") == [
        "/var/lib/honeypot-ghidra/requests/pending/*.request",
        "/var/lib/honeypot-revdeck/requests/pending/*.request",
    ]
    # revdeck action markers ({sha}.revdeck-action-<id>) cannot be told from their
    # .claimed/.invalid leftovers by a glob; the directory watch stays for them
    assert _directives(unit, "PathChanged") == ["/var/lib/honeypot-ghidra/requests/pending"]


def test_the_installer_restarts_the_changed_path_unit():
    assert (
        "systemctl restart honeypot-ghidra-worker.path"
        in (ROOT / "ghidra/install-analysis-host.sh").read_text()
    )


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    import sys

    sys.path.insert(0, str((ROOT / rel).parent))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.pop(0)
    return mod


def _held_lock(path):
    handle = open(path, "w")
    fcntl.flock(handle, fcntl.LOCK_EX)
    return handle


def _check_lock_wait(mod, tmp):
    lock_path = pathlib.Path(tmp) / "w.lock"
    holder = _held_lock(lock_path)
    mine = open(lock_path, "w")
    t0 = time.monotonic()
    assert mod.acquire_lock(mine, 0.6) is False
    assert time.monotonic() - t0 >= 0.5, "waited for the bounded time before giving up"
    holder.close()  # released
    assert mod.acquire_lock(mine, 0.6) is True


def test_ghidra_worker_waits_for_a_busy_lock_then_takes_it():
    with tempfile.TemporaryDirectory() as tmp:
        _check_lock_wait(_load("ghidra_worker_4459", "ghidra/worker/ghidra-worker.py"), tmp)


def test_ghidra_drain_rescans_and_backs_off():
    mod = _load("ghidra_worker_4459b", "ghidra/worker/ghidra-worker.py")
    with tempfile.TemporaryDirectory() as tmp:
        req = pathlib.Path(tmp)
        mod.REQUEST_DIR = req
        mod.REVDECK_REQUEST_DIR = ""
        mod.drain_revdeck = lambda: 0
        mod.drain_revdeck_actions = lambda: 0
        (req / ("a" * 64 + ".request")).write_text("")
        calls = []

        def fake_drain():
            calls.append(1)
            for r in req.glob("*.request"):
                r.unlink()
            if len(calls) == 1:
                (req / ("b" * 64 + ".request")).write_text("")
            return 0

        mod.drain = fake_drain
        assert mod.drain_until_quiet() == 0
        assert len(calls) == 2
        # Ghidra not ready: queue left, pause before ending
        mod.RETRY_PAUSE_SECS = 0.4
        (req / ("c" * 64 + ".request")).write_text("")
        mod.drain = lambda: 1
        t0 = time.monotonic()
        assert mod.drain_until_quiet() == 1
        assert time.monotonic() - t0 >= 0.4
