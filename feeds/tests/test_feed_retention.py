"""analysis#143: old versions of the abuse.ch lists are removed, and nothing
else: the newest five and the one in use stay."""

from __future__ import annotations

import datetime as real_dt
import importlib.util
import os
import pwd
import threading
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "uks_keep", ROOT / "feeds" / "upstream-knowledge-sync.py"
)
uks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(uks)

ROW = '"2026-12-01 05:00:00","1","{}","domain","t","","","m","","75","","","0","r"\n'


@pytest.fixture
def clock(monkeypatch):
    at = [real_dt.datetime(2026, 12, 1, 5, 32, tzinfo=real_dt.UTC)]

    class Fixed(real_dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return at[0]

    fake = types.SimpleNamespace(datetime=Fixed, UTC=real_dt.UTC, timedelta=real_dt.timedelta)
    monkeypatch.setattr(uks, "dt", fake)
    return at


def returns(body: bytes):
    return lambda *args, **kwargs: body


@pytest.fixture
def publish(monkeypatch, clock, tmp_path):
    def run(times: int = 1, root: Path = tmp_path) -> list[str]:
        versions = []
        for _ in range(times):
            clock[0] += real_dt.timedelta(days=1)
            body = ROW.format(f"h{clock[0]:%d%H%M}.example.net").encode()
            monkeypatch.setattr(uks, "http_get_retry", returns(body))
            versions.append(uks.fetch_abusech(str(root), "threatfox", "k" * 20))
        return versions

    return run


def folder(root: Path, source: str = "threatfox") -> Path:
    return root / "upstream" / source


def there(root: Path) -> list[str]:
    return sorted(p.name for p in folder(root).iterdir() if not p.is_symlink() and p.is_dir())


def test_the_newest_five_stay_and_each_removal_is_named(publish, tmp_path, capsys):
    versions = publish(8)
    assert there(tmp_path) == versions[-5:]
    assert uks.current_version(str(tmp_path), "threatfox") == versions[-1]
    removed = [line for line in capsys.readouterr().err.splitlines() if "removed" in line]
    assert [line.split()[4] for line in removed] == versions[:3]
    user = pwd.getpwuid(os.geteuid()).pw_name
    for line in removed:
        assert "threatfox:" in line and " bytes) as " + user in line, line


def unpruned(monkeypatch, publish, times: int) -> list[str]:
    """So many versions as a host holds that never removed one."""
    with monkeypatch.context() as patch:
        patch.setattr(uks, "prune", lambda *args, **kwargs: None, raising=False)
        return publish(times)


def test_the_version_in_use_stays_when_the_list_was_rolled_back(publish, tmp_path, monkeypatch):
    versions = unpruned(monkeypatch, publish, 9)
    uks.switch_current(str(folder(tmp_path)), versions[1])
    uks.prune(str(tmp_path), "threatfox")
    assert there(tmp_path) == [versions[1], *versions[-5:]]
    assert uks.current_version(str(tmp_path), "threatfox") == versions[1]


def test_only_its_own_versions_are_removed_and_no_link_is_followed(publish, tmp_path, capsys):
    publish(5)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "iocs.json").write_text("[]")
    (outside / "manifest.json").write_text("{}")
    sdir = folder(tmp_path)
    os.symlink(outside, sdir / "2020-01-01T0000Z")
    (sdir / "_events").mkdir()
    (sdir / "shrunk.json").write_text("{}")
    (sdir / "backup").mkdir()
    (sdir / "notes.txt").write_text("x")
    (sdir / "2020-01-02T0000Z").write_text("a file, not a folder")
    for name, extra in (("2020-01-03T0000Z", "sub"), ("2020-01-04T0000Z", "other.txt")):
        (sdir / name).mkdir()
        (sdir / name / "iocs.json").write_text("[]")
        (sdir / name / "manifest.json").write_text("{}")
        if extra == "sub":
            (sdir / name / extra).mkdir()
        else:
            (sdir / name / extra).write_text("x")
    (sdir / "2020-01-05T0000Z").mkdir()
    (sdir / "2020-01-05T0000Z" / "manifest.json").symlink_to(outside / "manifest.json")
    capsys.readouterr()
    publish(3)
    said = capsys.readouterr().err
    for name in (
        "2020-01-01T0000Z",
        "backup",
        "notes.txt",
        "2020-01-02T0000Z",
        "2020-01-03T0000Z",
        "2020-01-04T0000Z",
        "2020-01-05T0000Z",
    ):
        assert os.path.lexists(sdir / name), name
        assert any(name in line and "kept" in line for line in said.splitlines()), name
    # what the feeds themselves keep there is not worth a line
    assert "_events" not in said and "shrunk.json" not in said
    assert sorted(p.name for p in outside.iterdir()) == ["iocs.json", "manifest.json"]
    assert (sdir / "2020-01-04T0000Z" / "iocs.json").exists()


def test_a_list_folder_that_is_a_link_is_left_alone(publish, tmp_path):
    versions = publish(3, root=tmp_path / "other")
    (tmp_path / "upstream").mkdir()
    os.symlink(folder(tmp_path / "other"), folder(tmp_path))
    uks.prune(str(tmp_path), "threatfox", keep=1)
    assert there(tmp_path / "other") == versions


def test_a_removal_stopped_in_the_middle_leaves_no_half_version(publish, tmp_path, monkeypatch):
    versions = publish(5)
    real = os.unlink
    seen = []

    def stop_at_the_second(path, *a, **k):
        if "removing" in str(path):
            seen.append(path)
            if len(seen) == 2:
                raise KeyboardInterrupt
        real(path, *a, **k)

    monkeypatch.setattr(os, "unlink", stop_at_the_second)
    with pytest.raises(KeyboardInterrupt):
        publish(1)
    monkeypatch.setattr(os, "unlink", real)
    current = uks.current_version(str(tmp_path), "threatfox")
    assert (folder(tmp_path) / current / "iocs.json").exists()
    # under a version name there are whole folders only
    for name in there(tmp_path):
        if not name.startswith("."):
            assert sorted(os.listdir(folder(tmp_path) / name)) == ["iocs.json", "manifest.json"]
    assert versions[0] not in there(tmp_path)
    publish(1)
    assert len(there(tmp_path)) == 5 and not [n for n in there(tmp_path) if n.startswith(".")]


def test_a_folder_that_cannot_be_read_does_not_fail_the_fetch(publish, monkeypatch, capsys):
    publish(5)

    def refuse(path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(uks, "version_bytes", refuse)
    (version,) = publish(1)
    assert "nothing removed" in capsys.readouterr().err and version


def test_an_unfinished_version_does_not_count_and_goes(publish, tmp_path):
    versions = publish(5)
    unfinished = folder(tmp_path) / "2030-01-01T0000Z"
    unfinished.mkdir()
    (unfinished / "iocs.json").write_text('[{"cut')
    uks.prune(str(tmp_path), "threatfox")
    assert there(tmp_path) == versions


def test_a_second_run_waits_for_the_first(publish, tmp_path):
    publish(5)
    done = threading.Event()

    def second():
        publish(1)
        done.set()

    with uks.publishing(str(tmp_path), "threatfox"):
        thread = threading.Thread(target=second, daemon=True)
        thread.start()
        assert not done.wait(0.3), "it published and removed beside a run that holds the list"
    assert done.wait(10)


def test_the_dry_run_lists_what_goes_and_removes_nothing(publish, tmp_path, monkeypatch, capsys):
    versions = unpruned(monkeypatch, publish, 9)
    assert there(tmp_path) == versions
    capsys.readouterr()
    assert uks.main(["prune", "--root", str(tmp_path), "--dry-run"]) == 0
    said = capsys.readouterr()
    assert there(tmp_path) == versions
    would = [line.split()[5] for line in said.err.splitlines() if "would remove" in line]
    assert would == versions[:4]
    assert '"threatfox": {"versions": 4' in said.out
    assert uks.main(["prune", "--root", str(tmp_path)]) == 0
    assert there(tmp_path) == versions[-5:]
