"""APIARY-4726: page pictures of captured PDF files. The documents are written here,
harmless and by hand; no captured file is used."""

import hashlib
import json
import os
import shutil
import struct
import sys
import zlib
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import pages  # noqa: E402
from sample_pdf import TEXT, UNREADABLE, pdf  # noqa: E402

pytestmark = [
    pytest.mark.skipif(
        not (shutil.which("pdftoppm") and shutil.which("pdfinfo")), reason="poppler not installed"
    ),
    pytest.mark.skipif(
        os.geteuid() == 0,
        reason="as root it ends every process of nobody, also those of this machine",
    ),
]


@pytest.fixture
def place(tmp_path, monkeypatch):
    root, out = tmp_path / "payloads", tmp_path / "pages"
    root.mkdir()
    out.mkdir()
    monkeypatch.setattr(pages, "ROOTS", [root])
    monkeypatch.setattr(pages, "ANY_NAME_ROOTS", [], raising=False)
    monkeypatch.setattr(pages, "OUT", out)
    return root, out


def capture(root: Path, data: bytes, name: str = "") -> str:
    digest = hashlib.sha256(data).hexdigest()
    (root / (name or digest)).write_bytes(data)
    return digest


def manifest(out: Path, digest: str) -> dict:
    return json.loads((out / f"{digest}.json").read_text())


def states(out: Path, digest: str) -> tuple:
    found = manifest(out, digest)
    return found["state"], found["pages_total"], [page["state"] for page in found["pages"]]


def test_pages_keep_their_number_and_a_blank_one_is_no_failure(place):
    root, out = place
    digest = capture(root, pdf([TEXT, b"", UNREADABLE, TEXT]))
    pages.one_pass({}, "r")
    assert states(out, digest) == ("partial", 4, ["rendered", "blank", "failed", "rendered"])
    assert manifest(out, digest)["order_certain"] is True
    assert sorted(p.name for p in out.iterdir()) == [
        *(f"{digest}-{n}.png" for n in (1, 2, 4)),
        f"{digest}.json",
    ]
    first = manifest(out, digest)["pages"][0]
    picture = (out / f"{digest}-1.png").read_bytes()
    assert first["sha256"] == hashlib.sha256(picture).hexdigest()
    assert struct.unpack(">II", picture[16:24]) == (first["width"], first["height"]) == (700, 1400)


def test_a_page_with_faults_is_drawn_and_says_so(place):
    root, out = place
    digest = capture(root, pdf([TEXT + b"\n" + UNREADABLE]))
    pages.one_pass({}, "r")
    assert states(out, digest) == ("partial", 1, ["incomplete"])


def test_a_damaged_list_of_pages_makes_the_numbers_uncertain(place):
    root, out = place
    digest = capture(root, pdf([TEXT, None, TEXT]))
    pages.one_pass({}, "r")
    found = manifest(out, digest)
    assert (found["state"], found["order_certain"]) == ("partial", False)


def test_a_turned_page_is_drawn_turned(place):
    root, out = place
    digest = capture(root, pdf([TEXT], rotate=90))
    pages.one_pass({}, "r")
    page = manifest(out, digest)["pages"][0]
    assert (page["width"], page["height"]) == (1400, 700)


def test_the_limits_leave_named_pages_behind(place, monkeypatch):
    root, out = place
    digest = capture(root, pdf([TEXT] * 5))
    monkeypatch.setattr(pages, "MAX_PAGES", 3)
    pages.one_pass({}, "pages")
    assert states(out, digest) == ("partial", 5, ["rendered"] * 3)
    monkeypatch.setattr(pages, "MAX_DOCUMENT_OUTPUT", 1)
    pages.one_pass({}, "output")
    assert states(out, digest) == ("failed", 5, ["skipped"] * 3)
    monkeypatch.setattr(pages, "DOCUMENT_SECONDS", 0)
    pages.one_pass({}, "time")
    assert states(out, digest) == ("failed", 5, ["skipped"] * 3)


def test_locked_and_broken_documents_are_told_apart(place):
    root, out = place
    lock = b"/Encrypt << /Filter /Standard /V 1 /R 2 /P -4 /O <%s> /U <%s> >> /ID [<00> <00>]" % (
        b"11" * 32,
        b"22" * 32,
    )
    locked = capture(root, pdf([TEXT], trailer=lock))
    broken = capture(root, b"%PDF-1.4\nnothing follows")
    other = capture(root, b"PK\x03\x04 no document")
    pages.one_pass({}, "r")
    assert states(out, locked) == ("encrypted", 0, [])
    assert states(out, broken) == ("failed", 0, [])
    assert not list(out.glob(f"{other}*"))


def test_the_pictures_go_with_the_last_copy_only(place):
    root, out = place
    data = pdf([TEXT])
    digest = capture(root, data)
    capture(root, data, "0" * 32)
    known = {}
    pages.one_pass(known, "r")
    (root / digest).unlink()
    pages.one_pass(known, "r")
    assert (out / f"{digest}-1.png").exists()
    (root / ("0" * 32)).unlink()
    pages.one_pass(known, "r")
    assert not list(out.iterdir())


def test_a_root_that_is_gone_removes_nothing(place, monkeypatch):
    root, out = place
    digest = capture(root, pdf([TEXT]))
    pages.one_pass({}, "r")
    monkeypatch.setattr(pages, "ROOTS", [root, root / "missing"])
    pages.one_pass({}, "r")
    assert (out / f"{digest}.json").exists()


def test_a_document_is_drawn_once_and_again_for_a_new_renderer(place):
    root, out = place
    digest = capture(root, pdf([TEXT]))
    pages.one_pass({}, "one")
    before = (out / f"{digest}.json").stat().st_ino
    pages.one_pass({}, "one")
    assert (out / f"{digest}.json").stat().st_ino == before
    pages.one_pass({}, "two")
    assert manifest(out, digest)["renderer"] == "two"


def test_only_the_newest_documents_are_kept(place, monkeypatch):
    root, out = place
    monkeypatch.setattr(pages, "MAX_DOCUMENTS", 2)
    digests = [capture(root, pdf([TEXT + b" " * n])) for n in range(3)]
    for age, digest in enumerate(digests):
        os.utime(root / digest, (1000 - age, 1000 - age))
    pages.one_pass({}, "r")
    assert {p.name[:64] for p in out.iterdir()} == set(digests[:2])


@pytest.fixture
def named(place, tmp_path, monkeypatch):
    """A folder whose files have names of their own, as Zeek's extracted ones."""
    folder = tmp_path / "extracted"
    folder.mkdir()
    monkeypatch.setattr(pages, "ANY_NAME_ROOTS", [folder], raising=False)
    return folder


def test_a_pdf_with_a_name_of_its_own_is_drawn_under_its_checksum(place, named):
    _, out = place
    digest = capture(named, pdf([TEXT]), "FzXyY14Gk7.bin")
    other = capture(named, b"PK\x03\x04 no document", "Fa9.bin")
    (named / "link.bin").symlink_to(named / "Fa9.bin")
    pages.one_pass({}, "r")
    assert states(out, digest) == ("complete", 1, ["rendered"])
    assert not list(out.glob(f"{other}*"))


def test_a_name_of_its_own_counts_only_in_that_folder(place, named):
    root, out = place
    capture(root, pdf([TEXT]), "report.bin")
    pages.one_pass({}, "r")
    assert not list(out.iterdir())


def test_each_file_is_read_once(place, named, monkeypatch):
    for name in ("a.bin", "b.bin"):
        capture(named, b"no document " + name.encode(), name)
    read = []
    looked = pages.is_pdf
    monkeypatch.setattr(pages, "is_pdf", lambda path: read.append(path.name) or looked(path))
    known = {}
    pages.one_pass(known, "r")
    pages.one_pass(known, "r")
    assert sorted(read) == ["a.bin", "b.bin"]


def test_a_full_folder_takes_several_rounds_and_removes_nothing_meanwhile(
    place, named, monkeypatch
):
    _, out = place
    monkeypatch.setattr(pages, "MAX_NEW_FILES", 2, raising=False)
    digests = [capture(named, pdf([TEXT + b" " * n]), f"F{n}.bin") for n in range(5)]
    for age, n in enumerate(range(5)):
        os.utime(named / f"F{n}.bin", (1000 - age, 1000 - age))
    known, drawn = {}, []
    for _ in range(3):
        pages.one_pass(known, "r")
        drawn.append(len(list(out.glob("*.json"))))
    assert drawn == [2, 4, 5]
    # A restart reads them anew: the pictures stay while files are still unread.
    pages.one_pass({}, "r")
    assert {path.name[:64] for path in out.iterdir()} == set(digests)


def test_while_files_are_unread_the_limit_on_documents_still_holds(place, named, monkeypatch):
    root, out = place
    monkeypatch.setattr(pages, "MAX_DOCUMENTS", 2)
    old = [capture(root, pdf([TEXT + b" " * n])) for n in range(2)]
    pages.one_pass({}, "r")
    for digest in old:
        (root / digest).unlink()
    monkeypatch.setattr(pages, "MAX_NEW_FILES", 1, raising=False)
    for n in range(3):
        capture(named, pdf([TEXT + b"\n" * (n + 1)]), f"F{n}.bin")
    known = {}
    for _ in range(3):
        pages.one_pass(known, "r")
        assert len(list(out.glob("*.json"))) <= 2


@pytest.mark.parametrize(
    "answer",
    [b"", b"P6\n2 1\n255\n12345", b"P6\n2 1\n255\n1234567", b"P6\n9999 1\n255\n" + b"0" * 29997, b"\x89PNG\r\n\x1a\n", b"<svg/>"],
)  # fmt: skip
def test_only_exact_pixels_become_a_picture(answer):
    assert pages.pixels(answer) is None


def test_the_picture_holds_the_pixels():
    picture = pages.png(2, 1, b"abcdef")
    data = picture[picture.index(b"IDAT") + 4 :]
    assert zlib.decompressobj().decompress(data) == b"\0abcdef"


def test_a_process_that_hangs_or_writes_too_much_is_stopped(tmp_path, monkeypatch):
    document = tmp_path / "d"
    document.write_bytes(b"x")
    monkeypatch.setattr(pages, "PAGE_SECONDS", 1)
    assert pages.run(["sleep", "30"], document, 9) == (-1, b"", b"")
    code, out, _ = pages.run(["cat", "/dev/zero"], document, 9)
    assert code != 0 and len(out) <= pages.MAX_PPM
