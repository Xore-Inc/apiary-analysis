#!/usr/bin/env python3
"""Still pictures of the pages of captured PDF files (APIARY-4726).

Every PDF below the payload roots gets one PNG per page, <sha256>-<page>.png, and
<sha256>.json, which says for every page what became of it. It is written last and
names the checksum of every picture. Nothing is
opened in a viewer: poppler's pdftoppm draws one page per process, as nobody,
without capabilities, with limits on time, memory and output. It runs no
script and fetches nothing, and the container has no way out either.

What the drawing process writes is never passed on as it is. This program reads
it as plain pixels of a known size and writes the PNG itself.

A page keeps its number in the document whatever happens to the others:
rendered, incomplete (drawn, but the renderer reported faults in it), blank,
failed or skipped (behind a limit). poppler draws a page it cannot read as an
empty one and reports success, so a page without a mark is blank only when
nothing was reported. It also leaves out entries of a damaged page tree, which
moves the later pages up; the manifest then says order_certain false. A
document is complete, partial, encrypted or failed. Its files go when the last copy of the document
is gone from the payload roots.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import shutil
import signal
import struct
import subprocess
import tempfile
import time
import zlib
from datetime import UTC, datetime
from pathlib import Path
from stat import S_ISREG

ROOTS = [Path(v) for v in os.getenv("PAGES_PAYLOAD_ROOTS", "").split(":") if v]
# Folders whose files are not named by a checksum (what Zeek cuts out of traffic).
ANY_NAME_ROOTS = [Path(v) for v in os.getenv("PAGES_ANY_NAME_ROOTS", "").split(":") if v]
OUT = Path(os.getenv("PAGES_OUT", "/pages"))
INTERVAL = max(60, int(os.getenv("PAGES_INTERVAL", "300")))

# A change here draws every document again.
POLICY = 1
# The newest documents only, so that nobody can fill the disk with uploads.
MAX_DOCUMENTS = 200
# Files read for the first time in one round; the rest follow in the next ones.
MAX_NEW_FILES = 1000
MAX_INPUT = 64 << 20
MAX_PAGES = 20
MAX_DOCUMENT_OUTPUT = 20 << 20
LONG_SIDE = 1400
PAGE_SECONDS = 20
DOCUMENT_SECONDS = 120
MEMORY = 1 << 30
NOBODY = 65534

HASH_NAME = re.compile(r"[0-9a-fA-F]{32,64}")
# A fault in the document. Other reports (fonts, warnings) say nothing about it.
FAULT = re.compile(rb"^(?:Syntax Error|Internal Error|I/O Error|Unimplemented Feature)", re.M)
# What poppler reports when the list of pages itself is damaged.
PAGE_TREE = re.compile(rb"Kids? object|[Pp]ages? (?:tree|object|count)|create page")
MAX_PPM = LONG_SIDE * LONG_SIDE * 3 + 64


def limits() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (PAGE_SECONDS, PAGE_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_PPM, MAX_PPM))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))


def drop() -> dict:
    """Who draws: nobody, when this runs as root as it does in its container."""
    return {"user": NOBODY, "group": NOBODY, "extra_groups": []} if os.geteuid() == 0 else {}


def sweep() -> None:
    """Ends whatever a drawing process left running: nobody runs nothing else in this container."""
    if os.geteuid() != 0:
        return
    for _ in range(50):
        found = False
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            try:
                if entry.stat().st_uid == NOBODY:
                    os.kill(int(entry.name), signal.SIGKILL)
                    found = True
            except OSError:
                pass
        try:  # this program is process 1: what it ended has to be collected here
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        except ChildProcessError:
            pass
        if not found:
            return
        time.sleep(0.02)


def run(command: list[str], document: Path, seconds: float) -> tuple[int, bytes, bytes]:
    """The command over the document on its standard input: exit code, output, reports."""
    try:
        return _run(command, document, seconds)
    finally:
        sweep()


def _run(command: list[str], document: Path, seconds: float) -> tuple[int, bytes, bytes]:
    with (
        document.open("rb") as source,
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
    ):
        try:
            done = subprocess.run(
                command,
                stdin=source,
                stdout=out,
                stderr=err,
                timeout=max(1.0, min(seconds, PAGE_SECONDS)),
                check=False,
                preexec_fn=limits,
                cwd="/",
                env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C.UTF-8"},
                **drop(),
            )
        except subprocess.TimeoutExpired:
            return -1, b"", b""
        out.seek(0)
        err.seek(0)
        return done.returncode, out.read(MAX_PPM + 1), err.read(64 << 10)


def pixels(ppm: bytes) -> tuple[int, int, bytes] | None:
    """Width, height and RGB bytes of a binary PPM, or None when it is not exactly one."""
    head = re.match(rb"P6\n(\d{1,5}) (\d{1,5})\n255\n", ppm)
    if not head:
        return None
    width, height = int(head[1]), int(head[2])
    body = ppm[head.end() :]
    if not (0 < width <= LONG_SIDE and 0 < height <= LONG_SIDE) or len(body) != width * height * 3:
        return None
    return width, height, body


def png(width: int, height: int, rgb: bytes) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    row = width * 3
    lines = b"".join(b"\0" + rgb[y * row : (y + 1) * row] for y in range(height))
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(lines, 6))
        + chunk(b"IEND", b"")
    )


def page_count(document: Path) -> tuple[str, int]:
    """("", pages), or why there are none: encrypted or failed."""
    code, out, _ = run(["pdfinfo", "-"], document, PAGE_SECONDS)
    found = re.search(rb"^Pages:\s+(\d{1,9})$", out, re.M)
    if code == 0 and found and int(found[1]) > 0:
        return "", int(found[1])
    # pdfinfo says the same for a wrong password and for a broken file, so the
    # file is asked: an encrypted one names its encryption in the trailer.
    data = document.read_bytes()
    return ("encrypted" if code == 1 and b"/Encrypt" in data else "failed"), 0


def draw(digest: str, document: Path, folder: Path) -> dict:
    """Writes the pages into folder; the manifest without what names the document."""
    state, total = page_count(document)
    if state:
        return {"state": state, "pages_total": 0, "order_certain": True, "pages": []}
    pages, written, certain, end = [], 0, True, time.monotonic() + DOCUMENT_SECONDS
    for number in range(1, min(total, MAX_PAGES) + 1):
        left = end - time.monotonic()
        if left <= 0 or written >= MAX_DOCUMENT_OUTPUT:
            pages.append({"page": number, "state": "skipped"})
            continue
        code, out, reports = run(
            ["pdftoppm", "-f", str(number), "-l", str(number), "-scale-to", str(LONG_SIDE), "-"],
            document,
            left,
        )
        faults = FAULT.search(reports)
        certain = certain and not PAGE_TREE.search(reports)
        read = pixels(out) if code == 0 else None
        empty = read is not None and read[2] == read[2][:3] * (read[0] * read[1])
        if read is None or (empty and faults):
            pages.append({"page": number, "state": "failed"})
            continue
        width, height, rgb = read
        picture = png(width, height, rgb)
        if written + len(picture) > MAX_DOCUMENT_OUTPUT:
            pages.append({"page": number, "state": "skipped"})
            continue
        written += len(picture)
        (folder / f"{digest}-{number}.png").write_bytes(picture)
        pages.append(
            {
                "page": number,
                "state": "blank" if empty else "incomplete" if faults else "rendered",
                "width": width,
                "height": height,
                "bytes": len(picture),
                "sha256": hashlib.sha256(picture).hexdigest(),
            }
        )
    whole = sum(page["state"] in ("rendered", "blank") for page in pages)
    state = (
        "complete"
        if whole == total and certain
        else "partial"
        if any("bytes" in page for page in pages)
        else "failed"
    )
    return {"state": state, "pages_total": total, "order_certain": certain, "pages": pages}


def renderer() -> str:
    done = subprocess.run(["pdftoppm", "-v"], capture_output=True, text=True, check=False)
    found = re.search(r"pdftoppm version (\S{1,20})", done.stderr + done.stdout)
    return f"poppler {found[1]}" if found else "poppler"


def is_pdf(path: Path) -> bool:
    with path.open("rb") as handle:
        return b"%PDF-" in handle.read(1024)


def candidates() -> list[tuple[os.stat_result, Path]]:
    """Every file below the roots that may be a document, the newest first."""
    found = []

    def unreadable(error: OSError) -> None:
        raise error

    for root, any_name in [(r, False) for r in ROOTS] + [(r, True) for r in ANY_NAME_ROOTS]:
        for folder, _, names in os.walk(root, onerror=unreadable):
            for name in names:
                path = Path(folder) / name
                if not (any_name or HASH_NAME.fullmatch(name)):
                    continue
                try:
                    stat = path.lstat()
                except FileNotFoundError:  # pruned since it was listed
                    continue
                if S_ISREG(stat.st_mode):
                    found.append((stat, path))
    return sorted(found, key=lambda item: (item[0].st_mtime_ns, item[1]), reverse=True)


def documents(known: dict) -> tuple[dict[str, Path], bool] | None:
    """Every PDF below the roots by its SHA-256, the newest first, and whether
    files are left to read. None when a root could not be read: then nothing
    may be taken for deleted."""
    seen, out, new, unread = {}, {}, 0, False
    try:
        for stat, path in candidates():
            key = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
            if key not in known:
                if new >= MAX_NEW_FILES:
                    unread = True
                    continue
                new += 1
                try:
                    pdf = 0 < stat.st_size <= MAX_INPUT and is_pdf(path)
                    known[key] = hashlib.sha256(path.read_bytes()).hexdigest() if pdf else ""
                except FileNotFoundError:
                    continue
            digest = seen[key] = known[key]
            if digest and (digest in out or len(out) < MAX_DOCUMENTS):
                out.setdefault(digest, path)
    except OSError as error:
        print(f"payload roots: {type(error).__name__}, nothing is removed this time", flush=True)
        return None
    # While files are unread, what is known of the others is kept.
    if not unread:
        known.clear()
    known.update(seen)
    return out, unread


def current(digest: str, drawn_by: str) -> bool:
    try:
        manifest = json.loads((OUT / f"{digest}.json").read_text())
    except (OSError, ValueError):
        return False
    return manifest.get("policy") == POLICY and manifest.get("renderer") == drawn_by


def remove(digest: str) -> None:
    (OUT / f"{digest}.json").unlink(missing_ok=True)
    for picture in OUT.glob(f"{digest}-*.png"):
        picture.unlink()


def render(digest: str, document: Path, drawn_by: str) -> None:
    """Draws beside the final place; the manifest moves there last."""
    with tempfile.TemporaryDirectory(prefix=".new-", dir=OUT) as name:
        folder = Path(name)
        manifest = {
            "version": 1,
            "policy": POLICY,
            "sha256": digest,
            "renderer": drawn_by,
            "rendered_at": datetime.now(UTC).isoformat(timespec="seconds"),
            **draw(digest, document, folder),
        }
        pictures = list(folder.iterdir())
        last = folder / f"{digest}.json"
        last.write_text(json.dumps(manifest))
        remove(digest)
        for path in (*pictures, last):
            path.chmod(0o644)
            path.rename(OUT / path.name)
    print(f"{digest[:16]}: {manifest['state']}, {len(manifest['pages'])} pages", flush=True)


def drawn_at(digest: str) -> float:
    try:
        return (OUT / f"{digest}.json").stat().st_mtime
    except OSError:
        return 0.0


def one_pass(known: dict, drawn_by: str) -> None:
    found = documents(known)
    if found is None:
        return
    wanted, unread = found
    gone = {path.name[:64] for path in OUT.iterdir() if path.is_file()} - set(wanted)
    if unread:
        # A file not read yet may be the source of a picture: keep the newest,
        # as far as the limit on documents leaves room.
        gone = sorted(gone, key=drawn_at, reverse=True)[max(0, MAX_DOCUMENTS - len(wanted)) :]
    for digest in gone:
        remove(digest)
    for digest, document in wanted.items():
        if not current(digest, drawn_by):
            try:
                render(digest, document, drawn_by)
            except OSError as error:
                print(f"{digest[:16]}: {type(error).__name__}", flush=True)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    OUT.chmod(0o755)  # what draws must never write here
    # What an interrupted run left half drawn.
    for left in OUT.glob(".new-*"):
        shutil.rmtree(left, ignore_errors=True)
    drawn_by, known = renderer(), {}
    while True:
        one_pass(known, drawn_by)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
