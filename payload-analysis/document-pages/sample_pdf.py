"""Harmless PDF files, written by hand, for the tests and the smoke test."""

TEXT = b"BT /F1 40 Tf 60 400 Td (Report) Tj ET 0 0 1 rg 50 50 100 60 re f"


# Nothing of this one can be drawn, and poppler still answers with an empty page.
UNREADABLE = b"BT /F9 40 Tf (x) Tj ET"


def pdf(contents: list[bytes | None], rotate: int = 0, trailer: bytes = b"") -> bytes:
    """One page per entry: its drawing, or None for an entry that is no page."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    kids = []
    for content in contents:
        number = len(objects) + 1
        kids.append(b"%d 0 R" % number)
        if content is None:
            objects.append(b"null")
            continue
        objects.append(
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 600] /Rotate %d /Contents %d 0 R"
            b" /Resources << /Font << /F1 3 0 R >> >> >>" % (rotate, number + 1)
        )
        objects.append(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content))
    objects[1] = b"<< /Type /Pages /Count %d /Kids [%s] >>" % (len(kids), b" ".join(kids))
    out, places = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        places.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (number, body)
    table = b"".join(b"%010d 00000 n \n" % at for at in places)
    return out + b"xref\n0 %d\n0000000000 65535 f \n%strailer\n<< /Size %d /Root 1 0 R %s >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1, table, len(objects) + 1, trailer, len(out))  # fmt: skip
