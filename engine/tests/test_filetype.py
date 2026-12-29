from triage.filetype import detect_kind, expected_kind, is_text_like

KNOWN_HEADERS = {
    "pdf": b"%PDF-1.7\n",
    "zip": b"PK\x03\x04\x14\x00",
    "png": b"\x89PNG\r\n\x1a\n\x00\x00",
    "jpeg": b"\xff\xd8\xff\xe0\x00\x10",
    "gif": b"GIF89a\x01\x00",
    "ole2": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00",
    "gzip": b"\x1f\x8b\x08\x00",
    "7z": b"7z\xbc\xaf\x27\x1c\x00\x04",
    "rar": b"Rar!\x1a\x07\x00",
    "sqlite": b"SQLite format 3\x00",
}


def test_detects_known_signatures():
    for kind, header in KNOWN_HEADERS.items():
        assert detect_kind(header) == kind


def test_unknown_or_empty_header_returns_none():
    assert detect_kind(b"hello world") is None
    assert detect_kind(b"") is None


def test_expected_kind_from_extension():
    assert expected_kind("report.docx") == "zip"
    assert expected_kind("REPORT.PDF") == "pdf"
    assert expected_kind("data.locked") is None
    assert expected_kind("noextension") is None


def test_jfif_is_expected_to_be_jpeg():
    assert expected_kind("photo.jfif") == "jpeg"


def test_is_text_like():
    assert is_text_like("notes.TXT")
    assert is_text_like("data.csv")
    assert not is_text_like("report.docx")
    assert not is_text_like("noextension")
