"""Détection du type d'un fichier à partir de ses premiers octets (signature).

Le nom de fichier est fourni par l'utilisateur : seule l'extension est utilisée,
et uniquement pour la comparer à une table fixe. Ni le nom ni le contenu du
fichier ne sont jamais recopiés dans un résultat.
"""

from __future__ import annotations

from pathlib import PurePath

HEADER_SIZE = 16  # nombre d'octets lus pour détecter la signature

# (type, signature). Le premier qui correspond l'emporte.
SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("pdf", b"%PDF-"),
    ("zip", b"PK\x03\x04"),
    ("zip", b"PK\x05\x06"),  # archive ZIP vide
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("jpeg", b"\xff\xd8\xff"),
    ("gif", b"GIF87a"),
    ("gif", b"GIF89a"),
    ("ole2", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),  # anciens .doc/.xls/.ppt
    ("gzip", b"\x1f\x8b\x08"),
    ("7z", b"7z\xbc\xaf\x27\x1c"),
    ("rar", b"Rar!\x1a\x07"),
    ("sqlite", b"SQLite format 3\x00"),
)

# Type attendu selon l'extension. Les formats Office modernes sont des ZIP.
EXPECTED_BY_EXTENSION: dict[str, str] = {
    ".pdf": "pdf",
    ".docx": "zip",
    ".xlsx": "zip",
    ".pptx": "zip",
    ".zip": "zip",
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".jfif": "jpeg",
    ".jpe": "jpeg",
    ".gif": "gif",
    ".doc": "ole2",
    ".xls": "ole2",
    ".ppt": "ole2",
    ".gz": "gzip",
    ".7z": "7z",
    ".rar": "rar",
    ".sqlite": "sqlite",
}


def detect_kind(header: bytes) -> str | None:
    """Retourne le type détecté d'après les premiers octets, ou None."""
    for kind, signature in SIGNATURES:
        if header.startswith(signature):
            return kind
    return None


def expected_kind(filename: str) -> str | None:
    """Type attendu d'après l'extension, ou None si elle est inconnue."""
    return EXPECTED_BY_EXTENSION.get(PurePath(filename).suffix.lower())


TEXT_EXTENSIONS = frozenset(
    {
        ".txt", ".csv", ".tsv", ".log", ".md", ".json", ".xml", ".html", ".htm",
        ".py", ".js", ".css", ".ini", ".cfg", ".yaml", ".yml", ".sql",
        ".bat", ".ps1", ".sh",
    }
)  # fmt: skip


def is_text_like(filename: str) -> bool:
    """Vrai si l'extension indique un fichier texte."""
    return PurePath(filename).suffix.lower() in TEXT_EXTENSIONS
