"""Calcul de hashes pour la chaîne de preuve.

Le fichier analysé est considéré comme hostile : on ne l'exécute jamais et on
ne le charge jamais entièrement en mémoire. L'ouverture sûre est déléguée à
triage.safeio. Les messages d'erreur ne contiennent jamais le nom du fichier.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from triage.safeio import UnsafeFileError, open_regular_file

CHUNK_SIZE = 1024 * 1024  # lecture par blocs de 1 Mo
DEFAULT_MAX_BYTES = 10 * 1024**3  # 10 Go


class HashingError(Exception):
    """Le fichier ne peut pas être haché de façon sûre."""


@dataclass(frozen=True)
class FileHashes:
    sha256: str
    sha1: str
    md5: str
    size: int


def hash_file(path: str | Path, max_bytes: int = DEFAULT_MAX_BYTES) -> FileHashes:
    """Calcule SHA-256, SHA-1 et MD5 d'un fichier, en lecture par blocs."""
    try:
        handle = open_regular_file(path, max_bytes)
    except UnsafeFileError as exc:
        raise HashingError(str(exc)) from exc

    sha256 = hashlib.sha256()
    # SHA-1 et MD5 ne servent qu'à l'identification (bases de renseignement),
    # jamais à la sécurité. Le SHA-256 est la référence de la chaîne de preuve.
    sha1 = hashlib.sha1(usedforsecurity=False)
    md5 = hashlib.md5(usedforsecurity=False)

    total = 0
    try:
        with handle:
            while chunk := handle.read(CHUNK_SIZE):
                total += len(chunk)
                if total > max_bytes:
                    raise HashingError("file exceeds maximum allowed size")
                sha256.update(chunk)
                sha1.update(chunk)
                md5.update(chunk)
    except OSError as exc:
        raise HashingError("cannot read file") from exc

    return FileHashes(
        sha256=sha256.hexdigest(),
        sha1=sha1.hexdigest(),
        md5=md5.hexdigest(),
        size=total,
    )
