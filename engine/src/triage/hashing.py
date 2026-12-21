"""Calcul de hashes pour la chaîne de preuve.

Le fichier analysé est considéré comme hostile : on ne l'exécute jamais,
on ne le charge jamais entièrement en mémoire, et on refuse tout ce qui
n'est pas un fichier ordinaire. Les messages d'erreur ne contiennent jamais
le nom ni le chemin du fichier (contrôlés par l'utilisateur).
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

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
    p = Path(path)

    # 1. Contrôle préalable, sans suivre les liens symboliques.
    try:
        before = p.lstat()
    except OSError as exc:
        raise HashingError("cannot access file") from exc
    if not stat.S_ISREG(before.st_mode):
        raise HashingError("not a regular file")
    if before.st_size > max_bytes:
        raise HashingError("file exceeds maximum allowed size")

    # 2. Ouverture bas niveau. Les options absentes sur Windows valent 0.
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)  # refuse un lien symbolique
        | getattr(os, "O_NONBLOCK", 0)  # n'attend pas sur un tube (FIFO)
    )
    try:
        fd = os.open(p, flags)
    except OSError as exc:
        raise HashingError("cannot open file") from exc

    # 3. On vérifie le fichier DÉJÀ OUVERT : c'est bien celui contrôlé en 1.
    try:
        opened = os.fstat(fd)
        same_file = (opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino)
        if not stat.S_ISREG(opened.st_mode) or not same_file:
            raise HashingError("file changed while being opened")
        handle = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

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
