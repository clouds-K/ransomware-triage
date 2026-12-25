"""Ouverture sûre de fichiers non fiables.

Point d'entrée unique pour lire un fichier fourni par un utilisateur :
tout correctif de sécurité sur l'ouverture se fait ici, une seule fois.
Les messages d'erreur ne contiennent jamais le nom ni le chemin du fichier.
"""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path


class UnsafeFileError(Exception):
    """Le fichier ne peut pas être lu de façon sûre."""


def open_regular_file(path: str | Path, max_bytes: int) -> io.BufferedReader:
    """Ouvre en lecture binaire un fichier ordinaire, ou lève UnsafeFileError."""
    p = Path(path)

    # 1. Contrôle préalable, sans suivre les liens symboliques.
    try:
        before = p.lstat()
    except OSError as exc:
        raise UnsafeFileError("cannot access file") from exc
    if not stat.S_ISREG(before.st_mode):
        raise UnsafeFileError("not a regular file")
    if before.st_size > max_bytes:
        raise UnsafeFileError("file exceeds maximum allowed size")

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
        raise UnsafeFileError("cannot open file") from exc

    # 3. On vérifie le fichier DÉJÀ OUVERT : c'est bien celui contrôlé en 1.
    try:
        opened = os.fstat(fd)
        same_file = (opened.st_dev, opened.st_ino) == (before.st_dev, before.st_ino)
        if not stat.S_ISREG(opened.st_mode) or not same_file:
            raise UnsafeFileError("file changed while being opened")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
