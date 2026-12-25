"""Mesure de l'entropie de Shannon (en bits par octet, de 0 à 8).

Attention : une entropie élevée n'est PAS une preuve de chiffrement. Les
fichiers compressés (zip, docx, xlsx, jpg, mp4...) ont aussi une entropie
proche de 8. Cette mesure doit être combinée avec le type attendu du fichier.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from triage.safeio import UnsafeFileError, open_regular_file

CHUNK_SIZE = 1024 * 1024  # lecture par blocs de 1 Mo
DEFAULT_MAX_BYTES = 10 * 1024**3  # 10 Go


@dataclass(frozen=True)
class EntropyResult:
    entropy: float  # bits par octet, entre 0.0 et 8.0
    size: int


def _entropy_from_counts(counts: Iterable[int], total: int) -> float:
    if total == 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def entropy_of_bytes(data: bytes) -> float:
    """Entropie de Shannon d'une suite d'octets déjà en mémoire."""
    return _entropy_from_counts(Counter(data).values(), len(data))


def file_entropy(path: str | Path, max_bytes: int = DEFAULT_MAX_BYTES) -> EntropyResult:
    """Entropie d'un fichier, en lecture par blocs (jamais tout en mémoire)."""
    counts: Counter[int] = Counter()
    total = 0
    try:
        with open_regular_file(path, max_bytes) as handle:
            while chunk := handle.read(CHUNK_SIZE):
                total += len(chunk)
                if total > max_bytes:
                    raise UnsafeFileError("file exceeds maximum allowed size")
                counts.update(chunk)
    except OSError as exc:
        raise UnsafeFileError("cannot read file") from exc
    return EntropyResult(entropy=_entropy_from_counts(counts.values(), total), size=total)
