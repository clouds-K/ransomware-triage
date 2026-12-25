"""Évaluation d'un fichier : signature + entropie, avec preuves explicites.

Principe de conception : jamais de verdict absolu. Chaque verdict est
accompagné de la liste des preuves qui l'ont produit, pour qu'un analyste
puisse les vérifier (une fausse certitude fait perdre du temps en pleine crise).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from triage.entropy import CHUNK_SIZE, DEFAULT_MAX_BYTES, entropy_from_counts
from triage.filetype import HEADER_SIZE, detect_kind, expected_kind
from triage.safeio import UnsafeFileError, open_regular_file

# Valeur de départ, à calibrer sur des données réelles.
HIGH_ENTROPY_THRESHOLD = 7.5


class Verdict(StrEnum):
    HEADER_VALID = "header_valid"
    LIKELY_ENCRYPTED = "likely_encrypted"
    INCONCLUSIVE = "inconclusive"
    LOW_ENTROPY = "low_entropy"


@dataclass(frozen=True)
class FileAssessment:
    verdict: Verdict
    entropy: float
    size: int
    detected_kind: str | None
    expected_kind: str | None
    evidence: tuple[str, ...]


def classify(
    entropy: float, size: int, detected: str | None, expected: str | None
) -> tuple[Verdict, tuple[str, ...]]:
    """Règles de décision, séparées de la lecture pour être testables seules."""
    note = f"entropy {entropy:.2f} bits/byte"

    if size == 0:
        return Verdict.INCONCLUSIVE, ("file is empty",)

    if detected is not None and expected is not None and detected != expected:
        return Verdict.INCONCLUSIVE, (
            f"extension suggests {expected} but signature is {detected}",
            note,
        )

    if detected is not None:
        return Verdict.HEADER_VALID, (
            f"valid {detected} signature",
            note,
            "a valid header does not rule out partial encryption of the content",
        )

    high = entropy >= HIGH_ENTROPY_THRESHOLD

    if expected is not None:
        if high:
            return Verdict.LIKELY_ENCRYPTED, (
                f"extension suggests {expected} but no valid signature found",
                note + " (high)",
            )
        return Verdict.INCONCLUSIVE, (
            f"extension suggests {expected} but no valid signature found",
            note,
            "file may be damaged, truncated or have an altered header",
        )

    if high:
        return Verdict.INCONCLUSIVE, (
            "no known signature and no expected type",
            note + " (high)",
            "could be encrypted data or an unsupported compressed format",
        )

    return Verdict.LOW_ENTROPY, (
        "no known signature",
        note,
        "low entropy: unlikely to be fully encrypted",
    )


def analyze_file(path: str | Path, max_bytes: int = DEFAULT_MAX_BYTES) -> FileAssessment:
    """Lit le fichier UNE seule fois (en-tête + entropie), par blocs."""
    p = Path(path)
    counts: Counter[int] = Counter()
    total = 0
    header = b""
    try:
        with open_regular_file(p, max_bytes) as handle:
            while chunk := handle.read(CHUNK_SIZE):
                if total == 0:
                    header = chunk[:HEADER_SIZE]
                total += len(chunk)
                if total > max_bytes:
                    raise UnsafeFileError("file exceeds maximum allowed size")
                counts.update(chunk)
    except OSError as exc:
        raise UnsafeFileError("cannot read file") from exc

    entropy = entropy_from_counts(counts.values(), total)
    detected = detect_kind(header)
    expected = expected_kind(p.name)
    verdict, evidence = classify(entropy, total, detected, expected)
    return FileAssessment(
        verdict=verdict,
        entropy=entropy,
        size=total,
        detected_kind=detected,
        expected_kind=expected,
        evidence=evidence,
    )
