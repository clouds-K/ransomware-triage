"""Évaluation d'un fichier : signature + entropie + profil par blocs.

Principe de conception : jamais de verdict absolu. Chaque verdict est
accompagné de la liste des preuves qui l'ont produit, pour qu'un analyste
puisse les vérifier (une fausse certitude fait perdre du temps en pleine crise).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from triage.blocks import BlockAnalyzer, BlockProfile, Pattern
from triage.entropy import CHUNK_SIZE, DEFAULT_MAX_BYTES, entropy_from_counts
from triage.filetype import HEADER_SIZE, detect_kind, expected_kind, is_text_like
from triage.safeio import UnsafeFileError, open_regular_file

# Valeur de départ, à calibrer sur des données réelles.
HIGH_ENTROPY_THRESHOLD = 7.5

# Taille minimale pour conclure. Mesuré sur 3000 tirages de hasard parfait :
# 78 % des fichiers de 400 octets et 0,6 % de ceux de 512 octets tombent sous le
# seuil (donc seraient déclarés sains), contre 0 sur 3000 dès 600 octets.
# 1024 octets donne une marge d'environ 18 écarts-types.
# Si HIGH_ENTROPY_THRESHOLD change, revérifier cette valeur (un test la contrôle).
MIN_ASSESSABLE_BYTES = 1024

# Formats dont le contenu sain serait compressé de façon uniforme (une
# alternance de blocs y serait alors anormale). Hypothèse INVALIDÉE par la
# mesure pour ZIP/DOCX et JPEG (jeu de réglage), puis PNG (jeu réservé : deux
# PNG sains avaient 83 à 85 % de blocs hauts et étaient accusés à tort).
# Gzip, 7z et rar n'ont jamais été mesurés. Un format n'entre ici qu'après
# avoir été mesuré sur des fichiers sains réels.
UNIFORM_KINDS: frozenset[str] = frozenset()


class Verdict(StrEnum):
    HEADER_VALID = "header_valid"
    SUSPECTED_PARTIAL = "suspected_partial_encryption"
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
    blocks: BlockProfile
    evidence: tuple[str, ...]


def classify(
    entropy: float,
    size: int,
    detected: str | None,
    expected: str | None,
    blocks: BlockProfile,
    text_like: bool = False,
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
        suspicious = blocks.pattern == Pattern.HIGH_PREFIX or (
            blocks.pattern == Pattern.INTERMITTENT and detected in UNIFORM_KINDS
        )
        if suspicious:
            return Verdict.SUSPECTED_PARTIAL, (
                f"valid {detected} signature",
                note,
                f"{blocks.high_blocks} of {blocks.total_blocks} blocks of "
                f"{blocks.block_size} bytes are high entropy (pattern {blocks.pattern})",
                "header looks intact but content entropy is uneven: possible partial encryption",
                "a healthy file with mixed content can show the same profile: confirm",
            )
        return Verdict.HEADER_VALID, (
            f"valid {detected} signature",
            note,
            "no suspicious block pattern for this file type",
            "entropy cannot reveal tampering inside already-compressed content",
        )

    if size < MIN_ASSESSABLE_BYTES:
        return Verdict.INCONCLUSIVE, (
            f"file too small ({size} bytes) for a reliable entropy measurement",
            note,
            "a small file cannot be classified from entropy alone",
        )

    if text_like:
        if entropy >= HIGH_ENTROPY_THRESHOLD:
            return Verdict.LIKELY_ENCRYPTED, (
                "text-like extension but content looks random",
                note + " (high)",
            )
        if blocks.pattern not in (Pattern.LOW, Pattern.NO_BLOCKS):
            return Verdict.SUSPECTED_PARTIAL, (
                "text-like extension but some blocks look random",
                note,
                f"{blocks.high_blocks} of {blocks.total_blocks} blocks of "
                f"{blocks.block_size} bytes are high entropy (pattern {blocks.pattern})",
                "healthy text files normally contain no high-entropy blocks",
                "embedded binary data can produce the same profile: confirm",
            )
        return Verdict.LOW_ENTROPY, (
            "text-like extension",
            note,
            "no high-entropy blocks",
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

    if blocks.pattern not in (Pattern.LOW, Pattern.NO_BLOCKS):
        return Verdict.INCONCLUSIVE, (
            "no known signature and no expected type",
            note,
            f"{blocks.high_blocks} of {blocks.total_blocks} blocks of "
            f"{blocks.block_size} bytes are high entropy (pattern {blocks.pattern})",
            "mixed content: packed or compressed sections, or partial encryption",
        )

    return Verdict.LOW_ENTROPY, (
        "no known signature",
        note,
        "low entropy: unlikely to be fully encrypted",
    )


def analyze_file(path: str | Path, max_bytes: int = DEFAULT_MAX_BYTES) -> FileAssessment:
    """Lit le fichier UNE seule fois (en-tête, entropie, blocs), par morceaux."""
    p = Path(path)
    counts: Counter[int] = Counter()
    analyzer = BlockAnalyzer()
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
                analyzer.feed(chunk)
    except OSError as exc:
        raise UnsafeFileError("cannot read file") from exc

    entropy = entropy_from_counts(counts.values(), total)
    blocks = analyzer.result()
    detected = detect_kind(header)
    expected = expected_kind(p.name)
    verdict, evidence = classify(entropy, total, detected, expected, blocks, is_text_like(p.name))
    return FileAssessment(
        verdict=verdict,
        entropy=entropy,
        size=total,
        detected_kind=detected,
        expected_kind=expected,
        blocks=blocks,
        evidence=evidence,
    )
