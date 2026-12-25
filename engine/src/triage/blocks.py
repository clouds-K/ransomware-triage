"""Profil d'entropie bloc par bloc, pour repérer le chiffrement partiel.

Ce module produit un PROFIL, pas un verdict : un profil mixte (blocs à haute
et à basse entropie) peut venir d'un chiffrement partiel, mais aussi d'un
fichier sain contenant des données compressées (PDF avec images, exécutable
packé, archive...). Les seuils sont des valeurs de départ à calibrer.

Seuls les blocs complets sont mesurés : le dernier bloc incomplet est ignoré,
car l'entropie d'un petit échantillon est biaisée vers le bas.

BlockAnalyzer fonctionne en flux : on lui donne les morceaux d'un fichier au
fur et à mesure, ce qui permet de lire le fichier une seule fois.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from triage.entropy import CHUNK_SIZE, DEFAULT_MAX_BYTES, entropy_from_counts
from triage.safeio import UnsafeFileError, open_regular_file

DEFAULT_BLOCK_SIZE = 4096
MIN_BLOCK_SIZE = 256  # en dessous, l'entropie mesurée n'a plus de sens
MAX_SEGMENTS = 64  # nombre maximal de segments conservés dans le résultat

# Valeurs de départ. Sur 4096 octets, du hasard parfait mesure environ 7,95.
BLOCK_HIGH_THRESHOLD = 7.5
FULL_FRACTION = 0.95
LOW_FRACTION = 0.05


class Pattern(StrEnum):
    NO_BLOCKS = "no_blocks"
    LOW = "low"
    FULLY_HIGH = "fully_high"
    HIGH_PREFIX = "high_prefix"
    HIGH_SUFFIX = "high_suffix"
    INTERMITTENT = "intermittent"


@dataclass(frozen=True)
class Segment:
    start_block: int
    length: int
    high: bool


@dataclass(frozen=True)
class BlockProfile:
    block_size: int
    total_blocks: int
    high_blocks: int
    transitions: int
    pattern: Pattern
    segments: tuple[Segment, ...]
    segments_truncated: bool

    @property
    def high_fraction(self) -> float:
        if self.total_blocks == 0:
            return 0.0
        return self.high_blocks / self.total_blocks


def classify_pattern(total: int, high: int, transitions: int, starts_high: bool) -> Pattern:
    """Règles de décision, séparées de la lecture pour être testables seules."""
    if total == 0:
        return Pattern.NO_BLOCKS
    fraction = high / total
    if fraction >= FULL_FRACTION:
        return Pattern.FULLY_HIGH
    if fraction <= LOW_FRACTION:
        return Pattern.LOW
    if transitions == 1:
        return Pattern.HIGH_PREFIX if starts_high else Pattern.HIGH_SUFFIX
    return Pattern.INTERMITTENT


class _RunTracker:
    """Suit les séquences de blocs hauts/bas en continu, avec mémoire bornée."""

    def __init__(self) -> None:
        self.total = 0
        self.high = 0
        self.transitions = 0
        self.starts_high = False
        self.segments: list[Segment] = []
        self.truncated = False
        self._current: bool | None = None
        self._run_start = 0

    def add(self, is_high: bool) -> None:
        if self._current is None:
            self.starts_high = is_high
            self._current = is_high
            self._run_start = 0
        elif is_high != self._current:
            self._close_run()
            self.transitions += 1
            self._current = is_high
            self._run_start = self.total
        self.total += 1
        if is_high:
            self.high += 1

    def finish(self) -> None:
        if self._current is not None:
            self._close_run()

    def _close_run(self) -> None:
        if len(self.segments) < MAX_SEGMENTS:
            self.segments.append(
                Segment(self._run_start, self.total - self._run_start, bool(self._current))
            )
        else:
            self.truncated = True


class BlockAnalyzer:
    """Analyse en flux : feed() pour chaque morceau, puis result() une seule fois."""

    def __init__(self, block_size: int = DEFAULT_BLOCK_SIZE) -> None:
        if not MIN_BLOCK_SIZE <= block_size <= CHUNK_SIZE:
            raise ValueError("invalid block size")
        self._block_size = block_size
        self._tracker = _RunTracker()
        self._pending = b""
        self._finished = False

    def feed(self, chunk: bytes) -> None:
        if self._finished:
            raise RuntimeError("analyzer already finished")
        data = self._pending + chunk
        usable = len(data) - len(data) % self._block_size
        for offset in range(0, usable, self._block_size):
            counts = Counter(data[offset : offset + self._block_size])
            entropy = entropy_from_counts(counts.values(), self._block_size)
            self._tracker.add(entropy >= BLOCK_HIGH_THRESHOLD)
        self._pending = data[usable:]

    def result(self) -> BlockProfile:
        if not self._finished:
            self._tracker.finish()
            self._finished = True
        t = self._tracker
        return BlockProfile(
            block_size=self._block_size,
            total_blocks=t.total,
            high_blocks=t.high,
            transitions=t.transitions,
            pattern=classify_pattern(t.total, t.high, t.transitions, t.starts_high),
            segments=tuple(t.segments),
            segments_truncated=t.truncated,
        )


def analyze_blocks(
    path: str | Path,
    block_size: int = DEFAULT_BLOCK_SIZE,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> BlockProfile:
    """Mesure l'entropie de chaque bloc complet, en lecture par blocs de 1 Mo."""
    analyzer = BlockAnalyzer(block_size)
    total_bytes = 0
    try:
        with open_regular_file(path, max_bytes) as handle:
            while chunk := handle.read(CHUNK_SIZE):
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise UnsafeFileError("file exceeds maximum allowed size")
                analyzer.feed(chunk)
    except OSError as exc:
        raise UnsafeFileError("cannot read file") from exc
    return analyzer.result()
