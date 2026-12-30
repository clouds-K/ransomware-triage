"""Banc d'essai du moteur (outil de développement, pas une fonction du produit).

Pour chaque fichier sain d'un dossier, fabrique en mémoire des versions
"chiffrées" simulées (octets pseudo-aléatoires), les écrit dans un dossier
temporaire, les passe dans le moteur et compte les résultats.

Garanties :
- les fichiers d'origine ne sont jamais modifiés (ouverture en lecture seule) ;
- les résultats sont reproductibles : tout le hasard dérive d'une graine ;
- le rapport ne contient jamais de nom de fichier, seulement extension et taille.

Limites assumées :
- remplacer des octets par du hasard simule l'effet statistique d'un chiffrement,
  pas un vrai ransomware ;
- sauf dans le scénario "renamed", l'extension d'origine est conservée, ce qui
  flatte le moteur.

Trois issues possibles pour un fichier simulé :
- DETECTED : le moteur signale un chiffrement (voulu) ;
- UNKNOWN : le moteur répond "inconclusif" (acceptable : il ne rassure pas) ;
- REASSURED : le moteur répond "sain" (GRAVE : c'est la mesure à minimiser).
"""

from __future__ import annotations

import hashlib
import os
import random
import tempfile
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from triage.assessment import MIN_ASSESSABLE_BYTES, FileAssessment, Verdict, analyze_file
from triage.blocks import DEFAULT_BLOCK_SIZE
from triage.safeio import UnsafeFileError, open_regular_file

DEFAULT_SEED = 1234
HEADER_KEEP = 16
MIN_PARTIAL_BYTES = 64 * 1024
MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_FILES = 10_000
MAX_SUFFIX_LEN = 16
RENAMED_SUFFIX = ".locked"
SMALL_SAMPLE = 100  # en dessous, les chiffres sont indicatifs seulement
BS = DEFAULT_BLOCK_SIZE

Mutator = Callable[[bytes, random.Random], bytes]


class Outcome(StrEnum):
    DETECTED = "detected"
    UNKNOWN = "unknown"
    REASSURED = "reassured"


# Table explicite : si un nouveau verdict est ajouté au moteur sans être classé
# ici, le banc d'essai échoue bruyamment au lieu de le compter comme "inconnu".
_OUTCOME_BY_VERDICT: dict[Verdict, Outcome] = {
    Verdict.LIKELY_ENCRYPTED: Outcome.DETECTED,
    Verdict.SUSPECTED_PARTIAL: Outcome.DETECTED,
    Verdict.INCONCLUSIVE: Outcome.UNKNOWN,
    Verdict.HEADER_VALID: Outcome.REASSURED,
    Verdict.LOW_ENTROPY: Outcome.REASSURED,
}


def outcome_of(verdict: Verdict) -> Outcome:
    return _OUTCOME_BY_VERDICT[verdict]


class Scenario(StrEnum):
    FULL = "full"
    RENAMED = "renamed"
    PREFIX = "prefix"
    INTERMITTENT = "intermittent"


def _noise(rng: random.Random, n: int) -> bytes:
    # Données de test reproductibles, volontairement non cryptographiques.
    return rng.randbytes(n)


def mutate_full(data: bytes, rng: random.Random) -> bytes:
    """Tout le contenu remplacé par du bruit."""
    return _noise(rng, len(data))


def mutate_prefix(data: bytes, rng: random.Random) -> bytes:
    """Les 30 % de début remplacés par du bruit, en-tête de 16 octets conservé."""
    end = max(HEADER_KEEP, int(len(data) * 0.3))
    return data[:HEADER_KEEP] + _noise(rng, end - HEADER_KEEP) + data[end:]


def mutate_intermittent(data: bytes, rng: random.Random) -> bytes:
    """Un bloc de 4 Ko sur deux remplacé par du bruit, premier bloc conservé."""
    out = bytearray(data)
    for start in range(BS, len(out) - BS + 1, 2 * BS):
        out[start : start + BS] = _noise(rng, BS)
    return bytes(out)


@dataclass(frozen=True)
class ScenarioSpec:
    mutate: Mutator
    min_bytes: int
    suffix: str | None  # None : l'extension d'origine est conservée


SCENARIOS: dict[Scenario, ScenarioSpec] = {
    Scenario.FULL: ScenarioSpec(mutate_full, 0, None),
    Scenario.RENAMED: ScenarioSpec(mutate_full, 0, RENAMED_SUFFIX),
    Scenario.PREFIX: ScenarioSpec(mutate_prefix, MIN_PARTIAL_BYTES, None),
    Scenario.INTERMITTENT: ScenarioSpec(mutate_intermittent, MIN_PARTIAL_BYTES, None),
}


@dataclass
class ScenarioStats:
    tested: int = 0
    outcomes: Counter[Outcome] = field(default_factory=Counter)
    reassured: Counter[str] = field(default_factory=Counter)
    unknown: Counter[str] = field(default_factory=Counter)


@dataclass
class CalibrationReport:
    scenarios: dict[Scenario, ScenarioStats]
    seed: int
    healthy_total: int = 0
    skipped: int = 0
    healthy_verdicts: Counter[Verdict] = field(default_factory=Counter)
    false_alarms: Counter[str] = field(default_factory=Counter)


def size_class(size: int) -> str:
    if size < MIN_ASSESSABLE_BYTES:
        return f"<{MIN_ASSESSABLE_BYTES} o"
    if size < MIN_PARTIAL_BYTES:
        return "<64 Ko"
    return ">=64 Ko"


def _safe_suffix(path: Path) -> str:
    """Extension en minuscules, ou "" si elle est trop longue ou inhabituelle."""
    suffix = path.suffix.lower()
    if len(suffix) > MAX_SUFFIX_LEN or not suffix.isascii() or not suffix.isprintable():
        return ""
    return suffix


def _case_label(ext: str, size: int, verdict: Verdict) -> str:
    return f"{ext or '(none)'} {size_class(size)} -> {verdict}"


def _iter_files(folder: Path) -> Iterator[Path]:
    """Parcourt le dossier dans un ordre stable, sans suivre les liens symboliques."""
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames.sort()
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _assess_bytes(data: bytes, suffix: str, workdir: Path) -> FileAssessment:
    target = workdir / f"sample{suffix}"
    target.write_bytes(data)
    try:
        return analyze_file(target)
    finally:
        target.unlink()


def _process_file(path: Path, seed: int, workdir: Path, report: CalibrationReport) -> None:
    try:
        with open_regular_file(path, MAX_FILE_BYTES) as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
        healthy = analyze_file(path, max_bytes=MAX_FILE_BYTES)
    except (OSError, UnsafeFileError):
        report.skipped += 1
        return
    if len(data) > MAX_FILE_BYTES:
        report.skipped += 1
        return

    ext = _safe_suffix(path)
    report.healthy_total += 1
    report.healthy_verdicts[healthy.verdict] += 1
    if outcome_of(healthy.verdict) is Outcome.DETECTED:
        report.false_alarms[_case_label(ext, len(data), healthy.verdict)] += 1
        # Déjà signalé à l'état sain : une simulation ne pourrait pas prouver
        # qu'elle a été détectée, donc ce fichier n'entre pas dans les scénarios.
        return

    digest = hashlib.sha256(data).hexdigest()
    for scenario, spec in SCENARIOS.items():
        if len(data) < spec.min_bytes:
            continue
        # Le hasard dépend de la graine, du contenu et du scénario, jamais de
        # l'ordre de parcours : le même dossier donne toujours le même rapport.
        rng = random.Random(f"{seed}:{digest}:{scenario.value}")
        suffix = ext if spec.suffix is None else spec.suffix
        result = _assess_bytes(spec.mutate(data, rng), suffix, workdir)

        stats = report.scenarios[scenario]
        stats.tested += 1
        outcome = outcome_of(result.verdict)
        stats.outcomes[outcome] += 1
        label = _case_label(ext, len(data), result.verdict)
        if outcome is Outcome.REASSURED:
            stats.reassured[label] += 1
        elif outcome is Outcome.UNKNOWN:
            stats.unknown[label] += 1


def run_calibration(
    folder: Path, seed: int = DEFAULT_SEED, max_files: int = MAX_FILES
) -> CalibrationReport:
    """Passe tous les fichiers sains d'un dossier dans chaque scénario simulé."""
    report = CalibrationReport(scenarios={s: ScenarioStats() for s in Scenario}, seed=seed)
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        for seen, path in enumerate(_iter_files(folder)):
            if seen >= max_files:
                break
            _process_file(path, seed, workdir, report)
    return report


def format_report(report: CalibrationReport) -> str:
    lines = [
        f"Fichiers sains analysés : {report.healthy_total} (ignorés : {report.skipped})"
        f" | graine : {report.seed}",
    ]
    if report.healthy_total < SMALL_SAMPLE:
        lines.append(
            f"ATTENTION : moins de {SMALL_SAMPLE} fichiers, résultats indicatifs seulement."
        )
    verdicts = ", ".join(f"{v}: {n}" for v, n in sorted(report.healthy_verdicts.items()))
    lines.append(f"Verdicts sur fichiers sains : {verdicts or '(aucun)'}")
    lines.append(f"Fausses alertes (sains signalés) : {sum(report.false_alarms.values())}")
    for label, n in sorted(report.false_alarms.items()):
        lines.append(f"  {n} x {label}")

    lines.append("")
    lines.append("Scénarios simulés : détecté / inconclusif / FAUSSEMENT RASSURANT")
    lines.append("(la troisième colonne est la plus grave : le moteur dit 'sain' à tort)")
    for scenario, stats in report.scenarios.items():
        o = stats.outcomes
        lines.append(
            f"  {scenario.value:13s} sur {stats.tested:3d} : "
            f"{o[Outcome.DETECTED]:3d} / {o[Outcome.UNKNOWN]:3d} / {o[Outcome.REASSURED]:3d}"
        )
        for label, n in sorted(stats.reassured.items()):
            lines.append(f"      rassuré à tort : {n} x {label}")
    return "\n".join(lines)


def report_to_dict(report: CalibrationReport) -> dict[str, object]:
    return {
        "seed": report.seed,
        "healthy_total": report.healthy_total,
        "skipped": report.skipped,
        "healthy_verdicts": {v.value: n for v, n in report.healthy_verdicts.items()},
        "false_alarms": dict(report.false_alarms),
        "scenarios": {
            s.value: {
                "tested": st.tested,
                "outcomes": {o.value: n for o, n in st.outcomes.items()},
                "reassured": dict(st.reassured),
                "unknown": dict(st.unknown),
            }
            for s, st in report.scenarios.items()
        },
    }
