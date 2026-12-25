"""Base de connaissances locale des échantillons connus (Module 1, partie B).

Cette base associe le SHA-256 d'un échantillon à une famille de ransomware et,
si elle existe, à une page officielle de déchiffreur gratuit.

Règles de sécurité :
- le fichier de base est une entrée NON FIABLE (il sera mis à jour depuis des
  sources externes) : taille limitée, structure validée strictement ;
- aucune exécution de code : JSON uniquement ;
- les URL doivent être en https (elles seront affichées dans l'interface) ;
- les messages d'erreur ne reproduisent jamais le contenu du fichier.

Important : un hash inconnu ne signifie PAS "fichier sain". Il signifie
seulement "absent de cette base".
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

SCHEMA_VERSION = 1
MAX_KB_BYTES = 50 * 1024 * 1024  # 50 Mo
MAX_ENTRIES = 1_000_000
MAX_FIELD_LEN = 200
MAX_URL_LEN = 500

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


class KnowledgeBaseError(Exception):
    """La base de connaissances est illisible ou invalide."""


class InvalidHashError(ValueError):
    """La valeur fournie n'est pas un SHA-256 valide."""


@dataclass(frozen=True)
class KnownSample:
    sha256: str
    family: str
    decryptor_url: str | None

    @property
    def decryptor_available(self) -> bool:
        return self.decryptor_url is not None


def normalize_sha256(value: str) -> str:
    """Retourne le SHA-256 en minuscules, ou lève InvalidHashError."""
    candidate = value.lower()
    if not _SHA256_RE.fullmatch(candidate):
        raise InvalidHashError("invalid sha256")
    return candidate


def _parse_decryptor_url(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > MAX_URL_LEN or not value.isprintable():
        raise KnowledgeBaseError("invalid decryptor url")
    try:
        parsed = urlparse(value)
    except ValueError as exc:
        raise KnowledgeBaseError("invalid decryptor url") from exc
    if parsed.scheme != "https" or not parsed.netloc:
        raise KnowledgeBaseError("decryptor url must use https")
    return value


def _parse_entry(raw: object) -> KnownSample:
    if not isinstance(raw, dict):
        raise KnowledgeBaseError("invalid entry")
    sha256 = raw.get("sha256")
    family = raw.get("family")
    if not isinstance(sha256, str) or not isinstance(family, str):
        raise KnowledgeBaseError("invalid entry fields")
    try:
        normalized = normalize_sha256(sha256)
    except InvalidHashError as exc:
        raise KnowledgeBaseError("invalid sha256 in entry") from exc
    if not family or len(family) > MAX_FIELD_LEN or not family.isprintable():
        raise KnowledgeBaseError("invalid family name")
    return KnownSample(
        sha256=normalized,
        family=family,
        decryptor_url=_parse_decryptor_url(raw.get("decryptor_url")),
    )


class KnowledgeBase:
    def __init__(self, samples: Iterable[KnownSample]) -> None:
        self._by_hash: dict[str, KnownSample] = {}
        for sample in samples:
            if sample.sha256 in self._by_hash:
                raise KnowledgeBaseError("duplicate sha256")
            self._by_hash[sample.sha256] = sample

    def __len__(self) -> int:
        return len(self._by_hash)

    def lookup(self, sha256: str) -> KnownSample | None:
        """Retourne l'échantillon connu, ou None (None ne veut pas dire "sain")."""
        return self._by_hash.get(normalize_sha256(sha256))


def load_knowledge_base(path: str | Path) -> KnowledgeBase:
    """Charge et valide strictement un fichier de base de connaissances."""
    p = Path(path)
    try:
        with p.open("rb") as handle:
            data = handle.read(MAX_KB_BYTES + 1)
    except OSError as exc:
        raise KnowledgeBaseError("cannot read knowledge base") from exc
    if len(data) > MAX_KB_BYTES:
        raise KnowledgeBaseError("knowledge base too large")

    try:
        document = json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise KnowledgeBaseError("invalid json") from exc

    if not isinstance(document, dict):
        raise KnowledgeBaseError("invalid document")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise KnowledgeBaseError("unsupported schema version")
    entries = document.get("samples")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise KnowledgeBaseError("invalid samples list")

    return KnowledgeBase(_parse_entry(entry) for entry in entries)
