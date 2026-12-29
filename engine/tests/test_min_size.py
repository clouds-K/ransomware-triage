import hashlib

import pytest

from triage.assessment import HIGH_ENTROPY_THRESHOLD, MIN_ASSESSABLE_BYTES, Verdict, analyze_file
from triage.entropy import entropy_of_bytes


def pseudo_random(n, label):
    """Octets déterministes à haute entropie (aucun flux aléatoire dans les tests)."""
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:n])


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_minimum_size_is_consistent_with_the_entropy_threshold():
    # Du hasard parfait de la taille minimale doit toujours dépasser le seuil.
    # Si ce test échoue, la taille minimale ou le seuil a été changé sans
    # revérifier l'autre : relancer la mesure avant de modifier le test.
    for i in range(300):
        data = pseudo_random(MIN_ASSESSABLE_BYTES, f"sample{i}")
        assert entropy_of_bytes(data) >= HIGH_ENTROPY_THRESHOLD


@pytest.mark.parametrize("size", [1, 100, 300, MIN_ASSESSABLE_BYTES - 1])
def test_files_below_the_minimum_are_inconclusive(tmp_path, size):
    for name in ("note.txt", "photo.jfif", "data.bin", "noext"):
        result = analyze_file(write(tmp_path, name, pseudo_random(size, "small")))
        assert result.verdict == Verdict.INCONCLUSIVE


@pytest.mark.parametrize("name", ["note.txt", "photo.jfif", "report.docx"])
def test_random_file_at_the_minimum_size_is_flagged(tmp_path, name):
    data = pseudo_random(MIN_ASSESSABLE_BYTES, "flagged")
    result = analyze_file(write(tmp_path, name, data))
    assert result.verdict == Verdict.LIKELY_ENCRYPTED


def test_tiny_file_with_valid_signature_keeps_its_verdict(tmp_path):
    result = analyze_file(write(tmp_path, "tiny.pdf", b"%PDF-1.7\nhi"))
    assert result.verdict == Verdict.HEADER_VALID
