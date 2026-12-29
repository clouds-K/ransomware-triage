import hashlib

from triage.assessment import Verdict, analyze_file

BS = 4096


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


def test_unknown_type_with_encrypted_head_is_inconclusive_not_reassuring(tmp_path):
    data = pseudo_random(BS * 32, "head") + b"\x00" * (BS * 32)
    result = analyze_file(write(tmp_path, "data.bin", data))
    assert result.verdict == Verdict.INCONCLUSIVE


def test_unknown_type_with_intermittent_blocks_is_inconclusive(tmp_path):
    data = (pseudo_random(BS, "block") + b"\x00" * BS) * 16
    result = analyze_file(write(tmp_path, "data.bin", data))
    assert result.verdict == Verdict.INCONCLUSIVE


def test_unknown_type_with_uniform_low_content_stays_low_entropy(tmp_path):
    result = analyze_file(write(tmp_path, "data.bin", b"\x00" * (BS * 16)))
    assert result.verdict == Verdict.LOW_ENTROPY
