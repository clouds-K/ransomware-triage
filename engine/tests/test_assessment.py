import base64
import os

import pytest

from triage.assessment import Verdict, analyze_file
from triage.blocks import Pattern
from triage.safeio import UnsafeFileError

TEXT = b"Hello report text. " * 500
BS = 4096


def rnd(n_blocks):
    return os.urandom(BS * n_blocks)


def txt(n_blocks):
    return b"A" * (BS * n_blocks)


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_valid_pdf_header_with_text_content(tmp_path):
    result = analyze_file(write(tmp_path, "report.pdf", b"%PDF-1.7\n" + TEXT))
    assert result.verdict == Verdict.HEADER_VALID
    assert result.detected_kind == "pdf"


def test_random_content_with_structured_extension_is_likely_encrypted(tmp_path):
    result = analyze_file(write(tmp_path, "report.docx", os.urandom(200_000)))
    assert result.verdict == Verdict.LIKELY_ENCRYPTED


def test_random_content_with_unknown_extension_is_inconclusive(tmp_path):
    result = analyze_file(write(tmp_path, "data.bin", os.urandom(200_000)))
    assert result.verdict == Verdict.INCONCLUSIVE


def test_plain_text_has_low_entropy_verdict(tmp_path):
    result = analyze_file(write(tmp_path, "notes.txt", TEXT))
    assert result.verdict == Verdict.LOW_ENTROPY


def test_healthy_compressed_container_is_not_flagged(tmp_path):
    data = b"PK\x03\x04" + os.urandom(100_000)
    result = analyze_file(write(tmp_path, "report.docx", data))
    assert result.verdict == Verdict.HEADER_VALID


def test_extension_signature_mismatch_is_inconclusive(tmp_path):
    result = analyze_file(write(tmp_path, "report.docx", b"%PDF-1.7\n" + TEXT))
    assert result.verdict == Verdict.INCONCLUSIVE


def test_empty_file_is_inconclusive(tmp_path):
    result = analyze_file(write(tmp_path, "empty.docx", b""))
    assert result.verdict == Verdict.INCONCLUSIVE


def test_evidence_does_not_contain_filename(tmp_path):
    name = "acme-incident-evidence.docx"
    result = analyze_file(write(tmp_path, name, os.urandom(50_000)))
    assert name not in " ".join(result.evidence)


def test_directory_is_rejected(tmp_path):
    with pytest.raises(UnsafeFileError):
        analyze_file(tmp_path)


def test_valid_zip_header_with_encrypted_head_is_suspected_partial(tmp_path):
    data = b"PK\x03\x04" + os.urandom(BS * 32 - 4) + txt(32)
    result = analyze_file(write(tmp_path, "archive.zip", data))
    assert result.verdict == Verdict.SUSPECTED_PARTIAL
    assert result.blocks.pattern == Pattern.HIGH_PREFIX


def test_intermittent_content_is_not_flagged_for_signature_types(tmp_path):
    # Aucun format à signature n'est validé comme "uniforme". Cas réel observé :
    # deux PNG sains avec 83 à 85 % de blocs hauts étaient accusés à tort.
    for name, header in (("a.gz", b"\x1f\x8b\x08"), ("b.png", b"\x89PNG\r\n\x1a\n")):
        data = header + os.urandom(BS - len(header)) + txt(1) + (rnd(1) + txt(1)) * 9
        result = analyze_file(write(tmp_path, name, data))
        assert result.blocks.pattern == Pattern.INTERMITTENT
        assert result.verdict == Verdict.HEADER_VALID


def test_mixed_docx_is_not_flagged(tmp_path):
    # Cas observé à la calibration : un .docx sain peut contenir des entrées
    # non compressées, donc un profil mixte.
    data = b"PK\x03\x04" + os.urandom(BS - 4) + txt(1) + (rnd(1) + txt(1)) * 9
    result = analyze_file(write(tmp_path, "report.docx", data))
    assert result.blocks.pattern == Pattern.INTERMITTENT
    assert result.verdict == Verdict.HEADER_VALID


def test_mixed_pdf_is_not_flagged(tmp_path):
    data = b"%PDF-1.7\n" + os.urandom(BS - 9) + txt(1) + (rnd(1) + txt(1)) * 9
    result = analyze_file(write(tmp_path, "report.pdf", data))
    assert result.blocks.pattern == Pattern.INTERMITTENT
    assert result.verdict == Verdict.HEADER_VALID


def test_zip_with_plain_head_and_high_tail_is_not_flagged(tmp_path):
    data = b"PK\x03\x04" + b"A" * (BS * 32 - 4) + rnd(32)
    result = analyze_file(write(tmp_path, "archive.zip", data))
    assert result.blocks.pattern == Pattern.HIGH_SUFFIX
    assert result.verdict == Verdict.HEADER_VALID


def test_random_content_in_text_file_is_likely_encrypted(tmp_path):
    result = analyze_file(write(tmp_path, "notes.txt", os.urandom(200_000)))
    assert result.verdict == Verdict.LIKELY_ENCRYPTED


def test_random_content_in_jfif_file_is_likely_encrypted(tmp_path):
    result = analyze_file(write(tmp_path, "photo.jfif", os.urandom(200_000)))
    assert result.verdict == Verdict.LIKELY_ENCRYPTED


def test_text_file_with_encrypted_head_is_suspected_partial(tmp_path):
    result = analyze_file(write(tmp_path, "data.csv", rnd(32) + txt(32)))
    assert result.blocks.pattern == Pattern.HIGH_PREFIX
    assert result.verdict == Verdict.SUSPECTED_PARTIAL


def test_text_file_with_intermittent_content_is_suspected_partial(tmp_path):
    result = analyze_file(write(tmp_path, "app.log", (rnd(1) + txt(1)) * 10))
    assert result.blocks.pattern == Pattern.INTERMITTENT
    assert result.verdict == Verdict.SUSPECTED_PARTIAL


def test_base64_blob_in_text_file_is_not_flagged(tmp_path):
    # Le base64 plafonne à 6 bits/octet : ce n'est pas du chiffrement.
    data = base64.b64encode(os.urandom(150_000))
    result = analyze_file(write(tmp_path, "blob.json", data))
    assert result.verdict == Verdict.LOW_ENTROPY
