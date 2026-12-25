import os

import pytest

from triage.assessment import Verdict, analyze_file
from triage.safeio import UnsafeFileError

TEXT = b"Hello report text. " * 500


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
