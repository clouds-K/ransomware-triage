import hashlib
import json

import pytest

from triage.families import (
    InvalidHashError,
    KnowledgeBaseError,
    load_knowledge_base,
)
from triage.hashing import hash_file

# Données de test clairement fausses : le hash de textes que nous inventons.
SAMPLE_A = hashlib.sha256(b"fake-sample-A").hexdigest()
SAMPLE_B = hashlib.sha256(b"fake-sample-B").hexdigest()
GOOD_URL = "https://example.com/decryptor"


def write_kb(tmp_path, samples, schema_version=1):
    path = tmp_path / "kb.json"
    document = {"schema_version": schema_version, "samples": samples}
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_known_sample_is_found(tmp_path):
    kb = load_knowledge_base(
        write_kb(
            tmp_path,
            [{"sha256": SAMPLE_A, "family": "FakeLocker", "decryptor_url": GOOD_URL}],
        )
    )
    found = kb.lookup(SAMPLE_A)
    assert found is not None
    assert found.family == "FakeLocker"
    assert found.decryptor_available is True
    assert found.decryptor_url == GOOD_URL


def test_unknown_sample_returns_none(tmp_path):
    kb = load_knowledge_base(write_kb(tmp_path, [{"sha256": SAMPLE_A, "family": "FakeLocker"}]))
    assert kb.lookup(SAMPLE_B) is None


def test_sample_without_decryptor(tmp_path):
    kb = load_knowledge_base(write_kb(tmp_path, [{"sha256": SAMPLE_A, "family": "FakeLocker"}]))
    found = kb.lookup(SAMPLE_A)
    assert found is not None
    assert found.decryptor_available is False


def test_lookup_is_case_insensitive(tmp_path):
    kb = load_knowledge_base(write_kb(tmp_path, [{"sha256": SAMPLE_A, "family": "FakeLocker"}]))
    assert kb.lookup(SAMPLE_A.upper()) is not None


def test_invalid_hash_is_rejected_on_lookup(tmp_path):
    kb = load_knowledge_base(write_kb(tmp_path, []))
    for bad in ["", "abc", "g" * 64, "a" * 63, SAMPLE_A + "\n"]:
        with pytest.raises(InvalidHashError):
            kb.lookup(bad)


@pytest.mark.parametrize(
    "bad_url",
    ["http://example.com/tool", "javascript:alert(1)", "ftp://example.com/tool"],
)
def test_non_https_url_is_rejected(tmp_path, bad_url):
    path = write_kb(
        tmp_path,
        [{"sha256": SAMPLE_A, "family": "FakeLocker", "decryptor_url": bad_url}],
    )
    with pytest.raises(KnowledgeBaseError):
        load_knowledge_base(path)


def test_duplicate_hash_is_rejected(tmp_path):
    path = write_kb(
        tmp_path,
        [
            {"sha256": SAMPLE_A, "family": "FakeLocker"},
            {"sha256": SAMPLE_A, "family": "OtherLocker"},
        ],
    )
    with pytest.raises(KnowledgeBaseError):
        load_knowledge_base(path)


def test_wrong_schema_version_is_rejected(tmp_path):
    path = write_kb(tmp_path, [], schema_version=99)
    with pytest.raises(KnowledgeBaseError):
        load_knowledge_base(path)


def test_control_characters_in_family_are_rejected(tmp_path):
    path = write_kb(tmp_path, [{"sha256": SAMPLE_A, "family": "Fake\nINJECTED LOG LINE"}])
    with pytest.raises(KnowledgeBaseError):
        load_knowledge_base(path)


def test_malformed_json_is_rejected(tmp_path):
    path = tmp_path / "kb.json"
    path.write_text("{ this is not json", encoding="utf-8")
    with pytest.raises(KnowledgeBaseError):
        load_knowledge_base(path)


def test_oversized_knowledge_base_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr("triage.families.MAX_KB_BYTES", 10)
    path = write_kb(tmp_path, [{"sha256": SAMPLE_A, "family": "FakeLocker"}])
    with pytest.raises(KnowledgeBaseError):
        load_knowledge_base(path)


def test_hash_a_file_then_identify_it(tmp_path):
    sample = tmp_path / "suspect.bin"
    sample.write_bytes(b"fake-sample-A")
    kb = load_knowledge_base(write_kb(tmp_path, [{"sha256": SAMPLE_A, "family": "FakeLocker"}]))
    found = kb.lookup(hash_file(sample).sha256)
    assert found is not None
    assert found.family == "FakeLocker"
