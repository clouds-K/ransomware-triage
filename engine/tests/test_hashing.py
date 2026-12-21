import hashlib

import pytest

from triage.hashing import CHUNK_SIZE, HashingError, hash_file


def test_known_vector_abc(tmp_path):
    f = tmp_path / "abc.bin"
    f.write_bytes(b"abc")
    result = hash_file(f)
    assert result.sha256 == ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assert result.sha1 == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert result.md5 == "900150983cd24fb0d6963f7d28e17f72"
    assert result.size == 3


def test_empty_file(tmp_path):
    f = tmp_path / "empty.bin"
    f.write_bytes(b"")
    result = hash_file(f)
    assert result.sha256 == ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert result.size == 0


def test_file_larger_than_one_chunk(tmp_path):
    data = b"A" * (CHUNK_SIZE * 2 + 5)
    f = tmp_path / "big.bin"
    f.write_bytes(data)
    result = hash_file(f)
    assert result.sha256 == hashlib.sha256(data).hexdigest()
    assert result.size == len(data)


def test_directory_is_rejected(tmp_path):
    with pytest.raises(HashingError):
        hash_file(tmp_path)


def test_missing_file_is_rejected(tmp_path):
    with pytest.raises(HashingError):
        hash_file(tmp_path / "does-not-exist.bin")


def test_file_over_max_size_is_rejected(tmp_path):
    f = tmp_path / "toolarge.bin"
    f.write_bytes(b"x" * 100)
    with pytest.raises(HashingError):
        hash_file(f, max_bytes=50)


def test_symlink_is_rejected(tmp_path):
    target = tmp_path / "real.bin"
    target.write_bytes(b"data")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available on this system")
    with pytest.raises(HashingError):
        hash_file(link)


def test_error_message_does_not_leak_filename(tmp_path):
    sensitive_filename = "client-secret-name.bin"
    with pytest.raises(HashingError) as excinfo:
        hash_file(tmp_path / sensitive_filename)
    assert sensitive_filename not in str(excinfo.value)
