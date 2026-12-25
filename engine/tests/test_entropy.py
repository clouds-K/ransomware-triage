import os

import pytest

from triage.entropy import CHUNK_SIZE, entropy_of_bytes, file_entropy
from triage.safeio import UnsafeFileError


def test_empty_data_has_zero_entropy():
    assert entropy_of_bytes(b"") == 0.0


def test_single_repeated_byte_has_zero_entropy():
    assert entropy_of_bytes(b"A" * 1000) == pytest.approx(0.0)


def test_two_equally_frequent_bytes_give_one_bit():
    assert entropy_of_bytes(b"AB" * 500) == pytest.approx(1.0)


def test_all_256_values_equally_frequent_give_eight_bits():
    assert entropy_of_bytes(bytes(range(256)) * 4) == pytest.approx(8.0)


def test_plain_text_has_low_entropy():
    text = b"The quick brown fox jumps over the lazy dog. " * 200
    assert entropy_of_bytes(text) < 5.0


def test_random_data_has_high_entropy():
    assert entropy_of_bytes(os.urandom(1024 * 1024)) > 7.99


def test_file_entropy_across_chunk_boundary(tmp_path):
    data = b"A" * (CHUNK_SIZE + 1) + b"B" * (CHUNK_SIZE + 1)
    f = tmp_path / "two-symbols.bin"
    f.write_bytes(data)
    result = file_entropy(f)
    assert result.entropy == pytest.approx(1.0)
    assert result.size == len(data)


def test_file_entropy_of_random_file_is_high(tmp_path):
    f = tmp_path / "random.bin"
    f.write_bytes(os.urandom(1024 * 1024))
    assert file_entropy(f).entropy > 7.99


def test_directory_is_rejected(tmp_path):
    with pytest.raises(UnsafeFileError):
        file_entropy(tmp_path)


def test_file_over_max_size_is_rejected(tmp_path):
    f = tmp_path / "toolarge.bin"
    f.write_bytes(b"x" * 100)
    with pytest.raises(UnsafeFileError):
        file_entropy(f, max_bytes=50)
