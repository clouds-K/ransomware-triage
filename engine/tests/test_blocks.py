import os

import pytest

from triage.blocks import (
    MAX_SEGMENTS,
    Pattern,
    analyze_blocks,
    classify_pattern,
)
from triage.entropy import CHUNK_SIZE
from triage.safeio import UnsafeFileError

BS = 4096


def rnd(n_blocks):
    return os.urandom(BS * n_blocks)


def txt(n_blocks):
    return b"A" * (BS * n_blocks)


def write(tmp_path, data):
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def test_plain_data_is_low(tmp_path):
    profile = analyze_blocks(write(tmp_path, txt(64)))
    assert profile.pattern == Pattern.LOW
    assert profile.total_blocks == 64
    assert profile.high_blocks == 0


def test_random_data_is_fully_high(tmp_path):
    profile = analyze_blocks(write(tmp_path, rnd(64)))
    assert profile.pattern == Pattern.FULLY_HIGH
    assert profile.high_fraction == 1.0


def test_encrypted_head_with_plain_tail_is_high_prefix(tmp_path):
    profile = analyze_blocks(write(tmp_path, rnd(32) + txt(32)))
    assert profile.pattern == Pattern.HIGH_PREFIX
    assert profile.transitions == 1


def test_plain_head_with_encrypted_tail_is_high_suffix(tmp_path):
    profile = analyze_blocks(write(tmp_path, txt(32) + rnd(32)))
    assert profile.pattern == Pattern.HIGH_SUFFIX
    assert profile.transitions == 1


def test_alternating_blocks_are_intermittent(tmp_path):
    profile = analyze_blocks(write(tmp_path, (rnd(1) + txt(1)) * 10))
    assert profile.pattern == Pattern.INTERMITTENT
    assert profile.total_blocks == 20
    assert profile.high_blocks == 10
    assert profile.transitions == 19


def test_file_smaller_than_one_block_has_no_blocks(tmp_path):
    profile = analyze_blocks(write(tmp_path, b"A" * 100))
    assert profile.pattern == Pattern.NO_BLOCKS
    assert profile.total_blocks == 0


def test_trailing_partial_block_is_ignored(tmp_path):
    profile = analyze_blocks(write(tmp_path, rnd(2) + b"A" * 100))
    assert profile.total_blocks == 2
    assert profile.pattern == Pattern.FULLY_HIGH


def test_pattern_is_detected_across_chunk_boundary(tmp_path):
    # 300 blocs aléatoires (> 1 Mo) puis 100 blocs de texte
    profile = analyze_blocks(write(tmp_path, rnd(300) + txt(100)))
    assert profile.total_blocks == 400
    assert profile.high_blocks == 300
    assert profile.pattern == Pattern.HIGH_PREFIX


def test_segments_are_capped(tmp_path):
    profile = analyze_blocks(write(tmp_path, (rnd(1) + txt(1)) * 100))
    assert len(profile.segments) == MAX_SEGMENTS
    assert profile.segments_truncated is True
    assert profile.transitions == 199


@pytest.mark.parametrize("bad_size", [0, 100, CHUNK_SIZE + 1])
def test_invalid_block_size_is_rejected(tmp_path, bad_size):
    path = write(tmp_path, txt(4))
    with pytest.raises(ValueError):
        analyze_blocks(path, block_size=bad_size)


def test_directory_is_rejected(tmp_path):
    with pytest.raises(UnsafeFileError):
        analyze_blocks(tmp_path)


def test_classify_pattern_rules():
    assert classify_pattern(0, 0, 0, False) == Pattern.NO_BLOCKS
    assert classify_pattern(100, 100, 0, True) == Pattern.FULLY_HIGH
    assert classify_pattern(100, 96, 4, True) == Pattern.FULLY_HIGH
    assert classify_pattern(100, 0, 0, False) == Pattern.LOW
    assert classify_pattern(100, 5, 2, False) == Pattern.LOW
    assert classify_pattern(100, 50, 1, True) == Pattern.HIGH_PREFIX
    assert classify_pattern(100, 50, 1, False) == Pattern.HIGH_SUFFIX
    assert classify_pattern(100, 50, 5, True) == Pattern.INTERMITTENT


def test_high_fraction_of_empty_profile_is_zero(tmp_path):
    assert analyze_blocks(write(tmp_path, b"")).high_fraction == 0.0
