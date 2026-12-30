import hashlib
import json
import random

from triage.assessment import MIN_ASSESSABLE_BYTES, Verdict
from triage.blocks import DEFAULT_BLOCK_SIZE
from triage.calibration import (
    MIN_PARTIAL_BYTES,
    SCENARIOS,
    Outcome,
    Scenario,
    format_report,
    mutate_full,
    mutate_intermittent,
    mutate_prefix,
    outcome_of,
    report_to_dict,
    run_calibration,
    size_class,
)

BS = DEFAULT_BLOCK_SIZE


def pseudo_random(n, label="x"):
    """Octets déterministes à haute entropie (pas de flux aléatoire dans les tests)."""
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}:{counter}".encode()).digest()
        counter += 1
    return bytes(out[:n])


def make_corpus(folder):
    folder.mkdir()
    (folder / "notes.txt").write_bytes((b"Hello report text. " * 300)[:5000])
    csv_row = b"id,name,value\n1,alpha,10\n2,beta,20\n"
    (folder / "data.csv").write_bytes((csv_row * 2500)[:70_000])
    pdf_body = (b"Hello report text. " * 4000)[: 70_000 - 9]
    (folder / "report.pdf").write_bytes(b"%PDF-1.7\n" + pdf_body)
    (folder / "archive.zip").write_bytes(b"PK\x03\x04" + pseudo_random(70_000 - 4))
    return folder


def test_every_verdict_has_an_outcome():
    for verdict in Verdict:
        assert isinstance(outcome_of(verdict), Outcome)


def test_size_class_boundaries():
    assert size_class(0) == f"<{MIN_ASSESSABLE_BYTES} o"
    assert size_class(MIN_ASSESSABLE_BYTES - 1) == f"<{MIN_ASSESSABLE_BYTES} o"
    assert size_class(MIN_ASSESSABLE_BYTES) == "<64 Ko"
    assert size_class(MIN_PARTIAL_BYTES - 1) == "<64 Ko"
    assert size_class(MIN_PARTIAL_BYTES) == ">=64 Ko"


def test_healthy_corpus_has_no_false_alarms(tmp_path):
    report = run_calibration(make_corpus(tmp_path / "healthy"))
    assert report.healthy_total == 4
    assert sum(report.false_alarms.values()) == 0


def test_full_scenario_detects_everything_and_renamed_never_reassures(tmp_path):
    report = run_calibration(make_corpus(tmp_path / "healthy"))
    full = report.scenarios[Scenario.FULL]
    assert full.tested == 4
    assert full.outcomes[Outcome.DETECTED] == 4
    renamed = report.scenarios[Scenario.RENAMED]
    assert renamed.tested == 4
    assert renamed.outcomes[Outcome.REASSURED] == 0
    assert renamed.outcomes[Outcome.DETECTED] == 0
    assert renamed.outcomes[Outcome.UNKNOWN] == 4


def test_partial_scenarios_detect_text_like_files(tmp_path):
    report = run_calibration(make_corpus(tmp_path / "healthy"))
    prefix = report.scenarios[Scenario.PREFIX]
    intermittent = report.scenarios[Scenario.INTERMITTENT]
    # notes.txt (5000 octets) est trop petit pour les scénarios partiels.
    assert prefix.tested == 3
    assert intermittent.tested == 3
    assert prefix.outcomes[Outcome.DETECTED] >= 2
    assert intermittent.outcomes[Outcome.DETECTED] >= 1


def test_outcomes_add_up_in_every_scenario(tmp_path):
    report = run_calibration(make_corpus(tmp_path / "healthy"))
    for stats in report.scenarios.values():
        assert sum(stats.outcomes.values()) == stats.tested


def test_original_files_are_never_modified(tmp_path):
    folder = make_corpus(tmp_path / "healthy")
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    run_calibration(folder)
    after = {p.name: p.read_bytes() for p in folder.iterdir()}
    assert before == after


def test_same_seed_gives_identical_report(tmp_path):
    folder = make_corpus(tmp_path / "healthy")
    first = report_to_dict(run_calibration(folder, seed=7))
    second = report_to_dict(run_calibration(folder, seed=7))
    assert first == second


def test_report_never_contains_file_names(tmp_path):
    folder = make_corpus(tmp_path / "healthy")
    name = "acme-incident-evidence"
    (folder / f"{name}.docx").write_bytes(b"PK\x03\x04" + pseudo_random(5000))
    report = run_calibration(folder)
    text = format_report(report) + json.dumps(report_to_dict(report))
    assert name not in text


def test_oversized_files_are_skipped(tmp_path, monkeypatch):
    folder = make_corpus(tmp_path / "healthy")
    monkeypatch.setattr("triage.calibration.MAX_FILE_BYTES", 100)
    report = run_calibration(folder)
    assert report.healthy_total == 0
    assert report.skipped == 4


def test_every_scenario_is_declared():
    assert set(SCENARIOS) == set(Scenario)


def test_noise_depends_only_on_the_seed():
    data = b"A" * 5000
    assert mutate_full(data, random.Random(1)) == mutate_full(data, random.Random(1))
    assert mutate_full(data, random.Random(1)) != mutate_full(data, random.Random(2))


def test_mutators_keep_length():
    rng = random.Random(1)
    data = pseudo_random(70_000)
    for mutate in (mutate_full, mutate_prefix, mutate_intermittent):
        assert len(mutate(data, rng)) == len(data)


def test_mutate_prefix_keeps_the_header():
    data = b"%PDF-1.7\n" + b"A" * 70_000
    assert mutate_prefix(data, random.Random(1))[:16] == data[:16]


def test_mutate_intermittent_keeps_first_block_and_changes_second():
    data = b"A" * (BS * 8)
    out = mutate_intermittent(data, random.Random(1))
    assert out[:BS] == data[:BS]
    assert out[BS : 2 * BS] != data[BS : 2 * BS]


def test_files_already_flagged_when_healthy_are_excluded_from_scenarios(tmp_path):
    folder = make_corpus(tmp_path / "healthy")
    # Un journal sain mais anormal (blocs aléatoires) : le moteur le signale déjà.
    (folder / "weird.log").write_bytes((pseudo_random(BS, "a") + b"A" * BS) * 20)
    report = run_calibration(folder)
    assert report.healthy_total == 5
    assert sum(report.false_alarms.values()) == 1
    assert report.scenarios[Scenario.FULL].tested == 4
