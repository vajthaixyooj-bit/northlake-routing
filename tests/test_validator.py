"""Tests for scripts/validator.py (the RPKI validator).

Most tests write tiny fake CSV files into a temporary folder (pytest's
tmp_path). The rest use the demonstration fixture with its intentional
problems (tests/fixtures/demo_with_problems/). No test reads the clean
configuration in data/, so a pull request that changes data/ is judged only
by the validator step, not by the tests.
"""

import csv
import ipaddress
from pathlib import Path

import pytest

import validator
from validator import INVALID, NOT_FOUND, TOO_LONG, VALID, WRONG_ORIGIN, Announcement, Roa

DEMO_DIR = Path(__file__).resolve().parent / "fixtures" / "demo_with_problems"

ROA_HEADINGS = ["roa_id", "customer_name", "prefix", "origin_asn", "max_length"]
ANNOUNCEMENT_HEADINGS = ["announcement_id", "customer_name", "prefix", "origin_asn"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def roa(roa_id, prefix, origin_asn, max_length):
    return Roa(roa_id, ipaddress.ip_network(prefix), origin_asn, max_length)


def announcement(prefix, origin_asn, announcement_id="A1"):
    return Announcement(announcement_id, "Test Customer", ipaddress.ip_network(prefix), origin_asn)


def write_csv(path, headings, rows):
    with open(path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(headings)
        writer.writerows(rows)
    return path


def run_validator(tmp_path, roa_rows, announcement_rows):
    """Write the two CSV files and run the validator. Returns the exit code."""
    roas = write_csv(tmp_path / "roas.csv", ROA_HEADINGS, roa_rows)
    anns = write_csv(tmp_path / "announcements.csv", ANNOUNCEMENT_HEADINGS, announcement_rows)
    return validator.main(["--roas", str(roas), "--announcements", str(anns)])


GOOD_ROAS = [
    ["R1", "Test", "192.0.2.0/24", "64512", "24"],
    ["R2", "Test", "2001:db8::/32", "64513", "48"],
]


# ---------------------------------------------------------------------------
# Valid announcements
# ---------------------------------------------------------------------------

def test_exact_match_is_valid():
    outcome = validator.validate(announcement("192.0.2.0/24", 64512), [roa("R1", "192.0.2.0/24", 64512, 24)])
    assert outcome.result == VALID
    assert outcome.reasons == ["Matches ROA R1."]


def test_smaller_piece_within_max_length_is_valid():
    outcome = validator.validate(announcement("2001:db8:5::/48", 64513), [roa("R2", "2001:db8::/32", 64513, 48)])
    assert outcome.result == VALID


# ---------------------------------------------------------------------------
# Wrong origin AS
# ---------------------------------------------------------------------------

def test_wrong_origin_as_is_invalid():
    outcome = validator.validate(announcement("192.0.2.0/24", 64999), [roa("R1", "192.0.2.0/24", 64512, 24)])
    assert outcome.result == INVALID
    assert outcome.problem_kinds == {WRONG_ORIGIN}
    assert "announced by AS64999, but the ROA only allows AS64512" in outcome.reasons[0]


def test_as0_roa_never_matches():
    outcome = validator.validate(announcement("192.0.2.0/24", 64512), [roa("R1", "192.0.2.0/24", 0, 24)])
    assert outcome.result == INVALID
    assert "AS0" in outcome.reasons[0]


# ---------------------------------------------------------------------------
# Invalid prefix length
# ---------------------------------------------------------------------------

def test_ipv4_prefix_longer_than_max_length_is_invalid():
    outcome = validator.validate(announcement("192.0.2.0/25", 64512), [roa("R1", "192.0.2.0/24", 64512, 24)])
    assert outcome.result == INVALID
    assert outcome.problem_kinds == {TOO_LONG}
    assert "prefix length /25 is longer than the ROA max length /24" in outcome.reasons[0]


def test_ipv6_prefix_longer_than_max_length_is_invalid():
    outcome = validator.validate(announcement("2001:db8:5::/56", 64513), [roa("R2", "2001:db8::/32", 64513, 48)])
    assert outcome.result == INVALID
    assert outcome.problem_kinds == {TOO_LONG}


def test_wrong_origin_and_too_long_both_reported():
    outcome = validator.validate(announcement("192.0.2.0/25", 64999), [roa("R1", "192.0.2.0/24", 64512, 24)])
    assert outcome.result == INVALID
    assert outcome.problem_kinds == {WRONG_ORIGIN, TOO_LONG}


# ---------------------------------------------------------------------------
# Missing ROA records (Not Found)
# ---------------------------------------------------------------------------

def test_no_covering_roa_is_not_found():
    outcome = validator.validate(announcement("198.51.100.0/24", 64512), [roa("R1", "192.0.2.0/24", 64512, 24)])
    assert outcome.result == NOT_FOUND


def test_no_roas_at_all_is_not_found():
    assert validator.validate(announcement("192.0.2.0/24", 64512), []).result == NOT_FOUND


def test_bigger_block_than_roa_is_not_covered():
    # A /23 is bigger than the /24 ROA, so the ROA does not cover it.
    outcome = validator.validate(announcement("192.0.2.0/23", 64512), [roa("R1", "192.0.2.0/24", 64512, 24)])
    assert outcome.result == NOT_FOUND


def test_ipv4_roa_does_not_cover_ipv6_announcement():
    outcome = validator.validate(announcement("2001:db8::/32", 64512), [roa("R1", "192.0.2.0/24", 64512, 24)])
    assert outcome.result == NOT_FOUND


# ---------------------------------------------------------------------------
# Multiple covering ROAs
# ---------------------------------------------------------------------------

def test_valid_if_any_covering_roa_matches_even_when_it_is_last():
    roas = [
        roa("R1", "192.0.2.0/24", 64512, 24),   # covers, but wrong AS and too short
        roa("R2", "192.0.2.0/24", 64513, 26),   # covers and matches
    ]
    outcome = validator.validate(announcement("192.0.2.0/26", 64513), roas)
    assert outcome.result == VALID
    assert outcome.reasons == ["Matches ROA R2."]


def test_invalid_lists_a_reason_for_every_covering_roa():
    roas = [
        roa("R1", "192.0.2.0/24", 64512, 24),
        roa("R2", "192.0.2.0/24", 64513, 26),
        roa("R3", "198.51.100.0/24", 64512, 24),  # does not cover, so no reason for it
    ]
    outcome = validator.validate(announcement("192.0.2.0/27", 64512), roas)
    assert outcome.result == INVALID
    assert len(outcome.reasons) == 2
    assert outcome.reasons[0].startswith("ROA R1")
    assert outcome.reasons[1].startswith("ROA R2")


# ---------------------------------------------------------------------------
# Exit codes and reading the files
# ---------------------------------------------------------------------------

def test_exit_code_0_when_everything_is_valid(tmp_path, capsys):
    code = run_validator(tmp_path, GOOD_ROAS, [["A1", "Test", "192.0.2.0/24", "64512"]])
    assert code == 0
    assert "Result: PASS" in capsys.readouterr().out


def test_exit_code_1_when_an_announcement_is_invalid(tmp_path, capsys):
    code = run_validator(tmp_path, GOOD_ROAS, [
        ["A1", "Test", "192.0.2.0/24", "64512"],
        ["A2", "Test", "192.0.2.0/24", "64999"],
    ])
    assert code == 1
    out = capsys.readouterr().out
    assert "INVALID announcements (1)" in out
    assert "Result: FAIL - 1 invalid" in out


def test_not_found_alone_does_not_fail(tmp_path):
    code = run_validator(tmp_path, GOOD_ROAS, [["A1", "Test", "203.0.113.0/24", "64512"]])
    assert code == 0


def test_expected_result_column_is_ignored(tmp_path):
    # The file "claims" this wrong-origin announcement is Valid. The validator
    # must work out the real answer (Invalid) itself.
    roas = write_csv(tmp_path / "roas.csv", ROA_HEADINGS, GOOD_ROAS)
    anns = write_csv(tmp_path / "announcements.csv",
                     ANNOUNCEMENT_HEADINGS + ["expected_rpki_result"],
                     [["A1", "Test", "192.0.2.0/24", "64999", "Valid"]])
    assert validator.main(["--roas", str(roas), "--announcements", str(anns)]) == 1


def test_missing_file_gives_exit_code_2(tmp_path, capsys):
    roas = write_csv(tmp_path / "roas.csv", ROA_HEADINGS, GOOD_ROAS)
    code = validator.main(["--roas", str(roas), "--announcements", str(tmp_path / "nope.csv")])
    assert code == 2
    assert "File not found" in capsys.readouterr().out


@pytest.mark.parametrize("bad_row, message", [
    (["A1", "Test", "192.0.2.999/24", "64512"], "not a valid IP prefix"),
    (["A1", "Test", "192.0.2.1/24", "64512"], "not a valid IP prefix"),     # host bits set
    (["A1", "Test", "192.0.2.0/24", "sixty"], "not a whole number"),
    (["A1", "Test", "192.0.2.0/24", "-5"], "must be between"),
])
def test_bad_announcement_row_gives_exit_code_2(tmp_path, capsys, bad_row, message):
    assert run_validator(tmp_path, GOOD_ROAS, [bad_row]) == 2
    assert message in capsys.readouterr().out


def test_roa_max_length_shorter_than_prefix_gives_exit_code_2(tmp_path, capsys):
    code = run_validator(tmp_path, [["R1", "Test", "192.0.2.0/24", "64512", "20"]],
                         [["A1", "Test", "192.0.2.0/24", "64512"]])
    assert code == 2
    assert "max_length 20 must be between 24 and 32" in capsys.readouterr().out


def test_missing_column_gives_exit_code_2(tmp_path, capsys):
    roas = write_csv(tmp_path / "roas.csv", ["roa_id", "prefix", "origin_asn"], [["R1", "192.0.2.0/24", "64512"]])
    anns = write_csv(tmp_path / "announcements.csv", ANNOUNCEMENT_HEADINGS, [["A1", "Test", "192.0.2.0/24", "64512"]])
    assert validator.main(["--roas", str(roas), "--announcements", str(anns)]) == 2
    assert "missing column(s): max_length" in capsys.readouterr().out


def test_data_dir_option_finds_both_files(tmp_path):
    write_csv(tmp_path / "roas.csv", ROA_HEADINGS, GOOD_ROAS)
    write_csv(tmp_path / "announcements.csv", ANNOUNCEMENT_HEADINGS, [["A1", "Test", "192.0.2.0/24", "64512"]])
    assert validator.main(["--data-dir", str(tmp_path)]) == 0


# ---------------------------------------------------------------------------
# The demonstration fixture (the original data with intentional problems)
# ---------------------------------------------------------------------------

def test_demo_fixture_gives_160_valid_and_40_invalid(capsys):
    roas = validator.load_roas(DEMO_DIR / "roas.csv")
    announcements = validator.load_announcements(DEMO_DIR / "announcements.csv")
    results = [validator.validate(a, roas).result for a in announcements]
    assert len(announcements) == 200
    assert results.count(VALID) == 160
    assert results.count(INVALID) == 40
    assert results.count(NOT_FOUND) == 0
    assert validator.main(["--data-dir", str(DEMO_DIR)]) == 1
    assert "Result: FAIL - 40 invalid announcement(s) found" in capsys.readouterr().out


def test_demo_fixture_results_match_expected_column():
    # Only the TEST reads the expected column, to double-check the validator.
    roas = validator.load_roas(DEMO_DIR / "roas.csv")
    with open(DEMO_DIR / "announcements.csv", newline="", encoding="utf-8") as csv_file:
        rows = list(csv.DictReader(csv_file))
    for row in rows:
        outcome = validator.validate(announcement(row["prefix"], int(row["origin_asn"])), roas)
        assert outcome.result == row["expected_rpki_result"], row["announcement_id"]
