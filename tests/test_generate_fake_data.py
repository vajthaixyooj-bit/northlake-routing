"""Tests for scripts/generate_fake_data.py.

Everything is written to a temporary folder (pytest's tmp_path), so these
tests never change data/ or the demonstration fixture.
"""

from pathlib import Path

import generate_fake_data as gen
import security_checks
import validator

DEMO_DIR = Path(__file__).resolve().parent / "fixtures" / "demo_with_problems"


def test_clean_mode_makes_data_with_no_problems(tmp_path):
    assert gen.main(["clean", "--output", str(tmp_path)]) == 0
    assert not (tmp_path / "planted_problems.csv").exists()
    assert validator.main(["--data-dir", str(tmp_path)]) == 0
    assert security_checks.main(["--data-dir", str(tmp_path)]) == 0


def test_demo_mode_recreates_the_demonstration_fixture_exactly(tmp_path):
    assert gen.main(["demo", "--output", str(tmp_path)]) == 0
    fixture_files = sorted(p.name for p in DEMO_DIR.glob("*.csv"))
    assert fixture_files == sorted(p.name for p in tmp_path.glob("*.csv"))
    for name in fixture_files:
        assert (tmp_path / name).read_bytes() == (DEMO_DIR / name).read_bytes(), name


def test_existing_files_are_not_replaced_without_force(tmp_path, capsys):
    (tmp_path / "roas.csv").write_text("my own edits\n", encoding="utf-8")
    assert gen.main(["clean", "--output", str(tmp_path)]) == 1
    assert (tmp_path / "roas.csv").read_text(encoding="utf-8") == "my own edits\n"
    assert "Add --force" in capsys.readouterr().out


def test_force_replaces_existing_files(tmp_path):
    (tmp_path / "roas.csv").write_text("my own edits\n", encoding="utf-8")
    assert gen.main(["clean", "--output", str(tmp_path), "--force"]) == 0
    assert (tmp_path / "roas.csv").read_text(encoding="utf-8").startswith("roa_id,")
