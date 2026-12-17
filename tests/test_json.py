import json
from pathlib import Path

import pytest

from torblock.cli import jsonexport


# Set of sample IPs to test json encoding/decoding with
@pytest.fixture
def sample_ips() -> set[str]:
    return {"100.42.29.161", "102.211.56.103", "103.109.101.105", "96.44.167.216"}


# Test jsonexport() with the sample_ips() fixture set
def test_jsonexport(tmp_path: Path, sample_ips: set[str]) -> None:
    output_path = tmp_path / "ips.json"

    with open(output_path, mode="w", encoding="ascii") as output_file:
        jsonexport(sample_ips, output_file, False)

    assert output_path.exists()

    with open(output_path, encoding="ascii") as output_file:
        raw_text = output_path.read_text(encoding="ascii")

    # Verify trailing newline
    assert raw_text.endswith("\n")
    # Verify human-readable 2-space indentation
    assert '\n  "version": "1.0",' in raw_text

    # Verify valid JSON and deterministic sorting
    data = json.loads(raw_text)
    assert data["version"] == "1.0"
    assert "date-published" in data
    assert data["exit_addresses"] == sorted(sample_ips)


# Test the compact format of jsonexport() with the sample_ips() fixture set
def test_jsonexport_compact(tmp_path: Path, sample_ips: set[str]) -> None:
    output_path = tmp_path / "ips_compact.json"

    with open(output_path, mode="w", encoding="ascii") as output_file:
        jsonexport(sample_ips, output_file, True)

    assert output_path.exists()

    with open(output_path, encoding="ascii") as output_file:
        raw_text = output_path.read_text(encoding="ascii")

    # Should be a single line ending with exactly one newline
    lines = raw_text.splitlines()
    assert len(lines) == 1
    assert raw_text.endswith("\n")

    # Verify no spaces after separators
    assert ", " not in raw_text
    assert ": " not in raw_text

    data = json.loads(raw_text)
    assert data["exit_addresses"] == sorted(sample_ips)


# Verify that the export and import of an empty set is handled gracefully
def test_export_json_empty_set(tmp_path: Path) -> None:
    output_path = tmp_path / "empty.json"

    with open(output_path, mode="w", encoding="ascii") as output_file:
        jsonexport(set(), output_file, False)

    assert output_path.exists()

    data = json.loads(output_path.read_text(encoding="ascii"))
    assert data["exit_addresses"] == []
