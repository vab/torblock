import ipaddress
import json
from pathlib import Path

import pytest

from torblock.cli import jsonexport


# Set of sample IPs to test json encoding/decoding with
@pytest.fixture
def sample_ips() -> set[str]:
    return {"96.44.167.216", "100.42.29.161", "102.211.56.103", "103.109.101.105"}


# Set of sample IPs w/ subnet to test json encoding/decoding with
@pytest.fixture
def sample_ips_subnet() -> set[str]:
    return {
        "96.44.167.216/32",
        "100.42.29.161/32",
        "102.211.56.103/32",
        "103.109.101.105/32",
    }


# Run a torblock jsonexport() to export data in various formats and schemas
# then read in the exported json and return it as text
def exportjson_loadjson(
    tmp_path: Path, sample_ips: set[str], format: str, compact: bool
) -> str:
    output_path = tmp_path / "ips.json"

    with open(output_path, mode="w", encoding="utf-8") as output_file:
        jsonexport(sample_ips, output_file, format, compact)

    assert output_path.exists()

    with open(output_path, encoding="utf-8") as output_file:
        raw_text = output_path.read_text(encoding="utf-8")

    # Verify trailing newline
    assert raw_text.endswith("\n")

    if compact:
        # Verify no spaces after separators
        assert ", " not in raw_text
        assert ": " not in raw_text

        # Should be a single line ending with exactly one newline
        lines = raw_text.splitlines()
        assert len(lines) == 1
        assert raw_text.endswith("\n")
    else:
        # Verify spaces after separators
        assert ", " in raw_text
        assert ": " in raw_text

    return raw_text


# Test jsonexport() with the sample_ips() fixture set with default
# torblock format
def test_jsonexport(tmp_path: Path, sample_ips: set[str]) -> None:

    # Verify valid JSON and deterministic sorting
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "default", False)
    data = json.loads(raw_text)
    assert data["version"] == "1.0"
    assert "date-published" in data
    assert data["exit_addresses"] == sorted(sample_ips, key=ipaddress.IPv4Address)

    # Test compact json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "default", True)
    data = json.loads(raw_text)
    assert data["exit_addresses"] == sorted(sample_ips, key=ipaddress.IPv4Address)

    # Test empty set
    raw_text = exportjson_loadjson(tmp_path, set(), "default", False)
    data = json.loads(raw_text)
    assert data["exit_addresses"] == []


## Tests for schemas and formats other than torblock default


# Test jsonexport() with the sample_ips() fixture set with AWS WAFv2 CLI
# format
def test_jsonexport_awswaf(
    tmp_path: Path, sample_ips: set[str], sample_ips_subnet: set[str]
) -> None:
    # Test json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "awswaf", False)
    data = json.loads(raw_text)
    assert data["Addresses"] == sorted(
        sample_ips_subnet, key=lambda ip: ipaddress.ip_network(ip).network_address
    )

    # Test compact json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "awswaf", True)
    data = json.loads(raw_text)
    assert data["Addresses"] == sorted(
        sample_ips_subnet, key=lambda ip: ipaddress.ip_network(ip).network_address
    )

    # Test empty set
    raw_text = exportjson_loadjson(tmp_path, set(), "awswaf", False)
    data = json.loads(raw_text)
    assert data["Addresses"] == []


# Test jsonexport() with the sample_ips() fixture set with fortigate format
def test_jsonexport_fortigate(tmp_path: Path, sample_ips: set[str]) -> None:
    # Test json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "fortigate", False)
    data = json.loads(raw_text)
    assert data["entries"] == sorted(sample_ips, key=ipaddress.IPv4Address)

    # Test compact json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "fortigate", True)
    data = json.loads(raw_text)
    assert data["entries"] == sorted(sample_ips, key=ipaddress.IPv4Address)

    # Test empty set
    raw_text = exportjson_loadjson(tmp_path, set(), "fortigate", False)
    data = json.loads(raw_text)
    assert data["entries"] == []


# Test jsonexport() with the sample_ips() fixture set with opnsense format
def test_jsonexport_opnsense(tmp_path: Path, sample_ips: set[str]) -> None:
    # Test json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "opnsense", False)
    data = json.loads(raw_text)
    assert data["content"] == "\n".join(sorted(sample_ips, key=ipaddress.IPv4Address))

    # Test compact json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "opnsense", True)
    data = json.loads(raw_text)
    assert data["content"] == "\n".join(
        sorted(sample_ips, key=lambda x: [int(o) for o in x.split(".")])
    )

    # Test empty set
    raw_text = exportjson_loadjson(tmp_path, set(), "opnsense", False)
    data = json.loads(raw_text)
    assert data["content"] == ""


# Test jsonexport() with the sample_ips() fixture set with pfsense format
def test_jsonexport_pfsense(tmp_path: Path, sample_ips: set[str]) -> None:
    # Test json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "pfsense", False)
    data = json.loads(raw_text)
    assert data["ips"] == sorted(sample_ips, key=ipaddress.IPv4Address)

    # Test compact json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "pfsense", True)
    data = json.loads(raw_text)
    assert data["ips"] == sorted(sample_ips, key=ipaddress.IPv4Address)

    # Test empty set
    raw_text = exportjson_loadjson(tmp_path, set(), "pfsense", False)
    data = json.loads(raw_text)
    assert data["ips"] == []


# Test jsonexport() with the sample_ips() fixture set with stix21 format
def test_jsonexport_stix21(tmp_path: Path, sample_ips: set[str]) -> None:

    # Test json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "stix21", False)
    data = json.loads(raw_text)
    tmp_ips = ", ".join(
        f"'{ip}'" for ip in sorted(sample_ips, key=ipaddress.IPv4Address)
    )
    formatted_ips = f"[ipv4-addr:value IN ({tmp_ips})]"
    assert data["objects"][0]["pattern"] == formatted_ips

    # Test compact json export
    raw_text = exportjson_loadjson(tmp_path, sample_ips, "stix21", True)
    tmp_ips = ",".join(
        f"'{ip}'" for ip in sorted(sample_ips, key=ipaddress.IPv4Address)
    )
    formatted_ips = f"[ipv4-addr:value IN ({tmp_ips})]"
    data = json.loads(raw_text)
    assert data["objects"][0]["pattern"] == formatted_ips

    # Test empty set
    raw_text = exportjson_loadjson(tmp_path, set(), "stix21", False)
    data = json.loads(raw_text)
    assert data["objects"][0]["pattern"] == "[ipv4-addr:value IN ()]"
