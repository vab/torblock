import io
import os
from pathlib import Path

import requests

from torblock.cli import parse_response_json, parse_response_text

# File containing a modified sample from of the official Tor exit node data
FIXTURE_FILE = os.path.join(os.path.dirname(__file__), "fixtures", "exitnode-data.txt")

# File containing a modified sample from of the official Tor onionoo exit
# node data
FIXTURE_FILE_JSON = os.path.join(
    os.path.dirname(__file__), "fixtures", "exitnode-data-json.txt"
)


# Parse the simulated data and validate that node IPv4 addresses can be
# extracted
def test_parse_response_text() -> None:
    raw_bytes = Path(FIXTURE_FILE).read_bytes()

    # Construct a response from the modified sample data
    resp = requests.Response()
    resp.status_code = 200
    resp.encoding = "utf-8"
    resp._content = raw_bytes
    resp.raw = io.BytesIO(raw_bytes)
    resp._content = raw_bytes

    # Call torblock.cli to parse the data and return the set of unique exit
    # node IPs
    unique_nodes = parse_response_text(resp)

    # The resp.ok value is not tested with an assert() because the response is
    # not simulated. It is hardcoded.

    # Compare the parsed nodes to this set to verify that they match
    assert unique_nodes == set(
        [
            "171.25.193.25",
            "80.67.167.81",
            "109.70.100.4",
            "198.167.206.144",
            "198.167.206.191",
            "198.167.206.247",
        ]
    )


# Parse the simulated data and validate that node IPv4 addresses can be
# extracted
def test_parse_response_json() -> None:
    raw_bytes = Path(FIXTURE_FILE_JSON).read_bytes()

    # Construct a response from the modified sample data
    resp = requests.Response()
    resp.status_code = 200
    resp.encoding = "utf-8"
    resp._content = raw_bytes
    resp.raw = io.BytesIO(raw_bytes)
    resp._content = raw_bytes

    # Call torblock.cli to parse the data and return the set of unique exit
    # node IPs
    unique_nodes_json = parse_response_json(resp)

    # The resp.ok value is not tested with an assert() because the response is
    # not simulated. It is hardcoded.

    # Compare the parsed nodes to this set to verify that they match
    assert unique_nodes_json == set(
        [
            "192.42.116.115",
            "100.42.29.162",
            "156.229.120.143",
            "198.167.206.144",
            "198.167.206.191",
            "204.8.96.70",
        ]
    )
