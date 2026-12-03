import io
import os
from pathlib import Path

import requests

from torblock.cli import parse_response

# File containing a modified sample from of the official Tor exit node data
FIXTURE_FILE = os.path.join(os.path.dirname(__file__), "fixtures", "exitnode-data.txt")


# Parse the simulated data and validate that node IPv4 addresses can be
# extracted
def test_parse_response() -> None:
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
    unique_nodes = parse_response(resp)

    # The resp.ok value is not tested with an assert() because the response is
    # not simulated. It is hardcoded.

    # Compare the parsed nodes to this set to verify that they match
    assert unique_nodes == set(["171.25.193.25", "80.67.167.81", "109.70.100.4"])
