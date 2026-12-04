import socket
import warnings

import pytest

from torblock.cli import public_ipaddr


# Are we able to resolve the Tor Project website where the exit node list is
# published?
#
# NOTE: We do not validate DNSSEC here because it is not currently implemented
# on torproject.org.
def test_hostname_resolves() -> None:
    hostname = "check.torproject.org"
    expected_ip = "116.202.120.181"

    # Make sure we have access to a DNS resolver and are able to resolve the
    # check.torproject.org website host that we download the exit node list
    # from
    try:
        ip = socket.gethostbyname(hostname)
    except socket.gaierror:
        pytest.fail(f"{hostname} did not resolve")

    # Verify we got the expected IP. This test will issue a warning rather
    # than deliver an assertion failure because the Tor Project may have
    # changed the IP address or deployed a load balancing solution.
    #
    # The user should be cautioned. DNS resolution for the domain name may
    # have been tampered with in order to return a modified or invalid list.
    if ip != expected_ip:
        warnings.warn(
            f"Caution: {hostname} resolved to {ip}, expected {expected_ip}",
            UserWarning,
            stacklevel=2,
        )

    # Make sure the IP DNS returned for the website is a valid public ip
    assert public_ipaddr(expected_ip)
