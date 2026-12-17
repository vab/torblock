import socket
import warnings
from typing import cast

import pytest

from torblock.cli import is_valid_public_ipv4_ip, is_valid_public_ipv6_ip

# dict of expected ips returned by a dns lookup of check.torproject.org
EXPECTED_CHECK: dict[str, list[str]] = {
    "ipv4": ["116.202.120.181"],
    "ipv6": [""],
}

# dict of expected ips returned by a dns lookup of onionoo.torproject.org
EXPECTED_ONIONOO: dict[str, list[str]] = {
    "ipv4": ["204.8.99.156"],
    "ipv6": ["2620:7:6002:0:466:39ff:fe3c:7686"],
}


# Utility function to perform the dns lookup and return the results in ipv4
# and ipv6 sets for comparison to the expected results
def dns_lookup(hostname: str) -> tuple[set[str], set[str]]:
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC)
    except socket.gaierror:
        pytest.fail(f"{hostname} did not resolve")

    ipv4: set[str] = set()
    ipv6: set[str] = set()
    for family, _, _, _, sockaddr in results:
        if family == socket.AF_INET:
            ipv4.add(cast(str, sockaddr[0]))
        elif family == socket.AF_INET6:
            ipv6.add(cast(str, sockaddr[0]))

    return ipv4, ipv6


# Are we able to resolve the Tor Project website to either ipv4 or ipv6 for
# the restful json api?
#
# NOTE: We do not validate DNSSEC here because it is not currently implemented
# on torproject.org.
def hostname_resolves(hostname: str, expected: dict[str, list[str]]) -> bool:

    # Make sure we have access to a DNS resolver and are able to resolve the
    # check.torproject.org website host that we download the exit node list
    # from
    ipv4, ipv6 = dns_lookup(hostname)
    if not ipv4 and ipv6:
        return False

    # Verify expected ips were returned. This test will issue a warning rather
    # than deliver an assertion failure because the Tor Project may have
    # changed the ip addresses or deployed a load balancing solution.
    #
    # The user should be cautioned. DNS resolution for the domain name may
    # have been tampered with in order to return a modified or invalid list.

    # Do the ipv4 addresses match?
    if not (set(expected["ipv4"]) & ipv4):
        warnings.warn(
            f"Caution: {hostname} resolved to {ipv4}, expected {expected['ipv4']}",
            UserWarning,
            stacklevel=2,
        )

    # Check if the addresses returned match and warn if they don't
    if socket.has_ipv6 and ipv6:
        if not (set(expected["ipv6"]) & ipv6):
            warnings.warn(
                f"Caution: {hostname} resolved to {ipv6}, expected {expected['ipv6']}",
                UserWarning,
                stacklevel=2,
            )

    # Make sure the ip addresses returned for the website are valid public ips
    for ip in ipv4:
        assert is_valid_public_ipv4_ip(ip), f"Resolved non-public IP: {ip}"
    if socket.has_ipv6:
        for ip in ipv6:
            assert is_valid_public_ipv6_ip(ip), f"Resolved non-public IP: {ip}"

    return True


# Perform dns lookups and compare the results
def test_dns_resolution() -> None:
    assert hostname_resolves("check.torproject.org", EXPECTED_CHECK)
    assert hostname_resolves("onionoo.torproject.org", EXPECTED_ONIONOO)
