from torblock.cli import is_valid_public_ipv4_ip


# Verify that the is_valid_public_ipv4_ip function is correctly testing for
# valid ipv4 ips
def test_is_valid_public_ipv4_ip() -> None:

    # valid public exit ip
    assert is_valid_public_ipv4_ip("171.25.193.25")
    # invalid subnet size
    assert not is_valid_public_ipv4_ip("192.14.7.3710")
    # invalid characters
    assert not is_valid_public_ipv4_ip("127.O.O.1")

    # Verify valid ipv4 tested addresses are public

    # valid public exit ip
    assert is_valid_public_ipv4_ip("171.25.193.25")
    # loopback
    assert not is_valid_public_ipv4_ip("127.0.0.1")
    assert not is_valid_public_ipv4_ip("127.0.14.7")
    # private
    assert not is_valid_public_ipv4_ip("10.10.14.7")
    assert not is_valid_public_ipv4_ip("192.168.0.100")
    # multicast
    assert not is_valid_public_ipv4_ip("224.28.14.7")
    # local-link
    assert not is_valid_public_ipv4_ip("169.254.14.7")
    # reserved
    assert not is_valid_public_ipv4_ip("240.28.14.7")
    assert not is_valid_public_ipv4_ip("255.255.255.255")
    # unspecified
    assert not is_valid_public_ipv4_ip("0.0.0.0")
