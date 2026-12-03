from torblock.cli import ipv4_addr, public_ipaddr


# Verify that the ipv4_addr function is correctly testing for valid ipv4 ips
def test_ipv4_addr() -> None:
    ip_test_1 = "192.14.7.3710"
    ip_test_2 = "171.25.193.25"
    ip_test_3 = "127.O.O.1"

    assert not ipv4_addr(ip_test_1)
    assert ipv4_addr(ip_test_2)
    assert not ipv4_addr(ip_test_3)


# Verify that the public_ipaddr function is correctly testing each valid ipv4
# ip to make sure it is a public address
def test_public_ipaddr() -> None:

    # valid public exit ip
    assert public_ipaddr("171.25.193.25")
    # loopback
    assert not public_ipaddr("127.0.0.1")
    assert not public_ipaddr("127.0.14.7")
    # private
    assert not public_ipaddr("10.10.14.7")
    assert not public_ipaddr("192.168.0.100")
    # multicast
    assert not public_ipaddr("224.28.14.7")
    # local-link
    assert not public_ipaddr("169.254.14.7")
    # reserved
    assert not public_ipaddr("240.28.14.7")
    assert not public_ipaddr("255.255.255.255")
    # unspecified
    assert not public_ipaddr("0.0.0.0")
