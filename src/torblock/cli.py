#!/usr/bin/env python3

# Generate Code to Block Tor Exit Nodes
# Author: V. Alex Brennen <vab@cryptnet.net>
# License: This script is public domain

# Description:	This script attempts to generate code to block all known tor
# 				exit nodes (as reported by the Tor Project's website). It
# 				provides code for various firewalls, web servers, and the
# 				hostsdeny file. It can also provide a raw IP4 node list.

import argparse
import ipaddress
import re
import sys
from contextlib import nullcontext
from typing import TextIO

import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import (
    ConnectionError,
    HTTPError,
    SSLError,
    Timeout,
    TooManyRedirects,
)
from urllib3.util.retry import Retry


# Parse program cli arguments.
def parse_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()

    parser.prog = "torblock"
    parser.description = "Tor network exit node blocking automation."

    # Optional positional output filename
    parser.add_argument(
        "filename",
        nargs="?",
        default=None,
        help="optional output filename",
    )
    # General options
    parser.add_argument(
        "-q",
        "--quiet",
        dest="quiet",
        action="store_true",
        help="suppress all stdout output except block commands/node listing",
    )
    # A group for formats
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "-a",
        "--apache",
        dest="fmt",
        action="store_const",
        const="apache",
        help="print notes in Apache 2.4+ blocking formats",
    )
    group.add_argument(
        "-a22",
        "--apache22",
        dest="fmt",
        action="store_const",
        const="apache22",
        help="print notes in Apache 2.2 blocking format",
    )
    group.add_argument(
        "-i",
        "--iptables",
        dest="fmt",
        action="store_const",
        const="iptables",
        help="print commands to block nodes using iptables",
    )
    group.add_argument(
        "-n",
        "--nginx",
        dest="fmt",
        action="store_const",
        const="nginx",
        help="print nodes in nginx blocking format",
    )
    group.add_argument(
        "-r",
        "--raw",
        dest="fmt",
        action="store_const",
        const="raw",
        help="print nodes as raw ipv4s w/o subnets (default)",
    )
    group.add_argument(
        "-u",
        "--ufw",
        dest="fmt",
        action="store_const",
        const="ufw",
        help="print commands to block nodes using Ubuntu's ufw firewall",
    )
    group.add_argument(
        "-w",
        "--hostsdeny",
        dest="fmt",
        action="store_const",
        const="hostsdeny",
        help="nodes in hosts.deny blocking format",
    )
    # Default to raw format if output if no format was selected.
    group.set_defaults(fmt="raw")

    return parser


## Retrieve the exit node list from the Tor project's website


# Create a session context for the web request
def create_session() -> requests.Session:
    """Create a session with retry logic for transient errors."""
    retry_strategy = Retry(
        total=3,
        backoff_factor=3,  # 3s between retries
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session = requests.Session()
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


# Download the nodelist with an https request
def retrieve_nodelist(url: str) -> requests.Response | None:
    response = None
    timeout = 60

    session = create_session()

    try:
        response = session.get(url, timeout=timeout)
        response.raise_for_status()
        return response
    except SSLError as e:
        print(
            f"SSL error for {url}: {e}.",
            file=sys.stderr,
        )
        print(
            "Check that the server certificate is valid and your \
        trusted CA bundle is current.",
            file=sys.stderr,
        )
        return None
    except ConnectionError as e:
        print(
            f"Connection failed for {url}: {e}",
            file=sys.stderr,
        )
        return None
    except Timeout:
        print(
            f"Request to {url} timed out after {timeout}",
            file=sys.stderr,
        )
        return None
    except HTTPError as e:
        if e.response is not None:
            status = e.response.status_code
            if 400 <= status < 500:
                print(
                    f"Client error {status} for {url}: {e.response.text[:200]}",
                    file=sys.stderr,
                )
            else:
                print(
                    f"Server error {status} for {url} (after retries): \
                      {e.response.text[:200]}",
                    file=sys.stderr,
                )
            return None
    except TooManyRedirects:
        print(
            f"Too many redirects for {url}",
            file=sys.stderr,
        )
        return None
    # General exception catch all
    except Exception as e:  # catch-all safety net
        print(f"Unexpected error for {url}: {e}", file=sys.stderr)
        return None

    return response


# Parse the response into an IPv4 address list
def parse_response(response: requests.Response) -> set[str]:
    node_list: list[str] = []
    unique_nodes: set[str] = set()

    for line in response.iter_lines():
        # Decoding is done with UTF-8 because only node ip addresses are
        # expected to be ASCII.
        decoded_line = line.decode("UTF-8").strip()
        if "ExitAddress" in decoded_line:
            ip = decoded_line.split(" ", 3)
            # Check for IPv4. Tor currently does not support IPv6 by
            # policy for security reasons. Tor provides the addresses
            # in dotted quad format. So, this regex is used as additional
            # security over just the ipaddress python module validation.
            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip[1]):
                add_uniquenode(ip[1], node_list, unique_nodes)
    return unique_nodes


# This function adds a node IP to a string list data structure and uses a set
# to make sure it is not a duplicate. The node list returned by the tor
# project website is not guaranteed to not contain duplicate node ip listings.
# A set is used here to avoid the O(N) cost of checking "if item in list". The
# list and set are appended to here because it is more efficient than creating
# the list and then converting it to a set.
def add_uniquenode(node: str, node_list: list[str], unique_nodes: set):
    if node not in unique_nodes:
        node_list.append(node)
        unique_nodes.add(node)


## Validate node IPv4 addresses as public addressable


# Convert the node address to an ipaddress module IPv4Address object for
# validation processing
def ipv4_addr(ipaddr: str) -> bool:
    try:
        ipaddress.IPv4Address(ipaddr)
        return True
    except ValueError:
        return False


# Perform the final validation with the ipaddress module
#
# This function makes sure we do not cause system problems by banning
# addresses that are loopback, special/reserved, or are private if the website
# returns an invalid exit node addresses.
def public_ipaddr(ipaddr: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(ipaddr)
    except ValueError:
        return False

    if ip.is_loopback:
        return False
    if ip.is_private:
        return False
    if ip.is_multicast:
        return False
    if ip.is_link_local:
        return False
    if ip.is_reserved:
        return False
    if ip.is_unspecified:
        return False
    return bool(ip.is_global)


## The blocking/output functions
#
# This code was pulled out into individual functions over an inline format
# to allow a future version of this program to perform actual blocking. This
# can be done by running firewall programs such as iptables or ufw. It can
# also be done by modify webserver configuration files and reloading them.


# Generate configuration statements for Apache web servers >=2.4
def blockapache(ip: str, file_handle: TextIO):
    file_handle.write(f"\tRequire not ip {ip}/32\n")


# Generate configuration statements for Apache web servers <=2.2
# The /32 subnet mask is optional. It is added here to make it explicit that
# we mean to drop a single host.
def blockapache22(ip: str, file_handle: TextIO):
    file_handle.write(f"\tdeny from {ip}/32\n")


# Generate commands for the iptables firewall
# The /32 subnet mask is optional. It is added here to make it explicit that
# we mean to drop a single host.
def blockiptables(ip: str, file_handle: TextIO):
    file_handle.write(f"iptables -A INPUT -s {ip}/32 -j DROP\n")


# Generate configuration statements for nginx web servers
def blocknginx(ip: str, file_handle: TextIO):
    file_handle.write(f"deny {ip};\n")


# Generate commands for the Ubuntu ufw firewall
# The /32 subnet mask is optional. It is added here to make it explicit that
# we mean to drop a single host.
def blockufw(ip: str, file_handle: TextIO):
    file_handle.write(f"ufw deny from {ip}/32\n")


# Generate configuration statements for host.deny files
def hostsdeny(ip: str, file_handle: TextIO):
    file_handle.write(f"ALL : {ip}\n")


# Generate a raw ipv4 address file w/o subnets
def ipfile(ip: str, file_handle: TextIO):
    file_handle.write(f"{ip}\n")


# The main blocking function
def blocknode(args: argparse.Namespace, file_handle: TextIO, ip: str):
    if not (ipv4_addr(ip) and public_ipaddr(ip)):
        return

    match args.fmt:
        case "apache":
            # Write to file in apache format
            blockapache(ip, file_handle)
        case "apache22":
            # Write to file in deprecated apache v2.2 format
            blockapache22(ip, file_handle)
        case "iptables":
            blockiptables(ip, file_handle)
        case "nginx":
            # Write to file in nginx information
            blocknginx(ip, file_handle)
        case "hostsdeny":
            # Write to file in hosts.deny format
            hostsdeny(ip, file_handle)
        case "raw":
            # Write ips to file line delimited with no formatting
            ipfile(ip, file_handle)
        case "ufw":
            # Write to file in ufw format
            blockufw(ip, file_handle)


## The main loop


# The current node list is downloaded from the Tor project's website. A stream
# is opened to output the results. The node addresses are extracted from the
# response with a regex, basic sanity checking is done, and node addresses are
# passed to the blocknode() function.
def main(argv: list[str] | None = None) -> int:
    parser = parse_cli()
    args = parser.parse_args()

    if not args.quiet:
        print("Preparing data to block all tor exit nodes.")

        print("Retrieving list of nodes from Tor project website.")

    exiturl = "https://check.torproject.org/exit-addresses"

    response = retrieve_nodelist(exiturl)
    if response is None:
        print("Failed to download node list.")
        return 1

    if not args.quiet:
        print("Node list successfully downloaded.")

    # If we have a valid response, prepare to either write to a file or stdout
    try:
        stream_manager = (
            nullcontext(sys.stdout)
            if args.filename is None or args.filename == "-"
            else open(args.filename, mode="w", encoding="ascii")
        )
    except UnicodeEncodeError as e:
        print(
            f"Encoding Error: Cannot write non-ASCII character. ({e})",
            file=sys.stderr,
        )
        return 1
    except (OSError, PermissionError) as e:
        print(
            f"File Error: Unable to write to '{args.filename}'. ({e})",
            file=sys.stderr,
        )
        return 1

    unique_nodes = parse_response(response)

    with stream_manager as output_stream:
        for node in unique_nodes:
            blocknode(args, output_stream, node)

    if not args.quiet:
        print(f"Processed {len(unique_nodes)} nodes.")
        print("Done.")

    return 0


# Program entry point
if __name__ == "__main__":
    main()
