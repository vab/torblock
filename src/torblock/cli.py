#!/usr/bin/env python3

# Generate Code to Block Tor Exit Nodes
# Author: V. Alex Brennen <vab@cryptnet.net>
# License: This script is public domain

# Description:	This script attempts to generate code to block all known tor
# 				exit nodes (as reported by the Tor Project's RESTful API). It
# 				provides code for various firewalls, web servers, and the
# 				hostsdeny file. It can also provide a raw IP4 node list.

import argparse
import ipaddress
import json
import re
import sys
import uuid
from contextlib import nullcontext
from datetime import UTC, datetime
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

## CLI argument parsing functions


# Parse the currently supported json schemas
def parse_json_schema(value: str) -> str:
    value = value.removeprefix("json:")
    if value == "default":
        return "json:default"
    valid = {"awswaf", "fortigate", "opnsense", "pfsense", "stix21"}
    if value not in valid:
        raise argparse.ArgumentTypeError(
            f"invalid choice: '{value}' (choose from {', '.join(sorted(valid))})"
        )

    return f"json:{value}"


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
    formats = parser.add_mutually_exclusive_group()
    formats.add_argument(
        "-a",
        "--apache",
        dest="fmt",
        action="store_const",
        const="apache",
        help="print nodes in Apache 2.4+ blocking formats",
    )
    formats.add_argument(
        "-a22",
        "--apache22",
        dest="fmt",
        action="store_const",
        const="apache22",
        help="print nodes in Apache 2.2 blocking format",
    )
    formats.add_argument(
        "-i",
        "--iptables",
        dest="fmt",
        action="store_const",
        const="iptables",
        help="print commands to block nodes using iptables",
    )
    formats.add_argument(
        "-j",
        "--json",
        nargs="?",
        dest="fmt",
        # simple torblock format
        const="json:default",
        type=parse_json_schema,
        # common firewalls and standards
        metavar="{awswaf,fortigate,opnsense,pfsense,stix21}",
        help="print nodes in json format",
    )
    formats.add_argument(
        "-n",
        "--nginx",
        dest="fmt",
        action="store_const",
        const="nginx",
        help="print nodes in nginx blocking format",
    )
    formats.add_argument(
        "-r",
        "--raw",
        dest="fmt",
        action="store_const",
        const="raw",
        help="print nodes as raw ipv4s w/o subnets (default)",
    )
    formats.add_argument(
        "-u",
        "--ufw",
        dest="fmt",
        action="store_const",
        const="ufw",
        help="print commands to block nodes using Ubuntu's ufw firewall",
    )
    formats.add_argument(
        "-w",
        "--hostsdeny",
        dest="fmt",
        action="store_const",
        const="hostsdeny",
        help="nodes in hosts.deny blocking format",
    )
    # Default to raw format if output if no format was selected.
    formats.set_defaults(fmt="raw")

    # A group for format modifiers
    modifier_group = parser.add_argument_group("output modifiers")
    modifier_group.add_argument(
        "--compact",
        action="store_true",
        help="minify json output (only valid with -j and --json)",
    )
    modifier_group.add_argument(
        "--subnet",
        action="store_true",
        help="add subnet (only valid with -r and --raw)",
    )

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


# First request the json formatted list. If that fails, try falling back to
# the text based api endpoint to get a list of exit nodes. The json returning
# endpoint is preferred.
def fetch_nodelist() -> set[str]:
    # This api endpoint returns tor network information in json format. Here
    # we use a search feature to only return json objects for nodes that are
    # configured as exit nodes.
    # Full information about the onionoo protocol endpoint can be found here:
    # https://metrics.torproject.org/onionoo.html
    statusjsonurl = (
        "https://onionoo.torproject.org/details?search=flag:exit&fields=exit_addresses"
    )

    # This endpoint returns only exit node information in a new line ('\n')
    # and space delimited format. The program will fall back to this endpoint
    # if the onionoo endpoint is not reachable.
    exiturl = "https://check.torproject.org/exit-addresses"

    # Retrieve, parse, and return the set[str] list of exit nodes from the
    # onionoo endpoint
    response = retrieve_nodelist(statusjsonurl)
    if response is not None:
        nodes = parse_response_json(response)
        if nodes:
            return nodes

    # Retrieve, parse, and return the set[str] list of exit nodes from the
    # check endpoint if there was no response (or an invalid response) from
    # the onionoo endpoint
    response = retrieve_nodelist(exiturl)
    if response is not None:
        return parse_response_text(response)

    # An empty/null nodelist set is returned if we fail to receive a valid
    # response from either endpoint
    return set()


## Data Parsing and Validation functions


# Parse the json response from the onionoo.torproject.org restful json api
# endpoint into an ipv4 address list
def parse_response_json(response: requests.Response) -> set[str]:
    node_list: list[str] = []
    unique_nodes: set[str] = set()

    try:
        data = response.json()
        for relay in data.get("relays", []):
            for exit_ip in relay.get("exit_addresses", []):
                # Verify that the exit_ip is a valid public ipv4 address
                if is_valid_public_ipv4_ip(exit_ip):
                    add_uniquenode(exit_ip, node_list, unique_nodes)
    except requests.exceptions.JSONDecodeError:
        print("Response body was not valid JSON.", file=sys.stderr)
    except (KeyError, TypeError, ValueError) as exc:
        print(
            f"Warning: Failed to parse JSON node list ({exc}).",
            file=sys.stderr,
        )

    return unique_nodes


# Parse the text response from the check.torproject.org api endpoint into an
# ipv4 address list. The program will fall back to check.torproject.org and
# use this parse function if it is unable to get a response from the
# onionoo.torproject.org restful json api endpoint.
def parse_response_text(response: requests.Response) -> set[str]:
    node_list: list[str] = []
    unique_nodes: set[str] = set()

    for line in response.iter_lines():
        # Decoding is done with utf8 because only node ip addresses are
        # expected to be ascii.
        decoded_line = line.decode("UTF-8", errors="skip").strip()
        if not decoded_line.startswith("ExitAddress "):
            continue
        parts = decoded_line.split(maxsplit=3)
        if len(parts) < 2:
            continue

        exit_ip = parts[1]
        # Verify that the exit_ip is a valid public ipv4 address
        if is_valid_public_ipv4_ip(exit_ip):
            add_uniquenode(exit_ip, node_list, unique_nodes)

    return unique_nodes


# This function adds a node ip to a string list data structure and uses a set
# to make sure it is not a duplicate. The node list returned by the tor
# project website is not guaranteed to not contain duplicate node ip listings.
# A set is used here to avoid the O(N) cost of checking "if item in list". The
# list and set are appended to here because it is more efficient than creating
# the list and then converting it to a set. The function discards duplicate
# nodes without returning an error since reported node ips are not guaranteed
# to be unique.
def add_uniquenode(node: str, node_list: list[str], unique_nodes: set[str]) -> None:
    if node not in unique_nodes:
        node_list.append(node)
        unique_nodes.add(node)


## Validate ipv4 addresses as public addressable
def is_valid_public_ipv4_ip(ipaddr: str) -> bool:
    # Precompile the regex to save cpu cycles since it will be run against
    # a large number of nodes (hundreds to thousands)
    IPV4_REGEX = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

    # Check for ipv4. Tor currently does not support ipv6 by
    # policy for security reasons. Tor provides the addresses
    # in dotted quad format. So, this regex is used as additional
    # security over just the ipaddress python module validation.
    if not re.match(IPV4_REGEX, ipaddr):
        return False

    try:
        # Convert the node address to an ipaddress module IPv4Address object
        # for validation processing
        ip = ipaddress.IPv4Address(ipaddr)
    except ValueError:
        return False

    return is_valid_public_ip(ip)


def is_valid_public_ipv6_ip(ipaddr: str) -> bool:
    try:
        # Convert the node address to an ipaddress module IPv4Address object
        # for validation processing
        ip = ipaddress.ip_address(ipaddr)
    except ValueError:
        return False

    return is_valid_public_ip(ip)


## Validate ip addresses as public addressable
def is_valid_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # Perform the final validation with the ipaddress module
    #
    # This validation makes sure we do not cause system problems by banning
    # addresses that are loopback, special/reserved, or are private if the
    # website returns an invalid exit node addresses.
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
def blockapache(nodes: set[str], file_handle: TextIO) -> None:
    for ip in sorted(nodes, key=ipaddress.IPv4Address):
        file_handle.write(f"\tRequire not ip {ip}/32\n")


# Generate configuration statements for Apache web servers <=2.2
# The /32 subnet mask is optional. It is added here to make it explicit that
# we mean to drop a single host.
def blockapache22(nodes: set[str], file_handle: TextIO) -> None:
    for ip in sorted(nodes, key=ipaddress.IPv4Address):
        file_handle.write(f"\tdeny from {ip}/32\n")


# Generate commands for the iptables firewall
# The /32 subnet mask is optional. It is added here to make it explicit that
# we mean to drop a single host.
def blockiptables(nodes: set[str], file_handle: TextIO) -> None:
    for ip in sorted(nodes, key=ipaddress.IPv4Address):
        file_handle.write(f"iptables -A INPUT -s {ip}/32 -j DROP\n")


# Generate configuration statements for nginx web servers
def blocknginx(nodes: set[str], file_handle: TextIO) -> None:
    for ip in sorted(nodes, key=ipaddress.IPv4Address):
        file_handle.write(f"deny {ip};\n")


# Generate commands for the Ubuntu ufw firewall
# The /32 subnet mask is optional. It is added here to make it explicit that
# we mean to drop a single host.
def blockufw(nodes: set[str], file_handle: TextIO) -> None:
    for ip in sorted(nodes, key=ipaddress.IPv4Address):
        file_handle.write(f"ufw deny from {ip}/32\n")


# Generate configuration statements for host.deny files
def hostsdeny(nodes: set[str], file_handle: TextIO) -> None:
    for ip in sorted(nodes, key=ipaddress.IPv4Address):
        file_handle.write(f"ALL : {ip}\n")


# Generate a raw ipv4 address file w/o subnets
def ipfile(nodes: set[str], file_handle: TextIO, subnet: bool) -> None:
    # The subnet flag determines if a /32 subnet identifier is added
    for ip in sorted(nodes, key=ipaddress.IPv4Address):
        if subnet:
            file_handle.write(f"{ip}/32\n")
        else:
            file_handle.write(f"{ip}\n")


# Generate a raw json address file w/o subnets
def jsonexport(
    nodes: set[str], file_handle: TextIO, schema: str, compact: bool
) -> None:

    # Generate compact api/machine optimized output
    if compact:
        indent = None
        separators = (",", ":")
    # Generate human readable output
    else:
        indent = 2
        separators = (", ", ": ")

    now = datetime.now(UTC)

    # The default simple torblock json datastructure
    default_payload = {
        "version": "1.0",
        "date-published": now.strftime("%Y-%m-%d %H:%M:%S"),
        "exit_addresses": sorted(nodes, key=ipaddress.IPv4Address),
    }

    # An AWS json datastructure for the AWS WAFv2 CLI
    awswaf_payload = {
        "Name": "tor-exit-nodes-blocklist",
        "Scope": "REGIONAL",
        "Description": f"Tor exit nodes block list ({len(nodes)} entries)",
        "IPAddressVersion": "IPV4",
        "Addresses": [f"{ip}/32" for ip in sorted(nodes, key=ipaddress.IPv4Address)],
    }

    # Fortinet FortiGate (External Threat Feed Push API json)
    fortigate_payload = {
        "feed_name": "tor-exit-nodes-blocklist",
        "entries": sorted(nodes, key=ipaddress.IPv4Address),
    }

    # OPNsense url table in json format
    opnsense_payload = {
        "name": "tor-exit-nodes-blocklist",
        "updated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "type": "host",
        "enabled": "1",
        "description": f"Tor exit nodes block list ({len(nodes)} entries)",
        "content": "\n".join(sorted(nodes, key=ipaddress.IPv4Address)),
    }

    # pfSense (pfREST v2)
    pfsense_payload = {
        "name": "tor-exit-nodes-blocklist",
        "type": "host",
        "Description": f"Tor exit nodes block list ({len(nodes)} entries)",
        "ips": sorted(nodes, key=ipaddress.IPv4Address),
    }

    # STIX 2.1 Standard json bundle
    bundle_id = f"bundle--{uuid.uuid4()}"
    indicator_id = f"indicator--{uuid.uuid4()}"
    coa_id = f"course-of-action--{uuid.uuid4()}"
    relationship_id = f"relationship--{uuid.uuid4()}"

    timestamp = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    formatted_ips = separators[0].join(
        f"'{ip}'" for ip in sorted(nodes, key=ipaddress.IPv4Address)
    )

    # Note: The stix21 bundle omits the optional expiration timestamp.
    stix21_payload = {
        "type": "bundle",
        "id": bundle_id,
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": timestamp,
                "modified": timestamp,
                "name": "Known Tor Exit Nodes",
                "description": "List of Tor exit nodes to block at perimeter firewall.",
                "indicator_types": ["anonymization"],
                "pattern": f"[ipv4-addr:value IN ({formatted_ips})]",
                "pattern_type": "stix",
                "valid_from": timestamp,
                "labels": ["firewall-blocklist", "vpn-exit-node"],
                "confidence": 85,
            },
            {
                "type": "course-of-action",
                "spec_version": "2.1",
                "id": coa_id,
                "created": timestamp,
                "modified": timestamp,
                "name": "Block Tor Exit Nodes at Perimeter Firewall",
                "description": "Apply drop policy to all IPs in the linked indicator.",
            },
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": relationship_id,
                "created": timestamp,
                "modified": timestamp,
                "relationship_type": "mitigates",
                "source_ref": coa_id,
                "target_ref": indicator_id,
            },
        ],
    }

    match schema:
        case "default":
            json.dump(
                default_payload, file_handle, indent=indent, separators=separators
            )
        case "awswaf":
            json.dump(awswaf_payload, file_handle, indent=indent, separators=separators)
        case "fortigate":
            json.dump(
                fortigate_payload, file_handle, indent=indent, separators=separators
            )
        case "opnsense":
            json.dump(
                opnsense_payload, file_handle, indent=indent, separators=separators
            )
        case "pfsense":
            json.dump(
                pfsense_payload, file_handle, indent=indent, separators=separators
            )
        case "stix21":
            json.dump(stix21_payload, file_handle, indent=indent, separators=separators)
        case _:
            raise ValueError(f"unknown json schema: {schema}")
    # end the json file/output with a new line
    file_handle.write("\n")


# The main blocking function
def blocknodes(args: argparse.Namespace, file_handle: TextIO, nodes: set[str]) -> None:
    match args.fmt:
        case "apache":
            # Write ips in apache format
            blockapache(nodes, file_handle)
        case "apache22":
            # Write ips in deprecated apache v2.2 format
            blockapache22(nodes, file_handle)
        case "iptables":
            # Write in iptables format
            blockiptables(nodes, file_handle)
        case "nginx":
            # Write in nginx format
            blocknginx(nodes, file_handle)
        case "hostsdeny":
            # Write in hosts.deny format
            hostsdeny(nodes, file_handle)
        case "raw":
            # Write ips in new line delimited format
            ipfile(nodes, file_handle, args.subnet)
        case "ufw":
            # Write in ufw format
            blockufw(nodes, file_handle)
        case _ if args.fmt.startswith("json:"):
            # Write ips to json format
            jsonexport(nodes, file_handle, args.fmt.removeprefix("json:"), args.compact)
        case _:
            raise ValueError(f"unknown argument: {args.fmt}")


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

    unique_nodes = fetch_nodelist()
    if not unique_nodes:
        print("Failed to download node list.")
        return 1

    if not args.quiet:
        print("Node list successfully downloaded.")

    # If we have a valid response, prepare to either write to a file or stdout
    try:
        stream_manager = (
            nullcontext(sys.stdout)
            if args.filename is None or args.filename == "-"
            else open(args.filename, mode="w", encoding="utf-8")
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

    # We have the node list and the output stream - deliver the output
    with stream_manager as output_stream:
        blocknodes(args, output_stream, unique_nodes)

    if not args.quiet:
        print(f"Processed {len(unique_nodes)} nodes.")
        print("Done.")

    return 0


# Program entry point
if __name__ == "__main__":
    sys.exit(main())
