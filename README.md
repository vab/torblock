# Tor Network Exit Node Blocking Automation
<!-- --8<-- [start:short] -->
*torblock* is a python program that will attempt to assist administrators in blocking all known Tor exit nodes. It downloads the current list of Tor exit nodes from the Tor Project website. It produces a list of IP addresses in text, json, or as commands that can be used with various web servers or firewalls.
<!-- --8<-- [end:short] -->

## Quickstart
<!-- --8<-- [start:quickstart] -->

Run `torblock` one time with `uvx` or `pipx` (without installing it):

```uvx torblock -h```

```pipx run torblock -h```

Install the package with `uv` or `pipx` (if desired):

```uv tool install torblock```

```pipx install torblock```

Run `torblock` to produce commands to block exit nodes:

For example, at the OS firewall level:
```torblock -u /tmp/torblock-ufw-commands.txt```

For example, at the webserver level:
```torblock -n /tmp/torblock-nginx-commands.txt```

Review the commands produced by `torblock` and then either add them to your configuration or run them on the command line.

Run `torblock` to produce json data structures for blocking exit nodes:

For example, to use the [STIX](https://www.oasis-open.org/standard/6426/) 2.1 OASIS standard:
```torblock -j stix21 /tmp/stix21.json --compact```

Review the json produced by `torblock` and upload it as a configuration or payload to your firewall.
<!-- --8<-- [end:quickstart] -->

## Documentation

*torblock* attempts to assist administrators in blocking all traffic and access attempts from exit nodes in the Tor network. Tor is an onion mix network that allows users to hide their identities. Exit nodes are Tor nodes that are configured to provide gateway service between the Tor network and the public internet. This functionality is often used for nefarious purposes, such as unauthorized access or data exfiltration. This program attempts to assist administrators in blocking exit node traffic in order to better secure their networks, systems, and services.

The Tor Project provides an up-to-date list of the IP addresses of advertised exit nodes. The list can be accessed through either the Onionoo [REST API](https://metrics.torproject.org/onionoo.html) or the Check [data feed URL](https://check.torproject.org/exit-addresses). This program attempts to download the list of exit nodes from the Onionoo API and falls back to the Check data feed URL. It then performs deduplication, validity checking, and sanity checking. The program then transforms the list of exit IP addresses into either a raw list, a json document/payload, or a series of blocking commands for various web servers, firewalls, or system configuration files.

The IPs, json, or commands may be written either to a file or to *stdout*. The commands produced can then be either run from the command line, placed in server configuration files, or uploaded as a payload/configuration to a firewall. For security reasons, this version of *torblock* does not attempt to modify the configurations of server software, firewalls, or system settings directly. That functionality may be added as an option in a future version.

> [!NOTE]
> The Tor Project currently does not support IPv6 exit nodes due to concerns that doing so would weaken anonymity protection. Therefore, torblock currently does not support IPv6 and only processes dotted-quad notation IPv4 exit node addresses.

## Integration

Systems and software currently supported by *torblock* can be seen in the program's help text:

```text
usage: torblock [-h] [-q] [-a | -a22 | -i |
                -j [{awswaf,fortigate,opnsense,pfsense,stix21}] | -n | -r |
                -u | -w] [--compact] [--subnet]
                [filename]

Tor network exit node blocking automation.

positional arguments:
  filename              optional output filename

options:
  -h, --help            show this help message and exit
  -q, --quiet           suppress all stdout output except block commands/node
                        listing
  -a, --apache          print nodes in Apache 2.4+ blocking formats
  -a22, --apache22      print nodes in Apache 2.2 blocking format
  -i, --iptables        print commands to block nodes using iptables
  -j, --json [{awswaf,fortigate,opnsense,pfsense,stix21}]
                        print nodes in json format
  -n, --nginx           print nodes in nginx blocking format
  -r, --raw             print nodes as raw ipv4s w/o subnets (default)
  -u, --ufw             print commands to block nodes using Ubuntu's ufw
                        firewall
  -w, --hostsdeny       nodes in hosts.deny blocking format

output modifiers:
  --compact             minify json output (only valid with -j and --json)
  --subnet              add subnet (only valid with -r and --raw)
```

| Flag | Format | Description |
| --- | --- | --- |
| awswaf | AWS WAFv2 CLI | AWS WAFv2 CLI IPset (no blocking rule) |
| fortigate | FortiOS | Fortinet FortiGate FortiOS REST API (consider stix21 instead) |
| opnsense | OPNsense | OPNsense Core REST API |
| pfsense | PFsense | Netgate/pfREST (excluding block rule) |
| stix21 | STIX 2.1 | Structured Threat Information Expression standard |

Support for additional systems, software, and data formats (such as common json schemas) will be added in future versions. Differential configurations are currently being worked on that will allow only new exit nodes to be added and old, no-longer-active nodes to be removed. Future versions of *torblock* will also expose functions and data structures to allow you to easily use it directly in your own programs and workflows.

This version of the program was designed to be run from the command line. However, at its current level of functionality, it could be added to DevOps workflows, integrated into business logic systems, or built into a workflow where it is run by cron or another scheduling system.

Feature requests, bug reports, and security advisories may be submitted through the project's [**github page**](https://github.com/vab/torblock).

> [!NOTE]
> Please keep in mind that the Tor Project is a nonprofit organization. Do not place excessive load on their website through excessively frequent querying with `torblock`. The exit nodes of the Tor network are stable and change relatively infrequently.

## Additional Information

*torblock* was designed to completely block Tor nodes for cybersecurity purposes. However, the program can also be used to require additional security screening, segregation, quarantining, or monitoring of traffic and requests originating from Tor exit nodes. For example, exit node IP address output could be used to require CAPTCHA solving, rate limiting, or redirection to a dedicated server or endpoint.

*torblock* could also be used to whitelist Tor exit nodes. For example, exit node IP address output could be used to allow users accessing sites and services from Tor exit nodes to bypass CAPTCHA solving and source-IP-based request rate limiting, or to grant longer request timeouts due to the latency introduced by the Tor network's onion routing protocol and exit node bandwidth limitations.

## Development

This project is managed with [uv](https://docs.astral.sh/uv/) and enforced with [pre-commit](https://pre-commit.com/).

### Prerequisites

- [uv](https://docs.astral.sh/uv/getting-started/installation/) (package manager)
- Python >= 3.14 (pinned in `.python-version`)

### Setup

```bash
# Clone and enter the repo
git clone git@github.com:vab/torblock.git && cd torblock

# Create venv and install all dependencies (runtime + dev)
uv sync

# Install git hooks (runs on every `git commit`)
uv run pre-commit install
```

## Project Links

- [**Github**](https://github.com/vab/torblock)
- [**PyPI**](https://pypi.org/project/torblock/)
- [**Additional Documentation**](https://github.com/vab/torblock/blob/main/docs/README.md)
  - [AWS Notes](https://github.com/vab/torblock/blob/main/docs/aws.md)
  - [Azure Notes](https://github.com/vab/torblock/blob/main/docs/azure.md)

## Credits
<!-- --8<-- [start:credits] -->
*torblock* is maintained by [V. Alex Brennen](https://github.com/vab/) and released under the [The Unlicense](https://github.com/vab/torblock/blob/master/LICENSE).
<!-- --8<-- [end:credits] -->
