"""Read-only local site hint. A subnet match is never authorization."""

from ipaddress import IPv4Network, ip_network
import json
from pathlib import Path
import re
import subprocess

from .sandbox import trusted_json

CONFIG = Path("/etc/haos/sites.json")
PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def read_profiles(config):
    if (set(config) != {"version", "sites"} or type(config["version"]) is not int
            or config["version"] != 1 or not isinstance(config["sites"], dict)
            or not 1 <= len(config["sites"]) <= 16):
        raise ValueError("invalid HAOS site configuration")
    profiles = {}
    for label, subnet in config["sites"].items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", label) or not isinstance(subnet, str):
            raise ValueError("invalid HAOS site label or subnet")
        network = ip_network(subnet)
        if (not isinstance(network, IPv4Network) or network.prefixlen > 30
                or not any(network.subnet_of(private) for private in PRIVATE)
                or any(network.overlaps(other) for other in profiles.values())):
            raise ValueError("HAOS site subnets must be private and non-overlapping")
        profiles[label] = network
    return profiles


def detect_site(profiles, interfaces, is_physical):
    observed = set()
    for entry in interfaces:
        name = entry.get("ifname", "")
        if ("LOWER_UP" not in entry.get("flags", ()) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name)
                or name in {".", ".."} or not is_physical(name)):
            continue
        for address in entry.get("addr_info", ()):
            if address.get("family") == "inet" and address.get("scope") == "global":
                try:
                    network = IPv4Network((address["local"], address["prefixlen"]), strict=False)
                except (KeyError, ValueError, TypeError):
                    continue
                if any(network.subnet_of(private) for private in PRIVATE):
                    observed.add(network)
    if len(observed) > 1:
        return {"status": "ambiguous", "site": None}
    matches = [label for label, network in profiles.items() if network in observed]
    return {"status": "matched", "site": matches[0]} if matches else {"status": "unknown", "site": None}


def status():
    try:
        config = trusted_json(CONFIG)
    except FileNotFoundError:
        return {"status": "unconfigured", "site": None}
    profiles = read_profiles(config)
    try:
        output = subprocess.run(["/usr/sbin/ip", "-j", "-4", "address", "show", "up"],
                                check=True, capture_output=True, timeout=4)
        interfaces = json.loads(output.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"status": "unavailable", "site": None}
    return detect_site(profiles, interfaces, lambda name: (Path("/sys/class/net") / name / "device").exists())
