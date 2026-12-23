"""Parsing and classifying IP addresses."""

import ipaddress
import re

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_V6_UNICAST = ipaddress.ip_network("2000::/3")
_DEFANG = re.compile(r"[\[({]\s*(\.|:|dot)\s*[\])}]", re.IGNORECASE)
_V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\w)")
_V6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")


def parse(value: str) -> IPAddress | None:
    """Parse an address, dropping any zone and unwrapping IPv4-mapped IPv6."""
    try:
        address = ipaddress.ip_address(value.strip().split("%", 1)[0])
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def is_public(address: IPAddress) -> bool:
    """True for unicast addresses that are routed on the internet."""
    if address.is_multicast or not address.is_global:
        return False
    return address.version == 4 or address in _V6_UNICAST


def extract(text: str) -> list[IPAddress]:
    """Find unique addresses in free text, including defanged ones like 1[.]2[.]3[.]4."""
    text = _DEFANG.sub(lambda m: "." if m[1].lower() == "dot" else m[1], text)
    found: dict[IPAddress, int] = {}
    for pattern in (_V4, _V6):
        for match in pattern.finditer(text):
            address = parse(match[0].rstrip("."))
            if address is not None and address not in found:
                found[address] = match.start()
    return sorted(found, key=found.__getitem__)
