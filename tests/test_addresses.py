import pytest

from tid.addresses import extract, is_public, parse


@pytest.mark.parametrize("value, expected", [
    ("172.217.16.142", True),   # Google; the first version skipped all of 172.*
    ("172.64.0.1", True),       # Cloudflare
    ("172.16.0.1", False),
    ("172.31.255.255", False),
    ("10.0.0.1", False),
    ("192.168.1.1", False),
    ("100.64.0.1", False),
    ("169.254.1.1", False),
    ("224.0.1.1", False),
    ("203.0.113.1", False),
    ("::1", False),
    ("fe80::1%eth0", False),
    ("fd00::1", False),
    ("ff02::1", False),
    ("::dead", False),
    ("2606:4700::1111", True),
    ("::ffff:8.8.8.8", True),
    ("::ffff:10.0.0.1", False),
])
def test_is_public(value, expected):
    assert is_public(parse(value)) is expected


def test_mapped_addresses_become_ipv4():
    assert str(parse("::ffff:8.8.8.8")) == "8.8.8.8"


@pytest.mark.parametrize("text, expected", [
    ("from 8.8.8.8:53, then 8.8.8.8.", ["8.8.8.8"]),
    ("1[.]1[.]1[.]1 and 9(.)9(.)9(.)9 and 8[dot]8[dot]4[dot]4", ["1.1.1.1", "9.9.9.9", "8.8.4.4"]),
    ("hxxp://1.1.1.1/x [2606:4700::1111]:443", ["1.1.1.1", "2606:4700::1111"]),
    ("version 1.2.3.4.5, 999.1.1.1, 17:09:12, aa:bb:cc:dd:ee:ff", []),
    ("::ffff:8.8.4.4", ["8.8.4.4"]),
])
def test_extract(text, expected):
    assert [str(address) for address in extract(text)] == expected


def test_extract_is_fast_on_hostile_input():
    extract(":" * 200_000)
    extract("1." * 200_000)
