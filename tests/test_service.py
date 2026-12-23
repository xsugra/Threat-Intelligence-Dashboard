import csv
import io
import json
import time

import pytest
from conftest import flow, load

from tid.assess import assess
from tid.export import to_csv, to_json, to_stix
from tid.service import block_command


@pytest.mark.parametrize("hits, score, ready, expected", [
    ({}, None, False, "unchecked"),
    ({}, None, True, "clear"),
    ({}, 0, False, "clear"),
    ({}, 24, True, "clear"),
    ({}, 25, True, "suspect"),
    ({}, 75, True, "hostile"),
    ({"ipsum": "2"}, None, True, "clear"),
    ({"ipsum": "3"}, None, True, "suspect"),
    ({"tor": ""}, None, True, "suspect"),
    ({"c2intel": "Cobaltstrike", "tor": ""}, 0, True, "hostile"),
    ({"drop4": "SBL1"}, None, True, "hostile"),
])
def test_verdicts(hits, score, ready, expected):
    reputation = None if score is None else {"score": score, "reports": 1}
    assert assess(hits, reputation, ready)[0] == expected


def test_without_sources_nothing_is_called_clear(service, flows):
    flows.append(flow())
    service.scan()
    assert service.endpoints()[0]["verdict"] == "unchecked"


def test_flagged_endpoint_waits_until_decided_even_when_closed(service, flows):
    load(service, "tor", ("8.8.8.8", ""))
    service.store.record([flow()], time.time() - 10 * 86400)
    service.scan()
    row = service.endpoints()[0]
    assert (row["bay"], row["live"]) == ("decide", False)
    assert service.decide("8.8.8.8", "investigate", " look ")
    row = service.endpoints()[0]
    assert (row["bay"], row["decision"]["note"]) == ("working", "look")


def test_expected_endpoint_returns_when_evidence_gets_worse(service, flows):
    flows.append(flow())
    load(service, "tor", ("8.8.8.8", ""))
    service.scan()
    service.decide("8.8.8.8", "expected")
    assert service.endpoints()[0]["bay"] == "quiet"
    load(service, "c2intel", ("8.8.8.8", "Cobaltstrike"))
    assert service.endpoints()[0]["bay"] == "decide"


def test_unknown_addresses_and_decisions_are_refused(service, flows):
    flows.append(flow())
    service.scan()
    assert not service.decide("9.9.9.9", "expected")
    assert not service.decide("nonsense", "expected")
    assert not service.decide("8.8.8.8", "whatever")


def test_old_quiet_endpoints_leave_the_board_and_are_pruned(service):
    service.store.record([flow()], time.time() - 100 * 86400)
    assert service.endpoints() == []
    service.store.prune(time.time() - 90 * 86400)
    assert service.store.flows() == {}


def test_failed_scan_is_reported(service):
    def fail():
        raise OSError
    service._collect = fail
    service.scan()
    assert "failed" in service.state()["scan"]["error"]


def test_inbound_flows_do_not_multiply(service, flows):
    for port in (60001, 60002, 60003):
        flows[:] = [flow(port=port, direction="in", process="sshd")]
        service.scan()
    [row] = service.store.flows()["8.8.8.8"]
    assert (row["port"], row["scans"]) == (50000, 3)


def test_check_reads_logs(service):
    load(service, "c2intel", ("1.1.1.1", "Cobaltstrike"))
    result = service.check("ok 8.8.8.8 bad 1[.]1[.]1[.]1 local 10.0.0.1")
    assert [(r["ip"], r["verdict"]) for r in result["results"]] == [
        ("1.1.1.1", "hostile"), ("8.8.8.8", "clear")]
    assert result["ignored"] == 1


def test_exports(service, flows):
    flows += [flow(process="=cmd|calc"), flow("1.1.1.1"), flow("2606:4700::1111"), flow("9.9.9.9")]
    load(service, "c2intel", ("1.1.1.1", "Cobaltstrike"), ("2606:4700::1111", "x"),
         ("9.9.9.9", "x"))
    service.scan()
    service.decide("9.9.9.9", "expected")
    rows = service.endpoints()
    table = {r["ip"]: r for r in csv.DictReader(io.StringIO(to_csv(rows)))}
    assert table["8.8.8.8"]["processes"] == "'=cmd|calc"
    assert len(json.loads(to_json(rows))) == 4
    first, second = (json.loads(to_stix(rows))["objects"] for _ in range(2))
    assert first == second
    assert {o["pattern"] for o in first} == {
        "[ipv4-addr:value = '1.1.1.1']", "[ipv6-addr:value = '2606:4700::1111']"}


@pytest.mark.parametrize("ip, platform, start", [
    ("1.1.1.1", "linux", "sudo iptables"), ("2606::1", "linux", "sudo ip6tables"),
    ("1.1.1.1", "darwin", "sudo route"), ("1.1.1.1", "win32", "netsh")])
def test_block_command(ip, platform, start):
    command = block_command(ip, platform)
    assert command.startswith(start) and ip in command
