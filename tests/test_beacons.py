import random
import socket
import time
from types import SimpleNamespace as NS

import psutil
import pytest
from conftest import flow

from tid.beacons import ContactTracker, find_rhythm, period_text
from tid.collector import ProcessCache, collect
from tid.process import ProcessInfo, vouched


def beacon(period, jitter=0.0, count=24, scan=5, seed=1):
    rng, now, times = random.Random(seed), 0.0, []
    for _ in range(count):
        now += period * (1 - jitter * rng.random())
        times.append((now // scan + 1) * scan)
    return times


@pytest.mark.parametrize("period, jitter", [(45, .2), (60, 0), (60, .37), (300, .3), (3600, .3)])
def test_beacons_are_found(period, jitter):
    rhythm = find_rhythm(beacon(period, jitter), 5)
    assert rhythm and period * (1 - jitter) - 5 <= rhythm.period <= period + 5


def test_random_traffic_is_not():
    for seed in range(20):
        rng, now, times = random.Random(seed), 0.0, []
        for _ in range(100):
            now += rng.expovariate(1 / 120)
            times.append(now)
            assert find_rhythm(times, 5) is None


def test_too_few_too_fast_and_empty():
    assert find_rhythm([], 5) is None
    assert find_rhythm(beacon(60, count=11), 5) is None
    assert find_rhythm(beacon(20), 5) is None


def test_bursts_and_a_restart_do_not_hide_a_beacon():
    times = beacon(60)
    doubled = sorted(times + [t + 5 for t in times])
    assert find_rhythm(doubled, 5).period == pytest.approx(60, abs=5)
    paused = times[:12] + [t + 40_000 for t in times[12:]]
    assert find_rhythm(paused, 5)


def conn_flow(local_port, direction="out"):
    from dataclasses import replace
    return replace(flow(direction=direction), local_port=local_port)


def test_only_new_outgoing_connections_are_contacts():
    tracker = ContactTracker()
    assert tracker.observe([conn_flow(1)], 100, 5) == set(), "age unknown at the first scan"
    assert tracker.observe([conn_flow(1)], 105, 5) == set()
    assert tracker.observe([conn_flow(1), conn_flow(2)], 110, 5) == {("8.8.8.8", 443)}
    assert tracker.observe([conn_flow(3, "in")], 115, 5) == set()
    assert tracker.observe([conn_flow(4)], 900, 5) == set(), "the machine was asleep"


@pytest.mark.parametrize("name, state, expected", [
    ("firefox", "packaged", True), ("Slack", "signed", True), ("helper", "unsigned", False),
    ("helper", "unpackaged", False), ("python3", "packaged", False), ("bash", "signed", False),
    ("helper", "", False)])
def test_vouched(name, state, expected):
    assert vouched(name, state) is expected


def play(service, flows, monkeypatch, period=60, count=14):
    clock = [time.time() - 3600]
    monkeypatch.setattr("tid.service.time.time", lambda: clock[0])
    port = 40000
    for step in range(count * period // 5):
        flows.clear()
        if step % (period // 5) == 0:
            port += 1
            flows.append(conn_flow(port))
        service.scan()
        clock[0] += 5


@pytest.mark.parametrize("state, verdict, bay", [
    ("packaged", "unchecked", "quiet"), ("unpackaged", "suspect", "decide")])
def test_only_unvouched_programs_are_flagged(service, flows, monkeypatch, state, verdict, bay):
    play(service, flows, monkeypatch)
    service.store.set_executable("/usr/bin/curl", {
        "sha256": "", "origin": {"state": state, "by": ""}, "fingerprint": "", "checked": 0})
    [row] = service.endpoints()
    assert (row["verdict"], row["bay"]) == (verdict, bay)
    [rhythm] = row["rhythms"]
    assert rhythm["text"] == "curl connects about every 60 seconds"
    assert len(rhythm["times"]) >= 12
    service.decide("8.8.8.8", "expected")
    assert service.endpoints()[0]["bay"] == "quiet"


def test_closing_connections_keep_their_owner(monkeypatch):
    def conn(status, pid):
        return NS(raddr=NS(ip="8.8.8.8", port=443), laddr=NS(ip="10.0.0.2", port=5),
                  status=status, type=socket.SOCK_STREAM, pid=pid)
    now = [conn("ESTABLISHED", 7)]
    monkeypatch.setattr(psutil, "net_connections", lambda kind: now)
    cache = ProcessCache()
    monkeypatch.setattr(cache, "describe", lambda pid: ProcessInfo("curl", command="curl x"))
    assert collect(cache).flows[0].command == "curl x"
    now[:] = [conn("TIME_WAIT", None)]
    for _ in range(2):
        [closing] = collect(cache).flows
        assert (closing.process, closing.pid, closing.command) == ("curl", None, "")


def test_contacts_are_bounded(service):
    for second in range(150):
        service.store.add_contacts([("8.8.8.8", 443)], second)
    assert service.store.contacts("8.8.8.8", 443) == list(range(50, 150))


@pytest.mark.parametrize("seconds, text", [
    (60, "60 seconds"), (300, "5 minutes"), (3600, "60 minutes"), (7200, "2 hours"),
    (9000, "2.5 hours")])
def test_period_text(seconds, text):
    assert period_text(seconds) == text
