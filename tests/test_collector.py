import socket
from types import SimpleNamespace as NS

import psutil
import pytest

from tid import collector
from tid.process import ProcessInfo


def conn(raddr, lport=50000, status="ESTABLISHED", kind=socket.SOCK_STREAM, pid=None):
    return NS(raddr=raddr and NS(ip=raddr[0], port=raddr[1]), laddr=NS(ip="10.0.0.2", port=lport),
              status=status, type=kind, pid=pid)


def use(monkeypatch, *connections):
    monkeypatch.setattr(psutil, "net_connections", lambda kind: list(connections))


def test_direction_comes_from_listening_ports(monkeypatch):
    use(monkeypatch, conn(None, 22, "LISTEN"), conn(("8.8.8.8", 60000), 22),
        conn(("1.1.1.1", 443)), conn(("192.168.1.5", 443)))
    flows = collector.collect().flows
    assert [(f.ip, f.direction) for f in flows] == [("8.8.8.8", "in"), ("1.1.1.1", "out")]


def test_hidden_owners_are_reported(monkeypatch):
    use(monkeypatch, conn(("8.8.8.8", 443)), conn(("1.1.1.1", 443), status="TIME_WAIT"))
    assert collector.collect().limitation.startswith("Connections without a visible process: 1.")


@pytest.mark.parametrize("error", [psutil.AccessDenied(), PermissionError()])
def test_without_root_on_macos_own_processes_are_read(monkeypatch, error):
    def denied(kind):
        raise error
    readable = NS(pid=7, net_connections=lambda kind: [conn(("8.8.8.8", 443))])
    refused = NS(pid=1, net_connections=denied)
    monkeypatch.setattr(psutil, "net_connections", denied)
    monkeypatch.setattr(psutil, "process_iter", lambda: [refused, readable])
    monkeypatch.setattr(collector, "describe", lambda pid: ProcessInfo("curl"))
    snapshot = collector.collect()
    assert [(f.ip, f.pid) for f in snapshot.flows] == [("8.8.8.8", 7)]
    assert "sudo" in snapshot.limitation


def test_real_host_can_be_read():
    collector.collect()
