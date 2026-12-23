"""Reading the host's current connections."""

import logging
import socket
import sys
from dataclasses import dataclass, field

import psutil

from tid.addresses import is_public, parse

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Flow:
    ip: str
    port: int
    proto: str
    direction: str  # "out" or "in"
    process: str = ""
    exe: str = ""
    user: str = ""
    pid: int | None = None
    local_port: int = 0
    status: str = ""


@dataclass
class Snapshot:
    flows: list[Flow] = field(default_factory=list)
    limitation: str = ""


def _own_connections():
    """Connections of the processes we may inspect (macOS without root)."""
    for process in psutil.process_iter():
        try:
            for conn in process.net_connections(kind="inet"):
                yield conn, process.pid
        except (psutil.Error, OSError):
            continue


def _describe(pid: int | None, cache: dict) -> tuple[str, str, str]:
    if pid is None:
        return "", "", ""
    if pid not in cache:
        values = []
        try:
            process = psutil.Process(pid)
            for read in (process.name, process.exe, process.username):
                try:
                    values.append(read() or "")
                except (psutil.Error, OSError, KeyError):
                    values.append("")
        except psutil.Error:
            values = ["", "", ""]
        cache[pid] = tuple(values)
    return cache[pid]


def collect() -> Snapshot:
    limitation = ""
    try:
        pairs = [(conn, conn.pid) for conn in psutil.net_connections(kind="inet")]
    except (psutil.AccessDenied, PermissionError):
        pairs = list(_own_connections())
        limitation = "Only your own processes are visible. Run with sudo to see the whole host."

    listening = {
        (conn.type, conn.laddr.port)
        for conn, _ in pairs
        if conn.laddr and (conn.status == psutil.CONN_LISTEN or
                           (conn.type == socket.SOCK_DGRAM and not conn.raddr))
    }
    flows, processes, unowned = [], {}, 0
    for conn, pid in pairs:
        if not conn.raddr or not conn.laddr:
            continue
        address = parse(conn.raddr.ip)
        if address is None or not is_public(address):
            continue
        # Closing sockets no longer belong to a process, so they say nothing about access.
        if pid is None and conn.status == psutil.CONN_ESTABLISHED:
            unowned += 1
        name, exe, user = _describe(pid, processes)
        flows.append(Flow(
            ip=str(address),
            port=conn.raddr.port,
            proto="udp" if conn.type == socket.SOCK_DGRAM else "tcp",
            direction="in" if (conn.type, conn.laddr.port) in listening else "out",
            process=name, exe=exe, user=user, pid=pid,
            local_port=conn.laddr.port,
            status=str(conn.status).replace("CONN_", ""),
        ))
    if unowned and not limitation:
        how = "an administrator prompt" if sys.platform == "win32" else "sudo"
        limitation = (f"Connections without a visible process: {unowned}. "
                      f"Run with {how} to see them.")
    return Snapshot(flows, limitation)
