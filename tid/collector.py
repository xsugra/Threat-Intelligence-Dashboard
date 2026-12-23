"""Reading the host's current connections."""

import logging
import socket
import sys
import time
from dataclasses import dataclass, field, replace

import psutil

from tid.addresses import is_public, parse
from tid.process import ProcessInfo, describe

log = logging.getLogger(__name__)


# States of a connection that has ended but is still listed.
CLOSING = {"TIME_WAIT", "CLOSE_WAIT", "CLOSE", "CLOSING", "LAST_ACK", "FIN_WAIT1", "FIN_WAIT2"}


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
    command: str = ""  # may hold secrets: shown while running, never stored or exported
    parents: tuple[str, ...] = ()
    started: float | None = None
    findings: tuple[str, ...] = ()
    deleted: bool = False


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


class ProcessCache:
    """Remembers processes between scans, because describing one costs far more than a scan."""

    KEEP = 60  # seconds; a process can change its command line without changing its file

    def __init__(self):
        self._entries: dict[int, tuple[tuple, float, ProcessInfo]] = {}
        self._owners: dict[tuple, ProcessInfo] = {}

    def describe(self, pid: int) -> ProcessInfo:
        try:
            process = psutil.Process(pid)
            try:
                identity = (process.create_time(), process.exe())
            except psutil.AccessDenied:
                identity = (process.create_time(), "")
        except (psutil.Error, OSError):
            return ProcessInfo()
        entry = self._entries.get(pid)
        if entry is None or entry[0] != identity or time.monotonic() - entry[1] > self.KEEP:
            entry = (identity, time.monotonic(), describe(pid))
            self._entries[pid] = entry
        return entry[2]

    def owner(self, connection: tuple) -> ProcessInfo:
        """Who had a connection that is now closing and no longer belongs to a process."""
        return replace(self._owners.get(connection, ProcessInfo()), command="")

    def finish(self, owners: dict[tuple, ProcessInfo], pids: set[int]) -> None:
        self._owners = owners
        self._entries = {pid: entry for pid, entry in self._entries.items() if pid in pids}


def collect(cache: ProcessCache | None = None) -> Snapshot:
    cache = cache or ProcessCache()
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
    flows, unowned = [], 0
    processes: dict[int, ProcessInfo] = {}
    owners: dict[tuple, ProcessInfo] = {}
    for conn, pid in pairs:
        if not conn.raddr or not conn.laddr:
            continue
        address = parse(conn.raddr.ip)
        if address is None or not is_public(address):
            continue
        # Closing sockets no longer belong to a process, so they say nothing about access.
        if pid is None and conn.status == psutil.CONN_ESTABLISHED:
            unowned += 1
        connection = (conn.type, conn.laddr.port, address, conn.raddr.port)
        if pid is None:
            process = cache.owner(connection)
        else:
            if pid not in processes:
                processes[pid] = cache.describe(pid)
            process = processes[pid]
        if process.name:
            owners[connection] = process
        flows.append(Flow(
            ip=str(address),
            port=conn.raddr.port,
            proto="udp" if conn.type == socket.SOCK_DGRAM else "tcp",
            direction="in" if (conn.type, conn.laddr.port) in listening else "out",
            process=process.name, exe=process.exe, user=process.user, pid=pid,
            local_port=conn.laddr.port,
            status=str(conn.status).replace("CONN_", ""),
            command=process.command, parents=process.parents, started=process.started,
            findings=process.findings, deleted=process.deleted,
        ))
    cache.finish(owners, set(processes))
    if unowned and not limitation:
        how = "an administrator prompt" if sys.platform == "win32" else "sudo"
        limitation = (f"Connections without a visible process: {unowned}. "
                      f"Run with {how} to see them.")
    return Snapshot(flows, limitation)
