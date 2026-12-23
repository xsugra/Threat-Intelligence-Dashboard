import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import flow

from tid import process
from tid.export import to_csv, to_json
from tid.process import describe, in_temporary_folder, inspect, origin, redact, script_path


@pytest.mark.parametrize("path, platform, expected", [
    ("/tmp/.cache/helper", "linux", True), ("/dev/shm/x", "linux", True),
    ("/usr/../tmp/x", "linux", True), ("/tmpfiles/x", "linux", False),
    ("/usr/bin/curl", "linux", False), ("/home/sam/tmp/x", "linux", False),
    ("/private/var/folders/ab/T/x", "darwin", True), ("/Applications/A.app/A", "darwin", False),
    (r"C:\Users\sam\AppData\Local\Temp\x.exe", "win32", True),
    (r"C:\Users\sam\AppData\Local\Slack\slack.exe", "win32", False),
])
def test_temporary_folders(path, platform, expected):
    assert in_temporary_folder(path, platform) is expected


def test_mounted_app_images_are_not_flagged(monkeypatch):
    monkeypatch.setattr(os.path, "ismount", lambda path: str(path) == "/tmp/.mount_App")
    assert not in_temporary_folder("/tmp/.mount_App/usr/bin/app", "linux")
    assert in_temporary_folder("/tmp/.mount_Fake/usr/bin/app", "linux")


@pytest.mark.parametrize("argv, expected", [
    (["python3", "-u", "/tmp/x.py", "--flag"], "/tmp/x.py"),
    (["/bin/bash", "run.sh"], "/work/run.sh"),
    (["python3.12", "-m", "http.server"], ""), (["bash", "-c", "/tmp/x"], ""),
    (["curl", "/tmp/x"], ""), (["bash"], ""), ([], ""),
])
def test_script_path(argv, expected):
    assert script_path(argv, "/work", "linux") == expected


@pytest.mark.parametrize("command", [
    "mysql --password=hunter2 db", "x --api-key hunter2", "TOKEN=hunter2 run",
    "curl https://sam:hunter2@example.com/", "curl -H Authorization: Bearer hunter2",
    "x --client-secret 'hunter2'",
])
def test_secrets_are_hidden(command):
    assert "hunter2" not in redact(command) and "[hidden]" in redact(command)


def test_describe_a_real_process():
    info = describe(os.getpid())
    assert info.name and info.exe and info.command and info.parents and info.started
    assert describe(2 ** 22 + 1).name == ""


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
def test_program_in_a_temporary_folder_is_found(tmp_path):
    copy = tmp_path / "waiter"
    # Not a coreutils program: the Rust versions quit when their file is renamed.
    copy.write_bytes(Path("/bin/bash").read_bytes())
    copy.chmod(0o755)
    child = subprocess.Popen([copy, "-c", "read"], stdin=subprocess.PIPE)
    try:
        assert describe(child.pid).findings == ("waiter runs from a temporary folder",)
        copy.unlink()
        assert describe(child.pid).deleted
    finally:
        child.kill()
        child.communicate()


def test_inspect(tmp_path):
    file = tmp_path / "program"
    file.write_bytes(b"content")
    assert inspect(str(file))["sha256"] == hashlib.sha256(b"content").hexdigest()
    assert inspect(str(tmp_path / "missing")) is None


def test_origin_of_a_system_program():
    if sys.platform == "win32":
        path, state = os.path.expandvars(r"%SystemRoot%\System32\notepad.exe"), "signed"
    elif sys.platform == "darwin":
        path, state = "/bin/ls", "signed"
    elif os.path.exists("/usr/bin/dpkg-query"):
        path, state = "/usr/bin/dpkg-query", "packaged"
    else:
        pytest.skip("no known package manager")
    answer = origin(path)
    assert answer["state"] == state and answer["by"]


def test_origin_of_an_unknown_file(tmp_path):
    file = tmp_path / "$(calc) 'x.exe"
    file.write_bytes(Path(sys.executable).read_bytes()[:4096] if sys.platform == "win32" else b"x")
    assert origin(str(file))["state"] in ("unsigned", "unpackaged", "unknown", "invalid")


def test_a_broken_tool_is_unknown_not_unsigned(monkeypatch):
    def hang(*args, **kwargs):
        raise subprocess.TimeoutExpired("x", 1)
    monkeypatch.setattr(process, "_run", hang)
    monkeypatch.setattr(os.path, "exists", lambda path: True)
    assert origin("/usr/bin/x")["state"] == "unknown"


def test_findings_flag_the_endpoint_and_outlive_the_process(service, flows):
    flows.append(flow(findings=("curl runs from a temporary folder",)))
    service.scan()
    flows.clear()
    service.scan()
    [row] = service.endpoints()
    assert (row["verdict"], row["bay"], row["live"]) == ("suspect", "decide", False)
    service.decide("8.8.8.8", "expected")
    assert service.endpoints()[0]["bay"] == "quiet"


def test_each_file_is_read_once_until_it_changes(service, flows, tmp_path, monkeypatch):
    file, reads = tmp_path / "program", []
    file.write_bytes(b"one")
    monkeypatch.setattr("tid.service.inspect", lambda path: reads.append(path) or inspect(path))
    monkeypatch.setattr(process, "origin", lambda path: {"state": "invalid", "by": ""})
    flows += [flow(exe=str(file)), flow("1.1.1.1", exe=str(file))]
    service.scan()
    service.enrich()
    service.enrich()
    assert len(reads) == 1
    assert {r["reasons"][0]["text"] for r in service.endpoints()} == {
        "curl was changed after it was signed"}
    file.write_bytes(b"other")
    service.enrich()
    assert len(reads) == 2


def test_command_lines_are_not_stored_or_exported(service, flows, tmp_path):
    flows.append(flow(command="run PRIVATE", exe=sys.executable))
    service.scan()
    service.enrich()
    rows = service.endpoints()
    assert rows[0]["sockets"][0]["command"] == "run PRIVATE"
    assert "PRIVATE" not in to_json(rows) + to_csv(rows)
    digest = json.loads(to_json(rows))[0]["executables"][sys.executable]["sha256"]
    assert digest in to_csv(rows)
    stored = b"".join(p.read_bytes() for p in tmp_path.glob("tid.sqlite3*"))
    assert b"PRIVATE" not in stored

