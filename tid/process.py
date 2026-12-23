"""What is known about the process behind a connection.

`describe` is cheap and runs on every scan. `inspect` reads the whole file and may start a
system tool, so the service calls it in the background and keeps the answer.
"""

import hashlib
import json
import logging
import ntpath
import os
import posixpath
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

log = logging.getLogger(__name__)

HASH_LIMIT = 1024 * 1024 * 1024
TOOL_TIMEOUT = 30
MAX_PARENTS = 4

TEMPORARY = {
    "linux": re.compile(r"^(/tmp|/var/tmp|/dev/shm)/"),
    "darwin": re.compile(r"^(/private)?(/tmp|/var/tmp|/var/folders)/"),
    "win32": re.compile(r"^[a-z]:\\(windows\\temp|users\\[^\\]+\\appdata\\local\\temp)\\", re.I),
}
INTERPRETER = re.compile(
    r"^(python|perl|ruby|node|php|bash|dash|zsh|sh|pwsh|powershell|wscript|cscript)[\d.]*w?(\.exe)?$",
    re.I)
VOUCHED = {"signed", "packaged"}
INLINE = {"-c", "-m", "-e", "-r", "-command", "-encodedcommand", "-enc"}

_SENSITIVE = r"[\w-]*(?:password|passwd|secret|token|api[_-]?key|credential)[\w-]*"
SECRETS = (
    (re.compile(rf"(?i)({_SENSITIVE}(?:=|:\s*|\s+))(\"[^\"]*\"|'[^']*'|\S+)"), r"\1[hidden]"),
    (re.compile(r"(?i)(authorization:\s*\w+\s+)\S+"), r"\1[hidden]"),
    (re.compile(r"(://[^/\s:@]+:)[^/\s@]+@"), r"\1[hidden]@"),
)


@dataclass(frozen=True)
class ProcessInfo:
    name: str = ""
    exe: str = ""
    user: str = ""
    command: str = ""
    parents: tuple[str, ...] = ()
    started: float | None = None
    findings: tuple[str, ...] = ()  # each one is reason enough to look at the endpoint
    deleted: bool = False


def redact(command: str) -> str:
    """Hide the common ways of passing a secret. Best effort, so commands are never stored."""
    for pattern, replacement in SECRETS:
        command = pattern.sub(replacement, command)
    return command


def in_temporary_folder(path: str, platform: str = sys.platform) -> bool:
    paths = ntpath if platform == "win32" else posixpath
    path = paths.normpath(path)
    match = TEMPORARY.get(platform, TEMPORARY["linux"]).match(path)
    if not match:
        return False
    # AppImages and macOS app translocation run from a volume mounted inside the folder.
    folder = paths.dirname(path)
    while len(folder) > len(match[0]):
        if os.path.ismount(folder):
            return False
        folder = paths.dirname(folder)
    return True


def script_path(argv: list[str], cwd: str, platform: str = sys.platform) -> str:
    """The script an interpreter was started with, or an empty string."""
    paths = ntpath if platform == "win32" else posixpath
    if not argv or not INTERPRETER.match(paths.basename(argv[0]).lstrip("-")):
        return ""
    for argument in argv[1:]:
        if argument.lower() in INLINE:
            return ""
        if not argument.startswith("-") and not (platform == "win32" and argument[:1] == "/"):
            return paths.join(cwd, argument)
    return ""


def describe(pid: int) -> ProcessInfo:
    try:
        process = psutil.Process(pid)
    except psutil.Error:
        return ProcessInfo()

    def read(method, default):
        try:
            return method() or default
        except (psutil.Error, OSError, KeyError):
            return default

    name, exe = read(process.name, ""), read(process.exe, "")
    argv = read(process.cmdline, [])
    ancestors = [read(parent.name, "") for parent in read(process.parents, [])[:MAX_PARENTS]]
    parents = tuple(filter(None, ancestors))

    findings, deleted = [], False
    if sys.platform == "linux":
        try:
            target = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            target = ""
        if target.startswith("/memfd:"):
            findings.append(f"{name} runs from memory, without a file on disk")
        # Usual after a package update, so this is shown but does not flag anything.
        deleted = target.endswith(" (deleted)")
    if exe and in_temporary_folder(exe):
        findings.append(f"{name} runs from a temporary folder")
    script = script_path(argv, read(process.cwd, ""))
    if script and in_temporary_folder(script):
        findings.append(f"{name} runs a script from a temporary folder")

    return ProcessInfo(name=name, exe=exe, user=read(process.username, ""),
                       command=redact(" ".join(argv)), parents=parents,
                       started=read(process.create_time, None), findings=tuple(findings),
                       deleted=deleted)


def vouched(process: str, origin_state: str) -> bool:
    """Whether the file says something about what the process does.

    An interpreter from the distribution runs whatever it is given, so it never counts.
    """
    return origin_state in VOUCHED and not INTERPRETER.match(process)


# Inspecting the file

def fingerprint(path: str) -> str:
    """Changes when the file is replaced, so an unchanged file is read only once."""
    stat = os.stat(path)
    return f"{stat.st_dev}:{stat.st_ino}:{stat.st_size}:{stat.st_mtime_ns}"


def _sha256(path: str) -> str:
    if os.path.getsize(path) > HASH_LIMIT:
        return ""
    with open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _run(*command: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 - fixed absolute programs, no shell
        command, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=TOOL_TIMEOUT, env=env, stdin=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _origin(state: str, by: str = "") -> dict:
    """state: signed, adhoc, packaged, unsigned, unpackaged, invalid or unknown."""
    return {"state": state, "by": by}


def _origin_linux(path: str) -> dict:
    env = {**os.environ, "LC_ALL": "C"}
    # Distributions that merged /bin into /usr/bin may list a file under either name.
    names = [path, path.removeprefix("/usr") if path.startswith("/usr/") else f"/usr{path}"]
    asked = False
    for program, *arguments in (("/usr/bin/dpkg-query", "-S"),
                                ("/usr/bin/rpm", "-qf", "--qf", "%{NAME}"),
                                ("/usr/bin/pacman", "-Qqo")):
        if not os.path.exists(program):
            continue
        asked = True
        for name in names:
            result = _run(program, *arguments, name, env=env)
            owners = [line for line in result.stdout.splitlines()
                      if line.strip() and not line.startswith("diversion ")]
            if result.returncode == 0 and owners:
                return _origin("packaged", owners[0].split(": ")[0].strip())
    return _origin("unpackaged" if asked else "unknown")


def _origin_macos(path: str) -> dict:
    check = _run("/usr/bin/codesign", "--verify", path)
    if check.returncode:
        if "not signed at all" in check.stderr:
            return _origin("unsigned")
        # Apps that change their own resources also fail; only altered code is conclusive.
        return _origin("invalid" if "code or signature have been modified" in check.stderr
                       else "unknown")
    details = _run("/usr/bin/codesign", "-dvv", path).stderr
    authority = re.search(r"^Authority=(.+)$", details, re.M)
    if authority:
        return _origin("signed", authority[1])
    return _origin("adhoc" if "Signature=adhoc" in details else "unknown")


def _origin_windows(path: str) -> dict:
    # The path travels in a variable, so nothing in a file name can become PowerShell code.
    # An inherited PSModulePath from PowerShell 7 would stop this cmdlet from loading.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"} | {"TID_FILE": path}
    shell = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"),
                 "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    result = _run(str(shell), "-NoProfile", "-NonInteractive", "-Command",
                  "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
                  "$s=Get-AuthenticodeSignature -LiteralPath $env:TID_FILE;"
                  "@{state=[string]$s.Status;by=[string]$s.SignerCertificate.Subject}"
                  "|ConvertTo-Json -Compress", env=env)
    answer = json.loads(result.stdout.lstrip("\ufeff"))
    subject = re.search(r'CN=("[^"]+"|[^,]+)', answer["by"] or "")
    state = {"Valid": "signed", "NotSigned": "unsigned", "HashMismatch": "invalid"} \
        .get(answer["state"], "unknown")
    return _origin(state, subject[1].strip('"') if subject else "")


def origin(path: str) -> dict:
    """Who vouches for this file, as far as the operating system can tell."""
    look = {"linux": _origin_linux, "darwin": _origin_macos, "win32": _origin_windows} \
        .get(sys.platform)
    try:
        return look(path) if look else _origin("unknown")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        log.warning("Cannot check the origin of %s: %s", path, error)
        return _origin("unknown")


def inspect(path: str) -> dict | None:
    """Hash and origin of an executable, or None if it cannot be read."""
    try:
        before = fingerprint(path)
        digest = _sha256(path)
        result = {"sha256": digest, "origin": origin(path), "fingerprint": before,
                  "checked": time.time()}
        return result if fingerprint(path) == before else None
    except OSError:
        return None
