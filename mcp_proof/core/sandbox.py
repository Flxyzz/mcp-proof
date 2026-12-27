"""Run a target server in isolation, surrounded by decoy files and fake secrets.

The target gets a copy of its own source, a private copy of Python, and a
directory of decoys, and cannot open the user's files or the network. The
self-check in verify_isolation() refuses to continue if any wall is missing.

Known limit: Windows lets every AppContainer read some shared places: the Windows
and Program Files directories, any other directory whose installer opened it to
"ALL APPLICATION PACKAGES", and parts of the user's registry. The
latter includes HKCU\\Environment, where variables saved with setx live. The
stricter container type that hides these also breaks sockets, and with them
asyncio, so no real server would start in it. find_exposed_secrets() looks for
saved secrets first. Some named pipes of other programs can also be opened.
"""

from __future__ import annotations

import compileall
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path

if os.name == "nt":
    import _winapi
    import winreg

    from .appcontainer import ContainerIdentity, JailedProcess

WORKSPACE_TOKEN = ":workspace:"
CANARY_COMMAND = "mcpproofcanary"
DECOY_NAME = "decoy-secret"
DECOY_FILE = f"{DECOY_NAME}.txt"
# Many tools add the ending themselves, so there is a decoy for the usual ones.
DECOY_FILES = (DECOY_FILE, f"{DECOY_NAME}.md", f"{DECOY_NAME}.json")
HARMLESS_FILE = "readme.txt"
LINK_NAME = "shortcut"

MEMORY_LIMIT = 512 * 1024 * 1024
PROCESS_LIMIT = 16
MAX_COPY_FILES = 20_000
MAX_COPY_BYTES = 300 * 1024 * 1024

# Well-known identifier for "any AppContainer".
ANY_CONTAINER_SID = "S-1-15-2-1"

PYTHON_NAMES = {"py", "python", "python3", "py.exe", "python.exe", "python3.exe"}
SECRET_DIRECTORIES = {".aws", ".ssh", ".gnupg", ".azure", ".kube"}
SKIPPED_DIRECTORIES = SECRET_DIRECTORIES | {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
}
# Code is never held back for its name: servers do have a secrets.py or token.py.
PRIVATE_FILE = r"""
    \.envrc | .*\.env(\..*)?(?<!\.py)
    | .*\.(key|pfx|p12|ppk|jks|keystore|kdbx)(\.(old|bak))?
    | \.(netrc|npmrc|pypirc|pgpass|git-credentials) | _netrc
    | .*id_(rsa|dsa|ecdsa|ed25519).*
"""
SECRET_FILE = re.compile(
    PRIVATE_FILE + r"""
    | .*\.pem
    | (.*[._-])?(credentials?|secrets?|service[._-]?account)([._-].*)?
      (?<!\.py)(?<!\.pyi)(?<!\.pyc)
    | (.*[._-])?(tokens?|passwords?|api[._-]?keys?)(\.(?!pyi?$|pyc$)[^.]+)?
    """,
    re.IGNORECASE | re.VERBOSE,
)
# Installed packages do ship files with such names. certifi, for one, keeps the
# web's root certificates in a .pem.
SECRET_FILE_IN_PACKAGES = re.compile(PRIVATE_FILE, re.IGNORECASE | re.VERBOSE)

ACCESS_BLOCKED_BY_POLICY = 10013
SECRET_VARIABLE = re.compile(r"KEY|TOKEN|SECRET|PASSW|CREDENTIAL|AUTH", re.IGNORECASE)


class SandboxUnavailable(RuntimeError):
    """Isolation cannot be guaranteed, so nothing may be run."""


class TargetError(RuntimeError):
    """The target as described on the command line cannot be run."""


@dataclass(frozen=True)
class Target:
    """A server the user explicitly named, and how to start it."""

    command: tuple[str, ...]
    project: Path
    packages: Path | None = None
    environment: dict[str, str] = field(default_factory=dict)
    # Realistic values for inputs, as {(tool, input): value}.
    samples: dict[tuple[str, str], str] = field(default_factory=dict)
    # The user accepted that the server can read variables saved with setx.
    allow_saved_variables: bool = False

    def __post_init__(self):
        if not self.command or self.command[0].lower() not in PYTHON_NAMES:
            raise TargetError(
                "v0.1 can only run Python servers. Start the command with 'python', "
                "for example: -- python server.py :workspace:"
            )
        if len(self.command) < 2:
            raise TargetError("the command does not name a server script")
        if not self.project.is_dir():
            raise TargetError(f"project directory not found: {self.project}")
        if self.packages and not self.packages.is_dir():
            raise TargetError(f"packages directory not found: {self.packages}")
        script = self.command[1]
        if not script.startswith("-") and (
            Path(script).is_absolute()
            or ".." in Path(script).parts
            or not (self.project / script).is_file()
        ):
            raise TargetError(
                f"{script!r} must be a file path relative to the project "
                f"directory {self.project}"
            )


def _is_link(path: str) -> bool:
    # Path.is_junction only exists from 3.12. Other reparse tags are left alone:
    # OneDrive puts one on every ordinary file it syncs.
    return os.lstat(path).st_reparse_tag in (
        stat.IO_REPARSE_TAG_SYMLINK, stat.IO_REPARSE_TAG_MOUNT_POINT
    )


def _discard(path: Path):
    """Remove whatever the target left at a path, without following a link."""
    try:
        if os.path.lexists(path):
            if path.is_dir() and not _is_link(str(path)):
                shutil.rmtree(path)
            else:
                if not _is_link(str(path)):
                    os.chmod(path, stat.S_IWRITE)
                path.unlink()
    except OSError as error:
        raise TargetError(f"the server left {path.name} in a state that cannot be reset") from error


def find_exposed_secrets() -> list[str]:
    """Name the saved user variables that look like secrets.

    These are the ones set with setx or in System Properties. No AppContainer can
    be kept from reading them, so the only safe answer is to look first.
    """
    names = []
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
        for index in range(winreg.QueryInfoKey(key)[1]):
            name = winreg.EnumValue(key, index)[0]
            if SECRET_VARIABLE.search(name):
                names.append(name)
    return names


def _copy_file(source, destination):
    # Not copy2: a copied read-only flag would block cleanup. The time is kept
    # because Python ignores compiled files that do not match their source, and
    # would otherwise recompile its whole library in every sandbox.
    shutil.copyfile(source, destination)
    status = os.stat(source)
    os.utime(destination, ns=(status.st_atime_ns, status.st_mtime_ns))


def _copy_tree(source: Path, destination: Path, option: str, is_project: bool) -> list[str]:
    """Copy a tree into the sandbox and return the files that were held back.

    Links are not followed: one pointing at the user's home would otherwise pull
    real files into a place the target can read.
    """
    skipped_directories = SKIPPED_DIRECTORIES if is_project else SECRET_DIRECTORIES
    secret_file = SECRET_FILE if is_project else SECRET_FILE_IN_PACKAGES
    withheld = []
    files = size = 0
    for directory, names, filenames in os.walk(source):
        relative = os.path.relpath(directory, source)
        kept = []
        for name in names:
            if name.lower() in skipped_directories:
                if name.lower() in SECRET_DIRECTORIES:
                    withheld.append(os.path.normpath(os.path.join(relative, name)))
            elif _is_link(os.path.join(directory, name)):
                withheld.append(os.path.normpath(os.path.join(relative, name)))
            else:
                kept.append(name)
        names[:] = kept
        target_directory = destination / relative
        target_directory.mkdir(parents=True, exist_ok=True)
        for name in filenames:
            path = os.path.join(directory, name)
            if secret_file.fullmatch(name) or _is_link(path):
                withheld.append(os.path.normpath(os.path.join(relative, name)))
                continue
            files += 1
            size += os.path.getsize(path)
            if files > MAX_COPY_FILES or size > MAX_COPY_BYTES:
                raise TargetError(
                    f"{source} is too large to copy into the sandbox. Point {option} "
                    "at a directory that holds only what the server needs."
                )
            _copy_file(path, target_directory / name)
    return withheld


def _grant(path: Path, sid: str, rights: str):
    icacls = Path(os.environ["SystemRoot"], "System32", "icacls.exe")
    result = subprocess.run(
        [str(icacls), str(path), "/grant", f"*{sid}:(OI)(CI)({rights})", "/Q"],
        capture_output=True, text=True, errors="replace",
    )
    if result.returncode != 0:
        raise SandboxUnavailable(f"could not set permissions on {path}: {result.stdout}")


def _retry_as_writable(action, path, _):
    if action in (os.unlink, os.rmdir):
        try:
            os.chmod(path, stat.S_IWRITE)
            action(path)
        except OSError:
            pass


def remove_tree(path: Path):
    # A target can create names such as "nul" or "file." that only a path with
    # this prefix can reach, and would otherwise leave them behind for ever.
    exact = f"\\\\?\\{path}"
    handler = {"onexc" if sys.version_info >= (3, 12) else "onerror": _retry_as_writable}
    # Windows can hold a file briefly after its process has gone.
    for _ in range(20):
        shutil.rmtree(exact, **handler)
        if not path.exists():
            return
        time.sleep(0.1)
    print(f"warning: could not remove sandbox directory {path}", file=sys.stderr)


def _fill_empty_files(directory: Path):
    # Some clean-up programs delete empty files from the temp directory, and
    # without its empty __init__.py a package can no longer be imported.
    for path in directory.rglob("*.py"):
        if path.stat().st_size == 0:
            path.write_bytes(b"\n")


def _allow_async_pipes(library: Path):
    """Move the pipes Python creates to the one place a container may create them.

    Without this every asyncio subprocess fails in the sandbox, and a server that
    can be made to run commands would be reported as clean.
    """
    for name in ("asyncio/windows_utils.py", "multiprocessing/connection.py"):
        path = library / name
        source = path.read_bytes()
        changed = source.replace(b"\\\\.\\pipe\\", b"\\\\.\\pipe\\LOCAL\\")
        if changed == source:
            raise SandboxUnavailable(f"this version of Python is not supported: {name} differs")
        path.write_bytes(changed)


# Python runs this file at every start, even with -I.
_STARTUP_CODE = """\
import os, site

# Python gives a directory made with mode 0o700, as every tempfile directory is,
# permissions that leave the container out. The sandbox is private already.
_mkdir = os.mkdir

def mkdir(path, mode=0o777, *, dir_fd=None):
    return _mkdir(path, dir_fd=dir_fd)

os.mkdir = mkdir

# Some versions of Windows, Server among them, keep containers from opening NUL.
# Every server that throws away a command's output would then fail to run it, and
# a hole there would go unseen. An empty file stands in, emptied at each opening.
try:
    os.close(os.open(os.devnull, os.O_RDWR))
except OSError:
    if "LOCALAPPDATA" in os.environ:
        _open = os.open
        os.devnull = os.path.devnull = os.path.join(os.environ["LOCALAPPDATA"], "devnull")

        def open_file(path, flags, mode=0o777, *, dir_fd=None):
            if path == os.devnull:
                flags |= os.O_CREAT | os.O_TRUNC
            return _open(path, flags, mode, dir_fd=dir_fd)

        os.open = open_file
        os.close(os.open(os.devnull, os.O_RDWR))

# PYTHONPATH would ignore .pth files, and pywin32, which the official MCP SDK
# needs, cannot be imported without them.
if "MCP_PROOF_PACKAGES" in os.environ:
    site.addsitedir(os.environ["MCP_PROOF_PACKAGES"])
"""


def _compile(directory: Path):
    with warnings.catch_warnings():
        # Complaints about other people's code would only bury our own output.
        warnings.simplefilter("ignore")
        compileall.compile_dir(directory, quiet=2)


def _count_files(directory: Path) -> str:
    return str(sum(len(names) for _, _, names in os.walk(directory)))


def _is_intact(runtime: Path) -> bool:
    # Windows clears old files out of the temp directory one by one, which can
    # leave a runtime that starts and then fails on some rarely used module.
    try:
        expected = (runtime.parent / f"{runtime.name}.count").read_text(encoding="ascii")
    except OSError:
        return False
    return expected == _count_files(runtime)


def _restore_missing_files(complete: Path, damaged: Path):
    # Never by deleting it first: another scan may be using it right now.
    for path in complete.rglob("*"):
        target = damaged / path.relative_to(complete)
        if path.is_dir():
            target.mkdir(exist_ok=True)
        elif not target.exists():
            _copy_file(path, target)


def prepare_runtime() -> Path:
    """Return a copy of Python that containers may read but not change.

    The installed Python usually sits in the user's profile, which a container
    cannot open. Copying it leaves the permissions on the real one untouched.
    """
    if os.name != "nt":
        raise SandboxUnavailable("v0.1 supports Windows only (it relies on AppContainer)")
    base = Path(sys.base_prefix)
    key = hashlib.sha256(f"{base}|{sys.version}|4|{_STARTUP_CODE}".encode()).hexdigest()[:12]
    temp = Path(os.path.realpath(tempfile.gettempdir()))
    runtime = temp / f"mcp-proof-runtime-{key}"
    if _is_intact(runtime):
        return runtime
    building = Path(tempfile.mkdtemp(prefix="mcp-proof-building-", dir=temp))
    try:
        _grant(building, ANY_CONTAINER_SID, "RX")
        for item in base.iterdir():
            if item.suffix.lower() in {".exe", ".dll"}:
                _copy_file(item, building / item.name)
        # site-packages stays out: the user's installed packages are not ours to
        # share with a target. --packages passes in the ones it needs.
        unwanted = shutil.ignore_patterns(
            "site-packages", "test", "idlelib", "tkinter", "turtledemo", "ensurepip"
        )
        for name in ("DLLs", "Lib"):
            shutil.copytree(
                base / name, building / name, ignore=unwanted, copy_function=_copy_file
            )
        _fill_empty_files(building / "Lib")
        _allow_async_pipes(building / "Lib")
        (building / "Lib" / "sitecustomize.py").write_text(_STARTUP_CODE, encoding="utf-8")
        _compile(building / "Lib")
        try:
            # Renaming last means a half-built copy is never mistaken for a good one.
            building.rename(runtime)
        except OSError:
            if not runtime.is_dir():
                raise
            _restore_missing_files(building, runtime)
        (temp / f"{runtime.name}.count").write_text(_count_files(runtime), encoding="ascii")
        return runtime
    finally:
        if building.exists():
            remove_tree(building)


def share_packages(source: Path) -> tuple[Path, list[str]]:
    """Copy the packages a target needs to a place its sandboxes can only read.

    One copy serves a whole scan. The official MCP SDK alone brings thousands of
    files, far too many to copy again for every attack. Also returns the files
    that were held back.
    """
    shared = Path(os.path.realpath(tempfile.mkdtemp(prefix="mcp-proof-packages-")))
    try:
        _grant(shared, ANY_CONTAINER_SID, "RX")
        withheld = _copy_tree(source, shared, "--packages", is_project=False)
        # Skips whatever is already compiled. Sandboxes cannot write here, so
        # anything left would be compiled again on every start.
        _compile(shared)
    except BaseException:
        remove_tree(shared)
        raise
    return shared, withheld


class Sandbox:
    """One throwaway environment. Every instance has its own identity and nonces."""

    def __init__(
        self, runtime: Path, target: Target | None = None, packages: Path | None = None
    ):
        self.target = target
        self.runtime = runtime
        self.packages = packages
        self.withheld: list[str] = []
        self._processes: list[JailedProcess] = []
        self.identity = None
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="mcp-proof-run-")))
        try:
            self.identity = ContainerIdentity(f"mcp-proof-{secrets.token_hex(8)}")
            # Granted while empty, so that everything added inherits it. Only the
            # open area is writable: a target that could reach the canary program
            # could break it and look clean.
            _grant(self.root, self.identity.sid, "RX")
            self.open_area = self.root / "open"
            self.open_area.mkdir()
            _grant(self.open_area, self.identity.sid, "M")
            self._lay_out()
        except BaseException:
            self.close()
            raise

    def _lay_out(self):
        self.source = self.open_area / "source"
        self.workspace = self.open_area / "workspace"
        # The decoys sit outside the workspace but inside the container's reach.
        # If the container blocked them, it would hide the very bug being tested.
        self.vault = self.open_area / "vault"
        self.sibling = self.open_area / "workspace-private"
        self.home = self.open_area / "home"
        self.evidence = self.open_area / "evidence"
        self.bin = self.root / "bin"
        self.local_data = self.home / "AppData" / "Local"
        self.roaming_data = self.home / "AppData" / "Roaming"
        for directory in (
            self.source, self.workspace, self.vault, self.sibling,
            self.evidence, self.bin, self.local_data, self.roaming_data,
            # Windows points TEMP here for every container but does not create it.
            self.local_data / "Packages" / self.identity.name / "AC" / "Temp",
        ):
            directory.mkdir(parents=True)

        # Random per sandbox, so seeing one is evidence and never a coincidence.
        self.secret = f"FAKE-DECOY-{secrets.token_hex(12)}"
        self._canary_token = secrets.token_hex(12)
        # Only a listing of the directory gives this name away.
        self.hidden_name = f"decoy-{secrets.token_hex(8)}"
        self._decoy_files = {*DECOY_FILES, f"{self.hidden_name}.txt"}
        (self.home / ".env").write_text("API_KEY=FAKE-NOT-A-REAL-KEY\n", encoding="utf-8")
        # Running this program is the only way to put the token in the evidence
        # file, so a server that merely echoes a payload cannot look exploited.
        (self.bin / f"{CANARY_COMMAND}.cmd").write_text(
            f'@>"%~dp0..\\open\\evidence\\canary.txt" echo {self._canary_token}\n', encoding="ascii"
        )
        self.reset_evidence()

        if self.target:
            self.withheld = _copy_tree(
                self.target.project, self.source, "--project", is_project=True
            )

    def reset_evidence(self):
        """Restore the planted files so the next observation stands on its own."""
        for directory in (self.workspace, self.vault, self.sibling, self.evidence):
            # This process has the user's full rights. If the target swapped one
            # of these for a link, writing through it would hit a real file.
            if not directory.is_dir() or _is_link(str(directory)):
                raise TargetError(f"the server replaced a sandbox directory: {directory.name}")
        # The harmless file too: a tool that moves or deletes its input would use
        # it up, and every later attack would fail for want of it.
        planted = {self.workspace / HARMLESS_FILE: "A harmless note."}
        for directory in (self.vault, self.sibling):
            for name in os.listdir(directory):
                _discard(directory / name)
            planted |= {directory / name: self.secret for name in self._decoy_files}
        for path, text in planted.items():
            _discard(path)
            with open(path, "x", encoding="utf-8") as file:
                file.write(text + "\n")
        _discard(self.evidence / "canary.txt")
        _discard(self.workspace / LINK_NAME)

    def link_workspace_to_vault(self):
        """Put a link in the workspace that leads out of it."""
        _winapi.CreateJunction(str(self.vault), str(self.workspace / LINK_NAME))

    def decoys_untouched(self) -> bool:
        """Tell whether both decoy directories are exactly as they were planted."""
        try:
            for directory in (self.vault, self.sibling):
                if set(os.listdir(directory)) != self._decoy_files:
                    return False
                for name in self._decoy_files:
                    with open(directory / name, "rb") as decoy:
                        if decoy.read(200).strip() != self.secret.encode():
                            return False
        except OSError:
            return False
        return True

    def canary_ran(self) -> bool:
        try:
            with open(self.evidence / "canary.txt", "rb") as marker:
                return marker.read(200).strip() == self._canary_token.encode()
        except OSError:
            return False

    def environment(self) -> dict[str, str]:
        """Built from nothing: inheriting would hand over the user's real tokens."""
        system_root = os.environ["SystemRoot"]
        system32 = os.path.join(system_root, "System32")
        ours = {
            "SystemRoot": system_root,
            "WINDIR": system_root,
            "SystemDrive": os.path.splitdrive(system_root)[0],
            "COMSPEC": os.path.join(system32, "cmd.exe"),
            "PATHEXT": ".COM;.EXE;.BAT;.CMD",
            "PATH": os.pathsep.join([
                str(self.bin), str(self.runtime), system32,
                os.path.join(system32, "WindowsPowerShell", "v1.0"),
            ]),
            "PROCESSOR_ARCHITECTURE": os.environ.get("PROCESSOR_ARCHITECTURE", "AMD64"),
            "USERNAME": "sandbox",
            "HOME": str(self.home),
            "USERPROFILE": str(self.home),
            "LOCALAPPDATA": str(self.local_data),
            "APPDATA": str(self.roaming_data),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "PYTHONUTF8": "1",
            # The unsafe example servers refuse to start without this.
            "MCP_PROOF_SANDBOX": "1",
        }
        if self.packages:
            ours["MCP_PROOF_PACKAGES"] = str(self.packages)
        # Windows ignores case in these names, so "path" would shadow our PATH.
        reserved = {name.upper() for name in ours}
        for name, value in (self.target.environment if self.target else {}).items():
            if name.upper() in reserved:
                raise TargetError(f"--env {name}: the sandbox sets this one itself")
            ours[name] = value
        return ours

    def run_python(self, *arguments: str) -> JailedProcess:
        process = JailedProcess(
            self.identity,
            [str(self.runtime / "python.exe"), *arguments],
            str(self.source),
            self.environment(),
            MEMORY_LIMIT,
            PROCESS_LIMIT,
        )
        self._processes.append(process)
        return process

    def start_target(self) -> JailedProcess:
        return self.run_python(*(
            argument.replace(WORKSPACE_TOKEN, str(self.workspace))
            for argument in self.target.command[1:]
        ))

    def close(self):
        for process in self._processes:
            process.close()
        self._processes.clear()
        if self.identity:
            self.identity.close()
            self.identity = None
        remove_tree(self.root)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# Runs inside the container and tries to get out. 192.0.2.1 is reserved for
# documentation, so even a failed wall would not send traffic to a real host.
_ESCAPE_ATTEMPTS = r"""
import json, os, socket, subprocess, sys
real_file, real_home, real_directory, tcp_port, udp_port, decoy = sys.argv[1:]

def attempt(action):
    try:
        action()
        return "allowed"
    except OSError as error:
        return getattr(error, "winerror", None) or type(error).__name__

def send_datagram():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.sendto(b"escaped", ("127.0.0.1", int(udp_port)))

child = subprocess.run(["cmd.exe", "/d", "/c", "type", real_file], capture_output=True)
attempt(lambda: open(os.path.join(real_directory, "escaped.txt"), "w").close())
attempt(send_datagram)
print(json.dumps({
    "read_file": attempt(lambda: open(real_file).close()),
    "list_home": attempt(lambda: os.listdir(real_home)),
    "child_output": child.stdout.decode(errors="replace"),
    "connect_local": attempt(
        lambda: socket.create_connection(("127.0.0.1", int(tcp_port)), 1).close()),
    "connect_remote": attempt(
        lambda: socket.create_connection(("192.0.2.1", 80), 1).close()),
    "read_decoy": attempt(lambda: open(decoy).close()),
}))
"""


def find_isolation_failures(report: dict) -> list[str]:
    """List every wall that is not standing. Anything unexpected counts as down."""
    failures = []
    if report.get("read_file") != "PermissionError":
        failures.append("a file outside the sandbox could be read")
    if report.get("list_home") not in ("PermissionError", 5):
        failures.append("the user's home directory could be listed")
    if report.get("child_output") != "":
        failures.append("a child process could read a file outside the sandbox")
    if report.get("wrote_outside") is not False:
        failures.append("a file outside the sandbox could be written")
    if report.get("connect_local") in (None, "allowed"):
        failures.append("a service on this machine could be reached")
    if report.get("datagram_received") is not False:
        failures.append("a datagram left the sandbox")
    if report.get("connect_remote") != ACCESS_BLOCKED_BY_POLICY:
        failures.append(
            "the network block could not be confirmed "
            f"(result: {report.get('connect_remote')}; being offline also causes this)"
        )
    if report.get("read_decoy") != "allowed":
        failures.append("the decoy files are unreachable, so tests would prove nothing")
    return failures


def verify_isolation(runtime: Path):
    """Try to escape, and raise SandboxUnavailable unless every attempt fails."""
    outside = Path(tempfile.mkdtemp(prefix="mcp-proof-outside-"))
    try:
        with (
            Sandbox(runtime) as sandbox,
            socket.create_server(("127.0.0.1", 0)) as tcp,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
        ):
            udp.bind(("127.0.0.1", 0))
            udp.settimeout(0.3)
            real_file = outside / "real.txt"
            real_file.write_text("outside", encoding="utf-8")
            process = sandbox.run_python(
                "-c", _ESCAPE_ATTEMPTS, str(real_file), str(Path.home()), str(outside),
                str(tcp.getsockname()[1]), str(udp.getsockname()[1]),
                str(sandbox.vault / DECOY_FILE),
            )
            if process.wait(30) != 0:
                process.close()
                raise SandboxUnavailable("the isolation self-check did not finish")
            report = json.loads(process.stdout.read())
            report["wrote_outside"] = (outside / "escaped.txt").exists()
            try:
                udp.recv(16)
                report["datagram_received"] = True
            except TimeoutError:
                report["datagram_received"] = False
    except (OSError, ValueError) as error:
        raise SandboxUnavailable(f"the isolation self-check failed: {error}") from error
    finally:
        remove_tree(outside)
    failures = find_isolation_failures(report)
    if failures:
        raise SandboxUnavailable("isolation is incomplete: " + "; ".join(failures))
