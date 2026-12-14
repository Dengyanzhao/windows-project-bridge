from __future__ import annotations

import hashlib
import msvcrt
import os
import secrets
import subprocess
import stat
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import win32api
import win32event
import win32job
import win32process
import pywintypes
from security import database_file, private_name, redact


OUTPUT_LIMIT = 24_000
CREATE_SUSPENDED = 0x4
BWRAP_SHA256 = "bf6cf3d4456665f5d80c14eb79a76e0ce87b39a0883e614a161658b4ec33492c"
DISTRO = "Ubuntu-22.04"
SAFE_READ_COMMANDS = {"pwd", "ls", "ls -l", "ls -lh", "ls -1", "python3 --version", "git --version"}


@dataclass(frozen=True)
class Command:
    name: str
    executable: str
    arguments: tuple[str, ...]
    timeout: int = 60

    def validate(self):
        exe = Path(self.executable)
        if not exe.is_absolute() or exe.suffix.lower() != ".exe" or not exe.is_file():
            raise ValueError("请选择本机已有的 .exe 程序。")
        if not self.name.strip() or len(self.name) > 48:
            raise ValueError("命令名称须为 1 到 48 个字符。")
        if any(not isinstance(item, str) or len(item) > 4096 or '\0' in item
                                          for item in self.arguments):
            raise ValueError("Invalid command arguments.")
        return exe

    def preview(self):
        return subprocess.list2cmdline([self.executable, *self.arguments])


@dataclass
class CommandRequest:
    command: ProjectShell
    created: float
    state: str = "pending"
    output: str = ""
    exit_code: int | None = None
    truncated: bool = False


@dataclass(frozen=True)
class ProjectShell:
    script: str
    read_only: bool
    name: str = "项目终端"
    kronos: bool = False
    timeout: int = 55

    def preview(self):
        return self.script


class CommandQueue:
    def __init__(self, folder, emit, file_permission="ask", kronos=False, audit=None):
        self.folder = folder
        self.file_permission = file_permission
        self.kronos = kronos
        self.audit = audit
        self.emit = emit
        self.requests = {}
        self.lock = threading.RLock()
        self.stopped = threading.Event()

    def request_shell(self, script):
        script = script.strip()
        if not script or len(script) > 3000 or any(ord(char) < 32 and char not in "\n\t" for char in script):
            raise ValueError("Provide a Bash command of 1 to 3000 characters.")
        with self.lock:
            if self.stopped.is_set() or self.file_permission == "read":
                raise ValueError("The project terminal is unavailable.")
            basic_read = self.file_permission == "smart" and script in SAFE_READ_COMMANDS
            if self.kronos and script not in SAFE_READ_COMMANDS:
                raise ValueError("Kronos uses fixed read-only checks and isolated test presets.")
            return self.enqueue(ProjectShell(script, basic_read or self.kronos, kronos=self.kronos),
                                self.file_permission == "full" or basic_read)

    def request_test(self, command_id, script):
        with self.lock:
            if self.stopped.is_set() or self.file_permission == "read" or not self.kronos:
                raise ValueError("Kronos testing is unavailable in this workspace.")
            return self.enqueue(ProjectShell(script, True, command_id, True, timeout=235), False)

    def enqueue(self, command, automatic):
        cutoff = time.monotonic() - 900
        self.requests = {key: item for key, item in self.requests.items() if item.created > cutoff or item.state == "running"}
        if len(self.requests) >= 25 or sum(item.state == "pending" for item in self.requests.values()) >= 6:
            raise ValueError("The command queue is full.")
        request_id = secrets.token_urlsafe(12)
        item = CommandRequest(command, time.monotonic())
        self.requests[request_id] = item
        if automatic:
            if self.decide(request_id, True) == "busy":
                item.state = "busy"
        else:
            self.emit("command", request_id)
        return {"request_id": request_id, "status": item.state}

    def pending(self, request_id):
        item = self.requests.get(request_id)
        if item and item.state == "pending" and time.monotonic() - item.created <= 900:
            return item

    def decide(self, request_id, approve):
        with self.lock:
            item = self.pending(request_id)
            if self.stopped.is_set() or item is None:
                return "expired"
            if not approve:
                item.state = "rejected"
                if self.audit:
                    self.audit("terminal_approval", "denied", request_id=request_id)
                return item.state
            if any(other.state == "running" for other in self.requests.values()):
                return "busy"
            item.state = "running"
            self.emit("log", f"运行命令  {item.command.name}")
            threading.Thread(target=self.run, args=(request_id, item), daemon=True).start()
            return item.state

    def status(self, request_id):
        with self.lock:
            item = self.requests.get(request_id)
            if self.stopped.is_set() or item is None:
                return {"status": "expired"}
            return {"status": item.state, "output": redact(item.output), "exit_code": item.exit_code,
                    "truncated": item.truncated}

    def run(self, request_id, item):
        started = time.monotonic()
        try:
            result = run_command(sandbox_command(self.folder, item.command), self.folder, self.stopped)
        except ValueError as exc:
            result = ("failed", None, str(exc), False)
        except (OSError, pywintypes.error):
            result = ("failed", None, "The local program or sandbox could not be started.", False)
        with self.lock:
            item.state, item.exit_code, item.output, item.truncated = result
            if self.audit:
                self.audit("terminal_result", item.state, request_id=request_id, returncode=item.exit_code,
                           duration_ms=round((time.monotonic() - started) * 1000))
            self.emit("log", f"命令结束  {item.command.name} · {item.state}")


def wsl_path(path):
    path = Path(path).resolve(strict=True)
    if len(path.drive) != 2 or path.drive[1] != ":":
        raise ValueError("The project terminal requires a local Windows drive.")
    return "/mnt/" + path.drive[0].lower() + "/" + "/".join(path.parts[1:])


def sandbox_command(folder, shell):
    app_folder = Path(sys.executable if getattr(sys, "frozen", False) else __file__).parent
    helper = app_folder / "project-bwrap"
    wsl = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32" / "wsl.exe"
    if not helper.is_file() or not wsl.is_file():
        raise ValueError("The project terminal requires the bundled sandbox and WSL Ubuntu-22.04.")
    if hashlib.sha256(helper.read_bytes()).hexdigest() != BWRAP_SHA256:
        raise ValueError("The bundled sandbox failed its integrity check.")
    if app_folder.resolve().is_relative_to(folder) or folder.is_relative_to(app_folder.resolve()):
        raise ValueError("Choose a project outside the bridge installation folder.")
    masks = check_project_links(folder, kronos=shell.kronos)
    args = (
        "-d", DISTRO, "--user", "root", "--exec", "/usr/bin/timeout", "--signal=KILL", f"{shell.timeout}s",
        wsl_path(helper), "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
        "--setenv", "LANG", "C.UTF-8", "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "--setenv", "TEXMFVAR", "/tmp/texmf-var", "--setenv", "TEXMFCONFIG", "/tmp/texmf-config",
        "--setenv", "XDG_CACHE_HOME", "/tmp/.cache",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--dir", "/etc", "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
        "--ro-bind-try", "/etc/texmf", "/etc/texmf", "--ro-bind-try", "/var/lib/texmf", "/var/lib/texmf",
        "--ro-bind-try", "/etc/fonts", "/etc/fonts",
        "--ro-bind" if shell.read_only else "--bind", wsl_path(folder), "/workspace",
        *masks,
        "--chdir", "/workspace", "--", "/bin/bash", "--noprofile", "--norc", "-c", shell.script,
    )
    command = Command(shell.name, str(wsl), args, timeout=shell.timeout + 5)
    if len(command.preview().encode("utf-16-le")) >= 64000:
        raise ValueError("Too many project paths need isolation. Select a smaller workspace.")
    return command


def check_project_links(folder, kronos=False):
    def failed(error):
        raise error

    masks = []
    for directory, folders, files in os.walk(folder, onerror=failed, followlinks=False):
        for entry in (*folders, *files):
            path = Path(directory) / entry
            info = path.lstat()
            masked = private_name(entry) or (kronos and (
                database_file(path) or entry.casefold() == "config.json"
            ))
            reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            if not reparse and masked:
                destination = "/workspace/" + path.relative_to(folder).as_posix()
                if stat.S_ISDIR(info.st_mode):
                    folders.remove(entry)
                    masks.extend(("--tmpfs", destination, "--remount-ro", destination))
                    continue
                if stat.S_ISREG(info.st_mode):
                    masks.extend(("--ro-bind", "/dev/null", destination))
                    continue
            if reparse or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
                raise ValueError("The project contains a linked folder or file. Use a project without links for terminal commands.")
    return tuple(masks)


def run_command(command, folder, stopped):
    program = command.validate()
    job = win32job.CreateJobObject(None, f"Local\\WindowsProjectBridge-{secrets.token_hex(16)}")
    limits = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    limits["BasicLimitInformation"]["LimitFlags"] = win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, limits)
    read_fd, write_fd = os.pipe()
    captured = bytearray()
    discarded = threading.Event()

    def drain():
        with os.fdopen(read_fd, "rb", buffering=0) as pipe:
            while block := pipe.read(4096):
                available = max(OUTPUT_LIMIT - len(captured), 0)
                captured.extend(block[:available])
                if len(block) > available:
                    discarded.set()

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    state, exit_code = "cancelled", None
    try:
        if not stopped.is_set():
            with open(os.devnull, "rb") as no_input:
                os.set_inheritable(write_fd, True)
                os.set_inheritable(no_input.fileno(), True)
                startup = win32process.STARTUPINFO()
                startup.dwFlags |= subprocess.STARTF_USESTDHANDLES
                startup.hStdInput = msvcrt.get_osfhandle(no_input.fileno())
                startup.hStdOutput = startup.hStdError = msvcrt.get_osfhandle(write_fd)
                env = {
                    key: value for key, value in os.environ.items()
                    if key.upper() in {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATH", "PATHEXT", "TEMP", "TMP", "COMSPEC"}
                }
                process, thread, _, _ = win32process.CreateProcess(
                    str(program), command.preview(), None, None, True,
                    CREATE_SUSPENDED | subprocess.CREATE_NO_WINDOW | 0x400, env, str(folder), startup,
                )
                try:
                    try:
                        win32job.AssignProcessToJobObject(job, process)
                        win32process.ResumeThread(thread)
                    except BaseException:
                        win32api.TerminateProcess(process, 1)
                        raise
                    end = time.monotonic() + command.timeout
                    while not stopped.is_set() and time.monotonic() < end:
                        if win32event.WaitForSingleObject(process, 100) == win32event.WAIT_OBJECT_0:
                            state, exit_code = "completed", win32process.GetExitCodeProcess(process)
                            break
                    else:
                        state = "cancelled" if stopped.is_set() else "timed_out"
                finally:
                    thread.Close()
                    process.Close()
    finally:
        job.Close()
        os.close(write_fd)
        reader.join(timeout=2)
    output = bytes(captured)
    if Path(program).name.casefold() == "wsl.exe":
        while output.startswith(b"w\0s\0l\0:\0"):
            _, end, remainder = output.partition(b"\r\0\n\0")
            if not end:
                break
            output = remainder
    try:
        decoded = output.decode("utf-8")
    except UnicodeError:
        decoded = output.decode("mbcs", errors="replace")
    return state, exit_code, decoded, discarded.is_set()
