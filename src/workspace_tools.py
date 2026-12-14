import ctypes
import fnmatch
import http.client
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import time
from collections import deque
from contextlib import closing
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from commands import run_powershell
from security import SECRET_FIELD, REDACTED, database_file, redact
from storage import load_workspace_config


def matches(pattern, relative):
    parts = relative.casefold().split("/")
    tokens = pattern.casefold().split("/")

    @lru_cache(None)
    def match(i, j):
        if i == len(tokens):
            return j == len(parts)
        if tokens[i] == "**":
            return match(i + 1, j) or (j < len(parts) and match(i, j + 1))
        return j < len(parts) and fnmatch.fnmatchcase(parts[j], tokens[i]) and match(i + 1, j + 1)

    return match(0, 0)


def glob_files(project, pattern, path, limit):
    pattern = pattern.replace("\\", "/")
    if any(part in ("", ".", "..") for part in pattern.split("/")) or ":" in pattern:
        raise ValueError("Use a relative glob such as **/*.py.")
    base = project.path(path)
    pending = deque([path])
    files = []
    inspected = 0
    while pending:
        for relative, folder in project.entries(pending.popleft()):
            inspected += 1
            if inspected > 12000:
                return {"files": files, "truncated": True}
            if folder:
                if Path(relative).name.casefold() not in {"node_modules", "__pycache__", "hf-cache"}:
                    pending.append(relative)
                continue
            local = (project.root / relative).relative_to(base).as_posix()
            if not matches(pattern, local):
                continue
            if len(files) == limit:
                return {"files": files, "truncated": True}
            info = project.path(relative).stat()
            files.append({"path": relative, "bytes": info.st_size,
                          "modified_utc": datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat()})
    return {"files": files, "truncated": False}


def find_project_python(workspace_root):
    root = Path(workspace_root).resolve(strict=True)
    candidates = (
        root / ".venv" / "Scripts" / "python.exe",
        root / ".venv" / "bin" / "python",
    )
    for candidate in candidates:
        if candidate.is_file() and root in candidate.absolute().parents:
            return candidate
    return None


def _venv_has_pytest(root):
    if (root / ".venv" / "Lib" / "site-packages" / "pytest").exists():
        return True
    if (root / ".venv" / "Scripts" / "pytest.exe").is_file():
        return True
    lib_dir = root / ".venv" / "lib"
    if lib_dir.is_dir():
        for site in lib_dir.glob("python*/site-packages/pytest"):
            if site.exists():
                return True
    return False


def refresh_workspace_config(project):
    if getattr(project, "settings_dir", None):
        cfg = load_workspace_config(project.settings_dir, project.root)
        if cfg is not None:
            project.managed_tasks = cfg["managed_tasks"]
            project.custom_presets = cfg["custom_presets"]
            if cfg["allowed_probe_urls"]:
                combined = list(dict.fromkeys([*project.probe_urls, *cfg["allowed_probe_urls"]]))
                project.probe_urls = tuple(combined)


def detect(project):
    refresh_workspace_config(project)
    types = set()
    presets = {}
    default_approval = project.file_permission != "full"
    root = project.path(".")
    top = {item.name.casefold() for item in root.iterdir()}
    if ".git" in top:
        types.add("Git")
    if top & {".venv", "pyproject.toml", "requirements.txt", "setup.py", "pytest.ini"}:
        types.add("Python")
    if "package.json" in top:
        types.add("Node.js")
        try:
            package = json.loads(project.load("package.json").decode("utf-8-sig"))
            scripts = package.get("scripts") if isinstance(package, dict) else None
            if isinstance(scripts, dict):
                for name in ("test", "build", "lint"):
                    if name in scripts:
                        presets["npm_" + name] = {"command": "npm run " + name, "runner": "wsl", "approval": default_approval}
        except (OSError, ValueError):
            pass
    if "cmakelists.txt" in top:
        types.add("CMake")
        presets["cmake_build"] = {"command": "cmake -S . -B build && cmake --build build", "runner": "wsl", "approval": default_approval}
    files = glob_files(project, "**/*", ".", 300)
    for entry in files["files"]:
        path = Path(entry["path"])
        ext = path.suffix.casefold()
        if ext == ".py":
            types.add("Python")
        elif ext in (".c", ".cpp", ".cc", ".h", ".hpp"):
            types.add("C/C++")
        elif ext in (".html", ".js", ".tsx", ".vue"):
            types.add("Web")
        elif ext in (".db", ".sqlite", ".sqlite3"):
            types.add("SQLite")
        elif ext == ".tex":
            types.add("LaTeX")
            if len(presets) < 20 and re.fullmatch(r"[\w./ -]+", path.as_posix()):
                presets["latex:" + path.as_posix()] = {
                    "command": (
                        "cd -- " + shlex.quote(path.parent.as_posix())
                        + " && pdflatex -no-shell-escape -interaction=nonstopmode -halt-on-error "
                        + shlex.quote("./" + path.name)
                    ),
                    "runner": "wsl",
                    "approval": default_approval,
                }
    py = find_project_python(root)
    if py is not None:
        types.add("Python")
        rel_py = py.relative_to(root)
        if (root / "tests").is_dir():
            presets["unit_tests"] = {
                "exe": str(py),
                "args": ("-B", "-m", "unittest", "discover", "-s", "tests", "-v"),
                "command": f"{rel_py} -B -m unittest discover -s tests -v",
                "runner": "native",
                "approval": default_approval,
            }
        if _venv_has_pytest(root):
            presets["pytest"] = {
                "exe": str(py),
                "args": ("-B", "-m", "pytest", "-q"),
                "command": f"{rel_py} -B -m pytest -q",
                "runner": "native",
                "approval": default_approval,
            }
    elif "Python" in types and "tests" in top:
        presets["unit_tests"] = {"command": "python3 -B -m unittest discover -s tests -v", "runner": "wsl", "approval": default_approval}
        presets["pytest"] = {"command": "python3 -B -m pytest -q", "runner": "wsl", "approval": default_approval}

    for preset_id, spec in (project.custom_presets or {}).items():
        raw_exe = Path(spec["exe"])
        if raw_exe.is_absolute():
            exe_path = raw_exe
            allow_external = True
            display_exe = str(raw_exe)
        else:
            exe_path = root / raw_exe
            allow_external = False
            if root not in exe_path.absolute().parents:
                continue
            display_exe = spec["exe"]
        if not exe_path.is_file():
            continue
        approval = spec.get("approval")
        if approval is None:
            approval = default_approval
        args = tuple(spec.get("args", ()))
        presets[preset_id] = {
            "exe": str(exe_path),
            "args": args,
            "command": subprocess.list2cmdline([display_exe, *args]),
            "runner": "native",
            "approval": bool(approval),
            "timeout": int(spec.get("timeout", 240)),
            "allow_external_exe": allow_external,
            "source": "custom",
        }
    return {"types": sorted(types), "venv_present": py is not None or ".venv" in top,
            "scan_truncated": files["truncated"]}, presets


def read_tail(project, path, lines):
    if database_file(path):
        raise ValueError("Use sqlite_query_ro for databases.")
    with project.path(path).open("rb") as stream:
        size = stream.seek(0, os.SEEK_END)
        start = max(0, size - 131072)
        stream.seek(start)
        data = stream.read(131072)
    if b"\0" in data:
        raise ValueError("Expected a UTF-8 log.")
    if start:
        data = data.partition(b"\n")[2]
    text = data.decode("utf-8-sig")
    if start and re.search(r"-----END [A-Z0-9 ]*PRIVATE KEY-----", text):
        text = re.sub(r"\A.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", REDACTED, text, flags=re.S)
    records = redact(text).splitlines()
    return {"lines": records[-lines:], "truncated": bool(start or len(records) > lines)}


def sqlite_query(project, path, sql, limit):
    target = project.path(path)
    if target.suffix.casefold() not in {".db", ".sqlite", ".sqlite3"} or not target.is_file():
        raise ValueError("Select a SQLite database in the project.")
    for suffix in ("-wal", "-shm", "-journal"):
        project.path(path + suffix, allow_missing=True)
    statement = sql.strip()
    if not re.match(r"(?i)^select\b", statement) and not re.fullmatch(
        r'(?i)pragma\s+table_info\s*\(\s*["\x27]?\w+["\x27]?\s*\)\s*;?', statement
    ):
        raise ValueError("Only SELECT and PRAGMA table_info are supported.")

    def authorize(op, first, second, db, source):
        if op == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if op == sqlite3.SQLITE_READ and db == "main" and not SECRET_FIELD.search(second or ""):
            return sqlite3.SQLITE_OK
        if op == sqlite3.SQLITE_PRAGMA and (first or "").lower() == "table_info":
            return sqlite3.SQLITE_OK
        if op == sqlite3.SQLITE_FUNCTION and (second or "").lower() in {
            "count", "sum", "avg", "min", "max", "total", "date", "time", "datetime", "strftime",
            "length", "round", "lower", "upper", "coalesce", "ifnull", "typeof", "like", "glob", "substr",
        }:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    try:
        with closing(sqlite3.connect(target.as_uri() + "?mode=ro", uri=True, timeout=1)) as conn:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 262144)
            conn.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 64)
            conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            conn.set_authorizer(authorize)
            deadline = time.monotonic() + 2
            conn.set_progress_handler(lambda: int(not project.active or time.monotonic() > deadline), 1000)
            cursor = conn.execute(statement)
            columns = [column[0] for column in cursor.description]
            rows = []
            remaining = 48000
            for row in cursor:
                values = ["[BLOB]" if isinstance(value, bytes) else value for value in row]
                remaining -= len(json.dumps(values, ensure_ascii=False).encode("utf-8"))
                if remaining < 0 or len(rows) == limit:
                    return {"columns": columns, "rows": rows, "truncated": True}
                rows.append(values)
            return {"columns": columns, "rows": rows, "truncated": False}
    except sqlite3.Error:
        raise ValueError("SQLite rejected the query or a resource limit was reached.") from None


def cpu_times():
    idle, kernel, user = (ctypes.c_uint64() for _ in range(3))
    if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
        raise OSError("Processor status unavailable.")
    return idle.value, kernel.value + user.value


def host_status(project):
    free = shutil.disk_usage(project.path(".")).free
    memory = (ctypes.c_uint64 * 8)()
    memory[0] = ctypes.sizeof(memory)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        raise OSError("Memory status unavailable.")
    idle, total = cpu_times()
    time.sleep(0.12)
    current_idle, current_total = cpu_times()
    elapsed = current_total - total
    cpu = round(100 * (1 - (current_idle - idle) / elapsed), 1) if elapsed > 0 else None
    return {"cpu_percent": cpu, "disk_free_mib": free // 2**20, "memory_total_mib": memory[1] // 2**20,
            "memory_available_mib": memory[2] // 2**20, "logical_cpus": os.cpu_count()}


def list_services(project):
    refresh_workspace_config(project)
    tasks = project.managed_tasks or {}
    results = []
    for task_name, spec in tasks.items():
        safe_name = task_name.replace("'", "''")
        ps = (
            f"$t = Get-ScheduledTask -TaskName '{safe_name}' -ErrorAction Stop; "
            f"$i = Get-ScheduledTaskInfo -TaskName '{safe_name}'; "
            "[pscustomobject]@{"
            "name=$t.TaskName; "
            "state=$t.State.ToString(); "
            "last_run=if($i.LastRunTime -and $i.LastRunTime.Year -gt 1900){$i.LastRunTime.ToString('o')}else{$null}; "
            "last_result=$i.LastTaskResult; "
            "next_run=if($i.NextRunTime -and $i.NextRunTime.Year -gt 1900){$i.NextRunTime.ToString('o')}else{$null}"
            "} | ConvertTo-Json -Compress"
        )
        try:
            code, out = run_powershell(ps, timeout=20)
        except subprocess.TimeoutExpired:
            results.append({"name": task_name, "actions": list(spec.get("actions", ())), "error": "Query timed out"})
            continue
        if code == 0 and out:
            try:
                parsed = json.loads(out.splitlines()[-1])
                parsed["actions"] = list(spec.get("actions", ()))
                results.append(parsed)
                continue
            except ValueError:
                pass
        results.append({"name": task_name, "actions": list(spec.get("actions", ())), "error": out or f"exit {code}"})
    return {"services": results}


def control_service(project, name, action):
    refresh_workspace_config(project)
    tasks = project.managed_tasks or {}
    if name not in tasks:
        raise ValueError("Service is not allowlisted for this workspace.")
    trusted_name = next(key for key in tasks if key == name)
    spec = tasks[trusted_name]
    if action not in spec.get("actions", ()):
        raise ValueError(f"Action '{action}' is not allowed for '{trusted_name}'.")
    return project.commands.request_service(trusted_name, action, spec.get("match_cmdline", ""))


def local_probe(project, url, method):
    refresh_workspace_config(project)
    if url not in project.probe_urls:
        raise ValueError("This exact local URL has not been enabled in the Windows bridge.")
    uri = urlsplit(url)
    if not re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}(?:/[^?#\s]*)?", url) or not uri.port:
        raise ValueError("Choose a loopback HTTP URL with an explicit port.")
    started = time.monotonic()
    with closing(http.client.HTTPConnection("127.0.0.1", uri.port, timeout=3)) as client:
        client.request(method, uri.path or "/")
        response = client.getresponse()
        return {"http_status": response.status, "duration_ms": round((time.monotonic() - started) * 1000),
                "content_type": response.getheader("Content-Type", "")[:120]}
