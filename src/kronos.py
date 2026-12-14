import ast
import http.client
import json
import os
import re
import shutil
import sqlite3
import subprocess
import time
from contextlib import closing
from pathlib import Path
from shlex import quote

from project import MAX_BYTES, check_entry, validate_paper_config
from security import redact


TEST_PATTERNS = {
    "unit_tests": "test*.py",
    "agent_tests": "test_agent*.py",
    "market_data_tests": "test_market_data_resilience.py",
    "v093_tests": "test_agent_research_tools.py",
}
JOB_FIELDS = ("job_id", "id", "kind", "type", "status", "state", "created_at", "updated_at",
              "started_at", "finished_at")
EVENT_FIELDS = ("job_id", "id", "event_type", "type", "kind", "status", "created_at", "timestamp")
ACCOUNT_TABLES = {"accounts", "positions", "orders", "fills", "trades", "cash_ledger"}


def require_kronos(project):
    if not project.active or not project.kronos:
        raise ValueError("Select the Kronos project in Windows Project Bridge.")


def config_state(project):
    require_kronos(project)
    with project.path("config.json").open("rb") as config_file:
        check_entry(os.fstat(config_file.fileno()), file_only=True)
        content = config_file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise ValueError("Kronos configuration is too large.")
    return validate_paper_config(content.decode("utf-8-sig"))


def run_tests(project, command_id):
    config_state(project)
    pattern = TEST_PATTERNS[command_id]
    runner = "import sys, unittest; sys.path.insert(0, '/workspace'); unittest.main(module=None)"
    script = (
        "HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 /usr/bin/python3 -I -B -c "
        + quote(runner) + " discover -s tests -p " + quote(pattern) + " -v"
    )
    return project.commands.request_test(command_id, script)


def compile_files(project, paths):
    require_kronos(project)
    results = []
    for relative in paths:
        path = project.path(relative)
        if path.suffix.casefold() != ".py":
            raise ValueError("Syntax checking supports only Python sources.")
        try:
            compile(project.load(relative), path.name, "exec")
        except SyntaxError as exc:
            results.append({"path": relative, "ok": False, "line": exc.lineno, "message": exc.msg})
        else:
            results.append({"path": relative, "ok": True})
    return {"files": results, "returncode": int(any(not entry["ok"] for entry in results))}


def health(project):
    require_kronos(project)
    try:
        config_state(project)
    except (OSError, ValueError):
        paper_config = "missing_or_unverified"
    else:
        paper_config = "verified"
    probe = http.client.HTTPConnection("127.0.0.1", 8000, timeout=2)
    status = None
    try:
        probe.request("GET", "/")
        status = probe.getresponse().status
    except (OSError, http.client.HTTPException):
        pass
    finally:
        probe.close()
    return {"http_status": status, "paper_config": paper_config,
            "free_disk_mib": shutil.disk_usage(project.root).free // 2**20}


def project_info(project):
    require_kronos(project)
    versions = {}
    for path, name in (("quant/engine.py", "ENGINE_VERSION"), ("quant/agent_core.py", "VERSION")):
        try:
            parsed = ast.parse(project.load(path))
        except (OSError, ValueError, SyntaxError):
            continue
        for node in parsed.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, int)):
                    versions[name] = str(node.value.value)[:80]
                break
    files = {}
    for name in ("paper.sqlite", "agent.sqlite"):
        try:
            stat = project.path(f"runtime/{name}").lstat()
        except (ValueError, OSError):
            continue
        files[name] = {"bytes": stat.st_size, "modified_epoch": int(stat.st_mtime)}
    return {"versions": versions, "databases": files}


def database(project, name):
    require_kronos(project)
    path = project.path(f"runtime/{name}")
    check_entry(path.lstat(), file_only=True)
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only=ON")
    connection.execute("PRAGMA trusted_schema=OFF")
    deadline = time.monotonic() + 2
    connection.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
    return connection


def select_rows(connection, table, fields, limit, job_id=None):
    if not connection.execute(
        "SELECT 1 FROM sqlite_master WHERE name=? AND type='table'", (table,)
    ).fetchone():
        raise ValueError(f"The expected {table} table is unavailable.")
    columns = {row["name"] for row in connection.execute(f"PRAGMA table_info({table})")}
    selected = [name for name in fields if name in columns]
    key = "job_id" if "job_id" in columns else "id" if table == "jobs" and "id" in columns else None
    if not selected or (job_id is not None and key is None):
        raise ValueError(f"The {table} table has an unsupported schema.")
    projection = ", ".join(f'SUBSTR("{name}", 1, 250) AS "{name}"' for name in selected)
    query = f"SELECT {projection} FROM {table}"
    params = []
    if job_id is not None:
        query += f' WHERE "{key}" = ?'
        params.append(job_id)
    if "created_at" in columns:
        query += ' ORDER BY "created_at" DESC'
    query += " LIMIT ?"
    return [dict(row) for row in connection.execute(query, [*params, limit])]


def list_jobs(project, limit):
    with closing(database(project, "agent.sqlite")) as connection:
        return {"jobs": select_rows(connection, "jobs", JOB_FIELDS, limit)}


def job_detail(project, job_id):
    if not re.fullmatch(r"[0-9a-fA-F]{32}", job_id):
        raise ValueError("The job ID must have 32 hexadecimal characters.")
    with closing(database(project, "agent.sqlite")) as connection:
        jobs = select_rows(connection, "jobs", JOB_FIELDS, 1, job_id)
        return {"job": jobs[0] if jobs else None,
                "events": select_rows(connection, "events", EVENT_FIELDS, 50, job_id) if jobs else []}


def account_audit(project):
    config_state(project)
    with closing(database(project, "paper.sqlite")) as connection:
        expected = {
            row["name"] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        } & ACCOUNT_TABLES
        counts = {}
        for table in sorted(expected):
            count = connection.execute(f"SELECT COUNT(*) FROM (SELECT 1 FROM {table} LIMIT 10001)").fetchone()[0]
            counts[table] = {"rows": min(count, 10000), "truncated": count > 10000}
        return {"audit_scope": "paper_database_row_counts", "tables": counts}


def logs(project, name, tail_lines):
    require_kronos(project)
    candidates = []
    for entry, folder in project.entries("runtime/logs"):
        path = project.path(entry)
        if not folder and re.fullmatch(rf"{name}(?:[-.]\d[\d-]*)?\.log(?:\.\d+)?", path.name):
            candidates.append((path.stat().st_mtime_ns, path))
    if not candidates:
        raise ValueError("No matching log file.")
    path = max(candidates)[1]
    with path.open("rb") as stream:
        check_entry(os.fstat(stream.fileno()), file_only=True)
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - MAX_BYTES))
        text = stream.read(MAX_BYTES).decode("utf-8", errors="replace")
    if size > MAX_BYTES:
        text = text.partition("\n")[2]
    return {"lines": redact(text).splitlines()[-tail_lines:], "truncated": size > MAX_BYTES}


def service_status(project):
    require_kronos(project)
    executable = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = r"""
    $ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $root = [regex]::Escape($env:BRIDGE_KRONOS_ROOT)
    $processes = @(Get-CimInstance Win32_Process | Where-Object {
        $_.CommandLine -and $_.CommandLine -match ($root + '([\\/]|")')
    } | Select-Object -First 30 ProcessId, WorkingSetSize, CreationDate)
    $names = 'KronosQuant-Agent','KronosQuant-Web','KronosQuant-Worker','KronosQuant-Backup'
    $tasks = @(foreach ($name in $names) {
        $task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
        if ($task) {
            $info = Get-ScheduledTaskInfo -InputObject $task
            [pscustomobject]@{name=$name; state=$task.State.ToString(); last_run=$info.LastRunTime;
                last_result=$info.LastTaskResult; next_run=$info.NextRunTime}
        }
    })
    ConvertTo-Json -InputObject @{processes=$processes; tasks=$tasks} -Depth 4 -Compress
    """
    env = {**os.environ, "BRIDGE_KRONOS_ROOT": str(project.root)}
    try:
        result = subprocess.run([str(executable), "-NoProfile", "-NonInteractive", "-Command", script],
                                env=env, timeout=10, capture_output=True, encoding="utf-8",
                                errors="replace", creationflags=subprocess.CREATE_NO_WINDOW, check=False)
    except subprocess.TimeoutExpired:
        raise ValueError("Windows service status query timed out.") from None
    if result.returncode != 0:
        raise ValueError("Windows service status query failed.")
    return json.loads(result.stdout)
