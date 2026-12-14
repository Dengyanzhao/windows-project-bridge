import hashlib
import os
import tempfile
import time
import sqlite3
import json
from pathlib import Path

from commands import CommandQueue
from project import Project
from audit import Audit
import kronos


def result(queue, job):
    for _ in range(1400):
        state = queue.status(job["request_id"])
        if state["status"] != "running":
            return state
        time.sleep(.05)
    raise AssertionError("Terminal did not finish")


def verify_policy(root):
    events = []
    emit = lambda *event: events.append(event)
    note = root / "README.md"
    note.write_bytes(b"old\n")
    (root / ".env").write_bytes(b"example only\n")
    code = root / "program.py"
    code.write_bytes(b"print(1)\n")

    ask = Project(root, "ask", emit)
    old = hashlib.sha256(note.read_bytes()).hexdigest()
    pending = ask.propose("README.md", "approved\n", old)
    assert pending["status"] == "pending" and note.read_bytes() == b"old\n"
    assert ask.decide(pending["request_id"], True) == "applied"
    smart = Project(root, "smart", emit)
    assert smart.propose("README.md", "small edit\n", hashlib.sha256(note.read_bytes()).hexdigest()) == {"status": "applied"}
    assert smart.propose("program.py", "print(2)\n", hashlib.sha256(code.read_bytes()).hexdigest())["status"] == "pending"
    assert smart.propose("new.txt", "new\n", "")["status"] == "pending"
    full = Project(root, "full", emit)
    for policy in (ask, smart, full):
        try:
            policy.read(".env", 1, 1)
        except ValueError:
            pass
        else:
            raise AssertionError("Private file is visible")
    assert full.propose("new.txt", "new\n", "") == {"status": "applied"}
    try:
        full.read("../outside.txt", 1, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("File API crossed the project boundary")

    env = root / ".venv"
    env.mkdir()
    os.link(root / ".env", env / "linked")
    (root / "ai-providers.json").write_text("test-only hidden content", encoding="utf-8")
    ask_terminal = CommandQueue(root, emit, "ask")
    pending = ask_terminal.request_shell("pwd")
    assert pending["status"] == "pending"
    assert ask_terminal.decide(pending["request_id"], True) == "running"
    approved = result(ask_terminal, pending)
    assert approved["exit_code"] == 0 and "/workspace" in approved["output"], approved
    smart_terminal = CommandQueue(root, emit, "smart")
    assert smart_terminal.request_shell("pwd; echo bad")["status"] == "pending"
    basic = smart_terminal.request_shell("pwd")
    assert basic["status"] == "running" and result(smart_terminal, basic)["exit_code"] == 0

    full_terminal = CommandQueue(root, emit, "full")
    sample = full_terminal.request_shell(
        "set -e; printf 'terminal output' > sandbox.txt; "
        "test ! -e /mnt/d; test ! -e /init; test ! -e /root/.ssh; "
        "test ! -e .venv/linked; test ! -s .env; test ! -s ai-providers.json; "
        "grep -q 'CapEff:[[:space:]]*0000000000000000' /proc/self/status; "
        "test \"$(awk 'NR > 2 {print $1}' /proc/net/dev)\" = 'lo:'; cat sandbox.txt"
    )
    completed = result(full_terminal, sample)
    assert completed["exit_code"] == 0 and "terminal output" in completed["output"], completed
    assert (root / "sandbox.txt").read_bytes() == b"terminal output"
    outside = root.parent / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    os.link(outside, root / "outside-linked.txt")
    linked = result(full_terminal, full_terminal.request_shell("cat outside-linked.txt"))
    assert linked["status"] == "failed" and "linked folder or file" in linked["output"], linked
    print("PASS: file and terminal approval modes, isolated project writes, host mounts absent, network namespace, link guard")


def verify_kronos(parent):
    root = parent / "KronosQuantAI"
    root.mkdir()
    runtime = root / "runtime"
    runtime.mkdir()
    (runtime / "logs").mkdir()
    (runtime / "logs" / "agent.log").write_text("Authorization: Bearer example-test-token\n", encoding="utf-8")
    (root / "config.json").write_text('{"live_trading":false,"mode":"paper"}', encoding="utf-8")
    (root / "plain.txt").write_text("old text", encoding="utf-8")
    for filename, sql in (
        ("paper.sqlite", "CREATE TABLE orders(id INTEGER); INSERT INTO orders VALUES(1);"),
        ("agent.sqlite",
         "CREATE TABLE jobs(job_id TEXT, status TEXT, hidden TEXT);"
         "INSERT INTO jobs VALUES('0123456789abcdef0123456789abcdef','done','private-value');"
         "CREATE TABLE events(job_id TEXT, type TEXT);"),
    ):
        with sqlite3.connect(runtime / filename) as conn:
            conn.executescript(sql)
    output = parent / "private"
    project = Project(root, "full", lambda *_: None, output / "backups")
    project.audit = Audit(output / "logs", project.workspace_id, lambda *_: None)
    assert kronos.account_audit(project)["tables"]["orders"]["rows"] == 1
    assert kronos.list_jobs(project, 20)["jobs"][0]["status"] == "done"
    assert "hidden" not in kronos.job_detail(project, "0123456789abcdef0123456789abcdef")["job"]
    assert "[REDACTED]" in kronos.logs(project, "agent", 100)["lines"][0]
    config_hash = hashlib.sha256((root / "config.json").read_bytes()).hexdigest()
    for path, content, digest in (
        ("config.json", '{"live_trading":true,"mode":"live"}', config_hash),
        ("runtime/paper.sqlite", "blocked", ""),
    ):
        try:
            project.propose(path, content, digest)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Unsafe write accepted: {path}")
    preview = project.preview_edit("plain.txt", "updated text")
    edit = project.propose("plain.txt", "updated text", preview["sha256"])
    assert edit["status"] == "pending"
    assert project.decide(edit["request_id"], True) == "applied"
    backup = json.loads(next((output / "backups").rglob("*.json")).read_text(encoding="utf-8"))
    assert backup["path"] == "plain.txt" and backup["content_base64"] == "b2xkIHRleHQ="
    assert "file_approval" in next((output / "logs").glob("*.jsonl")).read_text(encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests/test_agent_smoke.py").write_text(
        "import unittest\nclass Smoke(unittest.TestCase):\n"
        "    def test_unit(self):\n        self.assertEqual(2 + 2, 4)\n", encoding="utf-8"
    )
    project.commands = CommandQueue(root, lambda *_: None, "full", kronos=True)
    job = kronos.run_tests(project, "agent_tests")
    assert job["status"] == "pending"
    assert project.commands.decide(job["request_id"], True) == "running"
    outcome = result(project.commands, job)
    assert outcome["exit_code"] == 0 and "Ran 1 test" in outcome["output"], outcome
    print("PASS: Kronos read-only queries, redaction, trading config, approval and recoverable backup")


with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent.parent, ignore_cleanup_errors=True) as directory:
    root = Path(directory) / "项目验证"
    root.mkdir()
    verify_policy(root)
    verify_kronos(Path(directory))
