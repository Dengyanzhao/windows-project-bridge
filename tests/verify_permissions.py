import hashlib
import os
import tempfile
import time
import json
from pathlib import Path

from commands import CommandQueue
from project import Project
from audit import Audit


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
    (root / "credentials.json").write_text("test-only hidden content", encoding="utf-8")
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
        "test ! -e .venv/linked; test ! -s .env; test ! -s credentials.json; "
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


def verify_project_tools(parent):
    root = parent / "example-project"
    root.mkdir()
    (root / "config.json").write_text('{"layout":"compact"}', encoding="utf-8")
    (root / "plain.txt").write_text("old text", encoding="utf-8")
    (root / "cache.sqlite").write_bytes(b"SQLite fixture")
    output = parent / "private"
    project = Project(root, "ask", lambda *_: None, output / "backups")
    project.audit = Audit(output / "logs", project.workspace_id, lambda *_: None)
    assert 'compact' in project.read("config.json", 1, 1)["content"]
    config_preview = project.preview_edit("config.json", '{"layout":"wide"}')
    assert 'wide' in config_preview["diff"]
    copy = project.create_backup("review", ["config.json"])
    assert copy["backups"][0]["sha256"] == config_preview["sha256"]
    try:
        project.propose("cache.sqlite", "blocked", "")
    except ValueError:
        pass
    else:
        raise AssertionError("Database writes through the text editor must be blocked")
    preview = project.preview_edit("plain.txt", "updated text")
    edit = project.propose("plain.txt", "updated text", preview["sha256"])
    assert edit["status"] == "pending"
    assert project.decide(edit["request_id"], True) == "applied"
    backups = [json.loads(path.read_text(encoding="utf-8")) for path in (output / "backups").rglob("*.json")]
    assert any(item["path"] == "plain.txt" and item["content_base64"] == "b2xkIHRleHQ=" for item in backups)
    assert "file_approval" in next((output / "logs").glob("*.jsonl")).read_text(encoding="utf-8")
    print("PASS: generic configuration, text preview, manual and automatic backups, approval and audit")


with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent.parent, ignore_cleanup_errors=True) as directory:
    root = Path(directory) / "项目验证"
    root.mkdir()
    verify_policy(root)
    verify_project_tools(Path(directory))
