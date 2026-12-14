import hashlib
import os
import tempfile
import time
import json
import sqlite3
from types import SimpleNamespace
from workspace_tools import control_service, detect, list_services, read_tail, sqlite_query
from pathlib import Path

from commands import CommandQueue, build_clean_env, decode_bytes, has_escaping_link
from project import Project
from security import redact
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
    connection = sqlite3.connect(root / "cache.sqlite")
    with connection:
        connection.executescript(
            "CREATE TABLE demo (name, password, tokens, auth_token); "
            "INSERT INTO demo VALUES ('a','s',128,'secret-tok'),('b','t',256,'secret-tok2');"
        )
    connection.close()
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
    assert sqlite_query(project, "cache.sqlite", "SELECT name, tokens FROM demo", 1)["truncated"]
    assert sqlite_query(project, "cache.sqlite", "SELECT tokens FROM demo", 2)["rows"] == [[128], [256]]
    assert sqlite_query(project, "cache.sqlite", "PRAGMA table_info(demo)", 20)["rows"]
    for sql in ("DELETE FROM demo", "SELECT password FROM demo", "SELECT auth_token FROM demo",
                "SELECT 1; SELECT 2", "ATTACH 'other' AS b"):
        try:
            sqlite_query(project, "cache.sqlite", sql, 20)
        except ValueError:
            continue
        raise AssertionError("Unexpected SQL access")
    assert redact('tokenizer = "bpe"\nmax_tokens = 128\n') == 'tokenizer = "bpe"\nmax_tokens = 128\n'
    assert redact('auth_token = "abc"\ntoken = "xyz"\n') == 'auth_token = [REDACTED]\ntoken = [REDACTED]\n'
    (root / "tests").mkdir()
    (root / "tests/test_sample.py").write_bytes(b"pass\n")
    assert "unit_tests" in detect(project)[1]
    (root / "large.log").write_bytes(b"x\n" * 100000 + b"password=private\nlast\n")
    assert read_tail(project, "large.log", 2)["lines"] == ["password=[REDACTED]", "last"]
    digest = project.read("plain.txt", 1, 1)["sha256"]
    pending = project.patch("plain.txt", digest, [SimpleNamespace(old_text="updated", new_text="final")], False)
    assert project.decide(pending["request_id"], True) == "applied"
    assert (root / "plain.txt").read_bytes() == b"final text"
    digest = project.read("plain.txt", 1, 1)["sha256"]
    pending = project.manage("rename", "plain.txt", digest, "renamed.txt")
    assert project.decide(pending["request_id"], True) == "applied"
    pending = project.manage("delete", "renamed.txt", digest, "")
    assert project.decide(pending["request_id"], False) == "rejected"
    assert (root / "renamed.txt").exists()
    print("PASS: generic configuration, text preview, manual and automatic backups, approval and audit")


def verify_native_presets(parent):
    import shutil
    import sys

    root = parent / "native-project"
    root.mkdir()
    scripts = root / ".venv" / "Scripts"
    scripts.mkdir(parents=True)
    # Copy the current test venv python.exe + pyvenv.cfg so native execution works without WSL
    venv_root = Path(sys.executable).resolve().parent.parent
    shutil.copy2(sys.executable, scripts / "python.exe")
    if (venv_root / "pyvenv.cfg").is_file():
        shutil.copy2(venv_root / "pyvenv.cfg", root / ".venv" / "pyvenv.cfg")
    (root / ".venv" / "Lib" / "site-packages" / "pytest").mkdir(parents=True)

    tests = root / "tests"
    tests.mkdir()
    (tests / "test_native.py").write_text(
        "import os, unittest\n"
        "class TestNative(unittest.TestCase):\n"
        "    def test_env_and_utf8(self):\n"
        "        self.assertIsNone(os.environ.get('TEST_BRIDGE_API_KEY'))\n"
        "        self.assertIsNone(os.environ.get('TEST_BRIDGE_AUTH_TOKEN'))\n"
        "        self.assertEqual(os.environ.get('HF_HUB_OFFLINE'), '1')\n"
        "        self.assertEqual(os.environ.get('PYTHONUTF8'), '1')\n"
        "        print('中文输出正常 tokenizer=bpe tokens=42')\n",
        encoding="utf-8",
    )

    # Create a junction inside ignored runtime/hf-cache (must NOT block native preset)
    hf_cache = root / "runtime" / "hf-cache"
    hf_cache.mkdir(parents=True)
    outside = parent / "outside-target"
    outside.mkdir()
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(outside), str(hf_cache / "cached-link"))

    project = Project(root, "full", lambda *_: None)
    info, presets = detect(project)
    assert info["venv_present"] is True
    assert presets["unit_tests"]["runner"] == "native", presets
    assert presets["pytest"]["runner"] == "native", presets
    assert not has_escaping_link(root)

    os.environ["TEST_BRIDGE_API_KEY"] = "sk-test-secret-1234567890"
    os.environ["TEST_BRIDGE_AUTH_TOKEN"] = "tok-secret"
    try:
        clean = build_clean_env()
        assert "TEST_BRIDGE_API_KEY" not in clean and "TEST_BRIDGE_AUTH_TOKEN" not in clean
        assert clean["HF_HUB_OFFLINE"] == "1" and clean["PYTHONUTF8"] == "1"

        queue = CommandQueue(root, lambda *_: None, "full")
        spec = presets["unit_tests"]
        job = queue.request_native("unit_tests", spec["exe"], spec["args"], display=spec["command"])
        done = result(queue, job)
        assert done["status"] == "completed" and done["exit_code"] == 0, done
        assert "Ran 1 test" in done["output"] and "中文输出正常 tokenizer=bpe tokens=42" in done["output"], done

        # UTF-16LE decoding check
        assert decode_bytes("你好UTF16".encode("utf-16-le")) == "你好UTF16"

        # Escaping junction outside ignored dirs MUST be rejected
        if os.name == "nt":
            _winapi.CreateJunction(str(outside), str(root / "escape-dir"))
            assert has_escaping_link(root)
            blocked = result(queue, queue.request_native("unit_tests", spec["exe"], spec["args"], display=spec["command"]))
            assert blocked["status"] == "failed" and "escaping" in blocked["output"], blocked
            (root / "escape-dir").rmdir()
            assert not has_escaping_link(root)

        # Bridge-side workspace-configs.json: custom_presets + managed_tasks + allowed_probe_urls
        settings_dir = parent / "bridge-settings"
        settings_dir.mkdir()
        (settings_dir / "workspace-configs.json").write_text(json.dumps({
            "workspace": str(root),
            "allowed_probe_urls": ["http://127.0.0.1:8000"],
            "managed_tasks": {
                "BridgeTestNonexistentTask": {"actions": ["start", "restart"], "match_cmdline": "quant.agent_core"},
                "BridgeTestStartOnly": {"actions": ["start"], "match_cmdline": "quant.worker"},
            },
            "custom_presets": {
                "quick_echo": {
                    "exe": ".venv\\Scripts\\python.exe",
                    "args": ["-B", "-c", "print('CUSTOM_PRESET_OK')"],
                    "approval": False,
                },
                "needs_approval": {
                    "exe": ".venv\\Scripts\\python.exe",
                    "args": ["-B", "-c", "print('APPROVED_CUSTOM_OK')"],
                    "approval": True,
                },
            },
        }), encoding="utf-8")

        project.settings_dir = settings_dir
        project.commands = CommandQueue(root, lambda *_: None, "full")
        _, merged_presets = detect(project)
        assert "quick_echo" in merged_presets and merged_presets["quick_echo"]["approval"] is False
        assert "needs_approval" in merged_presets and merged_presets["needs_approval"]["approval"] is True
        assert "http://127.0.0.1:8000" in project.probe_urls

        # approval=False runs automatically
        auto_spec = merged_presets["quick_echo"]
        auto_job = project.commands.request_native(
            "quick_echo", auto_spec["exe"], auto_spec["args"],
            display=auto_spec["command"], automatic=not auto_spec["approval"],
        )
        auto_done = result(project.commands, auto_job)
        assert auto_done["exit_code"] == 0 and "CUSTOM_PRESET_OK" in auto_done["output"], auto_done

        # approval=True forces pending even in "full" mode
        gated_spec = merged_presets["needs_approval"]
        gated_job = project.commands.request_native(
            "needs_approval", gated_spec["exe"], gated_spec["args"],
            display=gated_spec["command"], automatic=not gated_spec["approval"],
        )
        assert gated_job["status"] == "pending", gated_job
        assert project.commands.decide(gated_job["request_id"], True) == "running"
        gated_done = result(project.commands, gated_job)
        assert gated_done["exit_code"] == 0 and "APPROVED_CUSTOM_OK" in gated_done["output"], gated_done

        # list_services returns allowlisted entries (structured error for nonexistent task)
        svc_list = list_services(project)
        assert len(svc_list["services"]) == 2
        assert svc_list["services"][0]["name"] == "BridgeTestNonexistentTask"

        # control_service rejects unknown service and disallowed action
        for bad_name, bad_action in [("UnknownTask", "start"), ("BridgeTestStartOnly", "restart")]:
            try:
                control_service(project, bad_name, bad_action)
            except ValueError:
                pass
            else:
                raise AssertionError(f"Expected ValueError for {(bad_name, bad_action)}")

        # control_service ALWAYS requires approval (pending even in "full" mode)
        svc_job = control_service(project, "BridgeTestNonexistentTask", "restart")
        assert svc_job["status"] == "pending", svc_job
        assert project.commands.decide(svc_job["request_id"], False) == "rejected"

        # save_workspace_config preserves other workspaces and round-trips cleanly
        from storage import load_workspace_config, save_workspace_config
        import config_dialog  # ensure GUI dialog module imports cleanly
        assert config_dialog.WorkspaceConfigDialog is not None
        other_ws = parent / "other-project"
        save_workspace_config(settings_dir, other_ws, {
            "workspace": str(other_ws),
            "allowed_probe_urls": ["http://127.0.0.1:9000/ping"],
            "managed_tasks": {"OtherTask": {"actions": ["start"]}},
            "custom_presets": {},
        })
        assert load_workspace_config(settings_dir, root)["managed_tasks"]["BridgeTestNonexistentTask"]["actions"] == ("start", "restart")
        assert load_workspace_config(settings_dir, other_ws)["allowed_probe_urls"] == ("http://127.0.0.1:9000/ping",)
    finally:
        os.environ.pop("TEST_BRIDGE_API_KEY", None)
        os.environ.pop("TEST_BRIDGE_AUTH_TOKEN", None)
    print("PASS: native .venv presets, custom_presets, managed services, env sanitization, UTF-16LE decode, and escaping symlink guard")


with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent.parent, ignore_cleanup_errors=True) as directory:
    root = Path(directory) / "项目验证"
    root.mkdir()
    verify_policy(root)
    verify_project_tools(Path(directory))
    verify_native_presets(Path(directory))
