import json
import threading
from datetime import datetime, timezone


_write_lock = threading.Lock()


class Audit:
    def __init__(self, directory, workspace_id, emit):
        self.directory = directory
        self.workspace_id = workspace_id
        self.emit = emit

    def __call__(self, tool_name, status, **metadata):
        timestamp = datetime.now(timezone.utc)
        record = {"timestamp_utc": timestamp.isoformat(), "workspace_id": self.workspace_id,
                  "tool_name": tool_name, "status": status, **metadata}
        try:
            with _write_lock:
                self.directory.mkdir(parents=True, exist_ok=True)
                path = self.directory / f"mcp-audit-{timestamp.date().isoformat()}.jsonl"
                with path.open("a", encoding="utf-8") as output:
                    output.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            self.emit("log", "无法写入本机 MCP 审计日志。")
