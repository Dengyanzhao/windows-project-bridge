import base64
import difflib
import fnmatch
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from datetime import datetime, timezone

from security import REDACTED, database_file, private_name, redact
from storage import atomic_write


MAX_BYTES = 128 * 1024
FILE_PERMISSIONS = {
    "ask": "请求审批",
    "smart": "帮我审批",
    "full": "完全允许访问项目文件夹",
}
AUTO_APPROVAL_SUFFIXES = {".md", ".markdown", ".rst", ".txt", ".adoc"}
AUTO_APPROVAL_MAX_LINES = 80
REVIEW_DOCUMENT_NAMES = ("requirements*.txt", "constraints*.txt", "cmakelists.txt",
                         "agents.md", "claude.md", "gemini.md", "copilot-instructions.md")
NOISY_NAMES = {"node_modules", "__pycache__", "appdata", "desktop.ini"}
WINDOWS_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?", re.I)


def usable_name(name, full=False):
    key = name.casefold()
    return (
        name and not name.endswith((" ", ".")) and "~" not in name
        and not any(char in '<>:"/\\|?*' or ord(char) < 32 for char in name)
        and not WINDOWS_DEVICE.fullmatch(name)
        and (full or key not in NOISY_NAMES)
        and not private_name(key)
    )


def check_entry(info, file_only=False):
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Links and junctions are outside the workspace access policy.")
    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
        return
    if not file_only and stat.S_ISDIR(info.st_mode):
        return
    raise ValueError("Only ordinary folders and single-link files are accessible.")


@dataclass
class Edit:
    path: str
    before: bytes | None
    after: bytes
    diff: str
    created: float
    status: str = "pending"
    operation: str = "write"
    destination: str = ""


class Project:
    def __init__(self, folder, file_permission, emit, backup_root=None):
        self.root = Path(folder).resolve(strict=True)
        if not self.root.is_dir() or self.root == Path(self.root.anchor):
            raise ValueError("请选择一个具体项目目录。")
        for part in self.root.parts[1:]:
            if not usable_name(part):
                raise ValueError("请选择普通项目目录。")
        if isinstance(file_permission, bool):
            file_permission = "ask" if file_permission else "read"
        if file_permission not in {*FILE_PERMISSIONS, "read"}:
            raise ValueError("Unrecognized project file permission.")
        self.file_permission = file_permission
        self.allow_edits = file_permission != "read"
        self.workspace_id = secrets.token_urlsafe(18)
        self.backup_root = backup_root
        self.audit = None
        self.emit = emit
        self.lock = threading.RLock()
        self.active = True
        self.edits = {}
        self.probe_urls = ()
        self.managed_tasks = {}
        self.custom_presets = {}
        self.settings_dir = None

    def stop(self):
        with self.lock:
            self.active = False
            self.edits.clear()

    def path(self, relative, allow_missing=False):
        if not self.active:
            raise ValueError("Workspace access is closed.")
        if len(relative) > 1024:
            raise ValueError("Path is too long.")
        parts = relative.replace("\\", "/").split("/") if relative != "." else []
        candidate = self.root
        for ancestor in (*reversed(self.root.parents), self.root):
            check_entry(ancestor.lstat())
        for index, part in enumerate(parts):
            if not usable_name(part, full=self.file_permission == "full"):
                raise ValueError("Use an accessible project-relative path.")
            candidate = candidate / part
            try:
                check_entry(candidate.lstat())
            except FileNotFoundError:
                if allow_missing and index == len(parts) - 1:
                    return candidate
                raise ValueError("Path was not found.") from None
        return candidate

    def entries(self, path="."):
        base = self.path(path)
        with os.scandir(base) as entries:
            for entry in entries:
                if not usable_name(entry.name, full=self.file_permission == "full"):
                    continue
                try:
                    # On Windows DirEntry.stat() does not report the file's link count.
                    info = Path(entry.path).lstat()
                    check_entry(info)
                except (OSError, ValueError):
                    continue
                yield Path(entry.path).relative_to(self.root).as_posix(), stat.S_ISDIR(info.st_mode)

    def list_dir(self, path):
        from itertools import islice

        self.emit("log", f"列目录  {path}")
        entries = list(islice(self.entries(path), 301))
        return {
            "entries": [{"path": name, "type": "directory" if folder else "file"}
                        for name, folder in sorted(entries[:300])],
            "truncated": len(entries) > 300,
        }

    def load(self, relative):
        if database_file(relative):
            raise ValueError("Use a dedicated read-only database tool.")
        with self.path(relative).open("rb") as stream:
            check_entry(os.fstat(stream.fileno()), file_only=True)
            content = stream.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES or b"\0" in content:
            raise ValueError("Only UTF-8 text files up to 128 KiB are supported.")
        content.decode("utf-8-sig")
        return content

    def read(self, relative, start_line, line_count):
        self.emit("log", f"读取  {relative}")
        content = self.load(relative)
        original = content.decode("utf-8-sig")
        # Redact fields before selecting any line range. Preserve the line indices
        # even when a credential spans multiple lines.
        lines = redact(original).splitlines(keepends=True)
        start = min(start_line - 1, len(lines))
        end = min(start + line_count, len(lines))
        return {"content": "".join(lines[start:end]), "total_lines": len(lines),
                "next_line": end + 1 if end < len(lines) else None,
                "sha256": hashlib.sha256(content).hexdigest()}

    def search(self, query, path):
        self.emit("log", f"搜索  {path}")
        self.path(path)
        queue = [(path, 0)]
        inspected = 0
        matches = []
        while queue:
            folder, depth = queue.pop()
            for relative, is_folder in self.entries(folder):
                inspected += 1
                if inspected > 1500 or len(matches) >= 50:
                    return {"matches": matches[:50], "truncated": True}
                if is_folder:
                    if depth < 12:
                        queue.append((relative, depth + 1))
                    continue
                try:
                    content = redact(self.load(relative).decode("utf-8-sig"))
                except (OSError, ValueError):
                    continue
                for line_no, line in enumerate(content.splitlines(), 1):
                    if query.casefold() in line.casefold():
                        matches.append({"path": relative, "line": line_no, "text": line[:300]})
                        if len(matches) >= 50:
                            return {"matches": matches, "truncated": True}
        return {"matches": matches, "truncated": False}

    def edit_data(self, path, content, expected_sha256=None):
        target = self.path(path, allow_missing=True)
        if target == self.root:
            raise ValueError("Choose a text file.")
        if database_file(target):
            raise ValueError("Database files and journals cannot be edited.")
        before = self.load(path) if target.exists() else None
        old = (before or b"").decode("utf-8-sig")
        digest = hashlib.sha256(before).hexdigest() if before is not None else ""
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError("File changed or already exists. Read it again.")
        if redact(old) != old or redact(content) != content or REDACTED in content:
            raise ValueError("This edit contains protected or redacted credential values.")
        after = content.encode("utf-8")
        if before and before.startswith(b"\xef\xbb\xbf"):
            after = b"\xef\xbb\xbf" + after
        if len(after) > MAX_BYTES or b"\0" in after:
            raise ValueError("Only UTF-8 text files up to 128 KiB are supported.")
        delta = list(difflib.unified_diff(
            old.splitlines(keepends=True), content.splitlines(keepends=True),
            fromfile="当前文件", tofile="拟议修改",
        ))
        return target, before, after, delta

    def preview_edit(self, path, content):
        with self.lock:
            _, before, _, delta = self.edit_data(path, content)
            return {"sha256": hashlib.sha256(before).hexdigest() if before is not None else "",
                    "diff": "".join(delta)[:24000]}

    def patch(self, path, expected_sha256, edits, preview):
        with self.lock:
            source = self.load(path)
            if hashlib.sha256(source).hexdigest() != expected_sha256:
                raise ValueError("File changed. Read it again.")
            original = source.decode("utf-8-sig")
            spans = []
            for edit in edits:
                start = original.find(edit.old_text)
                if start < 0 or original.find(edit.old_text, start + 1) != -1:
                    raise ValueError("Each old_text must match exactly once in the original file.")
                spans.append((start, start + len(edit.old_text), edit.new_text))
            parts = []
            cursor = 0
            for start, end, replacement in sorted(spans):
                if start < cursor:
                    raise ValueError("Patch ranges overlap.")
                parts.extend([original[cursor:start], replacement])
                cursor = end
            content = "".join(parts) + original[cursor:]
            if preview:
                return self.preview_edit(path, content)
            return self.propose(path, content, expected_sha256)

    def manage(self, operation, path, expected_sha256, destination):
        with self.lock:
            if not self.allow_edits or self.backup_root is None:
                raise ValueError("File management requires editing and local backup storage.")
            data = self.load(path)
            if hashlib.sha256(data).hexdigest() != expected_sha256:
                raise ValueError("File changed. Read it again.")
            if redact(data.decode("utf-8-sig")) != data.decode("utf-8-sig"):
                raise ValueError("This file contains protected credentials.")
            if operation == "delete":
                if destination:
                    raise ValueError("Deletion does not take a destination.")
                summary = f"删除文件  {path}"
            elif operation in {"move", "rename"}:
                target = self.path(destination, allow_missing=True)
                if target.exists() or database_file(target):
                    raise ValueError("Choose an unused, accessible destination.")
                summary = f"移动文件  {path}\n目标路径  {destination}"
            else:
                raise ValueError("Unsupported operation.")
            edit = Edit(path, data, b"", summary, time.monotonic(), operation=operation, destination=destination)
            if self.file_permission == "full":
                return {"status": self.apply_management(edit)}
            return self.queue_edit(edit)

    def apply_management(self, edit):
        source = self.path(edit.path)
        if self.load(edit.path) != edit.before:
            return "conflict"
        self.save_backup(edit.path, edit.before)
        if self.load(edit.path) != edit.before:
            return "conflict"
        if edit.operation == "delete":
            source.unlink()
        else:
            target = self.path(edit.destination, allow_missing=True)
            if target.exists():
                return "conflict"
            os.rename(source, target)
        self.emit("log", edit.diff)
        return "applied"

    def propose(self, path, content, expected_sha256):
        with self.lock:
            if not self.allow_edits:
                raise ValueError("Local owner started this workspace in read-only mode.")
            target, before, after, delta = self.edit_data(path, content, expected_sha256)
            if before == after:
                return {"status": "unchanged"}
            relative = target.relative_to(self.root)
            changed_lines = sum(line.startswith(("+", "-")) for line in delta[2:])
            if self.file_permission == "full" or (
                self.file_permission == "smart"
                and before is not None
                and all(not part.startswith(".") for part in relative.parts)
                and relative.suffix.casefold() in AUTO_APPROVAL_SUFFIXES
                and not any(fnmatch.fnmatchcase(relative.name.casefold(), pattern)
                            for pattern in REVIEW_DOCUMENT_NAMES)
                and not content.isspace() and bool(content)
                and 1 <= changed_lines <= AUTO_APPROVAL_MAX_LINES
            ):
                result = self.apply_edit(path, before, after)
                if result == "applied":
                    self.emit("log", f"自动写入  {path}")
                return {"status": result}

            patch = "".join(line if line.endswith("\n") else line + "\n\\ 文件末尾无换行\n" for line in delta)
            return self.queue_edit(Edit(path, before, after, patch, time.monotonic()))

    def queue_edit(self, edit):
        expiry = time.monotonic() - 900
        self.edits = {key: item for key, item in self.edits.items() if item.created > expiry}
        if len(self.edits) >= 24 or sum(item.status == "pending" for item in self.edits.values()) >= 6:
            raise ValueError("The local approval inbox has reached its limit.")
        request_id = secrets.token_urlsafe(12)
        self.edits[request_id] = edit
        self.emit("edit", request_id)
        return {"status": "pending", "request_id": request_id}

    def edit_status(self, request_id):
        with self.lock:
            edit = self.edits.get(request_id)
            if not self.active or edit is None or time.monotonic() - edit.created > 900:
                return "expired"
            return edit.status

    def decide(self, request_id, approved):
        with self.lock:
            if self.edit_status(request_id) != "pending":
                return "expired"
            edit = self.edits[request_id]
            if not approved:
                edit.status = "rejected"
                if self.audit:
                    self.audit("file_approval", "denied", request_id=request_id)
                return edit.status
            if edit.operation == "write":
                edit.status = self.apply_edit(edit.path, edit.before, edit.after)
            else:
                edit.status = self.apply_management(edit)
            if self.audit:
                self.audit("file_approval", edit.status, request_id=request_id)
            return edit.status

    def apply_edit(self, path, before, after):
        target = self.path(path, allow_missing=True)
        def matches():
            if not target.exists():
                return before is None
            with self.path(path).open("rb") as stream:
                check_entry(os.fstat(stream.fileno()), file_only=True)
                return stream.read(MAX_BYTES + 1) == before

        if not matches():
            return "conflict"
        if before is not None and self.backup_root is not None:
            self.save_backup(target.relative_to(self.root).as_posix(), before)
        descriptor, name = tempfile.mkstemp(prefix=".gemini-bridge-", dir=target.parent)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(after)
                stream.flush()
                os.fsync(stream.fileno())
            if before is None:
                try:
                    if os.name == "nt":
                        os.rename(name, target)
                    else:
                        os.link(name, target)
                except FileExistsError:
                    return "conflict"
            else:
                if not matches():
                    return "conflict"
                os.replace(name, target)
        finally:
            Path(name).unlink(missing_ok=True)
        return "applied"

    def save_backup(self, relative, data, backup_id=None):
        if self.backup_root is None:
            raise ValueError("Local backup storage is not configured.")
        backup_id = backup_id or secrets.token_hex(12)
        digest = hashlib.sha256(data).hexdigest()
        backup = {"path": relative, "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                  "sha256": digest, "content_base64": base64.b64encode(data).decode("ascii")}
        target = self.backup_root / self.workspace_id / (backup_id + ".json")
        atomic_write(target, json.dumps(backup, ensure_ascii=False).encode("utf-8"))
        return {"id": backup_id, "sha256": digest}

    def create_backup(self, tag, paths):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", tag):
            raise ValueError("Choose a valid backup tag.")
        with self.lock:
            files = [(self.path(path).relative_to(self.root).as_posix(), self.load(path)) for path in paths]
            if any(redact(data.decode("utf-8-sig")) != data.decode("utf-8-sig") for _, data in files):
                raise ValueError("Credential-bearing files are not eligible for manual backup.")
            return {"backups": [self.save_backup(path, data, f"{tag}-{secrets.token_hex(8)}")
                                for path, data in files]}
