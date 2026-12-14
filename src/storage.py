import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

import win32crypt


ALLOWED_SERVICE_ACTIONS = {"start", "stop", "restart"}
TASK_NAME_PATTERN = re.compile(r"^[\w .\\/-]{1,128}$")
CMDLINE_MATCH_PATTERN = re.compile(r"^[\w .:/\\-]{1,200}$")
PRESET_ID_PATTERN = re.compile(r"^[\w.:-]{1,64}$")
PROBE_URL_PATTERN = re.compile(r"^http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}(?:/[^?#\s]*)?$")


def _normalize_workspace_key(path):
    return os.path.normcase(os.path.normpath(str(Path(path).resolve(strict=False))))


def _parse_workspace_entry(entry):
    if not isinstance(entry, dict):
        return None
    managed_tasks = {}
    raw_tasks = entry.get("managed_tasks")
    if isinstance(raw_tasks, dict):
        for name, spec in raw_tasks.items():
            if not isinstance(name, str) or not TASK_NAME_PATTERN.fullmatch(name) or not isinstance(spec, dict):
                continue
            raw_actions = spec.get("actions")
            if not isinstance(raw_actions, list):
                continue
            actions = [a for a in raw_actions if isinstance(a, str) and a in ALLOWED_SERVICE_ACTIONS]
            if not actions:
                continue
            match_cmdline = spec.get("match_cmdline", "")
            if not isinstance(match_cmdline, str):
                match_cmdline = ""
            if match_cmdline and not CMDLINE_MATCH_PATTERN.fullmatch(match_cmdline):
                continue
            managed_tasks[name] = {
                "actions": tuple(dict.fromkeys(actions)),
                "match_cmdline": match_cmdline,
            }

    custom_presets = {}
    raw_presets = entry.get("custom_presets")
    if isinstance(raw_presets, dict):
        for preset_id, spec in raw_presets.items():
            if not isinstance(preset_id, str) or not PRESET_ID_PATTERN.fullmatch(preset_id) or not isinstance(spec, dict):
                continue
            exe = spec.get("exe")
            args = spec.get("args", [])
            if not isinstance(exe, str) or not exe.strip() or "\0" in exe:
                continue
            if not isinstance(args, list) or any(not isinstance(a, str) or "\0" in a or len(a) > 8192 for a in args):
                continue
            approval = spec.get("approval")
            if approval is not None and not isinstance(approval, bool):
                approval = None
            timeout = spec.get("timeout", 240)
            if not isinstance(timeout, int) or not 5 <= timeout <= 600:
                timeout = 240
            custom_presets[preset_id] = {
                "exe": exe.strip(),
                "args": tuple(args),
                "approval": approval,
                "timeout": timeout,
            }

    allowed_probe_urls = []
    raw_probes = entry.get("allowed_probe_urls")
    if isinstance(raw_probes, list):
        for url in raw_probes:
            if isinstance(url, str) and PROBE_URL_PATTERN.fullmatch(url):
                allowed_probe_urls.append(url)

    return {
        "managed_tasks": managed_tasks,
        "custom_presets": custom_presets,
        "allowed_probe_urls": tuple(dict.fromkeys(allowed_probe_urls)),
    }


def load_workspace_config(settings_dir, workspace_root):
    if not settings_dir:
        return None
    target_key = _normalize_workspace_key(workspace_root)
    merged_tasks = {}
    merged_presets = {}
    merged_probes = []
    found = False
    for filename in ("workspace-config.json", "workspace-configs.json"):
        cfg_path = Path(settings_dir) / filename
        if not cfg_path.is_file():
            continue
        try:
            raw = json.loads(cfg_path.read_bytes().decode("utf-8-sig"))
        except (OSError, ValueError):
            continue
        candidates = []
        if isinstance(raw, dict) and isinstance(raw.get("workspace"), str):
            candidates.append((raw["workspace"], raw))
        elif isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict) and isinstance(item.get("workspace"), str):
                    candidates.append((item["workspace"], item))
        elif isinstance(raw, dict):
            for key, value in raw.items():
                if isinstance(key, str) and isinstance(value, dict):
                    candidates.append((key, value))
        for ws_path, entry in candidates:
            if _normalize_workspace_key(ws_path) != target_key:
                continue
            parsed = _parse_workspace_entry(entry)
            if parsed is None:
                continue
            found = True
            merged_tasks.update(parsed["managed_tasks"])
            merged_presets.update(parsed["custom_presets"])
            merged_probes.extend(parsed["allowed_probe_urls"])
    if not found:
        return None
    return {
        "managed_tasks": merged_tasks,
        "custom_presets": merged_presets,
        "allowed_probe_urls": tuple(dict.fromkeys(merged_probes)),
    }


def save_workspace_config(settings_dir, workspace_root, entry):
    parsed = _parse_workspace_entry(entry)
    if parsed is None:
        raise ValueError("工作区配置格式无效。")
    target_path = str(Path(workspace_root).resolve(strict=False))
    target_key = _normalize_workspace_key(target_path)
    cfg_path = Path(settings_dir) / "workspace-configs.json"

    items = []
    if cfg_path.is_file():
        try:
            raw = json.loads(cfg_path.read_bytes().decode("utf-8-sig"))
        except (OSError, ValueError):
            raw = []
        if isinstance(raw, dict) and isinstance(raw.get("workspace"), str):
            items = [raw]
        elif isinstance(raw, list):
            items = [item for item in raw if isinstance(item, dict) and isinstance(item.get("workspace"), str)]
        elif isinstance(raw, dict):
            for key, value in raw.items():
                if isinstance(key, str) and isinstance(value, dict):
                    items.append({"workspace": key, **value})

    serialized = {
        "workspace": target_path,
        "allowed_probe_urls": list(parsed["allowed_probe_urls"]),
        "managed_tasks": {
            name: {
                "actions": list(spec["actions"]),
                **({"match_cmdline": spec["match_cmdline"]} if spec.get("match_cmdline") else {}),
            }
            for name, spec in parsed["managed_tasks"].items()
        },
        "custom_presets": {
            preset_id: {
                "exe": spec["exe"],
                "args": list(spec["args"]),
                **({"approval": spec["approval"]} if spec.get("approval") is not None else {}),
                **({"timeout": spec["timeout"]} if spec.get("timeout", 240) != 240 else {}),
            }
            for preset_id, spec in parsed["custom_presets"].items()
        },
    }

    updated = []
    replaced = False
    for item in items:
        if _normalize_workspace_key(item["workspace"]) == target_key:
            if not replaced:
                updated.append(serialized)
                replaced = True
        else:
            updated.append(item)
    if not replaced:
        updated.append(serialized)

    atomic_write(cfg_path, json.dumps(updated, ensure_ascii=False, indent=2).encode("utf-8"))
    return cfg_path, parsed


def program_directory():
    return Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent


def data_directory(program_folder=None):
    folder = program_folder if program_folder is not None else program_directory()
    if (folder / "portable.flag").is_file():
        return folder / "data"
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        raise OSError("Windows 本地应用数据目录不可用。")
    return Path(base) / "WindowsProjectBridge"


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
        try:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        except BaseException:
            output.close()
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class Settings:
    def __init__(self, directory):
        self.path = directory / "settings.json"
        self.data = json.loads(self.path.read_bytes()) if self.path.exists() else {}

    def save(self, **changes):
        updated = {**self.data, **changes}
        atomic_write(self.path, json.dumps(updated, ensure_ascii=False, indent=2).encode("utf-8"))
        self.data = updated


class OAuthStore:
    def __init__(self, directory, origin):
        self.entropy = hashlib.sha256(origin.encode()).digest()
        self.path = directory / f"oauth-{self.entropy.hex()}.dpapi"

    def load(self):
        if not self.path.exists():
            return {}
        _, plaintext = win32crypt.CryptUnprotectData(self.path.read_bytes(), self.entropy, None, None, 1)
        return json.loads(plaintext)

    def save(self, payload):
        protected = win32crypt.CryptProtectData(
            json.dumps(payload).encode(), "Windows Project Bridge", self.entropy, None, None, 1,
        )
        atomic_write(self.path, protected)
