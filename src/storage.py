import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

import win32crypt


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
