import tempfile
import time
import socket
from pathlib import Path
from unittest.mock import patch

import httpx
import tkinter as tk

import app
from app import Window
from storage import Settings

root = tk.Tk()
root.withdraw()
settings_temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
window = Window(root, Path(settings_temp.name))
assert window.remote_button.instate(["disabled"])
with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temporary:
    project = Path(temporary) / "demo"
    project.mkdir()
    (project / "example.txt").write_bytes(b"test")
    with patch("app.filedialog.askdirectory", return_value=str(project)):
        window.choose_button.invoke()
    assert Path(window.directory.get()) == project
    assert window.local_button.instate(["!disabled"])
    window.local_button.invoke()
    assert window.choose_button.instate(["!disabled"])
    deadline = time.monotonic() + 8
    while not window.url.get() and time.monotonic() < deadline:
        root.update()
        time.sleep(0.03)
    assert window.url.get().startswith("http://127.0.0.1:")
    assert window.secret.get()
    assert httpx.get(window.url.get()).status_code == 401
    window.stop_button.invoke()
    assert window.url.get() == "" and window.secret.get() == ""
    assert window.choose_button.instate(["!disabled"])
with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as restore_tmp:
    root_to_restore = Path(restore_tmp).resolve()
    with socket.socket() as port_picker:
        port_picker.bind(("127.0.0.1", 0))
        app.EXTERNAL_PORT = port_picker.getsockname()[1]
    Settings(Path(settings_temp.name)).save(
        origin="https://mcp.example.com", directory=str(root_to_restore),
        auto_start=True, file_permission="smart",
    )
    window.close()
    root = tk.Tk()
    root.withdraw()
    window = Window(root, Path(settings_temp.name))
    deadline = time.monotonic() + 8
    while not window.url.get() and time.monotonic() < deadline:
        root.update()
        time.sleep(0.03)
    assert window.url.get() == "https://mcp.example.com/mcp"
    assert window.session.project.root == root_to_restore
    assert window.session.project.file_permission == "smart"
    window.close()
settings_temp.cleanup()
print("PASS (folder picker, start button, URL output, stop button, fixed-address restoration)")
