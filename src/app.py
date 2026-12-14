import asyncio
import json
import os
import queue
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from urllib.parse import urlsplit

import httpx
import uvicorn

from project import FILE_PERMISSIONS, Project
from server import build_app
from commands import CommandQueue
from storage import OAuthStore, Settings, data_directory
from audit import Audit
from config_dialog import WorkspaceConfigDialog
from workspace_tools import refresh_workspace_config


GEMINI_URL = "https://gemini.google.com/"
TUNNEL_HOST = re.compile(r"[a-z0-9-]+(?:\.app)?\.lhr\.life")
EXTERNAL_PORT = 8765
FILE_PERMISSION_DESCRIPTIONS = {
    "ask": "修改文件和运行命令前逐次确认。",
    "smart": "自动处理文档小改动和基本只读命令。",
    "full": "普通项目文件可直接读写，受保护路径仍隔离。",
}


class Session:
    def __init__(self, directory, file_permission, remote, events, external_origin=None, settings_dir=None):
        self.remote = remote
        self.external_origin = external_origin
        self.events = events
        self.settings_dir = settings_dir
        self.project = self.make_project(directory, file_permission)
        self.pin = secrets.token_urlsafe(18)
        self.local_token = None if remote else secrets.token_urlsafe(32)
        self.stopped = threading.Event()
        self.tunnel = None
        self.server = None

    def make_project(self, directory, file_permission):
        project = Project(directory, file_permission, self.emit,
                          (self.settings_dir / "backups") if self.settings_dir else None)
        app_home = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
        protected = [app_home]
        if self.settings_dir:
            protected.append(self.settings_dir.resolve())
        if any(
            project.root.is_relative_to(path) or path.is_relative_to(project.root) for path in protected
        ):
            raise ValueError("请选择与桥接软件和设置目录分开的项目文件夹。")
        if self.settings_dir:
            project.settings_dir = self.settings_dir
            project.audit = Audit(self.settings_dir / "logs", project.workspace_id, self.emit)
            data = Settings(self.settings_dir).data
            project.probe_urls = tuple(data.get("probes", {}).get(str(project.root).casefold(), []))
            refresh_workspace_config(project)
        project.commands = CommandQueue(project.root, self.emit, project.file_permission, audit=project.audit)
        return project

    def switch(self, directory, file_permission):
        replacement = self.make_project(directory, file_permission)
        self.project.commands.stopped.set()
        self.project.stop()
        self.project = replacement

    def emit(self, kind, value):
        try:
            self.events.put_nowait((self, kind, value))
        except queue.Full:
            pass

    def stop(self):
        self.stopped.set()
        self.project.commands.stopped.set()
        self.project.stop()
        if self.server:
            self.server.should_exit = True
        if self.tunnel and self.tunnel.poll() is None:
            self.tunnel.terminate()

    def start_tunnel(self, bind):
        app_folder = Path(sys.executable if getattr(sys, "frozen", False) else __file__).parent
        ssh = Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32" / "OpenSSH" / "ssh.exe"
        if not ssh.is_file():
            raise RuntimeError("找不到 Windows OpenSSH 客户端。请在 Windows「可选功能」中启用 OpenSSH 客户端，或使用已有 HTTPS 地址。")
        if not (app_folder / "localhost-run.known_hosts").is_file():
            raise RuntimeError("找不到 localhost-run.known_hosts。请先完整解压软件包。")
        lines = queue.Queue(maxsize=128)
        self.tunnel = subprocess.Popen(
            [str(ssh), "-F", "NUL", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=12",
             "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=./localhost-run.known_hosts",
             "-o", "GlobalKnownHostsFile=NUL", "-o", "HostKeyAlgorithms=ssh-ed25519",
             "-o", "IdentityAgent=none", "-o", "IdentityFile=none", "-o", "ExitOnForwardFailure=yes",
             "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=2",
             "-R", f"80:{bind}", "nokey@localhost.run", "--", "--output", "json", "--inject-http-proxy-headers"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            encoding="utf-8", errors="replace", cwd=app_folder,
        )

        def read_pipe():
            for line in self.tunnel.stdout:
                try:
                    lines.put_nowait(line)
                except queue.Full:
                    pass

        threading.Thread(target=read_pipe, daemon=True).start()
        deadline = time.monotonic() + 35
        last_error = ""
        while time.monotonic() < deadline and not self.stopped.is_set():
            try:
                line = lines.get(timeout=0.3)
            except queue.Empty:
                if self.tunnel.poll() is not None:
                    break
                continue
            if line.startswith("{"):
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("type") == "run.localhost.tunnel.registered":
                    hostname = event["data"]["address"]
                    if TUNNEL_HOST.fullmatch(hostname):
                        return f"https://{hostname}"
                    raise RuntimeError("localhost.run 返回了无法识别的域名。")
            elif any(message in line.lower() for message in ("failed", "closed", "timed out", "denied", "could not")):
                last_error = line.strip()[:240]
        if self.stopped.is_set():
            return None
        raise RuntimeError("localhost.run 未能生成临时地址。请检查网络能否连接 SSH（TCP 22），或使用已有 HTTPS 地址。\n" + last_error)

    async def serve(self, listener, origin, bind):
        config = uvicorn.Config(
            build_app(lambda: self.project, self.emit, origin, bind, self.pin, self.local_token,
                      require_proxy_https=self.remote and not self.external_origin,
                      store=OAuthStore(self.settings_dir, origin) if self.external_origin and self.settings_dir else None),
            lifespan="on", loop="asyncio", http="h11", ws="none", log_config=None,
            access_log=False, proxy_headers=False, timeout_graceful_shutdown=2,
            limit_concurrency=24, timeout_keep_alive=5, server_header=False,
        )
        self.server = uvicorn.Server(config)
        task = asyncio.create_task(self.server.serve(sockets=[listener]))
        while not task.done() and not self.stopped.is_set():
            if self.tunnel and self.tunnel.poll() is not None:
                self.emit("error", "临时通道已断开。请重新开启并复制新链接。")
                self.server.should_exit = True
                break
            if self.server.started:
                if not self.tunnel or await self.verify_public_entry(origin):
                    self.emit("ready", origin + "/mcp")
                elif not self.stopped.is_set():
                    self.emit("error", "临时 HTTPS 地址已分配，但无法从当前网络访问。请重新生成链接，或使用已有 HTTPS 地址。")
                    self.server.should_exit = True
                break
            await asyncio.sleep(0.05)
        while not task.done() and not self.stopped.is_set() and not self.server.should_exit:
            if self.tunnel and self.tunnel.poll() is not None:
                self.emit("error", "临时通道已断开。请重新开启并复制新链接。")
                break
            await asyncio.sleep(0.4)
        self.server.should_exit = True
        await task

    async def verify_public_entry(self, origin):
        deadline = time.monotonic() + 30
        async with httpx.AsyncClient(timeout=3, trust_env=False) as client:
            while time.monotonic() < deadline and not self.stopped.is_set() and self.tunnel.poll() is None:
                try:
                    response = await client.get(origin + "/mcp")
                    challenge = response.headers.get("www-authenticate", "")
                    if response.status_code == 401 and origin + "/.well-known/oauth-protected-resource/mcp" in challenge:
                        return True
                except httpx.RequestError:
                    pass
                await asyncio.sleep(0.75)
        return False

    def run(self):
        try:
            with socket.socket() as listener:
                port = EXTERNAL_PORT if self.external_origin else 0
                until = time.monotonic() + 2
                while True:
                    try:
                        listener.bind(("127.0.0.1", port))
                        break
                    except OSError as exc:
                        if getattr(exc, "winerror", None) != 10048 or time.monotonic() >= until:
                            raise
                        if self.stopped.wait(0.1):
                            return
                listener.listen()
                bind = f"127.0.0.1:{listener.getsockname()[1]}"
                origin = self.external_origin
                if not origin:
                    origin = self.start_tunnel(bind) if self.remote else "http://" + bind
                if origin and not self.stopped.is_set():
                    asyncio.run(self.serve(listener, origin, bind))
        except Exception as exc:
            if not self.stopped.is_set():
                self.emit("error", str(exc) or type(exc).__name__)
        finally:
            self.stop()
            self.emit("closed", None)


class Window:
    def __init__(self, root, settings_dir=None):
        self.root = root
        try:
            self.settings_dir = settings_dir or data_directory()
            self.settings = Settings(self.settings_dir)
        except (OSError, ValueError) as exc:
            messagebox.showerror("无法读取设置", str(exc), parent=root)
            root.destroy()
            return
        saved = self.settings.data
        self.fixed_origin = saved.get("origin", "")
        self.events = queue.Queue(maxsize=128)
        self.session = None
        self.directory = tk.StringVar(value=saved.get("directory", ""))
        self.permission_key = saved.get("file_permission", "ask")
        if self.permission_key not in FILE_PERMISSIONS:
            self.permission_key = "ask"
        self.file_permission = tk.StringVar(value=FILE_PERMISSIONS[self.permission_key])
        self.auto_start = tk.BooleanVar(value=saved.get("auto_start", False))
        self.url = tk.StringVar()
        self.secret = tk.StringVar()
        self.secret_title = tk.StringVar(value="配对码")
        self.status = tk.StringVar(value="访问已关闭")
        self.directory_display = tk.StringVar()
        self.directory.trace_add("write", self.update_project_label)
        self.update_project_label()
        self.pending = []
        self.oauth_log = []
        self.permission_tiles = {}
        root.title("Windows 项目桥接 v2.5.2")
        root.geometry("1080x730")
        root.minsize(880, 680)
        root.configure(bg="#eef3f0")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.setup_styles()
        self.build_window()
        self.update_permission_tiles()
        self.controls(False)
        self.poll_timer = self.root.after(150, self.poll)
        self.restore_timer = None
        if self.auto_start.get() and self.fixed_origin and self.directory.get():
            self.restore_timer = self.root.after(200, self.restore_connection)

    def restore_connection(self):
        self.restore_timer = None
        self.start(True, self.fixed_origin, restored=True)

    def setup_styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 9))
        style.configure("TFrame", background="#ffffff")
        style.configure("Page.TFrame", background="#eef3f0")
        style.configure("Card.TFrame", background="#ffffff", bordercolor="#d3dfd8",
                        lightcolor="#d3dfd8", darkcolor="#d3dfd8")
        style.configure("Banner.TFrame", background="#13392f")
        style.configure("TLabel", background="#ffffff", foreground="#1b322a")
        style.configure("Banner.TLabel", background="#13392f", foreground="#f7fffb",
                        font=("Microsoft YaHei UI", 22, "bold"))
        style.configure("BannerAction.TButton", background="#235142", foreground="#f7fffb",
                        bordercolor="#537b6b", lightcolor="#235142", darkcolor="#235142")
        style.map("BannerAction.TButton", background=[("active", "#336353")])
        for name, background, foreground in (
            ("Offline", "#e8eeea", "#345045"), ("Online", "#c8f0d8", "#174f35"),
            ("Starting", "#f9edcf", "#634b15"),
        ):
            style.configure(f"{name}.TLabel", background=background, foreground=foreground,
                            padding=(10, 5), font=("Microsoft YaHei UI", 9, "bold"))
        style.configure("CardTitle.TLabel", font=("Microsoft YaHei UI", 15, "bold"))
        style.configure("Muted.TLabel", foreground="#52685e")
        style.configure("FieldLabel.TLabel", font=("Microsoft YaHei UI", 9, "bold"))
        style.configure("TCheckbutton", background="#ffffff", foreground="#263e34")
        style.configure("TRadiobutton", background="#ffffff", foreground="#203c31",
                        font=("Microsoft YaHei UI", 9, "bold"), indicatorcolor="#ffffff")
        style.configure("Selected.TRadiobutton", background="#e6f3eb", foreground="#174a34",
                        font=("Microsoft YaHei UI", 9, "bold"), indicatorcolor="#ffffff")
        style.configure("TButton", padding=(11, 6), bordercolor="#cedcd4", background="#f4f8f5",
                        foreground="#234237", lightcolor="#f4f8f5", darkcolor="#f4f8f5")
        style.map("TButton", background=[("disabled", "#f1f4f2"), ("active", "#e5eee8")],
                  foreground=[("disabled", "#64776d")])
        style.configure("Primary.TButton", background="#21664b", foreground="#ffffff",
                        bordercolor="#21664b", lightcolor="#21664b", darkcolor="#21664b")
        style.map("Primary.TButton", background=[("disabled", "#edf2ee"), ("active", "#2d795a")],
                  foreground=[("disabled", "#607268")])
        style.configure("TEntry", fieldbackground="#f4f8f5", foreground="#203c31", bordercolor="#cedcd4")
        style.map("TEntry", fieldbackground=[("readonly", "#f4f8f5")])

    def build_window(self):
        banner = ttk.Frame(self.root, style="Banner.TFrame", padding=(24, 13))
        banner.pack(fill="x")
        ttk.Label(banner, text="Windows 项目桥接", style="Banner.TLabel").pack(side="left")
        ttk.Button(banner, text="打开 Gemini", style="BannerAction.TButton",
                   command=lambda: webbrowser.open(GEMINI_URL)).pack(side="right", padx=(14, 0))
        self.status_badge = ttk.Label(banner, textvariable=self.status, style="Offline.TLabel")
        self.status_badge.pack(side="right")

        page = ttk.Frame(self.root, style="Page.TFrame", padding=(20, 15, 20, 17))
        page.pack(fill="both", expand=True)
        page.columnconfigure((0, 1), weight=1, uniform="work")
        page.rowconfigure(1, weight=1)
        project = ttk.Frame(page, style="Card.TFrame", padding=16, borderwidth=1, relief="solid")
        project.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        project.columnconfigure(0, weight=1)

        ttk.Label(project, text="当前项目", style="CardTitle.TLabel").grid(row=0, columnspan=2, sticky="w")
        ttk.Entry(project, textvariable=self.directory_display, state="readonly", width=22).grid(
            row=1, column=0, sticky="ew", ipady=4, pady=(8, 12)
        )
        self.choose_button = ttk.Button(project, text="选择文件夹", command=self.choose)
        self.choose_button.grid(row=1, column=1, padx=(8, 0), pady=(8, 12), sticky="ew")
        ttk.Label(project, text="项目权限", style="FieldLabel.TLabel").grid(row=2, columnspan=2, sticky="w", pady=(0, 5))
        for row, (key, label) in enumerate(FILE_PERMISSIONS.items(), 3):
            tile = tk.Frame(project, highlightthickness=1, borderwidth=0)
            tile.grid(row=row, columnspan=2, sticky="ew", pady=(0, 5))
            radio = ttk.Radiobutton(tile, text=label, variable=self.file_permission, value=label,
                                    command=self.set_project_policy)
            radio.pack(anchor="w", padx=8, pady=(3, 0))
            description = tk.Label(tile, text=FILE_PERMISSION_DESCRIPTIONS[key], anchor="w",
                                   foreground="#52685e", font=("Microsoft YaHei UI", 9))
            description.pack(anchor="w", padx=28, pady=(0, 4))
            self.permission_tiles[key] = (tile, radio, description)
        ttk.Checkbutton(project, text="启动时恢复上次项目", variable=self.auto_start,
                        command=self.save_preferences).grid(row=6, column=0, sticky="w", pady=(3, 0))
        ttk.Button(project, text="工作区扩展配置", command=self.edit_workspace_config).grid(row=6, column=1, sticky="e")

        connection = ttk.Frame(page, style="Card.TFrame", padding=16, borderwidth=1, relief="solid")
        connection.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        connection.columnconfigure(0, weight=1)
        ttk.Label(connection, text="Gemini 连接", style="CardTitle.TLabel").grid(row=0, columnspan=2, sticky="w")
        actions = ttk.Frame(connection)
        actions.grid(row=1, columnspan=2, sticky="ew", pady=(8, 12))
        self.remote_button = ttk.Button(actions, text="生成 Gemini 链接", style="Primary.TButton",
                                        command=lambda: self.start(True, self.fixed_origin or None, restored=bool(self.fixed_origin)))
        self.remote_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="关闭访问", command=self.stop)
        self.stop_button.pack(side="right")
        self.field(connection, 2, "MCP 地址", self.url)
        self.field(connection, 4, self.secret_title, self.secret, masked=True)
        self.hint = ttk.Label(connection, text="在 Gemini 的「关联应用 → 自定义」添加 MCP 地址。",
                              wraplength=360, style="Muted.TLabel", justify="left")
        self.hint.grid(row=6, columnspan=2, sticky="w", pady=(8, 9))
        options = ttk.Frame(connection)
        options.grid(row=7, columnspan=2, sticky="ew")
        self.external_button = ttk.Button(options, text="已有 HTTPS 地址", command=self.external)
        self.external_button.pack(side="left")
        self.local_button = ttk.Button(options, text="仅开启本机", command=lambda: self.start(False))
        self.local_button.pack(side="left", padx=6)
        self.forget_button = ttk.Button(connection, text="解除固定地址配对", command=self.forget_pairing)
        self.forget_button.grid(row=8, columnspan=2, sticky="w", pady=(6, 0))

        activity = ttk.Frame(page, style="Card.TFrame", padding=(16, 10), borderwidth=1, relief="solid")
        activity.grid(row=1, columnspan=2, sticky="nsew", pady=(13, 0))
        activity.columnconfigure(0, weight=1)
        activity.rowconfigure(1, weight=1)
        ttk.Label(activity, text="访问记录", style="CardTitle.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 7))
        self.review = ttk.Button(activity, text="待审批（0）", command=self.review_edit, state="disabled")
        self.review.grid(row=0, column=1, padx=(8, 0), pady=(0, 7))
        ttk.Button(activity, text="复制授权诊断", command=lambda: self.copy("\n".join(self.oauth_log))).grid(
            row=0, column=2, padx=(8, 0), pady=(0, 7)
        )
        log_panel = ttk.Frame(activity)
        log_panel.grid(row=1, columnspan=3, sticky="nsew")
        self.log_view = tk.Text(log_panel, height=4, state="disabled", borderwidth=0, padx=10, pady=6,
                                font=("Microsoft YaHei UI", 9), bg="#f4f8f5", fg="#30483d", wrap="word")
        scrollbar = ttk.Scrollbar(log_panel, command=self.log_view.yview)
        self.log_view.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.log_view.pack(side="left", fill="both", expand=True)

    def update_project_label(self, *_):
        path = self.directory.get()
        if len(path) > 46:
            path = f"{path[:12]}…{path[-30:]}"
        self.directory_display.set(path or "尚未选择文件夹")

    def update_permission_tiles(self):
        for key, (tile, radio, description) in self.permission_tiles.items():
            selected = key == self.permission_key
            background = "#e6f3eb" if selected else "#ffffff"
            tile.configure(bg=background, highlightbackground="#79a98d" if selected else "#d9e3dd")
            radio.configure(style="Selected.TRadiobutton" if selected else "TRadiobutton")
            description.configure(bg=background)

    def save_preferences(self, **changes):
        try:
            self.settings.save(**{
                "directory": self.directory.get(), "origin": self.fixed_origin,
                "file_permission": self.permission_key, "auto_start": self.auto_start.get(),
                **changes,
            })
        except OSError as exc:
            messagebox.showerror("设置未保存", f"请确认数据目录可写。\n{self.settings_dir}\n\n{exc}", parent=self.root)

    def set_project_policy(self):
        new_key = next(key for key, label in FILE_PERMISSIONS.items() if label == self.file_permission.get())
        previous = self.permission_key
        if new_key == previous:
            return
        if new_key == "full" and not messagebox.askokcancel(
            "完全允许访问项目文件夹",
            "Gemini 可以直接操作普通项目文件。受保护路径仍隔离。"
            "\n确定启用这个权限吗？",
            parent=self.root,
        ):
            self.file_permission.set(FILE_PERMISSIONS[previous])
            return
        self.permission_key = new_key
        if self.session:
            if not self.replace_project(self.directory.get()):
                self.permission_key = previous
                self.file_permission.set(FILE_PERMISSIONS[previous])
                return
            if self.url.get():
                self.update_status()
        self.update_permission_tiles()
        self.save_preferences()

    def replace_project(self, folder):
        try:
            self.session.switch(folder, self.permission_key)
        except (ValueError, OSError) as exc:
            messagebox.showerror("无法切换项目", str(exc), parent=self.root)
            return False
        self.pending.clear()
        self.update_review()
        self.log(f"已启用项目  {self.session.project.root.name}")
        return True

    def edit_workspace_config(self):
        if not self.directory.get():
            messagebox.showinfo("工作区扩展配置", "请先选择项目文件夹。", parent=self.root)
            return
        key = str(Path(self.directory.get()).resolve()).casefold()
        probes = dict(self.settings.data.get("probes", {}))
        legacy_probes = tuple(probes.get(key, []))

        def on_saved(cfg_path, parsed):
            probes[key] = list(parsed["allowed_probe_urls"])
            self.save_preferences(probes=probes)
            if self.session:
                self.session.project.probe_urls = tuple(parsed["allowed_probe_urls"])
                self.session.project.managed_tasks = parsed["managed_tasks"]
                self.session.project.custom_presets = parsed["custom_presets"]
            self.log(
                f"已保存工作区配置  任务 {len(parsed['managed_tasks'])} / "
                f"预设 {len(parsed['custom_presets'])} / URL {len(parsed['allowed_probe_urls'])}"
            )

        WorkspaceConfigDialog(self.root, self.settings_dir, self.directory.get(), legacy_probes, on_saved=on_saved)

    def edit_probes(self):
        if not self.directory.get():
            messagebox.showinfo("本机探测地址", "请先选择项目。", parent=self.root)
            return
        key = str(Path(self.directory.get()).resolve()).casefold()
        probes = dict(self.settings.data.get("probes", {}))
        raw = simpledialog.askstring(
            "本机探测地址", "仅允许当前项目检查这些 HTTP 地址。多个地址用空格分开，留空可清除。\n"
            "例如 http://127.0.0.1:8000/health", initialvalue=" ".join(probes.get(key, [])), parent=self.root,
        )
        if raw is None:
            return
        urls = raw.split()
        if any(not re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):[0-9]{1,5}(?:/[^?#\s]*)?", url)
               or not 1 <= int(url.split(":")[2].split("/")[0]) <= 65535 for url in urls):
            messagebox.showerror("无效地址", "请使用本机 HTTP 地址、明确端口和路径。", parent=self.root)
            return
        probes[key] = urls
        self.save_preferences(probes=probes)
        if self.session:
            self.session.project.probe_urls = tuple(self.settings.data.get("probes", {}).get(key, []))

    def forget_pairing(self):
        if not self.session and self.fixed_origin and messagebox.askokcancel(
            "解除配对", "继续后，Gemini 下次使用此地址需要重新配对。", parent=self.root,
        ):
            OAuthStore(self.settings_dir, self.fixed_origin).save({})

    def field(self, panel, row, label, variable, masked=False):
        opts = {"textvariable": label} if isinstance(label, tk.StringVar) else {"text": label}
        ttk.Label(panel, style="FieldLabel.TLabel", **opts).grid(row=row, columnspan=2, sticky="w", pady=(2, 3))
        ttk.Entry(panel, textvariable=variable, state="readonly", width=26, show="•" if masked else "").grid(
            row=row + 1, column=0, sticky="ew", ipady=4
        )
        copy_button = ttk.Button(panel, text="复制", command=lambda: self.copy(variable.get()), state="disabled")
        copy_button.grid(row=row + 1, column=1, sticky="ew", padx=(8, 0))
        variable.trace_add("write", lambda *_: copy_button.configure(state="normal" if variable.get() else "disabled"))

    def copy(self, value):
        if value:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)

    def choose(self):
        folder = filedialog.askdirectory(parent=self.root, initialdir=self.directory.get() or None, mustexist=True)
        if folder:
            if self.session and not self.replace_project(folder):
                return
            self.directory.set(folder)
            self.save_preferences()
            self.controls(self.session is not None)

    def controls(self, running):
        state = "disabled" if running or not self.directory.get() else "normal"
        self.remote_button.configure(state=state, text="开启固定连接" if self.fixed_origin else "生成 Gemini 链接")
        self.local_button.configure(state=state)
        self.external_button.configure(state=state)
        self.stop_button.configure(state="normal" if running else "disabled")
        self.forget_button.configure(state="normal" if self.fixed_origin and not running else "disabled")

    def external(self):
        address = simpledialog.askstring(
            "已有 HTTPS 地址",
            f"将公网 HTTPS 域名通过反向代理或命名隧道指向 http://127.0.0.1:{EXTERNAL_PORT}。\n"
            "输入完整 HTTPS 域名或以 /mcp 结尾的地址。",
            initialvalue=self.fixed_origin, parent=self.root,
        )
        if not address:
            return
        try:
            parsed = urlsplit(address.strip())
            if (parsed.scheme != "https" or not re.fullmatch(r"[A-Za-z0-9.-]+", parsed.netloc)
                    or "." not in parsed.netloc or parsed.path not in ("", "/", "/mcp")
                    or parsed.query or parsed.fragment):
                raise ValueError
        except ValueError:
            messagebox.showerror("地址格式错误", "请输入 HTTPS 域名，例如 https://mcp.example.com/mcp。", parent=self.root)
            return
        self.start(True, external_origin=f"https://{parsed.netloc.lower()}")

    def start(self, remote, external_origin=None, restored=False):
        if self.session:
            return
        transport = ("软件将使用你提供的公网 HTTPS 地址。" if external_origin else
                     "软件将通过 localhost.run 生成临时 HTTPS 地址。此服务会转发 Gemini 和项目之间的请求。")
        if remote and not restored and not messagebox.askokcancel(
            "开启 Gemini 网页访问",
            f"{transport}\n"
            "你在浏览器中输入配对码后，Gemini 可以读取当前项目。\n\n"
            f"{self.directory.get()}",
            parent=self.root,
        ):
            return
        try:
            session = Session(self.directory.get(), self.permission_key, remote, self.events, external_origin,
                              self.settings_dir)
            if external_origin:
                self.fixed_origin = external_origin
                self.save_preferences()
        except (ValueError, OSError) as exc:
            messagebox.showerror("无法打开项目", str(exc), parent=self.root)
            return
        self.session = session
        self.oauth_log.clear()
        self.controls(True)
        self.status.set("正在生成临时 HTTPS 地址…" if remote and not external_origin else "正在启动 MCP…")
        self.status_badge.configure(style="Starting.TLabel")
        self.log("正在打开项目")
        threading.Thread(target=session.run, daemon=True).start()

    def stop(self, by_user=True):
        if self.session:
            self.session.stop()
            self.session = None
        if by_user and self.auto_start.get():
            self.auto_start.set(False)
            self.save_preferences()
        self.pending.clear()
        self.url.set("")
        self.secret.set("")
        self.status.set("访问已关闭")
        self.status_badge.configure(style="Offline.TLabel")
        self.controls(False)
        self.update_review()
        self.log("项目访问已关闭")

    def close(self):
        for timer in (self.poll_timer, self.restore_timer):
            if timer:
                self.root.after_cancel(timer)
        if self.session:
            self.session.stop()
        self.root.destroy()

    def log(self, text):
        stamp = time.strftime("%H:%M:%S")
        self.log_view.configure(state="normal")
        self.log_view.insert("end", f"{stamp}  {text}\n")
        if int(self.log_view.index("end-1c").split(".")[0]) > 200:
            self.log_view.delete("1.0", "31.0")
        self.log_view.see("end")
        self.log_view.configure(state="disabled")

    def update_review(self):
        self.review.configure(text=f"待审批（{len(self.pending)}）", state="normal" if self.pending else "disabled")

    def update_status(self):
        session = self.session
        entry = ("Gemini 入口已开启 · localhost.run" if session.remote and not session.external_origin
                 else "Gemini 入口已开启" if session.remote else "仅监听本机")
        self.status.set(f"{entry} · {FILE_PERMISSIONS[session.project.file_permission]}")
        self.status_badge.configure(style="Online.TLabel")

    def poll(self):
        for _ in range(48):
            try:
                session, kind, value = self.events.get_nowait()
            except queue.Empty:
                break
            if self.session is not session:
                continue
            if kind == "ready":
                self.url.set(value)
                self.secret_title.set("配对码" if session.remote else "Bearer 令牌")
                self.secret.set(session.pin if session.remote else session.local_token)
                self.update_status()
                self.hint.configure(text=(
                    "复制 MCP 地址到 Gemini 的 Custom apps，授权页面会要求输入配对码。"
                    if session.remote else "本机 MCP 客户端使用此地址，并在 Authorization 请求头中附带 Bearer 令牌。"
                ))
                self.log("MCP 已启动")
            elif kind == "error":
                self.stop(by_user=False)
                messagebox.showerror("无法保持访问", value, parent=self.root)
            elif kind == "closed":
                self.stop(by_user=False)
            elif kind in ("edit", "command"):
                project = session.project
                if (kind == "edit" and project.edit_status(value) == "pending"
                        or kind == "command" and project.commands.pending(value)):
                    self.pending.append((kind, value))
                    self.update_review()
                    self.log("收到文件修改申请" if kind == "edit" else "收到命令执行申请")
            elif kind == "log":
                self.log(value)
            elif kind == "oauth":
                self.oauth_log.append(f"{time.strftime('%H:%M:%S')}  {value}")
                del self.oauth_log[:-80]
                self.log(value)
        self.poll_timer = self.root.after(150, self.poll)

    def review_edit(self):
        session = self.session
        if session is None or not self.pending:
            return
        entry = self.pending[0]
        kind, request_id = entry
        project = session.project
        if kind == "command":
            item = project.commands.pending(request_id)
            if item:
                answer = messagebox.askyesnocancel(
                    "审批项目命令", f"项目：{project.root}\n\n{item.command.preview()}\n\n"
                    "是：运行    否：拒绝    取消：保留申请", parent=self.root,
                )
                if answer is None:
                    return
                result = project.commands.decide(request_id, answer)
                if result == "busy":
                    messagebox.showinfo("命令正在运行", "请等当前命令结束后再审批。", parent=self.root)
                    return
            if entry in self.pending:
                self.pending.remove(entry)
            self.update_review()
            return
        edit = project.edits.get(request_id)
        if edit is None or project.edit_status(request_id) != "pending":
            self.pending.remove(entry)
            self.update_review()
            return
        dialog = tk.Toplevel(self.root)
        dialog.title("审批文件修改")
        dialog.geometry("760x520")
        dialog.transient(self.root)
        dialog.grab_set()
        ttk.Label(dialog, text=edit.path, padding=12, wraplength=690).pack(anchor="w")
        code = tk.Text(dialog, font=("Consolas", 10), wrap="none")
        bar = ttk.Scrollbar(dialog, command=code.yview)
        horizontal = ttk.Scrollbar(dialog, orient="horizontal", command=code.xview)
        code.configure(yscrollcommand=bar.set, xscrollcommand=horizontal.set)
        actions = ttk.Frame(dialog, padding=10)
        actions.pack(side="bottom", fill="x")
        horizontal.pack(side="bottom", fill="x")
        bar.pack(side="right", fill="y")
        code.pack(fill="both", expand=True, padx=(10, 0))
        code.insert("1.0", edit.diff or "仅文件编码或行尾格式有变化。")
        code.configure(state="disabled")

        def decide(approved):
            try:
                result = project.decide(request_id, approved)
            except (OSError, ValueError):
                messagebox.showerror("无法写入", "目标路径已变化或文件被锁定。", parent=dialog)
                return
            if entry in self.pending:
                self.pending.remove(entry)
            self.update_review()
            self.log({"applied": "已写入", "rejected": "已拒绝", "conflict": "文件有新变化", "expired": "审批已过期"}[result]
                     + f"  {edit.path}")
            dialog.destroy()

        ttk.Button(actions, text="拒绝", command=lambda: decide(False)).pack(side="right")
        label = {"write": "批准写入", "delete": "批准删除", "move": "批准移动", "rename": "批准重命名"}[edit.operation]
        ttk.Button(actions, text=label, command=lambda: decide(True), style="Primary.TButton").pack(side="right", padx=8)


if __name__ == "__main__":
    root = tk.Tk()
    Window(root)
    root.mainloop()
