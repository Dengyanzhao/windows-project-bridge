import json
import shlex
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from storage import (
    CMDLINE_MATCH_PATTERN,
    PRESET_ID_PATTERN,
    PROBE_URL_PATTERN,
    TASK_NAME_PATTERN,
    load_workspace_config,
    save_workspace_config,
)


APPROVAL_LABELS = {
    None: "跟随当前权限",
    False: "免审批自动执行",
    True: "强制本地审批",
}
LABEL_TO_APPROVAL = {v: k for k, v in APPROVAL_LABELS.items()}


class WorkspaceConfigDialog:
    def __init__(self, parent, settings_dir, workspace_root, legacy_probes=(), on_saved=None):
        self.parent = parent
        self.settings_dir = Path(settings_dir)
        self.workspace_root = Path(workspace_root).resolve(strict=False)
        self.on_saved = on_saved

        loaded = load_workspace_config(self.settings_dir, self.workspace_root) or {
            "managed_tasks": {},
            "custom_presets": {},
            "allowed_probe_urls": (),
        }
        self.managed_tasks = {
            k: {"actions": list(v["actions"]), "match_cmdline": v.get("match_cmdline", "")}
            for k, v in loaded["managed_tasks"].items()
        }
        self.custom_presets = {
            k: {
                "exe": v["exe"],
                "args": list(v["args"]),
                "approval": v.get("approval"),
                "timeout": v.get("timeout", 240),
            }
            for k, v in loaded["custom_presets"].items()
        }
        self.allowed_probe_urls = list(dict.fromkeys([*legacy_probes, *loaded["allowed_probe_urls"]]))

        self.win = tk.Toplevel(parent)
        self.win.title("工作区扩展配置")
        self.win.geometry("780x640")
        self.win.minsize(680, 520)
        self.win.configure(bg="#eef3f0")
        self.win.transient(parent)
        self.win.grab_set()
        self.status_var = tk.StringVar(value="")
        self._json_dirty = False
        self._build_ui()
        self._refresh_all()

    def _build_ui(self):
        header = ttk.Frame(self.win, style="Page.TFrame", padding=(16, 12, 16, 6))
        header.pack(side="top", fill="x")
        ttk.Label(header, text=f"当前项目：{self.workspace_root}", style="FieldLabel.TLabel",
                  background="#eef3f0").pack(anchor="w")
        ttk.Label(header, text=f"保存位置：{self.settings_dir / 'workspace-configs.json'}（项目外，AI 不可读写）",
                  style="Muted.TLabel", background="#eef3f0").pack(anchor="w", pady=(2, 0))

        # Pack footer BEFORE notebook so Save/Close buttons are always visible even on HiDPI screens.
        footer = ttk.Frame(self.win, style="Page.TFrame", padding=(16, 8, 16, 14))
        footer.pack(side="bottom", fill="x")
        ttk.Label(footer, textvariable=self.status_var, foreground="#174f35",
                  background="#eef3f0", font=("Microsoft YaHei UI", 9, "bold")).pack(side="left")
        ttk.Button(footer, text="关闭", command=self.win.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(footer, text="保存并关闭", style="Primary.TButton", command=self._save_and_close).pack(side="right")

        self.notebook = ttk.Notebook(self.win)
        self.notebook.pack(side="top", fill="both", expand=True, padx=16, pady=6)

        self._build_services_tab()
        self._build_presets_tab()
        self._build_urls_tab()
        self._build_json_tab()

    def _build_services_tab(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="计划任务白名单")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(0, weight=1)

        cols = ("name", "actions", "match")
        self.svc_tree = ttk.Treeview(tab, columns=cols, show="headings", height=5)
        self.svc_tree.heading("name", text="计划任务名")
        self.svc_tree.heading("actions", text="允许操作")
        self.svc_tree.heading("match", text="进程清理关键字（可选）")
        self.svc_tree.column("name", width=220)
        self.svc_tree.column("actions", width=160)
        self.svc_tree.column("match", width=260)
        self.svc_tree.grid(row=0, column=0, sticky="nsew")
        self.svc_tree.bind("<<TreeviewSelect>>", self._on_svc_select)

        form = ttk.Frame(tab, padding=(0, 10, 0, 0))
        form.grid(row=1, column=0, sticky="ew")
        form.columnconfigure(1, weight=1)
        form.columnconfigure(3, weight=1)

        ttk.Label(form, text="任务名：").grid(row=0, column=0, sticky="w", pady=4)
        self.svc_name = tk.StringVar()
        ttk.Entry(form, textvariable=self.svc_name).grid(row=0, column=1, sticky="ew", padx=(4, 12), pady=4)

        ttk.Label(form, text="清理关键字：").grid(row=0, column=2, sticky="w", pady=4)
        self.svc_match = tk.StringVar()
        ttk.Entry(form, textvariable=self.svc_match).grid(row=0, column=3, sticky="ew", padx=(4, 0), pady=4)

        ttk.Label(form, text="允许动作：").grid(row=1, column=0, sticky="w", pady=4)
        checks = ttk.Frame(form)
        checks.grid(row=1, column=1, columnspan=3, sticky="w", pady=4)
        self.svc_start = tk.BooleanVar(value=True)
        self.svc_stop = tk.BooleanVar(value=False)
        self.svc_restart = tk.BooleanVar(value=True)
        ttk.Checkbutton(checks, text="start（启动）", variable=self.svc_start).pack(side="left", padx=(0, 12))
        ttk.Checkbutton(checks, text="stop（停止）", variable=self.svc_stop).pack(side="left", padx=(0, 12))
        ttk.Checkbutton(checks, text="restart（重启）", variable=self.svc_restart).pack(side="left")

        btns = ttk.Frame(form)
        btns.grid(row=2, column=0, columnspan=4, sticky="w", pady=(8, 0))
        ttk.Button(btns, text="添加 / 更新任务", command=self._add_service).pack(side="left")
        ttk.Button(btns, text="删除选中", command=self._del_service).pack(side="left", padx=(8, 0))
        ttk.Label(btns, text="提示：所有计划任务控制均强制人工审批；操作 SYSTEM 任务需以管理员运行桥接。",
                  style="Muted.TLabel").pack(side="left", padx=(12, 0))

    def _build_presets_tab(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="自定义预设")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(0, weight=1)

        cols = ("id", "exe", "approval", "args")
        self.preset_tree = ttk.Treeview(tab, columns=cols, show="headings", height=5)
        self.preset_tree.heading("id", text="预设 ID")
        self.preset_tree.heading("exe", text="程序路径")
        self.preset_tree.heading("approval", text="审批策略")
        self.preset_tree.heading("args", text="参数")
        self.preset_tree.column("id", width=130)
        self.preset_tree.column("exe", width=170)
        self.preset_tree.column("approval", width=110)
        self.preset_tree.column("args", width=240)
        self.preset_tree.grid(row=0, column=0, sticky="nsew")
        self.preset_tree.bind("<<TreeviewSelect>>", self._on_preset_select)

        form = ttk.Frame(tab, padding=(0, 8, 0, 0))
        form.grid(row=1, column=0, sticky="ew")
        form.columnconfigure(1, weight=1)
        form.columnconfigure(3, weight=1)

        ttk.Label(form, text="预设 ID：").grid(row=0, column=0, sticky="w", pady=3)
        self.preset_id = tk.StringVar()
        ttk.Entry(form, textvariable=self.preset_id).grid(row=0, column=1, sticky="ew", padx=(4, 12), pady=3)

        ttk.Label(form, text="审批策略：").grid(row=0, column=2, sticky="w", pady=3)
        self.preset_approval = tk.StringVar(value=APPROVAL_LABELS[False])
        ttk.Combobox(form, textvariable=self.preset_approval, state="readonly",
                     values=list(APPROVAL_LABELS.values())).grid(row=0, column=3, sticky="ew", padx=(4, 0), pady=3)

        ttk.Label(form, text="程序路径：").grid(row=1, column=0, sticky="w", pady=3)
        exe_row = ttk.Frame(form)
        exe_row.grid(row=1, column=1, columnspan=2, sticky="ew", padx=(4, 12), pady=3)
        exe_row.columnconfigure(0, weight=1)
        self.preset_exe = tk.StringVar(value=r".venv\Scripts\python.exe")
        ttk.Entry(exe_row, textvariable=self.preset_exe).grid(row=0, column=0, sticky="ew")
        ttk.Button(exe_row, text="浏览…", command=self._browse_exe).grid(row=0, column=1, padx=(6, 0))

        timeout_row = ttk.Frame(form)
        timeout_row.grid(row=1, column=3, sticky="ew", pady=3)
        ttk.Label(timeout_row, text="超时(秒)：").pack(side="left")
        self.preset_timeout = tk.StringVar(value="240")
        ttk.Entry(timeout_row, textvariable=self.preset_timeout, width=8).pack(side="left", padx=(4, 0))

        ttk.Label(form, text="参数（每行一个参数，或直接粘贴 JSON 数组）：").grid(
            row=2, column=0, columnspan=4, sticky="w", pady=(4, 2)
        )
        self.preset_args = tk.Text(form, height=4, font=("Consolas", 9), bg="#f4f8f5", fg="#203c31",
                                   relief="solid", borderwidth=1, wrap="word")
        self.preset_args.grid(row=3, column=0, columnspan=4, sticky="ew")

        btns = ttk.Frame(form)
        btns.grid(row=4, column=0, columnspan=4, sticky="w", pady=(8, 0))
        ttk.Button(btns, text="添加 / 更新预设", command=self._add_preset).pack(side="left")
        ttk.Button(btns, text="删除选中", command=self._del_preset).pack(side="left", padx=(8, 0))

    def _build_urls_tab(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="本地 URL 白名单")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(0, weight=1)

        self.url_list = tk.Listbox(tab, height=10, font=("Consolas", 10), bg="#f4f8f5", fg="#203c31",
                                   relief="solid", borderwidth=1)
        self.url_list.grid(row=0, column=0, sticky="nsew")

        form = ttk.Frame(tab, padding=(0, 10, 0, 0))
        form.grid(row=1, column=0, sticky="ew")
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="本机地址：").grid(row=0, column=0, sticky="w")
        self.url_input = tk.StringVar(value="http://127.0.0.1:8000")
        ttk.Entry(form, textvariable=self.url_input).grid(row=0, column=1, sticky="ew", padx=(6, 8))
        ttk.Button(form, text="添加地址", command=self._add_url).grid(row=0, column=2, padx=(0, 6))
        ttk.Button(form, text="删除选中", command=self._del_url).grid(row=0, column=3)
        ttk.Label(form, text="仅允许 http://127.0.0.1:<端口>/... 或 http://localhost:<端口>/...",
                  style="Muted.TLabel").grid(row=1, column=0, columnspan=4, sticky="w", pady=(6, 0))

    def _build_json_tab(self):
        tab = ttk.Frame(self.notebook, padding=12)
        self.notebook.add(tab, text="JSON 一键导入/编辑")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)

        ttk.Label(tab, text="可直接粘贴完整的单个工作区 JSON 配置，点击下方按钮载入并校验：",
                  style="Muted.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.json_text = tk.Text(tab, font=("Consolas", 9), bg="#f4f8f5", fg="#203c31",
                                 relief="solid", borderwidth=1, wrap="none")
        self.json_text.grid(row=1, column=0, sticky="nsew")
        self.json_text.bind("<KeyRelease>", lambda _e: setattr(self, "_json_dirty", True))
        btns = ttk.Frame(tab, padding=(0, 8, 0, 0))
        btns.grid(row=2, column=0, sticky="w")
        ttk.Button(btns, text="从 JSON 载入并保存", command=self._import_json).pack(side="left")
        ttk.Button(btns, text="重置为当前表单 JSON", command=self._sync_json_view).pack(side="left", padx=(8, 0))

    def _refresh_all(self):
        for item in self.svc_tree.get_children():
            self.svc_tree.delete(item)
        for name, spec in self.managed_tasks.items():
            self.svc_tree.insert("", "end", iid=name, values=(
                name, ", ".join(spec["actions"]), spec.get("match_cmdline", ""),
            ))
        for item in self.preset_tree.get_children():
            self.preset_tree.delete(item)
        for pid, spec in self.custom_presets.items():
            self.preset_tree.insert("", "end", iid=pid, values=(
                pid, spec["exe"], APPROVAL_LABELS.get(spec.get("approval"), "跟随当前权限"),
                " ".join(spec["args"])[:80],
            ))
        self.url_list.delete(0, "end")
        for url in self.allowed_probe_urls:
            self.url_list.insert("end", url)
        self._sync_json_view()

    def _sync_json_view(self):
        payload = {
            "workspace": str(self.workspace_root),
            "allowed_probe_urls": self.allowed_probe_urls,
            "managed_tasks": {
                k: {"actions": v["actions"], **({"match_cmdline": v["match_cmdline"]} if v.get("match_cmdline") else {})}
                for k, v in self.managed_tasks.items()
            },
            "custom_presets": {
                k: {
                    "exe": v["exe"],
                    "args": v["args"],
                    **({"approval": v["approval"]} if v.get("approval") is not None else {}),
                    **({"timeout": v["timeout"]} if v.get("timeout", 240) != 240 else {}),
                }
                for k, v in self.custom_presets.items()
            },
        }
        self.json_text.delete("1.0", "end")
        self.json_text.insert("1.0", json.dumps(payload, ensure_ascii=False, indent=2))
        self._json_dirty = False

    def _on_svc_select(self, _event=None):
        sel = self.svc_tree.selection()
        if not sel:
            return
        name = sel[0]
        spec = self.managed_tasks[name]
        self.svc_name.set(name)
        self.svc_match.set(spec.get("match_cmdline", ""))
        self.svc_start.set("start" in spec["actions"])
        self.svc_stop.set("stop" in spec["actions"])
        self.svc_restart.set("restart" in spec["actions"])

    def _add_service(self):
        name = self.svc_name.get().strip()
        match = self.svc_match.get().strip()
        actions = [a for a, v in (("start", self.svc_start), ("stop", self.svc_stop), ("restart", self.svc_restart)) if v.get()]
        if not TASK_NAME_PATTERN.fullmatch(name):
            messagebox.showerror("任务名无效", "请输入有效的 Windows 计划任务名称。", parent=self.win)
            return
        if not actions:
            messagebox.showerror("请选择动作", "请至少勾选一项允许执行的动作。", parent=self.win)
            return
        if match and not CMDLINE_MATCH_PATTERN.fullmatch(match):
            messagebox.showerror("清理关键字无效", "关键字仅允许字母、数字、点、冒号、斜杠、下划线、空格和连字符。", parent=self.win)
            return
        self.managed_tasks[name] = {"actions": actions, "match_cmdline": match}
        self._refresh_all()
        self._persist("已保存计划任务白名单")

    def _del_service(self):
        for name in self.svc_tree.selection():
            self.managed_tasks.pop(name, None)
        self._refresh_all()
        self._persist("已删除选中计划任务并保存")

    def _browse_exe(self):
        chosen = filedialog.askopenfilename(
            title="选择可执行文件", initialdir=str(self.workspace_root),
            filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")], parent=self.win,
        )
        if not chosen:
            return
        path = Path(chosen)
        try:
            self.preset_exe.set(str(path.relative_to(self.workspace_root)))
        except ValueError:
            self.preset_exe.set(str(path))

    def _on_preset_select(self, _event=None):
        sel = self.preset_tree.selection()
        if not sel:
            return
        pid = sel[0]
        spec = self.custom_presets[pid]
        self.preset_id.set(pid)
        self.preset_exe.set(spec["exe"])
        self.preset_approval.set(APPROVAL_LABELS.get(spec.get("approval"), "跟随当前权限"))
        self.preset_timeout.set(str(spec.get("timeout", 240)))
        self.preset_args.delete("1.0", "end")
        self.preset_args.insert("1.0", json.dumps(spec["args"], ensure_ascii=False))

    def _add_preset(self):
        pid = self.preset_id.get().strip()
        exe = self.preset_exe.get().strip()
        if not PRESET_ID_PATTERN.fullmatch(pid):
            messagebox.showerror("预设 ID 无效", "预设 ID 仅允许字母、数字、_、-、.、:（1~64 字符）。", parent=self.win)
            return
        if not exe:
            messagebox.showerror("程序路径为空", "请填写可执行文件路径（例如 .venv\\Scripts\\python.exe）。", parent=self.win)
            return
        try:
            timeout = int(self.preset_timeout.get().strip() or "240")
            if not 5 <= timeout <= 600:
                raise ValueError
        except ValueError:
            messagebox.showerror("超时无效", "超时秒数须为 5 到 600 之间的整数。", parent=self.win)
            return

        raw_args = self.preset_args.get("1.0", "end").strip()
        args = []
        if raw_args:
            if raw_args.startswith("["):
                try:
                    parsed = json.loads(raw_args)
                    if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
                        raise ValueError
                    args = parsed
                except ValueError:
                    messagebox.showerror("参数格式错误", "JSON 参数必须是字符串数组，例如 [\"-B\", \"-m\", \"pytest\"]。", parent=self.win)
                    return
            else:
                lines = [line for line in raw_args.splitlines() if line.strip()]
                args = lines if len(lines) > 1 else shlex.split(lines[0], posix=False)

        self.custom_presets[pid] = {
            "exe": exe,
            "args": args,
            "approval": LABEL_TO_APPROVAL.get(self.preset_approval.get()),
            "timeout": timeout,
        }
        self._refresh_all()
        self._persist("已保存自定义预设")

    def _del_preset(self):
        for pid in self.preset_tree.selection():
            self.custom_presets.pop(pid, None)
        self._refresh_all()
        self._persist("已删除选中预设并保存")

    def _add_url(self):
        url = self.url_input.get().strip()
        if not PROBE_URL_PATTERN.fullmatch(url):
            messagebox.showerror("地址无效", "请输入 http://127.0.0.1:<端口>/... 或 http://localhost:<端口>/...", parent=self.win)
            return
        if url not in self.allowed_probe_urls:
            self.allowed_probe_urls.append(url)
            self._refresh_all()
            self._persist("已保存本地 URL 白名单")

    def _del_url(self):
        indices = list(self.url_list.curselection())
        for idx in reversed(indices):
            del self.allowed_probe_urls[idx]
        self._refresh_all()
        self._persist("已删除选中地址并保存")

    def _parse_json_tab(self):
        text = self.json_text.get("1.0", "end").strip()
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("JSON 顶层必须是对象。")

        tasks = {}
        for name, spec in (data.get("managed_tasks") or {}).items():
            if isinstance(name, str) and TASK_NAME_PATTERN.fullmatch(name) and isinstance(spec, dict):
                actions = [a for a in spec.get("actions", []) if a in ("start", "stop", "restart")]
                match = str(spec.get("match_cmdline", "") or "")
                if actions and (not match or CMDLINE_MATCH_PATTERN.fullmatch(match)):
                    tasks[name] = {"actions": actions, "match_cmdline": match}

        presets = {}
        for pid, spec in (data.get("custom_presets") or {}).items():
            if isinstance(pid, str) and PRESET_ID_PATTERN.fullmatch(pid) and isinstance(spec, dict):
                exe = str(spec.get("exe", "")).strip()
                args = spec.get("args", [])
                if exe and isinstance(args, list) and all(isinstance(x, str) for x in args):
                    presets[pid] = {
                        "exe": exe,
                        "args": args,
                        "approval": spec.get("approval") if isinstance(spec.get("approval"), bool) else None,
                        "timeout": spec.get("timeout", 240) if isinstance(spec.get("timeout"), int) else 240,
                    }

        urls = [u for u in (data.get("allowed_probe_urls") or []) if isinstance(u, str) and PROBE_URL_PATTERN.fullmatch(u)]
        self.managed_tasks = tasks
        self.custom_presets = presets
        self.allowed_probe_urls = list(dict.fromkeys(urls))
        self._refresh_all()

    def _import_json(self):
        try:
            self._parse_json_tab()
        except ValueError as exc:
            messagebox.showerror("JSON 解析失败", str(exc), parent=self.win)
            return
        if self._persist("已从 JSON 载入并保存"):
            messagebox.showinfo("已保存", "JSON 配置已校验并自动保存到磁盘。", parent=self.win)

    def _persist(self, message="配置已保存"):
        entry = {
            "workspace": str(self.workspace_root),
            "allowed_probe_urls": self.allowed_probe_urls,
            "managed_tasks": self.managed_tasks,
            "custom_presets": self.custom_presets,
        }
        try:
            cfg_path, parsed = save_workspace_config(self.settings_dir, self.workspace_root, entry)
        except (OSError, ValueError) as exc:
            messagebox.showerror("保存失败", str(exc), parent=self.win)
            return False
        self.status_var.set(f"✓ {message}")
        if self.on_saved:
            self.on_saved(cfg_path, parsed)
        return True

    def _save_and_close(self):
        if self._json_dirty or self.notebook.index(self.notebook.select()) == 3:
            try:
                self._parse_json_tab()
            except ValueError as exc:
                messagebox.showerror("JSON 解析失败", str(exc), parent=self.win)
                return
        if self._persist("配置已保存"):
            self.win.destroy()
