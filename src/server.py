import hmac
import json
import re
import secrets
import time
from functools import wraps
from html import escape
from typing import Annotated, Any, Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import pywintypes
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizeError, RefreshToken, RegistrationError, TokenError,
)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl, BaseModel, Field
from starlette.responses import HTMLResponse, JSONResponse

from security import redact, redact_result
import workspace_tools as features


class Replacement(BaseModel):
    old_text: str = Field(min_length=1, max_length=131072)
    new_text: str = Field(max_length=131072)


SCOPE = "workspace"
GOOGLE_CALLBACK_HOSTS = {
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
}
READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
OAUTH_ERROR_CODES = {
    "invalid_client", "invalid_grant", "invalid_request", "invalid_scope", "unauthorized_client",
    "unsupported_grant_type", "unsupported_response_type", "invalid_redirect_uri",
    "invalid_client_metadata", "server_error",
}
OAUTH_STAGES = {
    ("POST", "/register"): "OAuth 客户端注册",
    ("GET", "/authorize"): "OAuth 发起授权",
    ("POST", "/token"): "OAuth 令牌请求",
}


class Pairing:
    def __init__(self, origin, pin, emit, local_token=None, store=None):
        self.origin = origin
        self.resource = origin + "/mcp"
        self.pin = pin
        self.emit = emit
        self.clients = {}
        self.pending = {}
        self.codes = {}
        self.access = {}
        self.refresh = {}
        self.local_token = local_token
        self.store = store
        if store:
            try:
                saved = store.load()
            except pywintypes.error:
                self.emit("oauth", "此 Windows 账号无法使用旧配对数据，请重新配对。")
                saved = {}
            self.clients = {item["client_id"]: OAuthClientInformationFull.model_validate(item)
                            for item in saved.get("clients", [])}
            self.access = {item["token"]: AccessToken.model_validate(item)
                           for item in saved.get("access", []) if item["expires_at"] > time.time()}
            self.refresh = {item["token"]: RefreshToken.model_validate(item)
                            for item in saved.get("refresh", []) if item["expires_at"] > time.time()}

    def persist(self, access, refresh):
        if self.store:
            registered = {item.client_id for item in refresh.values()}
            self.store.save({
                "clients": [value.model_dump(mode="json") for key, value in self.clients.items() if key in registered],
                "access": [value.model_dump(mode="json") for value in access.values()],
                "refresh": [value.model_dump(mode="json") for value in refresh.values()],
            })
        self.access, self.refresh = access, refresh

    async def get_client(self, client_id):
        return self.clients.get(client_id)

    async def register_client(self, client):
        for uri in client.redirect_uris or []:
            url = urlsplit(str(uri))
            if not (
                url.scheme == "https" and url.netloc in GOOGLE_CALLBACK_HOSTS
                and re.fullmatch(r"/[ra]/[A-Za-z0-9._~%-]+", url.path) and not url.fragment
            ):
                raise RegistrationError("invalid_redirect_uri", "Use a Google Gemini OAuth callback.")
        if len(self.clients) >= 64:
            # Remove the oldest registration that has not completed linking.
            linked = {token.client_id for token in (*self.access.values(), *self.refresh.values())}
            for key in tuple(self.clients):
                if key not in linked:
                    del self.clients[key]
                    break
            else:
                raise RegistrationError("invalid_client_metadata", "Too many linked clients.")
        self.clients[client.client_id] = client

    async def authorize(self, client, params):
        if params.resource not in (None, self.resource):
            raise AuthorizeError("invalid_request", "Incorrect MCP resource.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge):
            raise AuthorizeError("invalid_request", "A SHA-256 PKCE challenge is required.")
        self.pending = {
            key: value for key, value in self.pending.items() if value[2] > time.monotonic()
        }
        if len(self.pending) >= 64:
            self.pending.pop(next(iter(self.pending)))
        ticket = secrets.token_urlsafe(24)
        self.pending[ticket] = (client.client_id, params, time.monotonic() + 300)
        return f"{self.origin}/pair/{ticket}"

    def finish(self, ticket, pin):
        pending = self.pending.get(ticket)
        if not pending or pending[2] <= time.monotonic():
            return None
        if not hmac.compare_digest(pin.encode("utf-8"), self.pin.encode("ascii")):
            return None
        self.pending.pop(ticket)
        client_id, params, _ = pending
        if client_id not in self.clients:
            return None
        self.codes = {key: value for key, value in self.codes.items() if value.expires_at > time.time()}
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code, scopes=params.scopes or [SCOPE], expires_at=time.time() + 600,
            client_id=client_id, code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource, subject="local-workspace-owner",
        )
        redirect = urlsplit(str(params.redirect_uri))
        query = parse_qsl(redirect.query, keep_blank_values=True)
        query.append(("code", code))
        if params.state is not None:
            query.append(("state", params.state))
        return urlunsplit(redirect._replace(query=urlencode(query)))

    async def load_authorization_code(self, client, code):
        value = self.codes.get(code)
        if value and value.client_id == client.client_id and value.expires_at > time.time():
            return value

    def issue(self, client_id, scopes, refresh_token=None):
        now = int(time.time())
        live_access = {key: value for key, value in self.access.items() if value.expires_at > now}
        live_refresh = {key: value for key, value in self.refresh.items() if value.expires_at > now}
        access = secrets.token_urlsafe(32)
        refresh = refresh_token or secrets.token_urlsafe(32)
        info = dict(client_id=client_id, scopes=scopes, resource=self.resource, subject="local-workspace-owner")
        live_access[access] = AccessToken(token=access, expires_at=now + 3600, **info)
        live_refresh[refresh] = RefreshToken(token=refresh, expires_at=now + (90 if self.store else 7) * 86400, **info)
        self.persist(live_access, live_refresh)
        return OAuthToken(access_token=access, refresh_token=refresh, expires_in=3600, scope=" ".join(scopes))

    async def exchange_authorization_code(self, client, code):
        if code.code not in self.codes:
            raise TokenError("invalid_grant", "Authorization code already used.")
        tokens = self.issue(client.client_id, code.scopes)
        del self.codes[code.code]
        self.emit("oauth", "Google 已换取访问令牌，MCP 已授权")
        return tokens

    async def load_refresh_token(self, client, token):
        value = self.refresh.get(token)
        if value and value.client_id == client.client_id and value.expires_at > time.time():
            return value

    async def exchange_refresh_token(self, client, old, scopes):
        if old.token not in self.refresh:
            raise TokenError("invalid_grant", "Refresh token already used.")
        if self.store:
            return self.issue(client.client_id, scopes or old.scopes, old.token)
        self.refresh.pop(old.token)
        return self.issue(client.client_id, scopes or old.scopes)

    async def load_access_token(self, token):
        if self.local_token is not None and hmac.compare_digest(token.encode(), self.local_token.encode()):
            return AccessToken(token=token, client_id="local", scopes=[SCOPE], resource=self.resource)
        value = self.access.get(token)
        if value and value.expires_at > time.time():
            return value

    async def revoke_token(self, token):
        self.persist(
            {key: value for key, value in self.access.items() if value.client_id != token.client_id},
            {key: value for key, value in self.refresh.items() if value.client_id != token.client_id},
        )


def build_app(current_project, emit, origin, bind, pin, local_token=None, require_proxy_https=False, store=None):
    pairing = Pairing(origin, pin, emit, local_token, store)
    oauth = AuthSettings(
        issuer_url=AnyHttpUrl(origin),
        resource_server_url=AnyHttpUrl(pairing.resource),
        client_registration_options=ClientRegistrationOptions(
            enabled=local_token is None, valid_scopes=[SCOPE],
            default_scopes=[SCOPE],
        ),
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=[SCOPE],
        validate_token_resource=True,
    )
    authority = urlsplit(origin).netloc
    server = FastMCP(
        "Windows Project Bridge",
        instructions=(
            "Work only in the folder selected on the Windows PC. Paths are project-relative. "
            "Read files before editing to get their SHA-256. Follow the edit result: applied, pending, or conflict."
        ),
        stateless_http=True, json_response=True,
        auth_server_provider=pairing, auth=oauth,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[authority, bind],
            allowed_origins=[origin, f"http://{bind}"],
            enable_dns_rebinding_protection=True,
        ),
    )

    def perform(action, *args):
        try:
            return action(*args)
        except UnicodeError:
            raise ValueError("Only UTF-8 text files are supported.") from None
        except OSError:
            raise ValueError("Cannot access the requested project path.") from None

    def workspace(workspace_id):
        project = current_project()
        if not project.active or project.workspace_id != workspace_id:
            raise ValueError("The project changed. Run current_workspace before requesting another change.")
        return project

    def tool(annotations):
        def register(action):
            @wraps(action)
            def audited(*args, **kwargs):
                project = current_project()
                started = time.monotonic()
                status, returncode = "error", None
                try:
                    result = redact_result(action(*args, **kwargs))
                    status = "ok"
                    if isinstance(result, dict):
                        returncode = result.get("returncode", result.get("exit_code"))
                        if result.get("status") in {"pending", "applied", "running", "busy", "conflict", "rejected"}:
                            status = result["status"]
                    return result
                except ValueError as exc:
                    status = "denied"
                    raise ValueError(redact(str(exc))) from None
                except Exception:
                    raise ValueError("The project tool could not complete the request.") from None
                finally:
                    if project.audit:
                        project.audit(action.__name__, status, arg_count=len(args) + len(kwargs),
                                      returncode=returncode, duration_ms=round((time.monotonic() - started) * 1000))
            return server.tool(annotations=annotations)(audited)
        return register

    @tool(READ)
    def current_workspace() -> dict[str, Any]:
        """Get the active folder name, its ID for changes, and the project's local permission level."""
        project = current_project()
        if not project.active:
            raise ValueError("Workspace access is closed.")
        return {"name": project.root.name, "workspace_id": project.workspace_id,
                "allow_edits": project.allow_edits, "file_permission": project.file_permission,
                "profile": "general",
                "terminal": "Ubuntu Bash, mounted project at /workspace, offline"}

    @tool(READ)
    def glob_files(pattern: Annotated[str, Field(min_length=1, max_length=200)], path: str = ".",
                   max_results: Annotated[int, Field(ge=1, le=500)] = 100) -> dict[str, Any]:
        """Find project files by glob, e.g. **/*.py. Returns size and modification time."""
        return perform(features.glob_files, current_project(), pattern, path, max_results)

    @tool(READ)
    def read_tail(path: str, tail_lines: Annotated[int, Field(ge=1, le=500)] = 100) -> dict[str, Any]:
        """Read the last lines of a UTF-8 project log, scanning at most 128 KiB."""
        return perform(features.read_tail, current_project(), path, tail_lines)

    @tool(ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    def patch_file(workspace_id: str, path: str, expected_sha256: str,
                   edits: Annotated[list[Replacement], Field(min_length=1, max_length=40)],
                   preview_only: bool = False) -> dict[str, Any]:
        """Replace unique non-overlapping original text spans. Use preview_only to check the diff first."""
        return perform(workspace(workspace_id).patch, path, expected_sha256, edits, preview_only)

    @tool(ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    def manage_file(workspace_id: str, operation: Literal["move", "rename", "delete"], path: str,
                    expected_sha256: str, destination: str = "") -> dict[str, Any]:
        """Move, rename or delete one backed-up project text file. Destinations must not exist."""
        return perform(workspace(workspace_id).manage, operation, path, expected_sha256, destination)

    @tool(READ)
    def list_presets() -> dict[str, Any]:
        """Detect languages, project files and available native (.venv), bridge-configured custom, or offline WSL presets."""
        project = current_project()
        info, commands = features.detect(project)
        return {**info, "presets": [
            {
                "id": name,
                "command": spec["command"],
                "runner": spec["runner"],
                "approval": spec["approval"],
            }
            for name, spec in commands.items()
        ]}

    @tool(ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    def run_preset(workspace_id: str, preset_id: str) -> dict[str, Any]:
        """Run a detected or bridge-configured preset. Poll project_command_status with the request_id."""
        project = workspace(workspace_id)
        _, commands = features.detect(project)
        if preset_id not in commands:
            raise ValueError("Unknown preset. Run list_presets again.")
        spec = commands[preset_id]
        if spec.get("runner") == "native":
            return project.commands.request_native(
                preset_id, spec["exe"], spec["args"], display=spec["command"],
                timeout=spec.get("timeout", 240), automatic=not spec["approval"],
                allow_external_exe=spec.get("allow_external_exe", False),
            )
        return project.commands.request_shell(spec["command"])

    @tool(READ)
    def list_services() -> dict[str, Any]:
        """Read-only status of Windows Scheduled Tasks allowlisted in the bridge configuration for this workspace."""
        return perform(features.list_services, current_project())

    @tool(ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    def control_service(
        workspace_id: str, name: str, action: Literal["start", "stop", "restart"],
    ) -> dict[str, Any]:
        """Start, stop, or restart an allowlisted Windows Scheduled Task. Always requires local owner approval; poll project_command_status."""
        return perform(features.control_service, workspace(workspace_id), name, action)

    @tool(READ)
    def sqlite_query_ro(path: str, sql: Annotated[str, Field(min_length=1, max_length=4096)],
                        max_rows: Annotated[int, Field(ge=1, le=200)] = 50) -> dict[str, Any]:
        """Run one bounded SQLite SELECT or PRAGMA table_info on a project database."""
        return perform(features.sqlite_query, current_project(), path, sql, max_rows)

    @tool(READ)
    def host_status() -> dict[str, Any]:
        """Read free project disk space, physical memory usage and logical processor count."""
        return perform(features.host_status, current_project())

    @tool(ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=True))
    def local_http_probe(url: str, method: Literal["HEAD", "GET"] = "HEAD") -> dict[str, Any]:
        """Check an exact loopback URL approved locally for this folder, without redirects or credentials."""
        return perform(features.local_probe, current_project(), url, method)

    @tool(READ)
    def list_files(path: str = ".") -> dict[str, Any]:
        """List files and subfolders in a project-relative directory. Use "." for the project root."""
        return perform(current_project().list_dir, path)

    @tool(READ)
    def read_file(
        path: str, start_line: Annotated[int, Field(ge=1)] = 1,
        line_count: Annotated[int, Field(ge=1, le=500)] = 200,
    ) -> dict[str, Any]:
        """Read UTF-8 lines and the file SHA-256. Continue with next_line when supplied."""
        return perform(current_project().read, path, start_line, line_count)

    @tool(READ)
    def search_text(query: Annotated[str, Field(min_length=1, max_length=200)], path: str = ".") -> dict[str, Any]:
        """Search the selected project folder for literal text, ignoring case."""
        return perform(current_project().search, query, path)

    @tool(ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    def propose_edit(
        workspace_id: str, path: str, content: Annotated[str, Field(max_length=131072)],
        expected_sha256: Annotated[str, Field(pattern=r"^(?:[0-9a-f]{64})?$")],
    ) -> dict[str, Any]:
        """Submit replacement text in the selected project. The local file permission decides whether to apply it or request approval. Get the current workspace ID and file SHA-256 first. Use an empty hash for a new file."""
        return perform(workspace(workspace_id).propose, path, content, expected_sha256)

    @tool(READ)
    def edit_status(request_id: str) -> dict[str, str]:
        """Check whether the local owner approved, rejected, or has yet to review a proposed edit."""
        return {"status": current_project().edit_status(request_id)}

    @tool(ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True))
    def run_project_command(workspace_id: str, command: Annotated[str, Field(min_length=1, max_length=3000)]) -> dict[str, Any]:
        """Run a Bash command in the active project using an offline Ubuntu sandbox. Use /workspace or relative paths. The owner-selected permission can require approval. Poll project_command_status."""
        return perform(workspace(workspace_id).commands.request_shell, command)

    @tool(READ)
    def project_command_status(request_id: str) -> dict[str, Any]:
        """Poll local approval and get the exit code and output of a project command."""
        return current_project().commands.status(request_id)

    @tool(READ)
    def preview_edit(
        path: str, proposed_content: Annotated[str, Field(max_length=131072)],
    ) -> dict[str, Any]:
        """Preview a proposed text edit without writing it."""
        return perform(current_project().preview_edit, path, proposed_content)

    @tool(ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))
    def create_backup(
        workspace_id: str, tag: str, paths: Annotated[list[str], Field(min_length=1, max_length=10)],
    ) -> dict[str, Any]:
        """Copy eligible project text files to the bridge's local backup directory."""
        return perform(workspace(workspace_id).create_backup, tag, paths)

    @server.custom_route("/pair/{ticket}", methods=["GET", "POST"])
    async def pair(request):
        nonce = secrets.token_urlsafe(18)
        headers = {
            # Chromium uses the referrer policy to determine the Origin on a form POST.
            "Cache-Control": "no-store", "Referrer-Policy": "same-origin",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                f"form-action 'self'; script-src 'nonce-{nonce}'"
            ),
        }
        ticket = request.path_params["ticket"]
        if local_token or ticket not in pairing.pending or pairing.pending[ticket][2] <= time.monotonic():
            return pair_page(
                "配对链接已失效",
                '<p>请回到发起连接的 Gemini 窗口，重新发起授权。</p>',
                headers, status_code=404,
            )
        message = ""
        if request.method == "POST":
            if request.headers.get("origin") != origin:
                return pair_page(
                    "浏览器未发送正确的表单来源",
                    f'<p>请重新打开配对页，再输入软件显示的配对码。</p><p><a href="/pair/{ticket}">重新打开配对页</a></p>',
                    headers, status_code=403,
                )
            form = await request.form()
            redirect = pairing.finish(ticket, str(form.get("pin", "")).strip())
            if redirect:
                emit("oauth", "配对码已通过，等待 Gemini 完成回调")
                return pair_page(
                    "配对码已通过",
                    '<p>正在返回 Gemini。如果页面停在这里，请点击下方按钮。</p>'
                    f'<a class="button" id="continue" href="{escape(redirect, quote=True)}">继续返回 Gemini</a>'
                    f'<script nonce="{nonce}">setTimeout(() => location.replace(document.getElementById("continue").href), 1200);</script>',
                    {**headers, "Referrer-Policy": "no-referrer"},
                )
            message = '<p role="alert">配对码不正确，请从 Windows 软件复制当前配对码。</p>'
        return pair_page(
            "连接 Windows 项目",
            '<p>请输入 Windows 软件显示的配对码，再点击「授权连接」。连接后，Gemini 可以读取你选中的项目文件。</p>'
            f'{message}<form method="post"><label>配对码<input type="password" name="pin" required '
            'maxlength="64" autocomplete="off"></label><button type="submit">授权连接</button>'
            '<p id="progress" role="status" hidden>正在提交配对码，请保留此网页。</p></form>'
            f'<script nonce="{nonce}">document.querySelector("form").addEventListener("submit", () => {{'
            'document.querySelector("button").disabled = true; document.getElementById("progress").hidden = false;'
            '});</script>',
            headers,
        )

    asgi = server.streamable_http_app()

    async def restricted_app(scope, receive, send):
        if scope["type"] == "http":
            stage = OAUTH_STAGES.get((scope["method"], scope["path"]))
            if stage:
                emit("oauth", f"{stage}已到达")
                send = oauth_response_logger(send, stage, emit)
            headers = dict(scope["headers"])
            if headers.get(b"host", b"").decode("latin-1") not in {bind, authority}:
                return await JSONResponse({"error": "invalid host"}, status_code=421)(scope, receive, send)
            if require_proxy_https and headers.get(b"x-forwarded-proto") != b"https":
                return await JSONResponse({"error": "HTTPS required"}, status_code=403)(scope, receive, send)
            if scope["method"] == "POST":
                body = bytearray()
                while True:
                    frame = await receive()
                    if frame["type"] == "http.disconnect":
                        return
                    body.extend(frame.get("body", b""))
                    if len(body) > 850_000:
                        return await JSONResponse({"error": "request too large"}, status_code=413)(scope, receive, send)
                    if not frame.get("more_body"):
                        break
                original_receive = receive

                async def replay():
                    nonlocal body
                    if body is None:
                        return await original_receive()
                    frame = {"type": "http.request", "body": bytes(body), "more_body": False}
                    body = None
                    return frame

                receive = replay
        await asgi(scope, receive, send)

    return restricted_app


def oauth_response_logger(send, stage, emit):
    status = None
    error_body = bytearray()

    async def log_then_send(message):
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
        elif message["type"] == "http.response.body" and status is not None:
            if status >= 400 and len(error_body) < 4096:
                error_body.extend(message.get("body", b"")[: 4096 - len(error_body)])
            if not message.get("more_body"):
                code = ""
                if error_body:
                    try:
                        payload = json.loads(error_body)
                        error = payload.get("error") if isinstance(payload, dict) else None
                        if isinstance(error, str) and error in OAUTH_ERROR_CODES:
                            code = f" · {error}"
                    except (UnicodeError, ValueError):
                        pass
                emit("oauth", f"{stage}完成 · HTTP {status}{code}")
        await send(message)

    return log_then_send


def pair_page(title, content, headers, status_code=200):
    return HTMLResponse(
        f'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>{title}</title>'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<style>body{font:17px system-ui;margin:10vh auto;padding:24px;max-width:580px;background:#f0f4f3;color:#172c27}'
        'main{padding:30px;background:white;border-radius:14px}input,button,.button{font:inherit;padding:10px;margin-top:8px}'
        'label{display:block}input{box-sizing:border-box;width:100%}.button,button{background:#1a6048;color:white;'
        'display:inline-block;border:0;border-radius:6px;text-decoration:none;cursor:pointer}button:disabled{opacity:.65}</style>'
        f'<main><h1>{title}</h1>{content}</main></html>',
        headers=headers, status_code=status_code,
    )
