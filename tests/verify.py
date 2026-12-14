import base64
import hashlib
import os
import queue
import re
import socket
import sys
import tempfile
import threading
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx

import app
from app import Session


def receive(events, kind):
    while True:
        _, actual, value = events.get(timeout=65)
        if actual == "error":
            raise RuntimeError(value)
        if actual == kind:
            return value


def pair(client, endpoint, pin, persistent=False):
    origin = endpoint.removesuffix("/mcp")
    protected = client.get(origin + "/.well-known/oauth-protected-resource/mcp")
    assert protected.raise_for_status().json()["resource"] == endpoint
    metadata = client.get(origin + "/.well-known/oauth-authorization-server").raise_for_status().json()
    assert metadata["issuer"].rstrip("/") == origin
    assert "S256" in metadata["code_challenge_methods_supported"]
    invalid = client.post(metadata["registration_endpoint"], json={"redirect_uris": ["https://example.org/a/test"]})
    assert invalid.status_code == 400, invalid.text
    callback = "https://oauth-redirect.googleusercontent.com/a/bridge-test"
    registration = client.post(metadata["registration_endpoint"], json={
        "client_name": "Gemini test client",
        "redirect_uris": [callback],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_post",
    }).raise_for_status().json()
    verifier = "a" * 43
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    auth_page = client.get(metadata["authorization_endpoint"], params={
        "client_id": registration["client_id"], "response_type": "code", "redirect_uri": callback,
        "state": "sample", "code_challenge": challenge, "code_challenge_method": "S256",
        "scope": "workspace", "resource": endpoint,
    })
    assert auth_page.status_code in (302, 303, 307), auth_page.text
    link = auth_page.headers["location"]
    if "--browser" in sys.argv:
        redirect = urlsplit(browser_pair(client, link, callback, origin, pin))
    else:
        assert client.get(link).status_code == 200
        assert client.post(link, data={"pin": pin}).status_code == 403
        assert client.post(link, data={"pin": "invalid"}, headers={"Origin": origin}).status_code == 200
        response = client.post(link, data={"pin": pin}, headers={"Origin": origin})
        assert response.status_code == 200 and "配对码已通过" in response.text, response.text
        redirect = urlsplit(unescape(re.search(r'id="continue" href="([^"]+)"', response.text).group(1)))
    assert redirect.netloc == urlsplit(callback).netloc
    query = parse_qs(redirect.query)
    assert query["state"] == ["sample"]
    token_args = {
        "client_id": registration["client_id"], "client_secret": registration["client_secret"],
        "grant_type": "authorization_code", "code": query["code"][0],
        "redirect_uri": callback, "code_verifier": verifier, "resource": endpoint,
    }
    token = client.post(metadata["token_endpoint"], data=token_args).raise_for_status().json()
    assert client.post(metadata["token_endpoint"], data=token_args).status_code == 400
    refresh_args = {
        "client_id": registration["client_id"], "client_secret": registration["client_secret"],
        "grant_type": "refresh_token", "refresh_token": token["refresh_token"], "resource": endpoint,
    }
    refreshed = client.post(metadata["token_endpoint"], data=refresh_args).raise_for_status().json()
    if persistent:
        assert refreshed["refresh_token"] == token["refresh_token"]
    else:
        assert client.post(metadata["token_endpoint"], data=refresh_args).status_code == 400
    return refreshed["access_token"]


def browser_pair(client, link, callback, origin, pin):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome")
        manual = "--manual" in sys.argv
        page = browser.new_page(java_script_enabled=not manual)
        submitted_origins = []

        def record_origin(request):
            if request.url == link and request.method == "POST":
                submitted_origins.append(request.all_headers().get("origin"))

        initial = True

        def route_pair_form(route):
            nonlocal initial
            request = route.request
            response = client.request(request.method, request.url, headers=request.all_headers(),
                                      content=request.post_data_buffer)
            headers = dict(response.headers)
            if initial:
                initial = False
                headers["referrer-policy"] = "no-referrer"
            route.fulfill(status=response.status_code, headers=headers, body=response.content)

        page.on("request", record_origin)
        page.route(callback + "**", lambda route: route.fulfill(status=200, body="Test callback reached."))
        page.route(link, route_pair_form)
        page.goto(link)
        page.get_by_label("配对码").fill(pin)
        page.get_by_role("button", name="授权连接").click()
        page.get_by_role("heading", name="浏览器未发送正确的表单来源").wait_for()
        assert submitted_origins == ["null"], submitted_origins

        page.get_by_role("link", name="重新打开配对页").click()
        page.get_by_label("配对码").fill("wrong-pin")
        page.get_by_role("button", name="授权连接").click()
        page.get_by_role("alert").wait_for()
        page.get_by_label("配对码").fill(pin)
        page.get_by_role("button", name="授权连接").click()
        if manual:
            page.get_by_role("heading", name="配对码已通过").wait_for()
            page.get_by_role("link", name="继续返回 Gemini").click()
        page.wait_for_url(callback + "**")
        assert submitted_origins == ["null", origin, origin], submitted_origins
        print("PASS (Chrome OAuth callback via " + ("manual link" if manual else "automatic handoff") + ")")
        return page.url


class TestProxy(httpx.HTTPTransport):
    def __init__(self, port=8765):
        super().__init__()
        self.port = port

    def handle_request(self, request):
        request.headers["host"] = request.url.netloc.decode()
        request.url = request.url.copy_with(scheme="http", host="127.0.0.1", port=self.port)
        return super().handle_request(request)


def verify(folder, remote, edits, external=None):
    if external:
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            app.EXTERNAL_PORT = reserved.getsockname()[1]
    events = queue.Queue()
    session = Session(folder, edits, remote, events, external_origin=external)
    worker = threading.Thread(target=session.run, daemon=True)
    worker.start()
    try:
        endpoint = receive(events, "ready")
        with httpx.Client(timeout=15, trust_env=False, transport=TestProxy(app.EXTERNAL_PORT) if external else None) as client:
            if remote and not external:
                import time
                for _ in range(12):
                    try:
                        if client.get(endpoint).status_code == 401:
                            break
                    except httpx.TransportError:
                        pass
                    time.sleep(1)
            unauth = client.get(endpoint)
            assert unauth.status_code == 401, (unauth.status_code, unauth.text[:200])
            token = pair(client, endpoint, session.pin) if remote else session.local_token
            if remote:
                diagnostics = []
                while not events.empty():
                    _, kind, value = events.get_nowait()
                    if kind == "oauth":
                        diagnostics.append(value)
                assert "OAuth 令牌请求已到达" in diagnostics, diagnostics
                assert "OAuth 令牌请求完成 · HTTP 200" in diagnostics, diagnostics
                assert "OAuth 令牌请求完成 · HTTP 400 · invalid_grant" in diagnostics, diagnostics
                assert not any(session.pin in line or token in line for line in diagnostics)
            headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream",
                       "MCP-Protocol-Version": "2025-11-25"}
            sequence = 0

            def rpc(method, **params):
                nonlocal sequence
                sequence += 1
                result = client.post(endpoint, json={
                    "jsonrpc": "2.0", "id": sequence, "method": method, "params": params,
                }, headers=headers).raise_for_status().json()
                assert "error" not in result, result
                return result["result"]

            hello = rpc("initialize", protocolVersion="2025-11-25", capabilities={},
                        clientInfo={"name": "Windows smoke test", "version": "1.0"})
            assert hello["protocolVersion"] == "2025-11-25"
            names = {t["name"] for t in rpc("tools/list")["tools"]}
            assert names == {
                "current_workspace", "list_files", "read_file", "search_text",
                "propose_edit", "edit_status", "preview_edit", "create_backup",
                "run_project_command", "project_command_status",
                "glob_files", "read_tail", "patch_file", "manage_file", "list_presets", "run_preset",
                "list_services", "control_service",
                "sqlite_query_ro", "host_status", "local_http_probe",
            }

            def tool(name, **arguments):
                response = rpc("tools/call", name=name, arguments=arguments)
                if name == "list_files":
                    assert not response.get("isError"), response
                return response

            identity = tool("current_workspace")["structuredContent"]
            assert identity["allow_edits"] is edits
            workspace_id = identity["workspace_id"]

            result = tool("list_files")["structuredContent"]
            paths = {entry["path"] for entry in result["entries"]}
            assert paths == {"hello.txt"}, paths
            read = tool("read_file", path="hello.txt")["structuredContent"]
            assert read["content"] == "测试文件\n"
            preview = tool("preview_edit", path="hello.txt", proposed_content="Updated\n")["structuredContent"]
            assert preview["sha256"] == read["sha256"] and "+Updated" in preview["diff"]
            assert tool("glob_files", pattern="**/*.txt")["structuredContent"]["files"][0]["path"] == "hello.txt"
            assert tool("read_tail", path="hello.txt")["structuredContent"]["lines"] == ["测试文件"]
            assert tool("host_status")["structuredContent"]["logical_cpus"] > 0
            assert tool("local_http_probe", url="http://127.0.0.1:8000/")["isError"]
            assert tool("list_services")["structuredContent"] == {"services": []}
            assert rpc("tools/call", name="control_service",
                       arguments={"workspace_id": workspace_id, "name": "NotAllowed", "action": "start"})["isError"]
            patch = tool("patch_file", workspace_id=workspace_id, path="hello.txt", expected_sha256=read["sha256"],
                         edits=[{"old_text": "测试", "new_text": "修改"}], preview_only=True)
            assert "修改文件" in patch["structuredContent"]["diff"], patch
            assert tool("search_text", query="测试")["structuredContent"]["matches"][0]["path"] == "hello.txt"
            for blocked in ["../outside.txt", ".env", "C:/Windows/win.ini", "hello.txt:secret",
                            "junction/outside.txt", "hardlink.txt", "CON", "hello.txt."]:
                assert tool("read_file", path=blocked)["isError"], blocked
            if edits:
                proposed = tool("propose_edit", workspace_id=workspace_id, path="hello.txt", expected_sha256=read["sha256"],
                                content="已审核\n")["structuredContent"]
                assert (folder / "hello.txt").read_text("utf-8") == "测试文件\n"
                assert session.project.decide(proposed["request_id"], True) == "applied"
                assert tool("edit_status", request_id=proposed["request_id"])["structuredContent"]["status"] == "applied"
                new = tool("propose_edit", workspace_id=workspace_id, path="new.txt", expected_sha256="", content="new")["structuredContent"]
                assert session.project.decide(new["request_id"], False) == "rejected"
                assert not (folder / "new.txt").exists()
                read = tool("read_file", path="hello.txt")["structuredContent"]
                proposed = tool("propose_edit", workspace_id=workspace_id, path="hello.txt", expected_sha256=read["sha256"],
                                content="another")["structuredContent"]
                (folder / "hello.txt").write_text("changed locally", encoding="utf-8")
                assert session.project.decide(proposed["request_id"], True) == "conflict"
            session.stop()
            worker.join(timeout=6)
            assert not worker.is_alive()
            if not remote:
                try:
                    client.get(endpoint, headers=headers)
                except httpx.TransportError:
                    pass
                else:
                    raise AssertionError("Endpoint still active after closing")
    finally:
        session.stop()
        worker.join(timeout=6)
    print(f"PASS (remote={remote}, writes={edits})")


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
        parent = Path(tmp).resolve()
        folder = parent / "project"
        folder.mkdir()
        (parent / "outside.txt").write_text("outside", encoding="utf-8")
        (folder / "hello.txt").write_bytes("测试文件\n".encode("utf-8"))
        (folder / ".env").write_text("test secret", encoding="utf-8")
        os.link(parent / "outside.txt", folder / "hardlink.txt")
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(parent), str(folder / "junction"))
        if "--oauth" in sys.argv:
            verify(folder, remote=True, edits=False, external="https://mcp.example.com")
        elif "--remote" in sys.argv:
            verify(folder, remote=True, edits=False)
        else:
            verify(folder, remote=False, edits=True)
