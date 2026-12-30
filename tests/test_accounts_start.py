"""Turning the mode for several people on, and the server as a process of its own."""

import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest
from fastmcp import FastMCP

import accounts_mode
import security
import server

ROOT = Path(__file__).resolve().parent.parent
URL = "https://cookidoo.example.com"
EMAIL = "first.person@example.com"
VARIABLES = (
    "COOKIDOO_EMAIL",
    "COOKIDOO_PASSWORD",
    "COOKIDOO_MCP_TOKEN",
    "COOKIDOO_MCP_HOST",
    "COOKIDOO_MCP_TRANSPORT",
)


@pytest.fixture
def start(monkeypatch, tmp_path):
    """Run main() with a complete configuration, changed as given; returns the mock of run()."""
    monkeypatch.setattr(security, "_secrets", set())
    monkeypatch.setattr(server, "_accounts_mode", False)
    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)
    mock = MagicMock()
    monkeypatch.setattr(FastMCP, "run", mock)

    def run(*args, **changes):
        settings = {
            "COOKIDOO_MCP_ACCOUNTS": "1",
            "COOKIDOO_MCP_TRANSPORT": "http",
            "COOKIDOO_MCP_PUBLIC_URL": URL,
            "COOKIDOO_MCP_DATA_DIR": str(tmp_path / "data"),
            "COOKIDOO_MCP_ALLOWED_EMAILS": EMAIL,
            **changes,
        }
        for name, value in settings.items():
            monkeypatch.delenv(name, raising=False)
            if value is not None:
                monkeypatch.setenv(name, value)
        server.main([*args])
        return mock

    run.mock = mock
    return run


def test_a_complete_configuration_starts(start):
    kwargs = start("--host", "0.0.0.0", "--port", "9000").call_args.kwargs
    assert kwargs["transport"] == "http" and kwargs["stateless_http"] is True
    assert (kwargs["host"], kwargs["port"]) == ("0.0.0.0", 9000)
    assert kwargs["uvicorn_config"]["access_log"] is False
    assert kwargs["uvicorn_config"]["proxy_headers"] is False
    assert server._accounts_mode is True
    assert security.redact(f"x {EMAIL} x") == "x *** x"


@pytest.mark.parametrize("value", ["0", "false", "", None])
def test_the_mode_is_off_unless_turned_on(start, value):
    start("--transport", "http", COOKIDOO_MCP_ACCOUNTS=value)
    assert "stateless_http" not in start.mock.call_args.kwargs
    assert server._accounts_mode is False


@pytest.mark.parametrize(
    ("changes", "named"),
    [
        ({"COOKIDOO_MCP_ACCOUNTS": "maybe"}, "COOKIDOO_MCP_ACCOUNTS"),
        ({"COOKIDOO_MCP_TRANSPORT": None}, "http"),
        ({"COOKIDOO_MCP_PUBLIC_URL": None}, "COOKIDOO_MCP_PUBLIC_URL"),
        ({"COOKIDOO_MCP_PUBLIC_URL": "http://cookidoo.example.com"}, "https"),
        ({"COOKIDOO_MCP_PUBLIC_URL": "cookidoo.example.com"}, "https"),
        ({"COOKIDOO_MCP_PUBLIC_URL": "https://"}, "COOKIDOO_MCP_PUBLIC_URL"),
        ({"COOKIDOO_MCP_PUBLIC_URL": URL + "/mcp"}, "COOKIDOO_MCP_PUBLIC_URL"),
        ({"COOKIDOO_MCP_PUBLIC_URL": URL + "?a=b"}, "COOKIDOO_MCP_PUBLIC_URL"),
        ({"COOKIDOO_MCP_PUBLIC_URL": "https://user@cookidoo.example.com"}, "COOKIDOO_MCP_PUBLIC"),
        ({"COOKIDOO_MCP_PUBLIC_URL": URL + ":port"}, "COOKIDOO_MCP_PUBLIC_URL"),
        ({"COOKIDOO_MCP_DATA_DIR": None}, "COOKIDOO_MCP_DATA_DIR"),
        ({"COOKIDOO_MCP_DATA_DIR": "/proc/nothing"}, "COOKIDOO_MCP_DATA_DIR"),
        ({"COOKIDOO_MCP_ALLOWED_EMAILS": None}, "COOKIDOO_MCP_ALLOWED_EMAILS"),
        ({"COOKIDOO_MCP_ALLOWED_EMAILS": " , "}, "COOKIDOO_MCP_ALLOWED_EMAILS"),
        ({"COOKIDOO_MCP_ALLOWED_EMAILS": f"{EMAIL},someone"}, "entry 2"),
        ({"COOKIDOO_MCP_ALLOWED_EMAILS": f'"{EMAIL}"'}, "entry 1"),
        ({"COOKIDOO_MCP_TOKEN": "t" * 40}, "COOKIDOO_MCP_TOKEN"),
        ({"COOKIDOO_EMAIL": "owner@example.com"}, "COOKIDOO_EMAIL"),
        ({"COOKIDOO_PASSWORD": "owner-password"}, "COOKIDOO_PASSWORD"),
    ],
)
def test_missing_or_contradictory_settings_stop_the_start(start, capsys, changes, named):
    with pytest.raises(SystemExit) as stopped:
        start(**changes)
    assert stopped.value.code == 2
    error = capsys.readouterr().err
    assert named in error
    for value in (EMAIL, "someone", "owner", "t" * 40):
        assert value not in error
    start.mock.assert_not_called()


def test_the_list_may_use_commas_or_lines(monkeypatch, tmp_path):
    monkeypatch.setenv("COOKIDOO_MCP_ALLOWED_EMAILS", "a@example.com, b@example.com\nc@example.com")
    monkeypatch.setenv("COOKIDOO_MCP_PUBLIC_URL", "HTTPS://Cookidoo.Example.com/")
    monkeypatch.setenv("COOKIDOO_MCP_DATA_DIR", str(tmp_path))
    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)
    config = accounts_mode.load_config("http")
    assert len(config.allowed) == 3 and config.public_url == URL
    assert "a@example.com" not in repr(config)


# --- As a process ----------------------------------------------------------------------------


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Process:
    """The server as started in a container, with a Cookidoo stand-in (preview_accounts.py)."""

    def __init__(self, data: Path, port: int):
        self.log = data.parent / f"log-{time.monotonic_ns()}.txt"
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(data.parent)}
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(
                [sys.executable, "tests/preview_accounts.py", "--port", str(port), "--url", URL,
                 "--data", str(data), "--delay", "0"],
                cwd=ROOT, env=env, stdout=log, stderr=log,
            )  # fmt: skip
        self.http = httpx.Client(base_url=f"http://127.0.0.1:{port}", headers={"host": URL[8:]})
        deadline = time.monotonic() + 30
        while True:
            try:
                assert self.http.get("/health").json() == {"status": "ok"}
                return
            except httpx.TransportError:
                assert self.process.poll() is None and time.monotonic() < deadline, self.stop()
                time.sleep(0.1)

    def stop(self) -> str:
        self.process.send_signal(signal.SIGTERM)
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        return self.log.read_text()


def test_the_process_keeps_people_signed_in_over_a_restart(tmp_path):
    """Started through server.py itself: its tools and those of tools/ must share the mode."""
    from tests.test_accounts_mode import CALLBACK, VERIFIER, challenge

    def call(running, token, tool):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": tool, "arguments": {}}}  # fmt: skip
        headers = {"accept": "application/json, text/event-stream"}
        headers["authorization"] = f"Bearer {token}"
        return running.http.post("/mcp", json=body, headers=headers).text

    port = free_port()
    running = Process(tmp_path / "data", port)
    try:
        http = running.http
        assert http.post("/mcp", json={}).status_code == 401
        client = http.post("/register", json={"redirect_uris": [CALLBACK]}).json()
        params = {
            "response_type": "code", "client_id": client["client_id"], "redirect_uri": CALLBACK,
            "code_challenge": challenge(), "code_challenge_method": "S256", "state": "state-1",
        }  # fmt: skip
        location = http.get("/authorize", params=params).headers["location"]
        page = http.get(location[location.index("/login") :])
        fields = dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', page.text))
        fields |= {"email": "person@example.com", "password": "password"}
        cookie = page.headers["set-cookie"].split(";")[0]
        answer = http.post("/login", data=fields, headers={"cookie": cookie, "origin": "null"})
        assert answer.status_code == 303
        code = httpx.URL(answer.headers["location"]).params["code"]
        data = {"client_id": client["client_id"], "client_secret": client["client_secret"]}
        exchange = {"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK,
                    "code_verifier": VERIFIER}  # fmt: skip
        tokens = http.post("/token", data={**data, **exchange}).json()
        # One tool of server.py, one of tools/
        assert "ID: 01RECIPE" in call(running, tokens["access_token"], "list_custom_recipes")
        assert "Milk" in call(running, tokens["access_token"], "get_shopping_list")
        log = running.stop()
        running = Process(tmp_path / "data", port)
        assert running.http.post("/mcp", json={}).status_code == 401
        renewal = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]}
        assert running.http.post("/token", data={**data, **renewal}).status_code == 200
        listed = call(running, tokens["access_token"], "get_thermomix_modes")
        assert "dough" in listed
    finally:
        log2 = running.stop()
    for text in (log, log2):
        assert "Uvicorn running" in text and "Traceback" not in text
        for word in ("/authorize", "/login?", "code_challenge", "person@", tokens["access_token"]):
            assert word not in text.replace(f"{URL}/authorize", "")
