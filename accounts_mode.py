"""
The mode for several people: its settings, the tools it offers, and its start.

    COOKIDOO_MCP_ACCOUNTS=1         turns the mode on (with --transport http)
    COOKIDOO_MCP_PUBLIC_URL         the https address people and Claude use, without a path
    COOKIDOO_MCP_DATA_DIR           folder for the encrypted sign-ins
    COOKIDOO_MCP_ALLOWED_EMAILS     who may sign in, separated by commas or lines

Loaded by server.main() only if the mode is on. It works on the module `server`, never on the
`__main__` a direct start creates: the tools in tools/ look there for the current person.
"""

import copy
import os
import re
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from fastmcp import FastMCP
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.server.transforms import GetToolNext, Transform
from fastmcp.tools.base import Tool, ToolResult
from fastmcp.utilities.versions import VersionSpec
from mcp.types import CallToolRequestParams

import server
from accounts import Accounts, CookidooUnavailable, current_service
from oauth import MCP_PATH, SignIns
from security import register_secret

# Reads a file on the server, which nobody but its administrator can put there
HIDDEN_TOOLS = {"upload_custom_recipe_image"}

# Tool texts that speak of the environment or of the one account of the other modes
DESCRIPTIONS = {
    "connect_to_cookidoo": (
        "Check that the user's Cookidoo account answers.\n\n"
        "Optional: every other tool connects automatically. The user signed in to Cookidoo when "
        "they connected this server; if that ended, they have to connect it again."
    )
}
DEVICE_SETTING = re.compile(r"the COOKIDOO_DEVICE\s+setting, else\s+")

_CONTRADICTIONS = ("COOKIDOO_MCP_TOKEN", "COOKIDOO_EMAIL", "COOKIDOO_PASSWORD")
_EMAIL = re.compile(r"[^@\s\"'<>]+@[^@\s\"'<>]+")


@dataclass(frozen=True)
class Config:
    public_url: str
    data_dir: Path
    allowed: tuple[str, ...] = field(repr=False)


def _required(name: str) -> str:
    value = (os.getenv(name) or "").strip()
    if not value:
        raise ValueError(f"COOKIDOO_MCP_ACCOUNTS needs {name}")
    return value


def check_public_url(url: str) -> str:
    """Scheme and host in lower case. Errors do not quote the value."""
    name = "COOKIDOO_MCP_PUBLIC_URL"
    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise ValueError(f"{name} must start with https://")
    try:
        port = parts.port
    except ValueError:
        raise ValueError(f"{name} has an invalid port") from None
    host = parts.hostname or ""
    if not re.fullmatch(r"[a-z0-9.-]+", host) or parts.username is not None:
        raise ValueError(f"{name} must be https:// and a host name")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError(f"{name} must not have a path: the server adds /mcp itself")
    return f"https://{host}" + (f":{port}" if port and port != 443 else "")


def load_config(transport: str) -> Config:
    """
    Read the settings from the environment.

    Raises:
        ValueError: something is missing or contradictory. The text names the setting, never an
            address from the list.
    """
    if transport != "http":
        raise ValueError("COOKIDOO_MCP_ACCOUNTS needs --transport http")
    for name in _CONTRADICTIONS:
        if os.getenv(name):
            raise ValueError(
                f"{name} contradicts COOKIDOO_MCP_ACCOUNTS: everyone signs in with their own "
                "account. Remove one of them"
            )
    public_url = check_public_url(_required("COOKIDOO_MCP_PUBLIC_URL"))
    data_dir = Path(_required("COOKIDOO_MCP_DATA_DIR"))
    allowed = [e for e in re.split(r"[,;\s]+", _required("COOKIDOO_MCP_ALLOWED_EMAILS")) if e]
    if not allowed:
        raise ValueError("COOKIDOO_MCP_ALLOWED_EMAILS is empty: nobody could sign in")
    for number, address in enumerate(allowed, 1):
        if not _EMAIL.fullmatch(address):
            raise ValueError(
                f"COOKIDOO_MCP_ALLOWED_EMAILS: entry {number} is not an e-mail address "
                "(separate them with commas, without quotes)"
            )
    return Config(public_url, data_dir, tuple(allowed))


class PeopleTools(Transform):
    """The tools as they are in this mode: HIDDEN_TOOLS left out, texts adapted."""

    async def list_tools(self, tools: Sequence[Tool]) -> Sequence[Tool]:
        return [self._adapt(tool) for tool in tools if tool.name not in HIDDEN_TOOLS]

    async def get_tool(
        self, name: str, call_next: GetToolNext, *, version: VersionSpec | None = None
    ) -> Tool | None:
        if name in HIDDEN_TOOLS:
            return None
        tool = await call_next(name, version=version)
        return self._adapt(tool) if tool else None

    @staticmethod
    def _adapt(tool: Tool) -> Tool:
        changes: dict = {}
        if description := DESCRIPTIONS.get(tool.name):
            changes["description"] = description
        device = tool.parameters.get("properties", {}).get("device", {}).get("description", "")
        if DEVICE_SETTING.search(device):
            changes["parameters"] = copy.deepcopy(tool.parameters)
            changes["parameters"]["properties"]["device"]["description"] = DEVICE_SETTING.sub(
                "", device
            )
        return tool.model_copy(update=changes) if changes else tool


class RefusedCalls(Middleware):
    """
    Marks a call that failed after Cookidoo ended the sign-in; oauth.OpenAccount answers it with
    401. A call that worked all the same, or had already changed something, keeps its answer: that
    says what was done, and a call answered with 401 may be repeated.
    """

    async def on_call_tool(
        self,
        context: MiddlewareContext[CallToolRequestParams],
        call_next: CallNext[CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        try:
            return await call_next(context)
        except Exception:
            service = current_service()
            if service is not None and service.ended and not service.wrote:
                service.refused = True
            raise


def create_server(config: Config) -> FastMCP:
    """
    A server with the tools and prompts of server.mcp behind the sign-in. Serve it with
    stateless_http=True: in a session, the first person's account would answer later requests.

    Raises:
        ValueError: the data folder cannot be used
    """
    try:
        accounts = Accounts(config.data_dir, config.allowed)
        auth = SignIns(
            config.public_url, accounts, list(config.allowed), config.data_dir / "server.key"
        )
    except (OSError, CookidooUnavailable) as e:
        reason = type(e.__cause__ or e).__name__
        raise ValueError(f"COOKIDOO_MCP_DATA_DIR cannot be used ({reason})") from None
    server.use_accounts()

    @asynccontextmanager
    async def lifespan(_: FastMCP) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await accounts.close()

    return FastMCP(
        server.mcp.name,
        version=server.VERSION,
        instructions=server.mcp.instructions,
        auth=auth,
        providers=[server.mcp.local_provider],
        transforms=[PeopleTools()],
        middleware=[RefusedCalls()],
        lifespan=lifespan,
    )


def run(transport: str, host: str, port: int) -> None:
    """
    Read the settings and serve until stopped.

    Raises:
        ValueError: see load_config() and create_server()
    """
    config = load_config(transport)
    for address in config.allowed:
        register_secret(address)
        register_secret(address.lower())
    create_server(config).run(
        transport="http",
        host=host,
        port=port,
        path=MCP_PATH,
        stateless_http=True,
        # oauth.Gate checks both against the public address
        host_origin_protection=False,
        # Addresses of authorizations do not belong in a log, and what a proxy claims about a
        # request must not matter
        uvicorn_config={"access_log": False, "proxy_headers": False},
    )
