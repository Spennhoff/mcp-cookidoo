"""
Start the mode for several people with a Cookidoo stand-in, to look at the login page or to try
the server without a Cookidoo account:

    uv run tests/preview_accounts.py --port 8000

It prints the address of the login page and what to type for each state. --url is the public
address if the preview sits behind a proxy (https). Nothing here reaches Cookidoo.
"""

import argparse
import asyncio
import base64
import hashlib
import os
import runpy
import sys
import tempfile
import threading
from contextlib import nullcontext
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aiohttp import web  # noqa: E402
from pydantic import AnyUrl  # noqa: E402

import accounts_mode  # noqa: E402
import oauth  # noqa: E402
from login_attempts import LoginAttempts  # noqa: E402
from tests.fake_cookidoo import Account, CookidooServer  # noqa: E402

PASSWORD = "password"
VERIFIER = b"preview-" + b"v" * 43
PERSON, OUTAGE, LOCKED = "person@example.com", "outage@example.com", "locked@example.com"


class SlowCookidoo(CookidooServer):
    delay = 0.0

    async def _login(self, request: web.Request) -> web.Response:
        await asyncio.sleep(self.delay)
        if (await request.post())["username"] == OUTAGE:
            return web.Response(status=503)
        return await super()._login(request)

    def _account(self, request: web.Request) -> Account:
        # It forgets its tokens in a restart, unlike Cookidoo: take any for the one account
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        self.access.setdefault(token, self.accounts[PERSON])
        return super()._account(request)


def start_cookidoo(delay: float) -> CookidooServer:
    """The stand-in, in a thread of its own."""
    fake = SlowCookidoo(Account(PERSON, PASSWORD, item="Milk", modes=("dough", "turbo")))
    fake.delay = delay
    ready = threading.Event()

    async def serve() -> None:
        await fake.start()
        ready.set()
        await asyncio.Event().wait()

    threading.Thread(target=lambda: asyncio.run(serve()), daemon=True).start()
    ready.wait()
    return fake


def set_attribute(target: str, value: object) -> None:
    module, _, name = target.rpartition(".")
    __import__(module)
    setattr(sys.modules[module], name, value)


async def login_address(url: str, key_file: Path) -> str:
    """What Claude would open, for a client registered with this server's key."""
    signer = oauth.Signer(key_file)
    name = "p" + "0" * 32
    challenge = hashlib.sha256(VERIFIER).digest()
    query = {
        "response_type": "code",
        "client_id": f"{name}.{signer.mac('client', name)}",
        "redirect_uri": str(AnyUrl(oauth.CALLBACK_URL)),
        "code_challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
        "code_challenge_method": "S256",
        "state": "preview",
    }
    return f"{url}/authorize?{urlencode(query)}"


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--url", help="public address, default http://127.0.0.1:<port>")
    parser.add_argument("--data", type=Path, help="data folder, default a temporary one")
    parser.add_argument("--delay", type=float, default=3.0, help="seconds a login takes")
    args = parser.parse_args()
    url = args.url or f"http://127.0.0.1:{args.port}"

    start_cookidoo(args.delay).redirect_library(set_attribute)
    if url.startswith("http://127.0.0.1:"):
        accounts_mode.check_public_url = lambda url: url  # real servers need https
    begin = LoginAttempts.begin
    LoginAttempts.begin = lambda self, address: address != LOCKED and begin(self, address)

    with nullcontext() if args.data else tempfile.TemporaryDirectory() as temporary:
        data = args.data or Path(str(temporary))
        data.mkdir(parents=True, exist_ok=True)
        for name in ("COOKIDOO_EMAIL", "COOKIDOO_PASSWORD", "COOKIDOO_MCP_TOKEN"):
            os.environ.pop(name, None)
        os.environ |= {
            "COOKIDOO_MCP_ACCOUNTS": "1",
            "COOKIDOO_MCP_PUBLIC_URL": url,
            "COOKIDOO_MCP_DATA_DIR": str(data),
            "COOKIDOO_MCP_ALLOWED_EMAILS": f"{PERSON},{OUTAGE}",
        }
        if not args.data:
            print(
                f"\nLogin page: {asyncio.run(login_address(url, data / 'server.key'))}\n\n"
                f"  signs in:         {PERSON} / {PASSWORD} (then Claude shows an error: it did "
                "not ask)\n"
                f"  wrong password:   {PERSON} / anything else\n"
                f"  too many:         {LOCKED} / anything\n"
                f"  no answer:        {OUTAGE} / anything\n"
                f"  expired:          {url}/login\n",
                flush=True,
            )
        sys.argv = ["server.py", "--transport", "http", "--host", args.host]
        sys.argv += ["--port", str(args.port)]
        runpy.run_path(str(ROOT / "server.py"), run_name="__main__")


if __name__ == "__main__":
    main()
