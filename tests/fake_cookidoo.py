"""
A Cookidoo stand-in that speaks HTTP: login pages, token endpoint and a few API endpoints for
several accounts, so that the real cookidoo-api and aiohttp run against it. Refresh tokens
are rotated and work once, like Cookidoo's.
"""

import asyncio
import json
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any

from aiohttp import web
from aiohttp.test_utils import TestServer
from cookidoo_api import CookidooLocalizationConfig
from cookidoo_api.well_known import ENDPOINT_RELS

EDITOR = Path(__file__).parent / "fixtures" / "editor"
REDIRECT = "com.vorwerk.cookidoo://code-grant"


class Account:
    def __init__(self, email: str, password: str, item: str, modes: tuple[str, ...]):
        self.email = email
        self.password = password
        self.item = item
        self.recipe_id = "01RECIPE" + secrets.token_hex(6).upper()
        self.editor = (
            "<cr-tts-mode>"
            + "".join(f'<input type="radio" id="{m}" value="{m}">' for m in modes)
            + "</cr-tts-mode>"
        )


class CookidooServer:
    def __init__(self, *accounts: Account):
        self.accounts = {a.email: a for a in accounts}
        self.requests: list[str] = []
        self.issued: list[str] = []  # every access and refresh token ever handed out
        self.access: dict[str, Account] = {}
        self.refresh: dict[str, Account] = {}
        self.expires_in = 43200
        self.renewals = 0
        self.gate: asyncio.Event | None = None  # holds token renewals back until it is set
        self.renewing = asyncio.Event()  # a renewal has arrived
        self.token_answer: tuple[int, str] | None = None  # instead of a renewal
        self.writes: list[str] = []  # changes carried out, as "METHOD path"
        self.after_write: Callable[[], None] | None = None
        self.write_answer: Callable[[web.Request], Any] | None = None  # instead of a success
        self.login_status = 200  # of the page that takes the password
        self._states: dict[str, str] = {}
        self._codes: dict[str, Account] = {}
        app = web.Application()
        app.router.add_get("/.well-known/openid-configuration", self._oidc)
        app.router.add_get("/authorize", self._authorize)
        app.router.add_post("/login-srv/login", self._login)
        app.router.add_post("/token", self._token)
        app.router.add_get("/{service:.+}/.well-known/home", self._home)
        app.router.add_get("/community/profile/de-DE", self._profile)
        app.router.add_get("/shopping/de-DE", self._shopping)
        app.router.add_get("/created-recipes/de-DE", self._recipes)
        app.router.add_get("/created-recipes/de-DE/{id}/edit/{page}", self._editor)
        app.router.add_get("/created-recipes/de-DE/{id}", self._recipe)
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            app.router.add_route(
                method, "/{service:shopping|created-recipes}/{rest:.+}", self._write
            )
        self.server = TestServer(app)
        self.url = ""

    async def start(self) -> None:
        await self.server.start_server()
        self.url = str(self.server.make_url("")).rstrip("/")

    def redirect_library(self, setattr: Callable[[str, Any], None]) -> None:
        """Make cookidoo-api and the server talk to this stand-in."""

        async def site(country: str, language: str) -> list[CookidooLocalizationConfig]:
            assert (country, language) == ("de", "de-DE")
            return [CookidooLocalizationConfig("de", "de-DE", f"{self.url}/foundation/de-DE")]

        library = "cookidoo_api.cookidoo"
        setattr(f"{library}.CIAM_BASE_URL", self.url)
        setattr(f"{library}.CIAM_LOGIN_SRV_URL", f"{self.url}/login-srv/login")
        setattr(f"{library}.OIDC_DISCOVERY_URL", f"{self.url}/.well-known/openid-configuration")
        setattr("cookidoo_service.get_localization_options", site)

    def count(self, path: str) -> int:
        return self.requests.count(path)

    # --- Login ---

    async def _oidc(self, request: web.Request) -> web.Response:
        self.requests.append(request.path)
        return web.json_response(
            {
                "authorization_endpoint": f"{self.url}/authorize",
                "token_endpoint": f"{self.url}/token",
            }
        )

    async def _authorize(self, request: web.Request) -> web.Response:
        request_id = secrets.token_hex(8)
        self._states[request_id] = request.query["state"]
        return web.Response(
            text=f'<input name="requestId" value="{request_id}">', content_type="text/html"
        )

    async def _login(self, request: web.Request) -> web.Response:
        self.requests.append(request.path)
        form = await request.post()
        if self.login_status != 200:
            return web.Response(status=self.login_status, text="<html>busy</html>")
        account = self.accounts.get(str(form["username"]))
        if account is None or account.password != form["password"]:
            url = f"https://eu.login.example/login?error=invalid_username_password&username={
                form['username']
            }"
            return web.Response(status=302, headers={"Location": url})
        code = secrets.token_urlsafe(12)
        self._codes[code] = account
        state = self._states[str(form["requestId"])]
        return web.Response(
            status=302, headers={"Location": f"{REDIRECT}?code={code}&state={state}"}
        )

    async def _token(self, request: web.Request) -> web.Response:
        form = await request.post()
        if form["grant_type"] == "authorization_code":
            return self._issue(self._codes.pop(str(form["code"])))
        self.renewals += 1
        self.renewing.set()
        if self.gate is not None:
            await self.gate.wait()
        if self.token_answer is not None:
            status, body = self.token_answer
            return web.Response(status=status, text=body, content_type="application/json")
        account = self.refresh.pop(str(form["refresh_token"]), None)
        if account is None:
            return web.json_response({"error": "invalid_grant"}, status=400)
        return self._issue(account)

    def _issue(self, account: Account) -> web.Response:
        access, refresh = "at" + secrets.token_urlsafe(24), "rt" + secrets.token_urlsafe(24)
        self.access[access], self.refresh[refresh] = account, account
        self.issued += [access, refresh]
        return web.json_response(
            {"access_token": access, "refresh_token": refresh, "expires_in": self.expires_in}
        )

    # --- API ---

    async def _home(self, request: web.Request) -> web.Response:
        self.requests.append(request.path)
        links = {
            rel: {"href": f"/{shape}"}
            for rel, (service, shape) in ENDPOINT_RELS.items()
            if service == request.match_info["service"]
        }
        return web.json_response({"_links": links})

    def _account(self, request: web.Request) -> Account:
        self.requests.append(request.path)
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if token not in self.access:
            raise web.HTTPUnauthorized(
                text=json.dumps({"error_description": "expired"}), content_type="application/json"
            )
        return self.access[token]

    async def _profile(self, request: web.Request) -> web.Response:
        account = self._account(request)
        user = {"username": account.item, "description": account.email, "picture": None}
        return web.json_response({"id": "user", "userInfo": user})

    async def _shopping(self, request: web.Request) -> web.Response:
        account = self._account(request)
        await asyncio.sleep(0.01)  # so that parallel calls overlap
        return web.json_response(
            {
                "recipes": [],
                "customerRecipes": [],
                "additionalItems": [{"id": "item-1", "name": account.item, "isOwned": False}],
            }
        )

    async def _recipes(self, request: web.Request) -> web.Response:
        return web.json_response({"items": [self._content(self._account(request))]})

    async def _recipe(self, request: web.Request) -> web.Response:
        return web.json_response(self._content(self._account(request)))

    @staticmethod
    def _content(account: Account) -> dict[str, Any]:
        return {
            "recipeId": account.recipe_id,
            "recipeContent": {
                "name": account.item,
                "ingredients": [],
                "instructions": [],
                "tools": ["TM6"],
                "yield": {"value": 1, "unitText": "portion"},
                "prepTime": 60,
                "totalTime": 60,
            },
        }

    async def _write(self, request: web.Request) -> web.Response:
        account = self._account(request)
        self.writes.append(f"{request.method} {request.path}")
        if self.write_answer:
            return self.write_answer(request)
        if self.after_write:
            self.after_write()
        return web.json_response({"recipeId": account.recipe_id, "data": []})

    def end_sign_ins(self) -> None:
        """Drop every token, as if the passwords had been changed."""
        self.access.clear()
        self.refresh.clear()

    async def _editor(self, request: web.Request) -> web.Response:
        account = self._account(request)
        assert request.match_info["id"] == account.recipe_id
        return web.Response(text=account.editor, content_type="text/html")
