"""
The mode for several people over HTTP, as Claude and a browser see it: registration, login page,
tokens, tool calls. Cookidoo is the stand-in in tests/fake_cookidoo.py.
"""

import asyncio
import base64
import hashlib
import json
import re
import time
from contextlib import asynccontextmanager
from html import unescape
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

import accounts as accounts_module
import accounts_mode
import login_attempts
import login_page
import oauth
import security
import server
from accounts_mode import Config
from tests.conftest import FIRST, SECOND, forms

URL = "https://cookidoo.example.com"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
STRANGER = "stranger@example.com"
VERIFIER = "verifier-" + "v" * 43
IMAGE_TOOL = "upload_custom_recipe_image"


def challenge(verifier: str = VERIFIER) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


class Browser:
    """One person's browser together with Claude's servers, which hold the tokens."""

    def __init__(self, app):
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=URL)
        self.client_id = ""
        self.tokens: dict = {}

    async def register(self, **changes) -> httpx.Response:
        body = {
            "client_name": "Claude",
            "redirect_uris": [CALLBACK],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            **changes,
        }
        answer = await self.http.post("/register", json=body)
        if answer.status_code == 201:
            self.client_id = answer.json()["client_id"]
        return answer

    async def authorize(self, **changes) -> httpx.Response:
        if not self.client_id:
            await self.register()
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": CALLBACK,
            "code_challenge": challenge(),
            "code_challenge_method": "S256",
            "state": "state-1",
            "scope": "claudeai",
            "resource": f"{URL}/mcp",
            **changes,
        }
        return await self.http.get(
            "/authorize", params={k: v for k, v in params.items() if v is not None}
        )

    async def open_page(self, **changes) -> dict:
        """The hidden fields of a new login page."""
        self.page = await self.http.get((await self.authorize(**changes)).headers["location"])
        assert self.page.status_code == 200
        return self.fields()

    def fields(self) -> dict:
        found = re.findall(r'<input type="hidden" name="(\w+)" value="([^"]*)"', self.page.text)
        return {name: unescape(value) for name, value in found}

    async def submit(self, fields, email, password, **kwargs) -> httpx.Response:
        self.page = await self.http.post(
            "/login", data={**fields, "email": email, "password": password}, **kwargs
        )
        return self.page

    async def exchange(self, code: str, **changes) -> httpx.Response:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": self.client_id,
            "redirect_uri": CALLBACK,
            "code_verifier": VERIFIER,
            **changes,
        }
        return await self.http.post("/token", data=data)

    async def code(self, person) -> str:
        answer = await self.submit(await self.open_page(), *person)
        assert answer.status_code == 303, answer.text
        return parse_qs(urlsplit(answer.headers["location"]).query)["code"][0]

    async def sign_in(self, person) -> dict:
        answer = await self.exchange(await self.code(person))
        assert answer.status_code == 200, answer.text
        self.tokens = answer.json()
        return self.tokens

    async def refresh(self, **changes) -> httpx.Response:
        data = {
            "grant_type": "refresh_token",
            "refresh_token": self.tokens["refresh_token"],
            "client_id": self.client_id,
            **changes,
        }
        return await self.http.post("/token", data=data)

    async def rpc(self, method: str, params=None, token=None, **headers) -> httpx.Response:
        token = self.tokens.get("access_token") if token is None else token
        sent = {"accept": "application/json, text/event-stream", **headers}
        if token:
            sent["authorization"] = f"Bearer {token}"
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
        return await self.http.post("/mcp", json=body, headers=sent)

    async def result(self, method: str, params=None) -> dict:
        answer = await self.rpc(method, params)
        assert answer.status_code == 200, answer.text
        data = next(x for x in answer.text.splitlines() if x.startswith("data: ") and "{" in x)
        return json.loads(data.removeprefix("data: "))

    async def call(self, tool: str, **args) -> str:
        answer = await self.result("tools/call", {"name": tool, "arguments": args})
        return answer["result"]["content"][0]["text"]


@pytest.fixture
def config(tmp_path):
    return Config(URL, tmp_path / "data", (FIRST[0], SECOND[0]))


@asynccontextmanager
async def serving(config, server=None):
    app = (server or accounts_mode.create_server(config)).http_app(stateless_http=True)
    started, stop = asyncio.Event(), asyncio.Event()

    async def live():  # in one task: pytest runs the two halves of a fixture in different ones
        async with app.router.lifespan_context(app):
            started.set()
            await stop.wait()

    task = asyncio.create_task(live())
    waiting = asyncio.create_task(started.wait())
    await asyncio.wait([task, waiting], return_when=asyncio.FIRST_COMPLETED)
    waiting.cancel()
    try:
        yield app
    finally:
        stop.set()
        await task


@pytest.fixture
async def app(config, cookidoo, mode, monkeypatch):
    monkeypatch.setattr(oauth, "MIN_ANSWER", 0)
    monkeypatch.setattr(accounts_module, "OUTAGE_PAUSE", 0)
    async with serving(config) as app:
        yield app
    assert not security._scoped, "secrets stay registered after the requests"


@pytest.fixture
def browser(app):
    return Browser(app)


# --- The whole way ---------------------------------------------------------------------------


async def test_from_registration_to_a_tool_call(browser):
    refused = await browser.rpc("tools/list")
    assert refused.status_code == 401
    (link,) = re.findall(r'resource_metadata="([^"]+)"', refused.headers["www-authenticate"])
    assert link == f"{URL}/.well-known/oauth-protected-resource/mcp"
    resource = (await browser.http.get(link)).json()
    assert resource["resource"] == f"{URL}/mcp"
    (issuer,) = resource["authorization_servers"]
    metadata = (
        await browser.http.get(f"{issuer.rstrip('/')}/.well-known/oauth-authorization-server")
    ).json()
    assert metadata["issuer"] == issuer
    assert metadata["code_challenge_methods_supported"] == ["S256"]
    assert "none" in metadata["token_endpoint_auth_methods_supported"]
    assert not metadata.get("client_id_metadata_document_supported")
    for name in ("authorization", "token", "registration", "revocation"):
        assert metadata[f"{name}_endpoint"].startswith(f"{URL}/")

    assert (await browser.register()).status_code == 201
    answer = await browser.submit(await browser.open_page(state='s "&<1>'), *FIRST)
    assert answer.status_code == 303
    target = urlsplit(answer.headers["location"])
    assert f"{target.scheme}://{target.netloc}{target.path}" == CALLBACK
    query = parse_qs(target.query)
    assert query["state"] == ['s "&<1>'] and set(query) == {"code", "state"}
    tokens = await browser.exchange(query["code"][0])
    assert tokens.status_code == 200 and tokens.headers["cache-control"] == "no-store"
    browser.tokens = tokens.json()
    assert browser.tokens["token_type"] == "Bearer" and browser.tokens["expires_in"] == 3600
    assert "Apples of the first" in await browser.call("get_shopping_list")

    renewed = await browser.refresh()
    assert renewed.status_code == 200
    assert renewed.json()["refresh_token"] != browser.tokens["refresh_token"]
    browser.tokens = renewed.json()
    assert "Apples of the first" in await browser.call("get_shopping_list")


@pytest.mark.parametrize("token", ["", "nonsense", "0" * 32 + "." + "A" * 43])
async def test_without_valid_access_there_is_a_401_with_the_way_to_sign_in(browser, token):
    for method in ("initialize", "tools/list", "tools/call"):
        answer = await browser.rpc(method, token=token)
        assert answer.status_code == 401
        assert (
            f'resource_metadata="{URL}/.well-known/oauth-protected-resource/mcp"'
            in answer.headers["www-authenticate"]
        )


async def test_two_people_at_the_same_time(app, cookidoo):
    first, second = Browser(app), Browser(app)
    await asyncio.gather(first.sign_in(FIRST), second.sign_in(SECOND))
    for _ in range(2):  # the second time from the caches
        lists = await asyncio.gather(
            *(b.call("get_shopping_list") for _ in range(4) for b in (first, second))
        )
        for mine, theirs in zip(lists[::2], lists[1::2], strict=True):
            assert "Apples" in mine and "Pears" not in mine
            assert "Pears" in theirs and "Apples" not in theirs
        modes = await asyncio.gather(
            *(b.call("get_thermomix_modes", device="TM7") for b in (first, second))
        )
        found = [set(re.findall(r"^- (\w+): ", text, re.M)) for text in modes]
        assert found == [{"dough", "turbo"}, {"blend", "warm_up"}]
    assert len([r for r in cookidoo.requests if "/edit/" in r]) == 2


async def test_a_restart_needs_no_new_sign_in(config, app, browser, cookidoo):
    await browser.sign_in(FIRST)
    async with serving(config) as restarted:
        again = Browser(restarted)
        again.client_id, again.tokens = browser.client_id, browser.tokens
        assert "Apples" in await again.call("get_shopping_list")
        answer = await again.refresh()
        assert answer.status_code == 200
        again.tokens = answer.json()
        assert "Apples" in await again.call("get_shopping_list")
    assert cookidoo.count("/login-srv/login") == 1


async def test_a_person_taken_off_the_list_is_refused(config, app, browser):
    await browser.sign_in(FIRST)
    shorter = Config(URL, config.data_dir, (SECOND[0],))
    async with serving(shorter) as restarted:
        again = Browser(restarted)
        again.client_id, again.tokens = browser.client_id, browser.tokens
        assert (await again.rpc("tools/list")).status_code == 401
        answer = await again.refresh()
        assert answer.json()["error"] == "invalid_grant"
        assert (await again.rpc("tools/list")).status_code == 401


async def test_refused_by_cookidoo_is_a_401_and_an_outage_is_not(browser, cookidoo):
    cookidoo.expires_in = 60
    await browser.sign_in(FIRST)
    cookidoo.token_answer = (503, "")
    assert "not available" in await browser.call("get_shopping_list")
    cookidoo.token_answer = (400, '{"error": "invalid_grant"}')
    answer = await browser.rpc("tools/list")
    assert answer.status_code == 401 and "resource_metadata" in answer.headers["www-authenticate"]


@pytest.mark.parametrize("tool", ["get_shopping_list", "connect_to_cookidoo"])
async def test_refused_during_a_call_is_a_401_for_that_call(browser, cookidoo, tool):
    """Cookidoo drops a token that was good for hours, and refuses to renew it."""
    await browser.sign_in(FIRST)
    cookidoo.access.clear()
    cookidoo.refresh.clear()
    answer = await browser.rpc("tools/call", {"name": tool, "arguments": {}})
    assert cookidoo.renewals == 1  # noticed during the call, not before it
    assert answer.status_code == 401
    link = f'resource_metadata="{URL}/.well-known/oauth-protected-resource/mcp"'
    assert link in answer.headers["www-authenticate"]
    assert (await browser.refresh()).json()["error"] == "invalid_grant"
    await browser.sign_in(FIRST)
    assert "Apples" in await browser.call("get_shopping_list")


async def test_parallel_calls_refused_together_all_get_a_401(app, browser, cookidoo):
    await browser.sign_in(FIRST)
    other = Browser(app)
    await other.sign_in(SECOND)
    for token in [t for t, a in cookidoo.access.items() if a.email == FIRST[0]]:
        del cookidoo.access[token]
    for token in [t for t, a in cookidoo.refresh.items() if a.email == FIRST[0]]:
        del cookidoo.refresh[token]
    call = {"name": "get_shopping_list", "arguments": {}}
    *mine, theirs = await asyncio.gather(
        *(browser.rpc("tools/call", call) for _ in range(3)), other.call("get_shopping_list")
    )
    assert [a.status_code for a in mine] == [401] * 3 and "Pears" in theirs


@pytest.mark.parametrize("status", [500, 503, 429])
async def test_an_outage_during_a_call_is_not_a_401(browser, cookidoo, status):
    await browser.sign_in(FIRST)
    cookidoo.access.clear()
    cookidoo.token_answer = (status, "")
    assert "not available" in await browser.call("get_shopping_list")
    cookidoo.token_answer = None
    assert "Apples" in await browser.call("get_shopping_list")


async def test_no_answer_in_time_during_a_call_is_not_a_401(browser, cookidoo, monkeypatch):
    await browser.sign_in(FIRST)
    cookidoo.access.clear()
    monkeypatch.setattr(accounts_module, "RENEW_TIMEOUT", 0.05)
    cookidoo.gate = asyncio.Event()
    assert "no answer in time" in await browser.call("get_shopping_list")
    cookidoo.gate.set()
    assert (await browser.rpc("tools/list")).status_code == 200


async def test_a_call_that_worked_anyway_keeps_its_answer(browser, cookidoo):
    """A 401 makes Claude repeat a call, so what was done must not be reported as refused."""
    await browser.sign_in(FIRST)
    cookidoo.access.clear()
    cookidoo.refresh.clear()
    assert "built-in" in await browser.call("get_thermomix_modes", device="TM6")
    assert cookidoo.renewals == 1
    assert (await browser.rpc("tools/list")).status_code == 401


RECIPE = json.dumps({"name": "Soup", "ingredients": ["1 onion"], "steps": ["Cook the onion."]})
UPLOAD = ("upload_custom_recipe", {"recipe_json": RECIPE, "device": "TM6"})
SHOPPING = (
    "add_recipes_to_shopping_list",
    {"recipe_ids": ["r1"], "custom_recipe_ids": ["01CUSTOM"]},
)


@pytest.mark.parametrize("call", [UPLOAD, SHOPPING])
async def test_a_call_that_changed_something_keeps_its_message(browser, cookidoo, call):
    """Cookidoo ends the sign-in between two steps: what was done must not go unnoticed."""
    tool, args = call
    await browser.sign_in(FIRST)
    cookidoo.after_write = cookidoo.end_sign_ins
    message = await browser.call(tool, **args)
    assert len(cookidoo.writes) == 1 and "sign in again" in message
    if call is UPLOAD:
        recipe_id = cookidoo.accounts[FIRST[0]].recipe_id
        assert f"created the empty recipe {recipe_id}" in message
        assert "update_custom_recipe" in message
    answer = await browser.rpc("tools/list")
    assert answer.status_code == 401 and "resource_metadata" in answer.headers["www-authenticate"]


@pytest.mark.parametrize("call", [UPLOAD, SHOPPING])
async def test_a_change_refused_at_once_is_a_401(browser, cookidoo, call):
    await browser.sign_in(FIRST)
    cookidoo.end_sign_ins()
    answer = await browser.rpc("tools/call", {"name": call[0], "arguments": call[1]})
    assert answer.status_code == 401 and "resource_metadata" in answer.headers["www-authenticate"]
    assert cookidoo.writes == []


@pytest.mark.parametrize("hold", [60, 0])
async def test_a_long_call_starts_its_answer_before_a_proxy_gives_up(monkeypatch, hold):
    monkeypatch.setattr(oauth, "HOLD", hold)
    sent, seen = [], []

    class Fake:
        @asynccontextmanager
        async def open(self, token):
            yield SimpleNamespace(refused=False)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        for body in (b": ping\r\n\r\n", b"data: {}\r\n\r\n"):
            await send({"type": "http.response.body", "body": body, "more_body": True})
            seen.append(len(sent))
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def send(message):
        sent.append(message)

    user = SimpleNamespace(access_token=SimpleNamespace(token="t"))
    scope = {"type": "http", "path": "/mcp", "method": "POST", "user": user}
    await oauth.OpenAccount(app, Fake())(scope, None, send)
    assert seen == ([0, 3] if hold else [2, 3]) and len(sent) == 4
    assert [m["type"] for m in sent].index("http.response.start") == 0


async def test_an_unusable_data_folder_is_not_a_sign_out(browser, monkeypatch):
    await browser.sign_in(FIRST)

    def broken(*args, **kwargs):
        raise OSError("too many open files")

    monkeypatch.setattr("account_store.AccountStore.find", broken)
    assert (await browser.rpc("tools/list")).status_code == 503
    assert (await browser.refresh()).status_code == 503


# --- Registration ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "uris",
    [
        [],
        ["https://evil.example/callback"],
        [CALLBACK, "https://evil.example/callback"],
        [CALLBACK + "/"],
        [CALLBACK + "?next=1"],
        ["http://claude.ai/api/mcp/auth_callback"],
        ["https://claude.ai:8443/api/mcp/auth_callback"],
        ["https://claude.ai@evil.example/api/mcp/auth_callback"],
        ["http://localhost/callback"],
    ],
)
async def test_only_claudes_callback_can_be_registered(browser, uris):
    answer = await browser.register(redirect_uris=uris)
    assert answer.status_code == 400
    assert answer.json()["error"] in ("invalid_redirect_uri", "invalid_client_metadata")


async def test_registrations_store_nothing(config, browser):
    before = sorted(config.data_dir.rglob("*"))
    ids = set()
    for _ in range(50):
        ids.add((await browser.register()).json()["client_id"])
    assert len(ids) == 50 and sorted(config.data_dir.rglob("*")) == before
    too_big = await browser.register(client_name="x" * 20_000)
    assert too_big.status_code == 413


async def test_a_client_with_a_secret_must_show_it(browser):
    answer = await browser.register(token_endpoint_auth_method="client_secret_post")
    secret = answer.json()["client_secret"]
    code = await browser.code(FIRST)
    for wrong in ({}, {"client_secret": "wrong"}):
        refused = await browser.exchange(code, **wrong)
        assert refused.status_code == 401 and refused.json()["error"] == "invalid_client"
    accepted = await browser.exchange(code, client_secret=secret)
    assert accepted.status_code == 200
    browser.tokens = accepted.json()
    assert (await browser.refresh()).status_code == 401
    assert (await browser.refresh(client_secret=secret)).status_code == 200


async def test_an_unsupported_client_authentication_is_refused(browser):
    answer = await browser.register(token_endpoint_auth_method="client_secret_basic")
    assert answer.status_code == 400 and answer.json()["error"] == "invalid_client_metadata"


async def test_made_up_clients_are_unknown(browser):
    await browser.register()
    real = browser.client_id
    changed = real[:-1] + ("A" if real[-1] != "A" else "B")
    for client_id in ("made-up", changed, "s" + real[1:], "ü" * 20, ""):
        answer = await browser.authorize(client_id=client_id)
        assert answer.status_code == 400 and "location" not in answer.headers


# --- Authorization ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [None, "https://evil.example/", CALLBACK + "/", CALLBACK + "#x", CALLBACK.upper(), ""],
)
async def test_another_callback_is_refused_without_a_redirect(browser, uri):
    answer = await browser.authorize(redirect_uri=uri)
    assert answer.status_code == 400 and "location" not in answer.headers
    assert "evil" not in answer.text


async def test_a_second_callback_parameter_is_refused(browser):
    await browser.register()
    answer = await browser.http.get(
        f"/authorize?response_type=code&client_id={browser.client_id}&redirect_uri={CALLBACK}"
        f"&redirect_uri=https://evil.example/&code_challenge={challenge()}"
        "&code_challenge_method=S256"
    )
    assert answer.status_code == 400


@pytest.mark.parametrize(
    "changes",
    [
        {"code_challenge": None, "code_challenge_method": None},
        {"code_challenge": None},
        {"code_challenge": "too-short"},
        {"code_challenge_method": None},  # means "plain"
        {"code_challenge_method": "plain", "code_challenge": VERIFIER},
        {"response_type": "token"},
        {"state": "s" * 5000},
    ],
)
async def test_without_pkce_s256_there_is_no_login_page(browser, changes):
    answer = await browser.authorize(**changes)
    assert answer.status_code == 302
    location = answer.headers["location"]
    assert location.startswith(CALLBACK + "?")
    query = parse_qs(urlsplit(location).query)
    assert query["error"][0] in ("invalid_request", "unsupported_response_type")
    assert "code" not in query


async def test_a_code_works_once_and_only_for_its_request(app, browser):
    other = Browser(app)
    await other.register()
    code = await browser.code(FIRST)
    # Another client cannot use it, nor use it up
    stolen = await other.exchange(code)
    assert stolen.json()["error"] == "invalid_grant"
    assert (await browser.exchange(code)).status_code == 200
    assert (await browser.exchange(code)).json()["error"] == "invalid_grant"

    for wrong in ({"code_verifier": "w" * 50}, {"redirect_uri": "https://evil.example/"}):
        code = await browser.code(FIRST)
        assert (await browser.exchange(code, **wrong)).status_code in (400, 401)
        assert (await browser.exchange(code)).json()["error"] == "invalid_grant"  # used up


@pytest.mark.parametrize(
    "verifier", ["", "preview", "v" * 42, "v" * 129, "v" * 42 + "+", "v" * 42 + " ", "ü" * 43]
)
async def test_a_malformed_verifier_is_refused_even_if_it_matches(browser, verifier):
    fields = await browser.open_page(code_challenge=challenge(verifier))
    answer = await browser.submit(fields, *FIRST)
    code = parse_qs(urlsplit(answer.headers["location"]).query)["code"][0]
    refused = await browser.exchange(code, code_verifier=verifier)
    assert refused.status_code == 400
    assert refused.json()["error"] in ("invalid_grant", "invalid_request")
    assert refused.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("verifier", ["v" * 43, "aZ09-._~" * 16])
async def test_the_shortest_and_the_longest_verifier_work(browser, verifier):
    fields = await browser.open_page(code_challenge=challenge(verifier))
    answer = await browser.submit(fields, *FIRST)
    code = parse_qs(urlsplit(answer.headers["location"]).query)["code"][0]
    assert (await browser.exchange(code, code_verifier=verifier)).status_code == 200


async def test_a_code_ends_after_a_minute(browser, monkeypatch):
    assert oauth.CODE_TTL <= 60
    monkeypatch.setattr(oauth, "CODE_TTL", 0.05)
    code = await browser.code(FIRST)
    await asyncio.sleep(0.1)
    assert (await browser.exchange(code)).json()["error"] == "invalid_grant"


async def test_a_refresh_token_belongs_to_its_client(app, browser):
    await browser.sign_in(FIRST)
    other = Browser(app)
    await other.register()
    other.tokens = browser.tokens
    assert (await other.refresh()).json()["error"] == "invalid_grant"
    assert (await browser.refresh(scope="claudeai")).status_code == 200


async def test_replaced_and_unknown_refresh_tokens_are_refused(browser, monkeypatch):
    await browser.sign_in(FIRST)
    assert (await browser.refresh()).status_code == 200
    later = time.time() + 120
    monkeypatch.setattr(time, "time", lambda: later)
    assert (await browser.refresh()).json()["error"] == "invalid_grant"
    assert (await browser.refresh(refresh_token="unknown")).json()["error"] == "invalid_grant"


@pytest.mark.parametrize("kind", ["access_token", "refresh_token"])
async def test_revoking_ends_the_sign_in(app, browser, kind):
    await browser.sign_in(FIRST)
    other = Browser(app)
    await other.register()
    for client_id, status in ((other.client_id, 200), (browser.client_id, 401)):
        answer = await browser.http.post(
            "/revoke", data={"token": browser.tokens[kind], "client_id": client_id}
        )
        assert answer.status_code == 200
        assert (await browser.rpc("tools/list")).status_code == status
    assert (await browser.refresh()).json()["error"] == "invalid_grant"


# --- The login page --------------------------------------------------------------------------


async def test_the_page_protects_itself(browser):
    await browser.open_page()
    headers = browser.page.headers
    policy = dict(
        part.strip().split(" ", 1) for part in headers["content-security-policy"].split(";")
    )
    assert policy["default-src"] == "'none'" and policy["frame-ancestors"] == "'none'"
    assert policy["base-uri"] == "'none'"
    assert {"'self'", "https://claude.ai"} <= set(policy["form-action"].split())
    assert "unsafe" not in headers["content-security-policy"]
    # Scripts and styles are allowed by their hash
    for tag, rule in (("script", "script-src"), ("style", "style-src")):
        (text,) = re.findall(rf"<{tag}>(.*?)</{tag}>", browser.page.text, re.S)
        digest = base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
        assert policy[rule] == f"'sha256-{digest}'"
    assert headers["cache-control"] == "no-store" and headers["referrer-policy"] == "no-referrer"
    assert headers["x-frame-options"] == "DENY" and headers["x-content-type-options"] == "nosniff"
    cookie = headers["set-cookie"]
    assert cookie.startswith("__Host-")
    for flag in ("Secure", "HttpOnly", "SameSite=lax", "Path=/"):
        assert flag.lower() in cookie.lower()
    assert "http://" not in browser.page.text and "https://" not in browser.page.text


async def test_the_page_says_what_was_agreed(browser):
    await browser.open_page()
    text = browser.page.text
    for part in (
        "Cookidoo mit Claude verbinden",
        "Melde dich mit deinem Cookidoo-Konto an. Dein Passwort wird nicht gespeichert.",
        ">E-Mail<",
        ">Passwort<",
        ">Verbinden<",
        "Wird verbunden …",
        'autocomplete="username"',
        'autocomplete="current-password"',
        '<html lang="de">',
        'name="viewport"',
    ):
        assert part in text
    assert 'role="alert"' not in text


async def test_failures_keep_the_email_but_not_the_password(browser, cookidoo):
    await browser.open_page()
    answer = await browser.submit(browser.fields(), FIRST[0], "wrong-password-0001")
    assert login_page.REFUSED in answer.text and 'role="alert"' in answer.text
    assert f'value="{FIRST[0]}"' in answer.text and "wrong-password" not in answer.text
    cookidoo.login_status = 503
    answer = await browser.submit(browser.fields(), *FIRST)
    assert login_page.UNAVAILABLE in answer.text and answer.status_code == 503
    cookidoo.login_status = 200
    assert (await browser.submit(browser.fields(), *FIRST)).status_code == 303


async def test_what_was_typed_is_escaped(browser):
    evil = '"><script>alert(1)</script>@example.com'
    answer = await browser.submit(await browser.open_page(state=evil), evil, "x")
    assert "<script>alert" not in answer.text and "&lt;script&gt;alert" in answer.text


async def test_not_allowed_looks_like_a_wrong_password(app, cookidoo):
    answers = []
    for email in (STRANGER, FIRST[0]):
        browser = Browser(app)
        answer = await browser.submit(await browser.open_page(), email, "wrong-password-0001")
        text = answer.text.replace(email, "EMAIL")
        for value in browser.fields().values():
            text = text.replace(value, "FIELD")
        headers = {k: v for k, v in answer.headers.items() if k not in ("content-length",)}
        headers["set-cookie"] = re.sub(r"=[\w-]{43};", "=X;", headers["set-cookie"])
        answers.append((answer.status_code, text, headers))
        if email == STRANGER:
            assert cookidoo.requests == []
    assert answers[0] == answers[1] and login_page.REFUSED in answers[0][1]


@pytest.mark.parametrize("space", [" ", "\t", "\r\n", "\u00a0", "\u2003"])
async def test_space_inside_an_address_is_not_ignored(browser, cookidoo, space):
    fields = await browser.open_page()
    spelled = FIRST[0].replace("@", f"{space}@")
    for _ in range(6):  # a different address: it does not use up the attempts of the real one
        answer = await browser.submit(fields, spelled, FIRST[1])
    assert answer.status_code == 429 and cookidoo.requests == []
    answer = await browser.submit(fields, FIRST[0].replace(".", f"{space}."), FIRST[1])
    assert answer.status_code == 403 and login_page.REFUSED in answer.text
    assert cookidoo.requests == []
    answer = await browser.submit(fields, f"{space}{FIRST[0]}{space}", FIRST[1])
    assert answer.status_code == 303


async def test_a_refusal_takes_a_minimum_time(browser, monkeypatch):
    fields = await browser.open_page()
    monkeypatch.setattr(oauth, "MIN_ANSWER", 0.3)
    for email in (STRANGER, FIRST[0]):
        start = time.monotonic()
        await browser.submit(fields, email, "wrong-password-0001")
        assert 0.29 < time.monotonic() - start < 0.6


@pytest.mark.parametrize("email", [STRANGER, FIRST[0]])
async def test_too_many_failures_lock_the_address(browser, cookidoo, email, monkeypatch):
    fields = await browser.open_page()
    for n in range(5):
        spelled = email.upper() if n % 2 else f" {email} "
        answer = await browser.submit(fields, spelled, f"wrong-password-{n}")
        assert login_page.REFUSED in answer.text
    asked = len(cookidoo.requests)
    answer = await browser.submit(fields, email, FIRST[1])
    assert answer.status_code == 429 and login_page.TOO_MANY in answer.text
    assert len(cookidoo.requests) == asked
    # Someone else can still sign in, and the lock ends
    assert (await browser.submit(await browser.open_page(), *SECOND)).status_code == 303
    monkeypatch.setattr(login_attempts, "WINDOW", 0)
    answer = await browser.submit(fields, email, FIRST[1])
    assert answer.status_code == (303 if email == FIRST[0] else 403)


async def test_failures_do_not_end_existing_access(browser):
    await browser.sign_in(FIRST)
    fields = await browser.open_page()
    for n in range(6):
        await browser.submit(fields, FIRST[0], f"wrong-password-{n}")
    assert "Apples" in await browser.call("get_shopping_list")


async def test_parallel_attempts_do_not_get_around_the_limit(app, cookidoo):
    browsers = [Browser(app) for _ in range(12)]
    pages = [await b.open_page() for b in browsers]
    answers = await asyncio.gather(
        *(
            b.submit(p, FIRST[0], f"wrong-password-{n}")
            for n, (b, p) in enumerate(zip(browsers, pages, strict=True))
        )
    )
    assert sorted(a.status_code for a in answers) == [403] * 5 + [429] * 7
    assert cookidoo.count("/login-srv/login") == 5


async def test_a_flood_of_logins_is_turned_away(app, browser, cookidoo, monkeypatch):
    monkeypatch.setattr(oauth, "MAX_RUNNING", 4)
    monkeypatch.setattr(oauth, "MIN_ANSWER", 0.5)
    await browser.sign_in(FIRST)
    # Two of the four wait for an earlier form of the same page
    pages = [await browser.open_page() for _ in range(2)]
    flood = [
        asyncio.create_task(Browser.submit(browser, p, f"flood-{n}@example.com", "x"))
        for n, p in enumerate(pages * 2)
    ]
    await asyncio.sleep(0.1)
    late = await browser.open_page()
    asked, start = len(cookidoo.requests), time.monotonic()
    for email in (STRANGER, SECOND[0]):  # whoever it is
        answer = await browser.submit(late, email, SECOND[1])
        assert answer.status_code == 429 and login_page.TOO_MANY in answer.text
    assert time.monotonic() - start < 0.3 and len(cookidoo.requests) == asked
    # People who are signed in notice nothing
    assert "Apples" in await browser.call("get_shopping_list")
    assert (await browser.refresh()).status_code == 200
    assert {(await task).status_code for task in flood} == {403}
    assert (await browser.submit(late, *SECOND)).status_code == 303


async def test_a_login_left_alone_still_takes_its_place(app, browser, monkeypatch):
    """A browser that goes away does not make room: its login is still running."""
    monkeypatch.setattr(oauth, "MAX_RUNNING", 1)
    monkeypatch.setattr(oauth, "MIN_ANSWER", 0.3)
    fields, other = await browser.open_page(), await browser.open_page()
    gone = asyncio.create_task(browser.submit(fields, STRANGER, "x"))
    await asyncio.sleep(0.1)
    gone.cancel()
    await asyncio.wait([gone])
    assert (await browser.submit(other, *FIRST)).status_code == 429
    await asyncio.sleep(0.3)
    assert (await browser.submit(other, *FIRST)).status_code == 303


async def test_finished_logins_are_forgotten_with_their_page(config, cookidoo, mode, monkeypatch):
    monkeypatch.setattr(oauth, "REQUEST_TTL", 1)
    server = accounts_mode.create_server(config)
    async with serving(config, server) as app:
        browser = Browser(app)
        assert (await browser.submit(await browser.open_page(), *FIRST)).status_code == 303
        assert len(server.auth._attempts) == 1
        await asyncio.sleep(1.1)  # without another login that would clean up
        assert server.auth._attempts == {}


async def test_an_outage_is_not_a_failed_attempt(browser, cookidoo):
    cookidoo.login_status = 503
    fields = await browser.open_page()
    for _ in range(7):
        assert (await browser.submit(fields, *FIRST)).status_code == 503
    cookidoo.login_status = 200
    assert (await browser.submit(fields, *FIRST)).status_code == 303


async def test_submitting_twice_signs_in_once(browser, cookidoo):
    fields = await browser.open_page()
    first, second = await asyncio.gather(*(browser.submit(fields, *FIRST) for _ in range(2)))
    third = await browser.submit(fields, *FIRST)
    assert first.status_code == 303
    assert first.headers["location"] == second.headers["location"] == third.headers["location"]
    assert cookidoo.count("/login-srv/login") == 1
    # The request is done: it cannot be used for another login
    answer = await browser.submit(fields, *SECOND)
    assert answer.status_code == 400 and login_page.EXPIRED in answer.text
    assert cookidoo.count("/login-srv/login") == 1


async def test_a_corrected_password_is_not_answered_with_the_first_result(browser, cookidoo):
    fields = await browser.open_page()
    wrong, right = await asyncio.gather(
        browser.submit(fields, FIRST[0], "wrong-password-0001"), browser.submit(fields, *FIRST)
    )
    assert (wrong.status_code, right.status_code) == (403, 303)


async def test_an_expired_request_is_explained(browser, monkeypatch):
    fields = await browser.open_page()
    later = time.time() + oauth.REQUEST_TTL + 1
    monkeypatch.setattr(time, "time", lambda: later)
    pages = [
        await browser.http.get("/login", params={"request": fields["request"]}),
        await browser.http.get("/login"),
        await browser.http.get("/login", params={"request": "nonsense"}),
        await browser.submit(fields, *FIRST),
    ]
    for page in pages:
        assert page.status_code == 400 and login_page.EXPIRED in page.text
        assert "<form" not in page.text and page.headers["cache-control"] == "no-store"


async def test_the_page_outlives_the_lock(browser):
    assert oauth.REQUEST_TTL > login_attempts.WINDOW


async def test_a_form_from_elsewhere_is_refused(app, browser, cookidoo):
    fields = await browser.open_page()
    attacker = Browser(app)
    theirs = await attacker.open_page()
    for sent in (theirs, {**fields, "csrf": "x"}, {**fields, "csrf": ""}, {}):
        assert (await browser.submit(sent, *FIRST)).status_code == 400
    # Without the cookie of the browser that opened the page
    assert (await attacker.submit(fields, *FIRST)).status_code == 400
    for origin in ("https://evil.example", "https://claude.ai", "http://cookidoo.example.com"):
        answer = await browser.submit(fields, *FIRST, headers={"origin": origin})
        assert answer.status_code == 403
    assert cookidoo.requests == []
    # Referrer-Policy: no-referrer makes browsers send "null" for the page's own form
    answer = await browser.submit(fields, *FIRST, headers={"origin": "null"})
    assert answer.status_code == 303


async def test_two_open_pages_work_side_by_side(browser):
    one, two = await browser.open_page(), await browser.open_page()
    assert (await browser.submit(one, *FIRST)).status_code == 303
    assert (await browser.submit(two, *FIRST)).status_code == 303


async def test_large_and_odd_forms_are_refused(browser, cookidoo):
    fields = await browser.open_page()
    assert (await browser.submit(fields, "a" * 20_000, "x")).status_code == 413
    answer = await browser.submit(fields, "", "")
    assert answer.status_code == 403 and login_page.REFUSED in answer.text
    many = "&".join(f"f{n}=1" for n in range(100))
    headers = {"content-type": "application/x-www-form-urlencoded"}
    assert (await browser.http.post("/login", content=many, headers=headers)).status_code == 400
    assert cookidoo.requests == []


# --- Around the server -----------------------------------------------------------------------


async def test_other_hosts_and_origins_are_refused(browser):
    await browser.sign_in(FIRST)
    for host in ("evil.example", "127.0.0.1", "cookidoo.example.com.evil.example", ""):
        assert (await browser.rpc("tools/list", host=host)).status_code == 421
    assert (await browser.rpc("tools/list", host="cookidoo.example.com:443")).status_code == 200
    for origin in ("https://evil.example", "null", "http://cookidoo.example.com"):
        assert (await browser.rpc("tools/list", origin=origin)).status_code == 403
    for origin in (URL, "https://claude.ai"):
        assert (await browser.rpc("tools/list", origin=origin)).status_code == 200


async def test_forwarded_headers_change_nothing(browser):
    forwarded = {
        "x-forwarded-host": "evil.example",
        "x-forwarded-proto": "http",
        "forwarded": "host=evil.example;proto=http",
    }
    answer = await browser.rpc("tools/list", **forwarded)
    assert "evil" not in str(answer.headers) and f'"{URL}/' in answer.headers["www-authenticate"]
    metadata = await browser.http.get("/.well-known/oauth-authorization-server", headers=forwarded)
    assert "evil" not in metadata.text and "http://" not in metadata.text


async def test_redirects_stay_on_https(app):
    http = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://cookidoo.example.com"
    )
    answer = await http.post("/mcp/")
    assert answer.status_code == 307 and answer.headers["location"] == f"{URL}/mcp"


async def test_health_and_unknown_paths(browser):
    answer = await browser.http.get("/health", headers={"host": "127.0.0.1:8000"})
    assert answer.status_code == 200 and answer.json() == {"status": "ok"}
    for path in ("/", "/admin", "/.env", "/login/x", "/docs", "/mcp/x"):
        assert (await browser.http.get(path)).status_code == 404


async def test_websockets_are_refused(app):
    sent = []

    async def send(message):
        sent.append(message)

    await app({"type": "websocket", "path": "/mcp", "headers": []}, None, send)
    assert sent == [{"type": "websocket.close", "code": 1008}]


async def test_access_that_ends_between_check_and_request_is_a_401(browser, monkeypatch):
    await browser.sign_in(FIRST)

    def ended(*args):
        raise accounts_module.SignInRequired

    monkeypatch.setattr(accounts_module.Accounts, "open", ended)
    answer = await browser.rpc("tools/list")
    assert answer.status_code == 401 and "resource_metadata" in answer.headers["www-authenticate"]


def test_a_damaged_key_stops_the_start(config, mode):
    config.data_dir.mkdir()
    (config.data_dir / "server.key").write_bytes(b"short")
    with pytest.raises(ValueError, match="damaged"):
        accounts_mode.create_server(config)


# --- Tools -----------------------------------------------------------------------------------


async def test_every_tool_but_the_photo_upload(browser, cookidoo):
    await browser.sign_in(FIRST)
    tools = (await browser.result("tools/list"))["result"]["tools"]
    everything = {t.name for t in await server.mcp.list_tools()}
    assert IMAGE_TOOL in everything
    assert {t["name"] for t in tools} == everything - {IMAGE_TOOL}
    asked = len(cookidoo.requests)
    answer = await browser.result(
        "tools/call", {"name": IMAGE_TOOL, "arguments": {"recipe_id": "x", "image_path": "/x"}}
    )
    assert "Unknown tool" in json.dumps(answer)
    assert len(cookidoo.requests) == asked


async def test_tool_texts_fit_the_mode(browser):
    await browser.sign_in(FIRST)
    text = json.dumps((await browser.result("tools/list"))["result"])
    for word in ("COOKIDOO_", ".env", "environment", IMAGE_TOOL):
        assert word not in text
    prompts = (await browser.result("prompts/list"))["result"]["prompts"]
    assert [p["name"] for p in prompts] == ["create_thermomix_recipe"]


async def test_answers_do_not_tell_what_others_entered_or_who_is_allowed(app, monkeypatch):
    """What someone sends comes back in an error. It must look the same whoever else uses it."""
    monkeypatch.setattr(security, "_secrets", set())
    for address in (FIRST[0], SECOND[0]):  # as accounts_mode.run() does
        security.register_secret(address)
    first = Browser(app)
    await first.sign_in(FIRST)

    async def echo(value: str) -> str:
        recipe = json.dumps({"name": "x", "ingredients": ["a"], "steps": ["b"], "servings": value})
        return await first.call("upload_custom_recipe", recipe_json=recipe)

    with security.masked("password-of-another"):
        for value in (SECOND[0], STRANGER, "password-of-another", "password-of-nobody"):
            assert value in await echo(value)
            assert ("***" in security.redact_log(value)) == (
                value in (SECOND[0], "password-of-another")
            )
    # Their own values and the general patterns are still masked
    assert FIRST[0] not in await echo(FIRST[0])
    token = first.tokens["access_token"]
    assert token.partition(".")[2] not in await echo(token)
    assert "abcdef0123" not in await echo("Bearer abcdef0123")


# --- What is left behind ---------------------------------------------------------------------


async def test_no_secret_in_the_data_folder_or_the_logs(config, app, cookidoo, every_log):
    cookidoo.expires_in = 60
    secret, first, second = [FIRST[1], SECOND[1], "wrong-password-0009"], Browser(app), Browser(app)
    for browser, person in ((first, FIRST), (second, SECOND)):
        code = await browser.code(person)
        browser.tokens = (await browser.exchange(code)).json()
        secret += [code, browser.tokens["access_token"], browser.tokens["refresh_token"]]
        await browser.call("get_shopping_list")
        await browser.call("connect_to_cookidoo")
        browser.tokens = (await browser.refresh()).json()
        secret += [browser.tokens["access_token"], browser.tokens["refresh_token"]]
        await browser.call("get_shopping_list")
        await browser.submit(await browser.open_page(), person[0], "wrong-password-0009")
    await first.submit(await first.open_page(), STRANGER, "wrong-password-0009")
    cookidoo.token_answer = (400, '{"error": "invalid_grant"}')
    assert (await first.rpc("tools/list")).status_code == 401
    secret += [t.partition(".")[2] for t in secret if "." in t] + cookidoo.issued

    logs = "\n".join(every_log)
    assert "Response from" in logs
    stored = "\n".join(
        p.name + p.read_text(encoding="latin-1") for p in config.data_dir.rglob("*") if p.is_file()
    )
    assert "generations" in stored
    for place in (logs, stored):
        found = [v for v in secret for form in forms(v) if form in place]
        found += [e for e in (FIRST[0], SECOND[0], STRANGER) for form in forms(e) if form in place]
        assert not found
