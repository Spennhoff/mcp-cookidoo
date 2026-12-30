"""
Several people on one server: each call runs in its own Cookidoo account. The real
cookidoo-api talks to a local Cookidoo stand-in (tests/fake_cookidoo.py).
"""

import asyncio
import base64
import json
import logging
import os
import re
import time
from contextlib import asynccontextmanager

import httpx
import pytest
from aiohttp import web
from cookidoo_api import CookidooLocalizationConfig
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastmcp import Client
from fastmcp.exceptions import ToolError
from starlette.middleware import Middleware

import accounts as accounts_module
import cookidoo_service
import security
import server
from account_store import DAY, MAX_IDLE
from accounts import Accounts, CookidooUnavailable, LoginRefused, SignInRequired
from tests.conftest import run
from tests.fake_cookidoo import Account, CookidooServer

FIRST = ("first.person@example.com", "first-password-0001")
SECOND = ("second.person@example.com", "second-password-0002")
CLIENT = "client-0001"
TOKENS = {"access_token": "at-unknown-0001", "refresh_token": "rt-unknown-0001"}


@pytest.fixture
async def cookidoo(offline, monkeypatch):
    fake = CookidooServer(
        Account(*FIRST, item="Apples of the first", modes=("dough", "turbo")),
        Account(*SECOND, item="Pears of the second", modes=("blend", "warm_up")),
    )
    await fake.start()
    monkeypatch.setattr("cookidoo_api.cookidoo.CIAM_BASE_URL", fake.url)
    monkeypatch.setattr("cookidoo_api.cookidoo.CIAM_LOGIN_SRV_URL", f"{fake.url}/login-srv/login")
    monkeypatch.setattr(
        "cookidoo_api.cookidoo.OIDC_DISCOVERY_URL", f"{fake.url}/.well-known/openid-configuration"
    )

    async def site(country, language):
        assert (country, language) == ("de", "de-DE")
        return [CookidooLocalizationConfig("de", "de-DE", f"{fake.url}/foundation/de-DE")]

    monkeypatch.setattr(cookidoo_service, "get_localization_options", site)
    yield fake
    if fake.gate:
        fake.gate.set()
    await fake.server.close()


@pytest.fixture
def mode(monkeypatch):
    """The server in the mode for several accounts; no account of its own to fall back to."""
    monkeypatch.setattr(server, "_accounts_mode", False)
    monkeypatch.setattr(server, "_cookidoo_service", None)
    monkeypatch.setenv("COOKIDOO_EMAIL", "owner@example.com")
    monkeypatch.setenv("COOKIDOO_PASSWORD", "owner-password-0001")
    server.use_accounts()


@pytest.fixture
async def accounts(tmp_path, cookidoo, mode, monkeypatch):
    monkeypatch.setattr(accounts_module, "OUTAGE_PAUSE", 0)
    result = Accounts(tmp_path / "data", [FIRST[0], SECOND[0]])
    yield result
    await result.close()
    assert not security._scoped, "secrets stay registered after the calls"


async def sign_in(accounts, person):
    return accounts.create(await accounts.log_in(*person), CLIENT)


async def call(accounts, token, tool, **args):
    async with accounts.open(token):
        return await run(tool, **args)


def expire(fake: CookidooServer) -> None:
    """Logins from here on give an access token that is due for renewal at once."""
    fake.expires_in = 60


# --- Two people ------------------------------------------------------------------------------


async def test_parallel_calls_see_only_their_own_account(accounts, cookidoo):
    first, second = await sign_in(accounts, FIRST), await sign_in(accounts, SECOND)
    results = await asyncio.gather(
        *(
            call(accounts, grant.access_token, "get_shopping_list")
            for _ in range(5)
            for grant in (first, second)
        )
    )
    for mine, theirs in zip(results[::2], results[1::2], strict=True):
        assert "Apples of the first" in mine and "Pears" not in mine
        assert "Pears of the second" in theirs and "Apples" not in theirs


async def test_mode_catalogs_are_cached_per_person(accounts, cookidoo):
    first, second = await sign_in(accounts, FIRST), await sign_in(accounts, SECOND)

    async def modes():
        texts = await asyncio.gather(
            *(
                call(accounts, g.access_token, "get_thermomix_modes", device="TM7")
                for g in (first, second)
            )
        )
        return [set(re.findall(r"^- (\w+): ", text, re.M)) for text in texts]

    expected = [{"dough", "turbo"}, {"blend", "warm_up"}]
    assert await modes() == expected
    pages = len([r for r in cookidoo.requests if "/edit/" in r])
    assert await modes() == expected  # now from the cache
    assert len([r for r in cookidoo.requests if "/edit/" in r]) == pages == 2


async def test_endpoint_paths_are_cached(accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    await call(accounts, grant.access_token, "get_shopping_list")
    lookups = len([r for r in cookidoo.requests if r.endswith("/.well-known/home")])
    await call(accounts, grant.access_token, "get_shopping_list")
    assert len([r for r in cookidoo.requests if r.endswith("/.well-known/home")]) == lookups > 0


async def test_caches_are_limited_and_expire(accounts, cookidoo, monkeypatch):
    monkeypatch.setattr(accounts_module, "MAX_CACHES", 1)
    first, second = await sign_in(accounts, FIRST), await sign_in(accounts, SECOND)
    for grant in (first, second):
        await call(accounts, grant.access_token, "get_shopping_list")
    assert len(accounts._caches) == 1
    (cache,) = accounts._caches.values()
    monkeypatch.setattr(accounts_module, "CACHE_TTL", -1)
    async with accounts.open(second.access_token):
        assert cache not in accounts._caches.values()


@asynccontextmanager
async def http_client(accounts):
    """The server over HTTP, with the least a sign-in layer has to do around a request."""

    class SignIns:
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] != "http":
                return await self.app(scope, receive, send)
            headers = dict(scope["headers"])
            token = headers.get(b"authorization", b"").decode().removeprefix("Bearer ")
            async with accounts.open(token):
                await self.app(scope, receive, send)

    app = server.mcp.http_app(middleware=[Middleware(SignIns)], stateless_http=True)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
        ) as client:
            yield client


async def test_parallel_http_requests_run_in_their_own_account(accounts, cookidoo):
    first, second = await sign_in(accounts, FIRST), await sign_in(accounts, SECOND)
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "get_shopping_list", "arguments": {}},
    }
    async with http_client(accounts) as client:
        answers = await asyncio.gather(
            *(
                client.post(
                    "/mcp",
                    json=message,
                    headers={
                        "accept": "application/json, text/event-stream",
                        "authorization": f"Bearer {grant.access_token}",
                    },
                )
                for _ in range(3)
                for grant in (first, second)
            )
        )
    for i, answer in enumerate(answers):
        mine, other = ("Apples", "Pears") if i % 2 == 0 else ("Pears", "Apples")
        assert mine in answer.text and other not in answer.text


async def test_without_a_person_every_tool_fails(mode, monkeypatch):
    """Never the account from the environment, not even for the offline checks."""
    monkeypatch.setattr(cookidoo_service, "load_dotenv", lambda: None)
    for tool, args in (
        ("get_shopping_list", {}),
        ("connect_to_cookidoo", {}),
        ("get_thermomix_modes", {}),
        (
            "generate_recipe_structure",
            {
                "name": "Soup",
                "ingredients": ["water"],
                "steps": ["boil"],
                "servings": 1,
                "prep_time": 1,
                "total_time": 1,
            },
        ),
    ):
        with pytest.raises(ToolError, match="[Ss]ign in"):
            await run(tool, **args)
    assert server._cookidoo_service is None


async def test_the_own_account_is_not_used_even_if_connected(mode, fake):
    with pytest.raises(ToolError, match="[Ss]ign in"):
        await run("get_shopping_list")
    assert fake.calls == []


async def test_nothing_of_a_call_is_left_afterwards(accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    async with accounts.open(grant.access_token) as service:
        session = service._session
        await service.get_shopping_list()
    assert session.closed and service._session is None and service._api_client is None
    with pytest.raises(SignInRequired):
        await service.get_shopping_list()
    with pytest.raises(ToolError, match="[Ss]ign in"):
        await run("get_shopping_list")


async def test_connect_checks_the_account_and_does_not_show_the_email(accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    text = await call(accounts, grant.access_token, "connect_to_cookidoo")
    assert text.startswith("Connected to ") and FIRST[0] not in text
    assert cookidoo.count("/community/profile/de-DE") == 1
    assert cookidoo.count("/login-srv/login") == 1  # no second login: there is no password


# --- Signing in ------------------------------------------------------------------------------


async def test_unknown_people_do_not_reach_cookidoo(accounts, cookidoo):
    with pytest.raises(LoginRefused) as unknown:
        await accounts.log_in("stranger@example.com", "whatever-0001")
    assert cookidoo.requests == []
    with pytest.raises(LoginRefused) as wrong:
        await accounts.log_in(FIRST[0], "wrong-password-0001")
    assert str(unknown.value) == str(wrong.value)


@pytest.mark.parametrize("status", [403, 429, 500, 503])
async def test_a_login_cookidoo_cannot_take_is_not_a_wrong_password(accounts, cookidoo, status):
    cookidoo.login_status = status
    with pytest.raises(CookidooUnavailable):
        await accounts.log_in(*FIRST)


async def test_login_while_cookidoo_is_down(accounts, cookidoo):
    await cookidoo.server.close()
    with pytest.raises(CookidooUnavailable, match="connection failed"):
        await accounts.log_in(*FIRST)


async def test_email_case_and_spaces_do_not_matter(tmp_path, cookidoo, mode):
    accounts = Accounts(tmp_path, [f"  {FIRST[0].upper()} "])
    assert accounts.is_allowed(f" {FIRST[0].title()}") and not accounts.is_allowed(SECOND[0])
    grant = await sign_in(accounts, FIRST)
    assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")


async def test_a_person_taken_off_the_list_is_refused(tmp_path, accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    after_restart = Accounts(tmp_path / "data", [SECOND[0]])
    errors = []
    for attempt in (
        lambda: after_restart.authorize(grant.access_token),
        lambda: call(after_restart, grant.access_token, "get_shopping_list"),
        lambda: asyncio.to_thread(after_restart.renew, grant.refresh_token),
        lambda: asyncio.to_thread(after_restart.check_refresh, grant.refresh_token),
        lambda: after_restart.authorize("0" * 32 + "." + "A" * 43),  # simply invalid
    ):
        with pytest.raises(SignInRequired) as error:
            await attempt()
        errors.append(str(error.value))
    assert len(set(errors)) == 1


async def test_authorize_names_the_client(accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    info = await accounts.authorize(grant.access_token)
    assert info.client_id == CLIENT and info.expires_at > time.time()
    assert accounts.check_refresh(grant.refresh_token).client_id == CLIENT


async def test_renewed_access_works_and_revoked_does_not(tmp_path, accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    new = accounts.renew(grant.refresh_token)
    assert "Apples" in await call(accounts, new.access_token, "get_shopping_list")
    accounts.revoke("not-a-token")
    accounts.revoke(new.refresh_token)
    for token in (new.access_token, grant.access_token):
        with pytest.raises(SignInRequired):
            await accounts.authorize(token)
    assert list((tmp_path / "data").rglob("*.json")) == []


async def test_a_restart_keeps_everyone_signed_in(tmp_path, accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    await accounts.close()
    restarted = Accounts(tmp_path / "data", [FIRST[0]])
    assert "Apples" in await call(restarted, grant.access_token, "get_shopping_list")
    assert cookidoo.count("/login-srv/login") == 1


# --- Renewing the Cookidoo token -------------------------------------------------------------


async def test_parallel_calls_renew_once(accounts, cookidoo):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.expires_in = 43200
    results = await asyncio.gather(
        *(call(accounts, grant.access_token, "get_shopping_list") for _ in range(4))
    )
    assert all("Apples" in r for r in results) and cookidoo.renewals == 1
    assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")
    assert cookidoo.renewals == 1


async def test_every_renewal_uses_the_newest_token(accounts, cookidoo):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    for n in range(1, 4):
        await accounts.authorize(grant.access_token)
        assert cookidoo.renewals == n


async def test_a_renewal_survives_the_call_being_cancelled(accounts, cookidoo):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.expires_in, cookidoo.gate = 43200, asyncio.Event()
    waiting = asyncio.create_task(call(accounts, grant.access_token, "get_shopping_list"))
    await cookidoo.renewing.wait()
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    cookidoo.gate.set()
    await accounts.close()  # waits for the renewal, as when the server stops
    assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")
    assert cookidoo.renewals == 1


async def test_the_new_token_is_stored_before_it_is_used(tmp_path, accounts, cookidoo):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.expires_in = 43200
    async with accounts.open(grant.access_token):  # no request to the API yet
        other = Accounts(tmp_path / "data", [FIRST[0]])
        assert "Apples" in await call(other, grant.access_token, "get_shopping_list")
    assert cookidoo.renewals == 1


async def test_renewing_the_access_during_a_renewal_loses_nothing(accounts, cookidoo):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.expires_in, cookidoo.gate = 43200, asyncio.Event()
    waiting = asyncio.create_task(accounts.authorize(grant.access_token))
    await cookidoo.renewing.wait()
    new = accounts.renew(grant.refresh_token)
    cookidoo.gate.set()
    await waiting
    assert "Apples" in await call(accounts, new.access_token, "get_shopping_list")
    assert accounts.renew(new.refresh_token)
    assert cookidoo.renewals == 1


async def test_signing_out_during_a_renewal_stays_signed_out(tmp_path, accounts, cookidoo):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.gate = asyncio.Event()
    waiting = asyncio.create_task(accounts.authorize(grant.access_token))
    await cookidoo.renewing.wait()
    accounts.revoke(grant.access_token)
    cookidoo.gate.set()
    with pytest.raises(SignInRequired):
        await waiting
    assert list((tmp_path / "data").rglob("*.json")) == []


async def test_a_full_disk_is_noticed_before_the_token_is_spent(accounts, cookidoo, monkeypatch):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    with monkeypatch.context() as m:
        m.setattr(accounts._store, "save", lambda entry: (_ for _ in ()).throw(OSError("full")))
        with pytest.raises(ToolError, match="not available"):
            await call(accounts, grant.access_token, "get_shopping_list")
        assert cookidoo.renewals == 0
    assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")


async def test_a_token_refused_early_is_renewed_within_the_call(accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    cookidoo.access.clear()  # e.g. the password was changed, or Cookidoo dropped the token
    assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")
    assert cookidoo.renewals == 1


async def test_parallel_requests_refused_early_renew_once(accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    cookidoo.access.clear()
    async with accounts.open(grant.access_token) as service:
        await asyncio.gather(*(service.get_shopping_list() for _ in range(4)))
    assert cookidoo.renewals == 1


async def test_an_endpoint_that_always_refuses_is_asked_twice(accounts, cookidoo, monkeypatch):
    grant = await sign_in(accounts, FIRST)
    monkeypatch.setattr(cookidoo, "_issue", lambda account: web.json_response(TOKENS))
    cookidoo.access.clear()
    with pytest.raises(ToolError, match="Failed to get"):
        await call(accounts, grant.access_token, "get_shopping_list")
    assert cookidoo.renewals == 1 and cookidoo.count("/shopping/de-DE") == 2
    await accounts.authorize(grant.access_token)  # still signed in


async def test_a_renewal_answer_without_details_is_accepted(accounts, cookidoo, monkeypatch):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.token_answer = (200, '{"access_token": "at-lenient-0001", "expires_in": "soon"}')
    cookidoo.access["at-lenient-0001"] = cookidoo.accounts[FIRST[0]]
    for _ in range(2):
        assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")
    assert cookidoo.renewals == 1


async def test_a_sign_in_revoked_at_cookidoo_ends_within_the_call(accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    cookidoo.access.clear()
    cookidoo.refresh.clear()
    with pytest.raises(ToolError, match="[Ss]ign in"):
        await call(accounts, grant.access_token, "get_shopping_list")
    with pytest.raises(SignInRequired):
        await accounts.authorize(grant.access_token)


# --- Refused or not available ----------------------------------------------------------------


@pytest.mark.parametrize(
    "answer",
    [
        (400, '{"error": "invalid_grant"}'),
        (401, '{"error": "invalid_grant"}'),
        (401, '{"error": "token_inactive"}'),
    ],
)
async def test_a_refused_renewal_needs_a_new_sign_in(
    tmp_path, accounts, cookidoo, caplog, answer, monkeypatch
):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    entry_id = grant.access_token.partition(".")[0]
    cookidoo.token_answer = answer
    later = time.time() + 40.5 * DAY
    grant_later = accounts.renew(grant.refresh_token)  # the access itself is still fine
    monkeypatch.setattr(time, "time", lambda: later)
    grant_later = accounts.renew(grant_later.refresh_token)
    with caplog.at_level(logging.INFO, logger="cookidoo_mcp"):
        with pytest.raises(SignInRequired):
            await accounts.authorize(grant_later.access_token)
    lines = [r.getMessage() for r in caplog.records if "refused" in r.getMessage()]
    assert len(lines) == 1 and "40 day" in lines[0]
    assert entry_id not in caplog.text and FIRST[0] not in caplog.text
    # Neither token works any more, and Cookidoo is not asked again
    for attempt in (accounts.check_refresh, accounts.renew):
        with pytest.raises(SignInRequired):
            attempt(grant_later.refresh_token)
    with pytest.raises(SignInRequired):
        await accounts.authorize(grant_later.access_token)
    assert cookidoo.renewals == 1
    assert list((tmp_path / "data").rglob("*.json")) == []


@pytest.mark.parametrize(
    "answer",
    [
        (500, ""),
        (502, "<html>bad gateway</html>"),
        (503, '{"error": "invalid_grant"}'),  # a 5xx is never a refusal
        (429, '{"error": "too_many_requests"}'),
        (403, "<html>Just a moment...</html>"),
        (400, '{"error": "invalid_request"}'),
        (400, "<html></html>"),
        (400, "[]"),
        (401, '{"error": "invalid_client"}'),
        (302, ""),
        (200, "<html>maintenance</html>"),
        (200, '{"access_token": ""}'),
    ],
)
async def test_an_outage_keeps_the_sign_in(accounts, cookidoo, answer):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.expires_in, cookidoo.token_answer = 43200, answer
    assert (await accounts.authorize(grant.access_token)).client_id == CLIENT  # no 401
    with pytest.raises(ToolError, match="Cookidoo is not available") as error:
        await call(accounts, grant.access_token, "get_shopping_list")
    assert "stays valid" in str(error.value)
    cookidoo.token_answer = None
    assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")


async def test_a_timeout_keeps_the_sign_in(accounts, cookidoo, monkeypatch):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    monkeypatch.setattr(accounts_module, "RENEW_TIMEOUT", 0.05)
    cookidoo.gate = asyncio.Event()
    cookidoo.token_answer = (503, "")  # what arrives after the timeout does not count
    with pytest.raises(ToolError, match="Cookidoo is not available.*in time"):
        await call(accounts, grant.access_token, "get_shopping_list")
    cookidoo.gate, cookidoo.token_answer, cookidoo.expires_in = None, None, 43200
    assert "Apples" in await call(accounts, grant.access_token, "get_shopping_list")


async def test_one_request_waits_for_an_outage_only_once(accounts, cookidoo, monkeypatch):
    monkeypatch.setattr(accounts_module, "OUTAGE_PAUSE", 5)
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    cookidoo.token_answer = (503, "")
    await accounts.authorize(grant.access_token)
    with pytest.raises(ToolError, match="Cookidoo is not available.*status 503"):
        await call(accounts, grant.access_token, "get_shopping_list")
    assert cookidoo.renewals == 1


async def test_an_unreachable_cookidoo_keeps_the_sign_in(tmp_path, accounts, cookidoo):
    expire(cookidoo)
    grant = await sign_in(accounts, FIRST)
    await cookidoo.server.close()
    with pytest.raises(ToolError, match="Cookidoo is not available"):
        await call(accounts, grant.access_token, "get_shopping_list")
    assert len(list((tmp_path / "data").rglob("*.json"))) == 1
    # Listing the tools still works: only calls that need Cookidoo report the outage
    async with accounts.open(grant.access_token), Client(server.mcp) as client:
        assert await client.list_tools()


async def test_unused_sign_ins_end_after_180_days(tmp_path, accounts, cookidoo, monkeypatch):
    await sign_in(accounts, FIRST)
    later = time.time() + MAX_IDLE + 1
    monkeypatch.setattr(time, "time", lambda: later)
    Accounts(tmp_path / "data", [FIRST[0]])  # cleans up when the server starts
    assert list((tmp_path / "data").rglob("*.json")) == []


async def test_a_running_server_cleans_up_once_a_day(tmp_path, accounts, cookidoo, monkeypatch):
    await sign_in(accounts, FIRST)
    start = time.time()
    monkeypatch.setattr(time, "time", lambda: start + MAX_IDLE + 1)
    await sign_in(accounts, SECOND)
    assert len(list((tmp_path / "data").rglob("*.json"))) == 1


async def test_an_unreadable_folder_is_an_outage_not_a_sign_out(accounts, cookidoo, monkeypatch):
    grant = await sign_in(accounts, FIRST)

    def broken(*args, **kwargs):
        raise OSError("too many open files")

    monkeypatch.setattr(accounts._store, "find", broken)
    for attempt in (accounts.check_refresh, accounts.renew):
        with pytest.raises(CookidooUnavailable):
            attempt(grant.refresh_token)
    with pytest.raises(CookidooUnavailable):
        await accounts.authorize(grant.access_token)


# --- What can be found on the server ---------------------------------------------------------


@pytest.fixture
def every_log():
    """Every record of every logger, at DEBUG, with all its fields."""
    records: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record):
            records.append(f"{record.__dict__} {self.format(record)}")

    handler = Collect()
    loggers = [logging.getLogger(), *map(logging.getLogger, ("fastmcp", "mcp", "cookidoo_api"))]
    before = [(logger, logger.level) for logger in loggers]
    for logger in loggers:
        logger.setLevel(logging.DEBUG)
        logger.addHandler(handler)
    yield records
    for logger, level in before:
        logger.setLevel(level)
        logger.removeHandler(handler)


def forms(value: str) -> list[str]:
    """A secret as it might be written: plain, base64, hex."""
    raw = value.encode()
    return [value, base64.b64encode(raw).decode().rstrip("="), raw.hex()]


async def test_no_secret_in_the_data_folder_or_the_logs(tmp_path, accounts, cookidoo, every_log):
    expire(cookidoo)
    mixed_case = FIRST[0].title()
    cookidoo.accounts[mixed_case] = cookidoo.accounts[FIRST[0]]
    grants = [
        accounts.create(await accounts.log_in(mixed_case, FIRST[1]), CLIENT),
        await sign_in(accounts, SECOND),
    ]
    cookidoo.expires_in = 43200
    for grant in list(grants):
        await call(accounts, grant.access_token, "get_shopping_list")
        await call(accounts, grant.access_token, "connect_to_cookidoo")  # answer has the e-mail
        grants.append(accounts.renew(grant.refresh_token))
    # Failures log most: a refused login, an outage and an unexpected error in a tool
    with pytest.raises(LoginRefused):
        await accounts.log_in(SECOND[0], "wrong-password-0009")
    async with accounts.open(grants[-1].access_token) as service:
        auth = service._api_client.auth_data

        async def broken():
            raise RuntimeError(f"{auth.access_token} {auth.refresh_token} {SECOND[0]}")

        service.get_shopping_list = broken
        with pytest.raises(ToolError) as error:
            await run("get_shopping_list")
        logging.getLogger("fastmcp.test").exception("boom", exc_info=error.value.__cause__)
    cookidoo.token_answer = (400, '{"error": "invalid_grant"}')
    cookidoo.access.clear()
    with pytest.raises(ToolError):
        await call(accounts, grants[-1].access_token, "get_shopping_list")

    assert cookidoo.renewals == 3 and len(cookidoo.issued) == 8
    secret = [FIRST[1], SECOND[1], "wrong-password-0009", *cookidoo.issued]
    for grant in grants:
        secret += [grant.access_token, grant.refresh_token]
        secret += [t.partition(".")[2] for t in (grant.access_token, grant.refresh_token)]
    emails = [FIRST[0], SECOND[0], mixed_case]

    logs = "\n".join(every_log)
    assert "Response from" in logs and "boom" in logs  # the debug output really was collected
    stored = "\n".join(
        p.name + p.read_text(encoding="latin-1")
        for p in (tmp_path / "data").rglob("*")
        if p.is_file()
    )
    assert stored
    for place in (logs, stored, str(error.value)):
        assert not [v for v in secret + emails for form in forms(v) if form in place]


async def test_data_folder_and_environment_do_not_decrypt(tmp_path, accounts, cookidoo):
    grant = await sign_in(accounts, FIRST)
    (path,) = (tmp_path / "data").rglob("*.json")
    entry = json.loads(path.read_text())

    def strings(value):
        if isinstance(value, dict):
            return [s for v in value.values() for s in strings(v)]
        if isinstance(value, list):
            return [s for v in value for s in strings(v)]
        return [str(value)]

    # Everything an administrator has: file contents, file names, environment variables
    known = [*strings(entry), path.stem, *os.environ.keys(), *os.environ.values()]
    keys = set()
    for text in known:
        raw = [text.encode()]
        try:
            raw.append(bytes.fromhex(text))
        except ValueError:
            pass
        for data in raw:
            keys |= {data[i : i + 32] for i in range(max(1, len(data) - 31))}
            keys |= {accounts_module.account_store.derive(text, k, u)
                     for k in ("access", "refresh") for u in ("check", "wrap")}  # fmt: skip
    boxes = [
        (entry["data"], f"{path.stem}|data"),
        *(
            (generation[kind]["key"], f"{path.stem}|{kind}")
            for generation in entry["generations"]
            for kind in ("access", "refresh")
        ),
    ]

    def opens(key: bytes) -> bool:
        for box, aad in boxes:
            data = bytes.fromhex(box)
            try:
                AESGCM(key).decrypt(data[:12], data[12:], aad.encode())
            except InvalidTag:
                continue
            return True
        return False

    assert len(keys) > 100
    assert not any(opens(key) for key in keys if len(key) == 32)
    # The same attempt succeeds with the person's token: the test looks in the right place
    assert opens(accounts_module.account_store.derive(grant.access_token, "access", "wrap"))
