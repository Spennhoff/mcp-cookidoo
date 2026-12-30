"""
Several people on one server, each with their own Cookidoo account.

`Accounts` is what a sign-in layer (OAuth) builds on:

    login = await accounts.log_in(email, password)      # the password is used once, not kept
    grant = accounts.create(login, client_id)           # access and refresh token
    info = await accounts.authorize(grant.access_token) # before a request: valid? else 401
    async with accounts.open(grant.access_token):       # around a request: tools use the
        ...                                             #   Cookidoo account of this person
    grant = accounts.renew(grant.refresh_token)
    accounts.revoke(grant.refresh_token)

Errors: SignInRequired (answer 401 or invalid_grant), LoginRefused (e-mail or password), and
CookidooUnavailable, which never ends a sign-in. Their texts carry no account detail.

The tools find the service of the current person in a context variable (see
server._get_service). Cookidoo's tokens, the HTTP session and its cookies live only as long as
one `open()`; what is kept between calls (Caches) holds no credentials.
"""

import asyncio
import json
import logging
import re
import time
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Iterator
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiohttp import ClientError, ClientSession, TraceConfig
from cookidoo_api import (
    Cookidoo,
    CookidooAuthData,
    CookidooAuthException,
    CookidooConfig,
    CookidooException,
    CookidooLocalizationConfig,
    CookidooUnavailableException,
)
from cookidoo_api.const import LOGIN_HEADERS, TOKEN_EXPIRY_MARGIN_S
from yarl import URL

import account_store
import cookidoo_service
from account_store import DAY, AccountStore, Entry, Grant, Kind, Secret
from cookidoo_service import CATALOG_TTL, CookidooService, CookidooSettings
from devices import ModeCatalog
from security import masked

COUNTRY, LANGUAGE = "de", "de-DE"
LOGIN_TIMEOUT = 60  # seconds
RENEW_TIMEOUT = 30  # seconds; Cookidoo may have replaced the token already, so not too short
DEFAULT_LIFETIME = 43200  # seconds, if Cookidoo does not say how long an access token is valid
OUTAGE_PAUSE = 5  # seconds a failed renewal is not repeated: one request must not wait twice
CACHE_TTL = 3600  # seconds the endpoint paths found on Cookidoo are reused
MAX_CACHES = 32
READING = {"GET", "HEAD", "OPTIONS"}  # requests that change nothing

# Errors of the token endpoint that say: this refresh token is no longer good
REFUSED_ERRORS = {"invalid_grant", "invalid_token", "token_inactive"}

_log = logging.getLogger("cookidoo_mcp")


class SignInRequired(CookidooAuthException):
    """Not a valid sign-in, or not any more. Does not say why."""

    def __init__(self) -> None:
        super().__init__("Not signed in to Cookidoo. Please sign in again.")


class LoginRefused(CookidooAuthException):
    """Wrong e-mail address or password, or an address that is not allowed."""

    def __init__(self) -> None:
        super().__init__("Signing in is not possible with this e-mail address and password.")


class CookidooUnavailable(CookidooUnavailableException):
    """A passing problem. The sign-in stays as it is."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(
            f"Cookidoo is not available right now ({reason}). The sign-in stays valid: "
            "try again later."
        )


@dataclass(frozen=True)
class Login:
    """A successful login at Cookidoo, not stored yet."""

    email: str = field(repr=False)
    auth: CookidooAuthData = field(repr=False)


@dataclass(frozen=True)
class SignIn:
    """What a sign-in layer may know about a valid token."""

    client_id: str
    expires_at: float | None  # None for refresh tokens


@dataclass
class Caches:
    """What is reused between the calls of one person. No credentials."""

    created: float = field(default_factory=time.monotonic)
    endpoints: dict[str, str] | None = None
    cooking_history_path: str | None = None
    catalog: ModeCatalog | None = None
    catalog_time: float = 0.0
    catalog_ttl: float = CATALOG_TTL
    outage: tuple[float, str] | None = None  # when and why the last renewal failed


def normalize_email(email: str) -> str:
    """
    The form in which addresses are compared and counted. Space inside is kept: Cookidoo would
    get it too, so that is another address, and never one on the list.
    """
    return email.strip().lower()


# --- The Cookidoo account of the current call ------------------------------------------------

_current: ContextVar["AccountService | None"] = ContextVar("cookidoo_account", default=None)


def current_service() -> "AccountService | None":
    """The service of the person whose request is being handled."""
    return _current.get()


class _AccountClient(Cookidoo):
    """A client whose tokens are renewed through the store, never on its own."""

    def __init__(
        self,
        session: ClientSession,
        localization: CookidooLocalizationConfig,
        auth: CookidooAuthData,
        renew: Callable[[str], Awaitable[CookidooAuthData]],
    ) -> None:
        super().__init__(session, CookidooConfig(localization=localization, email="", password=""))
        self._renew = renew
        self.apply_auth_data(auth)

    async def refresh(self) -> None:
        auth = self.auth_data
        assert auth is not None
        self.apply_auth_data(await self._renew(auth.access_token))

    async def _request_json(self, *args: Any, **kwargs: Any) -> object | None:
        """
        As in the library, but a 401 leads to one renewal and one more try: Cookidoo did not
        carry out the request. It happens before the token expires when the sign-in was ended
        at Cookidoo; the renewal then fails and says so.
        """
        await self._ensure_token()
        used = self._api_headers["Authorization"]
        try:
            return await super()._request_json(*args, **kwargs)
        except SignInRequired:
            raise
        except CookidooAuthException:
            if self._api_headers["Authorization"] == used:  # not renewed by a parallel request
                self._expires_at = 0.0
            return await super()._request_json(*args, **kwargs)


class AccountService(CookidooService):
    """The service of one person, for one call. It cannot log in: there is no password."""

    def __init__(
        self,
        client: _AccountClient,
        session: ClientSession,
        caches: Caches,
        outage: CookidooUnavailable | None,
    ) -> None:
        super().__init__(
            CookidooSettings(email="", password="", country=COUNTRY, language=LANGUAGE)
        )
        self._api_client, self._session = client, session
        self._caches, self._outage = caches, outage
        self.ended = False  # Cookidoo refused to renew the sign-in during this call
        self.refused = False  # and the call failed without changing anything: answered with 401
        self._writes = 0  # requests that changed something, or may have
        session.trace_configs.append(self._count_writes())
        self._cooking_history_path = caches.cooking_history_path
        self._catalog = caches.catalog
        self._catalog_time, self._catalog_ttl = caches.catalog_time, caches.catalog_ttl
        if caches.endpoints:
            client._endpoint_overrides, client._endpoints_resolved = caches.endpoints, True

    @property
    def wrote(self) -> bool:
        """Whether this call changed something at Cookidoo, or may have."""
        return self._writes > 0

    def _count_writes(self) -> TraceConfig:
        """
        Watches every request of this call. One that could change something counts from its
        start, whatever becomes of it (an error, no answer), except when the answer is a 401:
        then Cookidoo did not carry it out.
        """

        async def on_start(session: Any, context: Any, params: Any) -> None:
            if params.method.upper() not in READING:
                self._writes += 1

        async def on_end(session: Any, context: Any, params: Any) -> None:
            response = params.response
            if (
                params.method.upper() not in READING
                and response.status == 401
                and not response.history  # not the answer to a redirect that followed
            ):
                self._writes -= 1

        trace = TraceConfig()
        trace.on_request_start.append(on_start)
        trace.on_request_end.append(on_end)
        trace.freeze()
        return trace

    async def client(self) -> Cookidoo:
        if self._api_client is None:  # the call is over
            raise SignInRequired
        if self._outage:
            raise CookidooUnavailable(self._outage.reason)
        return self._api_client

    async def login(self) -> Cookidoo:
        """Check that the account answers."""
        client = await self.client()
        await client.get_user_info()
        return client

    async def _login(self) -> Cookidoo:
        raise SignInRequired

    async def close(self) -> None:
        client, caches = self._api_client, self._caches
        if client is not None and client._endpoints_resolved:
            caches.endpoints = client._endpoint_overrides
        if self._cooking_history_path:
            caches.cooking_history_path = self._cooking_history_path
        if self._catalog and self._catalog_time > caches.catalog_time:
            caches.catalog = self._catalog
            caches.catalog_time, caches.catalog_ttl = self._catalog_time, self._catalog_ttl
        await super().close()


# --- Talking to Cookidoo's login -------------------------------------------------------------


def _reason(error: BaseException) -> str:
    """Why Cookidoo could not be asked, without any detail of the request."""
    current: BaseException | None = error
    while current is not None:
        if isinstance(current, TimeoutError):
            return "no answer in time"
        if isinstance(current, ClientError):
            return "connection failed"
        current = current.__cause__
    return "unexpected answer"


def _login_was_refused(error: CookidooAuthException, last_status: int) -> bool:
    """
    Whether Cookidoo said no to e-mail and password. The library raises the same exception
    when the login page was blocked or broken.
    """
    if match := re.search(r"[?&]error=([a-z_]+)", str(error)):
        return match[1] not in ("server_error", "temporarily_unavailable")
    return str(error).startswith("Login failed: invalid credentials") and not (
        last_status in (403, 429) or last_status >= 500
    )


async def _localization() -> CookidooLocalizationConfig:
    options = await cookidoo_service.get_localization_options(country=COUNTRY, language=LANGUAGE)
    return options[0]


async def _request_tokens(auth: CookidooAuthData) -> CookidooAuthData:
    """
    Exchange a refresh token for new tokens.

    Not Cookidoo.refresh(): that raises CookidooAuthException for every status but 200, so a
    failure at Cookidoo would look like a refused token and sign the person out.
    """
    session = cookidoo_service.new_session()
    try:
        async with asyncio.timeout(RENEW_TIMEOUT):
            config = CookidooConfig()
            oidc = await Cookidoo(session, config)._discovery()
            async with session.post(
                URL(oidc["token_endpoint"]),
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": auth.refresh_token,
                    "client_id": config.client_id,
                },
                headers=LOGIN_HEADERS,
                allow_redirects=False,
            ) as response:
                status, text = response.status, await response.text()
    except (TimeoutError, ClientError, ValueError, KeyError, TypeError) as e:
        raise CookidooUnavailable(_reason(e)) from e
    finally:
        await session.close()

    try:
        answer = json.loads(text)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        answer = {}
    if status in (400, 401) and answer.get("error") in REFUSED_ERRORS:
        raise SignInRequired
    if status != 200:
        raise CookidooUnavailable(f"status {status}")
    access, refresh = answer.get("access_token"), answer.get("refresh_token")
    if not isinstance(access, str) or not access:
        raise CookidooUnavailable("unexpected answer")
    # The old refresh token is spent: be lenient about the rest rather than lose the new one
    if not isinstance(refresh, str) or not refresh:
        refresh = auth.refresh_token
    try:
        lifetime = int(answer.get("expires_in", DEFAULT_LIFETIME))
    except (TypeError, ValueError, OverflowError):
        lifetime = DEFAULT_LIFETIME
    return CookidooAuthData(access, refresh, time.time() + lifetime)


# --- Accounts --------------------------------------------------------------------------------


class Accounts:
    """
    The people who may use this server and their sign-ins. One instance per data folder, in
    one process: renewals of the same sign-in are coordinated in memory.
    """

    def __init__(self, data_dir: Path, allowed: Iterable[str]):
        self._allowed = {normalized for e in allowed if (normalized := normalize_email(e))}
        self._store = AccountStore(data_dir / "accounts")
        self._caches: OrderedDict[str, Caches] = OrderedDict()
        self._renewals: dict[str, asyncio.Task[CookidooAuthData]] = {}
        self._swept_at = 0.0
        self._sweep_if_due()

    def is_allowed(self, email: str) -> bool:
        return normalize_email(email) in self._allowed

    async def log_in(self, email: str, password: str) -> Login:
        """
        Log in at Cookidoo once. Addresses that are not allowed never reach Cookidoo.

        Raises:
            LoginRefused: not allowed, or Cookidoo refused e-mail and password
            CookidooUnavailable: Cookidoo could not be asked
        """
        if not self.is_allowed(email):
            raise LoginRefused
        email = email.strip()
        last_status = 0

        async def on_request_end(session: Any, context: Any, params: Any) -> None:
            nonlocal last_status
            last_status = params.response.status

        trace = TraceConfig()
        trace.on_request_end.append(on_request_end)
        trace.freeze()
        with masked(password, email, email.lower()) as secrets:

            def mask_tokens(auth: CookidooAuthData) -> None:
                secrets.add(auth.access_token, auth.refresh_token)

            session = cookidoo_service.new_session()
            session.trace_configs.append(trace)
            try:
                config = CookidooConfig(
                    localization=await _localization(), email=email, password=password
                )
                client = Cookidoo(session, config, on_auth_data_update=mask_tokens)
                async with asyncio.timeout(LOGIN_TIMEOUT):
                    await client.login()
                auth = client.auth_data
                if auth is None:
                    raise CookidooUnavailable("unexpected answer")
                return Login(email, auth)
            except CookidooAuthException as e:
                if _login_was_refused(e, last_status):
                    raise LoginRefused from None
                raise CookidooUnavailable("login page failed") from None
            except (CookidooException, TimeoutError, ClientError, ValueError, LookupError) as e:
                if isinstance(e, CookidooUnavailable):
                    raise
                # Not chained: a library error may quote the login page's address
                raise CookidooUnavailable(_reason(e)) from None
            finally:
                await session.close()

    def create(self, login: Login, client_id: str) -> Grant:
        """Store a login and return the tokens for the MCP client."""
        if not self.is_allowed(login.email):
            raise SignInRequired
        self._sweep_if_due()
        auth = login.auth
        with self._storage():
            return self._store.create(
                Secret(
                    login.email,
                    client_id,
                    auth.access_token,
                    auth.refresh_token,
                    auth.expires_at,
                )
            )

    async def authorize(self, access_token: str) -> SignIn:
        """
        Check an access token before a request is handled, and renew the Cookidoo token if it
        is due, so that a sign-in Cookidoo no longer accepts can still be answered with 401.
        An outage at Cookidoo is not reported here but by the tool that needs Cookidoo.

        Raises:
            SignInRequired: the person has to sign in (again)
            CookidooUnavailable: the server cannot read its data folder
        """
        with self._masked_token(access_token) as secrets:
            entry = self._find(access_token, "access")
            secrets.add(*self._values(entry))
            try:
                await self._fresh_tokens(entry)
            except CookidooUnavailable as e:
                _log.warning("A Cookidoo token could not be renewed: %s", e.reason)
            return SignIn(entry.secret.client_id, entry.slot.expires if entry.slot else None)

    @asynccontextmanager
    async def open(self, access_token: str) -> AsyncIterator[AccountService]:
        """
        Handle a request as the person this token belongs to: inside, the tools use a service
        for their account. If Cookidoo is not available, calls on the service say so. Errors
        for the person are masked with their own values only.
        Raises the same errors as authorize().
        """
        self._sweep_if_due()
        with self._masked_token(access_token) as secrets:
            entry = self._find(access_token, "access")
            secrets.add(*self._values(entry))
            outage = None
            auth = CookidooAuthData(
                entry.secret.access_token, entry.secret.refresh_token, entry.secret.expires_at
            )

            async def renew(used_token: str) -> CookidooAuthData:
                try:
                    renewed = await self._renew_tokens(entry, used_token)
                except SignInRequired:
                    service.ended = True
                    raise
                secrets.add(renewed.access_token, renewed.refresh_token)
                return renewed

            try:
                auth = await self._fresh_tokens(entry)
                secrets.add(auth.access_token, auth.refresh_token)
            except CookidooUnavailable as e:
                outage = e
            localization = await _localization()
            session = cookidoo_service.new_session()
            client = _AccountClient(session, localization, auth, renew)
            service = AccountService(client, session, self._caches_of(entry.id), outage)
            reset = _current.set(service)
            try:
                with secrets.for_answers():
                    yield service
            finally:
                _current.reset(reset)
                await service.close()

    def check_refresh(self, refresh_token: str) -> SignIn:
        """Raises SignInRequired unless renew() would accept this token."""
        with self._masked_token(refresh_token):
            return SignIn(self._find(refresh_token, "refresh").secret.client_id, None)

    def renew(self, refresh_token: str) -> Grant:
        """
        New tokens for the MCP client; the old ones end after a minute.

        Raises:
            SignInRequired: unknown, replaced or expired token, or a person no longer allowed
            CookidooUnavailable: the server cannot read or write its data folder
        """
        with self._masked_token(refresh_token):
            self._find(refresh_token, "refresh")
            with self._storage():
                grant = self._store.rotate(refresh_token)
            if grant is None:
                raise SignInRequired
            return grant

    def revoke(self, token: str) -> None:
        """End the sign-in this access or refresh token belongs to. Unknown tokens are fine."""
        with self._masked_token(token), self._storage():
            kinds: tuple[Kind, ...] = ("refresh", "access")
            for kind in kinds:
                if entry := self._store.find(token, kind, expired=True):
                    self._forget(entry.id)
                    return

    async def close(self) -> None:
        """Wait for renewals under way: their tokens must be stored before the server stops."""
        await asyncio.gather(*self._renewals.values(), return_exceptions=True)

    # --- Internals ---

    @staticmethod
    @contextmanager
    def _storage() -> Iterator[None]:
        """A data folder that cannot be used is an outage, not the end of a sign-in."""
        try:
            yield
        except OSError as e:
            _log.error("The data folder cannot be used: %s", type(e).__name__)
            raise CookidooUnavailable("the server cannot use its data folder") from None

    @staticmethod
    def _masked_token(token: str) -> masked:
        return masked(token, token.partition(".")[2])

    @staticmethod
    def _values(entry: Entry) -> tuple[str, ...]:
        secret = entry.secret
        return (secret.email, secret.email.lower(), secret.access_token, secret.refresh_token)

    def _find(self, token: str, kind: Kind) -> Entry:
        with self._storage():
            entry = self._store.find(token, kind)
        if entry is None or not self.is_allowed(entry.secret.email):
            raise SignInRequired
        return entry

    def _forget(self, entry_id: str) -> None:
        self._caches.pop(entry_id, None)
        self._store.delete(entry_id)

    def _caches_of(self, entry_id: str) -> Caches:
        caches = self._caches.pop(entry_id, None)
        if caches is None or time.monotonic() - caches.created > CACHE_TTL:
            caches = Caches()
        self._caches[entry_id] = caches  # last: the least recently used one goes first
        while len(self._caches) > MAX_CACHES:
            self._caches.popitem(last=False)
        return caches

    def _sweep_if_due(self) -> None:
        now = time.time()
        if now - self._swept_at < DAY:
            return
        self._swept_at = now
        with self._storage():
            if removed := self._store.sweep():
                _log.info("Removed %d sign-in(s) not used for 180 days", removed)

    async def _fresh_tokens(self, entry: Entry) -> CookidooAuthData:
        """The Cookidoo tokens of an entry, renewed if they expire soon."""
        secret = entry.secret
        if time.time() < secret.expires_at - TOKEN_EXPIRY_MARGIN_S:
            return CookidooAuthData(secret.access_token, secret.refresh_token, secret.expires_at)
        return await self._renew_tokens(entry, secret.access_token)

    async def _renew_tokens(self, entry: Entry, used_token: str) -> CookidooAuthData:
        """
        Replace the access token `used_token`. Callers at the same time share one renewal:
        Cookidoo accepts a refresh token once. It runs in its own task, so a client that hangs
        up cannot stop it between Cookidoo's answer and the store.
        """
        task = self._renewals.get(entry.id)
        if task is None:
            caches = self._caches_of(entry.id)
            if caches.outage and time.monotonic() - caches.outage[0] < OUTAGE_PAUSE:
                raise CookidooUnavailable(caches.outage[1])
            task = asyncio.create_task(self._renew_once(entry, used_token))
            self._renewals[entry.id] = task

            def done(finished: asyncio.Task[CookidooAuthData]) -> None:
                self._renewals.pop(entry.id, None)
                # Reading the exception also marks it as seen, if every caller is gone
                error = None if finished.cancelled() else finished.exception()
                failed = isinstance(error, CookidooUnavailable)
                caches.outage = (time.monotonic(), error.reason) if failed else None

            task.add_done_callback(done)
        return await asyncio.shield(task)

    async def _renew_once(self, entry: Entry, used_token: str) -> CookidooAuthData:
        with masked(*self._values(entry)) as secrets:
            with self._storage():
                current = self._store.reload(entry)  # another call may have been faster
                if current is None:
                    raise SignInRequired
                secret = current.secret
                secrets.add(*self._values(current))
                auth = CookidooAuthData(
                    secret.access_token, secret.refresh_token, secret.expires_at
                )
                if secret.access_token != used_token:
                    return auth
                # Notice a full disk now: afterwards the old refresh token is spent
                self._store.save(current)
            try:
                auth = await _request_tokens(auth)
            except SignInRequired:
                days = int(max(0, time.time() - current.file.renewed_at) // DAY)
                _log.warning(
                    "Cookidoo refused to renew a sign-in. Last successful renewal: %d day(s) ago",
                    days,
                )
                with self._storage():
                    self._forget(entry.id)
                raise
            secrets.add(auth.access_token, auth.refresh_token)
            with self._storage():
                # Read again: the MCP client may have renewed or ended its access meanwhile
                current = self._store.reload(entry)
                if current is None:
                    raise SignInRequired
                self._store.save(
                    account_store.with_tokens(
                        current, auth.access_token, auth.refresh_token, auth.expires_at
                    )
                )
            return auth
