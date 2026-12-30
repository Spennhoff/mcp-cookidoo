"""
The sign-in for Claude in the mode for several people: an OAuth 2.1 authorization server with
one login page, on top of accounts.Accounts.

    /register   Claude registers itself (RFC 7591), only with its own callback address
    /authorize  checks the request (PKCE with S256) and opens the login page
    /login      takes e-mail and password, logs in at Cookidoo, returns to Claude with a code
    /token      code -> tokens, refresh token -> new tokens
    /revoke     ends a sign-in

Discovery, registration, tokens and revocation use the handlers of the `mcp` package.

Anyone can reach /register and /authorize, so neither stores anything: a client ID and an
authorization under way carry their content and a MAC. A flood of them takes no space, and
registrations survive a restart. In memory are only logins that succeeded, for a minute until
Claude collects them, and the failed attempts (login_attempts.py).
"""

import asyncio
import base64
import hmac
import json
import os
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastmcp.server.auth.auth import AccessToken, OAuthProvider, TokenHandler
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.revoke import RevocationHandler
from mcp.server.auth.middleware.client_auth import ClientAuthenticator
from mcp.server.auth.provider import (
    AuthorizationCode,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.routes import build_metadata, create_protected_resource_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import RequestBodyLimitMiddleware
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl, PrivateAttr
from starlette.datastructures import FormData
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route, request_response

import login_page
from accounts import (
    Accounts,
    CookidooUnavailable,
    Login,
    LoginRefused,
    SignInRequired,
    normalize_email,
)
from login_attempts import LoginAttempts
from security import masked

CALLBACK_URL = "https://claude.ai/api/mcp/auth_callback"
CLAUDE_ORIGIN = "https://claude.ai"
MCP_PATH = "/mcp"
REQUEST_TTL = 3600  # seconds a login page can be used; longer than a locked address has to wait
CODE_TTL = 60  # seconds Claude has to collect a sign-in
MIN_ANSWER = 3.0  # seconds a refused login takes at least: Cookidoo is not asked for everyone
MAX_RUNNING = 200  # logins at the same time, over all addresses
HOLD = 60  # seconds an answer is held back at most, in case the call ends in a 401
MAX_BODY = 16 * 1024  # bytes
MAX_STATE = 2048  # characters; it travels in the address of the login page

_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
_CLIENT = re.compile(r"([ps][0-9a-f]{32})\.[A-Za-z0-9_-]{43}")
_VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")  # RFC 7636, section 4.1
_COOKIE = re.compile(r"[A-Za-z0-9_-]{43}")


class TooManyAttempts(Exception):
    pass


class Signer:
    """
    MACs for what the server hands out and gets back. The key is a file in the data folder. It
    opens no sign-in: with it, one could only make up registrations and login pages.
    """

    def __init__(self, path: Path):
        if not path.exists():
            # In one step: a start cut short must not leave half a key
            temporary = path.with_suffix(".tmp")
            temporary.unlink(missing_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            with os.fdopen(os.open(temporary, flags, 0o600), "wb") as f:
                f.write(secrets.token_bytes(32))
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, path)
        self._key = path.read_bytes()
        if len(self._key) != 32:
            raise ValueError(f"{path.name} in the data folder is damaged")

    def mac(self, use: str, *values: str) -> str:
        text = json.dumps([use, *values]).encode()
        return _encode(hmac.digest(self._key, text, "sha256"))

    def matches(self, mac: str, use: str, *values: str) -> bool:
        return hmac.compare_digest(mac.encode(), self.mac(use, *values).encode())


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


@dataclass(frozen=True)
class AuthorizationRequest:
    """An authorization under way, as carried by the login page."""

    id: str
    client_id: str
    code_challenge: str
    state: str | None
    expires_at: float


class _Code(AuthorizationCode):
    _login: Login = PrivateAttr()


@dataclass
class _Attempt:
    """A login for an authorization request; the same form sent twice shares it."""

    form: str  # which e-mail and password, as a MAC
    task: asyncio.Task[str] = field(init=False)  # returns the address that leads back to Claude
    signed_in_at: float | None = None


class Gate:
    """
    Outermost ASGI middleware: answers /health, accepts only requests for the public address,
    and turns errors of the accounts into answers.

    A proxy in front ends TLS. Its X-Forwarded-* headers are not used: what the server needs to
    know, its public address, is configured.
    """

    def __init__(self, app: Any, public_url: str, challenge: str):
        self.app = app
        self._scheme, self._host = public_url.split("://")
        self._origin = public_url
        self._challenge = challenge
        default_port = {"https": ":443", "http": ":80"}[self._scheme]
        self._hosts = {self._host, self._host + default_port}

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":  # lifespan
            await self.app(scope, receive, send)
            return
        if scope["path"] == "/health" and scope["method"] in ("GET", "HEAD"):
            await JSONResponse({"status": "ok"})(scope, receive, send)
            return
        hosts, origins = _header(scope, b"host"), _header(scope, b"origin")
        if len(hosts) != 1 or hosts[0].lower() not in self._hosts:
            await JSONResponse({"error": "unknown host"}, 421)(scope, receive, send)
            return
        if not self._origin_is_fine(scope, origins):
            await JSONResponse({"error": "forbidden origin"}, 403)(scope, receive, send)
            return

        started = False

        async def watch(message: Any) -> None:
            nonlocal started
            started = True
            await send(message)

        try:
            # The scheme people use, for the redirects Starlette makes up
            await self.app({**scope, "scheme": self._scheme}, receive, watch)
        except (SignInRequired, CookidooUnavailable) as e:
            if started:
                raise
            if isinstance(e, SignInRequired):  # ended between the check and the request
                headers = {"WWW-Authenticate": self._challenge}
                answer = JSONResponse({"error": "invalid_token"}, 401, headers)
            else:
                answer = JSONResponse({"error": "temporarily_unavailable"}, 503)
            await answer(scope, receive, send)

    def _origin_is_fine(self, scope: dict, origins: list[str]) -> bool:
        if not origins:  # not a browser, or a page opened by a link
            return True
        if len(origins) > 1:
            return False
        if scope["path"] == "/login":
            # Because of its Referrer-Policy, browsers send "null" for the login page's own
            # form. Where a form comes from is checked with a cookie, see SignIns._from_page()
            return origins[0] in (self._origin, "null")
        return origins[0] in (self._origin, CLAUDE_ORIGIN)


def _header(scope: dict, name: bytes) -> list[str]:
    return [value.decode("latin-1") for key, value in scope["headers"] if key == name]


class OpenAccount:
    """
    ASGI middleware: MCP requests run in the Cookidoo account of the person asking.

    An answer starts (status 200) before the tool runs. It is held back until there is a result,
    so that a call can still be answered with 401 if Cookidoo ends the sign-in meanwhile. After
    HOLD seconds it starts all the same: a proxy would give up on a request without an answer.
    """

    def __init__(self, app: Any, accounts: Accounts):
        self.app = app
        self._accounts = accounts

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        user = scope.get("user")
        token = getattr(user, "access_token", None)
        if scope["type"] != "http" or scope["path"] != MCP_PATH or token is None:
            await self.app(scope, receive, send)
            return
        held: list[Any] | None = []  # None: the answer has started
        start = time.monotonic()

        async with self._accounts.open(token.token) as service:

            async def hold(message: Any) -> None:
                nonlocal held
                if held is not None:
                    if service.refused:
                        return
                    held.append(message)
                    body = message.get("body", b"")
                    # Lines with a colon in front only keep the connection open
                    waiting = message["type"] == "http.response.start" or (
                        message.get("more_body", False) and (not body or body.startswith(b":"))
                    )
                    if waiting and time.monotonic() - start < HOLD:
                        return
                    messages, held = held, None
                    for held_message in messages:
                        await send(held_message)
                    return
                await send(message)

            await self.app(scope, receive, hold)
            if held is not None and service.refused:
                raise SignInRequired  # Gate answers


class SignIns(OAuthProvider):
    """The authorization server. `public_url` is scheme and host, without a path."""

    def __init__(self, public_url: str, accounts: Accounts, allowed: list[str], key_file: Path):
        super().__init__(
            base_url=public_url,
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
        )
        self._public_url = public_url
        self._accounts = accounts
        self._signer = Signer(key_file)
        self._failures = LoginAttempts(normalize_email(address) for address in allowed)
        self._attempts: dict[str, _Attempt] = {}  # by ID of the authorization request
        self._requests = 0  # that wait for a login
        self._logins: set[asyncio.Task[str]] = set()  # running, maybe without a request
        self._codes: dict[str, _Code] = {}
        # "__Host-" binds a cookie to this host and to https (plain http: only the preview)
        self._secure = public_url.startswith("https://")
        self._cookie = "__Host-login" if self._secure else "login"

    # --- Routes and middleware, as FastMCP asks for them ---

    def get_middleware(self) -> list:
        metadata = f"{self._public_url}/.well-known/oauth-protected-resource{MCP_PATH}"
        challenge = f'Bearer error="invalid_token", resource_metadata="{metadata}"'
        return [
            Middleware(Gate, public_url=self._public_url, challenge=challenge),
            *super().get_middleware(),
            Middleware(OpenAccount, accounts=self._accounts),
        ]

    def get_routes(self, mcp_path: str | None = None) -> list[Route]:
        """
        Built here rather than by OAuthProvider: its /authorize takes a missing PKCE method for
        S256, its /token has no size limit, and only Claude's servers call these addresses, so
        they need no CORS.
        """
        self.set_mcp_path(mcp_path)
        assert self.base_url is not None and self._resource_url is not None
        options, revocation = self.client_registration_options, self.revocation_options
        assert options is not None and revocation is not None
        metadata = build_metadata(self.base_url, None, options, revocation)
        methods: list[Any] = ["none", "client_secret_post"]
        metadata.token_endpoint_auth_methods_supported = methods
        metadata.revocation_endpoint_auth_methods_supported = methods
        clients = ClientAuthenticator(self)

        def route(
            path: str, handler: Callable[[Request], Awaitable[Response]], *methods: str
        ) -> Route:
            app = RequestBodyLimitMiddleware(request_response(handler), MAX_BODY)
            return Route(path, app, methods=list(methods))

        return [
            route(
                "/.well-known/oauth-authorization-server", MetadataHandler(metadata).handle, "GET"
            ),
            *create_protected_resource_routes(self._resource_url, [self.base_url]),
            route("/register", RegistrationHandler(self, options).handle, "POST"),
            route("/authorize", self._authorize, "GET"),
            route("/login", self._show_login, "GET"),
            route("/login", self._take_login, "POST"),
            route("/token", _tolerant(TokenHandler(self, clients).handle), "POST"),
            route("/revoke", _tolerant(RevocationHandler(self, clients).handle), "POST"),
        ]

    # --- Clients ---

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        """
        Replace the ID and secret made up by the handler with ones that need no storage: the ID
        carries a MAC, the secret is derived from the ID.
        """
        if [str(uri) for uri in client_info.redirect_uris or []] != [CALLBACK_URL]:
            raise RegistrationError(
                "invalid_redirect_uri", f"redirect_uris must be exactly {CALLBACK_URL}"
            )
        method = client_info.token_endpoint_auth_method
        if method not in ("none", "client_secret_post"):
            raise RegistrationError(
                "invalid_client_metadata",
                "Use token_endpoint_auth_method none or client_secret_post",
            )
        name = ("p" if method == "none" else "s") + secrets.token_hex(16)
        client_info.client_id = f"{name}.{self._signer.mac('client', name)}"
        client_info.client_secret = self._secret(client_info.client_id)

    def _secret(self, client_id: str) -> str | None:
        return self._signer.mac("secret", client_id) if client_id.startswith("s") else None

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        match = _CLIENT.fullmatch(client_id)
        if not match or not self._signer.matches(
            client_id[len(match[1]) + 1 :], "client", match[1]
        ):
            return None
        secret = self._secret(client_id)
        return OAuthClientInformationFull(
            client_id=client_id,
            client_secret=secret,
            token_endpoint_auth_method="client_secret_post" if secret else "none",
            redirect_uris=[AnyUrl(CALLBACK_URL)],
        )

    # --- /authorize ---

    async def authorize(self, client: Any, params: Any) -> str:
        """Part of the provider interface, for the handler that _authorize() replaces."""
        raise NotImplementedError

    async def _authorize(self, request: Request) -> Response:
        """
        Scopes and `resource` are not looked at: there is one kind of access, to one server.
        """

        def value(name: str) -> str | None:
            values = request.query_params.getlist(name)
            return values[0] if len(values) == 1 else None

        client_id, state = value("client_id") or "", value("state")
        if value("redirect_uri") != CALLBACK_URL or not await self.get_client(client_id):
            return login_page.message(login_page.UNKNOWN_CLIENT)

        problem, error = "", "invalid_request"
        challenge = value("code_challenge") or ""
        if value("response_type") != "code":
            problem, error = "response_type must be code", "unsupported_response_type"
        elif value("code_challenge_method") != "S256" or not _CHALLENGE.fullmatch(challenge):
            problem = "PKCE with code_challenge_method S256 is required"
        elif state and len(state) > MAX_STATE:
            problem, state = "state is too long", None
        if problem:
            url = construct_redirect_uri(
                CALLBACK_URL, error=error, error_description=problem, state=state
            )
            return RedirectResponse(url, 302, login_page.HEADERS)

        content = [secrets.token_hex(16), client_id, challenge, state, time.time() + REQUEST_TTL]
        text = _encode(json.dumps(content, ensure_ascii=False).encode())
        sealed = f"{text}.{self._signer.mac('request', text)}"
        return RedirectResponse(f"/login?request={sealed}", 302, login_page.HEADERS)

    def _open_request(self, sealed: str) -> AuthorizationRequest | None:
        """The authorization request of a login page, or None if it is made up or too old."""
        text, _, mac = sealed.partition(".")
        if not self._signer.matches(mac, "request", text):
            return None
        content = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
        request = AuthorizationRequest(*content)
        return request if time.time() < request.expires_at else None

    # --- /login ---

    async def _show_login(self, request: Request) -> Response:
        sealed = request.query_params.get("request", "")
        authorization = self._open_request(sealed)
        if authorization is None or self._is_done(authorization):
            return login_page.message(login_page.EXPIRED)
        return self._form(request, sealed)

    def _form(self, request: Request, sealed: str, **shown: Any) -> Response:
        cookie = request.cookies.get(self._cookie, "")
        if not _COOKIE.fullmatch(cookie):
            cookie = secrets.token_urlsafe(32)
        csrf = self._signer.mac("form", cookie, sealed)
        page = login_page.form({"request": sealed, "csrf": csrf}, **shown)
        page.set_cookie(
            self._cookie,
            cookie,
            max_age=REQUEST_TTL,
            secure=self._secure,
            httponly=True,
            samesite="lax",  # sent when Claude opens the page, not with a form elsewhere
        )
        return page

    async def _take_login(self, request: Request) -> Response:
        # Read here and not by request.form(): that logs what it parses at debug level
        body = (await request.body()).decode("utf-8", "replace")
        try:
            fields = parse_qs(body, keep_blank_values=True, max_num_fields=10)
        except ValueError:
            fields = {}
        sealed, csrf, email, password = (
            fields.get(name, [""])[0] for name in ("request", "csrf", "email", "password")
        )
        email = email.strip()
        authorization = self._open_request(sealed)
        # The form must come from a page this browser was shown for this request
        cookie = request.cookies.get(self._cookie, "")
        if authorization is None or not self._signer.matches(csrf, "form", cookie, sealed):
            return login_page.message(login_page.EXPIRED)

        with masked(password, email, email.lower()):
            try:
                back = await self._log_in_once(authorization, email, password)
            except LoginRefused:
                return self._form(
                    request, sealed, email=email, error=login_page.REFUSED, status=403
                )
            except TooManyAttempts:
                return self._form(
                    request, sealed, email=email, error=login_page.TOO_MANY, status=429
                )
            except CookidooUnavailable:
                return self._form(
                    request, sealed, email=email, error=login_page.UNAVAILABLE, status=503
                )
        if back is None:
            return login_page.message(login_page.EXPIRED)
        return RedirectResponse(back, 303, login_page.HEADERS)

    def _is_done(self, authorization: AuthorizationRequest) -> bool:
        attempt = self._attempts.get(authorization.id)
        return attempt is not None and attempt.signed_in_at is not None

    async def _log_in_once(
        self, authorization: AuthorizationRequest, email: str, password: str
    ) -> str | None:
        """
        _log_in_or_join(), for at most MAX_RUNNING at the same time. Beyond that, everyone is
        turned away at once, whatever the address: the answer must not show who is allowed.
        """
        if max(self._requests, len(self._logins)) >= MAX_RUNNING:
            raise TooManyAttempts
        self._requests += 1
        try:
            return await self._log_in_or_join(authorization, email, password)
        finally:
            self._requests -= 1

    async def _log_in_or_join(
        self, authorization: AuthorizationRequest, email: str, password: str
    ) -> str | None:
        """
        The address that leads back to Claude, or None if this authorization is already done.
        The same form sent twice gets the same answer from one login. The login runs in its own
        task: a browser that goes away does not stop it from being counted.
        """
        form = self._signer.mac("attempt", authorization.id, email, password)
        while attempt := self._attempts.get(authorization.id):
            same = hmac.compare_digest(attempt.form, form)
            if attempt.signed_in_at is not None and not (
                same and time.monotonic() - attempt.signed_in_at < CODE_TTL
            ):
                return None
            if same:
                return await asyncio.shield(attempt.task)
            await asyncio.wait([attempt.task])  # corrected and sent again: first things first

        attempt = _Attempt(form)
        self._attempts[authorization.id] = attempt

        async def log_in() -> str:
            try:
                back = await self._log_in(authorization, email, password)
            except BaseException:
                self._attempts.pop(authorization.id, None)  # may be tried again
                raise
            attempt.signed_in_at = time.monotonic()
            # Remembered as long as its page could be sent again
            asyncio.get_running_loop().call_later(
                max(0, authorization.expires_at - time.time()),
                self._attempts.pop,
                authorization.id,
                None,
            )
            return back

        attempt.task = asyncio.create_task(log_in())
        self._logins.add(attempt.task)
        attempt.task.add_done_callback(self._logins.discard)
        return await asyncio.shield(attempt.task)

    async def _log_in(self, authorization: AuthorizationRequest, email: str, password: str) -> str:
        if not email or not password:
            raise LoginRefused
        address, start, failed = normalize_email(email), time.monotonic(), False
        if not self._failures.begin(address):
            raise TooManyAttempts
        try:
            with masked(password, email, email.lower()):
                login = await self._accounts.log_in(email, password)
        except LoginRefused:
            failed = True
            await asyncio.sleep(MIN_ANSWER - (time.monotonic() - start))
            raise
        finally:
            self._failures.end(address, failed=failed)
        code = secrets.token_urlsafe(32)
        self._codes[code] = _Code(
            code=code,
            scopes=[],
            expires_at=time.time() + CODE_TTL,
            client_id=authorization.client_id,
            code_challenge=authorization.code_challenge,
            redirect_uri=AnyUrl(CALLBACK_URL),
            redirect_uri_provided_explicitly=True,
        )
        self._codes[code]._login = login
        # Do not keep Cookidoo's tokens in memory if Claude never comes back for them
        asyncio.get_running_loop().call_later(CODE_TTL, self._codes.pop, code, None)
        return construct_redirect_uri(CALLBACK_URL, code=code, state=authorization.state)

    # --- Tokens: the handlers check client, callback address and PKCE between load and exchange ---

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        """Hands a code out once, whatever comes of it, and only to the client it was made for."""
        code = self._codes.get(authorization_code)
        if code is None or code.client_id != client.client_id:
            return None
        return self._codes.pop(authorization_code)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        assert isinstance(authorization_code, _Code)
        return self._tokens(
            lambda: self._accounts.create(authorization_code._login, authorization_code.client_id)
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        try:
            client_id = self._accounts.check_refresh(refresh_token).client_id
        except SignInRequired:
            return None
        if client_id != client.client_id:
            return None
        return RefreshToken(token=refresh_token, client_id=client_id, scopes=[])

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        return self._tokens(lambda: self._accounts.renew(refresh_token.token))

    @staticmethod
    def _tokens(issue: Callable[[], Any]) -> OAuthToken:
        try:
            grant = issue()
        except SignInRequired:
            raise TokenError("invalid_grant", "Please sign in again") from None
        return OAuthToken(
            access_token=grant.access_token,
            refresh_token=grant.refresh_token,
            expires_in=grant.expires_in,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        try:
            info = await self._accounts.authorize(token)
        except SignInRequired:
            return None
        expires = int(info.expires_at) if info.expires_at else None
        return AccessToken(token=token, client_id=info.client_id, scopes=[], expires_at=expires)

    async def revoke_token(self, token: Any) -> None:
        self._accounts.revoke(token.token)


def _tolerant(
    handler: Callable[[Request], Awaitable[Response]],
) -> Callable[[Request], Awaitable[Response]]:
    """
    Smooth over two things the handlers of `mcp` are strict about: a client may name a scope
    (none are used here, see _authorize), and a client without a secret may leave it out.
    And be strict about one they are not: the form of a PKCE verifier.
    """

    async def handle(request: Request) -> Response:
        fields = [(k, v) for k, v in (await request.form()).multi_items() if k != "scope"]
        verifiers = [v for k, v in fields if k == "code_verifier"]
        if not all(isinstance(v, str) and _VERIFIER.fullmatch(v) for v in verifiers):
            answer = {
                "error": "invalid_request",
                "error_description": "code_verifier must have 43 to 128 characters of RFC 7636",
            }
            return JSONResponse(answer, 400, {"Cache-Control": "no-store", "Pragma": "no-cache"})
        if "client_secret" not in dict(fields):
            fields.append(("client_secret", ""))
        request._form = FormData(fields)
        return await handler(request)

    return handle
