"""
Encrypted store for the sign-ins of several people, one file per sign-in.

What is encrypted, and with what: each entry has a random 256-bit data key. It encrypts
(AES-256-GCM) the Cookidoo tokens, the e-mail address and the client ID. The data key itself
is only stored wrapped, once under the access token and once under the refresh token that the
person's MCP client holds. Neither token is stored: the file has a check value to recognise
it, derived separately (HKDF) from the key that unwraps. So the files, even with the server's
environment, are not enough to read an entry; the person's token is needed as well.

A token is "<entry ID>.<256 random bits>". The entry ID names the file and is bound into every
ciphertext, so content moved to another entry does not decrypt.

Everything here is synchronous on purpose: a read-modify-write is never interleaved with
another one on the event loop. The store must be used by one process only.
"""

import hmac
import json
import logging
import os
import re
import secrets
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict

Kind = Literal["access", "refresh"]

DAY = 86400
ACCESS_LIFETIME = 3600  # seconds an access token is valid
GRACE = 60  # seconds replaced tokens stay valid, in case the answer with the new ones got lost
MAX_IDLE = 180 * DAY  # an entry whose Cookidoo token was not renewed for this long is removed
MAX_GENERATIONS = 8  # token pairs kept per entry, when a client repeats a renewal
NONCE = 12  # bytes

_TOKEN = re.compile(r"([0-9a-f]{32})\.[A-Za-z0-9_-]{43}")
_FILE_NAME = re.compile(r"[0-9a-f]{32}\.json")

_log = logging.getLogger("cookidoo_mcp")


def derive(token: str, kind: Kind, use: Literal["check", "wrap"]) -> bytes:
    """A 256-bit value from a token: "check" is stored to recognise it, "wrap" never is."""
    info = f"cookidoo-mcp|1|{kind}|{use}".encode()
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=info).derive(token.encode())


def encrypt(key: bytes, data: bytes, aad: bytes) -> str:
    nonce = os.urandom(NONCE)
    return (nonce + AESGCM(key).encrypt(nonce, data, aad)).hex()


def decrypt(key: bytes, box: str, aad: bytes) -> bytes:
    """Raises ValueError if the box is damaged, or was made with another key or for another use."""
    raw = bytes.fromhex(box)
    try:
        return AESGCM(key).decrypt(raw[:NONCE], raw[NONCE:], aad)
    except InvalidTag:
        raise ValueError("cannot decrypt") from None


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Slot(_Model):
    """What is stored about one token."""

    check: str
    key: str  # the data key, wrapped
    expires: float | None  # None: valid until it is replaced

    def is_live(self, now: float) -> bool:
        return self.expires is None or now < self.expires

    def retire(self, now: float) -> None:
        limit = now + GRACE
        self.expires = limit if self.expires is None else min(self.expires, limit)


class Generation(_Model):
    """An access token and the refresh token issued with it."""

    access: Slot
    refresh: Slot


class EntryFile(_Model):
    version: Literal[1] = 1
    renewed_at: float  # when Cookidoo last issued tokens for this entry
    generations: list[Generation]
    data: str  # Secret, encrypted


@dataclass(frozen=True)
class Secret:
    """The encrypted part of an entry."""

    email: str = field(repr=False)
    client_id: str
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_at: float


@dataclass
class Entry:
    id: str
    key: bytes = field(repr=False)
    file: EntryFile = field(repr=False)
    secret: Secret
    slot: Slot | None = field(default=None, repr=False)  # of the token that opened it


@dataclass(frozen=True)
class Grant:
    """New tokens for the MCP client. They exist only here: the store cannot show them again."""

    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    expires_in: int = ACCESS_LIFETIME


def _data_aad(entry_id: str) -> bytes:
    return f"{entry_id}|data".encode()


def _slot_aad(entry_id: str, kind: Kind) -> bytes:
    return f"{entry_id}|{kind}".encode()


class AccountStore:
    """
    The entries in one folder. Lookups return None for whatever is not a valid sign-in: an
    unknown, expired or replaced token, a removed or a damaged entry. OSError means that the
    folder could not be read or written, which says nothing about the sign-in.
    """

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        if folder.stat().st_mode & 0o077:
            folder.chmod(0o700)

    def create(self, secret: Secret) -> Grant:
        now = time.time()
        entry = Entry(
            id=secrets.token_hex(16),
            key=AESGCM.generate_key(256),
            file=EntryFile(renewed_at=now, generations=[], data=""),
            secret=secret,
        )
        grant = self._add_generation(entry, now)
        self.save(entry)
        return grant

    def find(self, token: str, kind: Kind, *, expired: bool = False) -> Entry | None:
        """The entry a token opens. With `expired`, also for a token past its time."""
        match = _TOKEN.fullmatch(token)
        if not match:
            return None
        entry_id, now = match[1], time.time()
        file = self._load(entry_id)
        if file is None:
            return None
        if now - file.renewed_at > MAX_IDLE:
            self.delete(entry_id)
            return None
        slot = self._slot(file, token, kind)
        if slot is None or not (expired or slot.is_live(now)):
            return None
        try:
            key = decrypt(derive(token, kind, "wrap"), slot.key, _slot_aad(entry_id, kind))
        except ValueError:
            self._report_damage()
            return None
        entry = self._open(entry_id, key, file)
        if entry:
            entry.slot = slot
        return entry

    def reload(self, entry: Entry) -> Entry | None:
        """The entry as it is on disk now."""
        file = self._load(entry.id)
        return self._open(entry.id, entry.key, file) if file else None

    def rotate(self, refresh_token: str) -> Grant | None:
        """
        New tokens for a refresh token. The replaced ones stay valid for GRACE seconds: if the
        answer gets lost, the client repeats the request with the token it still has.

        Such a repetition does not touch the tokens of the lost answer (a client that asked
        twice in parallel may have kept them). Once one of the answers is itself renewed, the
        client has chosen: the other answers and the token they came from end at once.
        """
        entry = self.find(refresh_token, "refresh")
        if entry is None:
            return None
        now = time.time()
        if entry.slot and entry.slot.expires is None:
            used = next(g for g in entry.file.generations if g.refresh is entry.slot)
            used.access.retire(now)
            used.refresh.retire(now)
            entry.file.generations = [used]
        grant = self._add_generation(entry, now)
        self.save(entry)
        return grant

    def save(self, entry: Entry) -> None:
        """Encrypt the entry's secret again and replace its file in one step."""
        entry.file.data = encrypt(
            entry.key, json.dumps(asdict(entry.secret)).encode(), _data_aad(entry.id)
        )
        path = self._path(entry.id)
        temporary = path.with_suffix(".json.tmp")
        temporary.unlink(missing_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            with os.fdopen(os.open(temporary, flags, 0o600), "w", encoding="utf-8") as f:
                f.write(entry.file.model_dump_json())
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, path)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        self._sync_folder()

    def delete(self, entry_id: str) -> None:
        self._path(entry_id).unlink(missing_ok=True)
        self._sync_folder()

    def sweep(self) -> int:
        """
        Remove entries not renewed for MAX_IDLE (damaged ones by the age of the file) and
        temporary files of an interrupted write. Returns the number of entries removed.
        """
        now, removed = time.time(), 0
        for path in list(self.folder.iterdir()):
            if path.name.endswith(".json.tmp"):
                path.unlink(missing_ok=True)
            elif _FILE_NAME.fullmatch(path.name):
                file = self._load(path.stem)
                last = file.renewed_at if file else path.stat().st_mtime
                if now - last > MAX_IDLE:
                    self.delete(path.stem)
                    removed += 1
        return removed

    # --- Internals ---

    def _path(self, entry_id: str) -> Path:
        return self.folder / f"{entry_id}.json"

    def _sync_folder(self) -> None:
        """Make a rename or removal survive a power cut."""
        descriptor = os.open(self.folder, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _report_damage() -> None:
        _log.warning("A stored sign-in is damaged: that person has to sign in again")

    def _load(self, entry_id: str) -> EntryFile | None:
        try:
            return EntryFile.model_validate_json(self._path(entry_id).read_bytes())
        except FileNotFoundError:
            return None
        except ValueError:  # includes pydantic's ValidationError; its text quotes the file
            self._report_damage()
            return None

    def _open(self, entry_id: str, key: bytes, file: EntryFile) -> Entry | None:
        try:
            secret = Secret(**json.loads(decrypt(key, file.data, _data_aad(entry_id))))
        except (ValueError, TypeError):
            self._report_damage()
            return None
        return Entry(entry_id, key, file, secret)

    @staticmethod
    def _slot(file: EntryFile, token: str, kind: Kind) -> Slot | None:
        check = derive(token, kind, "check").hex()
        for generation in file.generations:
            slot: Slot = getattr(generation, kind)
            if hmac.compare_digest(slot.check.encode(), check.encode()):
                return slot
        return None

    @staticmethod
    def _add_generation(entry: Entry, now: float) -> Grant:
        def issue(kind: Kind, expires: float | None) -> tuple[str, Slot]:
            token = f"{entry.id}.{secrets.token_urlsafe(32)}"
            key = encrypt(derive(token, kind, "wrap"), entry.key, _slot_aad(entry.id, kind))
            check = derive(token, kind, "check").hex()
            return token, Slot(check=check, key=key, expires=expires)

        access_token, access = issue("access", now + ACCESS_LIFETIME)
        refresh_token, refresh = issue("refresh", None)
        live = [
            g for g in entry.file.generations if g.access.is_live(now) or g.refresh.is_live(now)
        ]
        while len(live) >= MAX_GENERATIONS:
            # The oldest, but not the token just used: its owner may need it once more
            live.remove(next(g for g in live if g.refresh is not entry.slot))
        entry.file.generations = [*live, Generation(access=access, refresh=refresh)]
        return Grant(access_token, refresh_token)


def with_tokens(entry: Entry, access: str, refresh: str, expires_at: float) -> Entry:
    """The entry with newly issued Cookidoo tokens."""
    secret = replace(
        entry.secret, access_token=access, refresh_token=refresh, expires_at=expires_at
    )
    file = entry.file.model_copy(update={"renewed_at": time.time()})
    return Entry(entry.id, entry.key, file, secret)
