"""The encrypted store behind the sign-ins: keys, rotation, damaged and swapped files."""

import json
import os
import stat
import time

import pytest

import account_store
from account_store import DAY, GRACE, MAX_IDLE, AccountStore, Secret

SECRET = Secret(
    email="first@example.com",
    client_id="client-0001",
    access_token="cookidoo-access-0001",
    refresh_token="cookidoo-refresh-0001",
    expires_at=1234.5,
)


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = 1_800_000_000.0

    monkeypatch.setattr(time, "time", lambda: Clock.now)
    return Clock


@pytest.fixture
def store(tmp_path, clock):
    return AccountStore(tmp_path / "accounts")


def files(store):
    return sorted(store.folder.iterdir())


def test_both_tokens_open_the_entry(store):
    grant = store.create(SECRET)
    for token, kind in ((grant.access_token, "access"), (grant.refresh_token, "refresh")):
        entry = store.find(token, kind)
        assert entry is not None and entry.secret == SECRET
    # Each token only for its own purpose
    assert store.find(grant.access_token, "refresh") is None
    assert store.find(grant.refresh_token, "access") is None


def test_tokens_carry_256_random_bits(store):
    first, second = store.create(SECRET), store.create(SECRET)
    tokens = [first.access_token, first.refresh_token, second.access_token, second.refresh_token]
    parts = [t.partition(".")[2] for t in tokens]
    assert len(set(parts)) == 4 and all(len(p) == 43 for p in parts)  # 32 bytes in base64url


@pytest.mark.parametrize(
    "token", ["", "x", "../../etc/passwd", "a" * 32, "0" * 32 + "." + "A" * 43, "é" * 32 + ".x"]
)
def test_unknown_tokens_find_nothing(store, token):
    store.create(SECRET)
    assert store.find(token, "access") is None and store.find(token, "refresh") is None


def test_a_changed_token_finds_nothing(store):
    token = store.create(SECRET).access_token
    assert store.find(token[:-2] + ("AA" if token[-2:] != "AA" else "BB"), "access") is None


def test_files_and_folder_are_private(store):
    store.create(SECRET)
    (path,) = files(store)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.folder.stat().st_mode) == 0o700


def test_an_open_folder_is_closed_to_others(tmp_path):
    folder = tmp_path / "accounts"
    folder.mkdir(mode=0o755)
    AccountStore(folder)
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_the_file_holds_only_hashes_times_and_ciphertext(store):
    grant = store.create(SECRET)
    (path,) = files(store)
    text = path.read_text()
    values = [SECRET.email, SECRET.client_id, SECRET.access_token, SECRET.refresh_token]
    values += [part for t in (grant.access_token, grant.refresh_token) for part in t.split(".")[1:]]
    assert not [v for v in values if v in text]
    data = json.loads(text)
    assert set(data) == {"version", "renewed_at", "generations", "data"}
    (generation,) = data["generations"]
    assert all(set(generation[k]) == {"check", "key", "expires"} for k in ("access", "refresh"))


def test_the_check_value_does_not_unwrap_the_key(store):
    """The stored hash and the wrapping key are derived separately."""
    token = store.create(SECRET).access_token
    entry = store.find(token, "access")
    slot = entry.file.generations[0].access
    assert account_store.derive(token, "access", "check").hex() == slot.check
    assert account_store.derive(token, "access", "wrap").hex() != slot.check
    aad = f"{entry.id}|access".encode()
    with pytest.raises(ValueError):
        account_store.decrypt(bytes.fromhex(slot.check), slot.key, aad)
    assert account_store.decrypt(account_store.derive(token, "access", "wrap"), slot.key, aad)


def test_every_write_uses_a_new_nonce(store):
    token = store.create(SECRET).access_token
    seen = set()
    for _ in range(5):
        entry = store.find(token, "access")
        seen.add(entry.file.data[:24])
        store.save(entry)
    assert len(seen) == 5


def test_swapped_entries_are_refused(store):
    first = store.create(SECRET)
    second = store.create(SECRET)
    a, b = (store.folder / f"{t.access_token[:32]}.json" for t in (first, second))
    text_a, text_b = a.read_text(), b.read_text()
    a.write_text(text_b)
    b.write_text(text_a)
    assert store.find(first.access_token, "access") is None
    assert store.find(second.refresh_token, "refresh") is None


def test_content_moved_into_another_entry_is_refused(store):
    """Even under the right key, content only opens for the entry it was written for."""
    first, second = store.create(SECRET), store.create(SECRET)
    a, b = (store.folder / f"{t.access_token[:32]}.json" for t in (first, second))
    data = json.loads(a.read_text())
    a.write_text(json.dumps({**data, "data": json.loads(b.read_text())["data"]}))
    assert store.find(first.access_token, "access") is None

    entry = store.find(second.access_token, "access")
    with pytest.raises(ValueError):
        account_store.decrypt(entry.key, entry.file.data, b"0" * 32 + b"|data")


@pytest.mark.parametrize(
    "damage",
    [
        lambda text: "",
        lambda text: text[: len(text) // 2],
        lambda text: "[]",
        lambda text: "null",
        lambda text: "{}",
        lambda text: "\x00\xff",
        lambda text: text.replace('"version":1', '"version":2'),
        lambda text: json.dumps({**json.loads(text), "data": "zz"}),
        lambda text: json.dumps({**json.loads(text), "data": ""}),
        lambda text: json.dumps({**json.loads(text), "renewed_at": "yesterday"}),
    ],
)
def test_damaged_entries_mean_sign_in_again(store, damage):
    grant = store.create(SECRET)
    (path,) = files(store)
    path.write_text(damage(path.read_text()), encoding="latin-1")
    assert store.find(grant.access_token, "access") is None
    assert store.rotate(grant.refresh_token) is None
    store.sweep()  # doesn't fail either


def test_an_interrupted_write_keeps_the_old_entry(store, monkeypatch):
    grant = store.create(SECRET)
    entry = store.find(grant.access_token, "access")
    before = files(store)[0].read_text()

    def no_space(*args):
        raise OSError("no space left")

    monkeypatch.setattr(os, "fsync", no_space)
    with pytest.raises(OSError, match="no space"):
        store.save(entry)
    (path,) = files(store)  # and no temporary file is left behind
    assert path.read_text() == before


# --- Rotation --------------------------------------------------------------------------------


def test_rotation_replaces_both_tokens(store, clock):
    old = store.create(SECRET)
    new = store.rotate(old.refresh_token)
    assert new.access_token != old.access_token and new.refresh_token != old.refresh_token
    assert store.find(new.access_token, "access").secret == SECRET
    assert store.find(new.refresh_token, "refresh").secret == SECRET
    clock.now += GRACE + 1
    assert store.find(old.access_token, "access") is None
    assert store.find(old.refresh_token, "refresh") is None
    assert store.rotate(old.refresh_token) is None
    assert store.find(new.access_token, "access") is not None


def test_a_lost_answer_signs_nobody_out(store, clock):
    old = store.create(SECRET)
    store.rotate(old.refresh_token)  # the answer never arrives
    clock.now += GRACE - 1
    again = store.rotate(old.refresh_token)
    assert again is not None
    clock.now += GRACE + 1
    assert store.find(again.access_token, "access") is not None
    assert store.rotate(again.refresh_token) is not None


def test_two_answers_at_once_are_both_usable(store, clock):
    """A client that renews twice in parallel may keep either answer."""
    old = store.create(SECRET)
    first, second = store.rotate(old.refresh_token), store.rotate(old.refresh_token)
    clock.now += GRACE + 1
    kept = store.rotate(first.refresh_token)
    assert kept is not None
    clock.now += GRACE + 1
    assert store.rotate(second.refresh_token) is None  # the other one ended with that
    assert store.rotate(kept.refresh_token) is not None


def test_after_a_regular_renewal_one_line_is_left(store, clock):
    old = store.create(SECRET)
    first, second, third = (store.rotate(old.refresh_token) for _ in range(3))
    new = store.rotate(second.refresh_token)
    # At once, not after a minute: the other answers and the token they came from
    for grant in (old, first, third):
        assert store.find(grant.access_token, "access") is None
        assert store.rotate(grant.refresh_token) is None
    # The token just used may be repeated, in case this answer gets lost too
    again = store.rotate(second.refresh_token)
    assert again is not None and store.find(second.access_token, "access") is not None
    clock.now += GRACE + 1
    assert store.rotate(second.refresh_token) is None
    last = store.rotate(new.refresh_token)
    assert last is not None and store.rotate(again.refresh_token) is None
    assert len(store.find(last.refresh_token, "refresh").file.generations) == 2


def test_a_token_whose_successor_was_renewed_cannot_be_repeated(store):
    """Otherwise a copy of it would open a second line next to the current one."""
    old = store.create(SECRET)
    new = store.rotate(store.rotate(old.refresh_token).refresh_token)
    assert store.rotate(old.refresh_token) is None
    assert store.find(old.access_token, "access") is None
    assert store.rotate(new.refresh_token) is not None


@pytest.mark.parametrize("kept", [0, 1])
@pytest.mark.parametrize("wait", [0, GRACE - 1, GRACE + 1, 30 * DAY])
def test_after_parallel_renewals_either_answer_goes_on(store, clock, kept, wait):
    old = store.create(SECRET)
    grant = [store.rotate(old.refresh_token) for _ in range(2)][kept]
    for _ in range(3):
        clock.now += wait
        grant = store.rotate(grant.refresh_token)
        assert grant is not None and store.find(grant.access_token, "access") is not None


def test_repeating_the_old_token_does_not_extend_it(store, clock):
    old = store.create(SECRET)
    store.rotate(old.refresh_token)
    for _ in range(3):
        clock.now += GRACE / 4
        assert store.rotate(old.refresh_token) is not None
    clock.now += GRACE / 4 + 1
    assert store.rotate(old.refresh_token) is None


def test_the_entry_does_not_grow(store, clock):
    token = store.create(SECRET).refresh_token
    for _ in range(50):
        store.rotate(token)
    assert len(store.find(token, "refresh").file.generations) <= account_store.MAX_GENERATIONS
    # The repeated token keeps working within its minute, and so do the latest answers
    latest = store.rotate(token)
    clock.now += GRACE + 1
    latest = store.rotate(latest.refresh_token)
    clock.now += GRACE + 1
    latest = store.rotate(latest.refresh_token)
    assert len(store.find(latest.refresh_token, "refresh").file.generations) == 2


def test_access_tokens_expire(store, clock):
    grant = store.create(SECRET)
    clock.now += grant.expires_in - 1
    assert store.find(grant.access_token, "access") is not None
    clock.now += 2
    assert store.find(grant.access_token, "access") is None
    assert store.rotate(grant.refresh_token) is not None


# --- Removal ---------------------------------------------------------------------------------


def test_sweep_removes_what_was_not_renewed_for_180_days(store, clock):
    assert MAX_IDLE == 180 * DAY
    old = store.create(SECRET)
    clock.now += MAX_IDLE - 1
    new = store.create(SECRET)
    assert store.sweep() == 0
    clock.now += 2
    assert store.sweep() == 1
    assert store.find(old.refresh_token, "refresh") is None
    assert store.find(new.refresh_token, "refresh") is not None


def test_an_entry_past_its_time_is_refused_without_a_sweep(store, clock):
    grant = store.create(SECRET)
    clock.now += MAX_IDLE + 1
    assert store.find(grant.refresh_token, "refresh") is None
    assert files(store) == []


def test_sweep_cleans_up_leftovers_but_not_foreign_files(store, clock):
    (store.folder / f"{'a' * 32}.json.tmp").write_text("half")
    (store.folder / "notes.txt").write_text("mine")
    fresh, stale = store.folder / f"{'b' * 32}.json", store.folder / f"{'c' * 32}.json"
    for path, age in ((fresh, 0), (stale, MAX_IDLE + 1)):
        path.write_text("damaged")
        os.utime(path, (clock.now - age, clock.now - age))
    store.sweep()
    assert [p.name for p in files(store)] == [fresh.name, "notes.txt"]


def test_nothing_secret_in_a_repr(store):
    grant = store.create(SECRET)
    entry = store.find(grant.access_token, "access")
    text = f"{grant!r} {entry!r} {entry.secret!r}"
    for value in (grant.access_token, grant.refresh_token, SECRET.access_token, SECRET.email):
        assert value not in text
    assert entry.key.hex() not in text and repr(entry.key) not in text
