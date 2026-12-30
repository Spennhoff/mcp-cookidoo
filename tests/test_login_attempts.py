"""The limit on failed logins per e-mail address."""

import login_attempts
from login_attempts import LIMIT, WINDOW, LoginAttempts

KNOWN, OTHER = "known@example.com", "other@example.com"


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


def attempts(clock=None) -> LoginAttempts:
    return LoginAttempts([KNOWN], clock or Clock())


def fail(log: LoginAttempts, address: str, times: int = 1) -> None:
    for _ in range(times):
        assert log.begin(address)
        log.end(address, failed=True)


def test_five_failures_lock_an_address_whoever_it_is():
    for address in (KNOWN, OTHER):
        log = attempts()
        fail(log, address, LIMIT)
        assert not log.begin(address)
        assert log.begin("someone.else@example.com")


def test_the_lock_ends_after_the_window():
    clock = Clock()
    log = attempts(clock)
    fail(log, KNOWN, LIMIT)
    clock.now += WINDOW - 1
    assert not log.begin(KNOWN)
    clock.now += 1
    assert log.begin(KNOWN)


def test_attempts_at_the_same_time_count_before_they_end():
    log = attempts()
    assert [log.begin(OTHER) for _ in range(LIMIT + 2)] == [True] * LIMIT + [False] * 2
    log.end(OTHER, failed=False)
    assert log.begin(OTHER) and not log.begin(OTHER)


def test_what_did_not_fail_is_not_counted():
    log = attempts()
    for _ in range(LIMIT * 3):
        assert log.begin(KNOWN)
        log.end(KNOWN, failed=False)
    fail(log, KNOWN, LIMIT)


def test_a_flood_is_limited_and_does_not_reset_a_known_address(monkeypatch):
    monkeypatch.setattr(login_attempts, "MAX_OTHERS", 10)
    log = attempts()
    fail(log, KNOWN, LIMIT)
    for n in range(50):
        fail(log, f"flood-{n}@example.com")
    assert not log.begin(KNOWN)
    assert log.size() == 11 and not log._running


def test_old_failures_are_forgotten():
    clock = Clock()
    log = attempts(clock)
    for n in range(20):
        fail(log, f"flood-{n}@example.com")
    clock.now += WINDOW
    fail(log, OTHER)
    assert log.size() == 1


def test_addresses_are_not_kept_in_plain_text():
    log = attempts()
    fail(log, OTHER)
    assert OTHER not in repr(vars(log))
