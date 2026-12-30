"""
Limits failed logins per e-mail address: LIMIT within WINDOW seconds, then the address has to
wait. Kept in memory only, so counting starts anew when the server does.

Every address is counted, allowed or not, so that the limit does not show who is allowed.
"""

import time
from collections import Counter
from collections.abc import Callable, Iterable
from hashlib import sha256

LIMIT = 5
WINDOW = 15 * 60  # seconds
MAX_OTHERS = 50_000  # addresses remembered besides the known ones; about 15 MB


def _key(address: str) -> bytes:
    """Short and of fixed size, whatever was typed; not the address itself."""
    return sha256(address.encode("utf-8", "replace")).digest()[:16]


class LoginAttempts:
    """
    Call begin() before a login and, if it returned True, end() afterwards. Addresses must be
    normalized. `known` addresses have a table of their own: a flood of made-up addresses can
    push out only other made-up ones.
    """

    def __init__(self, known: Iterable[str], clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._known_keys = {_key(address) for address in known}
        # Times of the failures of an address; the address that failed last is at the end
        self._known: dict[bytes, list[float]] = {}
        self._others: dict[bytes, list[float]] = {}
        self._running: Counter[bytes] = Counter()

    def begin(self, address: str) -> bool:
        """Whether this login may be tried. Running ones count as if they had failed."""
        key = _key(address)
        if len(self._recent(key)) + self._running[key] >= LIMIT:
            return False
        self._running[key] += 1
        return True

    def end(self, address: str, *, failed: bool) -> None:
        key = _key(address)
        self._running[key] -= 1
        if self._running[key] <= 0:
            del self._running[key]
        if not failed:
            return
        table, now = self._table(key), self._clock()
        failures = [*self._recent(key), now]
        table.pop(key, None)
        table[key] = failures
        while self._others:
            oldest = next(iter(self._others))
            if now - self._others[oldest][-1] < WINDOW and len(self._others) <= MAX_OTHERS:
                break
            del self._others[oldest]

    def size(self) -> int:
        """How many addresses are remembered."""
        return len(self._known) + len(self._others)

    def _table(self, key: bytes) -> dict[bytes, list[float]]:
        return self._known if key in self._known_keys else self._others

    def _recent(self, key: bytes) -> list[float]:
        now = self._clock()
        return [t for t in self._table(key).get(key, ()) if now - t < WINDOW]
