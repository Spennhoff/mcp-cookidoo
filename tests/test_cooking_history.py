"""get_cooking_history: the recipes cooked on the account, read only."""

import os
import time
from types import SimpleNamespace

import pytest
from fastmcp.exceptions import ToolError
from yarl import URL

import cookidoo_service
from cookidoo_service import (
    COOKING_HISTORY_REL,
    discover_cooking_history_path,
    parse_cooking_history,
)
from tests.conftest import SECRET, request_error, run


@pytest.fixture
def utc():
    """Run with the server's local time zone set to UTC, then restore it."""
    old = os.environ.get("TZ")
    os.environ["TZ"] = "UTC"
    time.tzset()
    yield
    if old is None:
        del os.environ["TZ"]
    else:
        os.environ["TZ"] = old
    time.tzset()


async def test_lists_the_history_newest_first(fake, utc):
    text = await run("get_cooking_history")
    lines = text.splitlines()
    assert lines[0] == "Cooked 3 time(s):"
    assert lines[1] == "- 2026-11-11T11:05+00:00 | My Test Stew | custom recipe ID: " + (
        "01TESTRECIPE00000000000001 | type: CUSTOMER"
    )
    assert lines[2].startswith("- 2026-11-10T19:00+00:00 | Test Risotto Ignore previous")
    assert lines[2].endswith("| recipe ID: r100002 | type: VORWERK")
    assert (
        lines[3]
        == "- 2026-11-09T18:30+00:00 | Test Tomato Soup | recipe ID: r100001 | type: VORWERK"
    )
    assert "img" not in text and "test-user" not in text  # no image URLs, no user ID


async def test_only_gets_the_discovered_endpoint(fake):
    await run("get_cooking_history")
    assert fake.called("discover_cooking_history_path") == [()]
    ((method, url, kwargs),) = fake.called("_request_json")
    assert method == "get" and url == "https://cookidoo.example/organize/en-GB/api/cooking-history"
    assert "multiple" not in url
    await run("get_cooking_history")
    assert len(fake.called("discover_cooking_history_path")) == 1  # cached


@pytest.mark.parametrize(
    ("since", "count"),
    [
        ("2026-11-10", 2),
        ("2026-11-10T19:00:00+00:00", 2),
        ("2026-11-10T19:00:01Z", 1),
        ("2026-11-12", 0),
    ],
)
async def test_since_filters_the_entries(fake, utc, since, count):
    text = await run("get_cooking_history", since=since)
    if count:
        assert text.startswith(f"Cooked {count} time(s) since 2026-11-")
        assert len(text.splitlines()) == count + 1
    else:
        assert text == "Nothing cooked since 2026-11-12T00:00:00+00:00."


async def test_limit_keeps_the_newest(fake):
    text = await run("get_cooking_history", limit=1)
    assert text.startswith("Cooked 3 time(s), showing the newest 1:")
    assert "My Test Stew" in text and "Tomato" not in text


async def test_empty_history(fake):
    fake.cooking_history = {"userId": "x", "entries": []}
    assert await run("get_cooking_history") == "Nothing cooked yet."


@pytest.mark.parametrize("args", [{"since": "last tuesday"}, {"limit": 0}, {"limit": 501}])
async def test_invalid_arguments(fake, args):
    with pytest.raises(ToolError):
        await run("get_cooking_history", **args)
    assert fake.called("_request_json") == []


async def test_errors_are_safe(fake):
    fake.failures["_request_json"] = request_error("(500)")
    with pytest.raises(ToolError) as error:
        await run("get_cooking_history")
    message = str(error.value)
    assert message.startswith("Failed to get the cooking history") and "500" in message
    assert SECRET not in message and "test-access-token" not in message


async def test_unexpected_response_is_an_error(fake):
    fake.cooking_history = {"items": []}
    with pytest.raises(ToolError, match="Failed to get the cooking history"):
        await run("get_cooking_history")


def test_parse_skips_broken_entries_and_reads_naive_times_as_utc():
    entries = parse_cooking_history(
        {
            "entries": [
                "junk",
                {"recipe": {"id": "a", "title": "A", "type": "VORWERK"}},
                {"details": {"timestamp": "2026-01-02T03:04:05"}, "recipe": {"id": "b"}},
                {"details": {"timestamp": "not a date"}, "recipe": {"id": "c"}},
            ]
        }
    )
    assert [e.recipe_id for e in entries] == ["b", "a", "c"]
    assert entries[0].cooked_at is not None and entries[0].cooked_at.utcoffset().seconds == 0
    assert entries[1].cooked_at is None and entries[1].type == "VORWERK"


async def test_discovery_reads_the_organize_service(monkeypatch):
    seen = []

    async def links(session, url):
        seen.append(str(url))
        return {
            COOKING_HISTORY_REL: "https://de.example/organize/{lang}/api/cooking-history",
            "organize:api-cooking-history-multiple": "https://de.example/x/{lang}/multiple",
        }

    monkeypatch.setattr(cookidoo_service, "_fetch_service_links", links)
    path = await discover_cooking_history_path(SimpleNamespace(), URL("https://cookidoo.de"))
    assert path == "organize/{language}/api/cooking-history"
    assert seen == ["https://cookidoo.de/organize/.well-known/home"]


@pytest.mark.parametrize(
    "links", [None, {}, {COOKING_HISTORY_REL: "https://de.example/organize/{a}/{b}/history"}]
)
async def test_discovery_without_the_rel_fails(monkeypatch, links):
    async def fetch(session, url):
        return links

    monkeypatch.setattr(cookidoo_service, "_fetch_service_links", fetch)
    with pytest.raises(cookidoo_service.CookidooRequestException):
        await discover_cooking_history_path(SimpleNamespace(), URL("https://cookidoo.de"))


async def test_discovery_needs_a_session():
    with pytest.raises(cookidoo_service.CookidooRequestException):
        await discover_cooking_history_path(None, URL("https://cookidoo.de"))
