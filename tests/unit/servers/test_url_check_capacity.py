"""A burst of request URLs is queued, cached and sized, not refused at once."""

from __future__ import annotations

import threading
import time

import anyio
import pytest

from mcp_atlassian_with_bitbucket_and_privacy.servers import async_utils
from mcp_atlassian_with_bitbucket_and_privacy.utils import urls

pytestmark = pytest.mark.anyio


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MCP_ALLOWED_URL_DOMAINS", raising=False)
    monkeypatch.setenv("JIRA_URL", "https://jira.corp.example")
    monkeypatch.delenv(async_utils.URL_CHECK_WORKERS_ENV, raising=False)


def _fake_dns(monkeypatch: pytest.MonkeyPatch, delay: float = 0.0) -> list[str]:
    lookups: list[str] = []

    def getaddrinfo(host, port, *args, **kwargs):
        lookups.append(host)
        time.sleep(delay)
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(urls.socket, "getaddrinfo", getaddrinfo)
    return lookups


async def test_passed_url_is_not_looked_up_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lookups = _fake_dns(monkeypatch)
    for _ in range(5):
        assert await async_utils.run_url_check("https://jira.corp.example") is None
    assert lookups == ["jira.corp.example"]


async def test_cache_expires(monkeypatch: pytest.MonkeyPatch) -> None:
    lookups = _fake_dns(monkeypatch)
    monkeypatch.setattr(async_utils, "URL_CHECK_CACHE_TTL", 0.05)
    await async_utils.run_url_check("https://jira.corp.example")
    await anyio.sleep(0.1)
    await async_utils.run_url_check("https://jira.corp.example")
    assert len(lookups) == 2


async def test_refused_url_is_not_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        urls.socket,
        "getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 0))],
    )
    for _ in range(2):
        assert await async_utils.run_url_check("https://evil.example.test")


async def test_burst_wider_than_the_pool_is_queued(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """20 callers on 4 threads and distinct hosts all get an answer."""
    lookups = _fake_dns(monkeypatch, delay=0.05)
    monkeypatch.setattr(async_utils, "URL_CHECK_QUEUE_WAIT", 5.0)
    results: list[str | None] = []

    async def one(n: int) -> None:
        results.append(await async_utils.run_url_check(f"https://h{n}.example.test"))

    async with anyio.create_task_group() as tg:
        for n in range(20):
            tg.start_soon(one, n)
    assert results == [None] * 20
    assert len(lookups) == 20


async def test_parallel_calls_with_one_url_share_its_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Parallel calls of one tenant wait for the running check of their URL.

    The lookup takes longer than the queue wait, and there is one thread:
    without sharing the check, four of the five calls were refused as busy.
    """
    lookups = _fake_dns(monkeypatch, delay=0.3)
    monkeypatch.setenv(async_utils.URL_CHECK_WORKERS_ENV, "1")
    monkeypatch.setattr(async_utils, "URL_CHECK_QUEUE_WAIT", 0.1)
    results: list[str | None] = []

    async def one() -> None:
        results.append(await async_utils.run_url_check("https://bb.example.test"))

    async with anyio.create_task_group() as tg:
        for _ in range(5):
            tg.start_soon(one)
    assert results == [None] * 5
    assert lookups == ["bb.example.test"]


async def test_wait_for_a_thread_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()

    def getaddrinfo(host, port, *args, **kwargs):
        release.wait(5)
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(urls.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setenv(async_utils.URL_CHECK_WORKERS_ENV, "1")
    monkeypatch.setattr(async_utils, "URL_CHECK_QUEUE_WAIT", 0.1)
    try:
        async with anyio.create_task_group() as tg:
            tg.start_soon(async_utils.run_url_check, "https://slow.example.test")
            await anyio.sleep(0.1)
            started = time.monotonic()
            with pytest.raises(async_utils.UrlCheckBusy):
                await async_utils.run_url_check("https://other.example.test")
            assert time.monotonic() - started < 2
            release.set()
    finally:
        release.set()


async def test_worker_count_is_configurable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(async_utils.URL_CHECK_WORKERS_ENV, "7")
    sem = async_utils._url_check_semaphore(trusted=False)
    taken = 0
    while sem.acquire(blocking=False):
        taken += 1
    for _ in range(taken):
        sem.release()
    assert taken == 7
