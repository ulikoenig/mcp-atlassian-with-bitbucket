"""Paging loops and the per-call byte ceiling bound what one call retains."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import (
    _MAX_PAGES,
    BitbucketClient,
)
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import BitbucketConfig
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.transport import (
    _BoundedStream,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.http import (
    CALL_BYTES_FACTOR,
    CallBudget,
    ResponseTooLargeError,
)


class TestCallBudgetBytes:
    def test_sum_over_many_responses_is_capped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATLASSIAN_MAX_RESPONSE_BYTES", "1000")
        budget = CallBudget()
        for _ in range(CALL_BYTES_FACTOR):
            budget.add_bytes(1000)  # each response is within its own limit
        with pytest.raises(ResponseTooLargeError):
            budget.add_bytes(1)

    def test_limit_zero_turns_the_ceiling_off(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATLASSIAN_MAX_RESPONSE_BYTES", "0")
        budget = CallBudget()
        budget.add_bytes(10**12)

    def test_bitbucket_stream_counts_into_the_budget(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATLASSIAN_MAX_RESPONSE_BYTES", "1000")
        budget = CallBudget()

        def read() -> int:
            response = httpx.Response(200, content=b"x" * 900)
            stream = _BoundedStream(response, None, 1000, budget)
            return sum(len(piece) for piece in stream)

        for _ in range(CALL_BYTES_FACTOR):
            read()
        with pytest.raises(ResponseTooLargeError):
            for _ in range(CALL_BYTES_FACTOR):
                read()


class TestBitbucketServerPages:
    @staticmethod
    def _client() -> Any:
        client = BitbucketClient.__new__(BitbucketClient)
        client.config = BitbucketConfig(
            url="https://bitbucket.example.com",
            auth_type="pat",
            personal_token="t",
        )
        return client

    def test_paginate_stops_after_the_page_cap(self) -> None:
        client = self._client()
        calls: list[int] = []

        def request(method: str, path: str, **kw: Any) -> dict[str, Any]:
            start = kw["params"]["start"]
            calls.append(start)
            return {
                "values": [{"n": start}],
                "isLastPage": False,
                "nextPageStart": start + 1,
            }

        client._request = request
        client._paginate("/x", max_results=10**6)
        assert len(calls) == _MAX_PAGES

    def test_paginate_stops_when_start_does_not_advance(self) -> None:
        client = self._client()
        calls: list[int] = []

        def request(method: str, path: str, **kw: Any) -> dict[str, Any]:
            calls.append(1)
            return {"values": [{"n": 1}], "isLastPage": False, "nextPageStart": 0}

        client._request = request
        client._paginate("/x", max_results=10**6)
        assert len(calls) == 1

    def test_code_search_stops_after_the_page_cap(self) -> None:
        client = self._client()
        calls: list[int] = []

        def request(method: str, path: str, **kw: Any) -> dict[str, Any]:
            start = kw["json_data"]["entities"]["code"]["start"]
            calls.append(start)
            return {
                "code": {
                    "values": [{"n": start}],
                    "isLastPage": False,
                    "nextStart": start + 1,
                }
            }

        client._request = request
        client._search_code_server("q", None, None, max_results=10**6)
        assert len(calls) == _MAX_PAGES
