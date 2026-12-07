"""A Bitbucket upstream cannot pin a worker thread or exhaust memory."""

from __future__ import annotations

import gzip
import threading
import time
import tracemalloc
import zlib
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket import (
    client as client_module,
)
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import BitbucketClient
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import BitbucketConfig
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.transport import (
    BoundedTransport,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.http import (
    CallBudget,
    ResponseTooLargeError,
    UpstreamCallAborted,
)

LIMIT = 1024 * 1024


@pytest.fixture(autouse=True)
def _limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATLASSIAN_MAX_RESPONSE_BYTES", str(LIMIT))
    monkeypatch.delenv("ATLASSIAN_RETRY_MAX_RETRY_AFTER", raising=False)


def _config() -> BitbucketConfig:
    return BitbucketConfig(
        url="https://bitbucket.company.com",
        auth_type="pat",
        personal_token="t",
        project_key="PROJ",
    )


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> Any:
    client = BitbucketClient.__new__(BitbucketClient)
    client.config = _config()
    client._http = httpx.Client(
        transport=BoundedTransport(httpx.MockTransport(handler)),
        follow_redirects=True,
    )
    return client


def _bomb(megabytes: int = 100, wbits: int = 31) -> bytes:
    """A few hundred kilobytes that decode to ``megabytes`` of zeros."""
    packer = zlib.compressobj(9, zlib.DEFLATED, wbits)
    block = bytes(1024 * 1024)
    return b"".join(packer.compress(block) for _ in range(megabytes)) + packer.flush()


class TestRetryAfter:
    def _throttled(self, value: str) -> tuple[Any, list[float]]:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, headers={"Retry-After": value})
            return httpx.Response(200, json={"ok": True})

        return _client(handler), []

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("1000000000", 60.0),
            ("1e308", 60.0),
            ("inf", 1.0),
            ("-inf", 1.0),
            ("nan", 1.0),
            ("-5", 1.0),
            ("soon", 1.0),
            ("3", 3.0),
        ],
    )
    def test_wait_is_capped_and_sane(
        self, monkeypatch: pytest.MonkeyPatch, value: str, expected: float
    ) -> None:
        client, _ = self._throttled(value)
        waits: list[float] = []
        monkeypatch.setattr(client_module.time, "sleep", waits.append)
        assert client._request("GET", "/x") == {"ok": True}
        assert waits == [expected]

    def test_cap_follows_the_environment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ATLASSIAN_RETRY_MAX_RETRY_AFTER", "5")
        client, _ = self._throttled("1000")
        waits: list[float] = []
        monkeypatch.setattr(client_module.time, "sleep", waits.append)
        client._request("GET", "/x")
        assert waits == [5.0]

    def test_abort_wakes_a_waiting_call(self) -> None:
        client, _ = self._throttled("60")
        budget = CallBudget(time.monotonic() + 30)
        timer = threading.Timer(0.2, budget.abort)
        timer.start()
        started = time.monotonic()
        with pytest.raises(UpstreamCallAborted):
            budget.run(lambda: client._request("GET", "/x"))
        timer.cancel()
        assert time.monotonic() - started < 5

    def test_stopped_call_sends_no_more_requests(self) -> None:
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={})

        client = _client(handler)
        budget = CallBudget(time.monotonic() + 30)
        budget.abort()
        with pytest.raises(UpstreamCallAborted):
            budget.run(lambda: client._request("GET", "/x"))
        assert sent == []

    def test_expired_deadline_sends_no_request(self) -> None:
        client = _client(lambda request: httpx.Response(200, json={}))
        budget = CallBudget(time.monotonic() - 1)
        with pytest.raises(TimeoutError):
            budget.run(lambda: client._request("GET", "/x"))


class TestTimeouts:
    def test_request_timeouts_are_capped_at_the_deadline(self) -> None:
        seen: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(request.extensions["timeout"])
            return httpx.Response(200, json={})

        client = _client(handler)
        budget = CallBudget(time.monotonic() + 5)
        budget.run(lambda: client._request("GET", "/x"))
        assert set(seen) == {"connect", "read", "write", "pool"}
        assert all(value is not None and value <= 5 for value in seen.values())

    def test_a_dripping_body_ends_at_the_deadline(self) -> None:
        class Drip(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                while True:
                    time.sleep(0.05)
                    yield b"x"

        client = _client(lambda request: httpx.Response(200, stream=Drip()))
        budget = CallBudget(time.monotonic() + 0.3)
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            budget.run(lambda: client._request("GET", "/x"))
        assert time.monotonic() - started < 5


class TestResponseSize:
    def test_compressed_bomb_stops_near_the_limit(self) -> None:
        body = _bomb()
        assert len(body) < 400_000
        client = _client(
            lambda request: httpx.Response(
                200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(body)
            )
        )
        tracemalloc.start()
        try:
            with pytest.raises(ResponseTooLargeError):
                client._request("GET", "/x")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert peak < 8 * LIMIT

    def test_raw_response_is_bounded_too(self) -> None:
        body = _bomb(wbits=zlib.MAX_WBITS)
        client = _client(
            lambda request: httpx.Response(
                200,
                headers={"Content-Encoding": "deflate"},
                stream=httpx.ByteStream(body),
            )
        )
        with pytest.raises(ResponseTooLargeError):
            client._request("GET", "/x", raw_response=True)

    def test_announced_length_over_the_limit_is_refused_unread(self) -> None:
        class Unreadable(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                raise AssertionError("body must not be read")
                yield b""

        client = _client(
            lambda request: httpx.Response(
                200,
                headers={"Content-Length": str(LIMIT + 1)},
                stream=Unreadable(),
            )
        )
        with pytest.raises(ResponseTooLargeError):
            client._request("GET", "/x")

    def test_unannounced_plain_body_is_cut_at_the_limit(self) -> None:
        class Endless(httpx.SyncByteStream):
            def __iter__(self) -> Iterator[bytes]:
                while True:
                    yield bytes(64 * 1024)

        client = _client(lambda request: httpx.Response(200, stream=Endless()))
        with pytest.raises(ResponseTooLargeError):
            client._request("GET", "/x")

    def test_redirect_bodies_are_bounded(self) -> None:
        body = _bomb()

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/start"):
                return httpx.Response(
                    302,
                    headers={
                        "Location": "/rest/api/1.0/end",
                        "Content-Encoding": "gzip",
                    },
                    stream=httpx.ByteStream(body),
                )
            return httpx.Response(200, json={"ok": True})

        client = _client(handler)
        with pytest.raises(ResponseTooLargeError):
            client._request("GET", "/start")

    def test_unsupported_encoding_is_refused(self) -> None:
        client = _client(
            lambda request: httpx.Response(
                200, headers={"Content-Encoding": "br"}, stream=httpx.ByteStream(b"x")
            )
        )
        with pytest.raises(httpx.DecodingError):
            client._request("GET", "/x")

    def test_limit_zero_turns_the_check_off(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ATLASSIAN_MAX_RESPONSE_BYTES", "0")
        payload = b'{"v": "' + b"a" * (2 * LIMIT) + b'"}'
        client = _client(
            lambda request: httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                stream=httpx.ByteStream(payload),
            )
        )
        assert len(client._request("GET", "/x")["v"]) == 2 * LIMIT


class TestDecoding:
    @pytest.mark.parametrize("wbits", [31, zlib.MAX_WBITS, -zlib.MAX_WBITS])
    def test_normal_responses_decode(self, wbits: int) -> None:
        packer = zlib.compressobj(6, zlib.DEFLATED, wbits)
        body = packer.compress(b'{"values": [1, 2, 3]}') + packer.flush()
        coding = "gzip" if wbits == 31 else "deflate"
        client = _client(
            lambda request: httpx.Response(
                200,
                headers={
                    "Content-Encoding": coding,
                    "Content-Type": "application/json",
                },
                stream=httpx.ByteStream(body),
            )
        )
        assert client._request("GET", "/x") == {"values": [1, 2, 3]}

    def test_multi_member_gzip_decodes(self) -> None:
        body = gzip.compress(b'{"a": ') + gzip.compress(b"1}")
        client = _client(
            lambda request: httpx.Response(
                200,
                headers={
                    "Content-Encoding": "gzip",
                    "Content-Type": "application/json",
                },
                stream=httpx.ByteStream(body),
            )
        )
        assert client._request("GET", "/x") == {"a": 1}

    def test_corrupt_data_is_a_decoding_error(self) -> None:
        client = _client(
            lambda request: httpx.Response(
                200,
                headers={"Content-Encoding": "gzip"},
                stream=httpx.ByteStream(b"not gzip at all"),
            )
        )
        with pytest.raises(httpx.DecodingError):
            client._request("GET", "/x")

    def test_identity_content_encoding_is_passed_through(self) -> None:
        client = _client(
            lambda request: httpx.Response(
                200,
                headers={
                    "Content-Encoding": "identity",
                    "Content-Type": "application/json",
                },
                stream=httpx.ByteStream(b'{"a": 1}'),
            )
        )
        assert client._request("GET", "/x") == {"a": 1}


class TestInstallation:
    def test_real_client_is_wrapped_including_proxy_mounts(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("BITBUCKET_URL", "https://bitbucket.company.com")
        config = BitbucketConfig(
            url="https://bitbucket.company.com",
            auth_type="pat",
            personal_token="t",
            project_key="PROJ",
            https_proxy="http://127.0.0.1:9",
        )
        client = BitbucketClient.__new__(BitbucketClient)
        client.config = config
        http = client._create_http_client()
        try:
            assert isinstance(http._transport, BoundedTransport)
            mounts = [m for m in http._mounts.values() if m is not None]
            assert mounts
            assert all(isinstance(m, BoundedTransport) for m in mounts)
        finally:
            http.close()


class TestSockets:
    @staticmethod
    def _serve(script: Callable[[Any], None]) -> tuple[str, Callable[[], None]]:
        import socket

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        stop = threading.Event()

        def run() -> None:
            listener.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except OSError:
                    continue
                threading.Thread(target=script, args=(conn,), daemon=True).start()

        threading.Thread(target=run, daemon=True).start()

        def close() -> None:
            stop.set()
            listener.close()

        return f"http://127.0.0.1:{listener.getsockname()[1]}", close

    def _real_client(self, url: str, monkeypatch: pytest.MonkeyPatch) -> Any:
        monkeypatch.setenv("BITBUCKET_URL", url)
        client = BitbucketClient.__new__(BitbucketClient)
        client.config = BitbucketConfig(url=url, auth_type="pat", personal_token="t")
        client._http = client._create_http_client()
        return client

    def test_a_header_drip_ends_at_the_deadline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def script(conn: Any) -> None:
            try:
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\n")
                for _ in range(200):
                    time.sleep(0.2)
                    conn.sendall(b"X-A: b\r\n")
            except OSError:
                pass

        url, close = self._serve(script)
        try:
            client = self._real_client(url, monkeypatch)
            budget = CallBudget(time.monotonic() + 1.0)
            started = time.monotonic()
            with pytest.raises((TimeoutError, httpx.TimeoutException)):
                budget.run(lambda: client._request("GET", "/x"))
            assert time.monotonic() - started < 3
        finally:
            close()

    def test_a_server_that_never_answers_ends_at_the_deadline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def script(conn: Any) -> None:
            time.sleep(10)
            conn.close()

        url, close = self._serve(script)
        try:
            client = self._real_client(url, monkeypatch)
            budget = CallBudget(time.monotonic() + 0.5)
            started = time.monotonic()
            with pytest.raises((TimeoutError, httpx.TimeoutException)):
                budget.run(lambda: client._request("GET", "/x"))
            assert time.monotonic() - started < 3
        finally:
            close()


class TestBodilessResponses:
    def test_head_with_a_large_content_length_is_not_refused(self) -> None:
        client = _client(
            lambda request: httpx.Response(
                200, headers={"Content-Length": str(10 * LIMIT)}
            )
        )
        response = client._http.request("HEAD", "https://h/x")
        assert response.status_code == 200

    def test_gzip_trailing_bytes_are_ignored(self) -> None:
        body = gzip.compress(b'{"a": 1}') + bytes(10)
        client = _client(
            lambda request: httpx.Response(
                200,
                headers={
                    "Content-Encoding": "gzip",
                    "Content-Type": "application/json",
                },
                stream=httpx.ByteStream(body),
            )
        )
        assert client._request("GET", "/x") == {"a": 1}
