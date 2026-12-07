"""Connection failures of a pinned connection say nothing about the target.

``sock.connect`` errors (``[Errno 111] Connection refused``, ``timed out``)
tell a caller who named the host which ports of the server's network are open.
For every host that is not the operator's own service the failure is therefore
one constant message; the operator's own hosts keep the real error, and a
stopped call (``UpstreamCallAborted``) stays what it is.
"""

from __future__ import annotations

import logging
import socket
from collections.abc import Iterable
from typing import Any
from unittest.mock import patch

import httpcore
import pytest
import requests

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket import (
    transport as transport_module,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.http import (
    CallBudget,
    UpstreamCallAborted,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.ssrf_adapter import (
    _pinned_create_connection,
    mount_ssrf_pinning,
)

_ADAPTER = "mcp_atlassian_with_bitbucket_and_privacy.utils.ssrf_adapter"
_PUBLIC = "93.184.216.34"
_SENTINEL = "ECONNSENTINEL"
_NEUTRAL = "SSRF blocked: connection to {host} refused"
_ERRORS = (
    OSError(111, f"{_SENTINEL} Connection refused"),
    TimeoutError(f"{_SENTINEL} timed out"),
    ConnectionResetError(104, f"{_SENTINEL} reset by peer"),
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "JIRA_URL",
        "CONFLUENCE_URL",
        "BITBUCKET_URL",
        "MCP_ALLOWED_URL_DOMAINS",
    ):
        monkeypatch.delenv(name, raising=False)


def _gai(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC, port))]


class _FailingSock:
    def __init__(self, error: BaseException, on_connect: Any = None) -> None:
        self._error = error
        self._on_connect = on_connect

    def setsockopt(self, *args: Any) -> None:
        return None

    def settimeout(self, value: Any) -> None:
        return None

    def bind(self, *args: Any) -> None:
        return None

    def connect(self, address: Any) -> None:
        if self._on_connect is not None:
            self._on_connect()
        raise self._error

    def close(self) -> None:
        return None


def _connect(
    host: str, error: BaseException, *, on_connect: Any = None, budget: Any = None
) -> None:
    def call() -> None:
        _pinned_create_connection((host, 443))

    with (
        patch(f"{_ADAPTER}.socket.getaddrinfo", side_effect=_gai),
        patch(
            f"{_ADAPTER}.socket.socket",
            side_effect=lambda *a: _FailingSock(error, on_connect),
        ),
    ):
        if budget is not None:
            budget.run(call)
        else:
            call()


def _assert_neutral(text: str) -> None:
    assert _SENTINEL not in text
    assert "Errno" not in text
    assert _PUBLIC not in text
    assert "timed out" not in text
    assert "reset by peer" not in text


@pytest.mark.security_regression
@pytest.mark.parametrize("error", _ERRORS)
def test_connect_failure_to_a_request_named_host_is_constant(
    error: BaseException, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG), pytest.raises(OSError) as excinfo:
        _connect("probe.example.test", error)

    assert str(excinfo.value) == _NEUTRAL.format(host="probe.example.test")
    _assert_neutral(str(excinfo.value))
    _assert_neutral(caplog.text)
    assert "probe.example.test" in caplog.text
    assert excinfo.value.__cause__ is None


@pytest.mark.security_regression
def test_connect_failure_to_an_allowlisted_host_is_constant(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("MCP_ALLOWED_URL_DOMAINS", "corp.example.com")

    with caplog.at_level(logging.DEBUG), pytest.raises(OSError) as excinfo:
        _connect("dc.corp.example.com", _ERRORS[0])

    assert str(excinfo.value) == _NEUTRAL.format(host="dc.corp.example.com")
    _assert_neutral(caplog.text)


@pytest.mark.security_regression
def test_the_operators_own_host_keeps_the_real_connect_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("JIRA_URL", "https://jira.corp.example:443")

    with pytest.raises(OSError) as excinfo:
        _connect("jira.corp.example", _ERRORS[0])

    assert _SENTINEL in str(excinfo.value)


@pytest.mark.security_regression
def test_a_stopped_call_stays_a_budget_error() -> None:
    budget = CallBudget()

    with pytest.raises(UpstreamCallAborted):
        _connect(
            "probe.example.test", _ERRORS[0], on_connect=budget.abort, budget=budget
        )


@pytest.mark.security_regression
def test_requests_error_text_carries_no_connect_detail(
    caplog: pytest.LogCaptureFixture,
) -> None:
    session = requests.Session()
    mount_ssrf_pinning(session)

    with (
        patch(f"{_ADAPTER}.socket.getaddrinfo", side_effect=_gai),
        patch(
            f"{_ADAPTER}.socket.socket",
            side_effect=lambda *a: _FailingSock(_ERRORS[0]),
        ),
        caplog.at_level(logging.DEBUG),
        pytest.raises(requests.ConnectionError) as excinfo,
    ):
        session.get("http://probe.example.test/")

    _assert_neutral(str(excinfo.value))
    _assert_neutral(caplog.text)


# --- Bitbucket (httpcore) backend -------------------------------------------


class _RaisingBackend(httpcore.NetworkBackend):
    def __init__(self, error: BaseException, on_connect: Any = None) -> None:
        self._error = error
        self._on_connect = on_connect

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        if self._on_connect is not None:
            self._on_connect()
        raise self._error

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise AssertionError("no unix sockets")

    def sleep(self, seconds: float) -> None:
        return None


@pytest.fixture
def pinned_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(transport_module, "resolve_address", _gai)


@pytest.mark.security_regression
@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (httpcore.ConnectError(f"[Errno 111] {_SENTINEL}"), httpcore.ConnectError),
        (httpcore.ConnectTimeout(f"{_SENTINEL} timed out"), httpcore.ConnectTimeout),
    ],
)
def test_bitbucket_connect_failure_to_a_request_named_host_is_constant(
    pinned_resolution: None,
    error: BaseException,
    expected: type[Exception],
    caplog: pytest.LogCaptureFixture,
) -> None:
    backend = transport_module._PinnedBackend(_RaisingBackend(error))

    with caplog.at_level(logging.DEBUG), pytest.raises(expected) as excinfo:
        backend.connect_tcp("probe.example.test", 443)

    assert str(excinfo.value) == _NEUTRAL.format(host="probe.example.test")
    _assert_neutral(caplog.text)
    assert excinfo.value.__cause__ is None


@pytest.mark.security_regression
def test_bitbucket_operator_host_keeps_the_real_connect_error(
    pinned_resolution: None,
) -> None:
    error = httpcore.ConnectError(f"[Errno 111] {_SENTINEL}")
    backend = transport_module._PinnedBackend(
        _RaisingBackend(error), trusted=[("bitbucket.corp.example", 443)]
    )

    with pytest.raises(httpcore.ConnectError) as excinfo:
        backend.connect_tcp("bitbucket.corp.example", 443)

    assert _SENTINEL in str(excinfo.value)


@pytest.mark.security_regression
def test_bitbucket_stopped_call_stays_a_budget_error(
    pinned_resolution: None,
) -> None:
    budget = CallBudget()
    backend = transport_module._PinnedBackend(
        _RaisingBackend(httpcore.ConnectError(_SENTINEL), on_connect=budget.abort)
    )

    with pytest.raises(UpstreamCallAborted):
        budget.run(lambda: backend.connect_tcp("probe.example.test", 443))


@pytest.mark.security_regression
def test_a_stopped_call_does_not_carry_the_connect_error(
    pinned_resolution: None,
) -> None:
    import traceback

    budget = CallBudget()
    captured: list[BaseException] = []

    def stopped(call: Any) -> None:
        try:
            call()
        except UpstreamCallAborted as exc:
            captured.append(exc)

    with (
        patch(f"{_ADAPTER}.socket.getaddrinfo", side_effect=_gai),
        patch(
            f"{_ADAPTER}.socket.socket",
            side_effect=lambda *a: _FailingSock(_ERRORS[0], budget.abort),
        ),
    ):
        stopped(lambda: budget.run(lambda: _pinned_create_connection(("p.test", 443))))
    backend = transport_module._PinnedBackend(
        _RaisingBackend(httpcore.ConnectError("[Errno 111] SENTINEL"), budget.abort)
    )
    stopped(lambda: budget.run(lambda: backend.connect_tcp("p.test", 443)))

    assert len(captured) == 2
    for exc in captured:
        assert exc.__context__ is None
        assert "111" not in "".join(traceback.format_exception(exc))
