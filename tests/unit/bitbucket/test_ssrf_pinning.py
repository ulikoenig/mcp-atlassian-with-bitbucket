"""A Bitbucket host named by a request cannot reach internal addresses."""

from __future__ import annotations

import socket
from collections.abc import Iterable
from typing import Any

import httpcore
import httpx
import pytest

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket import (
    transport as transport_module,
)
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import BitbucketClient
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import BitbucketConfig

PUBLIC = "93.184.216.34"
CRLF = "\r\n"


class _Stream(httpcore.NetworkStream):
    def __init__(self, response: bytes) -> None:
        self._response = response

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        data, self._response = self._response, b""
        return data

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        return None

    def close(self) -> None:
        return None

    def get_extra_info(self, info: str) -> Any:
        return None


class _FakeBackend(httpcore.NetworkBackend):
    """Records every address a connection is made to."""

    def __init__(self, responses: dict[str, bytes]) -> None:
        self.responses = responses
        self.connected: list[str] = []

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        self.connected.append(host)
        return _Stream(self.responses.get(host, self.responses["*"]))

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise AssertionError("no unix sockets")

    def sleep(self, seconds: float) -> None:
        return None


def _redirect(status: int, location: str) -> bytes:
    head = f"HTTP/1.1 {status} X{CRLF}Location: {location}{CRLF}"
    return f"{head}Content-Length: 0{CRLF}{CRLF}".encode()


OK = (
    f"HTTP/1.1 200 OK{CRLF}Content-Type: application/json{CRLF}"
    f"Content-Length: 2{CRLF}{CRLF}{{}}"
).encode()


class _Resolver:
    """Name -> addresses; IP literals resolve to themselves."""

    def __init__(self) -> None:
        self.table: dict[str, list[str]] = {}
        self.calls: list[str] = []

    def __call__(self, host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        self.calls.append(host)
        addresses = self.table.get(host, [host])
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))
            for address in addresses
        ]


@pytest.fixture
def resolver(monkeypatch: pytest.MonkeyPatch) -> _Resolver:
    resolve = _Resolver()
    monkeypatch.setattr(transport_module, "resolve_address", resolve)
    return resolve


def _client(url: str, backend: _FakeBackend) -> Any:
    client = BitbucketClient.__new__(BitbucketClient)
    client.config = BitbucketConfig(url=url, auth_type="pat", personal_token="t")
    http = client._create_http_client()
    pool = http._transport._inner._pool
    pinned = pool._network_backend._inner
    pinned._inner = backend
    client._http = http
    return client


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "BITBUCKET_URL",
        "JIRA_URL",
        "CONFLUENCE_URL",
        "MCP_ALLOWED_URL_DOMAINS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "DELETE"])
@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://[fd00::1]/",
        "http://localhost.internal/",
    ],
)
def test_redirect_to_an_internal_address_makes_no_connection(
    resolver: _Resolver, method: str, target: str
) -> None:
    resolver.table["bitbucket.attacker.example"] = [PUBLIC]
    resolver.table["localhost.internal"] = ["127.0.0.1"]
    backend = _FakeBackend({PUBLIC: _redirect(307, target), "*": OK})
    client = _client("http://bitbucket.attacker.example", backend)
    with pytest.raises(httpx.ConnectError):
        client._http.request(method, "http://bitbucket.attacker.example/x", json={})
    assert backend.connected == [PUBLIC]


def test_a_name_with_an_internal_address_among_its_answers_is_refused(
    resolver: _Resolver,
) -> None:
    resolver.table["rebind.example"] = [PUBLIC, "127.0.0.1"]
    backend = _FakeBackend({"*": OK})
    client = _client("http://rebind.example", backend)
    with pytest.raises(httpx.ConnectError):
        client._http.get("http://rebind.example/x")
    assert backend.connected == []


def test_the_validated_address_is_the_one_connected_to(resolver: _Resolver) -> None:
    resolver.table["bitbucket.attacker.example"] = [PUBLIC]
    backend = _FakeBackend({"*": OK})
    client = _client("http://bitbucket.attacker.example", backend)
    client._http.get("http://bitbucket.attacker.example/x")
    assert backend.connected == [PUBLIC]
    assert resolver.calls == ["bitbucket.attacker.example"]


def test_scoped_ipv6_literals_are_checked(resolver: _Resolver) -> None:
    resolver.table["scoped.example"] = ["fe80::1%eth0"]
    backend = _FakeBackend({"*": OK})
    client = _client("http://scoped.example", backend)
    with pytest.raises(httpx.ConnectError):
        client._http.get("http://scoped.example/x")
    assert backend.connected == []


def test_the_operator_configured_host_may_be_private(
    monkeypatch: pytest.MonkeyPatch, resolver: _Resolver
) -> None:
    monkeypatch.setenv("BITBUCKET_URL", "http://10.0.0.5:7990")
    backend = _FakeBackend({"*": OK})
    client = _client("http://10.0.0.5:7990", backend)
    client._http.get("http://10.0.0.5:7990/rest/api/1.0/x")
    assert backend.connected == ["10.0.0.5"]


def test_the_operator_host_cannot_redirect_to_another_private_host(
    monkeypatch: pytest.MonkeyPatch, resolver: _Resolver
) -> None:
    monkeypatch.setenv("BITBUCKET_URL", "http://10.0.0.5:7990")
    backend = _FakeBackend({"10.0.0.5": _redirect(302, "http://10.0.0.6/x"), "*": OK})
    client = _client("http://10.0.0.5:7990", backend)
    with pytest.raises(httpx.ConnectError):
        client._http.get("http://10.0.0.5:7990/x")
    assert backend.connected == ["10.0.0.5"]


def test_a_header_url_naming_a_private_host_is_refused(resolver: _Resolver) -> None:
    backend = _FakeBackend({"*": OK})
    client = _client("http://10.0.0.5:7990", backend)
    with pytest.raises(httpx.ConnectError):
        client._http.get("http://10.0.0.5:7990/x")
    assert backend.connected == []


def test_allowlisted_hosts_may_be_private_but_never_loopback(
    monkeypatch: pytest.MonkeyPatch, resolver: _Resolver
) -> None:
    monkeypatch.setenv("MCP_ALLOWED_URL_DOMAINS", "corp.example")
    resolver.table["git.corp.example"] = ["10.1.2.3"]
    resolver.table["loop.corp.example"] = ["127.0.0.1"]
    backend = _FakeBackend({"*": OK})
    client = _client("http://git.corp.example", backend)
    client._http.get("http://git.corp.example/x")
    with pytest.raises(httpx.ConnectError):
        client._http.get("http://loop.corp.example/x")
    assert backend.connected == ["10.1.2.3"]


def test_request_named_hosts_ignore_the_deployment_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
    client = BitbucketClient.__new__(BitbucketClient)
    client.config = BitbucketConfig(
        url="https://bitbucket.attacker.example",
        auth_type="pat",
        personal_token="t",
        https_proxy="http://127.0.0.1:9",
    )
    http = client._create_http_client()
    try:
        assert [m for m in http._mounts.values() if m is not None] == []
    finally:
        http.close()


def test_operator_http_url_without_a_port_is_exempt(
    monkeypatch: pytest.MonkeyPatch, resolver: _Resolver
) -> None:
    monkeypatch.setenv("BITBUCKET_URL", "http://bitbucket.corp.local")
    resolver.table["bitbucket.corp.local"] = ["10.0.0.5"]
    backend = _FakeBackend({"*": OK})
    client = _client("http://bitbucket.corp.local", backend)
    client._http.get("http://bitbucket.corp.local/rest/api/1.0/x")
    assert backend.connected == ["bitbucket.corp.local"]


def test_jira_url_does_not_exempt_a_bitbucket_header_host(
    monkeypatch: pytest.MonkeyPatch, resolver: _Resolver
) -> None:
    monkeypatch.setenv("JIRA_URL", "http://10.0.0.5:8080")
    backend = _FakeBackend({"*": OK})
    client = _client("http://10.0.0.5:8080", backend)
    with pytest.raises(httpx.ConnectError):
        client._http.get("http://10.0.0.5:8080/x")


def test_operator_client_keeps_its_proxy_mount(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BITBUCKET_URL", "https://bitbucket.company.com")
    client = BitbucketClient.__new__(BitbucketClient)
    client.config = BitbucketConfig(
        url="https://bitbucket.company.com",
        auth_type="pat",
        personal_token="t",
        https_proxy="http://10.9.9.9:3128",
    )
    http = client._create_http_client()
    try:
        assert [m for m in http._mounts.values() if m is not None]
    finally:
        http.close()


class TestCaLocations:
    def test_a_directory_is_accepted(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
    ) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import (
            _environment_ca_context,
        )

        monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(tmp_path))
        assert _environment_ca_context() is not None

    def test_a_missing_location_falls_back_to_the_default_store(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
    ) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import (
            _environment_ca_context,
        )

        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "missing.pem"))
        assert _environment_ca_context() is True

    def test_ssl_cert_dir_is_honoured(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
    ) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import (
            _environment_ca_context,
        )

        monkeypatch.setenv("SSL_CERT_DIR", str(tmp_path))
        assert _environment_ca_context() is not True


@pytest.mark.security_regression
@pytest.mark.parametrize("missing", [True, False])
def test_connect_error_does_not_tell_missing_from_blocked(
    monkeypatch: pytest.MonkeyPatch, missing: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """A name that does not resolve and one that resolves to a private address
    give the same error text, with no address in it; the log has the detail."""

    def resolve(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        if missing:
            raise socket.gaierror(-2, "Name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", port))]

    monkeypatch.setattr(transport_module, "resolve_address", resolve)
    backend = transport_module._PinnedBackend(_FakeBackend({"*": OK}))

    with caplog.at_level("WARNING"), pytest.raises(httpcore.ConnectError) as excinfo:
        backend.connect_tcp("secret.corp.example", 443)

    assert (
        str(excinfo.value) == "SSRF blocked: connection to secret.corp.example refused"
    )
    assert "Name or service" not in str(excinfo.value)
    assert ("Name or service" in caplog.text) is missing
    assert ("10.20.30.40" in caplog.text) is not missing
