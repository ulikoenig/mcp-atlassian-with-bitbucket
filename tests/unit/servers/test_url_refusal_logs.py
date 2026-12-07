"""A refused request-supplied URL: constant answer, quiet and clean log.

``UserTokenMiddleware`` validates the ``X-Atlassian-*-Url`` headers of Jira,
Confluence and Bitbucket. The 401 body is one constant text; the log keeps the
reason for the operator but never the URL's userinfo, the address a name
resolved to, or the token sent along.
"""

from __future__ import annotations

import json
import logging
import socket
from unittest.mock import AsyncMock, MagicMock

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.servers.main import UserTokenMiddleware
from mcp_atlassian_with_bitbucket_and_privacy.utils import urls

_TOKEN = "tok-secret-value"
_SECRETS = ("urluser", "urlpass", "10.20.30.40", _TOKEN)
_PACKAGE_LOGGER = "mcp-atlassian-with-bitbucket-and-privacy"


@pytest.fixture
def middleware() -> UserTokenMiddleware:
    mock_mcp_server = MagicMock()
    mock_mcp_server.auth = None
    mock_mcp_server.settings.streamable_http_path = "/mcp"
    mock_mcp_server.get_streamable_http_path.return_value = "/mcp"
    return UserTokenMiddleware(AsyncMock(), mcp_server_ref=mock_mcp_server)


def _scope(headers: list[tuple[bytes, bytes]]) -> dict[str, object]:
    return {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": headers,
        "state": {},
    }


@pytest.mark.anyio
@pytest.mark.security_regression
@pytest.mark.parametrize(
    ("service", "label"),
    [(b"jira", "Jira"), (b"confluence", "Confluence"), (b"bitbucket", "Bitbucket")],
)
@pytest.mark.parametrize("resolver", ["internal", "missing"])
async def test_refused_url_header_answer_and_log(
    middleware: UserTokenMiddleware,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    service: bytes,
    label: str,
    resolver: str,
) -> None:
    monkeypatch.delenv("MCP_ALLOWED_URL_DOMAINS", raising=False)

    def fake_getaddrinfo(host, *args, **kwargs):
        if resolver == "missing":
            raise socket.gaierror(-2, "Name or service not known")
        return [(2, 1, 6, "", ("10.20.30.40", 0))]

    monkeypatch.setattr(urls.socket, "getaddrinfo", fake_getaddrinfo)
    send = AsyncMock()
    scope = _scope(
        [
            (b"x-atlassian-" + service + b"-personal-token", _TOKEN.encode()),
            (
                b"x-atlassian-" + service + b"-url",
                b"http://urluser:" + b"urlpass@secret.corp.example/path",
            ),
        ]
    )

    with caplog.at_level(logging.DEBUG, logger=_PACKAGE_LOGGER):
        await middleware(scope, AsyncMock(), send)

    assert send.call_args_list[0].args[0]["status"] == 401
    body = json.loads(send.call_args_list[1].args[0]["body"])
    assert body["error"] == f"Forbidden: Invalid {label} URL - the URL is not allowed"
    assert "Refused" in caplog.text
    for secret in (*_SECRETS, "secret.corp.example"):
        assert secret not in body["error"], secret
    for secret in _SECRETS:
        assert secret not in caplog.text, secret
        for record in caplog.records:
            assert secret not in record.getMessage(), secret
