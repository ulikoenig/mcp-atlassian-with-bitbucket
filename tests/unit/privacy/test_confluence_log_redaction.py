"""Confluence log lines must not carry upstream text while privacy is on.

The tool wrappers log through ``privacy_safe_exception_detail`` since the
in-band error fix, but the mixins, the v2 adapter, the template tools and the
siteSearch fallback still wrote the raw exception, the raw upstream answer
(``e.response.text``) or a full traceback (``exc_info=True``) into the log.
Error texts and upstream answers quote names, titles and logins.
"""

import ast
import json
import logging
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, Mock, patch

import pytest
import requests
from fastmcp import Client, FastMCP
from requests.exceptions import HTTPError

import mcp_atlassian_with_bitbucket_and_privacy as package
from mcp_atlassian_with_bitbucket_and_privacy.confluence.v2_adapter import (
    ConfluenceV2Adapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    begin_identity_privacy_runtime,
    privacy_safe_http_error_body,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers import (
    confluence as confluence_server,
)
from tests.utils.fastmcp_tools import register_renamed

_LOGGER = "mcp-atlassian-with-bitbucket-and-privacy"
_CANARY = "UPSTREAM-SECRET-3f9a-alice.example.corp"
_ROOT = Path(package.__file__).parent
_LOGGED_FILES = sorted((_ROOT / "confluence").glob("*.py")) + [
    _ROOT / "servers" / "confluence.py",
    _ROOT / "preprocessing" / "base.py",
    _ROOT / "preprocessing" / "confluence.py",
]
_LOG_LEVELS = {"debug", "info", "warning", "error", "critical", "exception"}


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _handler_log_calls() -> list[tuple[str, int, str, ast.Call, str]]:
    """Return every log call inside an ``except ... as name`` handler."""
    found: list[tuple[str, int, str, ast.Call, str]] = []
    for path in _LOGGED_FILES:
        source = path.read_text(encoding="utf-8")
        for handler in ast.walk(ast.parse(source)):
            if not isinstance(handler, ast.ExceptHandler) or not handler.name:
                continue
            for node in ast.walk(handler):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "logger"
                    and node.func.attr in _LOG_LEVELS
                ):
                    segment = ast.get_source_segment(source, node) or ""
                    found.append((path.name, node.lineno, handler.name, node, segment))
    return found


def test_the_scan_sees_the_log_calls_of_the_failure_paths() -> None:
    assert len(_handler_log_calls()) > 100


def test_no_failure_log_line_interpolates_the_raw_exception() -> None:
    offenders: list[str] = []
    for name, line, var, node, segment in _handler_log_calls():
        raw = re.compile(
            r"\{\s*(?:str\(\s*)?" + re.escape(var) + r"\s*\)?\s*(?:![rsa])?\s*\}"
        )
        positional = any(
            isinstance(arg, ast.Name) and arg.id == var for arg in node.args
        )
        if (
            raw.search(segment)
            or f"{var}.response.text" in segment
            or "exc_info=True" in segment
            or positional
        ):
            offenders.append(f"{name}:{line}")
    assert offenders == []


def _http_error(body: str) -> HTTPError:
    response = Mock()
    response.status_code = 500
    response.text = body
    return HTTPError(f"500 Server Error for {_CANARY}", response=response)


@pytest.fixture
def adapter() -> ConfluenceV2Adapter:
    session = MagicMock(spec=requests.Session)
    response = Mock()
    response.raise_for_status.side_effect = _http_error(f"body {_CANARY}")
    session.get.return_value = response
    session.put.return_value = response
    session.post.return_value = response
    session.delete.return_value = response
    return ConfluenceV2Adapter(
        session=session, base_url="https://example.atlassian.net/wiki"
    )


def test_v2_adapter_log_omits_error_and_body_under_privacy(
    adapter: ConfluenceV2Adapter, caplog: pytest.LogCaptureFixture
) -> None:
    token = begin_identity_privacy_runtime()
    try:
        with caplog.at_level(logging.DEBUG, logger=_LOGGER):
            with pytest.raises(ValueError):
                adapter.get_page("123")
            with pytest.raises(ValueError):
                adapter.delete_page("123")
            assert adapter._set_page_property("123", "key", "v") is False
    finally:
        reset_identity_privacy_runtime(token)

    assert caplog.records
    assert _CANARY not in caplog.text


def test_v2_adapter_log_keeps_error_and_body_without_privacy(
    adapter: ConfluenceV2Adapter, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger=_LOGGER):
        with pytest.raises(ValueError):
            adapter.get_page("123")

    assert f"body {_CANARY}" in caplog.text


def test_http_error_body_helper_withholds_the_body_under_privacy() -> None:
    error = _http_error(f"body {_CANARY}")
    token = begin_identity_privacy_runtime()
    try:
        assert _CANARY not in privacy_safe_http_error_body(error)
    finally:
        reset_identity_privacy_runtime(token)
    assert _CANARY in privacy_safe_http_error_body(error)
    assert privacy_safe_http_error_body(RuntimeError("no response")) == ""


async def _call(tool: str, arguments: dict[str, Any], fetcher: Any) -> Any:
    server = FastMCP("confluence-log-redaction")
    install_identity_privacy(server, config=_config())
    register_renamed(server, getattr(confluence_server, tool), f"confluence_{tool}")

    async def _get_fetcher(_ctx: Any) -> Any:
        return fetcher

    with patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher):
        async with Client(server) as client:
            return await client.call_tool(
                f"confluence_{tool}", arguments, raise_on_error=False
            )


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "arguments", "method"),
    [
        ("list_page_templates", {}, "list_page_templates"),
        ("get_page_template", {"template_id": "1"}, "get_page_template"),
        (
            "create_page_from_template",
            {"space_key": "DOCS", "title": "T", "template_id": "1"},
            "create_page_from_template",
        ),
    ],
)
async def test_template_tool_logs_hide_the_error_under_privacy(
    tool: str,
    arguments: dict[str, Any],
    method: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fetcher = MagicMock()
    getattr(fetcher, method).side_effect = RuntimeError(_CANARY)

    with caplog.at_level(logging.DEBUG, logger=_LOGGER):
        result = await _call(tool, arguments, fetcher)

    assert result.is_error
    assert caplog.records
    assert _CANARY not in caplog.text


@pytest.mark.anyio
async def test_site_search_fallback_log_hides_the_error_under_privacy(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fetcher = MagicMock()
    fetcher.search.side_effect = [RuntimeError(_CANARY), []]

    with caplog.at_level(logging.DEBUG, logger=_LOGGER):
        result = await _call("search", {"query": "plain words"}, fetcher)

    assert not result.is_error
    assert fetcher.search.call_count == 2
    assert "falling back to text search" in caplog.text
    assert _CANARY not in caplog.text
    assert json.loads(result.content[0].text) == []


@pytest.mark.anyio
async def test_delete_attachment_reports_a_failed_deletion() -> None:
    fetcher = MagicMock()
    fetcher.delete_attachment.return_value = {
        "success": False,
        "error": "HTTPError",
    }

    result = await _call("delete_attachment", {"attachment_id": "att1"}, fetcher)

    payload = json.loads(result.content[0].text)
    assert payload["success"] is False
    assert "deleted successfully" not in result.content[0].text
    assert payload["error"] == "HTTPError"


@pytest.mark.anyio
async def test_delete_attachment_still_confirms_a_deletion() -> None:
    fetcher = MagicMock()
    fetcher.delete_attachment.return_value = {
        "success": True,
        "attachment_id": "att1",
    }

    result = await _call("delete_attachment", {"attachment_id": "att1"}, fetcher)

    payload = json.loads(result.content[0].text)
    assert payload["message"] == "Attachment deleted successfully"
    assert payload["attachment_id"] == "att1"
