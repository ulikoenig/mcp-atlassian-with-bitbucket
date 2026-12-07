"""Confluence tool failures must not carry upstream text while privacy is on.

Several Confluence tool wrappers catch the failure of the upstream call and
answer with a normal result whose ``error`` field held ``str(e)``. The
redaction of raised errors never ran for them, so upstream error messages (and
up to 500 characters of a non-JSON body) reached the AI client. The tests run
the real FastMCP tool boundary with the privacy middleware installed.
"""

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import Client, FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.confluence.pages import PagesMixin
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers import (
    confluence as confluence_server,
)
from tests.utils.fastmcp_tools import register_renamed

_CANARY = "UPSTREAM-SECRET-3f9a-internal-host.corp.example"
_BODY = "<html>" + _CANARY + " " + "x" * 600


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


# (tool function, tool arguments, fetcher method that fails)
_FAILING_TOOLS: list[tuple[str, dict[str, Any], str]] = [
    ("get_page", {"page_id": "1"}, "get_page_content"),
    ("get_page_children", {"parent_id": "1"}, "get_page_children"),
    ("delete_page", {"page_id": "1"}, "delete_page"),
    ("add_comment", {"page_id": "1", "body": "hi"}, "add_comment"),
    ("reply_to_comment", {"comment_id": "1", "body": "hi"}, "reply_to_comment"),
    ("get_inline_comments", {"page_id": "1"}, "get_inline_comments"),
    (
        "add_inline_comment",
        {"page_id": "1", "body": "hi", "text_selection": "t"},
        "add_inline_comment",
    ),
    ("get_page_history", {"page_id": "1", "version": 1}, "get_page_history"),
    (
        "get_page_diff",
        {"page_id": "1", "from_version": 1, "to_version": 2},
        "get_page_version_diff",
    ),
    ("get_page_views", {"page_id": "1"}, "get_page_views"),
]


async def _call(
    tool: str,
    arguments: dict[str, Any],
    fetcher: Any,
    *,
    privacy: bool = True,
) -> str:
    server = FastMCP("confluence-error-redaction")
    if privacy:
        install_identity_privacy(server, config=_config())
    register_renamed(server, getattr(confluence_server, tool), f"confluence_{tool}")

    async def _get_fetcher(_ctx: Any) -> Any:
        return fetcher

    with patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher):
        async with Client(server) as client:
            result = await client.call_tool(f"confluence_{tool}", arguments)
    return str(result.content[0].text)


def _failing_fetcher(method: str, error: Exception) -> MagicMock:
    fetcher = MagicMock()
    getattr(fetcher, method).side_effect = error
    return fetcher


@pytest.mark.anyio
@pytest.mark.parametrize(("tool", "arguments", "method"), _FAILING_TOOLS)
async def test_failed_tool_result_carries_no_upstream_text_under_privacy(
    tool: str, arguments: dict[str, Any], method: str
) -> None:
    fetcher = _failing_fetcher(method, RuntimeError(_CANARY))

    text = await _call(tool, arguments, fetcher)

    assert _CANARY not in text
    assert "error" in text.lower()


@pytest.mark.anyio
@pytest.mark.parametrize(("tool", "arguments", "method"), _FAILING_TOOLS)
async def test_failed_tool_result_keeps_detail_without_privacy(
    tool: str, arguments: dict[str, Any], method: str
) -> None:
    fetcher = _failing_fetcher(method, RuntimeError(_CANARY))

    text = await _call(tool, arguments, fetcher, privacy=False)

    assert _CANARY in text


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "arguments", "method"),
    [
        t
        for t in _FAILING_TOOLS
        if t[0] in {"get_page_history", "get_page_diff", "get_page_views"}
    ],
)
async def test_authentication_failure_detail_is_withheld_under_privacy(
    tool: str, arguments: dict[str, Any], method: str
) -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.exceptions import (
        MCPAtlassianAuthenticationError,
    )

    fetcher = _failing_fetcher(method, MCPAtlassianAuthenticationError(_CANARY))

    text = await _call(tool, arguments, fetcher)

    assert _CANARY not in text
    assert "Authentication failed" in text


@pytest.mark.anyio
async def test_page_views_value_error_is_withheld_under_privacy() -> None:
    fetcher = _failing_fetcher("get_page_views", ValueError(_CANARY))

    text = await _call("get_page_views", {"page_id": "1"}, fetcher)

    assert _CANARY not in text


@pytest.mark.anyio
async def test_download_attachment_failure_is_withheld_under_privacy() -> None:
    server = FastMCP("confluence-attachment-redaction")
    install_identity_privacy(server, config=_config())
    register_renamed(
        server, confluence_server.download_attachment, "confluence_download_attachment"
    )

    async def _get_fetcher(_ctx: Any) -> Any:
        return MagicMock()

    def _boom(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(_CANARY)

    with (
        patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher),
        patch.object(confluence_server, "_get_attachment_metadata", _boom),
    ):
        async with Client(server) as client:
            result = await client.call_tool(
                "confluence_download_attachment", {"attachment_id": "att1"}
            )

    assert _CANARY not in str(result.content[0].text)


@pytest.mark.anyio
async def test_explicit_opt_out_keeps_detail_under_privacy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", "false")
    fetcher = _failing_fetcher("delete_page", RuntimeError(_CANARY))

    text = await _call("delete_page", {"page_id": "1"}, fetcher)

    assert _CANARY in text


def _pages_fetcher(page: Any) -> PagesMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.pages."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = PagesMixin()
    fetcher.config = MagicMock(url="https://wiki.example/wiki", is_cloud=False)
    fetcher.preprocessor = ConfluencePreprocessor(base_url="https://x.example.com")
    fetcher.confluence = MagicMock()
    fetcher.confluence.get_page_by_id.return_value = page
    return fetcher


@pytest.mark.parametrize("method", ["get_page_content", "get_page_history"])
def test_non_json_page_response_is_not_echoed_in_the_exception(method: str) -> None:
    fetcher = _pages_fetcher(_BODY)
    call = getattr(fetcher, method)
    arguments = {"version": 1} if method == "get_page_history" else {}

    with pytest.raises(Exception) as excinfo:  # noqa: PT011
        call("1", **arguments)

    assert _CANARY not in str(excinfo.value)
    assert "x" * 20 not in str(excinfo.value)
    assert "non-JSON" in str(excinfo.value)


@pytest.mark.anyio
@pytest.mark.parametrize("privacy", [True, False], ids=["privacy", "plain"])
async def test_get_page_tool_never_returns_a_non_json_body(*, privacy: bool) -> None:
    fetcher = _pages_fetcher(_BODY)

    text = await _call("get_page", {"page_id": "1"}, fetcher, privacy=privacy)

    assert _CANARY not in text
    assert "x" * 20 not in text
    assert json.loads(text)["error"]


@pytest.mark.anyio
async def test_get_page_tool_hides_http_error_text_under_privacy() -> None:
    from requests.exceptions import HTTPError

    fetcher = _pages_fetcher({})
    fetcher.confluence.get_page_by_id.side_effect = HTTPError(
        f"500 Server Error: {_CANARY}", response=MagicMock(status_code=500)
    )

    text = await _call("get_page", {"page_id": "1"}, fetcher)

    assert _CANARY not in text
    assert json.loads(text)["error"]


def _attachments_fetcher() -> Any:
    from mcp_atlassian_with_bitbucket_and_privacy.confluence.attachments import (
        AttachmentsMixin,
    )

    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.attachments."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = AttachmentsMixin()
    fetcher.config = MagicMock(
        url="https://wiki.example/wiki", auth_type="basic", is_cloud=False
    )
    fetcher.confluence = MagicMock()
    fetcher.confluence.url = "https://wiki.example/wiki"
    return fetcher


@pytest.mark.anyio
@pytest.mark.parametrize("privacy", [True, False], ids=["privacy", "plain"])
async def test_get_attachments_failure_is_reduced_only_under_privacy(
    *, privacy: bool
) -> None:
    fetcher = _attachments_fetcher()
    fetcher.confluence.get_attachments_from_content.side_effect = RuntimeError(_CANARY)

    text = await _call("get_attachments", {"content_id": "1"}, fetcher, privacy=privacy)

    assert (_CANARY in text) is (not privacy)
    assert json.loads(text)["success"] is False


@pytest.mark.anyio
@pytest.mark.parametrize("privacy", [True, False], ids=["privacy", "plain"])
async def test_delete_attachment_failure_is_reduced_only_under_privacy(
    *, privacy: bool
) -> None:
    fetcher = _attachments_fetcher()
    # The type lookup that precedes a v1 delete names an attachment.
    fetcher.confluence._session.get.return_value.json.return_value = {
        "type": "attachment"
    }
    fetcher.confluence._session.delete.side_effect = RuntimeError(_CANARY)

    result = await _call_with_privacy_runtime(
        lambda: fetcher.delete_attachment("att1"), privacy=privacy
    )

    assert (_CANARY in json.dumps(result)) is (not privacy)
    assert result["success"] is False


@pytest.mark.anyio
@pytest.mark.parametrize("privacy", [True, False], ids=["privacy", "plain"])
async def test_comment_warning_of_an_upload_is_reduced_only_under_privacy(
    *, privacy: bool
) -> None:
    fetcher = _attachments_fetcher()
    fetcher.confluence._session.put.side_effect = RuntimeError(_CANARY)

    warning = await _call_with_privacy_runtime(
        lambda: fetcher._set_attachment_comment(
            "1", {"id": "att1", "version": {"number": 1}}, "note", minor_edit=True
        ),
        privacy=privacy,
    )

    assert warning
    assert (_CANARY in warning) is (not privacy)


async def _call_with_privacy_runtime(call: Any, *, privacy: bool) -> Any:
    """Run a library call in a worker thread, as a tool does."""
    from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
        begin_identity_privacy_runtime,
        reset_identity_privacy_runtime,
    )
    from mcp_atlassian_with_bitbucket_and_privacy.servers.async_utils import (
        run_fetcher_call,
    )

    token = begin_identity_privacy_runtime() if privacy else None
    try:
        return await run_fetcher_call(call)
    finally:
        if token is not None:
            reset_identity_privacy_runtime(token)
