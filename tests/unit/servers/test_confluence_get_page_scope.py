"""get_page checks the page a URL or tiny link resolves to, not only the link."""

from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from mcp_atlassian_with_bitbucket_and_privacy.exceptions import ScopeViolationError
from mcp_atlassian_with_bitbucket_and_privacy.servers import (
    confluence as confluence_server,
)
from tests.utils.fastmcp_tools import register_renamed


async def _call(page_id: str, fetcher: Any) -> Any:
    server = FastMCP("get-page-scope")
    register_renamed(server, confluence_server.get_page, "confluence_get_page")

    async def _get_fetcher(_ctx: Any) -> Any:
        return fetcher

    with patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher):
        async with Client(server) as client:
            return await client.call_tool("confluence_get_page", {"page_id": page_id})


def _fetcher(*, allowed: bool) -> MagicMock:
    fetcher = MagicMock()
    if not allowed:
        fetcher.ensure_content_allowed.side_effect = ScopeViolationError(
            "outside the configured spaces"
        )
    return fetcher


@pytest.mark.anyio
@pytest.mark.parametrize(
    "reference",
    [
        "https://example.atlassian.net/wiki/spaces/OTHER/pages/999/Title",
        "https://example.atlassian.net/wiki/pages/viewpage.action?pageId=999",
    ],
)
async def test_resolved_page_outside_the_allowlist_is_refused(reference: str) -> None:
    fetcher = _fetcher(allowed=False)

    with pytest.raises(ToolError, match="outside the configured"):
        await _call(reference, fetcher)

    fetcher.ensure_content_allowed.assert_called_once_with("999")
    fetcher.get_page_content.assert_not_called()


@pytest.mark.anyio
async def test_resolved_page_inside_the_allowlist_is_read() -> None:
    fetcher = _fetcher(allowed=True)
    fetcher.get_page_content.return_value.to_simplified_dict.return_value = {
        "id": "999"
    }

    await _call("https://example.atlassian.net/wiki/spaces/A/pages/999/T", fetcher)

    fetcher.ensure_content_allowed.assert_called_once_with("999")
    fetcher.get_page_content.assert_called_once()


@pytest.mark.anyio
async def test_numeric_id_is_left_to_the_scope_guard() -> None:
    fetcher = _fetcher(allowed=True)
    fetcher.get_page_content.return_value.to_simplified_dict.return_value = {
        "id": "999"
    }

    await _call("999", fetcher)

    fetcher.ensure_content_allowed.assert_not_called()
