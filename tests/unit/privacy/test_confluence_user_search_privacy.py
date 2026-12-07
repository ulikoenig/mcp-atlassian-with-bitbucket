"""User search must not act as a substring oracle on real names in privacy mode.

``confluence_search_user`` matches a caller-chosen fragment against real display
names and logins (Server/DC group scan, Cloud CQL) and returns stable aliases.
Growing fragments would reveal which alias belongs to which person, so every
route into that match is closed while identity privacy is active.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import Client, FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.confluence.search import SearchMixin
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers import (
    confluence as confluence_server,
)

_MEMBERS = {
    "results": [
        {
            "username": "zquarkenstein",
            "displayName": "Zebulon Quarkenstein",
            "userKey": "key-z",
        }
    ]
}


def _fetcher(*, is_cloud: bool) -> SearchMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.search."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = SearchMixin()
    fetcher.config = MagicMock(
        url="https://confluence.example.com", is_cloud=is_cloud, spaces_filter=None
    )
    fetcher.confluence = MagicMock()
    fetcher.confluence.get.return_value = _MEMBERS
    return fetcher


@pytest.mark.parametrize("term", ["", "Zeb", "zquark"])
@pytest.mark.parametrize("is_cloud", [True, False], ids=["cloud", "datacenter"])
def test_mixin_sends_no_query_in_privacy_mode(*, is_cloud: bool, term: str) -> None:
    fetcher = _fetcher(is_cloud=is_cloud)
    token = begin_identity_privacy_runtime()
    try:
        with pytest.raises(ValueError):
            fetcher.search_user(f'user.fullname ~ "{term}"', group_name="staff")
    finally:
        reset_identity_privacy_runtime(token)

    fetcher.confluence.get.assert_not_called()
    fetcher.confluence.cql.assert_not_called()


def test_mixin_still_searches_without_privacy() -> None:
    fetcher = _fetcher(is_cloud=False)

    results = fetcher.search_user('user.fullname ~ "Zeb"')

    assert len(results) == 1
    fetcher.confluence.get.assert_called_once()


@pytest.mark.anyio
@pytest.mark.parametrize("is_cloud", [True, False], ids=["cloud", "datacenter"])
async def test_tool_returns_no_match_in_privacy_mode(*, is_cloud: bool) -> None:
    """Through the real tool and mixin: no data, no alias, no API call."""
    fetcher = _fetcher(is_cloud=is_cloud)
    server = FastMCP("t")
    server.mount(confluence_server.confluence_mcp, prefix="confluence")

    async def _get_fetcher(_ctx: object) -> SearchMixin:
        return fetcher

    token = begin_identity_privacy_runtime()
    try:
        with patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher):
            async with Client(server) as client:
                response = await client.call_tool(
                    "confluence_search_user", {"query": "Zeb"}
                )
    finally:
        reset_identity_privacy_runtime(token)

    fetcher.confluence.get.assert_not_called()
    payload = json.loads(response.content[0].text)
    assert isinstance(payload, dict)
    assert "error" in payload
    assert "Zebulon" not in response.content[0].text
