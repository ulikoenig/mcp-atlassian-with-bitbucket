"""Search excerpts must not leak display names while identity privacy is on.

The excerpt of a ``/rest/api/search`` hit is text Confluence rendered from its
search index. A mention in it is the person's display name as plain words, so
the structural mention replacement cannot find it. In privacy mode the excerpt
is therefore not returned at all.
"""

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import Client, FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.confluence.search import SearchMixin
from mcp_atlassian_with_bitbucket_and_privacy.models.confluence import (
    ConfluenceUserSearchResult,
)
from mcp_atlassian_with_bitbucket_and_privacy.models.confluence.common import (
    ConfluenceUser,
)
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers import (
    confluence as confluence_server,
)
from tests.utils.fastmcp_tools import register_renamed

_NAME = "Zebulon Quarkenstein"
_EXCERPT = f"Please ask <b>{_NAME}</b> about the release plan"


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _hit() -> dict[str, Any]:
    return {
        "content": {
            "id": "123456789",
            "title": "Release plan",
            "type": "page",
            "space": {"key": "SPACE", "name": "Test Space"},
            "version": {"number": 1},
        },
        "excerpt": _EXCERPT,
        "url": "/pages/123456789",
    }


def _fetcher(*, is_cloud: bool) -> SearchMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.search."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = SearchMixin()
    fetcher.config = MagicMock(
        url="https://confluence.example.com",
        is_cloud=is_cloud,
        spaces_filter=None,
    )
    fetcher.preprocessor = ConfluencePreprocessor(base_url="https://x.example.com")
    fetcher.confluence = MagicMock()
    fetcher.confluence.cql.return_value = {"results": [_hit()]}
    return fetcher


@pytest.mark.parametrize("is_cloud", [True, False], ids=["cloud", "datacenter"])
def test_search_returns_no_excerpt_in_privacy_mode(*, is_cloud: bool) -> None:
    fetcher = _fetcher(is_cloud=is_cloud)
    token = begin_identity_privacy_runtime()
    try:
        pages = fetcher.search("text ~ release")
    finally:
        reset_identity_privacy_runtime(token)

    assert len(pages) == 1
    assert not pages[0].content
    assert _NAME not in json.dumps(pages[0].to_simplified_dict())


@pytest.mark.parametrize("is_cloud", [True, False], ids=["cloud", "datacenter"])
def test_search_keeps_excerpt_without_privacy(*, is_cloud: bool) -> None:
    pages = _fetcher(is_cloud=is_cloud).search("text ~ release")

    assert _NAME in pages[0].content


@pytest.mark.anyio
@pytest.mark.parametrize("is_cloud", [True, False], ids=["cloud", "datacenter"])
async def test_confluence_search_tool_hides_excerpt_in_both_channels(
    *,
    is_cloud: bool,
) -> None:
    server = FastMCP("excerpt-contract")
    install_identity_privacy(server, config=_config())
    register_renamed(server, confluence_server.search, "confluence_search")
    fetcher = _fetcher(is_cloud=is_cloud)

    async def _get_fetcher(_ctx: Any) -> SearchMixin:
        return fetcher

    with patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher):
        async with Client(server) as client:
            result = await client.call_tool("confluence_search", {"query": "type=page"})

    assert _NAME not in result.content[0].text
    assert _NAME not in json.dumps(result.structured_content)
    assert json.loads(result.content[0].text)[0]["title"] == "Release plan"


def test_user_search_excerpt_is_not_exposed_in_privacy_mode() -> None:
    entry = ConfluenceUserSearchResult(
        user=ConfluenceUser(account_id="a1", display_name=_NAME),
        title="user",
        entity_type="user",
        excerpt=_EXCERPT,
    )
    token = begin_identity_privacy_runtime()
    try:
        private = entry.to_simplified_dict()
    finally:
        reset_identity_privacy_runtime(token)

    assert "excerpt" not in private
    assert entry.to_simplified_dict()["excerpt"] == _EXCERPT
