"""Personal-space key, name and URLs must not leave while privacy is on.

A personal Confluence space is keyed ``~username`` (Server/Data Center) or
``~accountId`` (Cloud) and named after its owner. Beside the pseudonymized
author of the same object those fields would name the person. The tests run
real models and the real FastMCP tool boundary with a canary personal space.
"""

import json
from typing import Any
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
from fastmcp import Client, FastMCP
from mcp.types import TextContent

from mcp_atlassian_with_bitbucket_and_privacy.confluence.analytics import AnalyticsMixin
from mcp_atlassian_with_bitbucket_and_privacy.confluence.attachments import (
    AttachmentsMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.confluence.pages import PagesMixin
from mcp_atlassian_with_bitbucket_and_privacy.confluence.search import SearchMixin
from mcp_atlassian_with_bitbucket_and_privacy.models.confluence import (
    ConfluencePage,
    ConfluenceSearchResult,
)
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    ConfluenceIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.personal_space import (
    PERSONAL_SPACE_KEY_PLACEHOLDER,
    is_personal_space_key,
    scrub_personal_space_url,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers import (
    confluence as confluence_server,
)
from tests.utils.fastmcp_tools import register_renamed

_KEY = "~canaryuser"
_NAME = "CANARY PERSON"
_CLOUD_KEY = "~712020:c4n4ry-acc0unt"
_CANARIES = ("canaryuser", "CANARY PERSON", "c4n4ry-acc0unt")


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _transform(value: Any) -> Any:
    return ConfluenceIdentityAdapter(
        _config(), instance="https://confluence.example"
    ).transform(
        tool_name="confluence_get_page",
        policy=ToolResponsePolicy(
            service=ToolService.CONFLUENCE, category=ResponseCategory.MIXED
        ),
        value=value,
        current_identity=None,
    )


def _assert_clean(value: Any) -> None:
    text = json.dumps(value)
    for canary in _CANARIES:
        assert canary not in text, f"{canary!r} leaked: {text}"


def _page_data(key: str = _KEY, name: str = _NAME) -> dict[str, Any]:
    return {
        "id": "123456789",
        "title": "Plain page",
        "type": "page",
        "space": {"key": key, "name": name},
        "version": {"number": 1},
        "ancestors": [
            {"id": "1", "title": name},
            {"id": "2", "title": "Notes"},
        ],
    }


def test_helper_recognises_personal_keys_and_scrubs_urls() -> None:
    assert is_personal_space_key("~user")
    assert is_personal_space_key(" %7Euser")
    assert not is_personal_space_key("DOC")
    assert not is_personal_space_key(None)
    assert scrub_personal_space_url("/display/~u/Home?x=1") == (
        f"/display/{PERSONAL_SPACE_KEY_PLACEHOLDER}?x=1"
    )
    assert scrub_personal_space_url("/x?spaceKey=%7Eu&title=T") == (
        f"/x?spaceKey={PERSONAL_SPACE_KEY_PLACEHOLDER}&title=Personal%20space"
    )
    # Not URL-shaped: free text stays as written.
    assert scrub_personal_space_url("see /display/~u here") == "see /display/~u here"
    assert scrub_personal_space_url("/display/DOC/Page") == "/display/DOC/Page"


@pytest.mark.parametrize(
    ("is_cloud", "key"),
    [(True, _CLOUD_KEY), (False, _KEY)],
    ids=["cloud", "datacenter"],
)
def test_page_model_output_hides_personal_space(*, is_cloud: bool, key: str) -> None:
    page = ConfluencePage.from_api_response(
        _page_data(key),
        base_url="https://wiki.example/wiki",
        is_cloud=is_cloud,
    )

    result = _transform(page.to_simplified_dict())

    _assert_clean(result)
    assert result["space"]["key"] == PERSONAL_SPACE_KEY_PLACEHOLDER
    assert result["ancestors"][0]["title"] != _NAME
    assert result["ancestors"][1] == {"id": "2", "title": "Notes"}
    assert result["title"] == "Plain page"
    assert result["id"] == "123456789"


def test_expandable_space_key_is_hidden() -> None:
    data = _page_data()
    data["space"] = {}
    data["_expandable"] = {"space": f"/rest/api/space/{_KEY}"}
    page = ConfluencePage.from_api_response(data, base_url="https://w.example")
    out = page.to_simplified_dict()
    out["raw_expandable"] = data["_expandable"]

    result = _transform(out)

    _assert_clean(result)
    assert result["space"]["key"] == PERSONAL_SPACE_KEY_PLACEHOLDER


@pytest.mark.parametrize(
    "base",
    [
        {"url": f"/display/{_KEY}", "space": {"key": _KEY, "name": _NAME}},
        {
            "url": f"/spaces/{_CLOUD_KEY}/overview",
            "space": {"key": _CLOUD_KEY, "name": _NAME},
        },
    ],
    ids=["datacenter", "cloud"],
)
def test_space_hit_in_search_result_is_neutralised(base: dict[str, Any]) -> None:
    hit = {**base, "title": _NAME}
    search = ConfluenceSearchResult.from_api_response(
        {"results": [hit], "totalSize": 1},
        base_url="https://wiki.example",
    )

    result = _transform([page.to_simplified_dict() for page in search.results])

    _assert_clean(result)
    assert result[0]["title"] != _NAME
    assert result[0]["space"]["key"] == PERSONAL_SPACE_KEY_PLACEHOLDER


def test_space_hit_without_numeric_id_does_not_expose_key_as_id() -> None:
    hit = {"space": {"key": _KEY, "name": _NAME}, "title": _NAME}
    search = ConfluenceSearchResult.from_api_response({"results": [hit]})
    assert search.results[0].id == _KEY

    result = _transform([page.to_simplified_dict() for page in search.results])

    _assert_clean(result)


def test_space_page_tree_hides_personal_key_and_root_title() -> None:
    tree = {
        "space_key": _KEY,
        "total_pages": 2,
        "pages": [
            {"id": "1", "title": _NAME, "parent_id": None, "depth": 0},
            {"id": "2", "title": "Notes", "parent_id": "1", "depth": 1},
        ],
    }

    result = _transform(tree)

    _assert_clean(result)
    assert result["pages"][1]["title"] == "Notes"


def test_attachment_and_children_urls_are_scrubbed() -> None:
    value = {
        "results": [
            {
                "id": "9",
                "url": f"https://wiki.example/display/{_KEY}/Child",
                "space": {"key": _KEY, "name": f"Space {_KEY}"},
            }
        ],
        "download_url": f"/spaces/{_CLOUD_KEY}/pages/9/x?spaceKey={_KEY}",
    }

    _assert_clean(_transform(value))


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            f"/display/{_KEY}/CANARY+PERSON?preview=%2F1%2F2%2Freport.pdf",
            f"/display/{PERSONAL_SPACE_KEY_PLACEHOLDER}?preview=%2F1%2F2%2Freport.pdf",
        ),
        (
            f"https://wiki.example/spaces/{_CLOUD_KEY}/pages/9/CANARY+PERSON#top",
            f"https://wiki.example/spaces/{PERSONAL_SPACE_KEY_PLACEHOLDER}/pages/9#top",
        ),
        (
            "/display/%7Ecanaryuser/2026/01/02/CANARY PERSON",
            f"/display/{PERSONAL_SPACE_KEY_PLACEHOLDER}/2026/01/02",
        ),
        (
            f"/pages/viewpage.action?spaceKey={_KEY}&title=CANARY+PERSON",
            f"/pages/viewpage.action?spaceKey={PERSONAL_SPACE_KEY_PLACEHOLDER}"
            "&title=Personal%20space",
        ),
    ],
)
def test_page_titles_in_personal_space_urls_are_removed(
    url: str, expected: str
) -> None:
    assert scrub_personal_space_url(url) == expected


def test_global_space_url_keeps_its_title() -> None:
    url = "/pages/viewpage.action?spaceKey=DOC&title=Documentation"

    assert scrub_personal_space_url(url) == url
    assert scrub_personal_space_url("/spaces/DOC/pages/1/Title") == (
        "/spaces/DOC/pages/1/Title"
    )


def _v1_attachment(container: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "att2",
        "type": "attachment",
        "title": "report.pdf",
        "extensions": {"mediaType": "application/pdf", "fileSize": 10},
        "container": container,
        "_links": {
            "webui": f"/display/{_KEY}/CANARY+PERSON?preview=%2F1%2Fatt2%2Freport.pdf",
            "download": "/download/attachments/1/report.pdf?version=1",
        },
        "_expandable": {"space": f"/rest/api/space/{_KEY}"},
    }


@pytest.mark.parametrize(
    "container",
    [
        {
            "id": "1",
            "type": "page",
            "title": _NAME,
            "_links": {"webui": f"/display/{_KEY}/CANARY+PERSON"},
            "_expandable": {"space": f"/rest/api/space/{_KEY}"},
        },
        {
            "id": "1",
            "type": "page",
            "title": _NAME,
            "_expandable": {"space": "/rest/api/space/%7Ecanaryuser"},
        },
        {"id": "1", "type": "page", "title": _NAME, "space": _KEY},
        {"id": "1", "type": "page", "title": _NAME, "space": {"id": 7}},
        {"id": "1", "type": "page", "title": _NAME},
    ],
)
@pytest.mark.anyio
async def test_attachment_listing_hides_personal_page_title(
    container: dict[str, Any],
) -> None:
    mixin = AttachmentsMixin.__new__(AttachmentsMixin)
    mixin.confluence = MagicMock()
    mixin.confluence.get_attachments_from_content.return_value = {
        "results": [_v1_attachment(container)],
        "size": 1,
    }
    with patch.object(
        AttachmentsMixin,
        "_v2_adapter",
        new_callable=PropertyMock,
        return_value=None,
    ):
        result = mixin.get_content_attachments("1")

    server = FastMCP("personal-space-attachments")
    install_identity_privacy(server, config=_config())

    @server.tool(name="confluence_get_attachments")
    async def tool() -> str:
        return json.dumps(result)

    output = await server.call_tool("confluence_get_attachments", {})
    content = output.content[0]
    assert isinstance(content, TextContent)
    _assert_clean(json.loads(content.text))
    attachment = json.loads(content.text)["attachments"][0]
    assert attachment["title"] == "report.pdf"
    assert attachment["container"]["title"] == "Personal space"
    assert attachment["_links"]["download"] == (
        "/download/attachments/1/report.pdf?version=1"
    )


def test_global_container_title_and_attachment_title_stay() -> None:
    attachment = {
        "id": "att3",
        "type": "attachment",
        "title": "plan.pdf",
        "container": {
            "id": "2",
            "type": "page",
            "title": "Release plan",
            "_expandable": {"space": "/rest/api/space/DOC"},
        },
        "_expandable": {"space": "/rest/api/space/DOC"},
    }

    assert _transform({"attachments": [attachment]}) == {"attachments": [attachment]}


def test_global_space_and_content_stay_unchanged() -> None:
    value = {
        "id": "1",
        "title": "Documentation",
        "url": "https://wiki.example/display/DOC/Documentation",
        "space": {"key": "DOC", "name": "Documentation"},
        "ancestors": [{"id": "0", "title": "Documentation"}],
        "content": {"value": "see /display/~canaryuser", "format": "storage"},
    }

    assert _transform(value) == value


def _search_fetcher(*, is_cloud: bool, key: str) -> SearchMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.search."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = SearchMixin()
    fetcher.config = MagicMock(
        url="https://wiki.example/wiki",
        is_cloud=is_cloud,
        spaces_filter=None,
    )
    fetcher.preprocessor = ConfluencePreprocessor(base_url="https://x.example.com")
    fetcher.confluence = MagicMock()
    fetcher.confluence.cql.return_value = {
        "results": [
            {
                "content": _page_data(key),
                "url": f"/display/{key}/Plain+page",
            },
            {
                "space": {"key": key, "name": _NAME},
                "title": _NAME,
                "url": f"/display/{key}",
            },
        ]
    }
    return fetcher


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("is_cloud", "key"),
    [(True, _CLOUD_KEY), (False, _KEY)],
    ids=["cloud", "datacenter"],
)
async def test_confluence_search_tool_hides_personal_space_in_both_channels(
    *, is_cloud: bool, key: str
) -> None:
    server = FastMCP("personal-space-contract")
    install_identity_privacy(server, config=_config())
    register_renamed(server, confluence_server.search, "confluence_search")
    fetcher = _search_fetcher(is_cloud=is_cloud, key=key)

    async def _get_fetcher(_ctx: Any) -> SearchMixin:
        return fetcher

    with patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher):
        async with Client(server) as client:
            result = await client.call_tool("confluence_search", {"query": "type=page"})

    _assert_clean(result.content[0].text)
    _assert_clean(result.structured_content)
    assert PERSONAL_SPACE_KEY_PLACEHOLDER in result.content[0].text


@pytest.mark.anyio
async def test_get_page_children_tool_hides_personal_space() -> None:
    server = FastMCP("personal-space-children")
    install_identity_privacy(server, config=_config())
    register_renamed(
        server, confluence_server.get_page_children, "confluence_get_page_children"
    )
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.pages."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = PagesMixin()
    fetcher.config = MagicMock(url="https://wiki.example/wiki", is_cloud=False)
    fetcher.preprocessor = ConfluencePreprocessor(base_url="https://x.example.com")
    fetcher.confluence = MagicMock()
    fetcher.confluence.get_page_child_by_type.return_value = {
        "results": [_page_data()],
    }

    async def _get_fetcher(_ctx: Any) -> PagesMixin:
        return fetcher

    with patch.object(confluence_server, "get_confluence_fetcher", _get_fetcher):
        async with Client(server) as client:
            result = await client.call_tool(
                "confluence_get_page_children", {"parent_id": "1"}
            )

    _assert_clean(result.content[0].text)


def test_home_title_is_hidden_when_space_name_is_only_a_fallback() -> None:
    page = {
        "id": "1",
        "title": _NAME,
        "space": {"key": _KEY, "name": f"Space {_KEY}"},
    }

    result = _transform(page)

    _assert_clean(result)


def test_home_title_containing_the_space_name_is_hidden() -> None:
    page = {
        "id": "1",
        "title": f"Home of {_NAME}",
        "space": {"key": _KEY, "name": _NAME},
    }

    _assert_clean(_transform(page))


def test_tilde_segments_outside_the_space_position_are_kept() -> None:
    url = "https://wiki.example/display/DOC/~notes"

    assert scrub_personal_space_url(url) == url
    assert scrub_personal_space_url("/home/~user/file") == "/home/~user/file"
    spaced = f"https://wiki.example/display/{_KEY}/My Page"
    assert _KEY not in scrub_personal_space_url(spaced)


def _pages_fetcher(*, space_key: str) -> PagesMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.pages."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = PagesMixin()
    fetcher.config = MagicMock(url="https://wiki.example/wiki", is_cloud=False)
    fetcher.preprocessor = ConfluencePreprocessor(base_url="https://x.example.com")
    fetcher.confluence = MagicMock()
    page = {
        "id": "1",
        "title": _NAME,
        "space": {"key": space_key, "name": "Name"},
        "body": {"storage": {"value": "<p>x</p>"}},
        "version": {"number": 1},
    }
    fetcher.get_page_history = lambda **_kwargs: ConfluencePage.from_api_response(  # type: ignore[method-assign]
        page
    )
    return fetcher


@pytest.mark.parametrize(
    ("space_key", "hidden"),
    [(_KEY, True), ("DOC", False)],
    ids=["personal", "global"],
)
def test_page_diff_title_is_hidden_only_for_personal_spaces(
    *, space_key: str, hidden: bool
) -> None:
    fetcher = _pages_fetcher(space_key=space_key)
    token = begin_identity_privacy_runtime()
    try:
        diff = fetcher.get_page_version_diff("1", 1, 2)
    finally:
        reset_identity_privacy_runtime(token)

    assert (diff["title"] != _NAME) is hidden
    assert fetcher.get_page_version_diff("1", 1, 2)["title"] == _NAME


@pytest.mark.parametrize(
    ("space_key", "hidden"),
    [(_KEY, True), ("DOC", False)],
    ids=["personal", "global"],
)
def test_page_views_title_is_hidden_only_for_personal_spaces(
    *, space_key: str, hidden: bool
) -> None:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.analytics."
        "AnalyticsMixin.__init__",
        return_value=None,
    ):
        mixin = AnalyticsMixin()
    mixin.config = MagicMock(is_cloud=True)
    mixin.confluence = MagicMock()
    mixin.confluence.get_page_by_id.return_value = {
        "title": _NAME,
        "space": {"key": space_key},
    }
    mixin._get_page_views_direct = lambda _page_id: {"count": 3}  # type: ignore[method-assign]
    token = begin_identity_privacy_runtime()
    try:
        views = mixin.get_page_views("1")
    finally:
        reset_identity_privacy_runtime(token)

    assert (views.page_title != _NAME) is hidden
