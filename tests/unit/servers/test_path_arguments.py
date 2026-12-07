"""Tool arguments that end up in a REST path stay one path segment.

Each tool runs through the FastMCP client with a real fetcher, the real scope
guard and the real requests session. Only the HTTP adapter's ``send`` is
replaced, so the recorded URL is the one the session would put on the wire.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any
from unittest.mock import AsyncMock, patch
from urllib.parse import urlsplit

import pytest
import requests
from fastmcp import Client
from fastmcp.client import FastMCPTransport
from fastmcp.exceptions import ToolError

from mcp_atlassian_with_bitbucket_and_privacy.confluence import (
    ConfluenceConfig,
    ConfluenceFetcher,
)
from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.servers.confluence import confluence_mcp
from mcp_atlassian_with_bitbucket_and_privacy.servers.jira import jira_mcp
from mcp_atlassian_with_bitbucket_and_privacy.utils.oauth import (
    BYOAccessTokenOAuthConfig,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.ssrf_adapter import (
    SsrfPinningAdapter,
)

Router = Callable[[str, str], Any]
Sent = list[tuple[str, str]]


def _response(request: requests.PreparedRequest, payload: Any) -> Any:
    response = requests.Response()
    response.status_code = 200
    response.url = str(request.url)
    response.request = request
    response.headers["Content-Type"] = "application/json"
    response._content = json.dumps(payload).encode()
    return response


@pytest.fixture
def wire() -> Iterator[Callable[[Router], Sent]]:
    sent: Sent = []

    def install(router: Router) -> Sent:
        def send(self: Any, request: Any, **kwargs: Any) -> Any:
            target = urlsplit(request.url)
            path = target.path + (f"?{target.query}" if target.query else "")
            sent.append((request.method, path))
            return _response(request, router(request.method, target.path))

        patcher = patch.object(SsrfPinningAdapter, "send", send)
        patcher.start()
        patchers.append(patcher)
        return sent

    patchers: list[Any] = []
    yield install
    for patcher in patchers:
        patcher.stop()


def _jira(url: str = "https://example.atlassian.net", **kwargs: Any) -> JiraFetcher:
    return JiraFetcher(
        config=JiraConfig(
            url=url,
            auth_type="basic",
            username="u@example.invalid",
            api_token="dummy",
            projects_filter="ALLOWED",
            **kwargs,
        )
    )


def _jira_server() -> JiraFetcher:
    return JiraFetcher(
        config=JiraConfig(
            url="https://jira.example.test",
            auth_type="pat",
            personal_token="dummy",
            projects_filter="ALLOWED",
        )
    )


def _jira_router(method: str, path: str) -> Any:
    if "/issue/ALLOWED-1" in path and method == "GET" and "comment" not in path:
        return {
            "id": "1",
            "key": "ALLOWED-1",
            "fields": {"project": {"key": "ALLOWED"}},
        }
    if method == "GET" and path.endswith("/rest/api/2/version/10001"):
        return {"id": "10001", "projectId": "1"}
    if path.endswith("/rest/api/2/project/1"):
        return {"id": "1", "key": "ALLOWED"}
    if path.rstrip("/").endswith("/servicedesk/4"):
        return {"id": "4", "projectKey": "ALLOWED"}
    if "/comment/" in path:
        # Real Jira names the owning issue (by id) in the comment's self URL.
        return {
            "id": "10000",
            "self": "https://example.atlassian.net/rest/api/2/issue/1/comment/10000",
            "body": "old",
            "author": {"displayName": "x"},
        }
    return {"values": [], "isLast": True, "size": 0}


async def _call_jira(fetcher: JiraFetcher, tool: str, args: dict[str, Any]) -> Any:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.servers.jira.get_jira_fetcher",
        AsyncMock(return_value=fetcher),
    ):
        async with Client(transport=FastMCPTransport(jira_mcp)) as client:
            return await client.call_tool(tool, args)


def _sink_requests(sent: Sent, marker: str) -> Sent:
    return [(m, p) for m, p in sent if marker in p]


# --- Jira sub-object ids --------------------------------------------------------

_JIRA_CASES = [
    pytest.param(
        "edit_comment",
        {"issue_key": "ALLOWED-1", "body": "b"},
        "comment_id",
        "/comment",
        _jira,
        id="edit_comment",
    ),
    pytest.param(
        "get_queue_issues",
        {"service_desk_id": "4"},
        "queue_id",
        "/queue",
        _jira_server,
        id="get_queue_issues",
    ),
    pytest.param(
        "get_request_type_fields",
        {"service_desk_id": "4"},
        "request_type_id",
        "/requesttype",
        _jira_server,
        id="get_request_type_fields",
    ),
    pytest.param(
        "get_create_fields",
        {"project_key": "ALLOWED"},
        "issue_type_id",
        "/createmeta",
        _jira_server,
        id="get_create_fields",
    ),
    pytest.param(
        "get_field_options",
        {"field_id": "customfield_10001"},
        "context_id",
        "/field/",
        _jira,
        id="get_field_options-context",
    ),
    pytest.param(
        "get_field_options",
        {},
        "field_id",
        "/field/",
        _jira,
        id="get_field_options-field",
    ),
]

_BAD_IDS = [
    "../../SECRET-1/comment/10000",
    "../../9/queue/6",
    "../../../request?x=",
    "..%2F..%2F9",
    "10000/x",
    "10000?x=",
    "10000#x",
    " 10000",
    "",
]


@pytest.mark.anyio
@pytest.mark.parametrize("bad", _BAD_IDS)
@pytest.mark.parametrize(("tool", "args", "param", "sink", "make"), _JIRA_CASES)
async def test_jira_sub_object_id_is_refused_before_any_sink_request(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    param: str,
    sink: str,
    make: Callable[[], JiraFetcher],
    bad: str,
) -> None:
    sent = wire(_jira_router)
    with pytest.raises(ToolError):
        await _call_jira(make(), tool, {**args, param: bad})
    assert _sink_requests(sent, sink) == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        pytest.param(
            "edit_comment",
            {"issue_key": "ALLOWED-1", "comment_id": "10000", "body": "b"},
            ("PUT", "/rest/api/3/issue/ALLOWED-1/comment/10000"),
            id="edit_comment",
        ),
        pytest.param(
            "get_field_options",
            {"field_id": "customfield_10001", "context_id": "10100"},
            (
                "GET",
                "/rest/api/3/field/customfield_10001/context/10100/option"
                "?startAt=0&maxResults=100",
            ),
            id="get_field_options",
        ),
    ],
)
async def test_jira_valid_sub_object_id_reaches_its_endpoint(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    expected: tuple[str, str],
) -> None:
    sent = wire(_jira_router)
    try:
        await _call_jira(_jira(), tool, args)
    except ToolError:
        pass  # The canned body may not parse; only the wire path matters.
    assert expected in sent


@pytest.mark.anyio
async def test_jira_server_queue_id_reaches_its_endpoint(
    wire: Callable[[Router], Sent],
) -> None:
    sent = wire(_jira_router)
    try:
        await _call_jira(
            _jira_server(),
            "get_queue_issues",
            {"service_desk_id": "4", "queue_id": "47"},
        )
    except ToolError:
        pass
    assert (
        "GET",
        "/rest/servicedeskapi/servicedesk/4/queue/47/issue?start=0&limit=50",
    ) in sent


@pytest.mark.anyio
@pytest.mark.parametrize(
    "version_id",
    ["../../../../wiki/rest/api/space/SECRET", "10001/x", "10001?x="],
)
async def test_jira_update_version_id_is_refused(
    wire: Callable[[Router], Sent], version_id: str
) -> None:
    sent = wire(_jira_router)
    with pytest.raises(ToolError):
        await _call_jira(
            _jira(), "update_version", {"version_id": version_id, "name": "renamed"}
        )
    assert [m for m, _ in sent if m != "GET"] == []
    assert _sink_requests(sent, "/wiki") == []


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        pytest.param(
            lambda f: f.get_queue_issues(service_desk_id="4", queue_id="6/issue?x"),
            "/rest/servicedeskapi/servicedesk/4/queue/6%2Fissue%3Fx",
            id="queue",
        ),
        pytest.param(
            lambda f: f.get_request_type_fields("4", "9/x"),
            "/rest/servicedeskapi/servicedesk/4/requesttype/9%2Fx/field",
            id="request_type",
        ),
        pytest.param(
            lambda f: f.update_version("1/x", name="n"),
            "/rest/api/2/version/1%2Fx",
            id="version",
        ),
    ],
)
def test_jira_library_calls_encode_path_segments(
    wire: Callable[[Router], Sent], call: Callable[[JiraFetcher], Any], expected: str
) -> None:
    sent = wire(_jira_router)
    fetcher = _jira_server()
    try:
        call(fetcher)
    except Exception:  # noqa: BLE001 - only the wire path matters
        pass
    assert any(path.startswith(expected) for _, path in sent), sent


def test_jira_cloud_library_calls_encode_path_segments(
    wire: Callable[[Router], Sent],
) -> None:
    sent = wire(_jira_router)
    fetcher = _jira()
    for call in (
        lambda: fetcher.edit_comment("ALLOWED-1", "1/x", "b"),
        lambda: fetcher.get_field_contexts("customfield_1/x"),
        lambda: fetcher.get_field_options("customfield_1", context_id="2/x"),
    ):
        try:
            call()
        except Exception:  # noqa: BLE001 - only the wire path matters
            pass
    paths = [p for _, p in sent]
    assert any(p.startswith("/rest/api/3/issue/ALLOWED-1/comment/1%2Fx") for p in paths)
    assert any(
        p.startswith("/rest/api/3/field/customfield_1%2Fx/context") for p in paths
    )
    assert any(
        p.startswith("/rest/api/3/field/customfield_1/context/2%2Fx/option")
        for p in paths
    )


_LONG_ID = "123456789012345678"


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "args", "make", "expected"),
    [
        pytest.param(
            "edit_comment",
            {"issue_key": "ALLOWED-1", "comment_id": cid, "body": "b"},
            _jira,
            ("PUT", f"/rest/api/3/issue/ALLOWED-1/comment/{cid}"),
            id=f"comment-{cid}",
        )
        for cid in ("1", "10000", _LONG_ID)
    ]
    + [
        pytest.param(
            "get_field_options",
            {"field_id": fid},
            _jira,
            ("GET", f"/rest/api/3/field/{fid}/context?maxResults=100"),
            id=f"field-{fid}",
        )
        for fid in ("customfield_10001", "priority", "statusCategory")
    ]
    + [
        pytest.param(
            "get_queue_issues",
            {"service_desk_id": "4", "queue_id": _LONG_ID},
            _jira_server,
            (
                "GET",
                f"/rest/servicedeskapi/servicedesk/4/queue/{_LONG_ID}/issue"
                "?start=0&limit=50",
            ),
            id="queue-long",
        ),
        pytest.param(
            "get_request_type_fields",
            {"service_desk_id": "4", "request_type_id": "23"},
            _jira_server,
            ("GET", "/rest/servicedeskapi/servicedesk/4/requesttype/23/field"),
            id="request-type",
        ),
        pytest.param(
            "update_version",
            {"version_id": "10001", "name": "renamed"},
            _jira,
            ("PUT", "/rest/api/2/version/10001"),
            id="version",
        ),
    ],
)
async def test_jira_valid_ids_pass_the_tool_schema(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    make: Callable[[], JiraFetcher],
    expected: tuple[str, str],
) -> None:
    sent = wire(_jira_router)
    try:
        await _call_jira(make(), tool, args)
    except ToolError as error:
        # The canned body may not parse; a schema refusal must not happen.
        assert "validation error" not in str(error).lower(), error
    assert expected in sent, sent


# --- Confluence page move -------------------------------------------------------


def _confluence_cloud_oauth() -> ConfluenceFetcher:
    return ConfluenceFetcher(
        config=ConfluenceConfig(
            url="https://example.atlassian.net/wiki",
            auth_type="oauth",
            oauth_config=BYOAccessTokenOAuthConfig(
                cloud_id="cid-0000", access_token="dummy-token"
            ),
            spaces_filter="ALLOWED",
        )
    )


def _confluence_router(method: str, path: str) -> Any:
    for page, space in (("111", "1"), ("222", "1"), ("999", "2")):
        if path.endswith(f"/api/v2/pages/{page}") or path.endswith(
            f"/rest/api/content/{page}"
        ):
            return {
                "id": page,
                "title": "t",
                "spaceId": space,
                "space": {"key": "ALLOWED" if space == "1" else "SECRET"},
                "version": {"number": 1},
                "body": {"storage": {"value": "<p>x</p>"}},
            }
    if method == "GET" and path.endswith("/rest/api/content/123456"):
        # The type lookup that precedes a v1 delete.
        return {"id": "123456", "type": "page"}
    if path.endswith("/api/v2/spaces/1"):
        return {"id": "1", "key": "ALLOWED"}
    if path.endswith("/api/v2/spaces/2"):
        return {"id": "2", "key": "SECRET"}
    return {}


def _confluence_server() -> ConfluenceFetcher:
    return ConfluenceFetcher(
        config=ConfluenceConfig(
            url="https://confluence.example.test",
            auth_type="pat",
            personal_token="dummy",
        )
    )


async def _move(
    args: dict[str, Any],
    make: Callable[[], ConfluenceFetcher] = _confluence_cloud_oauth,
) -> Any:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.servers.confluence.get_confluence_fetcher",
        AsyncMock(return_value=make()),
    ):
        async with Client(transport=FastMCPTransport(confluence_mcp)) as client:
            return await client.call_tool("move_page", args)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("args"),
    [
        {
            "page_id": "111",
            "target_parent_id": "222",
            "position": "../../999/move/append",
        },
        {"page_id": "111", "target_space_key": "ALLOWED", "position": "append/999"},
        {"page_id": "111", "target_parent_id": "222", "position": "append?x="},
        {"page_id": "111", "target_parent_id": "222", "position": "APPEND"},
    ],
)
async def test_confluence_move_position_outside_the_enum_sends_no_put(
    wire: Callable[[Router], Sent], args: dict[str, Any]
) -> None:
    sent = wire(_confluence_router)
    with pytest.raises(ToolError):
        await _move(args)
    assert [m for m, _ in sent if m == "PUT"] == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("position", "api_position"),
    [
        ("append", "append"),
        ("above", "before"),
        ("below", "after"),
        ("before", "before"),
        ("after", "after"),
    ],
)
async def test_confluence_cloud_move_sends_the_rest_position(
    wire: Callable[[Router], Sent], position: str, api_position: str
) -> None:
    sent = wire(_confluence_router)
    try:
        await _move({"page_id": "111", "target_parent_id": "222", "position": position})
    except ToolError:
        pass  # The re-fetch after the move may not parse the canned body.
    puts = [p for m, p in sent if m == "PUT"]
    assert puts == [
        f"/ex/confluence/cid-0000/rest/api/content/111/move/{api_position}/222"
    ]


def test_confluence_adapter_move_refuses_bad_ids_and_unknown_position(
    wire: Callable[[Router], Sent],
) -> None:
    sent = wire(_confluence_router)
    adapter = _confluence_cloud_oauth()._v2_adapter
    assert adapter is not None
    with pytest.raises(ValueError):
        adapter.move_page(page_id="111", position="append/999", target_id="222")
    with pytest.raises(ValueError):
        adapter.move_page(page_id="1/x", position="append", target_id="222")
    with pytest.raises(ValueError):
        adapter.move_page(page_id="111", position="append", target_id="2?y")
    assert sent == []
    adapter.move_page(page_id="111", position="append", target_id="222")
    assert sent == [
        ("PUT", "/ex/confluence/cid-0000/rest/api/content/111/move/append/222")
    ]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("position", "action_position"),
    [
        ("append", "append"),
        ("above", "above"),
        ("below", "below"),
        ("before", "above"),
        ("after", "below"),
    ],
)
async def test_confluence_server_move_sends_the_action_position(
    wire: Callable[[Router], Sent], position: str, action_position: str
) -> None:
    sent = wire(_confluence_router)
    try:
        await _move(
            {"page_id": "111", "target_parent_id": "222", "position": position},
            make=_confluence_server,
        )
    except ToolError:
        pass  # The move check reads canned pages that may not match.
    posts = [p for m, p in sent if m == "POST" and "movepage.action" in p]
    assert len(posts) == 1, sent
    assert f"position={action_position}" in posts[0]


# --- Confluence ids -------------------------------------------------------------


def _confluence_cloud_basic() -> ConfluenceFetcher:
    """Cloud fetcher without a spaces allowlist (the default deployment)."""
    return ConfluenceFetcher(
        config=ConfluenceConfig(
            url="https://example.atlassian.net/wiki",
            auth_type="basic",
            username="u@example.invalid",
            api_token="dummy",
        )
    )


def _confluence_cloud_oauth_open() -> ConfluenceFetcher:
    return ConfluenceFetcher(
        config=ConfluenceConfig(
            url="https://example.atlassian.net/wiki",
            auth_type="oauth",
            oauth_config=BYOAccessTokenOAuthConfig(
                cloud_id="cid-0000", access_token="dummy-token"
            ),
        )
    )


async def _call_confluence(
    fetcher: ConfluenceFetcher, tool: str, args: dict[str, Any]
) -> Any:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.servers.confluence.get_confluence_fetcher",
        AsyncMock(return_value=fetcher),
    ):
        async with Client(transport=FastMCPTransport(confluence_mcp)) as client:
            return await client.call_tool(tool, args)


_BAD_CONFLUENCE_IDS = [
    "../../x",
    "123/permission",
    "123?expand=body",
    "123#x",
    "123%2Fx",
    "..%2F..%2Fx",
    " 123",
    "123\n",
    "١٢٣",
    "att",
    "1" * 33,
]

# (tool, other required arguments, id parameter)
_CONFLUENCE_ID_TOOLS = [
    pytest.param("get_page_children", {}, "parent_id", id="get_page_children"),
    pytest.param("get_comments", {}, "page_id", id="get_comments"),
    pytest.param("get_labels", {}, "page_id", id="get_labels"),
    pytest.param("add_label", {"name": "x"}, "page_id", id="add_label"),
    pytest.param("update_page", {"title": "t"}, "page_id", id="update_page"),
    pytest.param(
        "update_page_section",
        {"heading_text": "h", "new_content": "c"},
        "page_id",
        id="update_page_section",
    ),
    pytest.param("delete_page", {}, "page_id", id="delete_page"),
    pytest.param("move_page", {"target_parent_id": "222"}, "page_id", id="move_page"),
    pytest.param("add_comment", {"body": "b"}, "page_id", id="add_comment"),
    pytest.param(
        "reply_to_comment", {"body": "b"}, "comment_id", id="reply_to_comment"
    ),
    pytest.param("get_inline_comments", {}, "page_id", id="get_inline_comments"),
    pytest.param(
        "add_inline_comment",
        {"body": "b", "text_selection": "t"},
        "page_id",
        id="add_inline_comment",
    ),
    pytest.param("get_page_history", {"version": 1}, "page_id", id="history"),
    pytest.param(
        "get_page_diff", {"from_version": 1, "to_version": 2}, "page_id", id="diff"
    ),
    pytest.param("get_page_views", {}, "page_id", id="get_page_views"),
    pytest.param("upload_attachment", {}, "content_id", id="upload_attachment"),
    pytest.param(
        "upload_attachments",
        {"file_paths": "a.txt"},
        "content_id",
        id="upload_attachments",
    ),
    pytest.param("get_attachments", {}, "content_id", id="get_attachments"),
    pytest.param(
        "download_content_attachments",
        {},
        "content_id",
        id="download_content_attachments",
    ),
    pytest.param("get_page_images", {}, "content_id", id="get_page_images"),
    pytest.param("get_page_restrictions", {}, "page_id", id="get_restrictions"),
    pytest.param("set_page_restrictions", {}, "page_id", id="set_restrictions"),
    pytest.param(
        "copy_page",
        {"destination_space_key": "S", "new_title": "n"},
        "source_page_id",
        id="copy_page",
    ),
    pytest.param(
        "check_content_permissions",
        {"user_identifier": "u", "operation": "read"},
        "content_id",
        id="check_content_permissions",
    ),
    pytest.param("get_space_permissions", {}, "space_id", id="space_permissions"),
]

# Optional IDs: an empty string means "not set" and stays accepted.
_CONFLUENCE_OPTIONAL_ID_TOOLS = [
    pytest.param(
        "create_page", {"space_key": "S", "title": "t"}, "parent_id", id="create_page"
    ),
    pytest.param(
        "update_page", {"page_id": "111", "title": "t"}, "parent_id", id="update_page"
    ),
    pytest.param("move_page", {"page_id": "111"}, "target_parent_id", id="move_page"),
    pytest.param(
        "create_page_from_template",
        {"space_key": "S", "title": "t", "template_id": "7"},
        "parent_id",
        id="create_page_from_template",
    ),
    pytest.param(
        "copy_page",
        {"source_page_id": "111", "destination_space_key": "S", "new_title": "n"},
        "destination_parent_id",
        id="copy_page",
    ),
]


@pytest.mark.anyio
@pytest.mark.parametrize("bad", [*_BAD_CONFLUENCE_IDS, ""])
@pytest.mark.parametrize(("tool", "args", "param"), _CONFLUENCE_ID_TOOLS)
async def test_confluence_id_argument_is_refused_before_any_request(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    param: str,
    bad: str,
) -> None:
    sent = wire(_confluence_router)
    with pytest.raises(ToolError) as refused:
        await _call_confluence(_confluence_cloud_basic(), tool, {**args, param: bad})
    assert param in str(refused.value)
    assert "pattern" in str(refused.value)
    assert sent == []


@pytest.mark.anyio
@pytest.mark.parametrize("bad", _BAD_CONFLUENCE_IDS)
@pytest.mark.parametrize(("tool", "args", "param"), _CONFLUENCE_OPTIONAL_ID_TOOLS)
async def test_confluence_optional_id_argument_is_refused_before_any_request(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    param: str,
    bad: str,
) -> None:
    sent = wire(_confluence_router)
    with pytest.raises(ToolError) as refused:
        await _call_confluence(_confluence_cloud_basic(), tool, {**args, param: bad})
    assert param in str(refused.value)
    assert sent == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "reference",
    [
        "123/permission",
        "123?expand=body",
        "https://example.atlassian.net/wiki/x/../../rest/api/space",
        "not-a-page",
        "..",
    ],
)
async def test_confluence_get_page_reference_must_resolve_to_a_numeric_id(
    wire: Callable[[Router], Sent], reference: str
) -> None:
    sent = wire(_confluence_router)
    result = await _call_confluence(
        _confluence_server(), "get_page", {"page_id": reference}
    )
    assert "error" in json.loads(result.content[0].text)
    assert sent == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "args", "make", "expected"),
    [
        pytest.param(
            "delete_page",
            {"page_id": "123456"},
            _confluence_server,
            ("DELETE", "/rest/api/content/123456"),
            id="delete_page",
        ),
        pytest.param(
            "get_space_permissions",
            {"space_id": "98304"},
            _confluence_cloud_basic,
            ("GET", "/wiki/api/v2/spaces/98304/permissions?limit=25"),
            id="space_permissions",
        ),
        pytest.param(
            "check_content_permissions",
            {"content_id": "att123456", "user_identifier": "u", "operation": "read"},
            _confluence_cloud_basic,
            ("POST", "/wiki/rest/api/content/att123456/permission/check"),
            id="content_permissions",
        ),
        pytest.param(
            "get_page_views",
            {"page_id": "123456789012345678"},
            _confluence_cloud_basic,
            ("GET", "/wiki/rest/api/analytics/content/123456789012345678/views"),
            id="page_views-long",
        ),
    ],
)
async def test_confluence_valid_ids_reach_their_endpoint(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    make: Callable[[], ConfluenceFetcher],
    expected: tuple[str, str],
) -> None:
    sent = wire(_confluence_router)
    try:
        await _call_confluence(make(), tool, args)
    except ToolError as error:
        # The canned body may not parse; a schema refusal must not happen.
        assert "validation error" not in str(error).lower(), error
    assert expected in sent, sent


_BAD_LIBRARY_IDS = ["1/x", "1?x=", "1#x", "..", "1%2Fx", "1\\x"]


def _library_calls() -> list[Any]:
    def server(call: Callable[[ConfluenceFetcher, str], Any]) -> Any:
        return (_confluence_server, call)

    def cloud(call: Callable[[ConfluenceFetcher, str], Any]) -> Any:
        return (_confluence_cloud_basic, call)

    def oauth(call: Callable[[ConfluenceFetcher, str], Any]) -> Any:
        return (_confluence_cloud_oauth_open, call)

    def adapter(f: ConfluenceFetcher) -> Any:
        assert f._v2_adapter is not None
        return f._v2_adapter

    calls = {
        "get_page_content": server(lambda f, i: f.get_page_content(i)),
        "get_page_ancestors": server(lambda f, i: f.get_page_ancestors(i)),
        "get_page_children": server(lambda f, i: f.get_page_children(i)),
        "get_page_history": server(lambda f, i: f.get_page_history(i, 1)),
        "delete_page": server(lambda f, i: f.delete_page(i)),
        "update_page": server(lambda f, i: f.update_page(i, "t", "b")),
        "update_page_parent": server(
            lambda f, i: f.update_page("111", "t", "b", parent_id=i)
        ),
        "create_page_parent": server(
            lambda f, i: f.create_page("S", "t", "b", parent_id=i)
        ),
        "move_page": server(lambda f, i: f.move_page(i, target_parent_id="222")),
        "move_page_target": server(lambda f, i: f.move_page("111", target_parent_id=i)),
        "copy_page": server(lambda f, i: f.copy_page(i, "S", "n")),
        "get_page_comments": server(lambda f, i: f.get_page_comments(i)),
        "add_comment": server(lambda f, i: f.add_comment(i, "c")),
        "reply_to_comment": server(lambda f, i: f.reply_to_comment(i, "c")),
        "get_inline_comments": server(lambda f, i: f.get_inline_comments(i)),
        "get_page_labels": server(lambda f, i: f.get_page_labels(i)),
        "add_page_label": server(lambda f, i: f.add_page_label(i, "n")),
        "get_page_restrictions": server(lambda f, i: f.get_page_restrictions(i)),
        "set_page_restrictions": server(lambda f, i: f.set_page_restrictions(i)),
        "get_content_attachments": server(lambda f, i: f.get_content_attachments(i)),
        "delete_attachment": server(lambda f, i: f.delete_attachment(i)),
        "get_page_views": cloud(lambda f, i: f.get_page_views(i)),
        "check_content_permissions": cloud(
            lambda f, i: f.check_content_permissions(i, "u", "read")
        ),
        "get_space_permissions": cloud(lambda f, i: f.get_space_permissions(i)),
        "v2_get_page": oauth(lambda f, i: adapter(f).get_page(i)),
        "v2_delete_page": oauth(lambda f, i: adapter(f).delete_page(i)),
        "v2_get_page_views": oauth(lambda f, i: adapter(f).get_page_views(i)),
        "v2_get_attachment": oauth(lambda f, i: adapter(f).get_attachment_by_id(i)),
        "v2_delete_attachment": oauth(lambda f, i: adapter(f).delete_attachment(i)),
        "v2_footer_comment": oauth(lambda f, i: adapter(f).get_footer_comment(i)),
        "v2_page_labels": oauth(lambda f, i: adapter(f).get_page_labels(i)),
        "v2_page_versions": oauth(lambda f, i: adapter(f).get_page_versions_list(i)),
        "v2_direct_children": oauth(
            lambda f, i: adapter(f).get_page_direct_children(i)
        ),
    }
    return [pytest.param(*call, id=name) for name, call in calls.items()]


@pytest.mark.parametrize("bad", _BAD_LIBRARY_IDS)
@pytest.mark.parametrize(("make", "call"), _library_calls())
def test_confluence_library_calls_refuse_ids_that_change_the_path(
    wire: Callable[[Router], Sent],
    make: Callable[[], ConfluenceFetcher],
    call: Callable[[ConfluenceFetcher, str], Any],
    bad: str,
) -> None:
    sent = wire(_confluence_router)
    with pytest.raises(ValueError, match="path segment"):
        call(make(), bad)
    assert sent == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    "bad", ["..", ".", ".x", "a/b", "a?b", "a#b", "a%2Fb", "a b", ""]
)
@pytest.mark.parametrize(
    ("tool", "args"),
    [
        pytest.param("get_page_template", {}, id="get_page_template"),
        pytest.param(
            "create_page_from_template",
            {"space_key": "S", "title": "t"},
            id="create_page_from_template",
        ),
    ],
)
async def test_confluence_template_id_is_one_plain_path_segment(
    wire: Callable[[Router], Sent], tool: str, args: dict[str, Any], bad: str
) -> None:
    sent = wire(_confluence_router)
    with pytest.raises(ToolError) as refused:
        await _call_confluence(
            _confluence_cloud_basic(), tool, {**args, "template_id": bad}
        )
    assert "template_id" in str(refused.value)
    assert sent == []


@pytest.mark.anyio
async def test_confluence_valid_template_ids_reach_their_endpoint(
    wire: Callable[[Router], Sent],
) -> None:
    sent = wire(_confluence_router)
    for template_id in ("7", "123456789", "a1b2-c3d4_e5.f6"):
        try:
            await _call_confluence(
                _confluence_cloud_basic(),
                "get_page_template",
                {"template_id": template_id},
            )
        except ToolError as error:
            assert "validation error" not in str(error).lower(), error
        assert ("GET", f"/wiki/rest/api/template/{template_id}") in sent, sent


@pytest.mark.anyio
@pytest.mark.parametrize("group", ["..", "."])
async def test_confluence_group_name_cannot_be_a_dot_segment(
    wire: Callable[[Router], Sent], group: str
) -> None:
    sent = wire(_confluence_router)
    try:
        await _call_confluence(
            _confluence_server(), "search_user", {"query": "x", "group_name": group}
        )
    except ToolError:
        pass
    assert [p for _, p in sent if "member" in p] == []


@pytest.mark.anyio
@pytest.mark.parametrize("tool", ["download_attachment", "delete_attachment"])
@pytest.mark.parametrize("bad", ["١٢٣", "att١٢٣", "1" * 33, "123\n", "123/x"])
async def test_confluence_attachment_id_must_be_ascii_digits(
    wire: Callable[[Router], Sent], tool: str, bad: str
) -> None:
    sent = wire(_confluence_router)
    with pytest.raises(ToolError):
        await _call_confluence(_confluence_server(), tool, {"attachment_id": bad})
    assert sent == []


@pytest.mark.parametrize("bad", ["../x", "a/b", "..", "a?b"])
def test_confluence_property_keys_are_one_plain_path_segment(
    wire: Callable[[Router], Sent], bad: str
) -> None:
    sent = wire(_confluence_router)
    with pytest.raises(ValueError, match="path segment"):
        _confluence_server()._set_single_property("111", bad, "v")
    adapter = _confluence_cloud_oauth_open()._v2_adapter
    assert adapter is not None
    with pytest.raises(ValueError, match="path segment"):
        adapter._get_property("111", bad)
    assert sent == []


# --- Jira ids that were not covered by a schema pattern -----------------------


def _jira_open() -> JiraFetcher:
    """Server fetcher without a projects allowlist (the default deployment)."""
    return JiraFetcher(
        config=JiraConfig(
            url="https://jira.example.test",
            auth_type="pat",
            personal_token="dummy",
        )
    )


_BAD_JIRA_IDS = ["../../x", "1/x", "1?x=", "1#x", "1%2Fx", " 1", "1\n"]

# (tool, other required arguments, id parameter, ids that must stay accepted)
_JIRA_PATTERN_TOOLS = [
    pytest.param("get_board_issues", {"jql": "x"}, "board_id", id="board_issues"),
    pytest.param("get_sprints_from_board", {}, "board_id", id="sprints_from_board"),
    pytest.param(
        "create_sprint",
        {"name": "n", "start_date": "2026-01-01", "end_date": "2026-01-02"},
        "board_id",
        id="create_sprint",
    ),
    pytest.param("get_sprint_issues", {}, "sprint_id", id="sprint_issues"),
    pytest.param("update_sprint", {}, "sprint_id", id="update_sprint"),
    pytest.param(
        "add_issues_to_sprint", {"issue_keys": "A-1"}, "sprint_id", id="add_to_sprint"
    ),
    pytest.param("get_service_desk_queues", {}, "service_desk_id", id="queues"),
    pytest.param(
        "get_queue_issues", {"queue_id": "1"}, "service_desk_id", id="queue_issues"
    ),
    pytest.param("get_request_types", {}, "service_desk_id", id="request_types"),
    pytest.param(
        "get_request_type_fields",
        {"request_type_id": "1"},
        "service_desk_id",
        id="request_type_fields",
    ),
    pytest.param(
        "create_customer_request",
        {"request_type_id": "1", "request_field_values": {}},
        "service_desk_id",
        id="create_customer_request",
    ),
    pytest.param("get_issue_proforma_forms", {}, "issue_key", id="forms"),
    pytest.param(
        "get_proforma_form_details", {"form_id": "i1"}, "issue_key", id="form_details"
    ),
    pytest.param(
        "update_proforma_form_answers",
        {"form_id": "i1", "answers": []},
        "issue_key",
        id="form_answers",
    ),
    pytest.param("get_issue_development_info", {}, "issue_key", id="dev_info"),
    pytest.param("get_project_fields", {}, "project_key", id="project_fields"),
    pytest.param(
        "get_field_options", {"field_id": "summary"}, "project_key", id="field_options"
    ),
    pytest.param(
        "download_attachments",
        {"issue_key": "ALLOWED-1"},
        "attachment_id",
        id="download_attachments",
    ),
]

_JIRA_FORM_ID_TOOLS = [
    pytest.param(
        "get_proforma_form_details", {"issue_key": "ALLOWED-1"}, id="form_details"
    ),
    pytest.param(
        "update_proforma_form_answers",
        {"issue_key": "ALLOWED-1", "answers": []},
        id="form_answers",
    ),
]


@pytest.mark.anyio
@pytest.mark.parametrize("bad", _BAD_JIRA_IDS)
@pytest.mark.parametrize(("tool", "args", "param"), _JIRA_PATTERN_TOOLS)
async def test_jira_id_argument_is_refused_before_any_request(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    param: str,
    bad: str,
) -> None:
    sent = wire(_jira_router)
    with pytest.raises(ToolError) as refused:
        await _call_jira(_jira_open(), tool, {**args, param: bad})
    assert param in str(refused.value)
    assert "pattern" in str(refused.value)
    assert sent == []


@pytest.mark.anyio
@pytest.mark.parametrize("bad", ["../x", "a/b", "a?b", "a#b", "a%2Fb", "a b", ""])
@pytest.mark.parametrize(("tool", "args"), _JIRA_FORM_ID_TOOLS)
async def test_jira_form_id_is_one_plain_path_segment(
    wire: Callable[[Router], Sent], tool: str, args: dict[str, Any], bad: str
) -> None:
    sent = wire(_jira_router)
    with pytest.raises(ToolError) as refused:
        await _call_jira(_jira_open(), tool, {**args, "form_id": bad})
    assert "form_id" in str(refused.value)
    assert sent == []


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "args", "expected_path"),
    [
        pytest.param(
            "get_sprints_from_board",
            {"board_id": "42"},
            "/rest/agile/1.0/board/42/sprint",
            id="sprints_from_board",
        ),
        pytest.param(
            "get_service_desk_queues",
            {"service_desk_id": "4"},
            "/rest/servicedeskapi/servicedesk/4/queue",
            id="queues",
        ),
    ],
)
async def test_jira_valid_ids_reach_their_endpoint(
    wire: Callable[[Router], Sent],
    tool: str,
    args: dict[str, Any],
    expected_path: str,
) -> None:
    sent = wire(_jira_router)
    try:
        await _call_jira(_jira_open(), tool, args)
    except ToolError as error:
        # The canned body may not parse; a schema refusal must not happen.
        assert "validation error" not in str(error).lower(), error
    assert any(p.startswith(expected_path) for _, p in sent), sent


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        pytest.param(
            lambda f: f.add_issues_to_sprint("1/x?y", ["A-1"]),
            "/rest/agile/1.0/sprint/1%2Fx%3Fy/issue",
            id="sprint",
        ),
        pytest.param(
            lambda f: f.get_remote_issue_links("A-1/x"),
            "/rest/api/3/issue/A-1%2Fx/remotelink",
            id="remote_links",
        ),
        pytest.param(
            lambda f: f.get_request_types("4/x"),
            "/rest/servicedeskapi/servicedesk/4%2Fx/requesttype",
            id="request_types",
        ),
    ],
)
def test_jira_library_calls_encode_the_remaining_path_segments(
    wire: Callable[[Router], Sent], call: Callable[[JiraFetcher], Any], expected: str
) -> None:
    sent = wire(_jira_router)
    try:
        call(_jira())
    except Exception:  # noqa: BLE001 - only the wire path matters
        pass
    assert any(path.startswith(expected) for _, path in sent), sent


@pytest.mark.parametrize("dots", ["..", "."])
def test_jira_library_calls_refuse_dot_segments(
    wire: Callable[[Router], Sent], dots: str
) -> None:
    sent = wire(_jira_router)
    for call in (
        lambda: _jira().add_issues_to_sprint(dots, ["A-1"]),
        lambda: _jira().get_remote_issue_links(dots),
    ):
        try:
            call()
        except Exception:  # noqa: BLE001 - only the wire path matters
            pass
    assert sent == []


_BAD_JIRA_KEYS = ["X/../../y", "../../project/X", "A-1/x", "A-1?x=", "A-1#x", ".."]

# Tools that take a list of issue keys (a list or a comma-separated string).
_JIRA_KEY_LIST_TOOLS = [
    pytest.param("get_issues_development_info", {"issue_keys": None}, id="dev_info"),
    pytest.param(
        "add_issues_to_sprint", {"sprint_id": "1", "issue_keys": None}, id="sprint"
    ),
    pytest.param("move_issues_to_backlog", {"issue_keys": None}, id="backlog"),
    pytest.param("batch_get_changelogs", {"issue_ids_or_keys": None}, id="changelogs"),
]


def _with_key(args: dict[str, Any], key: str) -> dict[str, Any]:
    """Put ``key`` where the arguments have a ``None`` placeholder."""
    list_valued = {"issue_ids_or_keys"}
    return {
        name: ([key] if name in list_valued else key) if value is None else value
        for name, value in args.items()
    }


@pytest.mark.anyio
@pytest.mark.parametrize("bad", _BAD_JIRA_KEYS)
@pytest.mark.parametrize(("tool", "args"), _JIRA_KEY_LIST_TOOLS)
async def test_jira_key_lists_never_put_a_bad_key_into_a_rest_path(
    wire: Callable[[Router], Sent], tool: str, args: dict[str, Any], bad: str
) -> None:
    sent = wire(_jira_router)
    arguments = _with_key(args, bad)
    # With an allowlist the scope guard denies the key. Its probe of an issue
    # would be a request below /rest/api/; the sprint probe is an agile path.
    with pytest.raises(ToolError):
        await _call_jira(_jira(), tool, arguments)
    assert [p for _, p in sent if p.startswith("/rest/api/")] == [], sent
    sent.clear()
    # Without one the key may travel in a request body, but a tool that looks the
    # issue up by path (the development lookup) must not send anything.
    try:
        await _call_jira(_jira_open(), tool, arguments)
    except ToolError:
        pass
    if tool == "get_issues_development_info":
        assert sent == []
