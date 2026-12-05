"""ADF mentions must not reach the client in privacy mode, on any read path.

A Jira Cloud search or comment write returns rich text as ADF. A mention node
holds the display name (``attrs.text``) and the account ID (``attrs.id``), and
a person can also appear as a smart link or a link mark pointing at a profile
page. These tests run each shape through the real model, mixin and privacy
middleware code and look for canary identifiers.
"""

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.jira.comments import (
    CommentsMixin as JiraCommentsMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.adf import adf_to_text
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.comment import JiraComment
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.issue import JiraIssue
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.jira import (
    JiraPreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    reset_identity_privacy_runtime,
)

_NAME = "Zebulon Quarkenstein"
_ACCOUNT = "557058:5b1c3d2e-aaaa-4bbb-8ccc-1234567890ab"
_PROFILE = f"https://x.atlassian.net/jira/people/{_ACCOUNT}"
_CANARIES = (_NAME, "Quarkenstein", _ACCOUNT, "5b1c3d2e")


def _doc(*inline: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "type": "doc",
        "content": [
            {
                "type": "paragraph",
                "content": [{"type": "text", "text": "Ping "}, *inline],
            }
        ],
    }


_MENTIONS: list[dict[str, Any]] = [
    {"type": "mention", "attrs": {"id": _ACCOUNT, "text": f"@{_NAME}"}},
    {"type": "mention", "attrs": {"id": _ACCOUNT}},
    {"type": "mention", "attrs": {"text": f"@{_NAME}"}},
    {"type": "mention", "attrs": {"id": _ACCOUNT, "accessLevel": "CONTAINER"}},
    {"type": "mention"},
    {"type": "mention", "attrs": f"{_ACCOUNT} {_NAME}"},
]

_PERSON_CARDS: list[dict[str, Any]] = [
    {"type": "inlineCard", "attrs": {"url": _PROFILE}},
    {"type": "inlineCard", "attrs": {"data": {"url": _PROFILE, "name": _NAME}}},
    {"type": "inlineCard", "attrs": {"data": {"name": _NAME, "url": _PROFILE}}},
    {"type": "blockCard", "attrs": {"url": _PROFILE}},
    {"type": "embedCard", "attrs": {"url": _PROFILE, "layout": "wide"}},
]

_PROFILE_LINK_TEXT: dict[str, Any] = {
    "type": "text",
    "text": _NAME,
    "marks": [{"type": "link", "attrs": {"href": _PROFILE}}],
}

_SHAPES = [*_MENTIONS, *_PERSON_CARDS, _PROFILE_LINK_TEXT]


def _assert_clean(*outputs: str) -> None:
    for output in outputs:
        for canary in _CANARIES:
            assert canary not in output


def _under_privacy(func: Any, *args: Any) -> Any:
    token = begin_identity_privacy_runtime()
    try:
        return func(*args)
    finally:
        reset_identity_privacy_runtime(token)


@pytest.mark.parametrize("node", _SHAPES)
def test_adf_to_text_never_renders_a_person_under_privacy(
    node: dict[str, Any],
) -> None:
    text = _under_privacy(adf_to_text, _doc(node))

    assert text is not None
    assert text.startswith("Ping ")
    _assert_clean(text)


@pytest.mark.parametrize("node", _MENTIONS[:3])
def test_adf_to_text_keeps_the_mention_without_privacy(node: dict[str, Any]) -> None:
    text = adf_to_text(_doc(node)) or ""

    assert _NAME in text or _ACCOUNT in text


def test_ordinary_links_and_cards_survive_under_privacy() -> None:
    doc = _doc(
        {
            "type": "text",
            "text": "the docs",
            "marks": [{"type": "link", "attrs": {"href": "https://x.test/people/a"}}],
        },
        {"type": "inlineCard", "attrs": {"data": {"url": "https://x.test/browse/T-1"}}},
    )

    text = _under_privacy(adf_to_text, doc)

    assert text is not None
    assert "the docs" in text
    assert "https://x.test/browse/T-1" in text
    assert "@Nutzer" not in text


@pytest.mark.parametrize("node", _SHAPES)
def test_issue_description_environment_and_comments_are_clean_under_privacy(
    node: dict[str, Any],
) -> None:
    data = {
        "id": "10",
        "key": "T-1",
        "fields": {
            "summary": "s",
            "description": _doc(node),
            "environment": _doc(node),
            "comment": {
                "comments": [
                    {"id": "1", "body": _doc(node), "created": "2024-01-01T10:00:00"}
                ]
            },
        },
    }

    def convert() -> str:
        return json.dumps(JiraIssue.from_api_response(data).to_simplified_dict())

    output = _under_privacy(convert)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.parametrize("node", _SHAPES)
def test_comment_model_is_clean_under_privacy(node: dict[str, Any]) -> None:
    data = {"id": "1", "body": _doc(node), "created": "2024-01-01T10:00:00"}

    comment = _under_privacy(JiraComment.from_api_response, data)

    _assert_clean(comment.body)


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


async def _call(tool_name: str, produce: Any) -> str:
    server = FastMCP("jira-adf-paths")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return json.dumps(produce())

    result = await server.call_tool(tool_name, {})
    assert result.structured_content is not None
    return json.dumps(result.structured_content) + result.content[0].text


@pytest.mark.anyio
@pytest.mark.parametrize("node", _SHAPES)
async def test_cloud_search_result_is_clean_through_the_middleware(
    node: dict[str, Any],
) -> None:
    raw = {
        "id": "10",
        "key": "T-1",
        "fields": {
            "summary": "s",
            "description": _doc(node),
            "environment": _doc(node),
            "comment": {"comments": [{"id": "1", "body": _doc(node)}]},
        },
    }

    def produce() -> dict[str, Any]:
        issue = JiraIssue.from_api_response(raw).to_simplified_dict()
        return {"issues": [issue], "total": 1}

    output = await _call("jira_search", produce)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
@pytest.mark.parametrize("node", _SHAPES)
async def test_cloud_add_comment_response_is_clean_through_the_middleware(
    node: dict[str, Any],
) -> None:
    cloud_response = {
        "id": "77",
        "body": _doc(node),
        "created": "2024-01-01T10:00:00.000+0000",
        "author": {"accountId": "5b10ac8d82e05b22cc7d4ef5", "displayName": "Me"},
    }
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.jira.comments.JiraClient.__init__",
        return_value=None,
    ):
        mixin = JiraCommentsMixin()
    mixin.preprocessor = JiraPreprocessor(base_url="https://x.atlassian.net")
    mixin.config = MagicMock(is_cloud=True)
    mixin.jira = MagicMock()
    mixin._markdown_to_jira = MagicMock(return_value={"type": "doc"})  # type: ignore[method-assign]
    mixin._post_api3 = MagicMock(return_value=cloud_response)  # type: ignore[method-assign]
    mixin._internal_only_issue_key = MagicMock(return_value=None)  # type: ignore[method-assign]
    mixin._enforce_internal_only_add = MagicMock()  # type: ignore[method-assign]

    def produce() -> dict[str, Any]:
        return dict(mixin.add_comment("T-1", "hello"))

    output = await _call("jira_add_comment", produce)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
@pytest.mark.parametrize("node", _SHAPES)
async def test_raw_adf_is_clean_in_nested_raw_values(node: dict[str, Any]) -> None:
    payload = {
        "issues": [
            {
                "key": "T-1",
                "fields": {
                    "description": _doc(node),
                    "customfield_7": {"value": _doc(node), "name": "Notes"},
                    "worklog": {"worklogs": [{"id": "1", "comment": _doc(node)}]},
                },
            }
        ]
    }

    output = await _call("jira_search", lambda: payload)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
@pytest.mark.parametrize("node", _SHAPES)
@pytest.mark.parametrize("wrap", ["doc", "list"])
async def test_adf_inside_a_json_string_is_clean(
    node: dict[str, Any], wrap: str
) -> None:
    document = _doc(node) if wrap == "doc" else [_doc(node)]
    payload = {
        "issues": [
            {
                "key": "T-1",
                "fields": {"customfield_7": json.dumps(document, indent=2)},
                "description": json.dumps(document, ensure_ascii=False),
            }
        ]
    }

    output = await _call("jira_search", lambda: payload)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
async def test_json_string_with_ordinary_content_is_unchanged() -> None:
    text = json.dumps({"type": "doc", "note": "no person here", "n": [1, 2]})

    output = await _call("jira_search", lambda: {"issues": [{"description": text}]})

    assert json.dumps(text)[1:-1] in output


_ESCAPED = json.dumps(_doc(_MENTIONS[0]), ensure_ascii=True).replace(
    '"mention"', '"\u006dention"'
)
_JSON_STRINGS = {
    "escaped-type": _ESCAPED,
    "double-encoded": json.dumps(json.dumps(_doc(_MENTIONS[0]))),
    "nested-in-object": json.dumps({"body": json.dumps(_doc(_MENTIONS[0]))}),
    "nested-in-list": json.dumps([json.dumps(_doc(_PERSON_CARDS[0]))]),
}


@pytest.mark.anyio
@pytest.mark.parametrize("text", list(_JSON_STRINGS.values()), ids=list(_JSON_STRINGS))
async def test_adf_in_escaped_or_nested_json_strings_is_clean(text: str) -> None:
    output = await _call("jira_search", lambda: {"issues": [{"description": text}]})

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
async def test_very_deep_json_string_is_not_passed_on() -> None:
    depth = 5000
    text = "[" * depth + json.dumps(_MENTIONS[0]) + "]" * depth

    output = await _call("jira_search", lambda: {"issues": [{"description": text}]})

    _assert_clean(output)


@pytest.mark.anyio
async def test_unrelated_nodes_with_odd_types_do_not_break_the_walk() -> None:
    payload = {"issues": [{"x": {"type": ["mention"]}, "y": {"type": {"a": 1}}}]}

    output = await _call("jira_search", lambda: payload)

    assert "mention" in output
