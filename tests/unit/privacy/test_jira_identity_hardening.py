"""Remaining low-severity Jira identity gaps: cards, embedded ADF, depth."""

import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.jira.comments import (
    CommentsMixin as JiraCommentsMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.adf import adf_to_text
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.jira import (
    JiraPreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    JiraIdentityAdapter,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import (
    neutralise_adf_json,
)

_NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
_NAME = "Zebulon Quarkenstein"
_ACCOUNT = "557058:5b1c3d2e-aaaa-4bbb-8ccc-1234567890ab"
_CANARIES = (_NAME, "Quarkenstein", _ACCOUNT, "5b1c3d2e")


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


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


def _assert_clean(output: str) -> None:
    for canary in _CANARIES:
        assert canary not in output


def _transform(value: Any) -> Any:
    adapter = JiraIdentityAdapter(
        _config(), instance="https://jira.example", clock=lambda: _NOW
    )
    return adapter.transform(
        tool_name="jira_get_issue",
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.MIXED
        ),
        value=value,
        current_identity=None,
    )


async def _call(tool_name: str, produce: Any) -> str:
    server = FastMCP("jira-hardening")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return json.dumps(produce())

    result = await server.call_tool(tool_name, {})
    assert result.structured_content is not None
    return json.dumps(result.structured_content) + result.content[0].text


# --- N21 (1): Person smart link with a name and no URL ---------------------

_NAME_ONLY_CARDS: list[dict[str, Any]] = [
    {"type": "inlineCard", "attrs": {"data": {"name": _NAME}}},
    {"type": "inlineCard", "attrs": {"data": {"@type": "Person", "name": _NAME}}},
    {
        "type": "inlineCard",
        "attrs": {"data": {"@type": ["Thing", "schema:Person"], "name": _NAME}},
    },
    {"type": "blockCard", "attrs": {"data": {"name": _NAME}}},
    {"type": "embedCard", "attrs": {"data": {"name": _NAME}}},
]


@pytest.mark.parametrize("card", _NAME_ONLY_CARDS)
def test_name_only_person_card_is_not_rendered_under_privacy(
    card: dict[str, Any],
) -> None:
    token = begin_identity_privacy_runtime()
    try:
        text = adf_to_text(_doc(card))
    finally:
        reset_identity_privacy_runtime(token)

    assert text is not None
    assert text.startswith("Ping ")
    _assert_clean(text)


def test_name_only_card_keeps_its_name_without_privacy() -> None:
    text = adf_to_text(_doc(_NAME_ONLY_CARDS[0])) or ""

    assert _NAME in text


def test_document_card_with_a_url_keeps_its_url_under_privacy() -> None:
    card = {
        "type": "inlineCard",
        "attrs": {
            "data": {"@type": "Document", "name": "Spec", "url": "https://x.test/d"}
        },
    }
    token = begin_identity_privacy_runtime()
    try:
        text = adf_to_text(_doc(card))
    finally:
        reset_identity_privacy_runtime(token)

    assert text is not None
    assert "https://x.test/d" in text


@pytest.mark.parametrize("card", _NAME_ONLY_CARDS)
def test_raw_name_only_card_is_neutral_in_raw_adf(card: dict[str, Any]) -> None:
    result = _transform({"description": _doc(card)})

    _assert_clean(json.dumps(result))


# --- N21 (2): ADF JSON after prose -----------------------------------------

_MENTION = {"type": "mention", "attrs": {"id": _ACCOUNT, "text": f"@{_NAME}"}}


@pytest.mark.parametrize(
    "build",
    [
        lambda doc: "Exported: " + json.dumps(doc),
        lambda doc: "Exported:\n" + json.dumps(doc, indent=2) + "\nend",
        lambda doc: "See [" + json.dumps(doc) + "] and more",
        lambda doc: "a [b] c " + json.dumps([doc]) + " tail",
        lambda doc: "x " + json.dumps(doc) + " y " + json.dumps(doc) + " z",
        lambda doc: "{ not json } " + json.dumps(doc),
    ],
    ids=["prose", "multiline", "bracketed", "array", "twice", "after-brace"],
)
def test_adf_json_after_prose_is_neutralised(build: Any) -> None:
    text = build(_doc(_MENTION))

    result = neutralise_adf_json(text)

    _assert_clean(result)
    assert "Ping" in result


def test_adf_json_after_prose_is_clean_through_the_middleware() -> None:
    text = "Imported body: " + json.dumps(_doc(_MENTION))

    result = _transform({"issues": [{"description": text}]})

    _assert_clean(json.dumps(result))


@pytest.mark.parametrize(
    "text",
    [
        "plain prose",
        "use {x} and [y] here",
        'config {"a": 1} and [1, 2]',
        '{"type": "doc"} is the root; {"unterminated": ',
        "[" * 50 + "text",
    ],
)
def test_prose_without_a_person_is_unchanged(text: str) -> None:
    assert neutralise_adf_json(text) == text


def test_embedded_json_scan_is_bounded_on_many_candidates() -> None:
    text = ('{"type": "doc" ' * 5000) + json.dumps(_doc(_MENTION))

    result = neutralise_adf_json(text)

    _assert_clean(result)
    assert result.endswith("@Nutzer")


# --- N21 (3): jira_add_comment author --------------------------------------


def _comments_mixin(*, cloud: bool, response: dict[str, Any]) -> JiraCommentsMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.jira.comments.JiraClient.__init__",
        return_value=None,
    ):
        mixin = JiraCommentsMixin()
    mixin.preprocessor = JiraPreprocessor(base_url="https://x.example")
    mixin.config = MagicMock(is_cloud=cloud)
    mixin.jira = MagicMock()
    mixin.jira.issue_add_comment.return_value = response
    mixin.jira.post.return_value = response
    mixin._markdown_to_jira = MagicMock(return_value="hello")  # type: ignore[method-assign]
    mixin._post_api3 = MagicMock(return_value=response)  # type: ignore[method-assign]
    mixin._internal_only_issue_key = MagicMock(return_value=None)  # type: ignore[method-assign]
    mixin._enforce_internal_only_add = MagicMock()  # type: ignore[method-assign]
    mixin._is_servicedesk_request = MagicMock(return_value=True)  # type: ignore[method-assign]
    return mixin


@pytest.mark.anyio
@pytest.mark.parametrize("public", [None, True, False], ids=["plain", "pub", "int"])
@pytest.mark.parametrize("cloud", [True, False], ids=["cloud", "server-dc"])
async def test_add_comment_author_name_is_protected(
    *, cloud: bool, public: bool | None
) -> None:
    response = {
        "id": "77",
        "body": "hello",
        "created": "2024-01-01T10:00:00.000+0000",
        "author": {
            "accountId": _ACCOUNT,
            "name": "zquark",
            "displayName": _NAME,
        },
    }
    if public is not None:
        response["created"] = {"iso8601": "2024-01-01T10:00:00.000+0000"}  # type: ignore[assignment]
    mixin = _comments_mixin(cloud=cloud, response=response)

    output = await _call(
        "jira_add_comment",
        lambda: mixin.add_comment("T-1", "hello", public=public),
    )

    _assert_clean(output)
    assert "zquark" not in output


# --- N21 (4): depth guard ---------------------------------------------------


def _deep(depth: int, leaf: Any) -> dict[str, Any]:
    root: dict[str, Any] = {}
    node = root
    for _ in range(depth):
        child: dict[str, Any] = {}
        node["next"] = child
        node = child
    node["description"] = leaf
    return root


def _deep_list(depth: int, leaf: Any) -> Any:
    value: Any = [leaf]
    for _ in range(depth):
        value = [value]
    return value


@pytest.mark.parametrize("depth", [500, 5000, 50000])
def test_very_deep_dict_fails_closed_without_recursion_error(depth: int) -> None:
    value = {
        "key": "T-1",
        "fields": _deep(depth, f"[~accountid:{_ACCOUNT}] {_NAME}"),
    }

    result = _transform(value)

    assert result["key"] == "T-1"
    node = result["fields"]
    levels = 0
    while isinstance(node, dict) and "next" in node:
        node = node["next"]
        levels += 1
    assert levels < depth
    assert not isinstance(node, dict) or "description" not in node
    _assert_clean(json.dumps(result, default=str)[:2_000_000])


@pytest.mark.parametrize("depth", [500, 5000])
def test_very_deep_list_fails_closed_without_recursion_error(depth: int) -> None:
    value = {"key": "T-1", "items": _deep_list(depth, {"reporter": _NAME})}

    result = _transform(value)

    assert result["key"] == "T-1"
    node = result["items"]
    while isinstance(node, list) and node:
        node = node[0]
    assert node != {"reporter": _NAME}
    assert _NAME not in repr(node)


def test_ordinary_depth_is_not_affected_by_the_guard() -> None:
    value = {
        "fields": _deep(40, "kept"),
        "assignee": {"displayName": _NAME, "accountId": _ACCOUNT},
    }

    result = _transform(value)

    node = result["fields"]
    for _ in range(40):
        node = node["next"]
    assert node["description"] == "kept"
    _assert_clean(json.dumps(result))


# --- review findings ---------------------------------------------------------


def test_issue_types_with_an_avatar_id_are_not_users() -> None:
    value = [
        {"id": "1", "name": "Bug", "avatarId": 10303, "iconUrl": "x", "subtask": False}
    ]

    assert _transform(value) == value


def test_decoys_before_embedded_adf_fail_closed() -> None:
    text = "see " + '{"type": x} ' * 70 + json.dumps(_doc(_MENTION))

    _assert_clean(neutralise_adf_json(text))


@pytest.mark.parametrize("declared", ["UserStory", "Accounting", "Document"])
def test_card_type_words_are_matched_as_words(declared: str) -> None:
    card = {
        "type": "inlineCard",
        "attrs": {"data": {"@type": declared, "name": "T", "url": "https://x.test/a"}},
    }

    assert _transform({"description": _doc(card)})["description"] == _doc(card)
