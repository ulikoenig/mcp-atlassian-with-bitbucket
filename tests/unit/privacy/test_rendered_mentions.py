"""Rendered (view format) mentions must not reach the client in privacy mode.

Confluence renders a mention as an ordinary anchor that holds the real display
name and the login, user key or account ID; Jira Cloud returns a mention in a
comment as an ADF node with the display name and account ID. The storage-only
mention passes do not match either shape, so these tests run each shape
through the real read paths (preprocessor, comment mixins, privacy adapter)
and look for canary identifiers.
"""

import json
import time
from collections import OrderedDict
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.confluence.comments import (
    CommentsMixin as ConfluenceCommentsMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.confluence.config import ConfluenceConfig
from mcp_atlassian_with_bitbucket_and_privacy.jira.comments import (
    CommentsMixin as JiraCommentsMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.adf import adf_to_text
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.jira import (
    JiraPreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    AliasRoundtripRegistry,
    ConfluenceIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    ToolService,
    begin_alias_caller_scope,
    begin_alias_roundtrip_registry_scope,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    record_alias_caller,
    reset_alias_caller_scope,
    reset_alias_roundtrip_registry_scope,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    begin_mention_alias_resolver,
    reset_mention_alias_resolver,
)
from tests.utils.timing import budget

_NAME = "Zebulon Quarkenstein"
_LOGIN = "canarylogin"
_KEY = "8a7f0canarykey"
_ACCOUNT = "557058:5b1c3d2e-aaaa-4bbb-8ccc-1234567890ab"

_SERVER_DC_MENTION = (
    f'<a class="confluence-userlink user-mention" data-username="{_LOGIN}" '
    f'data-linked-resource-type="userinfo" data-linked-resource-id="{_KEY}" '
    f'href="https://wiki.example.com/display/~{_LOGIN}">{_NAME}</a>'
)
_CLOUD_MENTION = (
    f'<a class="confluence-userlink user-mention" data-account-id="{_ACCOUNT}" '
    f'href="https://x.atlassian.net/wiki/people/{_ACCOUNT}">{_NAME}</a>'
)
_HREF_ONLY_MENTION = (
    f'<a href="/wiki/spaces/~{_ACCOUNT}/overview" title="{_NAME}">{_NAME}</a>'
)
_PROFILE_CARD = (
    f'<span class="user-hover" data-user-key="{_KEY}">'
    f'<img class="userLogo logo" src="/images/{_KEY}.png"> {_NAME}</span>'
)
_CANARIES = (_NAME, _LOGIN, _KEY, _ACCOUNT, "Quarkenstein")


_AVATAR = f'<img src="/wiki/aa-avatar/{_ACCOUNT}" alt="{_NAME}" title="{_NAME}">'
_DATA_MENTION = f'<span data-mention-id="{_ACCOUNT}">@{_NAME}</span>'


def _process(html: str) -> tuple[str, str]:
    preprocessor = ConfluencePreprocessor(base_url="https://wiki.example.com")
    return preprocessor.process_html_content(html, space_key="S")


def _assert_clean(*outputs: str) -> None:
    for output in outputs:
        for canary in _CANARIES:
            assert canary not in output


@pytest.mark.parametrize(
    "mention",
    [
        _SERVER_DC_MENTION,
        _CLOUD_MENTION,
        _HREF_ONLY_MENTION,
        _PROFILE_CARD,
        _AVATAR,
        _DATA_MENTION,
    ],
)
def test_rendered_user_markup_is_neutralised_under_privacy(mention: str) -> None:
    token = begin_identity_privacy_runtime()
    try:
        html, markdown = _process(f"<p>Thanks {mention} for the review.</p>")
    finally:
        reset_identity_privacy_runtime(token)

    _assert_clean(html, markdown)
    assert "Thanks" in markdown
    assert "for the review." in markdown


def test_rendered_mention_is_replaced_by_the_neutral_placeholder() -> None:
    token = begin_identity_privacy_runtime()
    try:
        _, markdown = _process(f"<p>Thanks {_CLOUD_MENTION}.</p>")
    finally:
        reset_identity_privacy_runtime(token)

    assert "Thanks @Nutzer." in markdown


def test_rendered_mention_uses_alias_for_known_login() -> None:
    privacy_token = begin_identity_privacy_runtime()
    resolver_token = begin_mention_alias_resolver(
        lambda login: "pid:v1:TESTALIAS" if login == _LOGIN else None
    )
    try:
        _, markdown = _process(f"<p>Hi {_SERVER_DC_MENTION}</p>")
        _, via_href = _process(f'<p>Hi <a href="/display/~{_LOGIN}">{_NAME}</a></p>')
    finally:
        reset_mention_alias_resolver(resolver_token)
        reset_identity_privacy_runtime(privacy_token)

    assert "@pid:v1:TESTALIAS" in markdown
    assert "@pid:v1:TESTALIAS" in via_href
    _assert_clean(markdown, via_href)


def test_nested_rendered_markup_is_replaced_once() -> None:
    token = begin_identity_privacy_runtime()
    try:
        _, markdown = _process(
            f'<p>A <span class="user-hover">{_CLOUD_MENTION}</span> B</p>'
        )
    finally:
        reset_identity_privacy_runtime(token)

    _assert_clean(markdown)
    assert markdown.count("@Nutzer") == 1


def test_many_rendered_mentions_are_processed_in_linear_time() -> None:
    html = "<p>" + " ".join([_CLOUD_MENTION] * 4000) + "</p>"
    token = begin_identity_privacy_runtime()
    try:
        started = time.perf_counter()
        _, markdown = _process(html)
        elapsed = time.perf_counter() - started
    finally:
        reset_identity_privacy_runtime(token)

    _assert_clean(markdown)
    assert elapsed < 5


class _CountingRecords(OrderedDict[Any, Any]):
    """Registry records that count how many entries the registry visits."""

    visited = 0

    def items(self) -> Any:  # type: ignore[override]
        for entry in super().items():
            self.visited += 1
            yield entry

    def values(self) -> Any:  # type: ignore[override]
        for value in super().values():
            self.visited += 1
            yield value


def _distinct_mentions(count: int) -> str:
    return " ".join(
        f'<a class="confluence-userlink" data-username="user{number}" '
        f'href="https://wiki.example.com/display/~user{number}">User {number}</a>'
        for number in range(count)
    )


def test_many_distinct_mentions_with_alias_roundtrip_stay_linear() -> None:
    # Every distinct login registers an alias; each registration used to scan
    # all stored records, so one body with many mentions took minutes.
    count = 4000
    config = IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
        alias_roundtrip_enabled=True,
    )
    registry = AliasRoundtripRegistry(config)
    records = _CountingRecords()
    registry._records = records
    adapter = ConfluenceIdentityAdapter(
        config,
        instance="https://wiki.example.com",
        alias_roundtrip_registry=registry,
    )
    html = f"<p>{_distinct_mentions(count)}</p>"
    privacy_token = begin_identity_privacy_runtime()
    resolver_token = begin_mention_alias_resolver(adapter.alias_for_login)
    registry_token = begin_alias_roundtrip_registry_scope(registry)
    caller_token = begin_alias_caller_scope()
    try:
        record_alias_caller(ToolService.CONFLUENCE, "https://wiki.example.com", "t")
        started = time.perf_counter()
        _, markdown = _process(html)
        elapsed = time.perf_counter() - started
    finally:
        reset_alias_caller_scope(caller_token)
        reset_alias_roundtrip_registry_scope(registry_token)
        reset_mention_alias_resolver(resolver_token)
        reset_identity_privacy_runtime(privacy_token)

    assert markdown.count("@pid:") == count
    assert len(records) == count
    # Scanning all records on every registration visits about count**2 / 2.
    assert records.visited < count * 5
    assert elapsed < budget(30, 4)


def test_one_login_mentioned_many_times_is_looked_up_once() -> None:
    lookups: list[str] = []

    def alias_for(login: str) -> str:
        lookups.append(login)
        return "pid:v1:ALIAS"

    html = "<p>" + " ".join([_SERVER_DC_MENTION] * 4000) + "</p>"
    privacy_token = begin_identity_privacy_runtime()
    resolver_token = begin_mention_alias_resolver(alias_for)
    try:
        _, markdown = _process(html)
    finally:
        reset_mention_alias_resolver(resolver_token)
        reset_identity_privacy_runtime(privacy_token)

    assert markdown.count("@pid:v1:ALIAS") == 4000
    assert lookups == [_LOGIN]


def _convert_jira_profile_anchors(*, private: bool) -> None:
    html = " ".join(
        f'<a href="https://jira.example.com/secure/ViewProfile.jspa?name=u{n}">'
        f"@u{n}</a>"
        for n in range(4000)
    )
    preprocessor = JiraPreprocessor(base_url="https://jira.example.com")
    token = begin_identity_privacy_runtime() if private else None
    try:
        started = time.perf_counter()
        text = preprocessor.clean_jira_text(html)
        elapsed = time.perf_counter() - started
    finally:
        if token is not None:
            reset_identity_privacy_runtime(token)

    if private:
        assert "u3999" not in text
        assert "@Nutzer" in text
    else:
        assert "@u3999" in text
    assert elapsed < budget(15, 4)


def test_many_jira_profile_anchors_are_converted_in_seconds() -> None:
    _convert_jira_profile_anchors(private=False)


def test_many_jira_profile_anchors_are_converted_in_seconds_under_privacy() -> None:
    _convert_jira_profile_anchors(private=True)


def test_many_mention_anchors_are_converted_in_seconds_without_privacy() -> None:
    started = time.perf_counter()
    _, markdown = _process(f"<p>{_distinct_mentions(4000)}</p>")
    elapsed = time.perf_counter() - started

    assert "User 3999" in markdown
    assert elapsed < budget(15, 4)


def test_rendered_markup_is_unchanged_without_privacy() -> None:
    _, markdown = _process(f"<p>Thanks {_CLOUD_MENTION}</p>")

    assert _NAME in markdown


@pytest.mark.parametrize(
    "href",
    [
        "https://wiki.example.com/display/DOC/Home",
        "https://example.com/people/team",
        "/blog/people/our-culture",
        "/display/DOC/people/overview",
        "/search?q=/people/x",
    ],
)
def test_ordinary_links_survive_under_privacy(href: str) -> None:
    token = begin_identity_privacy_runtime()
    try:
        _, markdown = _process(f'<p>See <a href="{href}">home</a></p>')
    finally:
        reset_identity_privacy_runtime(token)

    assert f"[home]({href})" in markdown


def test_container_with_user_data_attribute_keeps_its_content() -> None:
    token = begin_identity_privacy_runtime()
    try:
        _, markdown = _process('<div data-username="x"><p>Big paragraph</p></div>')
    finally:
        reset_identity_privacy_runtime(token)

    assert "Big paragraph" in markdown


def _confluence_comments(body: dict[str, Any]) -> ConfluenceCommentsMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.comments."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = ConfluenceCommentsMixin()
    fetcher.config = ConfluenceConfig(
        url="https://wiki.example.com",
        auth_type="basic",
        username="user",
        api_token="token",
    )
    fetcher.preprocessor = ConfluencePreprocessor(base_url="https://wiki.example.com")
    fetcher.confluence = MagicMock()
    fetcher.confluence.get_page_by_id.return_value = {"space": {"key": "S"}}
    fetcher.confluence.get_page_comments.return_value = {
        "results": [{"id": "1", "body": body, "version": {"number": 1}}]
    }
    return fetcher


@pytest.mark.parametrize("method", ["get_page_comments", "get_inline_comments"])
def test_view_only_comment_body_is_dropped_under_privacy(method: str) -> None:
    """A server that answers with the view body anyway must not leak it."""
    fetcher = _confluence_comments(
        {"view": {"value": f"<p>Thanks {_SERVER_DC_MENTION}</p>"}}
    )
    fetcher.confluence.get_page_comments.return_value["results"][0]["extensions"] = {
        "location": "inline"
    }
    token = begin_identity_privacy_runtime()
    try:
        comments = getattr(fetcher, method)("42")
    finally:
        reset_identity_privacy_runtime(token)

    assert comments
    _assert_clean(json.dumps(comments[0].to_simplified_dict()))


def test_rendered_markup_in_a_storage_comment_body_is_neutralised() -> None:
    """Rendered anchors in whatever body is read are neutralised as well."""
    fetcher = _confluence_comments(
        {"storage": {"value": f"<p>Thanks {_CLOUD_MENTION}</p>"}}
    )
    token = begin_identity_privacy_runtime()
    try:
        comments = fetcher.get_page_comments("42")
    finally:
        reset_identity_privacy_runtime(token)

    _assert_clean(json.dumps(comments[0].to_simplified_dict()))
    assert "@Nutzer" in comments[0].body


def test_comment_write_response_is_neutralised() -> None:
    fetcher = _confluence_comments({})
    fetcher.confluence.add_comment.return_value = {
        "id": "2",
        "body": {"storage": {"value": f"<p>Hi {_SERVER_DC_MENTION}</p>"}},
        "version": {"number": 1},
    }
    token = begin_identity_privacy_runtime()
    try:
        comment = fetcher.add_comment("42", "Hi", content_format="markdown")
    finally:
        reset_identity_privacy_runtime(token)

    assert comment is not None
    _assert_clean(json.dumps(comment.to_simplified_dict()))


_ADF_COMMENT = {
    "type": "doc",
    "version": 1,
    "content": [
        {
            "type": "paragraph",
            "content": [
                {"type": "text", "text": "Please look "},
                {
                    "type": "mention",
                    "attrs": {"id": _ACCOUNT, "text": f"@{_NAME}"},
                },
                {"type": "text", "text": " at this."},
            ],
        }
    ],
}


def test_adf_mention_is_neutral_under_privacy_only() -> None:
    assert _NAME in (adf_to_text(_ADF_COMMENT) or "")

    token = begin_identity_privacy_runtime()
    try:
        text = adf_to_text(_ADF_COMMENT)
    finally:
        reset_identity_privacy_runtime(token)

    assert text is not None
    assert "@Nutzer" in text
    _assert_clean(text)


def test_adf_inline_card_to_a_profile_page_is_neutral_under_privacy() -> None:
    card = {
        "type": "doc",
        "content": [
            {
                "type": "paragraph",
                "content": [
                    {
                        "type": "inlineCard",
                        "attrs": {
                            "url": f"https://x.atlassian.net/jira/people/{_ACCOUNT}"
                        },
                    },
                    {
                        "type": "inlineCard",
                        "attrs": {"url": "https://x.atlassian.net/browse/T-1"},
                    },
                ],
            }
        ],
    }
    token = begin_identity_privacy_runtime()
    try:
        text = adf_to_text(card)
    finally:
        reset_identity_privacy_runtime(token)

    assert text is not None
    _assert_clean(text)
    assert "https://x.atlassian.net/browse/T-1" in text
    assert _NAME not in (adf_to_text(card) or "")
    assert _ACCOUNT in (adf_to_text(card) or "")


def test_jira_comment_with_adf_mention_is_protected_end_to_end() -> None:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.jira.comments.JiraClient.__init__",
        return_value=None,
    ):
        mixin = JiraCommentsMixin()
    mixin.preprocessor = JiraPreprocessor(base_url="https://x.atlassian.net")
    mixin.jira = MagicMock()
    mixin.jira.issue_get_comments.return_value = {
        "comments": [
            {
                "id": "7",
                "body": _ADF_COMMENT,
                "created": "2024-01-01T10:00:00.000+0000",
                "updated": "2024-01-01T10:00:00.000+0000",
            }
        ]
    }
    token = begin_identity_privacy_runtime()
    try:
        comments = mixin.get_issue_comments("TEST-1")
    finally:
        reset_identity_privacy_runtime(token)

    _assert_clean(json.dumps(comments))
    assert "@Nutzer" in comments[0]["body"]


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


@pytest.mark.anyio
async def test_raw_adf_mention_node_is_neutralised_by_the_jira_adapter() -> None:
    server = FastMCP("jira-adf-mention")
    install_identity_privacy(server, config=_config())

    @server.tool(name="jira_search")
    async def tool() -> str:
        return json.dumps(
            {"issues": [{"key": "T-1", "customfield_1": _ADF_COMMENT}], "total": 1}
        )

    result = await server.call_tool("jira_search", {})

    assert result.structured_content is not None
    output = json.dumps(result.structured_content) + result.content[0].text
    _assert_clean(output)
    assert "@Nutzer" in output


_MALFORMED_MENTIONS = [
    {"type": "mention", "attrs": f"{_ACCOUNT} {_NAME}"},
    {"type": "mention", "attrs": [_ACCOUNT, _NAME]},
    {"type": "mention", "id": _ACCOUNT, "text": _NAME},
]

_WORKLOG_RESULT = {
    "issues": [
        {
            "key": "T-1",
            "fields": {
                "worklog": {
                    "worklogs": [
                        {"id": "10", "timeSpent": "1h", "comment": _ADF_COMMENT}
                    ]
                }
            },
        }
    ]
}

_PROFORMA_DETAILS = {
    "id": "f-1",
    "design": {
        "conditions": {},
        "layout": [{"version": 1, "type": "doc", "content": _ADF_COMMENT["content"]}],
    },
}

_PROFORMA_UPDATE = {
    "success": True,
    "form_id": "f-1",
    "result": {
        "answers": {"3": {"adf": _ADF_COMMENT, "text": "see answer"}},
        "design": _PROFORMA_DETAILS["design"],
    },
}


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool_name", "payload"),
    [
        ("jira_search", _WORKLOG_RESULT),
        ("jira_get_proforma_form_details", _PROFORMA_DETAILS),
        ("jira_update_proforma_form_answers", _PROFORMA_UPDATE),
        ("jira_search", {"issues": [{"key": "T-1", "customfield_7": [_ADF_COMMENT]}]}),
        (
            "jira_search",
            {
                "issues": [
                    {
                        "key": "T-1",
                        "customfield_7": {"value": _ADF_COMMENT, "name": "Notes"},
                    }
                ]
            },
        ),
        *[
            (
                "jira_search",
                {
                    "issues": [
                        {
                            "key": "T-1",
                            "customfield_9": {
                                "_identity_schema": schema,
                                "value": value,
                            },
                        }
                    ]
                },
            )
            for schema, value in (
                ("user", _MALFORMED_MENTIONS[2]),
                ("user", _ADF_COMMENT["content"][0]["content"][1]),
                ("array:user", [_ADF_COMMENT["content"][0]["content"][1]]),
            )
        ],
        *[
            ("jira_search", {"issues": [{"key": "T-1", "customfield_7": node}]})
            for node in _MALFORMED_MENTIONS
        ],
    ],
)
async def test_adf_mentions_on_every_raw_adf_path_are_neutralised(
    tool_name: str, payload: dict[str, Any]
) -> None:
    server = FastMCP("jira-adf-paths")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return json.dumps(payload)

    result = await server.call_tool(tool_name, {})

    assert result.structured_content is not None
    output = json.dumps(result.structured_content) + result.content[0].text
    _assert_clean(output)
    assert "@Nutzer" in output
