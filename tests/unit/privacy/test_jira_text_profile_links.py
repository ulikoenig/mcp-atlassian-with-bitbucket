"""Rendered Jira user links must not survive text cleaning under privacy.

Jira renders a mention in a comment, description or rendered field as an
anchor to a profile page with the display name as link text (Server/DC
``/secure/ViewProfile.jspa?name=<login>``, ``key``, ``userkey``; Cloud
``/people/<account ID>`` and ``/jira/people/<account ID>``). The markup used
to pass through the plain Markdown conversion, so the display name and the
identifier stayed in the text. These tests go through ``clean_jira_text``,
the single funnel of every Jira text read path, and through the comment
mixin that uses it.
"""

import time
from unittest.mock import MagicMock, patch

import pytest

from src.mcp_atlassian_with_bitbucket_and_privacy.jira.comments import (
    CommentsMixin as JiraCommentsMixin,
)
from src.mcp_atlassian_with_bitbucket_and_privacy.preprocessing.jira import (
    JiraPreprocessor,
)
from src.mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)
from src.mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    begin_mention_alias_resolver,
    reset_mention_alias_resolver,
)
from tests.utils.timing import budget

_NAME = "Zebulon Quarkenstein"
_LOGIN = "canarylogin"
_KEY = "JIRAUSER10042"
_ACCOUNT = "557058:5b1c3d2e-aaaa-4bbb-8ccc-1234567890ab"
_HOST = "https://jira.example.com"
_CLOUD = "https://x.atlassian.net"
_CANARIES = (_NAME, "Quarkenstein", _LOGIN, _KEY, _ACCOUNT, "5b1c3d2e")

_ANCHORS = [
    f'<a href="{_HOST}/secure/ViewProfile.jspa?name={_LOGIN}">{_NAME}</a>',
    f'<a href="/secure/ViewProfile.jspa?name={_LOGIN}">@{_NAME}</a>',
    f'<a href="{_HOST}/secure/ViewProfile.jspa?key={_KEY}">{_NAME}</a>',
    f'<a href="{_HOST}/secure/ViewProfile.jspa?userkey={_KEY}">{_NAME}</a>',
    f'<a class="user-hover" rel="{_LOGIN}" href="#">{_NAME}</a>',
    f'<a class="user-hover user-avatar" rel="{_LOGIN}" '
    f'href="{_HOST}/secure/ViewProfile.jspa?name={_LOGIN}">{_NAME}</a>',
    f'<a href="{_CLOUD}/jira/people/{_ACCOUNT}">{_NAME}</a>',
    f'<a href="{_CLOUD}/people/{_ACCOUNT}">@{_NAME}</a>',
    f'<a href="{_CLOUD}/people/{_ACCOUNT}" data-account-id="{_ACCOUNT}">{_NAME}</a>',
    f'<span class="user-hover" data-username="{_LOGIN}">{_NAME}</span>',
]
_MARKDOWN_AND_WIKI = [
    f"[{_NAME}]({_HOST}/secure/ViewProfile.jspa?name={_LOGIN})",
    f"[{_NAME}|{_HOST}/secure/ViewProfile.jspa?name={_LOGIN}]",
    f"[{_NAME}|{_HOST}/secure/ViewProfile.jspa?key={_KEY}]",
    f"[@{_NAME}]({_CLOUD}/jira/people/{_ACCOUNT})",
    f"[{_NAME}|{_CLOUD}/people/{_ACCOUNT}]",
    f"![{_NAME}]({_HOST}/secure/ViewProfile.jspa?name={_LOGIN})",
    f"{_HOST}/secure/ViewProfile.jspa?name={_LOGIN}",
    f"/secure/ViewProfile.jspa?name={_LOGIN}",
]


def _clean(text: str, *, disable_translation: bool = False) -> str:
    preprocessor = JiraPreprocessor(
        base_url=_HOST, disable_translation=disable_translation
    )
    token = begin_identity_privacy_runtime()
    try:
        return preprocessor.clean_jira_text(text)
    finally:
        reset_identity_privacy_runtime(token)


def _assert_clean(output: str) -> None:
    for canary in _CANARIES:
        assert canary not in output, output


@pytest.mark.parametrize("disable_translation", [False, True])
@pytest.mark.parametrize("link", _ANCHORS + _MARKDOWN_AND_WIKI)
def test_profile_links_are_neutral_under_privacy(
    link: str, disable_translation: bool
) -> None:
    text = _clean(
        f"Thanks {link} for the review.", disable_translation=disable_translation
    )

    _assert_clean(text)
    assert text == "Thanks @Nutzer for the review."


def test_autolink_to_a_profile_is_removed() -> None:
    for disable in (False, True):
        bare = _clean(
            f"Hi [{_HOST}/secure/ViewProfile.jspa?userkey={_KEY}] x",
            disable_translation=disable,
        )
        _assert_clean(bare)
        text = _clean(f"Hi <{_CLOUD}/people/{_ACCOUNT}> x", disable_translation=disable)
        _assert_clean(text)


def test_login_in_profile_link_uses_alias_when_known() -> None:
    privacy = begin_identity_privacy_runtime()
    resolver = begin_mention_alias_resolver(
        lambda login: "pid:v1:ALIAS" if login == _LOGIN else None
    )
    try:
        preprocessor = JiraPreprocessor(base_url=_HOST)
        html = preprocessor.clean_jira_text(
            f'<a href="/secure/ViewProfile.jspa?name={_LOGIN}">{_NAME}</a>'
        )
        wiki = preprocessor.clean_jira_text(
            f"[{_NAME}|{_HOST}/secure/ViewProfile.jspa?name={_LOGIN}]"
        )
        unknown = preprocessor.clean_jira_text(
            f"[{_NAME}|{_HOST}/secure/ViewProfile.jspa?name=other]"
        )
    finally:
        reset_mention_alias_resolver(resolver)
        reset_identity_privacy_runtime(privacy)

    assert html == wiki == "@pid:v1:ALIAS"
    assert unknown == "@Nutzer"


def test_ordinary_links_survive_under_privacy() -> None:
    text = _clean(
        '<a href="https://example.com/people/team">Team</a> and '
        "[Docs](https://example.com/docs) and [~accountid:abc] and "
        f'<a href="{_HOST}/browse/TEST-1">TEST-1</a>'
    )

    assert "[Team](https://example.com/people/team)" in text
    assert "[Docs](https://example.com/docs)" in text
    assert f"[TEST-1]({_HOST}/browse/TEST-1)" in text
    assert "@Nutzer" in text


def test_surrounding_markup_is_kept_around_the_replaced_link() -> None:
    text = _clean(
        f'<p><b>Bold</b> <a href="{_CLOUD}/people/{_ACCOUNT}">{_NAME}</a></p>'
        "<ul><li>one</li></ul>"
    )

    _assert_clean(text)
    assert "**Bold** @Nutzer" in text
    assert "* one" in text


def test_profile_links_are_unchanged_without_privacy() -> None:
    preprocessor = JiraPreprocessor(base_url=_HOST)
    anchor = preprocessor.clean_jira_text(_ANCHORS[0])
    wiki = preprocessor.clean_jira_text(_MARKDOWN_AND_WIKI[1])

    assert anchor == f"[{_NAME}]({_HOST}/secure/ViewProfile.jspa?name={_LOGIN})"
    assert wiki == anchor


def test_html_without_user_markup_is_not_reserialised_under_privacy() -> None:
    preprocessor = JiraPreprocessor(base_url=_HOST, disable_translation=True)
    token = begin_identity_privacy_runtime()
    try:
        text = preprocessor.clean_jira_text("<br><p class='x'>a &amp; b</p>")
    finally:
        reset_identity_privacy_runtime(token)

    assert text == "<br><p class='x'>a &amp; b</p>"


def test_many_profile_links_are_cleaned_in_linear_time() -> None:
    wiki = " ".join(
        f"[Name{n}|{_HOST}/secure/ViewProfile.jspa?name=u{n}] "
        f'<a href="/secure/ViewProfile.jspa?name=v{n}">V{n}</a> '
        f"{_HOST}/secure/ViewProfile.jspa?name=w{n} [open"
        for n in range(3000)
    )
    started = time.perf_counter()
    text = _clean(wiki)
    elapsed = time.perf_counter() - started

    assert "Name2999" not in text and "V2999" not in text and "w2999" not in text
    assert elapsed < budget(15, 4)


def _comments(body: str) -> list[dict]:
    with patch(
        "src.mcp_atlassian_with_bitbucket_and_privacy.jira.comments."
        "JiraClient.__init__",
        return_value=None,
    ):
        mixin = JiraCommentsMixin()
    mixin.preprocessor = JiraPreprocessor(base_url=_HOST)
    mixin.jira = MagicMock()
    mixin.jira.issue_get_comments.return_value = {
        "comments": [
            {
                "id": "7",
                "body": body,
                "created": "2024-01-01T10:00:00.000+0000",
                "updated": "2024-01-01T10:00:00.000+0000",
            }
        ]
    }
    token = begin_identity_privacy_runtime()
    try:
        return mixin.get_issue_comments("TEST-1")
    finally:
        reset_identity_privacy_runtime(token)


@pytest.mark.parametrize("link", [_ANCHORS[0], _ANCHORS[6], _MARKDOWN_AND_WIKI[1]])
def test_comment_with_profile_link_is_protected_end_to_end(link: str) -> None:
    comments = _comments(f"See {link}.")

    _assert_clean(str(comments))
    assert comments[0]["body"] == "See @Nutzer."


def test_unclosed_link_targets_are_linear_and_lose_no_text() -> None:
    url = f"{_HOST}/secure/ViewProfile.jspa?name=q"
    started = time.perf_counter()
    long_run = _clean(f"{url} " + "[a](x " * 30000 + ")", disable_translation=True)
    glued = _clean(f"{url} " + "[a](x" * 30000 + ")", disable_translation=True)
    elapsed = time.perf_counter() - started
    kept = _clean(
        f"[docs](https://ok.example.com/a\n\nLater {url} (note)",
        disable_translation=True,
    )

    assert long_run.startswith("@Nutzer ") and "q" not in long_run.split()[0]
    assert glued.startswith("@Nutzer ")
    assert "[docs](https://ok.example.com/a" in kept
    assert "(note)" in kept
    assert elapsed < budget(15, 4)


def test_jira_server_avatar_image_is_removed_under_privacy() -> None:
    text = _clean(
        f'a <img src="{_HOST}/secure/useravatar?size=xsmall&ownerId={_LOGIN}" '
        'alt="x"> b'
    )

    assert _LOGIN not in text
