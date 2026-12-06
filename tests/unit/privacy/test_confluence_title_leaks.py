"""Comment and user-search titles must not carry a person's name under privacy.

A Confluence comment is titled ``Re: <page title>`` (or falls back to its
container's title), and the home page of a personal space is titled after its
owner. A user search hit is titled with the person's display name. The tests run
the real models, the real fetcher paths and the real adapter with canaries.
"""

import json
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.confluence.comments import CommentsMixin
from mcp_atlassian_with_bitbucket_and_privacy.confluence.config import ConfluenceConfig
from mcp_atlassian_with_bitbucket_and_privacy.confluence.search import SearchMixin
from mcp_atlassian_with_bitbucket_and_privacy.models.confluence import (
    ConfluenceComment,
    ConfluenceUserSearchResult,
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
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.personal_space import (
    PERSONAL_SPACE_NAME_PLACEHOLDER,
)

_OWNER = "CANARY PERSON"
_HOME_TITLE = f"Re: {_OWNER}"
_PERSONAL = "~canaryuser"
_CLOUD_PERSONAL = "~712020:c4n4ry-acc0unt"
_CANARIES = (_OWNER, "canaryuser", "c4n4ry-acc0unt", "Zebulon Quarkenstein")


@pytest.fixture
def privacy():
    token = begin_identity_privacy_runtime()
    try:
        yield
    finally:
        reset_identity_privacy_runtime(token)


def _transform(value: Any, tool: str = "confluence_get_comments") -> Any:
    adapter = ConfluenceIdentityAdapter(
        IdentityPrivacyConfig(
            mode=PrivacyMode.PSEUDONYMIZE,
            policy=IdentityPolicy.from_mapping({}),
            pseudonym_key=b"k" * 32,
            correlation_domain="test-deployment",
        ),
        instance="https://confluence.example",
    )
    return adapter.transform(
        tool_name=tool,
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


def _comment(**extra: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": "55",
        "type": "comment",
        "title": _HOME_TITLE,
        "container": {"id": "1", "type": "page", "title": _OWNER},
        "body": {"view": {"value": "text"}},
        "version": {"number": 1},
    }
    data.update(extra)
    return data


def _title(data: dict[str, Any], **kwargs: Any) -> Any:
    return (
        ConfluenceComment.from_api_response(data, **kwargs)
        .to_simplified_dict()
        .get("title")
    )


# --- N7: comment title -----------------------------------------------------


@pytest.mark.parametrize("key", [_PERSONAL, _CLOUD_PERSONAL, "%7Ecanaryuser"])
def test_title_hidden_for_personal_space_key_kwarg(privacy, key: str) -> None:
    assert _title(_comment(), space_key=key) == PERSONAL_SPACE_NAME_PLACEHOLDER


def test_container_title_fallback_hidden_for_personal_space(privacy) -> None:
    data = _comment()
    del data["title"]
    assert _title(data, space_key=_PERSONAL) == PERSONAL_SPACE_NAME_PLACEHOLDER


def test_space_read_from_expanded_container(privacy) -> None:
    data = _comment()
    data["container"]["space"] = {"key": _PERSONAL}
    assert _title(data) == PERSONAL_SPACE_NAME_PLACEHOLDER


def test_space_read_from_comment_space(privacy) -> None:
    assert (
        _title(_comment(space={"key": _CLOUD_PERSONAL}))
        == PERSONAL_SPACE_NAME_PLACEHOLDER
    )


def test_unknown_space_fails_closed(privacy) -> None:
    """No space information: the title could be a personal home page."""
    assert _title(_comment()) == PERSONAL_SPACE_NAME_PLACEHOLDER
    assert _title(_comment(), space_key="") == PERSONAL_SPACE_NAME_PLACEHOLDER
    data = _comment()
    del data["title"]
    assert _title(data) == PERSONAL_SPACE_NAME_PLACEHOLDER


def test_title_kept_in_verifiably_global_space(privacy) -> None:
    assert _title(_comment(title="Re: Team Home"), space_key="DOC") == "Re: Team Home"
    data = _comment()
    del data["title"]
    data["container"]["title"] = "Team Home"
    data["container"]["space"] = {"key": "DOC"}
    assert _title(data) == "Team Home"


def test_no_title_stays_absent(privacy) -> None:
    data = _comment()
    del data["title"]
    data["container"] = {"id": "1", "type": "page"}
    assert _title(data, space_key=_PERSONAL) is None


def test_output_without_privacy_is_unchanged() -> None:
    assert _title(_comment(), space_key=_PERSONAL) == _HOME_TITLE
    assert _title(_comment()) == _HOME_TITLE


def _mixin(*, is_cloud: bool = False) -> CommentsMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.comments."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        mixin = CommentsMixin()
    mixin.config = ConfluenceConfig(
        url="https://confluence.example.com",
        auth_type="basic",
        username="u",
        api_token="t",
    )
    mixin.confluence = MagicMock()
    mixin.preprocessor = MagicMock()
    mixin.preprocessor.process_html_content.return_value = ("<p>x</p>", "x")
    mixin.preprocessor.markdown_to_confluence_storage.return_value = "<p>x</p>"
    return mixin


def _personal_page(page_id: str = "1") -> dict[str, Any]:
    return {"id": page_id, "space": {"key": _PERSONAL, "name": _OWNER}}


def _output(comments: list[ConfluenceComment | None]) -> list[dict[str, Any]]:
    return [c.to_simplified_dict() for c in comments if c is not None]


def test_get_page_comments_v1_hides_personal_title(privacy) -> None:
    mixin = _mixin()
    mixin.confluence.get_page_by_id.return_value = _personal_page()
    mixin.confluence.get_page_comments.return_value = {
        "results": [_comment(), {**_comment(id="56"), "title": ""}]
    }

    out = _output(mixin.get_page_comments("1"))

    assert [c["title"] for c in out] == [PERSONAL_SPACE_NAME_PLACEHOLDER] * 2
    _assert_clean(_transform(out))


def test_get_inline_comments_v1_hides_personal_title(privacy) -> None:
    mixin = _mixin()
    mixin.confluence.get_page_by_id.return_value = _personal_page()
    mixin.confluence.get_page_comments.return_value = {
        "results": [_comment(extensions={"location": "inline"})]
    }

    out = _output(mixin.get_inline_comments("1"))

    assert out and out[0]["title"] == PERSONAL_SPACE_NAME_PLACEHOLDER
    _assert_clean(_transform(out))


def test_add_comment_v1_hides_personal_title(privacy) -> None:
    mixin = _mixin()
    mixin.confluence.get_page_by_id.return_value = _personal_page()
    mixin.confluence.add_comment.return_value = _comment()

    out = _output([mixin.add_comment("1", "hi")])

    assert out[0]["title"] == PERSONAL_SPACE_NAME_PLACEHOLDER
    _assert_clean(_transform(out))


def test_reply_v1_hides_personal_title(privacy) -> None:
    mixin = _mixin()
    mixin.confluence.get_page_by_id.side_effect = [
        {"id": "9", "container": {"id": "1", "type": "page"}},
        _personal_page(),
    ]
    mixin.confluence.post.return_value = _comment()

    out = _output([mixin.reply_to_comment("9", "hi")])

    assert out[0]["title"] == PERSONAL_SPACE_NAME_PLACEHOLDER
    _assert_clean(_transform(out))


def test_add_inline_comment_v1_hides_personal_title(privacy) -> None:
    mixin = _mixin()
    mixin.confluence.get_page_by_id.return_value = _personal_page()
    mixin.confluence.post.return_value = _comment(extensions={"location": "inline"})

    out = _output([mixin.add_inline_comment("1", "hi", "sel")])

    assert out[0]["title"] == PERSONAL_SPACE_NAME_PLACEHOLDER
    _assert_clean(_transform(out))


def test_v1_comment_in_global_space_keeps_title(privacy) -> None:
    mixin = _mixin()
    mixin.confluence.get_page_by_id.return_value = {
        "id": "1",
        "space": {"key": "DOC"},
    }
    mixin.confluence.get_page_comments.return_value = {
        "results": [_comment(title="Re: Team Home")]
    }

    out = _output(mixin.get_page_comments("1"))

    assert out[0]["title"] == "Re: Team Home"


def _global_page(page_id: str = "1") -> dict[str, Any]:
    return {"id": page_id, "space": {"key": "DOC"}}


def test_global_space_keeps_title_on_every_v1_path(privacy) -> None:
    """The space key reaches the model on each path (not only fail closed)."""
    keep = {"title": "Re: Team Home"}

    inline = _mixin()
    inline.confluence.get_page_by_id.return_value = _global_page()
    inline.confluence.get_page_comments.return_value = {
        "results": [_comment(extensions={"location": "inline"}, **keep)]
    }
    add = _mixin()
    add.confluence.get_page_by_id.return_value = _global_page()
    add.confluence.add_comment.return_value = _comment(**keep)
    add_inline = _mixin()
    add_inline.confluence.get_page_by_id.return_value = _global_page()
    add_inline.confluence.post.return_value = _comment(**keep)
    reply = _mixin()
    reply.confluence.get_page_by_id.side_effect = [
        {"id": "9", "container": {"id": "1", "type": "page"}},
        _global_page(),
    ]
    reply.confluence.post.return_value = _comment(**keep)

    out = _output(
        [
            *inline.get_inline_comments("1"),
            add.add_comment("1", "hi"),
            add_inline.add_inline_comment("1", "hi", "sel"),
            reply.reply_to_comment("9", "hi"),
        ]
    )

    assert [c["title"] for c in out] == ["Re: Team Home"] * 4


def _v2_mixin(adapter: MagicMock) -> CommentsMixin:
    mixin = _mixin()
    mixin.config = MagicMock(is_cloud=True, auth_type="oauth", url="https://c")
    mixin.config.url = "https://c"
    return mixin


def test_v2_paths_without_space_fail_closed(privacy) -> None:
    """Cloud v2 add/reply/inline responses carry no space: placeholder."""
    adapter = MagicMock()
    v2_comment = {
        "id": "7",
        "type": "comment",
        "title": _HOME_TITLE,
        "body": {"storage": {"value": "<p>x</p>"}},
        "version": {"number": 1},
    }
    adapter.create_footer_comment.return_value = v2_comment
    adapter.create_inline_comment.return_value = v2_comment
    adapter.get_inline_comments.return_value = [v2_comment]
    mixin = _v2_mixin(adapter)

    with (
        patch.object(CommentsMixin, "_v2_adapter", property(lambda _s: adapter)),
        patch.object(CommentsMixin, "_inline_v2_adapter", property(lambda _s: adapter)),
    ):
        out = _output(
            [
                mixin.add_comment("1", "hi"),
                mixin.reply_to_comment("9", "hi"),
                mixin.add_inline_comment("1", "hi", "sel"),
                *mixin.get_inline_comments("1"),
            ]
        )

    assert len(out) == 4
    assert {c["title"] for c in out} == {PERSONAL_SPACE_NAME_PLACEHOLDER}
    _assert_clean(_transform(out))


def test_v2_get_page_comments_uses_page_space(privacy) -> None:
    adapter = MagicMock()
    adapter.get_page.return_value = _personal_page()
    v2_comment = {
        "id": "7",
        "type": "comment",
        "title": _HOME_TITLE,
        "body": {"storage": {"value": "<p>x</p>"}},
        "version": {"number": 1},
    }
    adapter.get_footer_comments.return_value = [v2_comment]
    adapter.get_inline_comments.return_value = []
    mixin = _v2_mixin(adapter)

    with patch.object(CommentsMixin, "_v2_adapter", property(lambda _s: adapter)):
        out = _output(mixin.get_page_comments("1"))

    assert out[0]["title"] == PERSONAL_SPACE_NAME_PLACEHOLDER
    _assert_clean(_transform(out))


# --- N1: user search title -------------------------------------------------

_MEMBER = {
    "username": "zquarkenstein",
    "displayName": "Zebulon Quarkenstein",
    "userKey": "key-z",
}


def _user_hit(**extra: Any) -> dict[str, Any]:
    return {
        "user": dict(_MEMBER),
        "title": "Zebulon Quarkenstein",
        "excerpt": "Zebulon Quarkenstein",
        "url": "/display/~zquarkenstein",
        "entityType": "user",
        **extra,
    }


def test_user_search_title_not_copied_under_privacy(privacy) -> None:
    out = ConfluenceUserSearchResult.from_api_response(_user_hit()).to_simplified_dict()
    assert out["title"] is None
    # The adapter derives the label from the protected user.
    _assert_clean(_transform(out, "confluence_search_user"))


def test_user_search_title_dropped_without_user_object(privacy) -> None:
    """Without a user object the adapter has no wrapper to relabel."""
    data = _user_hit()
    del data["user"]
    out = ConfluenceUserSearchResult.from_api_response(data).to_simplified_dict()
    assert out["title"] is None
    _assert_clean(_transform(out, "confluence_search_user"))


def test_adapter_replaces_user_search_title_itself(privacy) -> None:
    raw = {
        "entity_type": "user",
        "title": "Zebulon Quarkenstein",
        "user": {"username": "zquarkenstein", "display_name": "Zebulon Quarkenstein"},
    }
    _assert_clean(_transform(raw, "confluence_search_user"))


def test_user_search_title_unchanged_without_privacy() -> None:
    out = ConfluenceUserSearchResult.from_api_response(_user_hit()).to_simplified_dict()
    assert out["title"] == "Zebulon Quarkenstein"


def test_server_dc_producer_output_is_clean_when_reached(privacy) -> None:
    """Even if the refusal in search_user were bypassed, the output is clean."""
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.search."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = SearchMixin()
    fetcher.config = MagicMock(url="https://c.example", is_cloud=False)
    fetcher.confluence = MagicMock()
    fetcher.confluence.get.return_value = {"results": [dict(_MEMBER)]}

    results = fetcher._search_user_server_dc("Zeb", "staff", 5)
    out = [r.to_simplified_dict() for r in results]

    assert out
    _assert_clean(_transform(out, "confluence_search_user"))
