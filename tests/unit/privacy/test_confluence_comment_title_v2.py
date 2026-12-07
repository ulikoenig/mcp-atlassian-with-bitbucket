"""Cloud v2 comment titles show only when their page's space is known.

A Cloud v2 comment carries no space, so under identity privacy its title
(``Re: <title of the page>``) was masked even in global spaces. The comment
methods now read the page's space (one extra read, only under privacy) and the
title is kept for a global space and masked for a personal one or when the
space cannot be read.
"""

from collections.abc import Iterator
from typing import Any
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
from requests.exceptions import HTTPError

from mcp_atlassian_with_bitbucket_and_privacy.confluence.comments import CommentsMixin
from mcp_atlassian_with_bitbucket_and_privacy.confluence.config import ConfluenceConfig
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)

_TITLE = "Re: Zebulon Quarkenstein"


def _v1_shaped_comment(*, with_page: bool = True) -> dict[str, Any]:
    comment: dict[str, Any] = {
        "id": "55",
        "type": "comment",
        "title": _TITLE,
        "body": {
            "view": {"value": "<p>hi</p>"},
            "storage": {"value": "<p>hi</p>"},
        },
        "version": {"number": 1},
        "extensions": {"location": "footer"},
    }
    if with_page:
        comment["pageId"] = "42"
    return comment


def _page(space_key: str) -> dict[str, Any]:
    return {"id": "42", "space": {"key": space_key}}


@pytest.fixture
def adapter() -> MagicMock:
    adapter = MagicMock()
    adapter.create_footer_comment.return_value = _v1_shaped_comment()
    adapter.create_inline_comment.return_value = _v1_shaped_comment()
    adapter.get_inline_comments.return_value = [_v1_shaped_comment()]
    adapter.get_footer_comment.return_value = {"pageId": "42"}
    adapter.get_page.return_value = _page("DOCS")
    return adapter


@pytest.fixture
def fetcher(adapter: MagicMock) -> Iterator[CommentsMixin]:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.comments."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        mixin = CommentsMixin()
    mixin.config = ConfluenceConfig(
        url="https://example.atlassian.net/wiki",
        auth_type="basic",
        username="user",
        api_token="token",
    )
    mixin.preprocessor = ConfluencePreprocessor(base_url="https://x.example.com")
    mixin.confluence = MagicMock()
    with (
        patch.object(
            CommentsMixin, "_v2_adapter", new_callable=PropertyMock
        ) as v2_property,
        patch.object(
            CommentsMixin, "_inline_v2_adapter", new_callable=PropertyMock
        ) as inline_property,
    ):
        v2_property.return_value = adapter
        inline_property.return_value = adapter
        yield mixin


def _private(call: Any) -> Any:
    token = begin_identity_privacy_runtime()
    try:
        return call()
    finally:
        reset_identity_privacy_runtime(token)


def _titles(result: Any) -> list[str | None]:
    comments = result if isinstance(result, list) else [result]
    return [comment.title for comment in comments]


_OPERATIONS = {
    "add_comment": lambda f: f.add_comment("42", "hi"),
    "reply_to_comment": lambda f: f.reply_to_comment("7", "hi"),
    "add_inline_comment": lambda f: f.add_inline_comment("42", "hi", "text"),
    "get_inline_comments": lambda f: f.get_inline_comments("42"),
}


@pytest.mark.parametrize("operation", sorted(_OPERATIONS))
def test_title_is_kept_for_a_global_space_under_privacy(
    fetcher: CommentsMixin, operation: str
) -> None:
    result = _private(lambda: _OPERATIONS[operation](fetcher))

    assert _titles(result) == [_TITLE]


@pytest.mark.parametrize("operation", sorted(_OPERATIONS))
def test_title_is_masked_for_a_personal_space(
    fetcher: CommentsMixin, adapter: MagicMock, operation: str
) -> None:
    adapter.get_page.return_value = _page("~janedoe")

    result = _private(lambda: _OPERATIONS[operation](fetcher))

    assert _TITLE not in _titles(result)
    assert all("Zebulon" not in (title or "") for title in _titles(result))


@pytest.mark.parametrize("operation", sorted(_OPERATIONS))
def test_title_is_masked_when_the_space_cannot_be_read(
    fetcher: CommentsMixin, adapter: MagicMock, operation: str
) -> None:
    adapter.get_page.side_effect = HTTPError("boom")

    result = _private(lambda: _OPERATIONS[operation](fetcher))

    assert _TITLE not in _titles(result)


@pytest.mark.parametrize("operation", sorted(_OPERATIONS))
def test_title_is_masked_when_the_space_lookup_fell_back_to_the_space_id(
    fetcher: CommentsMixin, adapter: MagicMock, operation: str
) -> None:
    """The v2 adapter answers with the numeric space ID when it cannot look up
    the key; that is no key and must not read as a global space."""
    adapter.get_page.return_value = {
        "id": "42",
        "spaceId": "9876543",
        "space": {"key": "9876543"},
    }

    result = _private(lambda: _OPERATIONS[operation](fetcher))

    assert _TITLE not in _titles(result)


def test_reply_finds_the_page_through_the_parent_comment(
    fetcher: CommentsMixin, adapter: MagicMock
) -> None:
    adapter.create_footer_comment.return_value = _v1_shaped_comment(with_page=False)

    result = _private(lambda: fetcher.reply_to_comment("7", "hi"))

    adapter.get_footer_comment.assert_called_once_with("7")
    adapter.get_page.assert_called_once_with("42")
    assert result.title == _TITLE


@pytest.mark.parametrize("operation", sorted(_OPERATIONS))
def test_no_extra_page_read_without_privacy(
    fetcher: CommentsMixin, adapter: MagicMock, operation: str
) -> None:
    result = _OPERATIONS[operation](fetcher)

    adapter.get_page.assert_not_called()
    assert _titles(result) == [_TITLE]
