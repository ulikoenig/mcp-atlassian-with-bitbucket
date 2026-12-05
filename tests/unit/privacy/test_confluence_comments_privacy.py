"""Comments must be read as storage format while identity privacy is on."""

from unittest.mock import MagicMock, patch

from mcp_atlassian_with_bitbucket_and_privacy.confluence.comments import CommentsMixin
from mcp_atlassian_with_bitbucket_and_privacy.confluence.config import ConfluenceConfig
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)

_NAME = "Zebulon Quarkenstein"


def _comments_fetcher() -> CommentsMixin:
    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.comments."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = CommentsMixin()
    fetcher.config = ConfluenceConfig(
        url="https://confluence.example.com",
        auth_type="basic",
        username="user",
        api_token="token",
    )
    fetcher.preprocessor = ConfluencePreprocessor(base_url="https://x.example.com")
    fetcher.confluence = MagicMock()
    fetcher.confluence.get_page_comments.return_value = {
        "results": [
            {
                "id": "1",
                "body": {
                    "view": {"value": f"<p>Thanks <a>{_NAME}</a></p>"},
                    "storage": {"value": "<p>Thanks to someone</p>"},
                },
                "version": {"number": 1},
            }
        ]
    }
    return fetcher


def test_comments_read_storage_not_rendered_view_in_privacy_mode() -> None:
    fetcher = _comments_fetcher()
    token = begin_identity_privacy_runtime()
    try:
        comments = fetcher.get_page_comments("42")
    finally:
        reset_identity_privacy_runtime(token)

    expand = fetcher.confluence.get_page_comments.call_args.kwargs["expand"]
    assert "body.storage.value" in expand
    assert "body.view.value" not in expand
    assert _NAME not in comments[0].body


def test_comments_read_view_without_privacy() -> None:
    fetcher = _comments_fetcher()

    comments = fetcher.get_page_comments("42")

    expand = fetcher.confluence.get_page_comments.call_args.kwargs["expand"]
    assert "body.view.value" in expand
    assert _NAME in comments[0].body
