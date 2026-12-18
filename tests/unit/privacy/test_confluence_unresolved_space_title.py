"""A title is shown only when its space is positively known and not personal.

The Cloud v2 adapter answers a failed space lookup with the numeric space ID
as the key, and a page without a space ID gets ``unknown``. Neither names a
global space, so a home page titled after its personal-space owner must not
pass as a normal title.
"""

import json
from typing import Any

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.models.confluence.comment import (
    _title_under_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    ConfluenceIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.personal_space import (
    PERSONAL_SPACE_NAME_PLACEHOLDER,
    hide_owner_title,
    is_resolved_space_key,
)

_OWNER_TITLE = "Canary Owner"
_UNRESOLVED = ["", None, "  ", "unknown", "UNKNOWN", "123456", 123456]


@pytest.mark.parametrize("key", _UNRESOLVED)
def test_unresolved_key_is_not_a_resolved_space(key: Any) -> None:
    assert not is_resolved_space_key(key)


@pytest.mark.parametrize("key", ["DOC", "TEAM1", "~user"])
def test_a_named_space_key_is_resolved(key: str) -> None:
    assert is_resolved_space_key(key)


@pytest.mark.parametrize("key", [*_UNRESOLVED, "~canary", "%7Ecanary"])
def test_title_is_hidden_for_a_personal_or_unresolved_space(key: Any) -> None:
    assert hide_owner_title(_OWNER_TITLE, key) == PERSONAL_SPACE_NAME_PLACEHOLDER


def test_title_in_a_resolved_global_space_is_shown() -> None:
    assert hide_owner_title("Roadmap", "DOC") == "Roadmap"


@pytest.mark.parametrize("key", _UNRESOLVED)
def test_comment_title_is_hidden_for_an_unresolved_space(key: Any) -> None:
    title = _title_under_privacy("Re: Canary Owner", {}, {}, key)

    assert title == PERSONAL_SPACE_NAME_PLACEHOLDER


def test_comment_title_in_a_global_space_is_shown() -> None:
    assert _title_under_privacy("Re: Roadmap", {}, {}, "DOC") == "Re: Roadmap"


def _adapter() -> ConfluenceIdentityAdapter:
    return ConfluenceIdentityAdapter(
        IdentityPrivacyConfig(
            mode=PrivacyMode.PSEUDONYMIZE,
            policy=IdentityPolicy.from_mapping({}),
            pseudonym_key=b"k" * 32,
            correlation_domain="t",
        )
    )


def _page_text(space: dict[str, Any]) -> str:
    result = _adapter().transform(
        tool_name="confluence_get_page",
        policy=ToolResponsePolicy(
            service=ToolService.CONFLUENCE, category=ResponseCategory.STRUCTURED
        ),
        value={"id": "1", "title": _OWNER_TITLE, "space": space},
        current_identity=None,
    )
    return json.dumps(result)


@pytest.mark.parametrize("key", ["123456", "unknown", ""])
def test_adapter_hides_the_title_when_the_space_lookup_failed(key: str) -> None:
    text = _page_text({"key": key, "id": "123456", "name": f"Space {key}"})

    assert _OWNER_TITLE not in text


def test_adapter_keeps_the_title_in_a_resolved_global_space() -> None:
    text = _page_text({"key": "DOC", "name": "Documentation"})

    assert _OWNER_TITLE in text


@pytest.mark.anyio
@pytest.mark.parametrize("space", [None, "unknown", "123456", "DOC"])
async def test_version_diff_title_follows_the_space_resolution(
    space: str | None,
) -> None:
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch

    from mcp_atlassian_with_bitbucket_and_privacy.confluence.pages import PagesMixin
    from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
        begin_identity_privacy_runtime,
        reset_identity_privacy_runtime,
    )

    with patch(
        "mcp_atlassian_with_bitbucket_and_privacy.confluence.pages."
        "ConfluenceClient.__init__",
        return_value=None,
    ):
        fetcher = PagesMixin()
    page = SimpleNamespace(
        content="x",
        title=_OWNER_TITLE,
        space=SimpleNamespace(key=space) if space else None,
    )
    fetcher.get_page_history = MagicMock(return_value=page)  # type: ignore[method-assign]
    token = begin_identity_privacy_runtime()
    try:
        result = fetcher.get_page_version_diff("1", 1, 2)
    finally:
        reset_identity_privacy_runtime(token)

    expected = _OWNER_TITLE if space == "DOC" else PERSONAL_SPACE_NAME_PLACEHOLDER
    assert result["title"] == expected


_PERSONAL_KEY = "~712020:canary-account"


@pytest.mark.parametrize("name", ["Unknown", "unknown", "None", "null"])
def test_adapter_hides_a_personal_title_beside_a_placeholder_space_name(
    name: str,
) -> None:
    text = _page_text({"key": _PERSONAL_KEY, "name": name})

    assert _OWNER_TITLE not in text
    assert PERSONAL_SPACE_NAME_PLACEHOLDER in text


def test_adapter_keeps_a_personal_title_that_does_not_name_the_space() -> None:
    text = _page_text({"key": _PERSONAL_KEY, "name": "Mona Lisa"})

    assert _OWNER_TITLE in text


def _v2_session(space: dict[str, Any] | None) -> Any:
    from unittest.mock import MagicMock

    page = MagicMock()
    page.json.return_value = {
        "id": "1",
        "status": "current",
        "title": _OWNER_TITLE,
        "spaceId": "98304",
        "version": {"number": 2, "createdAt": "2026-10-05T12:00:00Z"},
        "body": {"storage": {"value": "<p>x</p>", "representation": "storage"}},
    }
    space_response = MagicMock()
    if space is None:
        space_response.raise_for_status.side_effect = ValueError("lookup failed")
    else:
        space_response.json.return_value = space
    session = MagicMock()
    session.get.side_effect = lambda url, **_: (
        space_response if "/api/v2/spaces/" in url else page
    )
    return session


def _simplified_v2_page(session: Any) -> dict[str, Any]:
    from mcp_atlassian_with_bitbucket_and_privacy.confluence.v2_adapter import (
        ConfluenceV2Adapter,
    )
    from mcp_atlassian_with_bitbucket_and_privacy.models.confluence import (
        ConfluencePage,
    )

    adapter = ConfluenceV2Adapter(session=session, base_url="https://x.test/wiki")
    raw = adapter.get_page("1")
    return ConfluencePage.from_api_response(raw).to_simplified_dict()


def _transformed(value: dict[str, Any]) -> str:
    return json.dumps(
        _adapter().transform(
            tool_name="confluence_get_page",
            policy=ToolResponsePolicy(
                service=ToolService.CONFLUENCE, category=ResponseCategory.MIXED
            ),
            value=value,
            current_identity=None,
        )
    )


def test_nameless_v2_personal_page_title_is_hidden() -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.models.confluence import (
        ConfluencePage,
    )

    page = ConfluencePage.from_api_response(
        {
            "id": "1",
            "title": _OWNER_TITLE,
            "type": "page",
            "space": {"key": _PERSONAL_KEY, "id": "98304"},
        }
    ).to_simplified_dict()

    text = _transformed(page)

    assert page["space"]["name"] == "Unknown"
    assert _OWNER_TITLE not in text
    assert json.loads(text)["title"] == PERSONAL_SPACE_NAME_PLACEHOLDER


@pytest.mark.parametrize("space_name", [None, ""])
def test_v2_get_page_without_space_name_hides_the_title(
    space_name: str | None,
) -> None:
    space: dict[str, Any] = {"id": "98304", "key": _PERSONAL_KEY}
    if space_name is not None:
        space["name"] = space_name
    page = _simplified_v2_page(_v2_session(space))

    text = _transformed(page)

    assert _OWNER_TITLE not in text


def test_v2_get_page_keeps_the_space_name_it_read() -> None:
    page = _simplified_v2_page(
        _v2_session({"id": "98304", "key": _PERSONAL_KEY, "name": _OWNER_TITLE})
    )

    assert page["space"] == {"key": _PERSONAL_KEY, "name": _OWNER_TITLE}
    assert _OWNER_TITLE not in _transformed(page)


def test_v2_get_page_keeps_a_title_that_does_not_name_the_personal_space() -> None:
    session = _v2_session({"id": "98304", "key": _PERSONAL_KEY, "name": "Mona Lisa"})
    page = _simplified_v2_page(session)

    assert page["space"]["name"] == "Mona Lisa"
    assert _OWNER_TITLE in _transformed(page)


def test_v2_get_page_with_failed_space_lookup_hides_the_title() -> None:
    page = _simplified_v2_page(_v2_session(None))

    assert _OWNER_TITLE not in _transformed(page)
