"""Profile links and user anchors are scrubbed in every Jira response string."""

import json
from typing import Any

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    JiraIdentityAdapter,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
)

_LOGIN = "canary.login"
_LABEL = "Canary Display Name"
_DESCRIPTION = (
    f"see [{_LABEL}](https://jira.example/secure/ViewProfile.jspa?name={_LOGIN}) "
    f"and https://wiki.example/display/~{_LOGIN}/Home "
    f'<a class="user-hover" rel="{_LOGIN}" '
    f'href="https://jira.example/secure/ViewProfile.jspa?name={_LOGIN}">'
    f"{_LABEL}</a>"
)


def _transform(value: Any, tool_name: str) -> str:
    adapter = JiraIdentityAdapter(
        IdentityPrivacyConfig(
            mode=PrivacyMode.PSEUDONYMIZE,
            policy=IdentityPolicy.from_mapping({}),
            pseudonym_key=b"k" * 32,
            correlation_domain="t",
        ),
    )
    result = adapter.transform(
        tool_name=tool_name,
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.STRUCTURED
        ),
        value=value,
        current_identity=None,
    )
    return json.dumps(result)


@pytest.mark.parametrize(
    ("tool", "shape"),
    [
        (
            "jira_get_issue",
            {"key": "A-1", "fields": {"description": _DESCRIPTION}},
        ),
        (
            "jira_search",
            {"issues": [{"key": "A-1", "fields": {"description": _DESCRIPTION}}]},
        ),
        ("jira_search", {"issues": [{"key": "A-1", "environment": _DESCRIPTION}]}),
        (
            "jira_get_board_issues",
            {"issues": [{"key": "A-1", "customfield_10100": _DESCRIPTION}]},
        ),
    ],
)
def test_profile_link_and_anchor_never_reach_the_client(
    tool: str, shape: dict[str, Any]
) -> None:
    text = _transform(shape, tool)

    assert _LOGIN not in text
    assert _LABEL not in text


def test_text_without_profile_markers_is_unchanged() -> None:
    plain = "A plain description with https://example.com/page and no person."

    assert plain in _transform({"issues": [{"description": plain}]}, "jira_search")
