"""Identity privacy for board and sprint issue reads and for unknown fields."""

from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.issue import JiraIssue
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    JiraIdentityAdapter,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)

_NOW = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
_LOGINS = ("jdoe-login", "asmith-login", "rbrown-login")


def _user(login: str) -> dict[str, Any]:
    return {
        "self": f"https://jira.example/rest/api/2/user?username={login}",
        "name": login,
        "key": f"JIRAUSER-{login}",
        "emailAddress": f"{login}@example.test",
        "displayName": f"Display {login}",
        "avatarUrls": {"48x48": f"https://jira.example/avatar/{login}"},
        "active": True,
    }


def _response(*, with_schema: bool) -> dict[str, Any]:
    response: dict[str, Any] = {
        "issues": [
            {
                "id": "1",
                "key": "TEST-1",
                "fields": {
                    "summary": "Picker fields",
                    "customfield_10001": _user(_LOGINS[0]),
                    "customfield_10002": [_user(_LOGINS[1]), _user(_LOGINS[2])],
                },
            }
        ],
        "total": 1,
        "startAt": 0,
        "maxResults": 50,
    }
    if with_schema:
        response["names"] = {
            "customfield_10001": "Reviewer",
            "customfield_10002": "Approvers",
        }
        response["schema"] = {
            "customfield_10001": {"type": "user", "custom": "userpicker"},
            "customfield_10002": {
                "type": "array",
                "items": "user",
                "custom": "multiuserpicker",
            },
        }
    return response


def _adapter() -> JiraIdentityAdapter:
    config = IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping(
            {"human_username_max_length": 8, "internal_logins": []}
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )
    return JiraIdentityAdapter(
        config, instance="https://jira.example", clock=lambda: _NOW
    )


def _protected(output: dict[str, Any], tool_name: str) -> str:
    result = _adapter().transform(
        tool_name=tool_name,
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.MIXED
        ),
        value=output,
        current_identity=None,
    )
    return str(result)


@pytest.fixture
def privacy_runtime() -> Iterator[None]:
    token = begin_identity_privacy_runtime()
    try:
        yield
    finally:
        reset_identity_privacy_runtime(token)


@pytest.fixture
def fetcher(jira_fetcher: JiraFetcher) -> JiraFetcher:
    jira_fetcher.config = MagicMock()
    jira_fetcher.config.is_cloud = False
    jira_fetcher.config.projects_filter = None
    jira_fetcher.config.url = "https://jira.example"
    return jira_fetcher


def _assert_no_clear_identity(text: str) -> None:
    for login in _LOGINS:
        assert login not in text
    assert "example.test" not in text
    assert "Display " not in text


def _expand_values(expand: str | None) -> set[str]:
    return {item.strip() for item in (expand or "").split(",") if item.strip()}


@pytest.mark.usefixtures("privacy_runtime")
def test_board_issues_request_names_and_schema(fetcher: JiraFetcher) -> None:
    fetcher.jira.get_issues_for_board.return_value = _response(with_schema=True)

    result = fetcher.get_board_issues("1000", jql="", fields="*all", expand=None)

    expand = fetcher.jira.get_issues_for_board.call_args.kwargs["expand"]
    assert {"names", "schema"} <= _expand_values(expand)
    output = {"issues": [i.to_simplified_dict() for i in result.issues]}
    _assert_no_clear_identity(_protected(output, "jira_get_board_issues"))


@pytest.mark.usefixtures("privacy_runtime")
def test_board_issues_keep_caller_expand_values(fetcher: JiraFetcher) -> None:
    fetcher.jira.get_issues_for_board.return_value = _response(with_schema=True)

    fetcher.get_board_issues("1000", jql="", fields="*all", expand="changelog")

    expand = fetcher.jira.get_issues_for_board.call_args.kwargs["expand"]
    assert {"changelog", "names", "schema"} <= _expand_values(expand)


@pytest.mark.usefixtures("privacy_runtime")
def test_sprint_issues_request_names_and_schema(fetcher: JiraFetcher) -> None:
    fetcher.jira.jql.return_value = _response(with_schema=True)

    result = fetcher.get_sprint_issues("10001", fields="*all")

    expand = fetcher.jira.jql.call_args.kwargs["expand"]
    assert {"names", "schema"} <= _expand_values(expand)
    output = {"issues": [i.to_simplified_dict() for i in result.issues]}
    _assert_no_clear_identity(_protected(output, "jira_get_sprint_issues"))


@pytest.mark.usefixtures("privacy_runtime")
def test_cloud_search_request_names_and_schema(fetcher: JiraFetcher) -> None:
    fetcher.config.is_cloud = True
    fetcher.jira.post.return_value = _response(with_schema=True)

    fetcher.search_issues("project = TEST", fields="*all", expand=None)

    body = fetcher.jira.post.call_args.kwargs["json"]
    assert {"names", "schema"} <= _expand_values(body.get("expand"))


def test_expand_is_untouched_without_privacy_runtime(fetcher: JiraFetcher) -> None:
    fetcher.jira.get_issues_for_board.return_value = _response(with_schema=False)
    fetcher.jira.jql.return_value = _response(with_schema=False)

    fetcher.get_board_issues("1000", jql="", fields="*all", expand=None)
    fetcher.get_sprint_issues("10001", fields="*all")

    assert fetcher.jira.get_issues_for_board.call_args.kwargs["expand"] is None
    assert fetcher.jira.jql.call_args.kwargs["expand"] is None


@pytest.mark.usefixtures("privacy_runtime")
def test_user_shaped_custom_field_without_schema_is_not_flattened() -> None:
    issue = JiraIssue.from_api_response(
        _response(with_schema=False)["issues"][0], requested_fields="*all"
    )

    output = issue.to_simplified_dict()

    # A bare login string would be indistinguishable from ordinary text.
    assert output["customfield_10001"]["value"] != _LOGINS[0]
    assert isinstance(output["customfield_10001"]["value"], dict)
    assert all(isinstance(v, dict) for v in output["customfield_10002"]["value"])
    _assert_no_clear_identity(_protected({"issues": [output]}, "jira_get_issue"))


def test_user_shaped_custom_field_is_flattened_without_privacy_runtime() -> None:
    issue = JiraIssue.from_api_response(
        _response(with_schema=False)["issues"][0], requested_fields="*all"
    )

    output = issue.to_simplified_dict()

    assert output["customfield_10001"]["value"] == _LOGINS[0]
    assert output["customfield_10002"]["value"] == [_LOGINS[1], _LOGINS[2]]


@pytest.mark.usefixtures("privacy_runtime")
def test_non_user_reference_field_without_schema_stays_simplified() -> None:
    data = {
        "id": "1",
        "key": "TEST-1",
        "fields": {
            "summary": "Select",
            "customfield_10009": {
                "self": "https://jira.example/rest/api/2/customFieldOption/1",
                "value": "Blue",
                "id": "1",
            },
            "customfield_10010": {
                "self": "https://jira.example/rest/api/2/group?groupname=devs",
                "name": "devs",
            },
        },
    }

    output = JiraIssue.from_api_response(
        data, requested_fields="*all"
    ).to_simplified_dict()

    assert output["customfield_10009"]["value"] == "Blue"
    assert output["customfield_10010"]["value"] == "devs"


@pytest.mark.usefixtures("privacy_runtime")
@pytest.mark.parametrize(
    "user",
    [
        {
            "self": "https://jira.example/rest/api/2/user?username=jdoe-login",
            "name": "jdoe-login",
            "key": "JIRAUSER-jdoe-login",
            "active": True,
        },
        {"accountId": "5b10ac8d82e05b22cc7d4ef5", "accountType": "atlassian"},
    ],
)
def test_minimal_user_shapes_without_schema_are_protected(
    user: dict[str, Any],
) -> None:
    data = {
        "id": "1",
        "key": "TEST-1",
        "fields": {"summary": "Picker", "customfield_10001": user},
    }

    output = JiraIssue.from_api_response(
        data, requested_fields="*all"
    ).to_simplified_dict()

    text = _protected({"issues": [output]}, "jira_get_issue")
    assert "jdoe-login" not in text
    assert "5b10ac8d82e05b22cc7d4ef5" not in text
    assert "rest/api/2/user" not in text
