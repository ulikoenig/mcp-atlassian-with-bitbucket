"""Jira mentions are protected at the privacy boundary on every output path.

``[~login]`` and ``[~accountid:ID]`` carry real identifiers. Protecting them
only inside one text helper left search, queue, create/move and several
``get_issue`` fields unprotected. The Jira adapter now rewrites mentions in
every string of a response, so these tests run payloads of each path through
the installed middleware and look for canary identifiers.
"""

import json
import time
from typing import Any

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.models.jira import JiraSearchResult
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import (
    protect_jira_mentions,
)

_LOGIN = "canarylogin"
_ACCOUNT = "CANARY-ACCOUNT-ID-5f12"
_MENTIONS = f"Ping [~{_LOGIN}] and [~accountid:{_ACCOUNT}] now."
_CANARIES = (_LOGIN, _ACCOUNT)


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _issue_fields() -> dict[str, Any]:
    return {
        "summary": "Mention contract",
        "description": _MENTIONS,
        "environment": _MENTIONS,
        "comment": {
            "comments": [{"id": "1", "body": _MENTIONS, "created": "2024-01-01"}],
            "total": 1,
        },
        "worklog": {
            "worklogs": [{"id": "9", "comment": _MENTIONS, "timeSpent": "1h"}],
            "total": 1,
        },
        "customfield_20000": _MENTIONS,
        "issuetype": {"name": "Bug"},
        "status": {"name": "Open"},
    }


def _raw_issue() -> dict[str, Any]:
    return {"id": "10001", "key": "TEST-1", "fields": _issue_fields()}


async def _call(tool_name: str, payload: Any) -> str:
    server = FastMCP("jira-mention-contract")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return json.dumps(payload)

    result = await server.call_tool(tool_name, {})
    assert result.structured_content is not None
    return json.dumps(result.structured_content) + result.content[0].text


def _assert_protected(output: str) -> None:
    for canary in _CANARIES:
        assert canary not in output
    assert "[~" not in output
    assert "@pid:v1:" in output
    assert "@Nutzer" in output


@pytest.mark.anyio
async def test_search_result_built_by_the_real_model_is_protected() -> None:
    search_result = JiraSearchResult.from_api_response(
        {
            "issues": [_raw_issue()],
            "total": 1,
            "startAt": 0,
            "maxResults": 50,
        },
        base_url="https://jira.example",
    )

    output = await _call("jira_search", search_result.to_simplified_dict())

    _assert_protected(output)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "tool_name",
    [
        "jira_get_sprint_issues",
        "jira_get_board_issues",
        "jira_get_queue_issues",
        "jira_get_project_issues",
    ],
)
async def test_issue_list_paths_are_protected(tool_name: str) -> None:
    output = await _call(tool_name, {"issues": [_raw_issue()], "total": 1})

    _assert_protected(output)


@pytest.mark.anyio
async def test_create_issue_response_is_protected() -> None:
    output = await _call(
        "jira_create_issue",
        {"message": "Issue created", "issue": _raw_issue()},
    )

    _assert_protected(output)


@pytest.mark.anyio
async def test_get_issue_environment_worklog_and_text_field_are_protected() -> None:
    issue = {
        "key": "TEST-1",
        "description": _MENTIONS,
        "environment": _MENTIONS,
        "worklog": {"worklogs": [{"comment": _MENTIONS}]},
        "customfield_20000": {
            "field_id": "customfield_20000",
            "name": "Notes",
            "value": _MENTIONS,
        },
        "changelogs": [
            {
                "items": [
                    {
                        "field": "description",
                        "from_string": _MENTIONS,
                        "to_string": _MENTIONS,
                    }
                ]
            }
        ],
    }

    output = await _call("jira_get_issue", issue)

    _assert_protected(output)


@pytest.mark.anyio
async def test_plain_string_result_is_protected() -> None:
    output = await _call("jira_search", _MENTIONS)

    _assert_protected(output)


def test_helper_handles_edge_cases_without_leaking() -> None:
    alias = {"bob": "pid:v1:BOB"}.get

    assert protect_jira_mentions("[~bob]", alias) == "@pid:v1:BOB"
    assert protect_jira_mentions("[~BOB]", alias) == "@Nutzer"
    assert protect_jira_mentions("[~AccountID:abc]", alias) == "@Nutzer"
    assert protect_jira_mentions("[~a:b]", alias) == "@Nutzer"
    assert protect_jira_mentions("[~]", alias) == "@Nutzer"
    assert protect_jira_mentions("[~bob][~bob]", alias) == "@pid:v1:BOB@pid:v1:BOB"
    assert protect_jira_mentions("open [~bob\nnext]", alias) == "open @Nutzer"
    assert protect_jira_mentions("[~a[~bob]", alias) == "@Nutzer"
    assert protect_jira_mentions("dangling [~bob", alias) == "dangling [~bob"
    assert protect_jira_mentions("no mention", alias) == "no mention"


def test_helper_scales_linearly_on_unclosed_openers() -> None:
    def measure(count: int) -> float:
        text = "[~a" * count + "\n]"
        started = time.perf_counter()
        protect_jira_mentions(text, lambda _: None)
        return time.perf_counter() - started

    small = min(measure(20_000) for _ in range(3))
    large = min(measure(80_000) for _ in range(3))

    assert large < max(small, 0.005) * 12


def test_helper_looks_up_each_plausible_login_once() -> None:
    looked_up: list[str] = []

    def alias(login: str) -> str | None:
        looked_up.append(login)
        return None

    text = "[~bob] [~bob] [~bob] [~not a login] [~x y]"

    assert protect_jira_mentions(text, alias) == "@Nutzer " * 4 + "@Nutzer"
    assert looked_up == ["bob"]


@pytest.mark.anyio
async def test_project_like_dict_with_avatar_keeps_no_mention_in_description() -> None:
    projects = {
        "projects": [
            {
                "key": "PRJ",
                "description": _MENTIONS,
                "avatarUrls": {"48x48": "https://jira.example/a.png"},
            }
        ]
    }

    output = await _call("jira_get_all_projects", projects)

    _assert_protected(output)
