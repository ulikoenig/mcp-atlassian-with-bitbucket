"""End-to-end Jira privacy contracts at the FastMCP client boundary."""

import json
from copy import deepcopy
from typing import Any

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    install_identity_privacy,
)


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping(
            {
                "human_username_max_length": 8,
                "expose_service_display_name_and_login": True,
                "internal_logins": ["human01", "service-account"],
                "external_logins": ["customer"],
                "jira_identity_text_rules": [
                    {
                        "field_id": "customfield_10003",
                        "patterns": [r"owner=(?P<identity>[a-z0-9-]+)"],
                    }
                ],
            }
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _dc_human() -> dict[str, Any]:
    return {
        "name": "human01",
        "displayName": "CANARY DC HUMAN",
        "key": "CANARY-DC-KEY",
        "emailAddress": "canary.dc@example.test",
        "avatarUrls": {"48x48": "https://avatar.example/CANARY-DC"},
    }


def _external_human() -> dict[str, Any]:
    return {
        "name": "customer",
        "displayName": "CANARY EXTERNAL HUMAN",
        "key": "CANARY-EXTERNAL-KEY",
        "emailAddress": "canary.external@example.test",
    }


def _unknown_cloud_user() -> dict[str, Any]:
    return {
        "accountId": "CANARY-CLOUD-ACCOUNT-ID",
        "displayName": "CANARY CLOUD UNKNOWN",
        "emailAddress": "canary.cloud@example.test",
        "avatarUrls": {"48x48": "https://avatar.example/CANARY-CLOUD"},
    }


def _service_user() -> dict[str, Any]:
    return {
        "name": "service-account",
        "displayName": "Technical Sync Service",
        "key": "CANARY-SERVICE-KEY",
        "emailAddress": "service@example.test",
        "self": "https://jira.example/users/service-account",
    }


def _issue_payload() -> dict[str, Any]:
    return {
        "key": "TEST-1",
        "summary": "Identity contract",
        "assignee": _dc_human(),
        "reporter": _external_human(),
        "creator": _unknown_cloud_user(),
        "comments": [{"author": _dc_human(), "body": "Ordinary comment"}],
        "worklogs": [{"author": _external_human(), "time_spent": "1h"}],
        "watchers": [_service_user()],
        "customfield_10001": {
            "field_id": "customfield_10001",
            "name": "Reviewer",
            "value": _dc_human(),
            "_identity_schema": "user",
        },
        "customfield_10002": {
            "field_id": "customfield_10002",
            "name": "Approvers",
            "value": [_unknown_cloud_user(), "service-account"],
            "_identity_schema": "array:user",
        },
        "customfield_10003": {
            "field_id": "customfield_10003",
            "name": "Owner Login",
            "value": "owner=human01",
        },
        "changelogs": [
            {
                "items": [
                    {
                        "field": "assignee",
                        "from_id": "CANARY-OLD-ID",
                        "from_string": "CANARY OLD USER",
                        "to_id": "CANARY-NEW-ID",
                        "to_string": "CANARY NEW USER",
                    }
                ]
            }
        ],
    }


def _parse_wrapped_result(result: Any) -> dict[str, Any]:
    assert result.structured_content is not None
    wrapped = result.structured_content["result"]
    assert isinstance(wrapped, str)
    structured = json.loads(wrapped)
    assert json.loads(result.content[0].text) == structured
    return structured


@pytest.mark.anyio
async def test_combined_read_contract_blocks_human_and_unknown_canaries() -> None:
    server = FastMCP("jira-contract")
    install_identity_privacy(server, config=_config())

    @server.tool(name="jira_get_issue")
    async def get_issue() -> str:
        return json.dumps(_issue_payload())

    result = await server.call_tool("jira_get_issue", {})
    issue = _parse_wrapped_result(result)

    assert issue["assignee"]["name"].startswith("pid:v1:")
    assert issue["reporter"]["name"].startswith("pid:v1:")
    assert issue["creator"]["accountId"].startswith("pid:v1:")
    assert issue["creator"]["identity_class"] == {
        "affiliation": "unknown",
        "actor_type": "unknown",
    }
    assert issue["comments"][0]["author"]["name"].startswith("pid:v1:")
    assert issue["worklogs"][0]["author"]["name"].startswith("pid:v1:")

    service = issue["watchers"][0]
    assert service["name"] == "service-account"
    assert service["displayName"] == "Technical Sync Service"
    assert service["key"] is None
    assert service["emailAddress"] is None
    assert service["self"] is None

    reviewer = issue["customfield_10001"]["value"]
    approvers = issue["customfield_10002"]["value"]
    assert reviewer["name"].startswith("pid:v1:")
    assert approvers[0]["accountId"].startswith("pid:v1:")
    # A bare string is never a structured login: no clear-text exception.
    assert approvers[1].startswith("pid:v1:")
    assert issue["customfield_10003"]["value"].startswith("owner=pid:v1:")
    assert "_identity_schema" not in str(issue)

    changelog = issue["changelogs"][0]["items"][0]
    assert changelog["from_id"] == changelog["from_string"]
    assert changelog["to_id"] == changelog["to_string"]
    assert "CANARY" not in json.dumps(issue)


@pytest.mark.anyio
async def test_write_contract_preserves_arguments_and_protects_response() -> None:
    server = FastMCP("jira-write-contract")
    install_identity_privacy(server, config=_config())
    received: dict[str, Any] = {}
    fields = {
        "description": "Write input remains unchanged",
        "customfield_10003": "owner=human01",
    }

    @server.tool(name="jira_update_issue")
    async def update_issue(
        assignee: str,
        update_fields: dict[str, Any],
    ) -> dict[str, Any]:
        received["assignee"] = assignee
        received["update_fields"] = deepcopy(update_fields)
        return {
            "success": True,
            "issue": {
                "assignee": _dc_human(),
                "reporter": _unknown_cloud_user(),
            },
        }

    result = await server.call_tool(
        "jira_update_issue",
        {
            "assignee": "human01",
            "update_fields": fields,
        },
    )

    assert received == {
        "assignee": "human01",
        "update_fields": fields,
    }
    assert result.structured_content is not None
    assert json.loads(result.content[0].text) == result.structured_content
    issue = result.structured_content["issue"]
    assert issue["assignee"]["name"].startswith("pid:v1:")
    assert issue["reporter"]["accountId"].startswith("pid:v1:")
    assert "CANARY" not in json.dumps(result.structured_content)


@pytest.mark.security_regression
@pytest.mark.anyio
@pytest.mark.parametrize("mode", [PrivacyMode.PSEUDONYMIZE, PrivacyMode.ANONYMIZE])
async def test_custom_field_under_an_aggregate_key_stays_protected(
    mode: PrivacyMode,
) -> None:
    from dataclasses import replace

    server = FastMCP("jira-aggregate-key")
    config = replace(_config(), mode=mode)
    if mode is PrivacyMode.ANONYMIZE:
        config = replace(config, pseudonym_key=None)
    install_identity_privacy(server, config=config)
    # The user object comes last: in anonymize mode all envelope keys share
    # one bucket, and the last value is the one that would survive.
    issue = {
        "key": "TEST-1",
        "summary": "Aggregate key",
        "by_assignee": {
            "field_id": "customfield_10009",
            "_identity_schema": "user",
            "value": _dc_human(),
        },
    }

    @server.tool(name="jira_get_issue")
    async def get_issue() -> str:
        return json.dumps(issue)

    output = _parse_wrapped_result(await server.call_tool("jira_get_issue", {}))

    text = json.dumps(output)
    for canary in ("human01", "CANARY", "canary.dc", "avatar.example"):
        assert canary not in text, canary
    assert "_identity_schema" not in text


@pytest.mark.security_regression
@pytest.mark.anyio
@pytest.mark.parametrize("enveloped", [False, True])
async def test_unassigned_summary_row_does_not_pass_a_user_through(
    enveloped: bool,
) -> None:
    server = FastMCP("jira-unassigned-row")
    install_identity_privacy(server, config=_config())
    summary = {
        "by_assignee": {},
        "children": [{"assignee_key": "unassigned", "assignee": _dc_human()}],
    }
    issue: dict[str, Any] = {"key": "TEST-1", "summary": "Unassigned row"}
    if enveloped:
        # The JSON value of an app custom field may carry any keys.
        issue["customfield_10050"] = {
            "value": summary,
            "field_id": "customfield_10050",
        }
    else:
        issue.update(summary)

    @server.tool(name="jira_get_issue")
    async def get_issue() -> str:
        return json.dumps(issue)

    output = _parse_wrapped_result(await server.call_tool("jira_get_issue", {}))

    text = json.dumps(output)
    for canary in ("human01", "CANARY", "canary.dc", "avatar.example"):
        assert canary not in text, canary
    assert '"Unassigned"' in text


@pytest.mark.parametrize("name", ["by_assignee", "assignee_names", "children"])
def test_display_name_of_an_aggregate_key_keeps_the_field_id(name: str) -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.models.jira import JiraIssue

    issue = JiraIssue.from_api_response(
        {
            "id": "1",
            "key": "TEST-1",
            "fields": {"summary": "s", "customfield_10009": "value"},
            "names": {"customfield_10009": name},
        },
        requested_fields="*all",
    )

    output = issue.to_display_name_dict()

    assert name not in output
    assert output["customfield_10009"]["field_id"] == "customfield_10009"
