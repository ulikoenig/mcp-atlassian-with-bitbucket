"""Identity privacy for changelog items of custom and app user fields.

The producers are the real Jira fetcher and models; only the Jira REST client
is mocked. The privacy middleware wraps the tool that serialises their output.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.changelog_identity import (
    field_metadata_identity_kinds,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    JiraIdentityAdapter,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    install_identity_privacy,
)

_CANARIES = (
    "CANARY-APPROVER-ID",
    "Canary Approver",
    "CANARY-OLD-REVIEWER-ID",
    "Canary Old Reviewer",
    "CANARY-NEW-REVIEWER-ID",
    "Canary New Reviewer",
    "CANARY-MYSTERY-ID",
    "Canary Mystery",
    "CANARY-DC-LOGIN",
    "Canary DC Person",
)

_FIELDS = [
    {
        "id": "customfield_10001",
        "name": "Approver",
        "custom": True,
        "schema": {
            "type": "user",
            "custom": "com.atlassian.jira.plugin.system.customfieldtypes:userpicker",
        },
    },
    {
        "id": "customfield_10002",
        "name": "Reviewers",
        "custom": True,
        "schema": {
            "type": "array",
            "items": "user",
            "custom": (
                "com.atlassian.jira.plugin.system.customfieldtypes:multiuserpicker"
            ),
        },
    },
    {
        "id": "customfield_10003",
        "name": "Notes",
        "custom": True,
        "schema": {
            "type": "string",
            "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textarea",
        },
    },
    {
        "id": "customfield_10004",
        "name": "Mystery",
        "custom": True,
        "schema": {"type": "any", "custom": "com.vendor.app:mystery"},
    },
    {
        "id": "customfield_10005",
        "name": "Owning Groups",
        "custom": True,
        "schema": {
            "type": "array",
            "items": "group",
            "custom": (
                "com.atlassian.jira.plugin.system.customfieldtypes:multigrouppicker"
            ),
        },
    },
    {
        "id": "customfield_10006",
        "name": "Request participants",
        "custom": True,
        "schema": {
            "type": "array",
            "items": "user",
            "custom": "com.atlassian.servicedesk:sd-request-participants",
        },
    },
    {"id": "status", "name": "Status", "schema": {"type": "status"}},
    {"id": "assignee", "name": "Assignee", "schema": {"type": "user"}},
]


def _items() -> list[dict[str, Any]]:
    return [
        {
            "field": "Approver",
            "fieldId": "customfield_10001",
            "fieldtype": "custom",
            "from": "CANARY-APPROVER-ID",
            "fromString": "Canary Approver",
            "to": None,
            "toString": None,
        },
        {
            "field": "Reviewers",
            "fieldId": "customfield_10002",
            "fieldtype": "custom",
            "from": "[CANARY-OLD-REVIEWER-ID]",
            "fromString": "Canary Old Reviewer",
            "to": "[CANARY-NEW-REVIEWER-ID]",
            "toString": "Canary New Reviewer",
        },
        {
            "field": "Request participants",
            "fieldId": "customfield_10006",
            "fieldtype": "custom",
            "to": "CANARY-NEW-REVIEWER-ID",
            "toString": "Canary New Reviewer",
        },
        {
            "field": "Mystery",
            "fieldId": "customfield_10004",
            "fieldtype": "custom",
            "from": "CANARY-MYSTERY-ID",
            "toString": "Canary Mystery",
        },
        # Server/DC writes no field id, only the field name.
        {
            "field": "Approver",
            "fieldtype": "custom",
            "from": "CANARY-DC-LOGIN",
            "fromString": "Canary DC Person",
        },
        {
            "field": "Notes",
            "fieldId": "customfield_10003",
            "fieldtype": "custom",
            "fromString": "old note",
            "toString": "new note",
        },
        {
            "field": "Owning Groups",
            "fieldId": "customfield_10005",
            "fieldtype": "custom",
            "toString": "team-a",
        },
        {
            "field": "status",
            "fieldId": "status",
            "fieldtype": "jira",
            "fromString": "Open",
            "toString": "Done",
        },
    ]


def _history() -> dict[str, Any]:
    return {
        "id": "100",
        "author": {"accountId": "CANARY-AUTHOR", "displayName": "Canary Author"},
        "created": "2024-01-01T00:00:00.000+0000",
        "items": _items(),
    }


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _fetcher(fields: Any = _FIELDS) -> JiraFetcher:
    fetcher = JiraFetcher(
        config=JiraConfig(
            url="https://example.atlassian.net",
            auth_type="basic",
            username="u",
            api_token="t",
        )
    )
    fetcher.jira = MagicMock()
    if fields is not None:
        fetcher.jira.get_all_fields.return_value = fields
    else:
        fetcher.jira.get_all_fields.side_effect = RuntimeError("no metadata")
    raw = {"id": "1", "key": "A-1", "fields": {"summary": "s"}}
    raw["changelog"] = {"histories": [_history()]}
    fetcher.jira.get_issue.return_value = raw
    fetcher.jira.issue.return_value = raw
    fetcher.get_paged = MagicMock(  # type: ignore[method-assign]
        return_value=[
            {"issueChangeLogs": [{"issueId": "1", "changeHistories": [_history()]}]}
        ]
    )
    return fetcher


async def _call(tool: Any) -> Any:
    server = FastMCP("jira-changelog-identity")
    install_identity_privacy(server, config=_config())
    server.tool(name="jira_get_issue")(tool)
    result = await server.call_tool("jira_get_issue", {})
    assert result.structured_content is not None
    return json.loads(result.structured_content["result"])


def _items_by_field(changelogs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    # The Server/DC Approver item shares its name with the Cloud one.
    return {
        f"{item['field']}#{index}": item
        for index, item in enumerate(
            item for changelog in changelogs for item in changelog["items"]
        )
    }


def _assert_protected(changelogs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    dumped = json.dumps(changelogs)
    for canary in _CANARIES:
        assert canary not in dumped
    assert "CANARY-AUTHOR" not in dumped
    assert "_identity_kind" not in dumped
    return _items_by_field(changelogs)


@pytest.mark.anyio
async def test_get_issue_changelog_protects_custom_user_fields() -> None:
    fetcher = _fetcher()

    async def tool() -> str:
        issue = fetcher.get_issue("A-1", fields="summary", expand="changelog")
        return json.dumps(issue.to_simplified_dict())

    payload = await _call(tool)

    items = _assert_protected(payload["changelogs"])
    approver = items["Approver#0"]
    assert approver["from_id"].startswith("pid:v1:")
    assert approver["from_id"] == approver["from_string"]
    reviewers = items["Reviewers#1"]
    assert reviewers["from_id"].startswith("pid:v1:")
    assert reviewers["to_id"].startswith("pid:v1:")
    assert reviewers["from_id"] != reviewers["to_id"]
    participants = items["Request participants#2"]
    assert participants["to_id"].startswith("pid:v1:")
    # Server/DC: no field id, resolved through the field name.
    assert items["Approver#4"]["from_id"].startswith("pid:v1:")


@pytest.mark.anyio
async def test_get_issue_changelog_withholds_unknown_and_keeps_plain_fields() -> None:
    fetcher = _fetcher()

    async def tool() -> str:
        issue = fetcher.get_issue("A-1", fields="summary", expand="changelog")
        return json.dumps(issue.to_simplified_dict())

    payload = await _call(tool)

    items = _assert_protected(payload["changelogs"])
    mystery = items["Mystery#3"]
    assert mystery["from_id"] == "[withheld]"
    assert mystery["to_string"] == "[withheld]"
    assert items["Notes#5"]["from_string"] == "old note"
    assert items["Notes#5"]["to_string"] == "new note"
    assert items["Owning Groups#6"]["to_string"] == "team-a"
    assert items["status#7"]["to_string"] == "Done"


@pytest.mark.anyio
async def test_batch_get_changelogs_protects_custom_user_fields() -> None:
    fetcher = _fetcher()

    async def tool() -> str:
        issues = fetcher.batch_get_changelogs(["A-1"])
        return json.dumps(
            [
                {
                    "issue_id": issue.id,
                    "changelogs": [c.to_simplified_dict() for c in issue.changelogs],
                }
                for issue in issues
            ]
        )

    payload = await _call(tool)

    items = _assert_protected(payload[0]["changelogs"])
    assert items["Approver#0"]["from_id"].startswith("pid:v1:")
    assert items["Reviewers#1"]["to_id"].startswith("pid:v1:")
    assert items["Mystery#3"]["from_id"] == "[withheld]"
    assert items["Notes#5"]["to_string"] == "new note"


@pytest.mark.anyio
async def test_unreadable_field_metadata_withholds_custom_fields() -> None:
    fetcher = _fetcher(fields=None)

    async def tool() -> str:
        issue = fetcher.get_issue("A-1", fields="summary", expand="changelog")
        return json.dumps(issue.to_simplified_dict())

    payload = await _call(tool)

    items = _assert_protected(payload["changelogs"])
    assert items["Approver#0"]["from_id"] == "[withheld]"
    assert items["Notes#5"]["to_string"] == "[withheld]"
    # System fields keep their built-in classification without metadata.
    assert items["status#7"]["to_string"] == "Done"


def test_marker_is_absent_without_identity_privacy() -> None:
    fetcher = _fetcher()

    issue = fetcher.get_issue("A-1", fields="summary", expand="changelog")
    dumped = json.dumps(issue.to_simplified_dict())

    assert "_identity_kind" not in dumped
    assert "Canary Approver" in dumped


def _transform(value: Any) -> Any:
    adapter = JiraIdentityAdapter(_config(), instance="https://jira.example")
    return adapter.transform(
        tool_name="jira_get_issue",
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.MIXED
        ),
        value=value,
        current_identity=None,
    )


def test_raw_custom_field_item_without_marker_is_withheld() -> None:
    result = _transform(
        {
            "field": "Approver",
            "fieldId": "customfield_10001",
            "fieldtype": "custom",
            "from": "CANARY-APPROVER-ID",
            "fromString": "Canary Approver",
            "to": None,
            "toString": "Canary Approver",
        }
    )

    assert result["from"] == "[withheld]"
    assert result["fromString"] == "[withheld]"
    assert result["to"] is None
    assert "anary" not in json.dumps(result)


def test_unrecognised_marker_fails_closed_and_marker_is_stripped() -> None:
    result = _transform(
        {"field": "x", "_identity_kind": "surprise", "from_string": "Canary"}
    )

    assert result == {"field": "x", "from_string": "[withheld]"}


def test_system_user_field_stays_protected_despite_other_marker() -> None:
    result = _transform(
        {"field": "Assignee", "_identity_kind": "other", "to_string": "Canary"}
    )

    assert result["to_string"].startswith("pid:v1:")
    assert "_identity_kind" not in result


def test_metadata_classification_prefers_the_restrictive_kind() -> None:
    kinds = field_metadata_identity_kinds(
        [
            {"id": "customfield_1", "name": "Owner", "schema": {"type": "string"}},
            {"id": "customfield_2", "name": "Owner", "schema": {"type": "user"}},
            {"id": "customfield_3", "name": "Blob"},
            {"id": "customfield_4", "name": "Lines", "schema": "oops"},
            "not-a-field",
        ]
    )

    assert kinds["owner"] == "user"
    assert kinds["customfield_1"] == "other"
    assert kinds["customfield_2"] == "user"
    assert kinds["blob"] == "unknown"
    assert kinds["lines"] == "unknown"


def test_non_string_values_of_a_user_item_are_withheld() -> None:
    result = _transform(
        {"field": "Approver", "_identity_kind": "user", "fromString": ["Canary"]}
    )

    assert result == {"field": "Approver", "fromString": "[withheld]"}


def test_app_field_with_plain_string_schema_is_unknown() -> None:
    kinds = field_metadata_identity_kinds(
        [
            {
                "id": "customfield_7",
                "name": "Picker",
                "schema": {"type": "string", "custom": "com.acme:account-picker"},
            },
            {
                "id": "customfield_8",
                "name": "Plain",
                "schema": {
                    "type": "string",
                    "custom": (
                        "com.atlassian.jira.plugin.system.customfieldtypes:textfield"
                    ),
                },
            },
        ]
    )

    assert kinds["customfield_7"] == "unknown"
    assert kinds["customfield_8"] == "other"


def _kind_of(item: dict[str, Any], fields: list[dict[str, Any]]) -> str | None:
    from mcp_atlassian_with_bitbucket_and_privacy.models.jira.changelog_identity import (
        mark_identity_changelogs,
    )
    from mcp_atlassian_with_bitbucket_and_privacy.models.jira.common import (
        JiraChangelog,
    )

    changelog = JiraChangelog.from_api_response({"id": "1", "items": [item]})
    mark_identity_changelogs([changelog], field_metadata_identity_kinds(fields))
    return changelog.items[0].identity_kind


_TEXT_FIELD = {
    "id": "customfield_20001",
    "name": "Former Owner",
    "schema": {
        "type": "string",
        "custom": "com.atlassian.jira.plugin.system.customfieldtypes:textfield",
    },
}


def test_item_tied_to_a_text_field_by_name_only_is_not_plain() -> None:
    item = {
        "field": "Former Owner",
        "fieldtype": "custom",
        "from": "canary-login",
        "to": "canary-login2",
        "fromString": "Canary Person",
        "toString": "Canary Person Two",
    }

    assert _kind_of(item, [_TEXT_FIELD]) == "unknown"
    assert "Canary Person" not in json.dumps(_transform(_marked(item)))


def test_item_whose_field_id_left_the_metadata_is_not_plain() -> None:
    item = {
        "field": "Former Owner",
        "fieldId": "customfield_99999",
        "fieldtype": "custom",
        "fromString": "Canary Person",
    }

    assert _kind_of(item, [_TEXT_FIELD]) == "unknown"


def test_item_matched_by_field_id_to_a_text_field_stays_plain() -> None:
    item = {
        "field": "Former Owner",
        "fieldId": "customfield_20001",
        "fieldtype": "custom",
        "fromString": "old text",
    }

    assert _kind_of(item, [_TEXT_FIELD]) == "other"


def test_system_field_matched_by_name_stays_plain() -> None:
    item = {"field": "Status", "fieldtype": "jira", "fromString": "Open"}
    fields = [{"id": "status", "name": "Status", "schema": {"type": "status"}}]

    assert _kind_of(item, fields) == "other"


def _marked(item: dict[str, Any]) -> dict[str, Any]:
    return {**item, "_identity_kind": "unknown"}
