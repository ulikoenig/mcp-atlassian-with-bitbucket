"""Identity privacy for the epic summary, fed by the real producer."""

import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.models.jira import JiraIssue
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.common import (
    JiraIssueType,
    JiraStatus,
    JiraStatusCategory,
    JiraUser,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    CurrentIdentity,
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
    "CANARY-ACCOUNT-1",
    "CANARY-ACCOUNT-2",
    "Canary Alice",
    "Canary Bob",
)


def _config(mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=mode,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32 if mode is PrivacyMode.PSEUDONYMIZE else None,
        correlation_domain="test-deployment",
    )


def _child(
    key: str,
    *,
    account_id: str | None = None,
    name: str | None = None,
) -> JiraIssue:
    assignee = None
    if name:
        assignee = JiraUser(account_id=account_id, display_name=name)
    return JiraIssue(
        key=key,
        summary=f"Summary {key}",
        status=JiraStatus(
            name="Open",
            category=JiraStatusCategory(key="indeterminate", name="In Progress"),
        ),
        assignee=assignee,
        issue_type=JiraIssueType(name="Story"),
    )


def _summary(*, cloud: bool, include_children: bool = True) -> dict[str, Any]:
    """Run the real ``get_epic_summary`` over canary children."""
    fetcher = object.__new__(JiraFetcher)
    fetcher.config = MagicMock()
    fetcher.config.is_cloud = cloud
    children = [
        _child(
            "C-1", account_id="CANARY-ACCOUNT-1" if cloud else None, name="Canary Alice"
        ),
        _child(
            "C-2", account_id="CANARY-ACCOUNT-1" if cloud else None, name="Canary Alice"
        ),
        _child(
            "C-3", account_id="CANARY-ACCOUNT-2" if cloud else None, name="Canary Bob"
        ),
        _child("C-4"),
    ]
    fetcher._fetch_epic_children = MagicMock(return_value=(children, False))  # type: ignore[method-assign]
    return fetcher.get_epic_summary("EPIC-1", include_children=include_children)


async def _through_middleware(
    summary: dict[str, Any],
    mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE,
) -> dict[str, Any]:
    server = FastMCP("jira-epic-summary")
    install_identity_privacy(server, config=_config(mode))

    @server.tool(name="jira_get_issue")
    async def get_issue() -> str:
        return json.dumps({"key": "EPIC-1", "epic_summary": summary})

    result = await server.call_tool("jira_get_issue", {})
    assert result.structured_content is not None
    wrapped = json.loads(result.structured_content["result"])
    assert json.loads(result.content[0].text) == wrapped
    return wrapped["epic_summary"]  # type: ignore[no-any-return]


@pytest.mark.anyio
@pytest.mark.parametrize("cloud", [True, False], ids=["cloud", "server-dc"])
@pytest.mark.parametrize("mode", [PrivacyMode.PSEUDONYMIZE, PrivacyMode.ANONYMIZE])
async def test_epic_summary_has_no_identity_in_keys_or_values(
    *, cloud: bool, mode: PrivacyMode
) -> None:
    protected = await _through_middleware(_summary(cloud=cloud), mode)

    serialized = json.dumps(protected)
    for canary in _CANARIES:
        assert canary not in serialized
    assert protected["by_assignee"]["unassigned"] == 1
    assert sum(protected["by_assignee"].values()) == 4
    assert set(protected["assignee_names"]) <= set(protected["by_assignee"])
    assert protected["total_children"] == 4


@pytest.mark.anyio
@pytest.mark.parametrize("cloud", [True, False], ids=["cloud", "server-dc"])
async def test_pseudonymized_buckets_stay_distinct_and_counted(*, cloud: bool) -> None:
    protected = await _through_middleware(_summary(cloud=cloud))

    counts = protected["by_assignee"]
    assert sorted(counts.values()) == [1, 1, 2]
    people = {key: value for key, value in counts.items() if key != "unassigned"}
    assert len(people) == 2
    assert all(key.startswith("pid:v1:") for key in people)
    assert set(protected["assignee_names"]) == set(people)


@pytest.mark.anyio
async def test_anonymize_merges_buckets_without_losing_counts() -> None:
    protected = await _through_middleware(_summary(cloud=True), PrivacyMode.ANONYMIZE)

    assert sum(protected["by_assignee"].values()) == 4
    assert protected["by_assignee"]["unassigned"] == 1


def test_current_user_bucket_is_labelled_you() -> None:
    adapter = JiraIdentityAdapter(_config(), instance="https://jira.example")
    result = adapter.transform(
        tool_name="jira_get_issue",
        policy=ToolResponsePolicy(
            service=ToolService.JIRA,
            category=ResponseCategory.MIXED,
        ),
        value={"epic_summary": _summary(cloud=True)},
        current_identity=CurrentIdentity.from_values("CANARY-ACCOUNT-1"),
    )

    summary = result["epic_summary"]
    assert summary["by_assignee"]["You"] == 2
    assert summary["assignee_names"]["You"] == "You"
    assert "CANARY-ACCOUNT-1" not in json.dumps(summary)


@pytest.mark.anyio
async def test_unassigned_child_stays_unassigned_and_named_child_is_hidden() -> None:
    protected = await _through_middleware(_summary(cloud=True))

    assignees = {c["key"]: c["assignee"] for c in protected["children"]}
    assert assignees["C-4"] == "Unassigned"
    assert assignees["C-1"] != "Canary Alice"
    assert assignees["C-1"].startswith("pid:v1:")


@pytest.mark.anyio
@pytest.mark.parametrize("cloud", [True, False], ids=["cloud", "server-dc"])
async def test_child_assignee_alias_equals_bucket_alias(*, cloud: bool) -> None:
    protected = await _through_middleware(_summary(cloud=cloud))

    buckets = {k for k in protected["by_assignee"] if k != "unassigned"}
    assignees = {c["key"]: c["assignee"] for c in protected["children"]}
    assert assignees["C-1"] == assignees["C-2"]
    assert assignees["C-1"] != assignees["C-3"]
    assert {assignees["C-1"], assignees["C-3"]} == buckets
    assert assignees["C-4"] == "Unassigned"
    serialized = json.dumps(protected)
    for canary in _CANARIES:
        assert canary not in serialized
    assert "assignee_key" not in serialized


@pytest.mark.parametrize("cloud", [True, False], ids=["cloud", "server-dc"])
def test_current_user_child_is_you_like_its_bucket(*, cloud: bool) -> None:
    adapter = JiraIdentityAdapter(_config(), instance="https://jira.example")
    me = "CANARY-ACCOUNT-1" if cloud else "Canary Alice"
    result = adapter.transform(
        tool_name="jira_get_issue",
        policy=ToolResponsePolicy(
            service=ToolService.JIRA,
            category=ResponseCategory.MIXED,
        ),
        value={"epic_summary": _summary(cloud=cloud)},
        current_identity=CurrentIdentity.from_values(me),
    )

    summary = result["epic_summary"]
    assert summary["by_assignee"]["You"] == 2
    assignees = {c["key"]: c["assignee"] for c in summary["children"]}
    assert assignees["C-1"] == assignees["C-2"] == "You"
    assert "Canary" not in json.dumps(summary)


@pytest.mark.anyio
async def test_failed_summary_shape_and_odd_counts_pass_through() -> None:
    failed = {"by_assignee": {}, "assignee_names": {}, "reason": "fetch_failed"}
    assert await _through_middleware(failed) == failed

    odd = await _through_middleware(
        {"by_assignee": {"CANARY-ACCOUNT-1": "n/a"}, "assignee_names": 5}
    )
    assert "CANARY-ACCOUNT-1" not in json.dumps(odd)
    assert odd["assignee_names"] == 5
