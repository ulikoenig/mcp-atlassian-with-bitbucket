"""JQL scope check: CHANGED operands, nested functions, escapes, number fields."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.exceptions import ScopeViolationError
from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.jira.scope import (
    output_scope_kwargs,
    refuse_out_of_scope_jql_references,
)

_ALLOWED = frozenset({"ALLOWED"})
_EPIC_LINK = "com.pyxis.greenhopper.jira:gh-epic-link"
_FIELDS: list[dict[str, Any]] = [
    {
        "id": "customfield_10014",
        "name": "Epic Link",
        "schema": {"type": "any", "custom": _EPIC_LINK},
    },
    {
        "id": "customfield_10700",
        "name": "App Count",
        "schema": {"type": "number", "custom": "com.example.app:count"},
    },
    {
        "id": "customfield_10701",
        "name": "App Picker",
        "schema": {"type": "any", "custom": "com.example.app:picker"},
    },
]


def _kinds(*, metadata: bool = True) -> Any:
    fetcher = JiraFetcher(
        config=JiraConfig(
            url="https://example.atlassian.net",
            auth_type="basic",
            username="u",
            api_token="t",
            projects_filter="ALLOWED",
        )
    )
    fetcher.jira = MagicMock()
    if metadata:
        fetcher.jira.get_all_fields.return_value = _FIELDS
    else:
        fetcher.jira.get_all_fields.side_effect = RuntimeError("boom")
    return output_scope_kwargs(fetcher)["changelog_field_kinds"]


def _check(jql: str, *, metadata: bool = True) -> None:
    refuse_out_of_scope_jql_references(jql, _ALLOWED, _kinds(metadata=metadata))


@pytest.mark.security_regression
@pytest.mark.parametrize(
    "jql",
    [
        "parent CHANGED FROM SECRET-1",
        "parent CHANGED TO SECRET-1",
        "parent changed from ALLOWED-1 to SECRET-1",
        'parent changed from "SECRET-1" to "ALLOWED-1"',
        "parent changed from SECRET-1 by someone",
        'parent changed to SECRET-1 after "2020-01-01" before "2021-01-01"',
        "parent changed to (SECRET-1)",
        "issuekey changed from SECRET-1",
        'cf[10014] changed to "SECRET-1"',
        '"Epic Link" changed from SECRET-1',
        "project = ALLOWED AND parent CHANGED FROM SECRET-1 AND status = Open",
        "(parent CHANGED TO SECRET-1) OR status = Open",
        'parent changed from ALLOWED-1 to linkedIssues("SECRET-1")',
        "parent changed from 10001",
        "customfield_10701 changed to SECRET-1",
    ],
)
def test_changed_operands_of_an_issue_field_are_checked(jql: str) -> None:
    with pytest.raises(ScopeViolationError):
        _check(jql)


@pytest.mark.parametrize(
    "jql",
    [
        "parent CHANGED",
        "parent CHANGED FROM ALLOWED-1 TO ALLOWED-2",
        'parent changed to ALLOWED-2 by SECRET-1 after "2020-01-01"',
        'status CHANGED FROM "SECRET-1" TO Done',
        "labels changed from SECRET-1 to x",
        'assignee changed by "SECRET-1"',
        'parent changed during ("2020-01-01", "2020-02-01") AND key = ALLOWED-1',
        "parent changed from ALLOWED-1 ORDER BY created",
        "status changed to Open AND parent = ALLOWED-3",
    ],
)
def test_changed_clause_keeps_allowed_and_non_issue_values(jql: str) -> None:
    _check(jql)


@pytest.mark.security_regression
@pytest.mark.parametrize(
    "jql",
    [
        'issue in linkedIssues(parentEpic("SECRET-1"))',
        "issue in linkedIssues(parentEpic(SECRET-1), blocks)",
        "key in childIssuesOf(linkedIssues(SECRET-1))",
        "key in portfolioChildIssuesOf(childIssuesOf(parentEpic(SECRET-1)))",
        'issue in linkedIssues(("SECRET-1"))',
        'issue in linkedIssues(someAppFunction(parentEpic("SECRET-1")))',
        'issue in linkedIssues("ALLOWED-1", parentEpic(x)) OR key = SECRET-1',
        'issue in linkedIssues(linkedIssues(linkedIssues("SECRET-1")))',
        'issue in (linkedIssues(parentEpic("SECRET-1")), "ALLOWED-1")',
        "parent in (childIssuesOf(parentEpic(10001)))",
    ],
)
def test_nested_function_arguments_are_checked(jql: str) -> None:
    with pytest.raises(ScopeViolationError):
        _check(jql)


@pytest.mark.parametrize(
    "jql",
    [
        'issue in linkedIssues(parentEpic("ALLOWED-1"))',
        'issue in linkedIssues(parentEpic("ALLOWED-1"), "SECRET-1")',
        "key in childIssuesOf(linkedIssues(ALLOWED-1, blocks))",
        'issue in linkedIssues(someAppFunction("SECRET-1"))',
        "issue in linkedIssues(ALLOWED-1) AND status = Open",
        "labels in (a-1, b-2) AND issue in linkedIssues(ALLOWED-2)",
    ],
)
def test_nested_function_arguments_outside_issue_positions_pass(jql: str) -> None:
    _check(jql)


def test_deeply_nested_calls_do_not_exhaust_the_recursion_limit() -> None:
    depth = 20000
    allowed = "issue in " + "linkedIssues(" * depth + "ALLOWED-1" + ")" * depth
    refuse_out_of_scope_jql_references(allowed, _ALLOWED, _kinds())
    secret = "issue in " + "linkedIssues(" * depth + "SECRET-1" + ")" * depth
    with pytest.raises(ScopeViolationError):
        refuse_out_of_scope_jql_references(secret, _ALLOWED, _kinds())


@pytest.mark.security_regression
@pytest.mark.parametrize(
    "jql",
    [
        "key = SECRET\\b-1",
        'key = "SECRET\\f-1"',
        'key = "WE\\bF-1"',
        "parent = ALLOWED\\f-1",
        'issue in linkedIssues("WE\\bF-1")',
        "key = SECRET\\n-1",
        'parent changed to "WE\\fB-1"',
    ],
)
def test_control_characters_in_an_issue_value_are_refused(jql: str) -> None:
    with pytest.raises(ScopeViolationError):
        _check(jql)


def test_control_characters_outside_issue_positions_are_left_alone() -> None:
    _check('summary ~ "a\\tb" AND labels = "x\\fy"')


@pytest.mark.parametrize(
    "jql",
    ['"App Count" = 5', "cf[10700] > 3", "customfield_10700 in (1, 2, 3)"],
)
def test_numeric_operand_of_a_number_field_is_not_refused(jql: str) -> None:
    _check(jql)


@pytest.mark.parametrize(
    "jql",
    ['"App Picker" = 5', "cf[10701] = 10001", "cf[99999] = 5"],
)
def test_numeric_operand_of_an_unknown_app_field_is_still_refused(jql: str) -> None:
    with pytest.raises(ScopeViolationError):
        _check(jql)


def test_control_characters_in_text_of_unknown_fields_are_left_alone() -> None:
    _check('"App Picker" ~ "a\nb"')
    _check('"Unlisted Field" ~ "a\nb"')


@pytest.mark.security_regression
@pytest.mark.parametrize(
    "jql",
    [
        # a leading "!" negates the clause
        "!parent = SECRET-1",
        "!!parent = SECRET-1",
        "project = ALLOWED AND !parent = SECRET-1",
        "! key in (SECRET-1)",
        '!"Epic Link" = SECRET-1',
        # | || & && glued to a value or a field
        "project = ALLOWED|parent = SECRET-1",
        "project = ALLOWED||parent = SECRET-1",
        "project = ALLOWED&parent = SECRET-1",
        "project = ALLOWED&&parent = SECRET-1",
        "parent = ALLOWED-1|parent = SECRET-1",
        "project=ALLOWED&issue in linkedIssues(SECRET-1)",
        'project = "ALLOWED"|cf[10014] = SECRET-1',
        # keys at any depth of nested lists
        "key in (ALLOWED-1, (SECRET-1))",
        "key in ((ALLOWED-1), SECRET-1)",
        "key in (ALLOWED-1, (ALLOWED-2, (SECRET-1)))",
        "parent in ((ALLOWED-1), (SECRET-1))",
        'issue not in (ALLOWED-1, ("SECRET-1"))',
        "key in (ALLOWED-1, (ALLOWED-2), SECRET-1)",
    ],
)
def test_reference_check_covers_negation_separators_and_nested_lists(jql: str) -> None:
    with pytest.raises(ScopeViolationError):
        _check(jql)


@pytest.mark.security_regression
@pytest.mark.parametrize(
    "jql",
    [
        # shapes that cannot be attributed to an allowed project
        "key = SECRET_1",
        'parent = "some epic name"',
        "issue = ALLOWED",
        "key in (ALLOWED-1, free)",
        'cf[10014] = "an epic"',
        # unknown function in an issue position
        "key in unknownFunction()",
        'parent in appFunction("SECRET-1")',
        "issue in (ALLOWED-1, someAppFunction(1))",
        # JQL given to an epic function is checked as JQL
        'issue in issuesInEpics("key = SECRET-1")',
        'issue in epicsOf("parent = SECRET-1")',
    ],
)
def test_issue_positions_accept_only_recognised_values(jql: str) -> None:
    with pytest.raises(ScopeViolationError):
        _check(jql)


@pytest.mark.parametrize(
    "jql",
    [
        "parent = ALLOWED-1",
        "!parent = ALLOWED-1",
        "project = ALLOWED&&parent = ALLOWED-1",
        "key in (ALLOWED-1, (ALLOWED-2))",
        "parent is EMPTY",
        "parent in (EMPTY, ALLOWED-1)",
        "issue in issueHistory()",
        "issue in watchedIssues() AND project = ALLOWED",
        "key in linkedIssues(ALLOWED-1)",
        'issue in issuesInEpics("project = ALLOWED")',
        "labels = SECRET-1 AND summary ~ SECRET-2",
        "status != Done AND project = ALLOWED",
        "project = ALLOWED ORDER BY created",
    ],
)
def test_legitimate_queries_still_pass(jql: str) -> None:
    _check(jql)
