"""The Jira library methods refuse IDs that could change a REST path.

``atlassian-python-api`` puts issue keys, board IDs and sprint IDs into URL
paths unencoded. The tool schemas limit their shape, but a caller of the
library (or a deployment that loosens ``JIRA_ISSUE_KEY_PATTERN``) must not be
able to reach another endpoint through them, so each method checks its IDs
itself before any request is made.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher

_BAD_IDS = ["A-1/../x", "../../project/X", "A-1?x=1", "A-1#f", "A-1%2Fx", ".."]

# method name -> ID parameters whose value is checked
_GUARDED: dict[str, tuple[str, ...]] = {
    "get_issue": ("issue_key",),
    "update_issue": ("issue_key",),
    "assign_issue": ("issue_key",),
    "delete_issue": ("issue_key",),
    "move_issue": ("issue_key",),
    "get_issue_comments": ("issue_key",),
    "get_issue_watchers": ("issue_key",),
    "add_watcher": ("issue_key",),
    "remove_watcher": ("issue_key",),
    "get_issue_attachments": ("issue_key",),
    "get_issue_attachment_contents": ("issue_key",),
    "download_issue_attachments": ("issue_key",),
    "upload_attachment": ("issue_key",),
    "upload_attachments": ("issue_key",),
    "upload_attachment_from_content": ("issue_key",),
    "upload_attachments_from_content": ("issue_key",),
    "get_available_transitions": ("issue_key",),
    "get_transitions": ("issue_key",),
    "get_transitions_models": ("issue_key",),
    "add_worklog": ("issue_key",),
    "get_worklog": ("issue_key",),
    "get_worklog_models": ("issue_key",),
    "get_worklogs": ("issue_key",),
    "get_issue_dates": ("issue_key",),
    "get_issue_sla": ("issue_key",),
    "get_issue_development_info": ("issue_key",),
    "link_issue_to_epic": ("issue_key", "epic_key"),
    "get_epic_issues": ("epic_key",),
    "get_epic_summary": ("epic_key",),
    "update_epic_fields": ("issue_key",),
    "get_all_sprints_from_board": ("board_id",),
    "get_all_sprints_from_board_model": ("board_id",),
    "create_sprint": ("board_id",),
    "update_sprint": ("sprint_id",),
    "get_board_issues": ("board_id",),
    "get_sprint_issues": ("sprint_id",),
    "get_project": ("project_key",),
    "get_project_components": ("project_key",),
    "get_project_versions": ("project_key",),
    "get_project_roles": ("project_key",),
    "get_project_role_members": ("project_key", "role_id"),
    "get_project_permission_scheme": ("project_key",),
    "get_project_notification_scheme": ("project_key",),
    "get_project_issue_types": ("project_key",),
    "get_create_fields": ("project_key", "issue_type_id"),
    "get_project_fields": ("project_key",),
    "get_project_issues": ("project_key",),
    "create_project_version": ("project_key",),
    "update_project_version": ("version_id",),
}
_LISTS = {
    "batch_get_issue_dates": ("issue_keys",),
    "batch_get_issue_sla": ("issue_keys",),
    "get_issues_development_info": ("issue_keys",),
    "move_issues_to_backlog": ("issue_keys",),
}


def _fetcher() -> JiraFetcher:
    fetcher = JiraFetcher(
        config=JiraConfig(
            url="https://example.atlassian.net",
            auth_type="basic",
            username="u",
            api_token="t",
        )
    )
    fetcher.jira = MagicMock()
    return fetcher


def _cases() -> list[tuple[str, str, bool]]:
    cases = [(m, p, False) for m, ps in _GUARDED.items() for p in ps]
    cases += [(m, p, True) for m, ps in _LISTS.items() for p in ps]
    return cases


@pytest.mark.security_regression
@pytest.mark.parametrize("bad", _BAD_IDS)
@pytest.mark.parametrize(
    ("method", "param", "is_list"),
    _cases(),
    ids=[f"{m}.{p}" for m, p, _ in _cases()],
)
def test_library_method_refuses_path_changing_id(
    method: str, param: str, bad: str, *, is_list: bool
) -> None:
    fetcher = _fetcher()
    value: object = [bad] if is_list else bad
    with pytest.raises(ValueError, match="not a single path segment"):
        getattr(fetcher, method)(**{param: value})
    assert fetcher.jira.method_calls == []


@pytest.mark.security_regression
def test_guard_covers_every_declared_parameter() -> None:
    """A parameter name that does not exist would silently skip its check."""
    import inspect

    for method, param, _ in _cases():
        signature = inspect.signature(getattr(JiraFetcher, method))
        assert param in signature.parameters, (method, param)


def test_add_comment_refuses_path_changing_key() -> None:
    fetcher = _fetcher()
    with pytest.raises(ValueError, match="not a single path segment"):
        fetcher.add_comment("A-1/../x", "text")
    assert fetcher.jira.method_calls == []
