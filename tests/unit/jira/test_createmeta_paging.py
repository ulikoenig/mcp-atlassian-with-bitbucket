"""A createmeta read stops after a fixed number of pages."""

from unittest.mock import MagicMock

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.jira.projects import (
    _MAX_CREATEMETA_PAGES,
)


class TestJiraCreatemetaPages:
    @pytest.fixture
    def fetcher(self, jira_fetcher: JiraFetcher) -> JiraFetcher:
        return jira_fetcher

    def test_issue_types_stop_when_upstream_never_ends(
        self, fetcher: JiraFetcher
    ) -> None:
        fetcher.jira.issue_createmeta_issuetypes = MagicMock(
            side_effect=lambda **kw: {
                "values": [{"id": str(kw["start"])}],
                "total": 10**9,
            }
        )
        result = fetcher.get_project_issue_types("PROJ")
        assert fetcher.jira.issue_createmeta_issuetypes.call_count == (
            _MAX_CREATEMETA_PAGES
        )
        assert len(result) == _MAX_CREATEMETA_PAGES

    def test_create_fields_stop_when_upstream_never_ends(
        self, fetcher: JiraFetcher
    ) -> None:
        fetcher.jira.issue_createmeta_fieldtypes = MagicMock(
            side_effect=lambda **kw: {
                "values": [{"fieldId": f"f{kw['start']}"}],
                "total": 10**9,
            }
        )
        fetcher.get_create_fields("PROJ", "1")
        assert fetcher.jira.issue_createmeta_fieldtypes.call_count == (
            _MAX_CREATEMETA_PAGES
        )

    def test_project_fields_stop_per_issue_type(self, fetcher: JiraFetcher) -> None:
        fetcher.get_project_issue_types = MagicMock(  # type: ignore[method-assign]
            return_value=[{"id": "1", "name": "Bug"}]
        )
        fetcher.jira.issue_createmeta_fieldtypes = MagicMock(
            side_effect=lambda **kw: {
                "values": [{"fieldId": f"f{kw['start']}"}],
                "total": 10**9,
            }
        )
        fetcher.get_project_fields("PROJ")
        assert fetcher.jira.issue_createmeta_fieldtypes.call_count == (
            _MAX_CREATEMETA_PAGES
        )
