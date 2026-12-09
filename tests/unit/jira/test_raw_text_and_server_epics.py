"""Raw wiki markup, Epic Link on Server/DC, and write-outcome reporting.

These cover the gaps that forced callers to the raw REST API: text that must
stay byte-identical, an Epic Link that is set and verified, and an honest
answer when a write was cut off.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.privacy.middleware import (
    _jira_query_error_detail,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.decorators import (
    _write_outcome_unknown,
)

WIKI = (
    "h2. Finding\n"
    "Datei: repo_impl/src/a_b.java und https://x.example/repo_impl/a_b\n"
    "{code:java}\nint a_b = c_d;\n{code}\n"
    "!diagram.png!\n"
    "||Spalte||Wert||\n|a_b|1|\n"
)
EPIC_LINK_TYPE = "com.pyxis.greenhopper.jira:gh-epic-link"


@pytest.fixture
def server_fetcher(jira_config_factory, mock_atlassian_jira):
    """A fetcher for a Server/DC instance (not an atlassian.net URL)."""
    config = jira_config_factory(
        url="https://jira.example.com", auth_type="pat", personal_token="t"
    )
    assert not config.is_cloud
    with patch("atlassian.Jira") as mock_jira_class:
        mock_jira_class.return_value = mock_atlassian_jira
        fetcher = JiraFetcher(config=config)
        fetcher.jira = mock_atlassian_jira
        yield fetcher


class TestDescriptionFormat:
    def test_wiki_passes_through_unchanged(self, server_fetcher):
        assert server_fetcher._text_to_jira(WIKI, "wiki") == WIKI

    def test_markdown_is_converted_by_default(self, server_fetcher):
        converted = server_fetcher._text_to_jira("**bold**")
        assert converted == "*bold*"

    def test_invalid_format_is_refused(self, server_fetcher):
        with pytest.raises(ValueError, match="description_format"):
            server_fetcher._text_to_jira("x", "html")

    def test_create_issue_stores_wiki_byte_identical(
        self, server_fetcher, make_issue_data
    ):
        server_fetcher.jira.create_issue.return_value = {"id": "1", "key": "T-1"}
        server_fetcher.jira.get_issue.return_value = make_issue_data()

        server_fetcher.create_issue(
            project_key="T",
            summary="s",
            issue_type="Task",
            description=WIKI,
            description_format="wiki",
        )

        fields = server_fetcher.jira.create_issue.call_args[1]["fields"]
        assert fields["description"] == WIKI

    def test_update_issue_stores_wiki_byte_identical(
        self, server_fetcher, make_issue_data
    ):
        server_fetcher.jira.get_issue.return_value = make_issue_data()

        server_fetcher.update_issue(
            "T-1", fields={"description": WIKI}, description_format="wiki"
        )

        update = server_fetcher.jira.update_issue.call_args[1]["update"]
        assert update["fields"]["description"] == WIKI

    def test_get_issue_wiki_returns_stored_text(self, server_fetcher, make_issue_data):
        data = make_issue_data()
        data["fields"]["description"] = WIKI
        data["fields"]["comment"] = {
            "comments": [{"id": "1", "body": "see repo_impl/a_b"}],
            "total": 1,
        }
        server_fetcher.jira.get_issue.return_value = data

        issue = server_fetcher.get_issue(
            "T-1", description_format="wiki", comment_limit=0
        )

        assert issue.description == WIKI

    def test_get_issue_markdown_default_still_converts(
        self, server_fetcher, make_issue_data
    ):
        data = make_issue_data()
        data["fields"]["description"] = "h2. Title"
        server_fetcher.jira.get_issue.return_value = data

        assert "h2." not in server_fetcher.get_issue("T-1").description

    def test_comment_wiki_passes_through(self, server_fetcher):
        server_fetcher.jira.issue_add_comment.return_value = {"id": "1", "body": WIKI}
        server_fetcher.add_comment("T-1", WIKI, description_format="wiki")

        args = server_fetcher.jira.issue_add_comment.call_args[0]
        assert WIKI in args


class TestServerEpicLink:
    def _setup(self, fetcher, stored):
        """Epic, issue, field metadata, and the Epic Link value read back."""
        fetcher.get_issue = MagicMock(return_value=MagicMock(key="T-1"))
        fetcher.get_field_ids_to_epic = MagicMock(return_value={})
        fetcher.jira.get_all_fields.return_value = [
            {
                "id": "customfield_10100",
                "name": "Epic-Link",
                "schema": {"custom": EPIC_LINK_TYPE},
            },
            {"id": "customfield_10005", "name": "Other", "schema": {}},
        ]
        epic = {"key": "E-1", "fields": {"issuetype": {"name": "Epic"}}}

        def get_issue(key, **kwargs):
            if key == "E-1":
                return epic
            return {"key": key, "fields": {"customfield_10100": stored()}}

        fetcher.jira.get_issue.side_effect = get_issue

    def test_sets_epic_link_by_type_and_never_tries_parent(self, server_fetcher):
        value: list[str | None] = [None]
        self._setup(server_fetcher, lambda: value[0])

        def update_issue(issue_key, update):
            value[0] = update["fields"].get("customfield_10100", value[0])

        server_fetcher.jira.update_issue.side_effect = update_issue

        server_fetcher.link_issue_to_epic("T-1", "E-1")

        sent = [c[1]["update"] for c in server_fetcher.jira.update_issue.call_args_list]
        assert sent == [{"fields": {"customfield_10100": "E-1"}}]

    def test_reports_error_when_epic_link_stays_empty(self, server_fetcher):
        self._setup(server_fetcher, lambda: None)  # Jira accepts but ignores it

        with pytest.raises(ValueError, match="Epic Link field is not set"):
            server_fetcher.link_issue_to_epic("T-1", "E-1")

        server_fetcher.jira.create_issue_link.assert_not_called()

    def test_children_are_searched_by_cf_number(self, server_fetcher):
        server_fetcher.jira.get_all_fields.return_value = [
            {
                "id": "customfield_10100",
                "name": "Epic-Link",
                "schema": {"custom": EPIC_LINK_TYPE},
            }
        ]
        server_fetcher.jira.get_issue.return_value = {
            "key": "E-1",
            "fields": {"issuetype": {"name": "Epic"}},
        }
        server_fetcher.get_field_ids_to_epic = MagicMock(return_value={})
        empty = MagicMock(issues=[])
        found = MagicMock(issues=[MagicMock(key="T-1")])
        queries: list[str] = []

        def search(jql, **kwargs):
            queries.append(jql)
            return found if jql.startswith("cf[10100]") else empty

        server_fetcher.search_issues = MagicMock(side_effect=search)
        server_fetcher._is_epic_issue = MagicMock(return_value=True)

        result, jql = server_fetcher._get_epic_issues_result("E-1")

        assert jql == 'cf[10100] = "E-1"'
        assert result is found


class TestWriteOutcome:
    def test_reset_is_unknown(self):
        exc = requests.ConnectionError("Connection aborted: ECONNRESET")
        assert _write_outcome_unknown(exc)

    def test_read_timeout_is_unknown(self):
        assert _write_outcome_unknown(requests.ReadTimeout("slow"))

    def test_connect_timeout_is_known(self):
        assert not _write_outcome_unknown(requests.ConnectTimeout("no route"))

    def test_other_errors_are_known(self):
        assert not _write_outcome_unknown(ValueError("bad"))


class TestSearchErrorDetail:
    @staticmethod
    def _http_error(status: int, messages: list[str]) -> requests.HTTPError:
        response = requests.Response()
        response.status_code = status
        response.json = lambda: {"errorMessages": messages}  # type: ignore[method-assign]
        return requests.HTTPError(response=response)

    def test_field_error_is_shown(self):
        detail = _jira_query_error_detail(
            self._http_error(400, ["Feld 'Epic Link' existiert nicht."])
        )
        assert detail == (
            "Jira rejected the query (HTTP 400): Feld 'Epic Link' existiert nicht."
        )

    def test_unknown_message_is_redacted(self):
        detail = _jira_query_error_detail(
            self._http_error(400, ["The user 'jdoe' does not exist."])
        )
        assert detail is not None
        assert "jdoe" not in detail
        assert "<redacted>" in detail

    def test_non_http_error_gives_no_detail(self):
        assert _jira_query_error_detail(ValueError("x")) is None


class TestServerCreateWithEpicLink:
    def test_epic_link_is_set_after_creation_not_in_create_fields(
        self, server_fetcher, make_issue_data
    ):
        server_fetcher.jira.get_all_fields.return_value = [
            {
                "id": "customfield_10100",
                "name": "Epic-Link",
                "schema": {"custom": EPIC_LINK_TYPE},
            }
        ]
        server_fetcher.get_field_ids_to_epic = MagicMock(
            return_value={"epic_link": "customfield_10100"}
        )
        server_fetcher.jira.create_issue.return_value = {"id": "1", "key": "T-1"}
        server_fetcher.jira.get_issue.return_value = make_issue_data()
        server_fetcher.link_issue_to_epic = MagicMock()

        server_fetcher.create_issue(
            project_key="T", summary="s", issue_type="Task", epic_link="E-1"
        )

        fields = server_fetcher.jira.create_issue.call_args[1]["fields"]
        assert "customfield_10100" not in fields
        server_fetcher.link_issue_to_epic.assert_called_once_with("T-1", "E-1")

    def test_failed_link_says_the_issue_exists(self, server_fetcher):
        server_fetcher.jira.get_all_fields.return_value = []
        server_fetcher.get_field_ids_to_epic = MagicMock(
            return_value={"epic_link": "customfield_10100"}
        )
        server_fetcher.jira.create_issue.return_value = {"id": "1", "key": "T-1"}
        server_fetcher.link_issue_to_epic = MagicMock(side_effect=ValueError("x"))

        with pytest.raises(ValueError, match="T-1 was created"):
            server_fetcher.create_issue(
                project_key="T", summary="s", issue_type="Task", epic_link="E-1"
            )
