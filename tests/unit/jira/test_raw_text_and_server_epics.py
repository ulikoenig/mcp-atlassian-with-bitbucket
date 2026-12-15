"""Raw wiki markup, Epic Link on Server/DC, and write-outcome reporting.

These cover the gaps that forced callers to the raw REST API: text that must
stay byte-identical, an Epic Link that is set and verified, and an honest
answer when a write was cut off.
"""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import requests

from mcp_atlassian_with_bitbucket_and_privacy.exceptions import (
    JiraEpicLinkError,
    ReadBackError,
    ScopeViolationError,
)
from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.privacy.middleware import (
    _jira_query_error_detail,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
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
SCREEN_ERROR = (
    "Field 'customfield_10100' cannot be set. It is not on the appropriate "
    "screen, or unknown."
)


def _jira_http_error(status: int, payload: dict[str, Any]) -> requests.HTTPError:
    """An HTTPError as the Jira client raises it, with Jira's JSON answer."""
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(payload).encode()
    return requests.HTTPError("CANARY-WRAPPER", response=response)


@contextmanager
def _server_fetcher(
    jira_config_factory, mock_atlassian_jira, **overrides: Any
) -> Iterator[JiraFetcher]:
    """A fetcher for a Server/DC instance (not an atlassian.net URL)."""
    config = jira_config_factory(
        url="https://jira.example.com", auth_type="pat", personal_token="t", **overrides
    )
    assert not config.is_cloud
    with patch("atlassian.Jira") as mock_jira_class:
        mock_jira_class.return_value = mock_atlassian_jira
        fetcher = JiraFetcher(config=config)
        fetcher.jira = mock_atlassian_jira
        yield fetcher


@pytest.fixture
def server_fetcher(jira_config_factory, mock_atlassian_jira):
    """A fetcher for a Server/DC instance (not an atlassian.net URL)."""
    with _server_fetcher(jira_config_factory, mock_atlassian_jira) as fetcher:
        yield fetcher


@pytest.fixture(params=[None, "false"], ids=["redacted", "diagnostic"])
def privacy_active(request, monkeypatch):
    """Run inside identity privacy, with and without the diagnostic switch."""
    if request.param is None:
        monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
    else:
        monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", request.param)
    token = begin_identity_privacy_runtime()
    yield
    reset_identity_privacy_runtime(token)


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

        with pytest.raises(JiraEpicLinkError, match="Epic Link field is not set"):
            server_fetcher.link_issue_to_epic("T-1", "E-1")

        server_fetcher.jira.post.assert_called_once()  # the epic API was tried
        server_fetcher.jira.create_issue_link.assert_not_called()

    def test_epic_api_links_when_the_field_is_not_on_the_edit_screen(
        self, server_fetcher
    ):
        value: list[str | None] = [None]
        self._setup(server_fetcher, lambda: value[0])
        server_fetcher.jira.update_issue.side_effect = _jira_http_error(
            400, {"errorMessages": [], "errors": {"customfield_10100": SCREEN_ERROR}}
        )

        def post(path: str, data: dict[str, Any]) -> None:
            value[0] = "E-1"

        server_fetcher.jira.post.side_effect = post

        server_fetcher.link_issue_to_epic("T-1", "E-1")

        server_fetcher.jira.post.assert_called_once_with(
            "rest/agile/1.0/epic/E-1/issue", data={"issues": ["T-1"]}
        )
        server_fetcher.get_issue.assert_called_once_with("T-1")

    def test_epic_api_result_is_read_back_after_a_lost_answer(self, server_fetcher):
        value: list[str | None] = [None]
        self._setup(server_fetcher, lambda: value[0])
        server_fetcher.jira.update_issue.side_effect = _jira_http_error(
            400, {"errors": {"customfield_10100": SCREEN_ERROR}}
        )

        def post(path: str, data: dict[str, Any]) -> None:
            value[0] = "E-1"  # applied, but the answer is lost
            raise requests.ReadTimeout("slow")

        server_fetcher.jira.post.side_effect = post

        server_fetcher.link_issue_to_epic("T-1", "E-1")

        server_fetcher.get_issue.assert_called_once_with("T-1")

    def test_names_the_jira_reason_of_every_way_tried(
        self, server_fetcher, privacy_active
    ):
        self._setup(server_fetcher, lambda: None)
        server_fetcher.jira.update_issue.side_effect = _jira_http_error(
            400, {"errors": {"customfield_10100": SCREEN_ERROR}}
        )
        server_fetcher.jira.post.side_effect = _jira_http_error(
            403, {"errorMessages": ["CANARY-PERSON may not edit E-1"]}
        )

        with pytest.raises(JiraEpicLinkError) as exc_info:
            server_fetcher.link_issue_to_epic("T-1", "E-1")

        message = str(exc_info.value)
        assert message.startswith("Could not link issue T-1 to epic E-1:")
        assert (
            "Epic Link field customfield_10100 "
            f"(HTTP 400: customfield_10100: {SCREEN_ERROR})"
        ) in (message)
        assert "Jira Software epic API (HTTP 403: <redacted>)" in message
        assert "CANARY" not in message

    def test_not_an_epic_is_a_link_error(self, server_fetcher):
        self._setup(server_fetcher, lambda: None)
        server_fetcher.jira.get_issue.side_effect = lambda key, **kwargs: {
            "key": key,
            "fields": {"issuetype": {"name": "Task"}},
        }

        with pytest.raises(JiraEpicLinkError, match="E-1 is not an Epic"):
            server_fetcher.link_issue_to_epic("T-1", "E-1")

        server_fetcher.jira.update_issue.assert_not_called()
        server_fetcher.jira.post.assert_not_called()

    def test_epic_outside_the_allowlist_is_refused_before_any_write(
        self, jira_config_factory, mock_atlassian_jira
    ):
        with _server_fetcher(
            jira_config_factory, mock_atlassian_jira, projects_filter="T"
        ) as fetcher:
            self._setup(fetcher, lambda: None)
            fetcher.jira.issue.side_effect = lambda key, **kwargs: {
                "key": key,
                "fields": {"project": {"key": key.split("-")[0]}},
            }

            with pytest.raises(ScopeViolationError):
                fetcher.link_issue_to_epic("T-1", "E-1")

            fetcher.jira.update_issue.assert_not_called()
            fetcher.jira.post.assert_not_called()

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

    def test_field_error_shows_the_field_of_the_query(self):
        detail = _jira_query_error_detail(
            self._http_error(400, ["Feld 'Epic Link' existiert nicht."]),
            caller_values=({"jql": '"Epic Link" = PROJ-1'},),
        )
        assert detail == (
            "Jira rejected the query (HTTP 400): Feld 'Epic Link' existiert nicht."
        )

    def test_field_error_withholds_a_field_the_query_does_not_hold(self):
        detail = _jira_query_error_detail(
            self._http_error(400, ["Feld 'Max Mustermann' existiert nicht."])
        )
        assert detail == (
            "Jira rejected the query (HTTP 400): Feld '<redacted>' existiert nicht."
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

    @pytest.mark.parametrize(
        "message",
        [
            # Wording of Jira Data Center with a German profile
            "Der Wert 'NOSUCHPRJ42' existiert nicht für das Feld 'project'.",
            "Der Operator '~' wird nicht von dem 'labels' Feld unterstützt.",
            "The value 'NOSUCHPRJ42' does not exist for the field 'project'.",
            "The operator '~' is not supported by the 'labels' field.",
        ],
    )
    def test_value_and_operator_errors_of_the_query_are_shown(self, message):
        detail = _jira_query_error_detail(
            self._http_error(400, [message]),
            caller_values=({"jql": "project = NOSUCHPRJ42 AND labels ~ x"},),
        )
        assert detail == f"Jira rejected the query (HTTP 400): {message}"

    @pytest.mark.parametrize(
        ("message", "expected"),
        [
            (
                "Der Wert 'mmuster' existiert nicht für das Feld 'assignee'.",
                "Der Wert '<redacted>' existiert nicht für das Feld 'assignee'.",
            ),
            (
                "The value 'mmuster' does not exist for the field 'cf[10100]'.",
                "The value '<redacted>' does not exist for the field 'cf[10100]'.",
            ),
        ],
    )
    def test_a_value_the_query_does_not_hold_is_withheld(self, message, expected):
        detail = _jira_query_error_detail(self._http_error(400, [message]))
        assert detail == f"Jira rejected the query (HTTP 400): {expected}"

    def test_a_person_the_caller_typed_is_echoed_as_typed(self):
        message = "Der Wert 'mmuster' existiert nicht für das Feld 'assignee'."
        detail = _jira_query_error_detail(
            self._http_error(400, [message]),
            caller_values=({"jql": "assignee = mmuster"},),
        )
        assert detail == f"Jira rejected the query (HTTP 400): {message}"

    @pytest.mark.parametrize(
        ("message", "expected"),
        [
            (
                "Fehler in der JQL-Abfrage: Am Ende der Abfrage wird ein Feldname "
                "erwartet.",
                "Fehler in der JQL-Abfrage: Am Ende der Abfrage wird ein Feldname "
                "erwartet.",
            ),
            (
                "Error in the JQL Query: Expecting operator but got 'mmuster'. "
                "(line 1, character 5)",
                "Error in the JQL Query: Expecting operator but got '<redacted>'. "
                "(line 1, character 5)",
            ),
        ],
    )
    def test_syntax_error_keeps_the_text_but_not_quoted_pieces(self, message, expected):
        detail = _jira_query_error_detail(self._http_error(400, [message]))
        assert detail == f"Jira rejected the query (HTTP 400): {expected}"
        assert "mmuster" not in detail


class TestReadBackAfterWrite:
    """A write that succeeded must not be reported as failed (J1)."""

    @staticmethod
    def _read_fails():
        return _jira_http_error(500, {"errorMessages": ["CANARY-PERSON"]})

    def test_create_says_the_issue_exists(self, server_fetcher, privacy_active):
        server_fetcher.jira.create_issue.return_value = {"id": "1", "key": "T-1"}
        server_fetcher.jira.get_issue.side_effect = self._read_fails()

        with pytest.raises(ReadBackError) as exc_info:
            server_fetcher.create_issue(project_key="T", summary="s", issue_type="10")

        message = str(exc_info.value)
        assert message.startswith("Issue T-1 was created, but reading it back failed")
        assert "(HTTP 500: <redacted>)" in message
        assert "do not create it again" in message
        assert "CANARY" not in message

    def test_update_says_the_update_was_applied(self, server_fetcher, privacy_active):
        server_fetcher.jira.get_issue.side_effect = self._read_fails()

        with pytest.raises(ReadBackError, match="T-1 was updated, but reading"):
            server_fetcher.update_issue("T-1", fields={"summary": "new"})

        server_fetcher.jira.update_issue.assert_called_once()

    def test_transition_says_the_transition_was_applied(
        self, server_fetcher, privacy_active
    ):
        server_fetcher.get_transitions_models = MagicMock(return_value=[])
        server_fetcher.jira.resource_url.return_value = "https://jira.example.com/i"
        server_fetcher.get_issue = MagicMock(side_effect=self._read_fails())

        with pytest.raises(ReadBackError, match="T-1 was transitioned, but reading"):
            server_fetcher.transition_issue("T-1", "31")

        server_fetcher.jira.post.assert_called_once()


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

    def _setup_epic_field(self, fetcher, make_issue_data, create_screen):
        fetcher.jira.get_all_fields.return_value = [
            {
                "id": "customfield_10100",
                "name": "Epic-Link",
                "schema": {"custom": EPIC_LINK_TYPE},
            }
        ]
        fetcher.get_field_ids_to_epic = MagicMock(
            return_value={"epic_link": "customfield_10100"}
        )
        fetcher.get_create_fields = MagicMock(
            return_value=[{"fieldId": field_id} for field_id in create_screen]
        )
        fetcher.jira.create_issue.return_value = {"id": "1", "key": "T-1"}
        fetcher.jira.get_issue.return_value = make_issue_data()
        fetcher.link_issue_to_epic = MagicMock()

    def test_epic_link_on_the_create_screen_stays_in_the_create(
        self, server_fetcher, make_issue_data
    ):
        self._setup_epic_field(
            server_fetcher, make_issue_data, ["summary", "customfield_10100"]
        )

        server_fetcher.create_issue(
            project_key="T", summary="s", issue_type="12100", epic_link="E-1"
        )

        fields = server_fetcher.jira.create_issue.call_args[1]["fields"]
        assert fields["customfield_10100"] == "E-1"
        server_fetcher.get_create_fields.assert_called_once_with("T", "12100")
        server_fetcher.link_issue_to_epic.assert_not_called()

    def test_epic_link_missing_from_the_create_screen_is_set_after_creation(
        self, server_fetcher, make_issue_data
    ):
        self._setup_epic_field(server_fetcher, make_issue_data, ["summary"])

        server_fetcher.create_issue(
            project_key="T", summary="s", issue_type="12100", epic_link="E-1"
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
        server_fetcher.link_issue_to_epic = MagicMock(
            side_effect=JiraEpicLinkError("Could not link issue T-1 to epic E-1.")
        )

        with pytest.raises(JiraEpicLinkError) as exc_info:
            server_fetcher.create_issue(
                project_key="T", summary="s", issue_type="Task", epic_link="E-1"
            )

        message = str(exc_info.value)
        assert "T-1 was created" in message
        assert "do not create it again" in message
        assert message.endswith("Reason: Could not link issue T-1 to epic E-1.")

    def test_failed_link_reason_is_redacted_unless_identity_free(
        self, server_fetcher, privacy_active
    ):
        server_fetcher.jira.get_all_fields.return_value = []
        server_fetcher.get_field_ids_to_epic = MagicMock(
            return_value={"epic_link": "customfield_10100"}
        )
        server_fetcher.jira.create_issue.return_value = {"id": "1", "key": "T-1"}
        server_fetcher.link_issue_to_epic = MagicMock(
            side_effect=_jira_http_error(500, {"errorMessages": ["CANARY-PERSON"]})
        )

        with pytest.raises(JiraEpicLinkError) as exc_info:
            server_fetcher.create_issue(
                project_key="T", summary="s", issue_type="Task", epic_link="E-1"
            )

        message = str(exc_info.value)
        assert message.endswith("Reason: HTTP 500: <redacted>")
        assert "CANARY" not in message


class TestCreateIssueAnswerSize:
    """The answer of a create does not echo the whole issue back (J6)."""

    def test_requested_fields_keep_the_answer_small(
        self, server_fetcher, make_issue_data
    ):
        data = make_issue_data()
        data["fields"]["description"] = "LONG-DESCRIPTION " * 600
        server_fetcher.jira.create_issue.return_value = {"id": "1", "key": "T-1"}
        server_fetcher.jira.get_issue.return_value = data

        issue = server_fetcher.create_issue(
            project_key="T",
            summary="s",
            issue_type="10",
            return_fields="key,summary,status",
        )

        rendered = json.dumps(issue.to_simplified_dict())
        assert len(rendered) < 1000
        assert "LONG-DESCRIPTION" not in rendered
        assert server_fetcher.jira.get_issue.call_args.kwargs["fields"] == (
            "key,summary,status"
        )
