"""Epic Link discovery and unclassified custom fields under JIRA_PROJECTS_FILTER."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.exceptions import ScopeViolationError
from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher

_EPIC_LINK = "com.pyxis.greenhopper.jira:gh-epic-link"
_EPIC_NAME = "com.pyxis.greenhopper.jira:gh-epic-label"
_TEXT = "com.atlassian.jira.plugin.system.customfieldtypes:textfield"


def _field(
    field_id: str, name: str, custom: str | None = None, type_: str = "any"
) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": type_}
    if custom:
        schema["custom"] = custom
    return {"id": field_id, "name": name, "schema": schema}


_METADATA = [
    _field("customfield_10014", "Epic Link", _EPIC_LINK),
    _field("customfield_10011", "Epic Name", _EPIC_NAME),
    _field("customfield_10030", "Notes", _TEXT, "string"),
    _field("customfield_10050", "Linked Thing", "com.example.app:thing"),
    _field("customfield_10060", "App Amount", "com.example.app:amount", "number"),
]


def _fetcher(metadata: list[dict[str, Any]] | None = _METADATA) -> JiraFetcher:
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
    fetcher.jira.issue.side_effect = lambda key, fields=None: {
        "key": key,
        "fields": {"project": {"key": key.rsplit("-", 1)[0]}},
    }
    if metadata is None:
        fetcher.jira.get_all_fields.side_effect = RuntimeError("boom")
    else:
        fetcher.jira.get_all_fields.return_value = metadata
    fetcher._try_discover_fields_from_existing_epic = MagicMock()  # type: ignore[method-assign]
    return fetcher


# --- the Epic Link lookup fails closed --------------------------------------


def test_failed_epic_link_lookup_raises_instead_of_reporting_no_field() -> None:
    fetcher = _fetcher(metadata=None)

    with pytest.raises(ScopeViolationError):
        fetcher._epic_link_field_id()
    # The tolerant call keeps its old answer for other callers.
    assert fetcher.get_field_ids_to_epic() == {}
    with pytest.raises(RuntimeError):
        fetcher.get_field_ids_to_epic(raise_errors=True)


def test_empty_field_list_is_unknown_not_absent() -> None:
    fetcher = _fetcher(metadata=[])

    with pytest.raises(ScopeViolationError):
        fetcher._epic_link_field_id()


def test_instance_without_epic_link_field_is_not_an_error() -> None:
    fetcher = _fetcher(metadata=[_field("customfield_10030", "Notes", _TEXT)])

    assert fetcher._epic_link_field_id() is None


def test_epic_link_field_is_found() -> None:
    assert _fetcher()._epic_link_field_id() == "customfield_10014"


@pytest.mark.parametrize("metadata_readable", [True, False])
def test_returned_epic_link_outside_the_filter_is_dropped_when_lookup_fails(
    *, metadata_readable: bool
) -> None:
    fetcher = _fetcher(_METADATA if metadata_readable else None)
    fetcher.get_field_ids_to_epic = MagicMock(  # type: ignore[method-assign]
        side_effect=RuntimeError("boom")
    )
    fields = {
        "summary": "SECRET-1 is in the title",
        "customfield_10014": "SECRET-1",
        "customfield_10030": "free text",
    }

    fetcher._drop_out_of_scope_epic_link(fields)

    assert "customfield_10014" not in fields
    assert fields["summary"] == "SECRET-1 is in the title"
    assert fields["customfield_10030"] == "free text"


def test_returned_epic_link_inside_the_filter_is_kept_when_lookup_fails() -> None:
    fetcher = _fetcher()
    fetcher.get_field_ids_to_epic = MagicMock(  # type: ignore[method-assign]
        side_effect=RuntimeError("boom")
    )
    fields = {"customfield_10014": "ALLOWED-7"}

    fetcher._drop_out_of_scope_epic_link(fields)

    assert fields == {"customfield_10014": "ALLOWED-7"}


def test_write_with_failed_epic_lookup_still_checks_the_epic_link_value() -> None:
    fetcher = _fetcher()
    fetcher.get_field_ids_to_epic = MagicMock(  # type: ignore[method-assign]
        side_effect=RuntimeError("boom")
    )

    with pytest.raises(ScopeViolationError):
        fetcher.ensure_issue_relations_allowed({"customfield_10014": "SECRET-1"})


# --- create_issue keeps a parent object one level deep -----------------------


def test_parent_object_is_not_wrapped_again() -> None:
    fetcher = _fetcher()
    fields: dict[str, Any] = {}

    fetcher._prepare_parent_fields(fields, {"parent": {"key": "ALLOWED-1"}})

    assert fields == {"parent": {"key": "ALLOWED-1"}}


def test_parent_key_string_still_works() -> None:
    fetcher = _fetcher()
    fields: dict[str, Any] = {}

    fetcher._prepare_parent_fields(fields, {"parent": "ALLOWED-1"})

    assert fields == {"parent": {"key": "ALLOWED-1"}}


@pytest.mark.parametrize("parent", [{"id": "10001"}, 10001, ["ALLOWED-1"]])
def test_parent_of_another_shape_is_refused_not_sent(parent: object) -> None:
    fetcher = _fetcher()

    with pytest.raises(ValueError, match="Invalid parent value"):
        fetcher._prepare_parent_fields({}, {"parent": parent})


# --- unclassified custom fields with a bare number ---------------------------


@pytest.mark.parametrize("value", [10001, "10001", 10001.0, [10001], {"id": "10001"}])
@pytest.mark.parametrize("field", ["customfield_10050", "customfield_99999"])
def test_bare_number_in_unclassified_field_is_refused_with_readable_metadata(
    field: str, value: object
) -> None:
    fetcher = _fetcher()

    with pytest.raises(ScopeViolationError):
        fetcher.ensure_issue_relations_allowed({field: value})


def test_number_field_of_an_app_is_plain() -> None:
    fetcher = _fetcher()

    fetcher.ensure_issue_relations_allowed({"customfield_10060": 12})
    fetcher.ensure_issue_relations_allowed({"customfield_10060": 12.5})


def test_text_and_key_values_of_unclassified_fields_pass_when_allowed() -> None:
    fetcher = _fetcher()

    fetcher.ensure_issue_relations_allowed({"customfield_10050": "free text"})
    fetcher.ensure_issue_relations_allowed({"customfield_10050": "ALLOWED-3"})


# --- the Epic Link is the field of that type, not one with a look-alike name -


@pytest.mark.parametrize("fake_first", [True, False])
def test_epic_link_is_taken_from_the_schema_not_the_name(*, fake_first: bool) -> None:
    fake = _field("customfield_20000", "My Epic Link Notes", _TEXT, "string")
    real = _field("customfield_10014", "Epic Link", _EPIC_LINK)
    other = _field("customfield_10011", "Epic Name", _EPIC_NAME)
    fetcher = _fetcher([fake, real, other] if fake_first else [real, other, fake])

    assert fetcher.get_field_ids_to_epic()["epic_link"] == "customfield_10014"


def test_type_match_wins_over_an_earlier_name_match() -> None:
    renamed = _field("customfield_10099", "Epic Link", _EPIC_LINK)
    named = _field("customfield_10014", "Epic Link")
    fetcher = _fetcher([named, renamed])

    assert fetcher.get_field_ids_to_epic()["epic_link"] == "customfield_10099"


def test_look_alike_name_alone_is_not_an_epic_link() -> None:
    fake = _field("customfield_20000", "Epic Link Notes", _TEXT, "string")
    fetcher = _fetcher([fake])

    assert "epic_link" not in fetcher.get_field_ids_to_epic()


def test_well_known_id_of_another_type_is_not_an_epic_link() -> None:
    other = _field("customfield_10014", "Something Else", _TEXT, "string")
    fetcher = _fetcher([other])

    assert "epic_link" not in fetcher.get_field_ids_to_epic()


def test_returned_numeric_epic_link_is_dropped_when_lookup_fails() -> None:
    fetcher = _fetcher()
    fetcher.get_field_ids_to_epic = MagicMock(  # type: ignore[method-assign]
        side_effect=RuntimeError("boom")
    )
    fields = {"customfield_10014": 10001, "customfield_10060": 12}

    fetcher._drop_out_of_scope_epic_link(fields)

    assert fields == {"customfield_10060": 12}


# --- service desk request field values (JIRA_PROJECTS_FILTER) ---------------

_SPRINT = "com.pyxis.greenhopper.jira:gh-sprint"


def _request_fetcher(
    metadata: list[dict[str, Any]] | None = _METADATA,
) -> JiraFetcher:
    """A fetcher whose JSM create endpoint is recorded, not called."""
    if metadata is not None:
        metadata = [*metadata, _field("customfield_10020", "Sprint", _SPRINT, "array")]
    fetcher = _fetcher(metadata)
    fetcher.jira.default_headers = {}

    def get(path: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        if "requesttype" in path:
            return {"requestTypeFields": []}
        raise RuntimeError("not found")

    fetcher.jira.get.side_effect = get
    fetcher.jira.post.return_value = {"issueId": "1", "issueKey": "ALLOWED-9"}
    return fetcher


def _create_request(fetcher: JiraFetcher, values: dict[str, Any]) -> None:
    fetcher.create_customer_request(
        service_desk_id="4", request_type_id="23", request_field_values=values
    )


@pytest.mark.parametrize(
    "values",
    [
        {"customfield_10014": "OTHER-1"},
        {"parent": {"key": "OTHER-1"}},
        {"customfield_10050": "OTHER-1"},
        {"customfield_10020": 7},
        {
            "issuelinks": [
                {"type": {"name": "Relates"}, "outwardIssue": {"key": "OTHER-1"}}
            ]
        },
        {"issuelinks": [{"type": {"name": "Relates"}, "inwardIssue": "OTHER-1"}]},
        {"issuelinks": ["ALLOWED-2", "OTHER-1"]},
        {"issuelinks": [{"type": {"name": "Relates"}}]},
    ],
)
def test_customer_request_with_out_of_scope_reference_is_not_sent(
    values: dict[str, Any],
) -> None:
    fetcher = _request_fetcher()
    with pytest.raises(ScopeViolationError):
        _create_request(fetcher, {"summary": "s", **values})
    fetcher.jira.post.assert_not_called()


def test_customer_request_fails_closed_without_field_metadata() -> None:
    fetcher = _request_fetcher(metadata=None)
    with pytest.raises(ScopeViolationError):
        _create_request(fetcher, {"summary": "s", "customfield_10099": "12345"})
    fetcher.jira.post.assert_not_called()


def test_customer_request_with_in_scope_references_is_sent() -> None:
    fetcher = _request_fetcher()
    _create_request(
        fetcher,
        {
            "summary": "s",
            "customfield_10014": "ALLOWED-1",
            "customfield_10030": "free text",
            "issuelinks": [
                {"type": {"name": "Relates"}, "outwardIssue": {"key": "ALLOWED-2"}}
            ],
        },
    )
    fetcher.jira.post.assert_called_once()
    endpoint = fetcher.jira.post.call_args.args[0]
    assert endpoint == "rest/servicedeskapi/request"


def test_customer_request_without_filter_is_not_checked() -> None:
    fetcher = _request_fetcher()
    fetcher.config.projects_filter = None
    _create_request(fetcher, {"summary": "s", "customfield_10014": "OTHER-1"})
    fetcher.jira.post.assert_called_once()
    fetcher.jira.issue.assert_not_called()


# --- every write path that forwards a field payload runs the check ---------

_JIRA_PACKAGE = (
    Path(__file__).resolve().parents[3]
    / "src"
    / "mcp_atlassian_with_bitbucket_and_privacy"
    / "jira"
)
_SERVERS_PACKAGE = _JIRA_PACKAGE.parent / "servers"

# Calls on ``self.jira`` that create, edit or transition an issue.
_ISSUE_WRITE_CALLS = frozenset(
    {
        "create_issue",
        "create_issues",
        "issue_create",
        "issue_create_or_update",
        "issue_update",
        "issue_edit",
        "edit_issue",
        "update_issue",
        "update_issue_field",
        "set_issue_status",
        "issue_transition",
    }
)
# REST paths of ``self.jira.post``/``put`` that create, edit or transition one.
_ISSUE_WRITE_PATH = re.compile(
    r"(rest/servicedeskapi/request|/issue(/\{[^}]*\})?|/transitions)['\"]?$"
)
# Parameters through which a caller passes field values of the issue.
_FIELD_PAYLOAD_PARAMS = frozenset(
    {
        "fields",
        "additional_fields",
        "update",
        "update_data",
        "request_field_values",
        "issues",
        "field_value",
        "kwargs",
    }
)
_REFERENCE_CHECKS = frozenset(
    {"ensure_issue_relations_allowed", "ensure_request_field_references_allowed"}
)
# Methods that are not reachable from any tool; the test below proves it.
_NOT_A_TOOL_PATH = frozenset({"update_form_field"})


def _functions() -> dict[str, ast.FunctionDef]:
    found: dict[str, ast.FunctionDef] = {}
    for path in sorted(_JIRA_PACKAGE.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                found[f"{path.stem}.{node.name}"] = node
    return found


def _write_path_text(fn: ast.FunctionDef, arg: ast.expr) -> str:
    """The URL expression of a post/put, following one local assignment."""
    if isinstance(arg, ast.Name):
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == arg.id for t in node.targets
            ):
                return ast.unparse(node.value)
    return ast.unparse(arg)


def _writes_an_issue(fn: ast.FunctionDef) -> bool:
    for node in ast.walk(fn):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "jira"
        ):
            continue
        if node.func.attr in _ISSUE_WRITE_CALLS:
            return True
        if node.func.attr in ("post", "put") and node.args:
            if _ISSUE_WRITE_PATH.search(_write_path_text(fn, node.args[0])):
                return True
    return False


def _names_called(fn: ast.FunctionDef) -> set[str]:
    return {
        node.attr
        for node in ast.walk(fn)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load)
    }


def _runs_reference_check(fn: ast.FunctionDef, functions: dict[str, Any]) -> bool:
    called = _names_called(fn)
    if called & _REFERENCE_CHECKS:
        return True
    # One helper hop, such as ``_ensure_epic_update_allowed``.
    helpers = [f for key, f in functions.items() if key.split(".")[1] in called]
    return any(_names_called(helper) & _REFERENCE_CHECKS for helper in helpers)


def test_every_field_payload_write_runs_the_reference_check() -> None:
    """A new write path that forwards caller field values must check them."""
    functions = _functions()
    params = {
        key: {a.arg for a in (*f.args.args, *f.args.kwonlyargs)}
        | ({f.args.kwarg.arg} if f.args.kwarg else set())
        for key, f in functions.items()
    }
    writers = [
        key
        for key, fn in functions.items()
        if _writes_an_issue(fn) and params[key] & _FIELD_PAYLOAD_PARAMS
    ]
    assert "customer_requests.create_customer_request" in writers
    assert "issues.create_issue" in writers
    assert "transitions.transition_issue" in writers
    missing = [
        key
        for key in writers
        if key.split(".")[1] not in _NOT_A_TOOL_PATH
        and not _runs_reference_check(functions[key], functions)
    ]
    assert missing == []


def test_exempt_write_paths_are_not_reachable_from_a_tool() -> None:
    sources = "\n".join(
        path.read_text(encoding="utf-8") for path in _SERVERS_PACKAGE.glob("*.py")
    )
    for name in _NOT_A_TOOL_PATH:
        assert re.search(rf"\b{name}\b", sources) is None, name
