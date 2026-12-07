"""Epic Link discovery and unclassified custom fields under JIRA_PROJECTS_FILTER."""

from __future__ import annotations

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
