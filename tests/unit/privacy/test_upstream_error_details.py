"""Error fields of failed upstream answers under identity privacy.

The answers are recorded shapes of Jira Server/DC, Bitbucket Server/DC and
Confluence error bodies with made-up values. A text reaches the caller only
through a template; the tests bring their own templates for made-up texts.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx
import pytest
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from requests import Response
from requests.exceptions import HTTPError

from mcp_atlassian_with_bitbucket_and_privacy.privacy.alias_roundtrip import (
    AliasRoundtripRegistry,
    resolve_identity_alias,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    BitbucketIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.config import (
    UPSTREAM_ERROR_DETAILS_ENV,
    IdentityPrivacyConfig,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.confluence_adapter import (
    ConfluenceIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.current_user import (
    record_current_identity,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.error_templates import (
    ErrorTemplate,
    ErrorTemplateCatalog,
    default_catalog,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.jira_adapter import (
    JiraIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.middleware import (
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.person_index import PersonIndex
from mcp_atlassian_with_bitbucket_and_privacy.privacy.policy import IdentityPolicy
from mcp_atlassian_with_bitbucket_and_privacy.privacy.registry import ToolService
from mcp_atlassian_with_bitbucket_and_privacy.privacy.transformer import (
    IdentityResponseTransformer,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.types import PrivacyMode
from mcp_atlassian_with_bitbucket_and_privacy.privacy.upstream_errors import (
    MAX_BODY_BYTES,
    MAX_ITEMS,
    MAX_TEXT,
    REDACTED,
    WITHHELD,
    SlotGuard,
    UnmatchedText,
    error_fields,
    protect_error_texts,
    render_error_fields,
    summary,
)

JIRA = "https://jira.example"
BITBUCKET = "https://bitbucket.example"
CONFLUENCE = "https://confluence.example"


def _config(*, details: bool = True) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy(human_username_max_length=8),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
        rotation_hours=24,
        alias_roundtrip_enabled=True,
        upstream_error_details_enabled=details,
    )


def _templates(*entries: tuple[str, str]) -> tuple[ErrorTemplate, ...]:
    return tuple(
        ErrorTemplate(service=service, template=text, source="file")
        for service, text in entries
    )


def _server(
    *,
    details: bool = True,
    templates: tuple[ErrorTemplate, ...] = (),
    person_index: PersonIndex | None = None,
) -> FastMCP:
    config = _config(details=details)
    registry = AliasRoundtripRegistry(config)
    adapters = {
        ToolService.JIRA: JiraIdentityAdapter(
            config,
            instance=JIRA,
            alias_roundtrip_registry=registry,
            person_index=person_index,
        ),
        ToolService.BITBUCKET: BitbucketIdentityAdapter(
            config,
            instance=BITBUCKET,
            alias_roundtrip_registry=registry,
            person_index=person_index,
        ),
        ToolService.CONFLUENCE: ConfluenceIdentityAdapter(
            config,
            instance=CONFLUENCE,
            alias_roundtrip_registry=registry,
            person_index=person_index,
        ),
    }
    server = FastMCP("upstream-errors")
    install_identity_privacy(
        server,
        config=config,
        transformer=IdentityResponseTransformer(adapters),
        alias_roundtrip_registry=registry,
        error_templates=default_catalog(templates),
    )
    return server


def _jira_error(status: int, body: object) -> HTTPError:
    response = Response()
    response.status_code = status
    response._content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return HTTPError(f"{status} Client Error: CANARY-RAW-TEXT", response=response)


def _bitbucket_error(status: int, body: dict[str, Any]) -> httpx.HTTPStatusError:
    request = httpx.Request("POST", f"{BITBUCKET}/rest/api/1.0/projects/P/repos/r")
    response = httpx.Response(status, request=request, json=body)
    return httpx.HTTPStatusError("CANARY-RAW-TEXT", request=request, response=response)


def _fields(message: str) -> dict[str, Any]:
    """Return the ``upstream_error`` object of a tool error message."""
    marker = "\nupstream_error: "
    assert marker in message
    rendered = message.split(marker, 1)[1]
    return json.loads(rendered[: rendered.rindex("}") + 1])


_VETO_BODY = {
    "errors": [
        {
            "context": None,
            "message": "Merging the pull request has been vetoed.",
            "exceptionName": (
                "com.atlassian.bitbucket.pull.PullRequestMergeVetoedException"
            ),
            "conflicted": True,
            "vetoes": [
                {
                    "summaryMessage": "Merge conflicts",
                    "detailedMessage": "CHANGELOG.md has conflicts.",
                },
                {
                    "summaryMessage": "Requires approvals",
                    "detailedMessage": "Max Mustermann has not approved yet.",
                },
            ],
        }
    ]
}


@pytest.mark.anyio
async def test_transition_names_the_field_a_validator_requires() -> None:
    """A workflow validator's required field is in the error text only."""
    server = _server()

    @server.tool(name="jira_transition_issue")
    async def transition(issue_key: str, transition_id: str) -> dict[str, Any]:
        raise _jira_error(
            400,
            {
                "errorMessages": [],
                "errors": {"fixVersions": "Lösungsversion(en) ist erforderlich."},
            },
        )

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_transition_issue", {"issue_key": "PROJ-1", "transition_id": "111"}
        )

    message = str(exc_info.value)
    assert message.startswith(
        "Tool 'jira_transition_issue' failed: upstream answered HTTP 400 "
        "(Bad Request): fixVersions: Lösungsversion(en) ist erforderlich."
    )
    assert _fields(message) == {
        "field_errors": [
            {"field": "fixVersions", "message": "Lösungsversion(en) ist erforderlich."}
        ],
        "reason": "Bad Request",
        "status": 400,
    }
    assert "CANARY" not in message


@pytest.mark.anyio
async def test_a_text_without_template_is_withheld_and_its_field_kept(
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = _server()

    @server.tool(name="jira_transition_issue")
    async def transition(issue_key: str) -> dict[str, Any]:
        raise _jira_error(
            400,
            {
                "errorMessages": [
                    "Notifying [~target01] at target.user@example.com failed."
                ],
                "errors": {"resolution": "Max Mustermann must set a resolution."},
            },
        )

    caplog.set_level(logging.ERROR)
    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_transition_issue", {"issue_key": "PROJ-1"})

    message = str(exc_info.value)
    assert message.startswith(
        "Tool 'jira_transition_issue' failed: upstream answered HTTP 400 "
        f"(Bad Request): {WITHHELD}; resolution: {WITHHELD}"
    )
    assert _fields(message) == {
        "field_errors": [{"field": "resolution", "message": WITHHELD}],
        "messages": [WITHHELD],
        "reason": "Bad Request",
        "status": 400,
    }
    for canary in ("target01", "target.user@example.com", "Mustermann"):
        assert canary not in message
        assert canary not in caplog.text


@pytest.mark.anyio
async def test_an_echoed_identity_comes_back_as_the_alias_the_caller_passed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = _server(
        templates=_templates(("jira", "User '{person}' cannot be assigned issues."))
    )

    @server.tool(name="jira_get_user_profile")
    async def read_user(caller: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, caller)
        return {
            "user": {"name": "target01", "displayName": "Target User", "key": "T-ID"}
        }

    @server.tool(name="jira_assign_issue")
    async def assign(issue_key: str, assignee: str, caller: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, caller)
        login = resolve_identity_alias(
            assignee, service=ToolService.JIRA, instance=JIRA, prefer_local_id=False
        )
        assert login == "target01"
        raise _jira_error(
            400,
            {"errors": {"assignee": f"User '{login}' cannot be assigned issues."}},
        )

    read = await server.call_tool("jira_get_user_profile", {"caller": "caller01"})
    assert read.structured_content is not None
    alias = read.structured_content["user"]["name"]
    assert alias.startswith("pid:")

    caplog.set_level(logging.ERROR)
    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_assign_issue",
            {"issue_key": "PROJ-1", "assignee": alias, "caller": "caller01"},
        )

    message = str(exc_info.value)
    assert f"assignee: User '{alias}' cannot be assigned issues." in message
    assert "target01" not in message
    assert "error fields:" in caplog.text
    assert "target01" not in caplog.text


def _known_person_server() -> FastMCP:
    server = _server(
        templates=_templates(
            ("jira", "User '{person}' cannot be assigned issues."),
            ("jira", "Locked by {value} until {value}."),
        ),
        person_index=PersonIndex(),
    )

    @server.tool(name="jira_get_issue")
    async def get_issue(issue_key: str) -> dict[str, Any]:
        return {
            "key": issue_key,
            "assignee": {"name": "mmuster", "displayName": "Max Mustermann"},
        }

    @server.tool(name="jira_update_issue")
    async def update(issue_key: str, note: str = "") -> dict[str, Any]:
        raise _jira_error(
            400,
            {
                "errorMessages": ["Locked by Mustermann, Max until 2026."],
                "errors": {
                    "assignee": "User 'Max Mustermann' cannot be assigned issues."
                },
            },
        )

    return server


@pytest.mark.anyio
async def test_a_person_seen_before_comes_back_as_the_same_alias() -> None:
    server = _known_person_server()
    read = await server.call_tool("jira_get_issue", {"issue_key": "PROJ-1"})
    assert read.structured_content is not None
    alias = read.structured_content["assignee"]["name"]
    assert alias.startswith("pid:")

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_update_issue", {"issue_key": "PROJ-1"})

    message = str(exc_info.value)
    assert f"assignee: User '{alias}' cannot be assigned issues." in message
    assert f"Locked by {alias} until 2026." in message
    assert "Mustermann" not in message


@pytest.mark.anyio
async def test_a_person_never_seen_is_redacted() -> None:
    server = _known_person_server()

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_update_issue", {"issue_key": "PROJ-1"})

    message = str(exc_info.value)
    assert f"assignee: User '{REDACTED}' cannot be assigned issues." in message
    assert f"Locked by {REDACTED} until 2026." in message
    assert "Mustermann" not in message


@pytest.mark.anyio
async def test_a_known_name_the_caller_typed_stays_as_typed() -> None:
    server = _known_person_server()
    await server.call_tool("jira_get_issue", {"issue_key": "PROJ-1"})

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_update_issue",
            {"issue_key": "PROJ-1", "note": "assign Max Mustermann"},
        )

    # Showing the alias for a name the caller typed would tell it which
    # alias belongs to that name.
    assert "User 'Max Mustermann' cannot be assigned issues." in str(exc_info.value)


@pytest.mark.anyio
async def test_a_person_seen_by_another_caller_is_redacted() -> None:
    server = _server(
        templates=_templates(("jira", "User '{person}' cannot be assigned issues.")),
        person_index=PersonIndex(),
    )

    @server.tool(name="jira_get_issue")
    async def get_issue(issue_key: str, caller: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, caller)
        return {
            "key": issue_key,
            "assignee": {"name": "mmuster", "displayName": "Max Mustermann"},
        }

    @server.tool(name="jira_update_issue")
    async def update(issue_key: str, caller: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, caller)
        raise _jira_error(
            400,
            {
                "errors": {
                    "assignee": "User 'Max Mustermann' cannot be assigned issues."
                }
            },
        )

    @server.tool(name="jira_assign_issue")
    async def assign(issue_key: str, assignee: str, caller: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, caller)
        login = resolve_identity_alias(
            assignee, service=ToolService.JIRA, instance=JIRA, prefer_local_id=False
        )
        return {"key": issue_key, "resolved": login == "mmuster"}

    read = await server.call_tool(
        "jira_get_issue", {"issue_key": "PROJ-1", "caller": "caller01"}
    )
    assert read.structured_content is not None
    alias = read.structured_content["assignee"]["name"]
    assert alias.startswith("pid:")

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_update_issue", {"issue_key": "PROJ-1", "caller": "caller02"}
        )
    message = str(exc_info.value)
    assert f"assignee: User '{REDACTED}' cannot be assigned issues." in message
    assert alias not in message
    assert "Mustermann" not in message

    with pytest.raises(ToolError):
        await server.call_tool(
            "jira_assign_issue",
            {"issue_key": "PROJ-1", "assignee": alias, "caller": "caller02"},
        )

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_update_issue", {"issue_key": "PROJ-1", "caller": "caller01"}
        )
    assert f"assignee: User '{alias}' cannot be assigned issues." in str(exc_info.value)


@pytest.mark.anyio
async def test_placeholder_values_show_only_what_names_no_one_new() -> None:
    server = _server(
        templates=_templates(
            ("jira", "Option '{value}' is not valid for '{value}'."),
            ("jira", "Field '{value}' cannot be set on '{value}'."),
            ("jira", "Locked by '{person}' since '{value}'."),
        )
    )

    @server.tool(name="jira_update_issue")
    async def update(issue_key: str, fields: dict[str, Any]) -> dict[str, Any]:
        raise _jira_error(
            400,
            {
                "errors": {
                    "customfield_10100": (
                        "Option 'Gold' is not valid for 'customfield_10100'."
                    ),
                    "customfield_10200": (
                        "Option 'Platinum' is not valid for 'customfield_10200'."
                    ),
                    "summary": "Field 'summary' cannot be set on 'PROJ-7'.",
                    "duedate": "Locked by 'someone.else' since '2026'.",
                }
            },
        )

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_update_issue",
            {"issue_key": "PROJ-7", "fields": {"customfield_10100": "Gold"}},
        )

    message = str(exc_info.value)
    assert "Option 'Gold' is not valid for 'customfield_10100'." in message
    assert f"Option '{REDACTED}' is not valid for 'customfield_10200'." in message
    assert "Field 'summary' cannot be set on 'PROJ-7'." in message
    assert f"Locked by '{REDACTED}' since '2026'." in message
    assert "someone.else" not in message
    assert "Platinum" not in message


@pytest.mark.anyio
async def test_hints_of_matched_templates_are_named() -> None:
    server = _server()

    @server.tool(name="jira_update_issue")
    async def update(issue_key: str) -> dict[str, Any]:
        raise _jira_error(
            400,
            {
                "errors": {
                    "duedate": (
                        "Field 'duedate' cannot be set. It is not on the appropriate "
                        "screen, or unknown."
                    )
                }
            },
        )

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_update_issue", {"issue_key": "PROJ-1"})

    message = str(exc_info.value)
    assert "duedate: Field 'duedate' cannot be set." in message
    assert "Hint: the field is not on the screen of this operation" in message


@pytest.mark.anyio
async def test_bitbucket_merge_veto_shows_its_templates_and_withholds_the_rest() -> (
    None
):
    server = _server(
        templates=_templates(
            ("bitbucket", "Merging the pull request has been vetoed."),
            ("bitbucket", "Merge conflicts"),
            ("bitbucket", "{value} has conflicts."),
            ("bitbucket", "Requires approvals"),
        )
    )

    @server.tool(name="bitbucket_merge_pull_request")
    async def merge(repo_slug: str, pr_id: int) -> dict[str, Any]:
        raise _bitbucket_error(409, _VETO_BODY)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "bitbucket_merge_pull_request", {"repo_slug": "repo", "pr_id": 7}
        )

    message = str(exc_info.value)
    assert message.startswith(
        "Tool 'bitbucket_merge_pull_request' failed: upstream answered HTTP 409 "
        "(Conflict): Merging the pull request has been vetoed.; Merge conflicts "
        f"({REDACTED} has conflicts.); Requires approvals ({WITHHELD})"
    )
    fields = _fields(message)
    assert fields["exceptions"] == [
        "com.atlassian.bitbucket.pull.PullRequestMergeVetoedException"
    ]
    assert fields["vetoes"][1] == {"summary": "Requires approvals", "detail": WITHHELD}
    assert "Mustermann" not in message
    assert "CANARY" not in message


@pytest.mark.anyio
async def test_exception_names_stay_when_every_text_is_withheld() -> None:
    server = _server()

    @server.tool(name="bitbucket_merge_pull_request")
    async def merge(repo_slug: str, pr_id: int) -> dict[str, Any]:
        raise _bitbucket_error(409, _VETO_BODY)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "bitbucket_merge_pull_request", {"repo_slug": "repo", "pr_id": 7}
        )

    fields = _fields(str(exc_info.value))
    assert fields["messages"] == [WITHHELD]
    assert fields["exceptions"] == [
        "com.atlassian.bitbucket.pull.PullRequestMergeVetoedException"
    ]
    assert fields["vetoes"] == [
        {"summary": WITHHELD, "detail": WITHHELD},
        {"summary": WITHHELD, "detail": WITHHELD},
    ]


@pytest.mark.anyio
async def test_confluence_version_conflict_is_named_through_its_template() -> None:
    server = _server(
        templates=_templates(
            (
                "confluence",
                "Version must be incremented on update. Current version is: {value}",
            )
        )
    )

    @server.tool(name="confluence_update_page")
    async def update(page_id: str) -> dict[str, Any]:
        raise _jira_error(
            409,
            {
                "statusCode": 409,
                "data": {"authorized": False, "valid": True, "errors": []},
                "message": "Version must be incremented on update. Current version "
                "is: 5",
                "reason": "Conflict",
            },
        )

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("confluence_update_page", {"page_id": "123"})

    assert (
        "upstream answered HTTP 409 (Conflict): Version must be incremented on "
        "update. Current version is: 5" in str(exc_info.value)
    )


@pytest.mark.anyio
@pytest.mark.parametrize(
    "body",
    [
        b"<html><title>Maintenance - Webservice Unavailable</title></html>",
        b"[]",
        {"unrelated": "CANARY-RAW-TEXT"},
    ],
)
async def test_an_answer_without_error_fields_names_the_status_only(
    body: object,
) -> None:
    server = _server()

    @server.tool(name="jira_get_issue")
    async def get_issue(issue_key: str) -> dict[str, Any]:
        raise _jira_error(403, body)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_get_issue", {"issue_key": "PROJ-1"})

    message = str(exc_info.value)
    assert message == (
        "Tool 'jira_get_issue' failed: upstream answered HTTP 403 (Forbidden); "
        "other details are withheld while identity privacy is enabled"
    )


@pytest.mark.anyio
async def test_switched_off_names_the_status_only() -> None:
    server = _server(details=False)

    @server.tool(name="jira_transition_issue")
    async def transition(issue_key: str) -> dict[str, Any]:
        raise _jira_error(
            400, {"errors": {"fixVersions": "Lösungsversion(en) ist erforderlich."}}
        )

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_transition_issue", {"issue_key": "PROJ-1"})

    message = str(exc_info.value)
    assert "upstream answered HTTP 400 (Bad Request); other details are withheld" in (
        message
    )
    assert "erforderlich" not in message


def test_the_switch_is_read_from_the_environment() -> None:
    base = {
        "MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE": "anonymize",
    }
    assert IdentityPrivacyConfig.from_env(base).upstream_error_details_enabled
    assert not IdentityPrivacyConfig.from_env(
        {**base, UPSTREAM_ERROR_DETAILS_ENV: "false"}
    ).upstream_error_details_enabled


# --- Rendering through templates -----------------------------------------------


def test_render_keeps_matched_texts_and_names_the_unmatched_ones() -> None:
    catalog = ErrorTemplateCatalog(
        _templates(("bitbucket", "Merge conflicts"), ("bitbucket", "{value} rejected"))
    )
    shown = render_error_fields(
        {
            "messages": ["Merge conflicts", "Somebody broke it"],
            "field_errors": [{"field": "reviewers", "message": "x.y rejected"}],
            "exceptions": ["com.example.SomeException"],
            "vetoes": [{"summary": "Merge conflicts", "detail": ""}],
        },
        service="bitbucket",
        catalog=catalog,
        guard=SlotGuard(caller_values=[{"reviewer": "x.y"}]),
    )
    assert shown.fields == {
        "messages": ["Merge conflicts", WITHHELD],
        "field_errors": [{"field": "reviewers", "message": "x.y rejected"}],
        "exceptions": ["com.example.SomeException"],
        "vetoes": [{"summary": "Merge conflicts", "detail": ""}],
    }
    assert shown.unmatched == (UnmatchedText(kind="message", text="Somebody broke it"),)
    assert shown.hints == ()


def test_a_template_of_another_service_does_not_match() -> None:
    shown = render_error_fields(
        {"messages": ["Merge conflicts"]},
        service="jira",
        catalog=ErrorTemplateCatalog(_templates(("bitbucket", "Merge conflicts"))),
        guard=SlotGuard(),
    )
    assert shown.fields == {"messages": [WITHHELD]}


# --- Placeholder values --------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("pid:v1:abc", "pid:v1:abc"),
        ("target01", "pid:v1:resolved"),
        ("Typed Person", "Typed Person"),
        ("Known Person", "pid:v1:known"),
        ("Typ", REDACTED),
        ("4711", REDACTED),
        ("Someone Else", REDACTED),
    ],
)
def test_person_values(value: str, expected: str) -> None:
    guard = SlotGuard(
        caller_values=[{"assignee": "Typed Person"}],
        resolved={"target01": "pid:v1:resolved"},
        person_alias={"Known Person": "pid:v1:known"}.get,
    )
    assert guard("person", value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("pid:v1:abc", "pid:v1:abc"),
        ("target01", "pid:v1:resolved"),
        ("4711", "4711"),
        ("PROJ-12", "PROJ-12"),
        ("customfield_10100", "customfield_10100"),
        ("cf[10100]", "cf[10100]"),
        ("1.2.3", "1.2.3"),
        ("~", "~"),
        ("fixVersions", "fixVersions"),
        ("Gold", "Gold"),
        ("PROJ/repo", "PROJ/repo"),
        ("Known Person", "pid:v1:known"),
        ("Platinum", REDACTED),
        ("someone@example.com", REDACTED),
    ],
)
def test_other_values(value: str, expected: str) -> None:
    guard = SlotGuard(
        caller_values=[{"value": "gold", "repo_slug": "repo", "project_key": "PROJ"}],
        resolved={"target01": "pid:v1:resolved"},
        person_alias={"Known Person": "pid:v1:known"}.get,
    )
    assert guard("value", value) == expected


def test_a_known_person_lookup_must_answer_with_an_alias() -> None:
    guard = SlotGuard(person_alias={"Known Person": "Known Person"}.get)
    assert guard("person", "Known Person") == REDACTED


# --- Reading the error fields --------------------------------------------------


def _response(body: object) -> Response:
    response = Response()
    response.status_code = 400
    response._content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return response


def test_jira_fields_are_read() -> None:
    assert error_fields(
        _response(
            {
                "errorMessages": ["Issue does not exist", "  "],
                "errors": {"resolution": "Resolution is required.", "x": 3},
            }
        )
    ) == {
        "messages": ["Issue does not exist"],
        "field_errors": [{"field": "resolution", "message": "Resolution is required."}],
    }


def test_bitbucket_cloud_and_confluence_cloud_fields_are_read() -> None:
    assert error_fields(
        _response(
            {
                "type": "error",
                "error": {
                    "message": "Bad request",
                    "detail": "Branch name is invalid",
                    "fields": {"name": ["must not contain spaces"]},
                },
            }
        )
    ) == {
        "messages": ["Bad request", "Branch name is invalid"],
        "field_errors": [{"field": "name", "message": "must not contain spaces"}],
    }
    assert error_fields(
        _response({"errors": [{"status": 404, "title": "Not Found", "detail": "Page"}]})
    ) == {"messages": ["Not Found", "Page"]}


def test_bitbucket_reviewer_errors_keep_the_message_under_the_field() -> None:
    fields = error_fields(
        _response(
            {
                "errors": [
                    {
                        "context": "reviewers",
                        "message": "Errors encountered while adding reviewers.",
                        "reviewerErrors": [
                            {"context": "someone", "message": "someone is not a user."}
                        ],
                    }
                ]
            }
        )
    )
    assert fields["field_errors"] == [
        {"field": "reviewers", "message": "Errors encountered while adding reviewers."},
        {"field": "reviewers", "message": "someone is not a user."},
    ]


def test_confluence_server_translations_are_read() -> None:
    assert error_fields(
        _response(
            {
                "statusCode": 400,
                "message": "Could not update",
                "data": {"errors": [{"message": {"translation": "Title exists"}}]},
            }
        )
    ) == {"messages": ["Could not update", "Title exists"]}


@pytest.mark.parametrize(
    "body",
    [b"", b"not json", b"\xff\xfe", b"[" * 5000 + b"]" * 5000, b"{}"],
)
def test_bodies_without_fields_give_nothing(body: bytes) -> None:
    assert error_fields(_response(body)) == {}


def test_large_bodies_and_lists_are_bounded() -> None:
    assert error_fields(_response(b" " * (MAX_BODY_BYTES + 1))) == {}
    fields = error_fields(
        _response({"errorMessages": [f"message {i} " + "x" * 900 for i in range(50)]})
    )
    assert len(fields["messages"]) == MAX_ITEMS
    assert all(len(text) <= MAX_TEXT for text in fields["messages"])


def test_an_unread_httpx_body_gives_nothing() -> None:
    request = httpx.Request("GET", f"{BITBUCKET}/x")
    response = httpx.Response(409, request=request, stream=httpx.ByteStream(b"{}"))
    assert error_fields(response) == {}


# --- Protecting the texts ------------------------------------------------------


def test_resolved_identifiers_become_aliases_as_whole_words() -> None:
    protected = protect_error_texts(
        {"messages": ["Target01 and target01x, mail target01@example.com: target01."]},
        resolved={"target01": "pid:v1:alias"},
        caller_values=[],
    )
    assert protected == {
        "messages": [f"pid:v1:alias and target01x, mail {REDACTED}: pid:v1:alias."]
    }


def test_a_resolved_account_id_becomes_its_alias() -> None:
    raw = "5b10ac8d82e05b22cc7d4ef5"
    protected = protect_error_texts(
        {"messages": [f"User {raw} cannot be assigned."]},
        resolved={raw: "pid:v1:alias"},
        caller_values=[],
    )
    assert protected == {"messages": ["User pid:v1:alias cannot be assigned."]}


@pytest.mark.parametrize(
    "identifier",
    [
        "someone@example.com",
        "557058:f1c3a6b0-2b7e-4c3d-9a1e-0123456789ab",
        "5b10ac8d82e05b22cc7d4ef5",
        "JIRAUSER12345",
        "{f1c3a6b0-2b7e-4c3d-9a1e-0123456789ab}",
        "f1c3a6b0-2b7e-4c3d-9a1e-0123456789ab",
        "8a7f808a5e6b8b7c015e6b8c3f1b0000",
    ],
)
def test_identifier_shapes_are_withheld_unless_the_caller_passed_them(
    identifier: str,
) -> None:
    text = f"Refused for {identifier} today"
    assert protect_error_texts({"messages": [text]}, resolved={}, caller_values=[]) == {
        "messages": [f"Refused for {REDACTED} today"]
    }
    assert protect_error_texts(
        {"messages": [text]}, resolved={}, caller_values=[{"user": identifier}]
    ) == {"messages": [text]}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("You don't have permission to edit 'PROJ-1'.", None),
        (
            "It isn't 'someone.else' who can't do it",
            f"It isn't '{REDACTED}' who can't do it",
        ),
    ],
)
def test_apostrophes_do_not_open_quoted_parts(text: str, expected: str | None) -> None:
    protected = protect_error_texts({"messages": [text]}, resolved={}, caller_values=[])
    assert protected == {"messages": [expected or text]}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Value '42' and '1.2.3'", "Value '42' and '1.2.3'"),
        (
            "Issue 'PROJ-12' and 'customfield_123'",
            "Issue 'PROJ-12' and 'customfield_123'",
        ),
        ("Field 'fixVersions' is required", "Field 'fixVersions' is required"),
        ("Alias 'pid:v1:abc' refused", "Alias 'pid:v1:abc' refused"),
        ("Repo 'PROJ/repo' is archived", "Repo 'PROJ/repo' is archived"),
        ("You passed 'Gold'", "You passed 'Gold'"),
        ("User 'max.mustermann' unknown", f"User '{REDACTED}' unknown"),
        ('User "Max Mustermann" unknown', f'User "{REDACTED}" unknown'),
        ("Benutzer „Max“ fehlt", f"Benutzer „{REDACTED}“ fehlt"),
        ("No quotes for Max here", "No quotes for Max here"),
    ],
)
def test_quoted_parts(text: str, expected: str) -> None:
    protected = protect_error_texts(
        {"messages": [text]},
        resolved={},
        caller_values=[{"repo_slug": "repo", "project_key": "PROJ", "value": "gold"}],
    )
    assert protected == {"messages": [expected]}


def test_summary_joins_messages_fields_and_vetoes() -> None:
    assert (
        summary(
            {
                "messages": ["One"],
                "field_errors": [{"field": "f", "message": "Two"}],
                "vetoes": [
                    {"summary": "Three", "detail": "Four"},
                    {"summary": "Five", "detail": "Five"},
                ],
            }
        )
        == "One; f: Two; Three (Four); Five"
    )
    assert (
        summary({"exceptions": ["com.example.SomethingFailedException"]})
        == "SomethingFailedException"
    )
    assert summary({}) == ""


def _spelling_server(error_text: str) -> FastMCP:
    server = _server(
        templates=_templates(("jira", "User '{person}' cannot be assigned issues.")),
        person_index=PersonIndex(),
    )

    @server.tool(name="jira_get_issue")
    async def get_issue(issue_key: str) -> dict[str, Any]:
        return {
            "key": issue_key,
            "assignee": {"name": "mmuster", "displayName": "Max Mustermann"},
        }

    @server.tool(name="jira_update_issue")
    async def update(issue_key: str, fields: str = "", jql: str = "") -> dict[str, Any]:
        # The server decodes ``fields`` and Jira unescapes ``jql`` before the
        # name reaches the error text.
        raise _jira_error(400, {"errorMessages": [error_text]})

    return server


@pytest.mark.anyio
@pytest.mark.parametrize(
    "error_text",
    [
        "Error parsing date string: Max Mustermann",
        "User 'Max Mustermann' cannot be assigned issues.",
    ],
    ids=["value", "person"],
)
@pytest.mark.parametrize(
    "arguments",
    [
        {"fields": '{"duedate": "\\u004dax Mustermann"}'},
        {"fields": '{"duedate": "Max\\u0020\\u0020Mustermann"}'},
        {"fields": json.dumps({"duedate": json.dumps("Max Mustermann")})},
        {"fields": '{"duedate": "\\uff2dax Mustermann"}'},
        {"jql": "assignee = 'Max   Mustermann'"},
        {"jql": 'assignee = "\\u004dax\\tMustermann"'},
    ],
    ids=[
        "json-escape",
        "json-whitespace",
        "nested-json",
        "json-compatibility-form",
        "query-whitespace",
        "query-escape",
    ],
)
async def test_a_name_the_caller_spelled_otherwise_gets_no_alias(
    error_text: str, arguments: dict[str, str]
) -> None:
    server = _spelling_server(error_text)
    read = await server.call_tool("jira_get_issue", {"issue_key": "PROJ-1"})
    assert read.structured_content is not None
    alias = read.structured_content["assignee"]["name"]
    assert alias.startswith("pid:")

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_update_issue", {"issue_key": "PROJ-1", **arguments}
        )

    message = str(exc_info.value)
    assert alias not in message
    assert "pid:" not in message
    assert "pid:" not in json.dumps(_fields(message))
    # As typed or withheld, never as the alias.
    assert REDACTED in message or "Max Mustermann" in message


@pytest.mark.anyio
async def test_a_known_name_the_caller_did_not_pass_keeps_its_alias() -> None:
    server = _spelling_server("Error parsing date string: Max Mustermann")
    read = await server.call_tool("jira_get_issue", {"issue_key": "PROJ-1"})
    assert read.structured_content is not None
    alias = read.structured_content["assignee"]["name"]

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_update_issue",
            {"issue_key": "PROJ-1", "fields": '{"duedate": "Erika Musterfrau"}'},
        )

    assert f"Error parsing date string: {alias}" in str(exc_info.value)


@pytest.mark.parametrize(
    "caller_text",
    [
        "\\u004dAX mustermann",
        "Max%20Mustermann",
        "Max&#32;Mustermann",
        "M a x  Mustermann",
    ],
)
def test_slot_guard_treats_a_decoded_spelling_as_the_callers(caller_text: str) -> None:
    guard = SlotGuard(
        caller_values=({"jql": caller_text},),
        person_alias=lambda _text: "pid:v1:known",
    )
    assert guard.person("Max Mustermann") in {REDACTED, "Max Mustermann"}
    assert guard.value("Max Mustermann") in {REDACTED, "Max Mustermann"}
    assert guard.person("Erika Musterfrau") == "pid:v1:known"


@pytest.mark.parametrize(
    "caller_values",
    [
        ({"body": "x" * (1024 * 1024) + " Max%20Mustermann"},),
        ({"labels": [f"label-{index}" for index in range(3000)]},),
    ],
    ids=["long-text", "many-texts"],
)
def test_slot_guard_withholds_a_known_name_when_the_arguments_are_too_large(
    caller_values: tuple[object, ...],
) -> None:
    guard = SlotGuard(
        caller_values=caller_values,
        person_alias=lambda _text: "pid:v1:known",
    )
    assert guard.person("Max Mustermann") == REDACTED
    assert guard.value("Max Mustermann") in {REDACTED, "Max Mustermann"}
    assert guard.value("Erika Musterfrau") == REDACTED
