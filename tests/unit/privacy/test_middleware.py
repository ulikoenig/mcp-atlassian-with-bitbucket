"""Tests for the FastMCP final-response identity privacy guard."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx
import pytest
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from requests import Response
from requests.exceptions import HTTPError

from mcp_atlassian_with_bitbucket_and_privacy.exceptions import (
    JiraEpicLinkError,
    ReadBackError,
    ScopeViolationError,
    UpstreamStatusError,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    CurrentIdentityResolver,
    IdentityPrivacyConfig,
    IdentityResponseTransformer,
    PrivacyFilterMiddleware,
    PrivacyMode,
    ToolResponsePolicy,
    ToolService,
    UnstructuredContentPolicy,
    install_identity_privacy,
    record_current_identity,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.current_user import (
    CurrentIdentity,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.decorators import handle_tool_errors


class ReplacingAdapter:
    def __init__(
        self,
        *,
        fail_with: str | None = None,
        mark_current: bool = False,
    ) -> None:
        self.calls = 0
        self.fail_with = fail_with
        self.mark_current = mark_current

    def transform(
        self,
        *,
        tool_name: str,
        policy: ToolResponsePolicy,
        value: Any,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        self.calls += 1
        assert tool_name.startswith(policy.service.value)
        if self.fail_with is not None:
            raise RuntimeError(self.fail_with)
        transformed = _replace_display_names(value)
        if self.mark_current:
            transformed = _mark_current_identity(
                transformed,
                current_identity,
            )
        return transformed


class InvalidTopLevelAdapter(ReplacingAdapter):
    def transform(
        self,
        *,
        tool_name: str,
        policy: ToolResponsePolicy,
        value: Any,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        self.calls += 1
        return [value]


def _replace_display_names(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: (
                "Protected"
                if key in {"display_name", "displayName"}
                else _replace_display_names(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_replace_display_names(item) for item in value]
    return value


def _mark_current_identity(
    value: Any,
    current_identity: CurrentIdentity | None,
) -> Any:
    if isinstance(value, dict):
        transformed = {
            key: _mark_current_identity(item, current_identity)
            for key, item in value.items()
        }
        if current_identity is not None and current_identity.matches(
            value.get("name"),
            value.get("account_id"),
        ):
            transformed["is_current_user"] = True
            transformed["display_name"] = "You"
        return transformed
    if isinstance(value, list):
        return [_mark_current_identity(item, current_identity) for item in value]
    return value


def _enabled_config(
    *,
    raw_policy: UnstructuredContentPolicy = UnstructuredContentPolicy.ALLOW,
) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.ANONYMIZE,
        unstructured_content_policy=raw_policy,
    )


def _server_with_adapter(
    adapter: ReplacingAdapter | None,
    *,
    config: IdentityPrivacyConfig | None = None,
) -> FastMCP:
    server = FastMCP("privacy-test")
    adapters = {} if adapter is None else {ToolService.JIRA: adapter}
    install_identity_privacy(
        server,
        config=config or _enabled_config(),
        transformer=IdentityResponseTransformer(adapters),
    )
    return server


def _server_with_service_adapter(
    service: ToolService,
    adapter: ReplacingAdapter,
) -> FastMCP:
    server = FastMCP("privacy-service-test")
    install_identity_privacy(
        server,
        config=_enabled_config(),
        transformer=IdentityResponseTransformer({service: adapter}),
    )
    return server


@pytest.mark.anyio
async def test_disabled_mode_does_not_install_or_change_output() -> None:
    server = FastMCP("disabled-privacy")

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, Any]:
        return {"user": {"display_name": "Sensitive"}}

    before = len(server.middleware)
    installed = install_identity_privacy(
        server,
        config=IdentityPrivacyConfig(),
    )
    result = await server.call_tool("jira_get_user_profile", {})

    assert installed is False
    assert len(server.middleware) == before
    assert result.structured_content == {"user": {"display_name": "Sensitive"}}


@pytest.mark.anyio
async def test_transforms_mapping_once_and_projects_both_channels() -> None:
    adapter = ReplacingAdapter()
    server = _server_with_adapter(adapter)

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, Any]:
        return {"user": {"display_name": "Sensitive"}}

    result = await server.call_tool("jira_get_user_profile", {})

    assert adapter.calls == 1
    assert result.structured_content == {"user": {"display_name": "Protected"}}
    assert json.loads(result.content[0].text) == result.structured_content


@pytest.mark.anyio
async def test_transforms_json_string_once_and_rewraps_structured_content() -> None:
    adapter = ReplacingAdapter()
    server = _server_with_adapter(adapter)

    @server.tool(name="jira_get_issue")
    async def issue() -> str:
        return json.dumps({"user": {"displayName": "Sensitive"}})

    result = await server.call_tool("jira_get_issue", {})

    assert adapter.calls == 1
    assert result.structured_content is not None
    transformed = json.loads(result.structured_content["result"])
    assert transformed == {"user": {"displayName": "Protected"}}
    assert json.loads(result.content[0].text) == transformed


@pytest.mark.anyio
async def test_registered_raw_tool_passes_through_unchanged() -> None:
    server = _server_with_adapter(None)

    @server.tool(name="bitbucket_get_file_content")
    async def file_content() -> str:
        return "Sensitive raw text"

    result = await server.call_tool("bitbucket_get_file_content", {})

    assert result.content[0].text == "Sensitive raw text"


@pytest.mark.anyio
async def test_bitbucket_diff_json_string_reaches_adapter_parsed() -> None:
    adapter = ReplacingAdapter()
    server = _server_with_service_adapter(ToolService.BITBUCKET, adapter)

    @server.tool(name="bitbucket_get_pull_request_diff")
    async def diff() -> str:
        return json.dumps({"author": {"displayName": "CANARY"}})

    result = await server.call_tool("bitbucket_get_pull_request_diff", {})

    assert adapter.calls == 1
    assert result.structured_content is not None
    transformed = json.loads(result.structured_content["result"])
    assert transformed == {"author": {"displayName": "Protected"}}
    assert json.loads(result.content[0].text) == transformed


@pytest.mark.anyio
async def test_raw_tool_can_be_denied() -> None:
    server = _server_with_adapter(
        None,
        config=_enabled_config(raw_policy=UnstructuredContentPolicy.DENY),
    )

    @server.tool(name="bitbucket_get_file_content")
    async def file_content() -> str:
        return "Sensitive raw text"

    with pytest.raises(ToolError, match="blocks raw output"):
        await server.call_tool("bitbucket_get_file_content", {})


@pytest.mark.anyio
async def test_unknown_tool_fails_closed() -> None:
    server = _server_with_adapter(ReplacingAdapter())

    @server.tool(name="jira_unregistered_tool")
    async def unknown() -> dict[str, str]:
        return {"display_name": "Sensitive"}

    with pytest.raises(ToolError, match="blocked tool"):
        await server.call_tool("jira_unregistered_tool", {})


@pytest.mark.anyio
async def test_missing_service_adapter_fails_closed() -> None:
    server = _server_with_adapter(None)

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, str]:
        return {"display_name": "Sensitive"}

    with pytest.raises(ToolError, match="blocked tool"):
        await server.call_tool("jira_get_user_profile", {})


@pytest.mark.anyio
async def test_adapter_error_does_not_leak_sensitive_detail() -> None:
    adapter = ReplacingAdapter(fail_with="Sensitive Person")
    server = _server_with_adapter(adapter)

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, str]:
        return {"display_name": "Sensitive Person"}

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_get_user_profile", {})

    assert "Sensitive Person" not in str(exc_info.value)


@pytest.mark.anyio
async def test_invalid_adapter_output_shape_fails_closed() -> None:
    server = _server_with_adapter(InvalidTopLevelAdapter())

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, str]:
        return {"display_name": "Sensitive Person"}

    with pytest.raises(ToolError, match="blocked tool"):
        await server.call_tool("jira_get_user_profile", {})


@pytest.mark.anyio
async def test_tool_error_redacts_detail_in_message_and_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    server = _server_with_adapter(ReplacingAdapter())

    @server.tool(name="jira_get_user_profile")
    @handle_tool_errors
    async def profile() -> dict[str, str]:
        raise ValueError("CANARY-PERSON-123")

    with caplog.at_level(logging.ERROR), pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_get_user_profile", {})

    assert "failed while identity privacy was enabled" in str(exc_info.value)
    assert "CANARY-PERSON-123" not in str(exc_info.value)
    assert "CANARY-PERSON-123" not in caplog.text


@pytest.mark.anyio
@pytest.mark.parametrize("redact_errors", [None, "true", "false"])
@pytest.mark.parametrize(
    ("payload", "expected", "hint"),
    [
        (
            {
                "errors": {
                    "security": (
                        "Field 'security' cannot be set. It is not on the appropriate "
                        "screen, or unknown."
                    )
                }
            },
            "Field 'security' cannot be set.",
            "jira_get_create_fields",
        ),
        (
            {"errorMessages": ["Der ausgew\u00e4hlte Vorgangstyp ist ung\u00fcltig."]},
            "Der ausgew\u00e4hlte Vorgangstyp ist ung\u00fcltig.",
            "jira_get_project_issue_types",
        ),
        (
            {"errors": {"issuetype": "The issue type selected is invalid."}},
            "The issue type selected is invalid.",
            "jira_get_project_issue_types",
        ),
        (
            {
                "errors": {"customfield_10500": "User 'canary.person' does not exist."},
                "errorMessages": ["The issue type selected is invalid."],
            },
            "customfield_10500: <withheld: no template>",
            "jira_get_project_issue_types",
        ),
        (
            {"errors": {"assignee": "User 'canary.person' cannot be assigned issues."}},
            "assignee: <withheld: no template>",
            "jira_get_create_fields",
        ),
        (
            {
                "errorMessages": [
                    "The issue type selected is invalid. „canary person“",
                    "Field 'canary.person' cannot be set. It is not on the "
                    "appropriate screen, or unknown.",
                ]
            },
            "Field '<redacted>' cannot be set.",
            "jira_get_create_fields",
        ),
    ],
)
async def test_jira_create_validation_error_shows_protected_details(
    payload: dict[str, Any],
    expected: str,
    hint: str,
    redact_errors: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if redact_errors is None:
        monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
    else:
        monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", redact_errors)
    server = _server_with_adapter(ReplacingAdapter())
    response = Response()
    response.status_code = 400
    response._content = json.dumps(payload).encode()

    @server.tool(name="jira_create_issue")
    async def create() -> dict[str, str]:
        raise HTTPError("CANARY-WRAPPER", response=response)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_create_issue", {})

    # A text with a template is shown, a placeholder value that may name a
    # person is not, nor a text without template or that of the exception.
    message = str(exc_info.value)
    assert "HTTP 400" in message
    assert expected in message
    assert "Hint:" in message
    assert hint in message
    assert "upstream_error: {" in message
    assert "CANARY" not in message
    assert "canary" not in message


@pytest.mark.anyio
async def test_jira_create_error_without_template_is_withheld() -> None:
    server = _server_with_adapter(ReplacingAdapter())
    response = Response()
    response.status_code = 403
    response._content = json.dumps(
        {"errorMessages": ["User 'canary.person' may not create issues here."]}
    ).encode()

    @server.tool(name="jira_create_issue")
    async def create() -> dict[str, str]:
        raise HTTPError("CANARY", response=response)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_create_issue", {})

    message = str(exc_info.value)
    assert message.startswith(
        "Tool 'jira_create_issue' failed: upstream answered HTTP 403 (Forbidden): "
        "<withheld: no template>\nupstream_error: "
    )
    assert "CANARY" not in message
    assert "canary" not in message


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "content"),
    [(400, b"CANARY"), (400, b"[]"), (403, b'{"unrelated": "CANARY"}')],
)
async def test_jira_create_unstructured_errors_remain_redacted(
    status: int, content: bytes
) -> None:
    server = _server_with_adapter(ReplacingAdapter())
    response = Response()
    response.status_code = status
    response._content = content

    @server.tool(name="jira_create_issue")
    async def create() -> dict[str, str]:
        raise HTTPError("CANARY", response=response)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_create_issue", {})

    # Only the status of the upstream answer is named, never its text.
    message = str(exc_info.value)
    assert f"upstream answered HTTP {status} (" in message
    assert "other details are withheld while identity privacy is enabled" in message
    assert "CANARY" not in message


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", ["jira_link_to_epic", "jira_create_issue"])
async def test_epic_link_error_reaches_the_caller(tool_name: str) -> None:
    server = _server_with_adapter(ReplacingAdapter())
    text = (
        "Issue T-1 was created, but it could not be linked to epic E-1. Link it "
        "with jira_link_to_epic; do not create it again. Reason: HTTP 403"
    )

    @server.tool(name=tool_name)
    async def failing() -> dict[str, str]:
        try:
            raise HTTPError("CANARY-PERSON-123")
        except HTTPError as e:
            raise JiraEpicLinkError(text) from e

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(tool_name, {})

    assert str(exc_info.value) == f"Tool '{tool_name}' failed: {text}"


@pytest.mark.anyio
async def test_other_link_to_epic_errors_remain_redacted() -> None:
    server = _server_with_adapter(ReplacingAdapter())

    @server.tool(name="jira_link_to_epic")
    async def failing() -> dict[str, str]:
        raise ValueError("CANARY-PERSON-123")

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_link_to_epic", {})

    assert "failed while identity privacy was enabled" in str(exc_info.value)
    assert "CANARY" not in str(exc_info.value)


@pytest.mark.anyio
async def test_bitbucket_not_found_names_the_status_and_the_exception() -> None:
    server = _server_with_service_adapter(ToolService.BITBUCKET, ReplacingAdapter())
    request = httpx.Request("GET", "https://bitbucket.example/rest/commits/abc")

    @server.tool(name="bitbucket_get_commit")
    async def get_commit() -> dict[str, str]:
        response = httpx.Response(
            404,
            request=request,
            json={
                "errors": [
                    {
                        "message": "Commit 'canary-person' does not exist.",
                        "exceptionName": (
                            "com.atlassian.bitbucket.commit.NoSuchCommitException"
                        ),
                    }
                ]
            },
        )
        raise httpx.HTTPStatusError("CANARY-PERSON", request=request, response=response)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("bitbucket_get_commit", {})

    message = str(exc_info.value)
    assert "upstream answered HTTP 404 (Not Found): <withheld: no template>" in message
    assert "NoSuchCommitException" in message
    assert "CANARY" not in message
    assert "canary" not in message


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "phrase"), [(403, "Forbidden"), (503, "Service Unavailable")]
)
async def test_failed_credential_check_names_its_status(
    status: int, phrase: str
) -> None:
    """A Jira in maintenance answered the credential check with 403.

    Every Jira tool then said only that it failed; the status and the step
    tell the caller that the upstream refused the check, not the tool.
    """
    server = _server_with_adapter(ReplacingAdapter())

    @server.tool(name="jira_search")
    async def search() -> dict[str, str]:
        raise ValueError(
            "Invalid user Jira token or configuration: CANARY-UPSTREAM-TEXT"
        ) from UpstreamStatusError(status, "while checking the credentials")

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_search", {})

    message = str(exc_info.value)
    assert message.startswith(
        f"Tool 'jira_search' failed: upstream answered HTTP {status} ({phrase}) "
        "while checking the credentials; other details are withheld while "
        "identity privacy is enabled"
    )
    assert "CANARY" not in message


@pytest.mark.anyio
async def test_scope_denial_is_shown_without_an_upstream_status() -> None:
    server = _server_with_adapter(ReplacingAdapter())
    response = Response()
    response.status_code = 404
    response._content = b'{"errorMessages":["CANARY"]}'

    @server.tool(name="jira_get_issue")
    async def get_issue() -> dict[str, str]:
        try:
            raise HTTPError("CANARY", response=response)
        except HTTPError as e:
            raise ScopeViolationError(
                "Jira issue 'X-1' is outside the configured JIRA_PROJECTS_FILTER "
                "or could not be verified."
            ) from e

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_get_issue", {})

    message = str(exc_info.value)
    assert "Jira issue 'X-1' is outside the configured" in message
    assert "404" not in message  # must not reveal whether the issue exists
    assert "CANARY" not in message


@pytest.mark.anyio
async def test_read_back_error_says_the_write_happened() -> None:
    server = _server_with_adapter(ReplacingAdapter())
    text = (
        "Issue T-1 was transitioned, but reading it back failed (HTTP 500). "
        "Read it with jira_get_issue; do not repeat the transition."
    )

    @server.tool(name="jira_transition_issue")
    async def transition() -> dict[str, str]:
        raise ReadBackError(text)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_transition_issue", {})

    assert str(exc_info.value) == f"Tool 'jira_transition_issue' failed: {text}"


@pytest.mark.anyio
async def test_invalid_arguments_name_the_parameter_but_not_the_value() -> None:
    server = _server_with_service_adapter(ToolService.BITBUCKET, ReplacingAdapter())

    @server.tool(name="bitbucket_create_pull_request")
    async def create(reviewers: str) -> dict[str, str]:
        return {"reviewers": reviewers}

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "bitbucket_create_pull_request", {"reviewers": ["CANARY-PERSON"]}
        )

    message = str(exc_info.value)
    assert "invalid arguments: reviewers: Input should be a valid string" in message
    assert "CANARY" not in message


@pytest.mark.anyio
async def test_blocked_response_says_whether_the_tool_ran() -> None:
    server = _server_with_adapter(ReplacingAdapter(fail_with="CANARY"))

    @server.tool(name="jira_create_issue")
    async def create() -> dict[str, str]:
        return {"key": "T-1"}

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_create_issue", {})

    message = str(exc_info.value)
    assert "blocked tool 'jira_create_issue'" in message
    assert "The tool itself completed" in message
    assert "CANARY" not in message


@pytest.mark.anyio
async def test_failed_call_resets_request_local_current_identity() -> None:
    server = _server_with_adapter(ReplacingAdapter(mark_current=True))

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, str]:
        record_current_identity(ToolService.JIRA, "self-login")
        raise ValueError("CANARY-PERSON-123")

    with pytest.raises(ToolError):
        await server.call_tool("jira_get_user_profile", {})

    assert CurrentIdentityResolver().resolve(ToolService.JIRA) is None


@pytest.mark.anyio
async def test_current_user_is_marked_in_stdio_style_call() -> None:
    adapter = ReplacingAdapter(mark_current=True)
    server = _server_with_adapter(adapter)

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, "self-login")
        return {
            "users": [
                {"name": "self-login", "display_name": "Sensitive Self"},
                {"name": "other", "display_name": "Sensitive Other"},
            ]
        }

    result = await server.call_tool("jira_get_user_profile", {})
    assert result.structured_content is not None
    users = result.structured_content["users"]

    assert users[0]["is_current_user"] is True
    assert users[0]["display_name"] == "You"
    assert "is_current_user" not in users[1]


@pytest.mark.anyio
async def test_self_identification_can_be_disabled() -> None:
    adapter = ReplacingAdapter(mark_current=True)
    server = _server_with_adapter(
        adapter,
        config=IdentityPrivacyConfig(
            mode=PrivacyMode.ANONYMIZE,
            self_identification_enabled=False,
        ),
    )

    @server.tool(name="jira_get_user_profile")
    async def profile() -> dict[str, str]:
        record_current_identity(ToolService.JIRA, "self-login")
        return {"name": "self-login", "display_name": "Sensitive Self"}

    result = await server.call_tool("jira_get_user_profile", {})
    assert result.structured_content is not None
    assert "is_current_user" not in result.structured_content


@pytest.mark.anyio
async def test_concurrent_calls_do_not_share_current_identity() -> None:
    adapter = ReplacingAdapter(mark_current=True)
    server = _server_with_adapter(adapter)

    @server.tool(name="jira_get_user_profile")
    async def profile(login: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, login)
        await asyncio.sleep(0)
        return {
            "users": [
                {"name": "alpha", "display_name": "Alpha"},
                {"name": "beta", "display_name": "Beta"},
            ]
        }

    alpha_result, beta_result = await asyncio.gather(
        server.call_tool("jira_get_user_profile", {"login": "alpha"}),
        server.call_tool("jira_get_user_profile", {"login": "beta"}),
    )

    assert alpha_result.structured_content is not None
    assert beta_result.structured_content is not None
    alpha_users = alpha_result.structured_content["users"]
    beta_users = beta_result.structured_content["users"]
    assert alpha_users[0]["is_current_user"] is True
    assert "is_current_user" not in alpha_users[1]
    assert "is_current_user" not in beta_users[0]
    assert beta_users[1]["is_current_user"] is True


def test_main_server_default_does_not_install_privacy_middleware() -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.servers.main import main_mcp

    assert not any(
        isinstance(middleware, PrivacyFilterMiddleware)
        for middleware in main_mcp.middleware
    )
