"""Tests for Jira write-response privacy helpers."""

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP
from requests.exceptions import HTTPError

from mcp_atlassian_with_bitbucket_and_privacy.jira.issues import (
    _privacy_issue_metadata_kwargs,
)
from mcp_atlassian_with_bitbucket_and_privacy.jira.watchers import WatchersMixin
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    reset_identity_privacy_runtime,
)


def test_issue_refetch_metadata_is_added_only_in_privacy_runtime() -> None:
    assert _privacy_issue_metadata_kwargs() == {}

    token = begin_identity_privacy_runtime()
    try:
        assert _privacy_issue_metadata_kwargs() == {"expand": "names,schema"}
    finally:
        reset_identity_privacy_runtime(token)

    assert _privacy_issue_metadata_kwargs() == {}


def _watchers_mixin() -> WatchersMixin:
    mixin = object.__new__(WatchersMixin)
    mixin.jira = MagicMock()
    mixin.config = SimpleNamespace()
    return mixin


def test_add_watcher_message_hides_identifier_only_in_privacy_runtime() -> None:
    mixin = _watchers_mixin()

    off_result = mixin.add_watcher("TEST-1", "human01")
    assert "human01" in off_result["message"]
    assert off_result["user"] == "human01"

    token = begin_identity_privacy_runtime()
    try:
        protected = mixin.add_watcher("TEST-1", "human01")
    finally:
        reset_identity_privacy_runtime(token)

    assert "human01" not in protected["message"]
    assert "<redacted>" in protected["message"]
    # The typed login is not echoed: the privacy filter would answer it with
    # that person's alias.
    assert "user" not in protected


def test_remove_watcher_message_hides_identifier_in_privacy_runtime() -> None:
    mixin = _watchers_mixin()
    token = begin_identity_privacy_runtime()
    try:
        protected = mixin.remove_watcher(
            "TEST-1",
            account_id="CANARY-ACCOUNT-ID",
        )
    finally:
        reset_identity_privacy_runtime(token)

    assert "CANARY" not in protected["message"]
    assert "user" not in protected


def _customer_request_mixin(post: MagicMock) -> Any:
    from mcp_atlassian_with_bitbucket_and_privacy.jira.customer_requests import (
        CustomerRequestsMixin,
    )

    mixin = object.__new__(CustomerRequestsMixin)
    mixin.jira = MagicMock()
    mixin.jira.default_headers = {"Accept": "application/json"}
    mixin.jira.get = MagicMock(return_value={"requestTypeFields": []})
    mixin.jira.post = post
    mixin.config = SimpleNamespace(is_cloud=False, url="https://jira.example")
    return mixin


def _on_behalf_rejected() -> HTTPError:
    response = MagicMock()
    response.status_code = 400
    response.text = "raiseOnBehalfOf rejected"
    response.json.return_value = {
        "errors": {"raiseOnBehalfOf": "Unknown user"},
        "errorMessages": [],
    }
    return HTTPError(response=response)


def _privacy_server(tools: dict[str, Any]) -> FastMCP:
    server = FastMCP("jira-typed-logins")
    install_identity_privacy(
        server,
        config=IdentityPrivacyConfig(
            mode=PrivacyMode.PSEUDONYMIZE,
            policy=IdentityPolicy.from_mapping({"internal_logins": ["human01"]}),
            pseudonym_key=b"k" * 32,
            correlation_domain="test-deployment",
            alias_roundtrip_enabled=True,
        ),
    )
    for name, function in tools.items():
        server.tool(name=name)(function)
    return server


@pytest.mark.security_regression
@pytest.mark.anyio
@pytest.mark.parametrize("fallback", [False, True])
async def test_typed_logins_are_not_answered_with_their_alias(
    fallback: bool,
) -> None:
    watchers = _watchers_mixin()
    created = {"issueId": "10011", "issueKey": "SUP-1"}
    post = MagicMock(
        side_effect=[_on_behalf_rejected(), created] if fallback else [created]
    )
    requests = _customer_request_mixin(post)

    async def jira_add_watcher(issue_key: str, user_identifier: str) -> str:
        return json.dumps(watchers.add_watcher(issue_key, user_identifier))

    async def jira_remove_watcher(issue_key: str, username: str) -> str:
        return json.dumps(watchers.remove_watcher(issue_key, username=username))

    async def jira_create_customer_request(
        raise_on_behalf_of: str, request_participants: list[str]
    ) -> str:
        result = requests.create_customer_request(
            service_desk_id="4",
            request_type_id="23",
            request_field_values={"summary": "s"},
            raise_on_behalf_of=raise_on_behalf_of,
            request_participants=request_participants,
            strict_on_behalf=False,
        )
        return json.dumps(result.to_simplified_dict())

    server = _privacy_server(
        {
            "jira_add_watcher": jira_add_watcher,
            "jira_remove_watcher": jira_remove_watcher,
            "jira_create_customer_request": jira_create_customer_request,
        }
    )

    results = [
        await server.call_tool(
            "jira_add_watcher", {"issue_key": "TEST-1", "user_identifier": "human01"}
        ),
        await server.call_tool(
            "jira_remove_watcher", {"issue_key": "TEST-1", "username": "janedoe"}
        ),
        await server.call_tool(
            "jira_create_customer_request",
            {
                "raise_on_behalf_of": "human01",
                "request_participants": ["janedoe", "jsmith"],
            },
        ),
    ]

    for result in results:
        text = result.content[0].text
        assert "pid:" not in text
        for key in ("user", "on_behalf_user", "request_participants"):
            assert f'"{key}"' not in text
    watchers.jira.issue_add_watcher.assert_called_once_with("TEST-1", "human01")
    assert post.call_args_list[0].kwargs["data"]["raiseOnBehalfOf"] == "human01"
    assert post.call_count == (2 if fallback else 1)


def test_customer_request_echoes_people_without_privacy() -> None:
    created = {"issueId": "10011", "issueKey": "SUP-1"}
    requests = _customer_request_mixin(MagicMock(return_value=created))

    result = requests.create_customer_request(
        service_desk_id="4",
        request_type_id="23",
        request_field_values={"summary": "s"},
        raise_on_behalf_of="human01",
        request_participants=["janedoe"],
    ).to_simplified_dict()

    assert result["on_behalf_user"] == "human01"
    assert result["request_participants"] == ["janedoe"]
