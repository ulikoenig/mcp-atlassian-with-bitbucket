"""Tests for privacy-safe runtime diagnostic helpers."""

import asyncio
import json
from collections.abc import Iterator
from typing import Any

import pytest
from requests import Response
from requests.exceptions import HTTPError

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    begin_identity_privacy_runtime,
    is_identity_privacy_runtime_active,
    privacy_safe_exception_detail,
    privacy_safe_value,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    error_details_redacted,
    privacy_safe_jira_error_reason,
)


def test_runtime_scope_redacts_values_and_exception_details() -> None:
    assert is_identity_privacy_runtime_active() is False


def test_runtime_scope_is_isolated_between_concurrent_tasks() -> None:
    async def protected_worker(started: asyncio.Event) -> bool:
        token = begin_identity_privacy_runtime()
        try:
            started.set()
            await asyncio.sleep(0)
            return is_identity_privacy_runtime_active()
        finally:
            reset_identity_privacy_runtime(token)

    async def unprotected_worker(started: asyncio.Event) -> bool:
        await started.wait()
        return is_identity_privacy_runtime_active()

    async def run() -> tuple[bool, bool]:
        started = asyncio.Event()
        protected, unprotected = await asyncio.gather(
            protected_worker(started),
            unprotected_worker(started),
        )
        return protected, unprotected

    assert asyncio.run(run()) == (True, False)
    assert is_identity_privacy_runtime_active() is False
    assert privacy_safe_value("CANARY") == "CANARY"
    assert privacy_safe_exception_detail(ValueError("CANARY")) == "CANARY"

    token = begin_identity_privacy_runtime()
    try:
        assert is_identity_privacy_runtime_active() is True
        assert privacy_safe_value("CANARY") == "<redacted>"
        assert privacy_safe_exception_detail(ValueError("CANARY")) == "ValueError"
    finally:
        reset_identity_privacy_runtime(token)

    assert is_identity_privacy_runtime_active() is False


def test_error_redaction_can_be_enabled_by_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert error_details_redacted() is False  # not inside a privacy runtime

    token = begin_identity_privacy_runtime()
    try:
        monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
        assert error_details_redacted() is True
        assert privacy_safe_exception_detail(ValueError("CANARY")) == "ValueError"
        monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", "false")
        assert error_details_redacted() is False
        assert privacy_safe_exception_detail(ValueError("CANARY")) == "CANARY"
    finally:
        reset_identity_privacy_runtime(token)


SCREEN_ERROR = (
    "Field 'customfield_10005' cannot be set. It is not on the appropriate "
    "screen, or unknown."
)


def _jira_http_error(status: int, content: bytes, text: str = "CANARY") -> HTTPError:
    response = Response()
    response.status_code = status
    response._content = content
    return HTTPError(text, response=response)


def _json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload).encode()


@pytest.fixture(params=[None, "false"], ids=["redacted", "diagnostic"])
def privacy_active(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """Inside identity privacy, with and without the diagnostic switch."""
    if request.param is None:
        monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
    else:
        monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", request.param)
    token = begin_identity_privacy_runtime()
    yield
    reset_identity_privacy_runtime(token)


def test_jira_error_reason_is_the_full_text_outside_identity_privacy() -> None:
    error = _jira_http_error(400, _json({"errorMessages": ["x"]}), "Jira text")
    assert privacy_safe_jira_error_reason(error) == "Jira text"


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (
            _json({"errorMessages": [], "errors": {"customfield_10005": SCREEN_ERROR}}),
            f"HTTP 400: customfield_10005: {SCREEN_ERROR}",
        ),
        (
            _json({"errorMessages": ["The issue type selected is invalid."]}),
            "HTTP 400: The issue type selected is invalid.",
        ),
        (
            _json({"errorMessages": ["CANARY-PERSON cannot be assigned"]}),
            "HTTP 400: <redacted>",
        ),
        (
            _json(
                {
                    "errorMessages": [
                        "Field 'CANARY-PERSON' cannot be set. It is not on the "
                        "appropriate screen, or unknown."
                    ]
                }
            ),
            "HTTP 400: Field '<redacted>' cannot be set. It is not on the "
            "appropriate screen, or unknown.",
        ),
        (
            _json({"errors": {"a": SCREEN_ERROR, "b": "CANARY-1", "c": "CANARY-2"}}),
            f"HTTP 400: a: {SCREEN_ERROR}; b: <redacted>; c: <redacted>",
        ),
        (b"CANARY", "HTTP 400"),
        (_json({}), "HTTP 400"),
    ],
)
@pytest.mark.usefixtures("privacy_active")
def test_jira_error_reason_keeps_only_identity_free_messages(
    content: bytes, expected: str
) -> None:
    assert privacy_safe_jira_error_reason(_jira_http_error(400, content)) == expected


@pytest.mark.usefixtures("privacy_active")
def test_jira_error_reason_finds_the_http_error_behind_a_wrapper() -> None:
    http_error = _jira_http_error(
        400, _json({"errors": {"customfield_10005": SCREEN_ERROR}})
    )
    wrapper = ValueError("Failed to update issue CANARY")
    wrapper.__cause__ = http_error

    assert (
        privacy_safe_jira_error_reason(wrapper)
        == f"HTTP 400: customfield_10005: {SCREEN_ERROR}"
    )
    assert privacy_safe_jira_error_reason(ValueError("CANARY")) == "ValueError"
