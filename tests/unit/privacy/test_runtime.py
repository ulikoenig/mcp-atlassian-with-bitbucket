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
from mcp_atlassian_with_bitbucket_and_privacy.privacy.middleware import (
    _jira_messages,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    _jira_error_messages,
    error_details_redacted,
    privacy_safe_jira_error_reason,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.upstream_errors import (
    MAX_BODY_BYTES,
    MAX_ITEMS,
    MAX_TEXT,
    UnmatchedText,
    begin_unmatched_scope,
    bounded_error_text,
    note_unmatched,
    reset_unmatched_scope,
    take_unmatched,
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


def test_an_oversized_jira_message_is_bounded_on_the_read_back_route(
    privacy_active: None,
) -> None:
    """A long message without template is cut before matching and recording."""
    token = begin_unmatched_scope()
    try:
        long_message = "word " * 2_000
        error = _jira_http_error(400, _json({"errorMessages": [long_message]}))
        assert privacy_safe_jira_error_reason(error) == "HTTP 400: <redacted>"
        pending = take_unmatched()
    finally:
        reset_unmatched_scope(token)
    assert len(pending) == 1
    assert MAX_TEXT - 6 <= len(pending[0][0].text) <= MAX_TEXT
    assert pending[0][0].text.endswith("…")


def test_an_oversized_jira_error_body_is_not_read(privacy_active: None) -> None:
    token = begin_unmatched_scope()
    try:
        body = _json({"errorMessages": ["x" * MAX_BODY_BYTES]})
        error = _jira_http_error(400, body)
        assert privacy_safe_jira_error_reason(error) == "HTTP 400"
        assert take_unmatched() == []
    finally:
        reset_unmatched_scope(token)


def test_at_most_the_item_limit_of_jira_messages_is_read() -> None:
    payload = {
        "errorMessages": [f"message {n}" for n in range(500)],
        "errors": {f"f{n}": f"text {n}" for n in range(500)},
    }
    response = _jira_http_error(400, _json(payload)).response
    assert len(_jira_error_messages(response)) == 2 * MAX_ITEMS


def test_a_noted_text_is_bounded_on_every_route() -> None:
    token = begin_unmatched_scope()
    try:
        note_unmatched(UnmatchedText(kind="message", text="b" * 10_000), 400)
        (item, status), *_ = take_unmatched()
    finally:
        reset_unmatched_scope(token)
    assert status == 400
    assert item.text == "…"


def test_a_cut_text_drops_the_word_the_cut_runs_through() -> None:
    """The rest of a cut mail address would escape the identifier rules."""
    text = "x " * 240 + "max.mustermann@example.com was rejected"
    cut = bounded_error_text(text)
    assert cut == "x " * 240 + "…"
    assert "max" not in cut
    whole_word = "y" * (MAX_TEXT - 1) + " rest"
    assert bounded_error_text(whole_word) == "y" * (MAX_TEXT - 1) + "…"
    assert bounded_error_text("y" * MAX_TEXT + " rest") == "…"
    assert bounded_error_text("z" * (MAX_TEXT - 2) + "  rest") == (
        "z" * (MAX_TEXT - 2) + " …"
    )


def test_the_middleware_jira_message_routes_are_bounded() -> None:
    """Create validation and JQL details read the answer like the main path."""
    payload = {
        "errorMessages": ["word " * 200] * 30,
        "errors": {f"f{n}": "text" for n in range(500)},
    }
    messages = _jira_messages(_jira_http_error(400, _json(payload)))
    assert messages is not None
    assert len(messages) == 2 * MAX_ITEMS
    assert all(len(str(message)) <= MAX_TEXT for message in messages)
    oversized = _json({"errorMessages": ["x" * MAX_BODY_BYTES]})
    assert _jira_messages(_jira_http_error(400, oversized)) is None
