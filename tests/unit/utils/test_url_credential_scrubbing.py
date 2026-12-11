"""Proxy URL credentials must not reach logs or tool errors anywhere.

``requests`` echoes a malformed proxy URL verbatim (``InvalidURL: Failed to
parse: http://userinfo@[bad``), and the sensitive-config log line used to
show the first and last four characters of the URL. Both are checked at the
central funnels: the log line, the log handler, the exception detail and the
tool-error boundary.
"""

from __future__ import annotations

import io
import logging
from typing import Any

import pytest
import requests
from fastmcp.exceptions import ToolError

from mcp_atlassian_with_bitbucket_and_privacy.privacy import runtime
from mcp_atlassian_with_bitbucket_and_privacy.utils.decorators import (
    handle_atlassian_api_errors,
    handle_tool_errors,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.logging import (
    log_config_param,
    setup_logging,
)

_SECRETS = ("hunter2", "proxyuser", "sEcReT#pw", "u:p")
_PROXY_PW = "s3cret" + "pw"
_PROXY_URLS = (
    "http://proxyuser:" + "hunter2@proxy.example.com:3128",
    "socks5://proxyuser:" + "hunter2@proxy.example.com:1080",
    "http://u:" + "p@h",
    "http://x:" + "pw12@h",
    "http://proxyuser:" + "sEcReT#pw@proxy.example.com:3128",
    "http://proxyuser@proxy.example.com:3128",
)
_LEAKING_ERROR = "".join(
    [
        "Failed to parse: http://proxyuser:",
        "hunter2@[bad and https://proxyuser:",
        "hunter2@proxy.example.com:3128/x",
    ]
)


def _assert_clean(text: str) -> None:
    for secret in _SECRETS:
        assert secret not in text, secret


@pytest.mark.parametrize("proxy_url", _PROXY_URLS)
def test_sensitive_config_log_never_shows_userinfo(
    proxy_url: str, caplog: pytest.LogCaptureFixture
) -> None:
    logger = logging.getLogger("test-proxy-config-log")
    with caplog.at_level(logging.INFO, logger=logger.name):
        log_config_param(logger, "Jira", "HTTP_PROXY", proxy_url, sensitive=True)

    _assert_clean(caplog.text)
    # Userinfo is always followed by an at sign: none may be left.
    assert "@" not in caplog.text


def test_sensitive_config_log_keeps_scheme_and_host() -> None:
    logger = logging.getLogger("test-proxy-config-log-host")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        log_config_param(
            logger,
            "Jira",
            "HTTPS_PROXY",
            "http://proxyuser:" + "hunter2@proxy.example.com:3128",
            sensitive=True,
        )
    finally:
        logger.removeHandler(handler)

    assert stream.getvalue().strip() == (
        "Jira HTTPS_PROXY: http://proxy.example.com:3128"
    )


def test_sensitive_config_log_still_masks_plain_secrets() -> None:
    logger = logging.getLogger("test-proxy-config-log-plain")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        log_config_param(
            logger, "Jira", "API Token", "abcdefghijklmnop", sensitive=True
        )
    finally:
        logger.removeHandler(handler)

    assert stream.getvalue().strip() == "Jira API Token: abcd********mnop"


def test_log_handler_scrubs_userinfo_in_messages_and_tracebacks() -> None:
    stream = io.StringIO()
    root = logging.getLogger()
    saved_handlers = root.handlers[:]
    saved_level = root.level
    try:
        setup_logging(logging.DEBUG, stream)
        logger = logging.getLogger("some.library")
        logger.error("proxy %s failed", "http://proxyuser:" + "hunter2@proxy.example:1")
        try:
            raise requests.exceptions.InvalidURL(_LEAKING_ERROR)
        except requests.exceptions.InvalidURL:
            logger.exception("request failed: %s", _LEAKING_ERROR)
    finally:
        for handler in root.handlers[:]:
            root.removeHandler(handler)
        for handler in saved_handlers:
            root.addHandler(handler)
        root.setLevel(saved_level)

    output = stream.getvalue()
    _assert_clean(output)
    assert "proxy.example" in output
    assert "Traceback" in output


@pytest.mark.parametrize("redacted", [False, True])
def test_exception_detail_scrubs_userinfo(
    monkeypatch: pytest.MonkeyPatch, *, redacted: bool
) -> None:
    monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
    error = requests.exceptions.InvalidURL(_LEAKING_ERROR)
    token = runtime.begin_identity_privacy_runtime() if redacted else None
    try:
        detail = runtime.privacy_safe_exception_detail(error)
    finally:
        if token is not None:
            runtime.reset_identity_privacy_runtime(token)

    _assert_clean(detail)


@pytest.mark.anyio
async def test_tool_error_boundary_scrubs_userinfo() -> None:
    @handle_tool_errors
    async def tool() -> Any:
        raise requests.exceptions.InvalidURL(_LEAKING_ERROR)

    with pytest.raises(ToolError) as excinfo:
        await tool()

    _assert_clean(str(excinfo.value))


@pytest.mark.anyio
async def test_tool_error_boundary_log_is_scrubbed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    @handle_tool_errors
    async def tool() -> Any:
        raise requests.exceptions.InvalidURL(_LEAKING_ERROR)

    with caplog.at_level(logging.DEBUG), pytest.raises(ToolError):
        await tool()

    _assert_clean(caplog.text)
    for record in caplog.records:
        _assert_clean(record.getMessage())
        assert record.exc_info is None


def test_api_error_decorator_messages_and_logs_are_scrubbed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    class Client:
        @handle_atlassian_api_errors("Jira API")
        def call(self) -> None:
            raise requests.exceptions.InvalidURL(_LEAKING_ERROR)

    with caplog.at_level(logging.DEBUG), pytest.raises(ValueError) as excinfo:
        Client().call()

    _assert_clean(str(excinfo.value))
    _assert_clean(caplog.text)


@pytest.mark.parametrize(
    "text",
    [
        "Failed to parse: http://user:pa/ss@proxy.example:3128",
        "Failed to parse: http://user:" + "p@ss@proxy.example:3128",
        "x=https://user:" + "pw@host/a/b?c=d and y=socks5://u2:" + "pw2@host2:1080",
    ],
)
def test_scrub_removes_userinfo_with_unencoded_separators(text: str) -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.utils.url_redaction import (
        scrub_url_userinfo,
    )

    scrubbed = scrub_url_userinfo(text)

    for secret in ("pa/ss", "user:", "p@ss", "pw", "u2", "ss@"):
        assert secret not in scrubbed, secret
    assert "<redacted>@" in scrubbed
    assert scrub_url_userinfo(scrubbed) == scrubbed


@pytest.mark.parametrize(
    "text",
    ["a" * 200_000, "a://" * 50_000, "a://" * 50_000 + "@", "x@" * 100_000],
    ids=["scheme-chars", "repeated-separator", "repeated-separator-at", "at-signs"],
)
def test_scrub_is_linear_in_the_text_size(text: str) -> None:
    import time

    from mcp_atlassian_with_bitbucket_and_privacy.utils.url_redaction import (
        scrub_url_userinfo,
    )

    started = time.monotonic()
    scrub_url_userinfo(text)

    assert time.monotonic() - started < 2.0


def test_scrub_leaves_text_without_userinfo_untouched() -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.utils.url_redaction import (
        scrub_url_userinfo,
    )

    text = "GET https://jira.example.com/rest/api/2/issue/X-1 failed: timeout"

    assert scrub_url_userinfo(text) == text


def test_non_propagating_logger_with_its_own_handler_is_scrubbed() -> None:
    """A logger outside the root handler still prints no proxy password."""
    import io
    import logging

    from mcp_atlassian_with_bitbucket_and_privacy.utils.logging import (
        install_userinfo_scrub_record_factory,
    )

    previous = logging.getLogRecordFactory()
    install_userinfo_scrub_record_factory()
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("test.nonpropagating.scrub")
    logger.propagate = False
    logger.addHandler(handler)
    try:
        try:
            raise RuntimeError(
                f"proxy http://user:{_PROXY_PW}@proxy.example:8080 failed"
            )
        except RuntimeError:
            logger.exception(f"call to http://user:{_PROXY_PW}@proxy.example failed")
    finally:
        logger.removeHandler(handler)
        logging.setLogRecordFactory(previous)

    output = stream.getvalue()
    assert _PROXY_PW not in output
    assert "proxy.example" in output
