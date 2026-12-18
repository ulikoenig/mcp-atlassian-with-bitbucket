"""Logging utilities for MCP Atlassian with Bitbucket and Privacy.

This module provides enhanced logging capabilities for MCP Atlassian with Bitbucket and Privacy,
including level-dependent stream handling to route logs to the appropriate
output stream based on their level.
"""

import logging
import sys
import traceback
from collections.abc import Callable, Mapping
from typing import Any, TextIO

from .url_redaction import redact_url, scrub_url_userinfo


class UserinfoScrubFilter(logging.Filter):
    """Remove URL userinfo (``user:password@``) from every log record.

    Library messages and tracebacks echo proxy and PAC URLs verbatim, so this
    runs once on the handler instead of at each of the many log calls.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            return True  # the formatter reports the broken record itself
        scrubbed = scrub_url_userinfo(message)
        if scrubbed != message:
            record.msg = scrubbed
            record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = "".join(
                traceback.format_exception(*record.exc_info)
            ).rstrip("\n")
        if record.exc_text:
            record.exc_text = scrub_url_userinfo(record.exc_text)
        if record.stack_info:
            record.stack_info = scrub_url_userinfo(record.stack_info)
        return True


_SCRUBBING_FACTORY_MARK = "_userinfo_scrubbing"

_record_guards: list[Callable[[logging.LogRecord], None]] = []


def add_log_record_guard(guard: Callable[[logging.LogRecord], None]) -> None:
    """Run ``guard`` on every log record at creation, before the scrubbing.

    The identity privacy runtime registers here, so that this module needs no
    import of it. Adding the same guard again has no further effect.
    """
    if guard not in _record_guards:
        _record_guards.append(guard)


def error_details_redacted() -> bool:
    """Return whether log lines must leave out error and upstream text.

    The same gate as in the identity privacy runtime, for the utility modules
    that the runtime imports itself: it is looked up per call, which keeps the
    import order free of a cycle.
    """
    from ..privacy import runtime

    return runtime.error_details_redacted()


def _withhold_record(record: logging.LogRecord) -> None:
    """Keep only the logger, level and place of a record a guard failed on."""
    record.msg = "Log message withheld: the log record guard failed"
    record.args = None
    record.exc_info = None
    record.exc_text = None
    record.stack_info = None


def install_userinfo_scrub_record_factory() -> None:
    """Scrub URL userinfo from every record at creation, for all loggers.

    The handler filter only protects the root handler. A logger that does not
    propagate (the FastMCP and server loggers keep their own handlers) would
    still print an unhandled exception with a proxy URL and its password. The
    record factory runs for every logger and handler, so the message, the
    formatted traceback and the stack text are cleaned before any handler sees
    them. The guards added with ``add_log_record_guard`` run first. Calling it
    again has no further effect.
    """
    current = logging.getLogRecordFactory()
    if getattr(current, _SCRUBBING_FACTORY_MARK, False):
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = current(*args, **kwargs)
        for guard in _record_guards:
            try:
                guard(record)
            except Exception:  # noqa: BLE001 - never let a guard break logging
                _withhold_record(record)
        UserinfoScrubFilter().filter(record)
        return record

    setattr(factory, _SCRUBBING_FACTORY_MARK, True)
    logging.setLogRecordFactory(factory)


def setup_logging(
    level: int = logging.WARNING, stream: TextIO = sys.stderr
) -> logging.Logger:
    """
    Configure MCP-Atlassian logging with level-based stream routing.

    Args:
        level: The minimum logging level to display (default: WARNING)
        stream: The stream to write logs to (default: sys.stderr)

    Returns:
        The configured logger instance
    """
    install_userinfo_scrub_record_factory()
    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(level)

    # Remove existing handlers to prevent duplication
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    # Add the level-dependent handler
    handler = logging.StreamHandler(stream)
    formatter = logging.Formatter("%(levelname)s - %(name)s - %(message)s")
    handler.setFormatter(formatter)
    handler.addFilter(UserinfoScrubFilter())
    root_logger.addHandler(handler)

    # Configure specific loggers
    loggers = [
        "mcp-atlassian-with-bitbucket-and-privacy",
        "mcp.server",
        "mcp.server.lowlevel.server",
        "mcp-jira",
    ]

    for logger_name in loggers:
        logger = logging.getLogger(logger_name)
        logger.setLevel(level)

    # Return the application logger
    return logging.getLogger("mcp-atlassian-with-bitbucket-and-privacy")


def mask_sensitive(value: str | None, keep_chars: int = 4) -> str:
    """Masks sensitive strings for logging.

    Args:
        value: The string to mask
        keep_chars: Number of characters to keep visible at start and end

    Returns:
        Masked string with most characters replaced by asterisks
    """
    if not value:
        return "Not Provided"
    if len(value) <= keep_chars * 2:
        return "*" * len(value)
    start = value[:keep_chars]
    end = value[-keep_chars:]
    middle = "*" * (len(value) - keep_chars * 2)
    return f"{start}{middle}{end}"


# Standard request headers whose values carry no credentials. Every other
# header value is redacted, because custom and passthrough headers (for example
# X-Gateway-Secret) can hold secrets under any name.
_LOGGABLE_HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-length",
        "content-type",
        "user-agent",
        "x-atlassian-token",
        "x-experimentalapi",
    }
)
_AUTHORIZATION_HEADER_NAMES = frozenset({"authorization", "proxy-authorization"})
REDACTED_HEADER_VALUE = "<redacted>"


def get_masked_session_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Get session headers with sensitive values masked for safe logging.

    Header names are compared case-insensitively. Only a small allowlist of
    standard, non-credential headers keeps its value. Authorization headers keep
    their scheme (for example ``Bearer``) and every other value is redacted.

    Args:
        headers: Mapping of HTTP headers

    Returns:
        Dictionary with sensitive header values redacted
    """
    masked_headers: dict[str, str] = {}

    for key, value in headers.items():
        name = str(key).lower()
        if name in _LOGGABLE_HEADER_NAMES:
            masked_headers[key] = str(value)
        elif name in _AUTHORIZATION_HEADER_NAMES:
            scheme, _, credentials = str(value).partition(" ")
            if credentials and scheme.isalpha():
                masked_headers[key] = f"{scheme} {REDACTED_HEADER_VALUE}"
            else:
                masked_headers[key] = REDACTED_HEADER_VALUE
        else:
            masked_headers[key] = REDACTED_HEADER_VALUE

    return masked_headers


def log_config_param(
    logger: logging.Logger,
    service: str,
    param: str,
    value: str | None,
    sensitive: bool = False,
) -> None:
    """Logs a configuration parameter, masking if sensitive.

    Args:
        logger: The logger to use
        service: The service name (Jira or Confluence)
        param: The parameter name
        value: The parameter value
        sensitive: Whether the value should be masked. A URL keeps only its
            scheme, host, port and path (never its userinfo); any other
            value keeps its first and last characters.
    """
    if sensitive and value and "://" in value:
        display_value = redact_url(value)
    elif sensitive:
        display_value = mask_sensitive(value)
    else:
        display_value = value or "Not Provided"
    logger.info(f"{service} {param}: {display_value}")
