"""Capture the log records of every logger at DEBUG."""

import logging
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager

import pytest

# setup_logging pins these loggers to the configured level, so lowering the
# root level alone does not let their DEBUG and INFO records through.
_PINNED = (
    "mcp-atlassian-with-bitbucket-and-privacy",
    "mcp-atlassian",
    "mcp-jira",
    "mcp-confluence",
    "httpx",
    "httpcore",
    "urllib3",
)


@contextmanager
def debug_logs(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """Capture records of all levels from the root and the pinned loggers."""
    with ExitStack() as stack:
        stack.enter_context(caplog.at_level(logging.DEBUG))
        for name in _PINNED:
            stack.enter_context(caplog.at_level(logging.DEBUG, logger=name))
        yield
