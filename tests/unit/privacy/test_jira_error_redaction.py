"""Jira failure texts must not carry upstream text while privacy is on.

Tool wrappers and client methods catch an exception and put its text into a
successful result, a returned ``error`` field or a log line. Library errors
quote names, logins, internal hosts and proxy credentials, so every such text
goes through ``privacy_safe_exception_detail``. The source check covers every
Jira tool wrapper and client module, not a hand-kept list.
"""

import ast
from pathlib import Path
from unittest.mock import MagicMock

import pytest

import mcp_atlassian_with_bitbucket_and_privacy as package
from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)

_ROOT = Path(package.__file__).parent
_FILES = sorted((_ROOT / "jira").glob("*.py")) + [_ROOT / "servers" / "jira.py"]
_CANARY = "UPSTREAM-SECRET-3f9a-alice.example.corp"
# Parsing a caller's own argument echoes the caller's text, not an upstream's.
_PARSE_ERRORS = ("JSONDecodeError", "binascii", "ValidationError")


def _offenders() -> list[str]:
    found: list[str] = []
    for path in _FILES:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for handler in ast.walk(tree):
            if not isinstance(handler, ast.ExceptHandler) or not handler.name:
                continue
            caught = ast.unparse(handler.type) if handler.type else ""
            if any(word in caught for word in _PARSE_ERRORS):
                continue
            var = handler.name
            lowered = {
                id(node.value)
                for node in ast.walk(handler)
                if isinstance(node, ast.Attribute) and node.attr == "lower"
            }
            raised = {
                id(inner)
                for stmt in ast.walk(handler)
                if isinstance(stmt, ast.Raise)
                for inner in ast.walk(stmt)
            }
            compared = {
                id(inner)
                for stmt in ast.walk(handler)
                if isinstance(stmt, ast.Compare)
                for inner in ast.walk(stmt)
            }
            for node in ast.walk(handler):
                if id(node) in raised:
                    continue  # a raised error is reduced by the middleware
                if id(node) in compared:
                    continue  # a test of the text, not a use of it
                raw_str = (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "str"
                    and len(node.args) == 1
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id == var
                    and id(node) not in lowered
                )
                raw_fstring = (
                    isinstance(node, ast.FormattedValue)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == var
                )
                if raw_str or raw_fstring:
                    found.append(f"{path.name}:{node.lineno}")
    return found


def test_the_scan_sees_the_failure_handlers() -> None:
    handlers = sum(
        isinstance(node, ast.ExceptHandler)
        for path in _FILES
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
    )
    assert handlers > 150


def test_no_failure_path_uses_the_raw_exception_text() -> None:
    assert _offenders() == []


def _fetcher() -> JiraFetcher:
    fetcher = JiraFetcher(
        config=JiraConfig(
            url="https://jira.example.test",
            auth_type="pat",
            personal_token="t",
        )
    )
    fetcher.jira = MagicMock()
    return fetcher


@pytest.mark.parametrize("privacy", [True, False], ids=["privacy", "plain"])
def test_development_info_error_field_is_reduced_under_privacy(
    *, privacy: bool
) -> None:
    fetcher = _fetcher()
    fetcher.get_issue_development_info = MagicMock(  # type: ignore[method-assign]
        side_effect=RuntimeError(_CANARY)
    )
    token = begin_identity_privacy_runtime() if privacy else None
    try:
        results = fetcher.get_issues_development_info(["A-1"])
    finally:
        if token is not None:
            reset_identity_privacy_runtime(token)

    assert (_CANARY in results[0]["error"]) is (not privacy)


@pytest.mark.parametrize("privacy", [True, False], ids=["privacy", "plain"])
def test_attachment_upload_failure_is_reduced_under_privacy(
    *, privacy: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_ATLASSIAN_FILES_DIR", str(tmp_path))
    fetcher = _fetcher()
    fetcher.jira.add_attachment_object = MagicMock(side_effect=RuntimeError(_CANARY))
    fetcher.jira.add_attachment = MagicMock(side_effect=RuntimeError(_CANARY))
    fetcher.jira._session = MagicMock()
    fetcher.jira._session.post.side_effect = RuntimeError(_CANARY)
    attachment = tmp_path / "a.txt"
    attachment.write_text("x")
    token = begin_identity_privacy_runtime() if privacy else None
    try:
        result = fetcher.upload_attachment("A-1", str(attachment))
    finally:
        if token is not None:
            reset_identity_privacy_runtime(token)

    assert result["success"] is False
    assert (_CANARY in str(result)) is (not privacy)
