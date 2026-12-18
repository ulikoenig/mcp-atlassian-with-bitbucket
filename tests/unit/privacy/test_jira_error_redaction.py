"""Jira failure texts must not carry upstream text while privacy is on.

Tool wrappers and client methods catch an exception and put its text into a
successful result, a returned ``error`` field or a log line. Library errors
quote names, logins, internal hosts and proxy credentials, so every such text
goes through ``privacy_safe_exception_detail``. The source check covers every
Jira tool wrapper and client module, not a hand-kept list.

The log lines of the failure paths are checked more strictly: no exception
object, value derived from it or upstream answer, and no traceback unless it is
gated on ``error_details_redacted()``.
"""

import ast
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, Mock, patch

import pytest
import requests
from fastmcp import Client, FastMCP
from requests.exceptions import HTTPError

import mcp_atlassian_with_bitbucket_and_privacy as package
from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers import jira as jira_server
from mcp_atlassian_with_bitbucket_and_privacy.utils import date as date_utils
from mcp_atlassian_with_bitbucket_and_privacy.utils import logging as log_utils
from mcp_atlassian_with_bitbucket_and_privacy.utils.date import parse_date
from mcp_atlassian_with_bitbucket_and_privacy.utils.media import (
    fetch_and_encode_attachment,
)
from tests.utils.fastmcp_tools import register_renamed
from tests.utils.log_capture import debug_logs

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


# The failure-path log lines of these modules run inside a tool call: the Jira,
# Confluence and Bitbucket clients, the servers and the shared utilities.
# Startup, shutdown, OAuth and ASGI code runs before the privacy runtime of a
# call is set, where the gate never holds; settings read at import time carry
# operator configuration only. The privacy package is the redaction itself.
_UNGATED_FILES = {
    _ROOT / "servers" / "main.py",
    _ROOT / "servers" / "oauth_proxy.py",
    _ROOT / "utils" / "env.py",
    _ROOT / "utils" / "lifecycle.py",
    _ROOT / "utils" / "oauth.py",
    _ROOT / "utils" / "oauth_setup.py",
}
_LOGGED_FILES = sorted(
    {
        path
        for folder in (
            "jira",
            "confluence",
            "bitbucket",
            "servers",
            "utils",
            "preprocessing",
        )
        for path in (_ROOT / folder).glob("*.py")
    }
    - _UNGATED_FILES
)
_LOG_METHODS = {"debug", "info", "warning", "error", "critical", "exception", "log"}
# Helpers that reduce an exception or answer to what may be logged.
_SAFE_CALLS = {
    "privacy_safe_exception_detail",
    "privacy_safe_http_error_body",
    "privacy_safe_jira_error_reason",
    "privacy_safe_value",
    "_request_error_texts",
    "format_rate_limit_error",
    "type",
    "isinstance",
    "len",
}
_SAFE_ATTRIBUTES = {"status_code", "__name__", "max_bytes", "bytes_read"}
_EXCEPTION_TYPES = ("Exception", "Error")
_GATE = "error_details_redacted"


def _is_gate_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call) or node.args or node.keywords:
        return False
    func = node.func
    return (isinstance(func, ast.Name) and func.id == _GATE) or (
        isinstance(func, ast.Attribute) and func.attr == _GATE
    )


def _gate_polarity(test: ast.AST) -> str | None:
    """Return when ``test`` holds: ``"redacted"``, ``"plain"`` or unknown.

    Only ``error_details_redacted()`` and its plain negation count. Any other
    test that merely mentions the gate gives no guarantee for either branch.
    """
    if _is_gate_call(test):
        return "redacted"
    if (
        isinstance(test, ast.UnaryOp)
        and isinstance(test.op, ast.Not)
        and _is_gate_call(test.operand)
    ):
        return "plain"
    return None


def _uses(node: ast.AST, tainted: set[str]) -> bool:
    """Return whether ``node`` reads a tainted name other than through a helper."""
    if isinstance(node, ast.Call):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
        if name in _SAFE_CALLS:
            return False
        if (
            name == "getattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and node.args[1].value in _SAFE_ATTRIBUTES
        ):
            return False
    if isinstance(node, ast.Attribute) and node.attr in _SAFE_ATTRIBUTES:
        return False
    if isinstance(node, ast.IfExp):
        # The test reads the error only to decide. On the gate, only the
        # branch taken while redaction is active must be free of it.
        polarity = _gate_polarity(node.test)
        if polarity == "redacted":
            return _uses(node.body, tainted)
        if polarity == "plain":
            return _uses(node.orelse, tainted)
        return _uses(node.body, tainted) or _uses(node.orelse, tainted)
    if isinstance(node, ast.Name):
        return node.id in tainted
    return any(_uses(child, tainted) for child in ast.iter_child_nodes(node))


def _taint(scope: ast.AST, roots: set[str]) -> set[str]:
    """Add the names assigned from a tainted value to ``roots``."""
    tainted = set(roots)
    for _ in range(3):
        for node in ast.walk(scope):
            if isinstance(node, ast.Assign) and _uses(node.value, tainted):
                tainted.update(
                    name.id
                    for target in node.targets
                    for name in ast.walk(target)
                    if isinstance(name, ast.Name)
                )
    return tainted


def _is_log_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _LOG_METHODS
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in {"logger", "logging"}
    )


def _exception_scopes(tree: ast.AST) -> Iterator[tuple[ast.AST, set[str]]]:
    """Yield exception handlers and helpers that receive an exception."""
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            yield node, {node.name} if node.name else set()
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            arguments = node.args.args + node.args.kwonlyargs
            roots = {
                argument.arg
                for argument in arguments
                if argument.annotation is not None
                and any(
                    word in ast.unparse(argument.annotation)
                    for word in _EXCEPTION_TYPES
                )
            }
            if roots:
                yield node, roots


def _log_offenders(paths: list[Path]) -> list[str]:
    found: set[str] = set()
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        parents = {
            id(child): parent
            for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }

        def gated(node: ast.AST) -> bool:
            """Return whether ``node`` runs only while redaction is off."""
            child = node
            parent = parents.get(id(child))  # noqa: B023 - used in this pass
            while parent is not None:
                if isinstance(parent, ast.If):
                    polarity = _gate_polarity(parent.test)
                    in_body = any(statement is child for statement in parent.body)
                    in_orelse = any(statement is child for statement in parent.orelse)
                    if (polarity == "plain" and in_body) or (
                        polarity == "redacted" and in_orelse
                    ):
                        return True
                child = parent
                parent = parents.get(id(child))  # noqa: B023
            return False

        for scope, roots in _exception_scopes(tree):
            tainted = _taint(scope, roots)
            for call in ast.walk(scope):
                if not _is_log_call(call) or gated(call):
                    continue
                assert isinstance(call, ast.Call)
                assert isinstance(call.func, ast.Attribute)
                traceback = call.func.attr == "exception" or any(
                    keyword.arg == "exc_info"
                    and not (
                        isinstance(keyword.value, ast.Constant)
                        and not keyword.value.value
                    )
                    and _gate_polarity(keyword.value) != "plain"
                    for keyword in call.keywords
                )
                detail = any(_uses(argument, tainted) for argument in call.args) or any(
                    keyword.arg != "exc_info" and _uses(keyword.value, tainted)
                    for keyword in call.keywords
                )
                if traceback or detail:
                    found.add(f"{path.name}:{call.lineno}")
    return sorted(found)


def test_the_log_scan_sees_the_failure_paths() -> None:
    calls = 0
    for path in _LOGGED_FILES:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for scope, _roots in _exception_scopes(tree):
            calls += sum(_is_log_call(node) for node in ast.walk(scope))
    assert calls > 300


@pytest.mark.parametrize(
    "source",
    [
        "try:\n    f()\nexcept Exception as e:\n    logger.error('x %s', e)\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    logger.error(f'x {e.response.content}')\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    text = str(e)\n    logger.warning('x %s', text)\n",
        "try:\n    f()\nexcept Exception:\n    logger.error('x', exc_info=True)\n",
        "try:\n    f()\nexcept Exception:\n    logger.exception('x')\n",
        "def h(exception: Exception) -> None:\n"
        "    detail = str(exception)\n    logger.error(f'x {detail}')\n",
        # Gates of the wrong polarity log the raw text exactly while redacting.
        "try:\n    f()\nexcept Exception as e:\n"
        "    logger.error('x %s', e if error_details_redacted() else 'y')\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    if error_details_redacted():\n        logger.error('x %s', e)\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    if not error_details_redacted():\n        pass\n"
        "    else:\n        logger.error('x %s', e)\n",
        "try:\n    f()\nexcept Exception:\n"
        "    logger.error('x', exc_info=error_details_redacted())\n",
        "try:\n    f()\nexcept Exception:\n"
        "    if error_details_redacted():\n        logger.exception('x')\n",
        # A test that only mentions the gate guarantees neither branch.
        "try:\n    f()\nexcept Exception as e:\n"
        "    if error_details_redacted() or f():\n        pass\n"
        "    else:\n        logger.error('x %s', e)\n",
    ],
    ids=[
        "positional",
        "body",
        "derived",
        "exc-info",
        "exception",
        "helper",
        "inverted-choice",
        "inverted-block",
        "inverted-else",
        "inverted-exc-info",
        "inverted-exception",
        "mixed-test",
    ],
)
def test_the_log_scan_reports_each_raw_form(source: str, tmp_path: Path) -> None:
    path = tmp_path / "sample.py"
    path.write_text(source, encoding="utf-8")
    assert len(_log_offenders([path])) == 1


@pytest.mark.parametrize(
    "source",
    [
        "try:\n    f()\nexcept Exception as e:\n"
        "    logger.error('x %s', privacy_safe_exception_detail(e))\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    logger.error('x', exc_info=not error_details_redacted())\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    logger.error('x %s', privacy_safe_http_error_body(e))\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    logger.error('x %s', type(e).__name__ if error_details_redacted() else e)\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    logger.error('x %s', e if not error_details_redacted() else 'y')\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    if not error_details_redacted():\n        logger.exception('x %s', e)\n",
        "try:\n    f()\nexcept Exception as e:\n"
        "    if error_details_redacted():\n        logger.error('x')\n"
        "    else:\n        logger.error('x %s', e)\n",
    ],
)
def test_the_log_scan_accepts_reduced_forms(source: str, tmp_path: Path) -> None:
    path = tmp_path / "sample.py"
    path.write_text(source, encoding="utf-8")
    assert _log_offenders([path]) == []


def test_no_failure_log_line_carries_the_raw_error() -> None:
    assert _log_offenders(_LOGGED_FILES) == []


def test_the_log_scan_covers_the_shared_modules() -> None:
    folders = {path.parent.name for path in _LOGGED_FILES}
    assert {"jira", "confluence", "bitbucket", "servers", "utils"} <= folders
    assert _ROOT / "utils" / "date.py" in _LOGGED_FILES
    assert _ROOT / "bitbucket" / "client.py" in _LOGGED_FILES


def _utility_failures(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, Any]]:
    """Return shared utility failure paths, each failing with the canary."""

    def fail(_url: str) -> bytes:
        raise RuntimeError(_CANARY)

    def overflow(date_str: str) -> None:
        raise OverflowError(_CANARY)

    def overflowing_date() -> None:
        monkeypatch.setattr(date_utils.dateutil.parser, "parse", overflow)
        parse_date("9999-12-31")

    return [
        ("date string", lambda: parse_date(f"not a date {_CANARY}")),
        ("overflow", overflowing_date),
        (
            "attachment",
            lambda: fetch_and_encode_attachment(fail, "https://example.test/a", "a"),
        ),
    ]


@pytest.mark.parametrize("redact", [True, False], ids=["redacted", "plain"])
@pytest.mark.parametrize("name", ["date string", "overflow", "attachment"])
def test_shared_utility_failure_logs_follow_the_gate(
    name: str,
    *,
    redact: bool,
    privacy_runtime: None,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if redact:
        monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
    else:
        monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", "false")
    call = dict(_utility_failures(monkeypatch))[name]
    with debug_logs(caplog):
        try:
            call()
        except ValueError:
            pass

    assert caplog.records, name
    assert (_CANARY in caplog.text) is not redact


_LOGGER = "mcp-atlassian-with-bitbucket-and-privacy"


def _canary_http_error() -> HTTPError:
    response = Mock(spec=requests.Response)
    response.status_code = 400
    response.text = f'{{"errorMessages": ["User {_CANARY} cannot be assigned"]}}'
    response.content = response.text.encode()
    response.headers = {}
    response.json.return_value = {
        "errorMessages": [f"User {_CANARY} cannot be assigned"]
    }
    return HTTPError(f"400 Client Error: {_CANARY}", response=response)


@pytest.fixture
def privacy_runtime() -> Iterator[None]:
    token = begin_identity_privacy_runtime()
    try:
        yield
    finally:
        reset_identity_privacy_runtime(token)


def _failing_paths(fetcher: JiraFetcher) -> list[tuple[str, Any]]:
    """Return a call per listed failure path, each failing with the canary."""
    error = _canary_http_error()
    fetcher.jira.get_all_agile_boards.side_effect = error
    fetcher.jira.get_all_sprints_from_board.side_effect = error
    fetcher.jira.update_partially_sprint.side_effect = error
    fetcher.jira.create_sprint.side_effect = error
    fetcher.jira.get_issues_for_board.side_effect = error
    fetcher.jira.get.side_effect = RuntimeError(_CANARY)
    fetcher.jira.user.side_effect = RuntimeError(_CANARY)
    fetcher.jira.myself.side_effect = RuntimeError(_CANARY)
    return [
        ("boards", lambda: fetcher.get_all_agile_boards()),
        ("sprints", lambda: fetcher.get_all_sprints_from_board("1")),
        (
            "sprint update",
            lambda: fetcher.update_sprint("1", "n", None, None, None, None),
        ),
        (
            "sprint create",
            lambda: fetcher.create_sprint(
                "1", "n", "2999-01-01T00:00:00+00:00", "2999-01-14T00:00:00+00:00"
            ),
        ),
        ("board search", lambda: fetcher.get_board_issues("1", "project = A")),
        ("create error", lambda: fetcher._handle_create_issue_error(error, "Epic")),
        ("link types", lambda: fetcher.get_issue_link_types()),
        ("user search", lambda: fetcher.search_assignable_users("q", project_key="A")),
        ("profile", lambda: fetcher.get_user_profile_by_identifier("someone")),
        ("current user", lambda: fetcher.get_current_user_profile()),
    ]


@pytest.mark.parametrize(
    "name",
    [
        "boards",
        "sprints",
        "sprint update",
        "sprint create",
        "board search",
        "create error",
        "link types",
        "user search",
        "profile",
        "current user",
    ],
)
def test_jira_failure_paths_log_no_upstream_text_under_privacy(
    name: str,
    privacy_runtime: None,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
    fetcher = _fetcher()
    call = dict(_failing_paths(fetcher))[name]
    with debug_logs(caplog):
        try:
            call()
        except Exception:  # noqa: BLE001, S110 - only the log is checked
            pass

    assert caplog.records, name
    assert _CANARY not in caplog.text
    assert not any(record.exc_info for record in caplog.records)


def test_jira_failure_paths_keep_the_detail_with_redaction_off(
    privacy_runtime: None,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", "false")
    fetcher = _fetcher()
    calls = dict(_failing_paths(fetcher))
    with debug_logs(caplog):
        calls["boards"]()
        with pytest.raises(Exception):  # noqa: B017 - the wrapper's type
            calls["link types"]()

    assert _CANARY in caplog.text
    assert any(record.exc_text for record in caplog.records)


def _privacy_config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


async def _call_jira_tool(tool: str, arguments: dict[str, Any], fetcher: Any) -> Any:
    server = FastMCP("jira-log-redaction")
    install_identity_privacy(server, config=_privacy_config())
    register_renamed(server, getattr(jira_server, tool), f"jira_{tool}")

    async def _get_fetcher(_ctx: Any) -> Any:
        return fetcher

    with patch.object(jira_server, "get_jira_fetcher", _get_fetcher):
        async with Client(server) as client:
            return await client.call_tool(
                f"jira_{tool}", arguments, raise_on_error=False
            )


@pytest.mark.anyio
@pytest.mark.parametrize("redact", [True, False], ids=["redacted", "details"])
async def test_assign_tool_log_has_no_traceback_under_privacy(
    redact: bool,  # noqa: FBT001
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if redact:
        monkeypatch.delenv("IDENTITY_PRIVACY_REDACT_ERRORS", raising=False)
    else:
        monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", "false")
    fetcher = MagicMock()
    fetcher.config.is_cloud = False
    fetcher.config.url = "https://jira.example.test"
    fetcher.assign_issue.side_effect = ValueError(
        f"Could not find account ID for user: {_CANARY}"
    )

    with debug_logs(caplog):
        result = await _call_jira_tool(
            "assign_issue", {"issue_key": "PROJ-1", "assignee": "someone"}, fetcher
        )

    assert result.is_error
    assert "Error assigning issue PROJ-1" in caplog.text
    assert (_CANARY in caplog.text) is not redact
    assert any(record.exc_text for record in caplog.records) is not redact


def test_a_failing_log_record_guard_withholds_the_record(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(record: logging.LogRecord) -> None:
        raise RuntimeError("guard failed")

    monkeypatch.setattr(log_utils, "_record_guards", [broken])
    log_utils.install_userinfo_scrub_record_factory()
    logger = logging.getLogger("tests.privacy.guard")
    with caplog.at_level(logging.WARNING, logger="tests.privacy.guard"):
        try:
            raise ValueError("Max Mustermann")
        except ValueError:
            logger.warning("lookup of %s failed", "jdoe", exc_info=True)

    assert "Log message withheld" in caplog.text
    assert "jdoe" not in caplog.text
    assert "Max Mustermann" not in caplog.text
