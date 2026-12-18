"""Upstream error texts without template: record, evaluate, check."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
from click.testing import CliRunner
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from requests import Response
from requests.exceptions import HTTPError

from mcp_atlassian_with_bitbucket_and_privacy import main
from mcp_atlassian_with_bitbucket_and_privacy.privacy.alias_roundtrip import (
    AliasRoundtripRegistry,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    BitbucketIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.config import (
    UNMATCHED_ERROR_STORE_ENV,
    IdentityPrivacyConfig,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.current_user import (
    record_current_identity,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.error_template_tools import (
    build_report,
    check_templates,
    group_rows,
    read_store_rows,
    run_check,
    run_report,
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
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    privacy_safe_jira_error_reason,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.transformer import (
    IdentityResponseTransformer,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.types import PrivacyMode
from mcp_atlassian_with_bitbucket_and_privacy.privacy.unmatched_errors import (
    UnmatchedErrorRecorder,
    UnmatchedErrorStore,
    UnmatchedRecord,
    fingerprint,
    open_unmatched_error_store,
    propose_template,
)

JIRA = "https://jira.example"
BITBUCKET = "https://bitbucket.example"
_LOGGER = "mcp-atlassian-with-bitbucket-and-privacy.privacy.unmatched_errors"


class _Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now


def _record(
    text: str = "Option '<redacted>' is not valid.", **kwargs: Any
) -> UnmatchedRecord:
    values: dict[str, Any] = {
        "service": "jira",
        "tool": "jira_update_issue",
        "status": 400,
        "kind": "field_error",
        "field": "customfield_10100",
        "exception": "",
        "text": text,
    }
    values.update(kwargs)
    return UnmatchedRecord(**values)


# --- Proposals and fingerprints ------------------------------------------------


@pytest.mark.parametrize(
    ("text", "proposal"),
    [
        ("Option '<redacted>' is not valid.", "Option '{value}' is not valid."),
        ("Field 'fixVersions' is required.", "Field '{value}' is required."),
        ("User pid:v1:Q2xTabc_-9 left", "User {person} left"),
        ("Issue PROJ-12 needs 2 approvals", "Issue {value} needs {value} approvals"),
        ("Version 1.2.3 is   archived", "Version {value} is archived"),
        ("Set {x} first", "Set {{x}} first"),
        ("UTF8 text stays", "UTF8 text stays"),
    ],
)
def test_proposals(text: str, proposal: str) -> None:
    assert propose_template(text) == proposal


def test_fingerprints_follow_service_kind_and_proposal() -> None:
    first = _record("Option '<redacted>' is not valid.")
    same = _record("Option 'Gold' is not valid.", field="other", status=409)
    assert first.fingerprint == same.fingerprint
    assert len(first.fingerprint) == 16
    assert first.fingerprint != _record(kind="message").fingerprint
    assert first.fingerprint != fingerprint("bitbucket", "field_error", first.proposal)


# --- The store -----------------------------------------------------------------


def test_occurrences_are_counted(tmp_path: Path) -> None:
    clock = _Clock()
    store = UnmatchedErrorStore(tmp_path / "store.sqlite", clock=clock)
    key, new = store.record(_record())
    assert new
    clock.now += timedelta(hours=1)
    assert store.record(_record("Option 'Gold' is not valid.")) == (key, False)
    (row,) = store.rows()
    assert row["count"] == 2
    assert row["first_seen"] == "2026-12-15T09:00:00Z"
    assert row["last_seen"] == "2026-12-15T10:00:00Z"
    assert row["text"] == "Option 'Gold' is not valid."
    assert row["proposal"] == "Option '{value}' is not valid."
    store.close()


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_file_is_readable_by_its_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "store.sqlite"
    UnmatchedErrorStore(path).close()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_rows_expire_ninety_days_after_their_last_occurrence(tmp_path: Path) -> None:
    clock = _Clock()
    store = UnmatchedErrorStore(tmp_path / "store.sqlite", clock=clock)
    store.record(_record("Old text one"))
    clock.now += timedelta(days=60)
    store.record(_record("Recent text two"))
    clock.now += timedelta(days=31)
    store.record(_record("New text three"))
    assert [row["text"] for row in store.rows()] == [
        "New text three",
        "Recent text two",
    ]
    store.close()


def test_the_oldest_rows_go_beyond_the_bound(tmp_path: Path) -> None:
    clock = _Clock()
    store = UnmatchedErrorStore(tmp_path / "store.sqlite", clock=clock, max_rows=2)
    for text in ("First text", "Second text", "Third text"):
        clock.now += timedelta(days=2)
        store.record(_record(text))
    assert {row["text"] for row in store.rows()} == {"Second text", "Third text"}
    store.close()


def test_rows_a_template_matches_now_are_deleted(tmp_path: Path) -> None:
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    store.record(_record("Option '<redacted>' is not valid."))
    store.record(_record("Something else entirely"))
    catalog = ErrorTemplateCatalog(
        [ErrorTemplate(service="jira", template="Option '{value}' is not valid.")]
    )
    assert store.cleanup(catalog) == 1
    assert [row["text"] for row in store.rows()] == ["Something else entirely"]
    store.close()


def test_an_unusable_store_is_logged_and_left_out(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR, logger=_LOGGER)
    assert open_unmatched_error_store(None) is None
    assert open_unmatched_error_store(tmp_path) is None
    assert "is unusable" in caplog.text


def test_the_configuration_names_the_store() -> None:
    base = {"MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE": "anonymize"}
    assert IdentityPrivacyConfig.from_env(base).unmatched_error_store is None
    config = IdentityPrivacyConfig.from_env(
        {**base, UNMATCHED_ERROR_STORE_ENV: "/home/app/data/errors.sqlite"}
    )
    assert config.unmatched_error_store == Path("/home/app/data/errors.sqlite")


# --- The recorder --------------------------------------------------------------


def test_with_a_store_the_log_names_only_the_fingerprint_once_a_day(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    clock = _Clock()
    store = UnmatchedErrorStore(tmp_path / "store.sqlite", clock=clock)
    recorder = UnmatchedErrorRecorder(store, clock=clock)
    caplog.set_level(logging.INFO, logger=_LOGGER)
    recorder.record(_record("Option 'Secret Name' is not valid."))
    recorder.record(_record("Option 'Secret Name' is not valid."))
    assert caplog.text.count("recorded: fingerprint=") == 1
    assert "Secret Name" not in caplog.text
    clock.now += timedelta(days=1)
    recorder.record(_record("Option 'Secret Name' is not valid."))
    assert caplog.text.count("recorded: fingerprint=") == 2
    assert store.rows()[0]["count"] == 3
    store.close()


def test_without_store_the_log_names_text_and_proposal_once_a_day(
    caplog: pytest.LogCaptureFixture,
) -> None:
    recorder = UnmatchedErrorRecorder(None, clock=_Clock())
    caplog.set_level(logging.INFO, logger=_LOGGER)
    recorder.record(_record("Field 'x' needs 2 approvals"))
    recorder.record(_record("Field 'x' needs 2 approvals"))
    assert caplog.text.count("without template: fingerprint=") == 1
    assert "Field '{value}' needs {value} approvals" in caplog.text


def test_a_failing_store_does_not_break_the_recorder(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    store.close()
    caplog.set_level(logging.WARNING, logger=_LOGGER)
    UnmatchedErrorRecorder(store).record(_record())
    assert "not recorded after ProgrammingError" in caplog.text


# --- Recording through the guard -------------------------------------------------


def _server(store: UnmatchedErrorStore, *, details: bool = True) -> FastMCP:
    config = IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy(human_username_max_length=8),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
        rotation_hours=24,
        alias_roundtrip_enabled=True,
        upstream_error_details_enabled=details,
    )
    registry = AliasRoundtripRegistry(config)
    index = PersonIndex()
    adapters = {
        ToolService.JIRA: JiraIdentityAdapter(
            config, instance=JIRA, alias_roundtrip_registry=registry, person_index=index
        ),
        ToolService.BITBUCKET: BitbucketIdentityAdapter(
            config,
            instance=BITBUCKET,
            alias_roundtrip_registry=registry,
            person_index=index,
        ),
    }
    server = FastMCP("unmatched")
    install_identity_privacy(
        server,
        config=config,
        transformer=IdentityResponseTransformer(adapters),
        alias_roundtrip_registry=registry,
        error_templates=default_catalog(),
        unmatched_recorder=UnmatchedErrorRecorder(store),
    )

    @server.tool(name="jira_get_issue")
    async def get_issue(issue_key: str) -> dict[str, Any]:
        return {
            "key": issue_key,
            "assignee": {"name": "mmuster", "displayName": "Max Mustermann"},
        }

    @server.tool(name="jira_update_issue")
    async def update(issue_key: str, fields: dict[str, Any]) -> dict[str, Any]:
        response = Response()
        response.status_code = 400
        response._content = json.dumps(
            {
                "errorMessages": [
                    "Max Mustermann locked PROJ-1 for 'Gold' and mail max@example.com."
                ],
                "errors": {
                    "fixVersions": "Lösungsversion(en) ist erforderlich.",
                    "customfield_10100": "Option 'Gold' is not valid.",
                },
            }
        ).encode()
        raise HTTPError("CANARY", response=response)

    @server.tool(name="bitbucket_merge_pull_request")
    async def merge(pr_id: int) -> dict[str, Any]:
        request = httpx.Request("POST", f"{BITBUCKET}/rest/merge")
        response = httpx.Response(
            409,
            request=request,
            json={
                "errors": [
                    {
                        "message": "Merging is vetoed.",
                        "exceptionName": "com.example.MergeVetoedException",
                    }
                ]
            },
        )
        raise httpx.HTTPStatusError("CANARY", request=request, response=response)

    return server


@pytest.mark.anyio
async def test_texts_without_template_are_recorded_protected(tmp_path: Path) -> None:
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    server = _server(store)
    read = await server.call_tool("jira_get_issue", {"issue_key": "PROJ-1"})
    assert read.structured_content is not None
    alias = read.structured_content["assignee"]["name"]

    with pytest.raises(ToolError):
        await server.call_tool(
            "jira_update_issue",
            {"issue_key": "PROJ-1", "fields": {"customfield_10100": "Gold"}},
        )

    rows = {row["kind"]: row for row in store.rows()}
    assert set(rows) == {"message", "field_error"}
    assert rows["message"]["text"] == (
        f"{alias} locked PROJ-1 for '<redacted>' and mail <redacted>."
    )
    assert rows["message"]["proposal"] == (
        "{person} locked {value} for '{value}' and mail {value}."
    )
    assert rows["field_error"]["field"] == "customfield_10100"
    assert rows["field_error"]["text"] == "Option '<redacted>' is not valid."
    assert rows["field_error"]["tool"] == "jira_update_issue"
    assert rows["field_error"]["status"] == 400
    store.close()


@pytest.mark.anyio
async def test_the_record_knows_people_another_caller_saw(tmp_path: Path) -> None:
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    server = _server(store)

    @server.tool(name="jira_get_user_profile")
    async def read_user(caller: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, caller)
        return {"user": {"name": "mmuster", "displayName": "Max Mustermann"}}

    read = await server.call_tool("jira_get_user_profile", {"caller": "caller01"})
    assert read.structured_content is not None
    alias = read.structured_content["user"]["name"]

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool(
            "jira_update_issue",
            {"issue_key": "PROJ-1", "fields": {"customfield_10100": "Gold"}},
        )

    # The caller of the update never saw the person: nothing names it there.
    assert alias not in str(exc_info.value)
    rows = {row["kind"]: row for row in store.rows()}
    assert rows["message"]["text"].startswith(f"{alias} locked PROJ-1")
    assert "Mustermann" not in json.dumps(store.rows())
    store.close()


@pytest.mark.anyio
async def test_the_exception_is_recorded_with_the_text(tmp_path: Path) -> None:
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    with pytest.raises(ToolError):
        await _server(store).call_tool("bitbucket_merge_pull_request", {"pr_id": 7})
    (row,) = store.rows()
    assert row["service"] == "bitbucket"
    assert row["exception"] == "com.example.MergeVetoedException"
    assert row["text"] == "Merging is vetoed."
    store.close()


@pytest.mark.anyio
async def test_texts_a_tool_reports_inside_its_result_are_recorded(
    tmp_path: Path,
) -> None:
    """A partial Jira update names its failure inside a successful result."""
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    server = _server(store)

    @server.tool(name="jira_get_issue_dates")
    async def dates(issue_key: str) -> dict[str, Any]:
        response = Response()
        response.status_code = 400
        response._content = json.dumps(
            {"errors": {"duedate": "Kein gueltiges Datum: kein-datum."}}
        ).encode()
        reason = privacy_safe_jira_error_reason(HTTPError("x", response=response))
        return {"key": issue_key, "operations_failed": [reason]}

    result = await server.call_tool("jira_get_issue_dates", {"issue_key": "PROJ-1"})
    assert result.structured_content is not None
    assert result.structured_content["operations_failed"] == [
        "HTTP 400: duedate: <redacted>"
    ]
    (row,) = store.rows()
    assert (row["kind"], row["field"], row["status"]) == ("field_error", "duedate", 400)
    assert row["text"] == "Kein gueltiges Datum: kein-datum."
    store.close()


@pytest.mark.anyio
async def test_a_jql_error_a_code_rule_covers_is_not_recorded(tmp_path: Path) -> None:
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    server = _server(store)

    @server.tool(name="jira_search")
    async def search(jql: str) -> dict[str, Any]:
        response = Response()
        response.status_code = 400
        response._content = json.dumps(
            {
                "errorMessages": [
                    "Fehler in der JQL-Abfrage: Am Ende der Abfrage wird ein "
                    "Feldname erwartet.",
                    "Some other refusal",
                ]
            }
        ).encode()
        raise HTTPError("x", response=response)

    with pytest.raises(ToolError) as exc_info:
        await server.call_tool("jira_search", {"jql": "project = X AND ("})

    assert "Am Ende der Abfrage wird ein Feldname erwartet." in str(exc_info.value)
    assert [row["text"] for row in store.rows()] == ["Some other refusal"]
    store.close()


@pytest.mark.anyio
async def test_nothing_is_recorded_when_switched_off(tmp_path: Path) -> None:
    store = UnmatchedErrorStore(tmp_path / "store.sqlite")
    with pytest.raises(ToolError):
        await _server(store, details=False).call_tool(
            "bitbucket_merge_pull_request", {"pr_id": 7}
        )
    assert store.rows() == []
    store.close()


# --- Evaluation ------------------------------------------------------------------


def _row(text: str, count: int = 1, **kwargs: Any) -> dict[str, Any]:
    record = _record(text, **kwargs)
    return {
        "fingerprint": record.fingerprint,
        "service": record.service,
        "tool": record.tool,
        "status": record.status,
        "kind": record.kind,
        "field": record.field,
        "exception": record.exception,
        "text": record.text,
        "proposal": record.proposal,
        "count": count,
    }


def test_texts_differing_in_one_span_are_aligned() -> None:
    groups = group_rows(
        [
            _row("Max Mustermann has not approved yet.", 4, kind="veto_detail"),
            _row("Erika Muster has not approved yet.", 2, kind="veto_detail"),
            _row("<redacted> has not approved yet.", 1, kind="veto_detail"),
            _row("Option '<redacted>' is not valid.", 3),
            _row("Option 'Gold' is not valid.", 2),
            _row("Completely different words", 1),
        ]
    )
    summary = [(group.proposal, group.count) for group in groups]
    assert summary == [
        ("{?} has not approved yet.", 7),
        ("Option '{value}' is not valid.", 5),
        ("Completely different words", 1),
    ]
    assert groups[0].examples[0] == ("Max Mustermann has not approved yet.", 4)


def test_short_or_unrelated_texts_are_not_aligned() -> None:
    groups = group_rows([_row("Alpha beta"), _row("Gamma beta")])
    assert sorted(group.proposal for group in groups) == ["Alpha beta", "Gamma beta"]
    # Two shared words do not make one message.
    groups = group_rows(
        [
            _row("Der Name der Komponente ist nicht gültig"),
            _row('Versionsname "<redacted>"ist nicht gültig'),
        ]
    )
    assert len(groups) == 2


def test_the_report_is_split_into_parts_with_instructions() -> None:
    # No two texts share a first or last word, so none are aligned.
    rows = [_row(f"W{i}a W{i}b W{i}c W{i}d", 1) for i in range(12)]
    parts = build_report(rows, part_size=2500)
    assert len(parts) > 1
    for index, part in enumerate(parts, 1):
        assert part.startswith(f"===== Part {index} of {len(parts)} =====")
        assert "Answer only with JSON" in part
        assert "Groups:" in part
    assert build_report([]) == []


def test_the_report_reads_the_store_without_changing_it(tmp_path: Path) -> None:
    path = tmp_path / "store.sqlite"
    with pytest.raises(FileNotFoundError):
        read_store_rows(path)
    assert not path.exists()
    store = UnmatchedErrorStore(path)
    store.record(_record())
    store.close()
    code, output = run_report(str(path), 12_000)
    assert code == 0
    assert "proposal: Option '{value}' is not valid." in output
    assert run_report(None, 12_000)[0] == 2
    empty = tmp_path / "empty.sqlite"
    UnmatchedErrorStore(empty).close()
    assert run_report(str(empty), 12_000) == (
        0,
        "No upstream error texts without template are recorded.",
    )


# --- Checking an answer ------------------------------------------------------------


def test_a_template_must_match_a_recorded_text() -> None:
    rows = [_row("Option '<redacted>' is not valid.")]
    document = {
        "version": 1,
        "templates": [
            {"service": "jira", "template": "Option '{value}' is not valid."},
            {"service": "jira", "template": "Option '{value}' was never seen."},
            {"service": "bitbucket", "template": "Option '{value}' is not valid."},
            {"service": "jira", "template": "{?} has not approved yet."},
        ],
    }
    problems = check_templates(document, rows)
    assert [(problem.index, problem.severity) for problem in problems] == [
        (1, "error"),
        (2, "error"),
        (3, "error"),
    ]
    assert "matches no recorded text" in problems[0].message
    assert "{?}" in problems[2].message
    assert check_templates(document, None)[0].index == 3


def test_the_check_command_reports_and_exits(tmp_path: Path) -> None:
    store_path = tmp_path / "store.sqlite"
    store = UnmatchedErrorStore(store_path)
    store.record(_record("Locked by <redacted> since today"))
    store.close()
    good = tmp_path / "good.json"
    good.write_text(
        json.dumps([{"service": "jira", "template": "Locked by {person} since today"}]),
        encoding="utf-8",
    )
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps(
            [{"service": "jira", "template": "Locked by Max Mustermann since today"}]
        ),
        encoding="utf-8",
    )
    assert run_check(str(good), str(store_path)) == (
        0,
        "0 errors, 0 warnings; match test against 1 recorded texts",
    )
    code, output = run_check(str(bad), str(store_path))
    assert code == 1
    assert "possible name in fixed text: 'Max Mustermann'" in output
    assert "matches no recorded text" in output
    assert run_check(str(good), None)[1].endswith("match test skipped: no store")
    assert run_check(str(tmp_path / "missing.json"), None)[0] == 2


def test_the_command_line_runs_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The command would set up logging on the runner's stream, which closes.
    monkeypatch.setattr(
        "mcp_atlassian_with_bitbucket_and_privacy.setup_logging",
        lambda *_args, **_kwargs: logging.getLogger("cli-test"),
    )
    store_path = tmp_path / "store.sqlite"
    store = UnmatchedErrorStore(store_path)
    store.record(_record())
    store.close()
    env_file = tmp_path / "empty.env"
    env_file.write_text("", encoding="utf-8")
    result = CliRunner().invoke(
        main,
        [
            "--env-file",
            str(env_file),
            "--error-template-report",
            "--error-store",
            str(store_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "===== Part 1 of 1 =====" in result.output
    connection = sqlite3.connect(store_path)
    assert connection.execute("SELECT count FROM unmatched_error").fetchone() == (1,)
    connection.close()
