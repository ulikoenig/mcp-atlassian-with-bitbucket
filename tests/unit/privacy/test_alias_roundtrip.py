"""Tests for caller- and tenant-isolated identity alias resolution."""

import asyncio
import json
import logging
from collections import OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import Annotated, Any
from unittest.mock import MagicMock, Mock
from urllib.parse import quote, quote_plus

import httpx
import pytest
import requests
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import BeforeValidator, TypeAdapter
from requests.exceptions import HTTPError

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket import (
    client as bitbucket_client,
)
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import BitbucketClient
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import BitbucketConfig
from mcp_atlassian_with_bitbucket_and_privacy.exceptions import IdentityFreeError
from mcp_atlassian_with_bitbucket_and_privacy.jira import JiraConfig, JiraFetcher
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    AliasResolutionError,
    AliasRoundtripRegistry,
    IdentityPolicy,
    IdentityPrivacyConfig,
    IdentityResponseTransformer,
    JiraIdentityAdapter,
    PrivacyMode,
    ToolService,
    begin_alias_caller_scope,
    begin_alias_roundtrip_registry_scope,
    install_identity_privacy,
    record_alias_caller,
    record_current_identity,
    reset_alias_caller_scope,
    reset_alias_roundtrip_registry_scope,
    resolve_identity_alias,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.alias_roundtrip import (
    begin_resolved_alias_scope,
    reset_resolved_alias_scope,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    BitbucketIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.middleware import (
    _record_request_alias_caller,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.registry import (
    ResponseCategory,
    ToolResponsePolicy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    begin_identity_privacy_runtime,
    reset_identity_privacy_runtime,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers.bitbucket import (
    _list_as_json_text,
    _resolve_bitbucket_reviewers,
    _reviewer_entries,
)
from mcp_atlassian_with_bitbucket_and_privacy.servers.jira import (
    _resolve_jira_identity_input,
)
from tests.utils.log_capture import debug_logs


class MutableClock:
    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current


def _config(*, enabled: bool = True) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy(human_username_max_length=8),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
        rotation_hours=24,
        alias_roundtrip_enabled=enabled,
    )


def _register(
    registry: AliasRoundtripRegistry,
    *,
    service: ToolService = ToolService.JIRA,
    instance: str = "https://jira.example",
    token: str = "caller-token",
    alias: str = "pid:v1:test-alias",
    login: str | None = "target-user",
    local_id: str | None = "target-id",
) -> None:
    caller_scope = begin_alias_caller_scope()
    try:
        record_alias_caller(service, instance, token)
        registry.register(
            service=service,
            instance=instance,
            alias=alias,
            login=login,
            local_id=local_id,
        )
    finally:
        reset_alias_caller_scope(caller_scope)


def _resolve(
    registry: AliasRoundtripRegistry,
    *,
    service: ToolService = ToolService.JIRA,
    instance: str = "https://jira.example",
    token: str = "caller-token",
    alias: str = "pid:v1:test-alias",
    prefer_local_id: bool = False,
) -> str:
    registry_scope = begin_alias_roundtrip_registry_scope(registry)
    caller_scope = begin_alias_caller_scope()
    try:
        record_alias_caller(service, instance, token)
        return resolve_identity_alias(
            alias,
            service=service,
            instance=instance,
            prefer_local_id=prefer_local_id,
        )
    finally:
        reset_alias_caller_scope(caller_scope)
        reset_alias_roundtrip_registry_scope(registry_scope)


def test_same_caller_and_tenant_resolve_login_or_local_id() -> None:
    registry = AliasRoundtripRegistry(_config())
    _register(registry)

    assert _resolve(registry) == "target-user"
    assert _resolve(registry, prefer_local_id=True) == "target-id"


@pytest.mark.parametrize(
    ("token", "instance"),
    [
        ("foreign-token", "https://jira.example"),
        ("caller-token", "https://other-jira.example"),
    ],
)
def test_foreign_caller_or_tenant_is_rejected(token: str, instance: str) -> None:
    registry = AliasRoundtripRegistry(_config())
    _register(registry)

    with pytest.raises(AliasResolutionError, match="unauthorized"):
        _resolve(registry, token=token, instance=instance)


def test_unknown_alias_is_rejected() -> None:
    registry = AliasRoundtripRegistry(_config())

    with pytest.raises(AliasResolutionError, match="unknown"):
        _resolve(registry, alias="pid:v1:unknown")


def test_http_header_credentials_bind_alias_without_exposing_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = SimpleNamespace(
        atlassian_service_headers={
            "X-Atlassian-Jira-Personal-Token": "caller-token",
            "X-Atlassian-Jira-Url": "https://jira.example",
        }
    )
    monkeypatch.setattr(
        "mcp_atlassian_with_bitbucket_and_privacy.privacy.middleware.get_http_request",
        lambda: SimpleNamespace(state=state),
    )
    registry = AliasRoundtripRegistry(_config())

    caller_scope = begin_alias_caller_scope()
    try:
        _record_request_alias_caller(ToolService.JIRA)
        registry.register(
            service=ToolService.JIRA,
            instance="https://ignored.example",
            alias="pid:v1:http-alias",
            login="target-user",
            local_id="target-id",
        )
    finally:
        reset_alias_caller_scope(caller_scope)

    caller_scope = begin_alias_caller_scope()
    try:
        _record_request_alias_caller(ToolService.JIRA)
        assert (
            registry.resolve(
                service=ToolService.JIRA,
                instance="https://ignored.example",
                alias="pid:v1:http-alias",
                prefer_local_id=False,
            )
            == "target-user"
        )
    finally:
        reset_alias_caller_scope(caller_scope)

    state.atlassian_service_headers["X-Atlassian-Jira-Personal-Token"] = "foreign-token"
    caller_scope = begin_alias_caller_scope()
    try:
        _record_request_alias_caller(ToolService.JIRA)
        with pytest.raises(AliasResolutionError, match="unauthorized"):
            registry.resolve(
                service=ToolService.JIRA,
                instance="https://ignored.example",
                alias="pid:v1:http-alias",
                prefer_local_id=False,
            )
    finally:
        reset_alias_caller_scope(caller_scope)


def test_alias_expires_exactly_at_rotation_boundary() -> None:
    boundary = datetime(2026, 10, 6, tzinfo=timezone.utc)
    clock = MutableClock(boundary - timedelta(microseconds=1))
    registry = AliasRoundtripRegistry(_config(), clock=clock)
    _register(registry)

    assert _resolve(registry) == "target-user"
    clock.current = boundary
    with pytest.raises(AliasResolutionError, match="expired"):
        _resolve(registry)


def test_disabled_registry_leaves_values_unchanged() -> None:
    registry = AliasRoundtripRegistry(_config(enabled=False))
    registry_scope = begin_alias_roundtrip_registry_scope(registry)
    try:
        assert (
            resolve_identity_alias(
                "pid:v1:unknown",
                service=ToolService.JIRA,
                instance="https://jira.example",
                prefer_local_id=False,
            )
            == "pid:v1:unknown"
        )
    finally:
        reset_alias_roundtrip_registry_scope(registry_scope)


def test_concurrent_registry_scopes_do_not_cross_resolve() -> None:
    async def worker(target: str) -> str:
        registry = AliasRoundtripRegistry(_config())
        registry_scope = begin_alias_roundtrip_registry_scope(registry)
        caller_scope = begin_alias_caller_scope()
        try:
            record_alias_caller(
                ToolService.JIRA,
                "https://jira.example",
                "same-caller",
            )
            registry.register(
                service=ToolService.JIRA,
                instance="https://jira.example",
                alias="pid:v1:same-alias",
                login=target,
                local_id=None,
            )
            await asyncio.sleep(0)
            return resolve_identity_alias(
                "pid:v1:same-alias",
                service=ToolService.JIRA,
                instance="https://jira.example",
                prefer_local_id=False,
            )
        finally:
            reset_alias_caller_scope(caller_scope)
            reset_alias_roundtrip_registry_scope(registry_scope)

    async def run() -> tuple[str, str]:
        first, second = await asyncio.gather(
            worker("target-one"),
            worker("target-two"),
        )
        return first, second

    assert asyncio.run(run()) == ("target-one", "target-two")


@pytest.mark.anyio
async def test_roundtrip_across_tool_calls_and_foreign_caller_block() -> None:
    config = _config()
    registry = AliasRoundtripRegistry(config)
    adapter = JiraIdentityAdapter(
        config,
        instance="https://jira.example",
        alias_roundtrip_registry=registry,
    )
    server = FastMCP("alias-roundtrip")
    install_identity_privacy(
        server,
        config=config,
        transformer=IdentityResponseTransformer({ToolService.JIRA: adapter}),
        alias_roundtrip_registry=registry,
    )
    captured: dict[str, Any] = {}

    @server.tool(name="jira_get_user_profile")
    async def read_user(caller: str) -> dict[str, Any]:
        record_current_identity(ToolService.JIRA, caller)
        return {
            "user": {
                "name": "target01",
                "displayName": "Target User",
                "key": "TARGET-ID",
            }
        }

    @server.tool(name="jira_assign_issue")
    async def assign(alias: str, caller: str) -> dict[str, bool]:
        record_current_identity(ToolService.JIRA, caller)
        captured["resolved"] = resolve_identity_alias(
            alias,
            service=ToolService.JIRA,
            instance="https://jira.example",
            prefer_local_id=False,
        )
        return {"success": True}

    read_result = await server.call_tool(
        "jira_get_user_profile",
        {"caller": "caller01"},
    )
    assert read_result.structured_content is not None
    alias = read_result.structured_content["user"]["name"]

    await server.call_tool(
        "jira_assign_issue",
        {"alias": alias, "caller": "caller01"},
    )
    assert captured["resolved"] == "target01"

    with pytest.raises(
        ToolError,
        match=("failed while identity privacy was enabled\\. Hint: aliases"),
    ):
        await server.call_tool(
            "jira_assign_issue",
            {"alias": alias, "caller": "foreign"},
        )

    with pytest.raises(
        ToolError,
        match=(
            "failed: invalid arguments: page_id: Unexpected keyword argument\\. "
            "Hint: the tool arguments do not match"
        ),
    ):
        await server.call_tool(
            "jira_assign_issue",
            {"alias": alias, "caller": "caller01", "page_id": "1"},
        )


def test_jira_and_bitbucket_write_helpers_resolve_aliases() -> None:
    jira_registry = AliasRoundtripRegistry(_config())
    _register(jira_registry)
    registry_scope = begin_alias_roundtrip_registry_scope(jira_registry)
    caller_scope = begin_alias_caller_scope()
    try:
        record_alias_caller(
            ToolService.JIRA,
            "https://jira.example",
            "caller-token",
        )
        jira = SimpleNamespace(
            config=SimpleNamespace(
                is_cloud=True,
                url="https://jira.example",
            )
        )
        assert _resolve_jira_identity_input("plain-user", jira) == "plain-user"
        assert _resolve_jira_identity_input(
            {"accountId": "pid:v1:test-alias"},
            jira,
        ) == {"accountId": "target-id"}
    finally:
        reset_alias_caller_scope(caller_scope)
        reset_alias_roundtrip_registry_scope(registry_scope)


def test_bitbucket_cloud_adapter_registers_uuid_for_reviewer_write() -> None:
    config = _config()
    registry = AliasRoundtripRegistry(config)
    adapter = BitbucketIdentityAdapter(
        config,
        instance="https://bitbucket.example",
        alias_roundtrip_registry=registry,
    )
    registry_scope = begin_alias_roundtrip_registry_scope(registry)
    caller_scope = begin_alias_caller_scope()
    try:
        record_alias_caller(
            ToolService.BITBUCKET,
            "https://bitbucket.example",
            "caller-token",
        )
        protected = adapter.transform(
            tool_name="bitbucket_get_pull_request",
            policy=ToolResponsePolicy(
                service=ToolService.BITBUCKET,
                category=ResponseCategory.STRUCTURED,
            ),
            value={
                "nickname": "target01",
                "uuid": "{target-uuid}",
                "account_id": "target-account",
                "display_name": "Target User",
            },
            current_identity=None,
        )
        client = SimpleNamespace(
            config=SimpleNamespace(
                is_cloud=True,
                url="https://bitbucket.example",
            )
        )
        assert _resolve_bitbucket_reviewers(protected["nickname"], client) == [
            "{target-uuid}"
        ]
    finally:
        reset_alias_caller_scope(caller_scope)
        reset_alias_roundtrip_registry_scope(registry_scope)


def test_bitbucket_write_helper_preserves_plain_and_resolves_alias() -> None:
    bitbucket_registry = AliasRoundtripRegistry(_config())
    _register(
        bitbucket_registry,
        service=ToolService.BITBUCKET,
        instance="https://bitbucket.example",
    )
    registry_scope = begin_alias_roundtrip_registry_scope(bitbucket_registry)
    caller_scope = begin_alias_caller_scope()
    try:
        record_alias_caller(
            ToolService.BITBUCKET,
            "https://bitbucket.example",
            "caller-token",
        )
        client = SimpleNamespace(
            config=SimpleNamespace(
                is_cloud=False,
                url="https://bitbucket.example",
            )
        )
        assert _resolve_bitbucket_reviewers(
            "plain-user,pid:v1:test-alias",
            client,
        ) == ["plain-user", "target-user"]
        assert _resolve_bitbucket_reviewers(
            ["plain-user", "pid:v1:test-alias"],
            client,
        ) == ["plain-user", "target-user"]
    finally:
        reset_alias_caller_scope(caller_scope)
        reset_alias_roundtrip_registry_scope(registry_scope)


@pytest.mark.parametrize(
    "reviewers",
    [["a", " b ", ""], "a, b", '["a", "b"]'],
    ids=["list", "comma", "json-array-text"],
)
def test_bitbucket_reviewers_accept_list_comma_and_json_text(
    reviewers: str | list[str],
) -> None:
    assert _reviewer_entries(reviewers) == ["a", "b"]


def test_bitbucket_reviewers_parameter_takes_a_real_list() -> None:
    parameter = TypeAdapter(Annotated[str | None, BeforeValidator(_list_as_json_text)])
    assert _reviewer_entries(parameter.validate_python(["a", "b"])) == ["a", "b"]
    assert parameter.validate_python("a,b") == "a,b"


@pytest.mark.parametrize("reviewers", ['["CANARY"', '[1, "CANARY"]'])
def test_bitbucket_reviewers_reject_malformed_without_quoting(reviewers: str) -> None:
    with pytest.raises(IdentityFreeError) as exc_info:
        _reviewer_entries(reviewers)
    assert "CANARY" not in str(exc_info.value)


class _CountingRecords(OrderedDict[Any, Any]):
    """Registry records that count how many entries the registry visits."""

    visited = 0

    def items(self) -> Any:  # type: ignore[override]
        for entry in super().items():
            self.visited += 1
            yield entry

    def values(self) -> Any:  # type: ignore[override]
        for value in super().values():
            self.visited += 1
            yield value


def test_registering_many_aliases_does_not_rescan_the_records() -> None:
    registry = AliasRoundtripRegistry(_config())
    records = _CountingRecords()
    registry._records = records
    count = 2000
    caller_scope = begin_alias_caller_scope()
    try:
        record_alias_caller(ToolService.JIRA, "https://jira.example", "token")
        for number in range(count):
            registry.register(
                service=ToolService.JIRA,
                instance="https://jira.example",
                alias=f"pid:v1:alias{number}",
                login=f"user{number}",
                local_id=None,
            )
    finally:
        reset_alias_caller_scope(caller_scope)

    assert len(records) == count
    # Scanning every record on every call visits about count * count / 2 entries.
    assert records.visited < count * 5


def test_records_expire_after_the_skipped_scans() -> None:
    boundary = datetime(2026, 10, 6, tzinfo=timezone.utc)
    clock = MutableClock(boundary - timedelta(hours=1))
    registry = AliasRoundtripRegistry(_config(), clock=clock, max_entries=3)
    for number in range(5):
        _register(registry, alias=f"pid:v1:early{number}", login=f"early{number}")
    # The oldest records were evicted; the survivors still expire on time.
    assert _resolve(registry, alias="pid:v1:early4") == "early4"
    clock.current = boundary + timedelta(hours=1)
    _register(registry, alias="pid:v1:late", login="late")

    assert _resolve(registry, alias="pid:v1:late") == "late"
    for number in (2, 3, 4):
        with pytest.raises(AliasResolutionError, match="expired"):
            _resolve(registry, alias=f"pid:v1:early{number}")
    clock.current = boundary + timedelta(days=1, hours=1)
    with pytest.raises(AliasResolutionError, match="expired"):
        _resolve(registry, alias="pid:v1:late")


_CANARY_LOGIN = "canary.login-7f3e"
_CANARY_KEY = "JIRAUSER7713"
_CANARY_MAPPED = "mapped.login-9c2d"
_CANARY_UUID = "{c4a7e1d2-7f3e-4b1a-9c2d-0e5f6a7b8c9d}"
_LOG_ALIAS = "pid:v1:log-alias"


@contextmanager
def _resolved_in_privacy_call(
    *,
    service: ToolService = ToolService.JIRA,
    instance: str = "https://jira.example",
    login: str | None = _CANARY_LOGIN,
    local_id: str | None = _CANARY_KEY,
    prefer_local_id: bool = False,
) -> Iterator[str]:
    """Resolve the log alias inside a privacy runtime, as a tool call does."""
    registry = AliasRoundtripRegistry(_config())
    _register(
        registry,
        service=service,
        instance=instance,
        alias=_LOG_ALIAS,
        login=login,
        local_id=local_id,
    )
    runtime = begin_identity_privacy_runtime()
    resolved_scope = begin_resolved_alias_scope()
    registry_scope = begin_alias_roundtrip_registry_scope(registry)
    caller_scope = begin_alias_caller_scope()
    try:
        record_alias_caller(service, instance, "caller-token")
        yield resolve_identity_alias(
            _LOG_ALIAS,
            service=service,
            instance=instance,
            prefer_local_id=prefer_local_id,
        )
    finally:
        reset_alias_caller_scope(caller_scope)
        reset_alias_roundtrip_registry_scope(registry_scope)
        reset_resolved_alias_scope(resolved_scope)
        reset_identity_privacy_runtime(runtime)


def test_log_records_put_back_the_alias_of_a_resolved_identifier(
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Error details are on, so the traceback is kept and must be cleaned too.
    monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", "false")
    logger = logging.getLogger("mcp-atlassian-with-bitbucket-and-privacy.test")
    with debug_logs(caplog):
        with _resolved_in_privacy_call(prefer_local_id=True) as resolved:
            assert resolved == _CANARY_KEY
            logger.info("Resolved '%s'", resolved)
            logger.info("GET /rest/api/2/user?key=%s", quote_plus(resolved))
            logger.debug(f"PUT /x/{quote(resolved, safe='')} {resolved.lower()}")
            try:
                raise ValueError(f"Could not find account ID for user: {resolved}")
            except ValueError:
                logger.warning("assign failed", exc_info=True)
        logger.info("outside the call: %s", _CANARY_KEY)

    inside = caplog.records[:-1]
    assert (
        _CANARY_KEY.lower()
        not in "".join(
            f"{record.getMessage()} {record.exc_text}" for record in inside
        ).lower()
    )
    assert all(_LOG_ALIAS in record.getMessage() for record in inside[:3])
    assert _LOG_ALIAS in (inside[3].exc_text or "")
    assert caplog.records[-1].getMessage().endswith(_CANARY_KEY)


def _server_dc_fetcher() -> JiraFetcher:
    fetcher = JiraFetcher(
        config=JiraConfig(
            url="https://jira.example",
            auth_type="pat",
            personal_token="t",
        )
    )
    fetcher.jira = MagicMock()
    return fetcher


def test_account_id_lookup_logs_no_resolved_or_mapped_login(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fetcher = _server_dc_fetcher()
    fetcher.jira.user.return_value = {"name": _CANARY_MAPPED}
    with debug_logs(caplog):
        with _resolved_in_privacy_call(prefer_local_id=True) as resolved:
            assert fetcher._get_account_id(resolved) == _CANARY_MAPPED

    assert caplog.records
    assert _CANARY_KEY not in caplog.text
    assert _CANARY_MAPPED not in caplog.text


def _upstream_response(status: int, body: str) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response.reason = "OK"
    response._content = body.encode("utf-8")
    response.headers["Content-Type"] = "application/json"
    return response


@pytest.mark.parametrize(
    "mapped", [_CANARY_MAPPED, "j\u00fcrgen.x-9c2d"], ids=["ascii", "non-ascii"]
)
def test_assignment_logs_of_the_http_library_carry_no_mapped_login(
    mapped: str,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A person without a login resolves to the user key; the key lookup then
    # answers with the login that the assignment sends. The library logs the
    # lookup answer and the assignment body at DEBUG.
    fetcher = JiraFetcher(
        config=JiraConfig(
            url="https://jira.example",
            auth_type="pat",
            personal_token="t",
        )
    )
    sent: list[str] = []

    def request(method: str, url: str, **kwargs: Any) -> requests.Response:
        sent.append(f"{method} {url} {kwargs.get('data')}")
        if method == "GET":
            user = {"name": mapped, "key": _CANARY_KEY, "displayName": mapped}
            return _upstream_response(200, json.dumps(user, ensure_ascii=False))
        return _upstream_response(204, "")

    monkeypatch.setattr(fetcher.jira._session, "request", request)
    fetcher.get_issue = MagicMock(return_value=MagicMock())  # type: ignore[method-assign]
    with debug_logs(caplog):
        with _resolved_in_privacy_call(login=None) as resolved:
            assert resolved == _CANARY_KEY
            fetcher.assign_issue("A-1", resolved)

    assert any(line.startswith("PUT") and "name" in line for line in sent)
    text = caplog.text
    assert "curl" in text
    assert "Response text" in text
    escaped = json.dumps(mapped)[1:-1]
    for spelling in {mapped, escaped, json.dumps(escaped)[1:-1], _CANARY_KEY}:
        assert spelling.lower() not in text.lower(), spelling
    assert _LOG_ALIAS in text


@pytest.mark.parametrize(
    "login",
    ["j.gro\u00df-7f3e", "\ufb01le.owner-7f3e"],
    ids=["sharp-s", "ligature"],
)
def test_logins_whose_case_fold_differs_are_put_back_as_the_alias(
    login: str,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # "ß" folds to "ss" and "ﬁ" to "fi"; a case-insensitive pattern of the
    # folded form alone misses the raw text. The watcher call of the library
    # logs the login at INFO and sends it as the JSON body.
    monkeypatch.setenv("IDENTITY_PRIVACY_REDACT_ERRORS", "false")
    fetcher = JiraFetcher(
        config=JiraConfig(
            url="https://jira.example",
            auth_type="pat",
            personal_token="t",
        )
    )
    monkeypatch.setattr(
        fetcher.jira._session,
        "request",
        lambda method, url, **kwargs: _upstream_response(204, ""),
    )
    logger = logging.getLogger("mcp-atlassian-with-bitbucket-and-privacy.test")
    with debug_logs(caplog):
        with _resolved_in_privacy_call(login=login, local_id=None) as resolved:
            assert resolved == login
            fetcher.jira.issue_add_watcher("A-1", resolved)
            logger.info("user %s failed", resolved.upper())
            logger.info("body %s", json.dumps({"name": resolved}, ensure_ascii=False))
            logger.info("folded %s", resolved.casefold())
            try:
                raise ValueError(f"Could not find account ID for user: {resolved}")
            except ValueError:
                logger.warning("assign failed", exc_info=True)

    text = caplog.text
    assert "Adding user" in text
    escaped = json.dumps(login)[1:-1]
    for spelling in {login, login.upper(), login.casefold(), escaped}:
        assert spelling.casefold() not in text.casefold(), spelling
    assert text.count(_LOG_ALIAS) >= 5


def test_response_bodies_of_the_http_library_are_kept_without_privacy(
    caplog: pytest.LogCaptureFixture,
) -> None:
    logger = logging.getLogger("atlassian.rest_client")
    with debug_logs(caplog):
        logger.debug("HTTP: Response text -> %s", _CANARY_MAPPED)

    assert _CANARY_MAPPED in caplog.text


@pytest.mark.parametrize("failure", ["http", "other"])
def test_failed_account_id_lookup_logs_no_resolved_login(
    failure: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fetcher = _server_dc_fetcher()
    fetcher._lookup_user_directly = MagicMock(return_value=None)  # type: ignore[method-assign]
    fetcher._lookup_user_by_permissions = MagicMock(return_value=None)  # type: ignore[method-assign]
    response = Mock(status_code=400, text=f"No user {_CANARY_LOGIN}")
    fetcher.jira.get.side_effect = (
        HTTPError(f"400 for {_CANARY_LOGIN}", response=response)
        if failure == "http"
        else RuntimeError(f"broken for {_CANARY_LOGIN}")
    )
    with debug_logs(caplog):
        with _resolved_in_privacy_call() as resolved:
            assert resolved == _CANARY_LOGIN
            with pytest.raises(ValueError, match="Could not find account ID"):
                fetcher._get_account_id(resolved, issue_key="A-1")

    assert caplog.records
    assert _CANARY_LOGIN not in caplog.text


def test_create_issue_assignment_failure_logs_no_resolved_login(
    caplog: pytest.LogCaptureFixture,
) -> None:
    fetcher = _server_dc_fetcher()
    fetcher.jira.create_issue.return_value = {"key": "A-1"}
    fetcher.jira.assign_issue.side_effect = RuntimeError(
        f"User {_CANARY_LOGIN} cannot be assigned"
    )
    fetcher._get_account_id = MagicMock(return_value=_CANARY_LOGIN)  # type: ignore[method-assign]
    fetcher.get_issue = MagicMock(return_value=MagicMock())  # type: ignore[method-assign]
    with debug_logs(caplog):
        with _resolved_in_privacy_call() as resolved:
            try:
                fetcher.create_issue(
                    project_key="A",
                    summary="s",
                    issue_type="Task",
                    assignee=resolved,
                )
            except Exception:  # noqa: BLE001, S110 - only the log is checked
                pass

    assert "Could not assign issue A-1" in caplog.text
    assert _CANARY_LOGIN not in caplog.text


@pytest.mark.parametrize("status", [200, 503])
def test_default_reviewer_request_logs_no_resolved_uuid(
    status: int,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bitbucket_client, "_pause", lambda _seconds: None)
    config = BitbucketConfig(
        url="https://bitbucket.org",
        auth_type="basic",
        username="u",
        app_password="p",
        workspace="ws",
    )
    client = BitbucketClient.__new__(BitbucketClient)
    client.config = config
    client._http = httpx.Client(
        transport=httpx.MockTransport(lambda _request: httpx.Response(status, json={}))
    )
    with debug_logs(caplog):
        with _resolved_in_privacy_call(
            service=ToolService.BITBUCKET,
            instance="https://bitbucket.org",
            login=None,
            local_id=_CANARY_UUID,
            prefer_local_id=True,
        ) as resolved:
            assert resolved == _CANARY_UUID
            try:
                client.add_default_reviewer(repo_slug="repo", username=resolved)
            except httpx.HTTPStatusError:
                pass

    assert "default-reviewers" in caplog.text
    assert _LOG_ALIAS in caplog.text
    for spelling in (_CANARY_UUID, quote(_CANARY_UUID, safe=""), "c4a7e1d2"):
        assert spelling not in caplog.text
