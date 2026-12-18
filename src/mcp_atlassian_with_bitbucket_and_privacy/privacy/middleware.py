"""FastMCP final-response guard for structured identity privacy."""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any, Literal, cast

import httpx
import mcp.types as mt
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_request
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from pydantic import ValidationError
from requests.exceptions import HTTPError

from ..exceptions import IdentityFreeError, ScopeViolationError, UpstreamStatusError
from ..utils.env import get_header_names, is_env_truthy
from .alias_roundtrip import (
    AliasResolutionError,
    AliasRoundtripRegistry,
    begin_alias_caller_scope,
    begin_alias_roundtrip_registry_scope,
    begin_resolved_alias_scope,
    record_alias_caller,
    reset_alias_caller_scope,
    reset_alias_roundtrip_registry_scope,
    reset_resolved_alias_scope,
    resolved_aliases_in_call,
    resume_alias_registration,
    suspend_alias_registration,
)
from .bitbucket_scrub import (
    PersonalAddressingError,
    begin_addressed_scope,
    refuse_personal_addressing,
    reset_addressed_scope,
)
from .config import IdentityPrivacyConfig
from .current_user import (
    CurrentIdentity,
    CurrentIdentityResolver,
    begin_current_identity_scope,
    reset_current_identity_scope,
)
from .depth import DEPTH_WITHHELD, bound_depth
from .error_templates import (
    ErrorTemplateCatalog,
    active_error_template_catalog,
    begin_error_template_scope,
    default_catalog,
    reset_error_template_scope,
)
from .person_index import PersonIndex
from .registry import (
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    UnknownToolResponsePolicyError,
    get_tool_response_policy,
)
from .runtime import (
    begin_identity_privacy_runtime,
    begin_mention_alias_resolver,
    error_details_redacted,
    privacy_safe_exception_detail,
    reset_identity_privacy_runtime,
    reset_mention_alias_resolver,
)
from .transformer import (
    IdentityResponseTransformer,
    PrivacyTransformationError,
)
from .types import PrivacyMode, UnstructuredContentPolicy
from .unmatched_errors import (
    UnmatchedErrorRecorder,
    UnmatchedRecord,
    open_unmatched_error_store,
)
from .upstream_errors import (
    MAX_ITEMS,
    REDACTED,
    SlotGuard,
    UnmatchedText,
    begin_unmatched_scope,
    bounded_error_text,
    error_body,
    error_fields,
    protect_error_texts,
    render_error_fields,
    reset_unmatched_scope,
    summary,
    take_unmatched,
)

logger = logging.getLogger(
    "mcp-atlassian-with-bitbucket-and-privacy.privacy.middleware"
)

_StructuredKind = Literal["dict", "wrap", "wrap_json_string"]


@dataclass(frozen=True, slots=True)
class _UpstreamError:
    """The error fields of a failed upstream answer, as the caller may see them."""

    status: int
    status_text: str
    line: str
    rendered: str
    hints: tuple[str, ...] = ()

    def text(self, hint: str = "") -> str:
        """Return the status, the summary, a hint if any, and the fields as JSON."""
        head = f"{self.status_text}: {self.line}"
        if hint:
            head = f"{head} Hint: {hint}"
        return f"{head}\nupstream_error: {self.rendered}"

    def hint_text(self) -> str:
        """Return the hints of the matched templates as one text."""
        return "; ".join(self.hints)


def _error_chain(exc: BaseException) -> list[BaseException]:
    """Return exc and its causes; FastMCP wraps tool errors in a ToolError."""
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and current not in chain:
        chain.append(current)
        current = current.__cause__
    return chain


def _first_in_chain(
    exc: BaseException, kind: type[BaseException] | tuple[type[BaseException], ...]
) -> BaseException | None:
    """Return the first error of ``kind`` along the cause chain.

    Only explicit causes count: an error merely handled before (``__context__``)
    may be unrelated to the failure and would name a wrong reason.
    """
    return next((item for item in _error_chain(exc) if isinstance(item, kind)), None)


def _identity_free_error(exc: Exception) -> BaseException | None:
    """Return an error whose message may be shown as is, if there is one.

    An ``IdentityFreeError`` is built from keys, ids, status codes and closed
    templates. A ``ScopeViolationError`` names only what the caller passed and
    hides whether the target exists, so no upstream status may replace it.
    """
    return _first_in_chain(exc, (IdentityFreeError, ScopeViolationError))


def _upstream_status_detail(exc: Exception) -> str | None:
    """Name the HTTP status of the upstream answer that failed, if any.

    Jira and Confluence raise ``requests`` errors, Bitbucket ``httpx`` errors.
    A failed credential check keeps only an ``UpstreamStatusError`` with the
    step it failed in. A status code names no person, and it tells a missing
    object (404) from a refused one (401/403), a bad request (400) or an
    upstream that is down (502/503).
    """
    error = _first_in_chain(
        exc, (HTTPError, httpx.HTTPStatusError, UpstreamStatusError)
    )
    stage = ""
    if isinstance(error, UpstreamStatusError):
        status: object = error.status_code
        stage = error.stage
    else:
        status = getattr(getattr(error, "response", None), "status_code", None)
    if not isinstance(status, int):
        return None
    try:
        text = f"upstream answered HTTP {status} ({HTTPStatus(status).phrase})"
    except ValueError:
        text = f"upstream answered HTTP {status}"
    return f"{text} {stage}" if stage else text


def _status_phrase(status: int) -> str:
    """Return the reason phrase of an HTTP status, or nothing if unknown."""
    try:
        return HTTPStatus(status).phrase
    except ValueError:
        return ""


# Pydantic messages of these types can quote the value a validator rejected.
_VALUE_ECHOING_ERRORS = frozenset({"value_error", "assertion_error"})


def _validation_detail(exc: Exception) -> str | None:
    """Name the tool arguments that do not match the schema, without values."""
    error = _first_in_chain(exc, ValidationError)
    if not isinstance(error, ValidationError):
        return None
    parts: list[str] = []
    for item in error.errors(include_url=False, include_input=False)[:3]:
        location = ".".join(str(part) for part in item.get("loc", ())) or "arguments"
        kind = item.get("type", "")
        text = "invalid value" if kind in _VALUE_ECHOING_ERRORS else item.get("msg")
        parts.append(f"{location}: {text or 'invalid value'}")
    return "invalid arguments: " + "; ".join(parts) if parts else None


def _failure_message(
    tool_name: str,
    exc: Exception,
    upstream: _UpstreamError | None = None,
    *,
    caller_values: tuple[object, ...] = (),
) -> str:
    """Say why a tool failed while identity privacy is active, naming no person.

    In order: an identity-free error (an allowlist denial included), a Jira
    create error, the invalid tool arguments, a Jira query error, the error
    texts of the upstream answer that match a template, and else the upstream
    HTTP status. Without any of these only the failure is reported.
    """
    safe_error = _identity_free_error(exc)
    if safe_error is not None:
        return f"Tool '{tool_name}' failed: {safe_error}"
    detail = None
    if tool_name == "jira_create_issue":
        if upstream is not None:
            default = "check jira_get_create_fields" if upstream.status == 400 else ""
            detail = upstream.text(upstream.hint_text() or default)
        else:
            detail = _jira_create_validation_detail(exc)
    if detail is None:
        detail = _validation_detail(exc)
    if detail is None and tool_name == "jira_search":
        detail = _jira_query_error_detail(exc, caller_values=caller_values)
    if detail is None and upstream is not None:
        detail = upstream.text(upstream.hint_text())
    if detail is None:
        status = _upstream_status_detail(exc)
        if status is not None:
            detail = (
                f"{status}; other details are withheld while identity privacy "
                "is enabled"
            )
    if detail is None:
        return f"Tool '{tool_name}' failed while identity privacy was enabled"
    return f"Tool '{tool_name}' failed: {detail}"


def _blocked_message(tool_name: str, completed: bool) -> str:
    """Say that the privacy filter withheld a result, and whether the tool ran."""
    message = f"Identity privacy filter blocked tool '{tool_name}'"
    if completed:
        message += (
            ". The tool itself completed and only its response was withheld; "
            "read the object again before repeating a write"
        )
    return message


def _error_hint(exc: Exception) -> str:
    """Return a short remedy for well-known failure classes, else an empty string."""
    chain = _error_chain(exc)
    if any(isinstance(item, ValidationError) for item in chain):
        return (
            "Hint: the tool arguments do not match its schema; pass only the "
            "parameters defined in the tool schema (tools/list)"
        )
    if any(isinstance(item, AliasResolutionError) for item in chain):
        return (
            "Hint: aliases are valid only for the same caller and day; "
            "read the object again in this session before writing"
        )
    return ""


def _jira_messages(exc: Exception, *, status: int | None = None) -> list[object] | None:
    """Return the Jira ``errorMessages`` and field errors of the failed answer.

    None if the chain holds no HTTP answer (of ``status``, if given) with a
    JSON object of the Jira error shape. Like on the main path, an answer
    larger than ``MAX_BODY_BYTES`` gives None, at most ``MAX_ITEMS`` messages
    and field errors each are read and each text is cut to ``MAX_TEXT``.
    """
    for error in _error_chain(exc):
        if not isinstance(error, HTTPError) or error.response is None:
            continue
        if status is not None and error.response.status_code != status:
            continue
        payload = error_body(error.response)
        if not isinstance(payload, dict):
            return None
        messages = payload.get("errorMessages", [])
        fields = payload.get("errors", {})
        if not isinstance(messages, list) or not isinstance(fields, dict):
            return None
        return [
            bounded_error_text(message) if isinstance(message, str) else message
            for message in (
                *messages[:MAX_ITEMS],
                *list(fields.values())[:MAX_ITEMS],
            )
        ]
    return None


def _jira_create_validation_detail(exc: Exception) -> str | None:
    """Show the Jira create 400 messages that match a template, nothing else.

    Used when the upstream error fields are not passed on: a message without
    a template is shown as ``<redacted>``.
    """
    messages = _jira_messages(exc, status=400)
    if not messages:
        return None
    catalog = active_error_template_catalog()
    guard = SlotGuard()
    shown: list[str] = []
    hints: list[str] = []
    for message in messages:
        match = catalog.match("jira", message) if isinstance(message, str) else None
        if match is None:
            shown.append(REDACTED)
            continue
        shown.append(match.render(guard))
        if match.template.hint:
            hints.append(match.template.hint)
    if all(text == REDACTED for text in shown):
        return None
    detail = "; ".join(dict.fromkeys(shown))
    hint = "; ".join(dict.fromkeys(hints)) or "check jira_get_create_fields"
    return f"HTTPError (HTTP 400): {detail} Hint: {hint}"


# A JQL syntax error and the English "function not found" error end in text of
# their own, so no closed template fits them: the fixed beginning is shown, and
# the quoted pieces of a syntax error, which can hold a login, are withheld.
_JQL_SYNTAX_ERROR = re.compile(
    r"(?P<prefix>Error in the JQL Query|Fehler in der JQL-Abfrage): (?P<rest>[^\n]{1,300})"
)
_JQL_FUNCTION_ERROR = re.compile(
    r"The function '[^'\n]{1,80}' (?:could not be found|does not exist)[^\n]{0,80}"
)
_QUOTED = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"")


def _handled_by_jql_rule(service: ToolService, text: str) -> bool:
    """Return whether a code rule for JQL errors covers a text already."""
    stripped = text.strip()
    return service is ToolService.JIRA and bool(
        _JQL_SYNTAX_ERROR.fullmatch(stripped) or _JQL_FUNCTION_ERROR.fullmatch(stripped)
    )


def _safe_jql_message(
    message: object,
    *,
    guard: SlotGuard,
    catalog: ErrorTemplateCatalog,
) -> str:
    """Return a JQL error message that names no person, else ``<redacted>``."""
    if not isinstance(message, str):
        return REDACTED
    text = message.strip()
    match = catalog.match("jira", text)
    if match is not None:
        return match.render(guard)
    if _JQL_FUNCTION_ERROR.fullmatch(text):
        return text
    found = _JQL_SYNTAX_ERROR.fullmatch(text)
    if found:
        rest = _QUOTED.sub(f"'{REDACTED}'", found.group("rest"))
        return f"{found.group('prefix')}: {rest}"
    return REDACTED


def _jira_query_error_detail(
    exc: Exception,
    *,
    caller_values: tuple[object, ...] = (),
    catalog: ErrorTemplateCatalog | None = None,
) -> str | None:
    """Say why Jira refused a search, without echoing identity-bearing text.

    Returns the HTTP status and each message that matches a template, its
    values checked like any placeholder (the caller's own query may be
    echoed); any other message is shown as ``<redacted>``. Without this the
    caller only sees that "identity privacy was enabled" and cannot tell a bad
    query from a privacy block.
    """
    for error in _error_chain(exc):
        if not isinstance(error, HTTPError) or error.response is None:
            continue
        status = error.response.status_code
        shown: list[str] = []
        # Bounded like the main path: at most MAX_BODY_BYTES, texts cut.
        payload = error_body(error.response)
        if isinstance(payload, dict):
            messages = payload.get("errorMessages", [])
            if isinstance(messages, list):
                guard = SlotGuard(
                    caller_values=caller_values, resolved=resolved_aliases_in_call()
                )
                templates = catalog or active_error_template_catalog()
                shown.extend(
                    _safe_jql_message(
                        bounded_error_text(message)
                        if isinstance(message, str)
                        else message,
                        guard=guard,
                        catalog=templates,
                    )
                    for message in messages[:3]
                )
        suffix = f": {'; '.join(dict.fromkeys(shown))}" if shown else ""
        return f"Jira rejected the query (HTTP {status}){suffix}"
    return None


@dataclass(frozen=True, slots=True)
class _CanonicalStructured:
    value: Any
    kind: _StructuredKind
    original_inner: str = ""

    @classmethod
    def from_value(
        cls,
        structured: dict[str, Any] | None,
        *,
        parse_json_string: bool = True,
    ) -> _CanonicalStructured | None:
        if structured is None:
            return None
        if set(structured) != {"result"}:
            bounded = _withhold_if_too_deep(structured)
            if bounded is DEPTH_WITHHELD:
                return cls(value=DEPTH_WITHHELD, kind="wrap")
            return cls(value=structured, kind="dict")

        inner = structured["result"]
        if parse_json_string and isinstance(inner, str):
            parsed = _try_parse_json(inner)
            if parsed is DEPTH_WITHHELD:
                return cls(value=DEPTH_WITHHELD, kind="wrap")
            if isinstance(parsed, dict | list):
                return cls(
                    value=parsed,
                    kind="wrap_json_string",
                    original_inner=inner,
                )
        return cls(value=_withhold_if_too_deep(inner), kind="wrap")

    def repack(self, transformed: Any) -> dict[str, Any]:
        if self.kind == "dict":
            if not isinstance(transformed, dict):
                raise PrivacyTransformationError(
                    "Structured dictionary response changed its top-level type"
                )
            return transformed
        if self.kind == "wrap":
            return {"result": transformed}
        return {
            "result": _serialize_json(transformed),
        }


class PrivacyFilterMiddleware(Middleware):
    """Apply one fail-closed identity transformation to each protected result."""

    def __init__(
        self,
        *,
        config: IdentityPrivacyConfig,
        transformer: IdentityResponseTransformer,
        current_identity_resolver: CurrentIdentityResolver | None = None,
        alias_roundtrip_registry: AliasRoundtripRegistry | None = None,
        error_templates: ErrorTemplateCatalog | None = None,
        unmatched_recorder: UnmatchedErrorRecorder | None = None,
    ) -> None:
        self._config = config
        self._transformer = transformer
        self._current_identity_resolver = (
            current_identity_resolver or CurrentIdentityResolver()
        )
        self._alias_roundtrip_registry = alias_roundtrip_registry
        self._error_templates = error_templates or default_catalog(
            config.error_templates
        )
        self._unmatched = unmatched_recorder or UnmatchedErrorRecorder(None)

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        privacy_runtime = begin_identity_privacy_runtime()
        mention_resolver = begin_mention_alias_resolver(
            self._transformer.alias_for_login
        )
        identity_scope = begin_current_identity_scope()
        alias_caller_scope = begin_alias_caller_scope()
        alias_registry_scope = begin_alias_roundtrip_registry_scope(
            self._alias_roundtrip_registry
        )
        resolved_alias_scope = begin_resolved_alias_scope()
        unmatched_scope = begin_unmatched_scope()
        template_scope = begin_error_template_scope(self._error_templates)
        addressed_scope = begin_addressed_scope(None)
        tool_name = context.message.name
        completed = False
        policy: ToolResponsePolicy | None = None
        try:
            policy = get_tool_response_policy(tool_name)
            _record_request_alias_caller(policy.service)
            try:
                if policy.service is ToolService.BITBUCKET:
                    refuse_personal_addressing(context.message.arguments)
                    reset_addressed_scope(addressed_scope)
                    addressed_scope = begin_addressed_scope(context.message.arguments)
                result = await call_next(context)
            except Exception as exc:  # noqa: BLE001 - outward boundary must redact
                detail = privacy_safe_exception_detail(exc)
                logger.error(
                    "Tool %s failed inside identity privacy runtime after %s: %s",
                    tool_name,
                    type(exc).__name__,
                    detail,
                    exc_info=not error_details_redacted(),
                )
                upstream = self._upstream_error(
                    tool_name,
                    policy,
                    exc,
                    context.message.arguments,
                )
                message = _failure_message(
                    tool_name,
                    exc,
                    upstream,
                    caller_values=(context.message.arguments or {},),
                )
                hint = _error_hint(exc)
                if hint:
                    message = f"{message}. {hint}"
                raise ToolError(message) from exc

            completed = True
            if policy.category is ResponseCategory.RAW:
                return self._handle_raw(tool_name, result)
            current_identity = (
                self._current_identity_resolver.resolve(policy.service)
                if self._config.self_identification_enabled
                else None
            )
            return self._filter_result(
                tool_name,
                policy,
                result,
                current_identity=current_identity,
            )
        except ToolError:
            raise
        except PersonalAddressingError as exc:
            logger.error(
                "Identity privacy blocked tool %s after %s",
                tool_name,
                type(exc).__name__,
            )
            raise ToolError(f"{_blocked_message(tool_name, completed)}: {exc}") from exc
        except (
            PrivacyTransformationError,
            UnknownToolResponsePolicyError,
            TypeError,
            ValueError,
        ) as exc:
            logger.error(
                "Identity privacy blocked tool %s after %s",
                tool_name,
                type(exc).__name__,
            )
            raise ToolError(_blocked_message(tool_name, completed)) from exc
        except Exception as exc:  # noqa: BLE001 - security boundary must fail closed
            logger.error(
                "Identity privacy blocked tool %s after unexpected %s",
                tool_name,
                type(exc).__name__,
            )
            raise ToolError(_blocked_message(tool_name, completed)) from exc
        finally:
            self._record_pending(tool_name, policy)
            reset_addressed_scope(addressed_scope)
            reset_unmatched_scope(unmatched_scope)
            reset_error_template_scope(template_scope)
            reset_resolved_alias_scope(resolved_alias_scope)
            reset_alias_roundtrip_registry_scope(alias_registry_scope)
            reset_alias_caller_scope(alias_caller_scope)
            reset_current_identity_scope(identity_scope)
            reset_mention_alias_resolver(mention_resolver)
            reset_identity_privacy_runtime(privacy_runtime)

    def _upstream_error(
        self,
        tool_name: str,
        policy: ToolResponsePolicy,
        exc: Exception,
        arguments: dict[str, Any] | None,
    ) -> _UpstreamError | None:
        """Return the error fields of the failed upstream answer for the caller.

        Each text is shown only if it matches a closed template, its
        placeholder values checked by ``SlotGuard``; any other text is
        withheld. Field keys and exception names stay. Anything that goes
        wrong on the way leaves only the HTTP status.
        """
        if not self._config.upstream_error_details_enabled:
            return None
        error = _first_in_chain(exc, (HTTPError, httpx.HTTPStatusError))
        status_text = _upstream_status_detail(exc)
        status = getattr(getattr(error, "response", None), "status_code", None)
        if error is None or status_text is None or not isinstance(status, int):
            return None
        fields = error_fields(getattr(error, "response", None))
        if not fields:
            return None
        try:
            guard = SlotGuard(
                caller_values=[arguments or {}],
                resolved=resolved_aliases_in_call(),
                person_alias=lambda text: self._transformer.person_alias(
                    policy.service, text
                ),
            )
            shown = render_error_fields(
                fields,
                service=policy.service.value,
                catalog=self._error_templates,
                guard=guard,
            )
            line = summary(shown.fields)
        except Exception as failure:  # noqa: BLE001 - fall back to the status
            logger.warning(
                "Upstream error fields of tool %s withheld after %s",
                tool_name,
                type(failure).__name__,
            )
            return None
        if not line:
            return None
        rendered = json.dumps(
            {"status": status, "reason": _status_phrase(status), **shown.fields},
            ensure_ascii=False,
            sort_keys=True,
        )
        logger.error(
            "Tool %s failed: %s; error fields: %s", tool_name, status_text, rendered
        )
        exception = ", ".join(str(name) for name in fields.get("exceptions", []))
        self._record_unmatched(
            tool_name,
            policy,
            [
                (item, status, exception)
                for item in shown.unmatched
                if not _handled_by_jql_rule(policy.service, item.text)
            ],
        )
        return _UpstreamError(
            status=status,
            status_text=status_text,
            line=line,
            rendered=rendered,
            hints=shown.hints,
        )

    def _record_pending(
        self, tool_name: str, policy: ToolResponsePolicy | None
    ) -> None:
        """Record the texts without template noted during the tool call.

        Tools that report an upstream failure inside a result, such as a
        partial Jira update, note their texts while they run.
        """
        pending = take_unmatched()
        if pending and policy is not None:
            self._record_unmatched(
                tool_name,
                policy,
                [(item, status, "") for item, status in pending],
            )

    def _record_unmatched(
        self,
        tool_name: str,
        policy: ToolResponsePolicy,
        unmatched: list[tuple[UnmatchedText, int, str]],
    ) -> None:
        """Record each text without template, protected, for the operator.

        The text passes the identity adapter, the identifier and quoted-part
        rules (the caller's input included, as it varies) and the person
        index. It never reaches the caller; a failure is only logged. As
        nothing here is shown to the caller, no alias it derives is registered
        for alias round-trip, and the person index of every caller is used.
        """
        if not unmatched or not self._config.upstream_error_details_enabled:
            return
        resolved = resolved_aliases_in_call()
        registration = suspend_alias_registration()
        try:
            for item, status, exception in unmatched:
                transformed = self._transformer.transform(
                    tool_name=f"{policy.service.value}_upstream_error",
                    policy=policy,
                    value={"messages": [item.text]},
                    current_identity=None,
                )
                protected = protect_error_texts(
                    transformed, resolved=resolved, caller_values=[]
                )
                messages = (
                    protected.get("messages") if isinstance(protected, dict) else None
                )
                text = str(messages[0]) if messages else REDACTED
                text = self._transformer.replace_known_persons(
                    policy.service, text, unresolved=REDACTED, all_callers=True
                )
                self._unmatched.record(
                    UnmatchedRecord(
                        service=policy.service.value,
                        tool=tool_name,
                        status=status,
                        kind=item.kind,
                        field=item.field,
                        exception=exception[:300],
                        text=text,
                    )
                )
        except Exception as failure:  # noqa: BLE001 - the record is only an aid
            logger.warning(
                "Upstream error texts of tool %s not recorded after %s",
                tool_name,
                type(failure).__name__,
            )
        finally:
            resume_alias_registration(registration)

    def _handle_raw(self, tool_name: str, result: ToolResult) -> ToolResult:
        if self._config.unstructured_content_policy is UnstructuredContentPolicy.ALLOW:
            return result
        message = f"Identity privacy policy blocks raw output from '{tool_name}'"
        raise ToolError(message)

    def _filter_result(
        self,
        tool_name: str,
        policy: ToolResponsePolicy,
        result: ToolResult,
        *,
        current_identity: CurrentIdentity | None,
    ) -> ToolResult:
        canonical = _CanonicalStructured.from_value(
            result.structured_content,
            parse_json_string=not policy.opaque_string_result,
        )
        if canonical is not None:
            transformed = self._transformer.transform(
                tool_name=tool_name,
                policy=policy,
                value=canonical.value,
                current_identity=current_identity,
            )
            new_structured = canonical.repack(transformed)
            new_content = _project_content(
                result.content,
                original=canonical.value,
                transformed=transformed,
            )
        else:
            original, text_index = _canonicalize_content(
                result.content,
                parse_json=not policy.opaque_string_result,
            )
            transformed = self._transformer.transform(
                tool_name=tool_name,
                policy=policy,
                value=original,
                current_identity=current_identity,
            )
            new_structured = None
            new_content = list(result.content)
            new_content[text_index] = cast(
                mt.ContentBlock,
                _replace_text_block(
                    cast(mt.TextContent, new_content[text_index]),
                    transformed,
                ),
            )

        return ToolResult(
            content=new_content,
            structured_content=new_structured,
            meta=result.meta,
            is_error=result.is_error,
        )


def install_identity_privacy(
    server: FastMCP[Any],
    *,
    config: IdentityPrivacyConfig | None = None,
    transformer: IdentityResponseTransformer | None = None,
    alias_roundtrip_registry: AliasRoundtripRegistry | None = None,
    error_templates: ErrorTemplateCatalog | None = None,
    unmatched_recorder: UnmatchedErrorRecorder | None = None,
) -> bool:
    """Install the final-response guard when privacy mode is enabled.

    Args:
        server: FastMCP server receiving the middleware.
        config: Optional validated configuration. Defaults to environment.
        transformer: Optional service-adapter dispatcher.
        alias_roundtrip_registry: Optional registry for alias writes.
        error_templates: Optional template catalog; defaults to the built-in
            templates and those of the configured file.
        unmatched_recorder: Optional recorder of error texts without
            template; defaults to the configured store, else the log.

    Returns:
        True when middleware was installed, otherwise False.
    """
    resolved_config = config or IdentityPrivacyConfig.from_env()
    if not resolved_config.enabled:
        return False
    catalog = error_templates or default_catalog(resolved_config.error_templates)
    recorder = unmatched_recorder or UnmatchedErrorRecorder(
        open_unmatched_error_store(resolved_config.unmatched_error_store, catalog)
        if resolved_config.upstream_error_details_enabled
        else None
    )
    resolved_alias_registry = (
        alias_roundtrip_registry
        if alias_roundtrip_registry is not None
        else (
            AliasRoundtripRegistry(resolved_config)
            if resolved_config.alias_roundtrip_enabled
            else None
        )
    )
    server.add_middleware(
        PrivacyFilterMiddleware(
            config=resolved_config,
            transformer=(
                transformer
                or IdentityResponseTransformer.from_config(
                    resolved_config,
                    alias_roundtrip_registry=resolved_alias_registry,
                    person_index=(
                        PersonIndex()
                        if resolved_config.mode is PrivacyMode.PSEUDONYMIZE
                        else None
                    ),
                )
            ),
            alias_roundtrip_registry=resolved_alias_registry,
            error_templates=catalog,
            unmatched_recorder=recorder,
        )
    )
    return True


def _record_request_alias_caller(service: ToolService) -> None:
    """Bind aliases to request credentials without retaining raw secrets."""
    try:
        request = get_http_request()
    except RuntimeError:
        return

    state = request.state
    service_headers = getattr(state, "atlassian_service_headers", {})
    header_names = {
        ToolService.JIRA: (
            "X-Atlassian-Jira-Personal-Token",
            "X-Atlassian-Jira-Url",
            "JIRA_URL",
        ),
        ToolService.CONFLUENCE: (
            "X-Atlassian-Confluence-Personal-Token",
            "X-Atlassian-Confluence-Url",
            "CONFLUENCE_URL",
        ),
        ToolService.BITBUCKET: (
            "X-Atlassian-Bitbucket-Personal-Token",
            "X-Atlassian-Bitbucket-Url",
            "BITBUCKET_URL",
        ),
    }
    token_header, url_header, url_env = header_names[service]
    instance = ""
    if isinstance(service_headers, dict):
        token = service_headers.get(token_header)
        instance = service_headers.get(url_header) or ""
        if isinstance(token, str) and token:
            record_alias_caller(
                service,
                instance or os.getenv(url_env, ""),
                token,
            )
            return

    auth_type = getattr(state, "user_atlassian_auth_type", None)
    if auth_type == "basic":
        record_alias_caller(
            service,
            os.getenv(url_env, ""),
            getattr(state, "user_atlassian_email", None),
            getattr(state, "user_atlassian_api_token", None),
        )
        return

    token = getattr(state, "user_atlassian_token", None)
    if isinstance(token, str) and token:
        tenant = getattr(state, "user_atlassian_cloud_id", None)
        record_alias_caller(
            service,
            str(tenant or instance or os.getenv(url_env, "")),
            token,
        )
        return

    passthrough_env = _PASSTHROUGH_HEADER_ENV.get(service)
    if passthrough_env and is_env_truthy("ATLASSIAN_EXTERNAL_AUTH_ENABLE"):
        # External auth: the passthrough headers carry each user's
        # credentials to the upstream, so they tell the callers apart.
        headers = getattr(request, "headers", None) or {}
        record_alias_caller(
            service,
            str(headers.get(url_header) or os.getenv(url_env, "")),
            *(headers.get(name) for name in get_header_names(passthrough_env)),
        )


_PASSTHROUGH_HEADER_ENV = {
    ToolService.JIRA: "JIRA_PASSTHROUGH_HEADERS",
    ToolService.CONFLUENCE: "CONFLUENCE_PASSTHROUGH_HEADERS",
}


def _canonicalize_content(
    blocks: list[mt.ContentBlock],
    *,
    parse_json: bool,
) -> tuple[Any, int]:
    text_indexes = [
        index for index, block in enumerate(blocks) if isinstance(block, mt.TextContent)
    ]
    if len(text_indexes) != 1:
        raise PrivacyTransformationError(
            "Protected response without structured content must have one text block"
        )
    index = text_indexes[0]
    text = cast(mt.TextContent, blocks[index]).text
    parsed = _try_parse_json(text) if parse_json else None
    return (parsed if parsed is not None else text), index


def _project_content(
    blocks: list[mt.ContentBlock],
    *,
    original: Any,
    transformed: Any,
) -> list[mt.ContentBlock]:
    projected: list[mt.ContentBlock] = []
    for block in blocks:
        if not isinstance(block, mt.TextContent):
            projected.append(block)
            continue

        replacement = _derive_text(
            original_text=block.text,
            original=original,
            transformed=transformed,
        )
        if replacement is None:
            raise PrivacyTransformationError(
                "Text content does not match the canonical structured response"
            )
        projected.append(block.model_copy(update={"text": replacement}))
    return projected


def _replace_text_block(
    block: mt.TextContent,
    transformed: Any,
) -> mt.TextContent:
    text = transformed if isinstance(transformed, str) else _serialize_json(transformed)
    return block.model_copy(update={"text": text})


def _derive_text(
    *,
    original_text: str,
    original: Any,
    transformed: Any,
) -> str | None:
    if isinstance(original, str) and original_text == original:
        return (
            transformed
            if isinstance(transformed, str)
            else _serialize_json(transformed)
        )
    parsed = _try_parse_json(original_text)
    if original is DEPTH_WITHHELD:
        return DEPTH_WITHHELD
    # Text too deep to parse cannot be compared; it is replaced by the
    # serialised transformed value, so none of it is passed on.
    if parsed is DEPTH_WITHHELD or parsed == original:
        if isinstance(transformed, str) and parsed is DEPTH_WITHHELD:
            return transformed
        return _serialize_json(transformed)
    return None


def _withhold_if_too_deep(value: Any) -> Any:
    """Return the value, or the withheld marker when it nests too deeply.

    A structured channel is one object that FastMCP serialises again, so a too
    deep one is withheld as a whole instead of being cut at the limit.
    """
    return value if bound_depth(value) is value else DEPTH_WITHHELD


def _try_parse_json(text: str) -> Any:
    """Parse JSON text with a bounded depth, or return ``None`` for other text.

    Text that nests too deeply for the parser is never passed on: it yields the
    ``DEPTH_WITHHELD`` marker, and a parsed value deeper than the guard allows
    has its too deep subtrees replaced by the same marker.
    """
    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return bound_depth(json.loads(stripped))
    except json.JSONDecodeError:
        return None
    except RecursionError:
        return DEPTH_WITHHELD


def _serialize_json(value: Any) -> str:
    try:
        return json.dumps(value, indent=2, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise PrivacyTransformationError(
            "Protected response is not JSON serializable"
        ) from exc
