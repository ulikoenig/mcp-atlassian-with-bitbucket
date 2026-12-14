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
from .alias_roundtrip import (
    AliasResolutionError,
    AliasRoundtripRegistry,
    begin_alias_caller_scope,
    begin_alias_roundtrip_registry_scope,
    record_alias_caller,
    reset_alias_caller_scope,
    reset_alias_roundtrip_registry_scope,
)
from .config import IdentityPrivacyConfig
from .current_user import (
    CurrentIdentity,
    CurrentIdentityResolver,
    begin_current_identity_scope,
    reset_current_identity_scope,
)
from .depth import DEPTH_WITHHELD, bound_depth
from .registry import (
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    UnknownToolResponsePolicyError,
    get_tool_response_policy,
)
from .runtime import (
    JIRA_INVALID_ISSUE_TYPE_MESSAGES,
    JIRA_SCREEN_ERROR,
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
from .types import UnstructuredContentPolicy

logger = logging.getLogger(
    "mcp-atlassian-with-bitbucket-and-privacy.privacy.middleware"
)

_StructuredKind = Literal["dict", "wrap", "wrap_json_string"]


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


def _failure_message(tool_name: str, exc: Exception) -> str:
    """Say why a tool failed while identity privacy is active, naming no person.

    In order: an identity-free error (an allowlist denial included), a closed
    Jira create template, the invalid tool arguments, a Jira query error, and
    else the upstream HTTP status. Without any of these only the failure is
    reported.
    """
    safe_error = _identity_free_error(exc)
    if safe_error is not None:
        return f"Tool '{tool_name}' failed: {safe_error}"
    detail = (
        _jira_create_validation_detail(exc)
        if tool_name == "jira_create_issue"
        else None
    )
    if detail is None:
        detail = _validation_detail(exc)
    if detail is None and tool_name == "jira_search":
        detail = _jira_query_error_detail(exc)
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


def _jira_create_validation_detail(exc: Exception) -> str | None:
    """Expose only closed, identity-free Jira 400 templates, never arbitrary text."""
    for error in _error_chain(exc):
        if not isinstance(error, HTTPError):
            continue
        response = error.response
        if response is None or response.status_code != 400:
            continue
        try:
            payload = response.json()
        except ValueError:
            return None
        if not isinstance(payload, dict):
            return None
        messages = payload.get("errorMessages", [])
        fields = payload.get("errors", {})
        if not isinstance(messages, list) or not isinstance(fields, dict):
            return None
        safe_messages: list[str] = []
        hints: list[str] = []
        for message in [*messages, *fields.values()]:
            if isinstance(message, str) and message in JIRA_INVALID_ISSUE_TYPE_MESSAGES:
                safe_messages.append(message)
                hints.append(
                    "issue type name not accepted; pass the id from "
                    "jira_get_project_issue_types"
                )
            elif isinstance(message, str) and JIRA_SCREEN_ERROR.fullmatch(message):
                safe_messages.append(message)
                hints.append("field not on create screen; check jira_get_create_fields")
            else:
                safe_messages.append("<redacted>")
        if not safe_messages:
            return None
        detail = "; ".join(dict.fromkeys(safe_messages))
        hint = "; ".join(dict.fromkeys(hints)) or "check jira_get_create_fields"
        return f"HTTPError (HTTP 400): {detail} Hint: {hint}"
    return None


# Jira JQL errors that name only a field or function, never a person. Other
# messages can echo identities from the query and stay redacted.
_JQL_SAFE_ERRORS = (
    re.compile(
        r"Field '[^'\n]{1,80}' does not exist or you do not have permission"
        r" to view it\.?"
    ),
    re.compile(r"Feld '[^'\n]{1,80}' existiert nicht\.?"),
    re.compile(
        r"The function '[^'\n]{1,80}' (?:could not be found|does not exist)"
        r"[^\n]{0,80}"
    ),
    re.compile(r"JQL-Funktion '[^'\n]{1,80}' kann nicht gefunden werden\.?"),
    re.compile(
        r"The operator '[^'\n]{1,20}' is not supported by the '[^'\n]{1,80}' field\."
    ),
    re.compile(
        r"Der Operator '[^'\n]{1,20}' wird nicht von dem '[^'\n]{1,80}' Feld"
        r" unterst\u00fctzt\."
    ),
)
# "Value does not exist" echoes a value of the query. In a person field that
# can be the login an alias was resolved to, so the value is shown only for
# fields that never hold a person.
_JQL_VALUE_ERRORS = (
    re.compile(
        r"The value '(?P<value>[^'\n]{1,200})' does not exist for the field"
        r" '(?P<field>[^'\n]{1,80})'\."
    ),
    re.compile(
        r"Der Wert '(?P<value>[^'\n]{1,200})' existiert nicht f\u00fcr das Feld"
        r" '(?P<field>[^'\n]{1,80})'\."
    ),
)
_JQL_VALUE_FIELDS = frozenset(
    {
        "affectedversion",
        "component",
        "fixversion",
        "issuekey",
        "issuetype",
        "key",
        "labels",
        "parent",
        "priority",
        "project",
        "resolution",
        "sprint",
        "status",
        "statuscategory",
        "type",
    }
)
# Syntax errors quote pieces of the query, which can hold a resolved login;
# the quoted pieces are withheld, the fixed text and position are shown.
_JQL_SYNTAX_ERROR = re.compile(
    r"(?P<prefix>Error in the JQL Query|Fehler in der JQL-Abfrage): (?P<rest>[^\n]{1,300})"
)
_QUOTED = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"")


def _safe_jql_message(message: object) -> str:
    """Return a JQL error message that names no person, else ``<redacted>``."""
    if not isinstance(message, str):
        return "<redacted>"
    text = message.strip()
    if any(pattern.fullmatch(text) for pattern in _JQL_SAFE_ERRORS):
        return text
    for pattern in _JQL_VALUE_ERRORS:
        match = pattern.fullmatch(text)
        if match:
            if match.group("field").strip().lower() in _JQL_VALUE_FIELDS:
                return text
            start, end = match.span("value")
            return f"{text[:start]}<redacted>{text[end:]}"
    match = _JQL_SYNTAX_ERROR.fullmatch(text)
    if match:
        rest = _QUOTED.sub("'<redacted>'", match.group("rest"))
        return f"{match.group('prefix')}: {rest}"
    return "<redacted>"


def _jira_query_error_detail(exc: Exception) -> str | None:
    """Say why Jira refused a search, without echoing identity-bearing text.

    Returns the HTTP status and, for closed identity-free JQL error templates,
    the message; any other message is shown as ``<redacted>``. Without this the
    caller only sees that "identity privacy was enabled" and cannot tell a bad
    query from a privacy block.
    """
    for error in _error_chain(exc):
        if not isinstance(error, HTTPError) or error.response is None:
            continue
        status = error.response.status_code
        shown: list[str] = []
        try:
            payload = error.response.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            messages = payload.get("errorMessages", [])
            if isinstance(messages, list):
                shown.extend(_safe_jql_message(message) for message in messages[:3])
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
    ) -> None:
        self._config = config
        self._transformer = transformer
        self._current_identity_resolver = (
            current_identity_resolver or CurrentIdentityResolver()
        )
        self._alias_roundtrip_registry = alias_roundtrip_registry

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
        tool_name = context.message.name
        completed = False
        try:
            policy = get_tool_response_policy(tool_name)
            _record_request_alias_caller(policy.service)
            try:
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
                message = _failure_message(tool_name, exc)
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
            reset_alias_roundtrip_registry_scope(alias_registry_scope)
            reset_alias_caller_scope(alias_caller_scope)
            reset_current_identity_scope(identity_scope)
            reset_mention_alias_resolver(mention_resolver)
            reset_identity_privacy_runtime(privacy_runtime)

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
) -> bool:
    """Install the final-response guard when privacy mode is enabled.

    Args:
        server: FastMCP server receiving the middleware.
        config: Optional validated configuration. Defaults to environment.
        transformer: Optional service-adapter dispatcher.

    Returns:
        True when middleware was installed, otherwise False.
    """
    resolved_config = config or IdentityPrivacyConfig.from_env()
    if not resolved_config.enabled:
        return False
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
                )
            ),
            alias_roundtrip_registry=resolved_alias_registry,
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
