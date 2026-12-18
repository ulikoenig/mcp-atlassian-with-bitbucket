"""Request-local helpers for privacy-safe runtime diagnostics."""

from __future__ import annotations

import json
import logging
import os
import re
import traceback
from collections.abc import Callable
from contextvars import ContextVar, Token
from urllib.parse import quote, quote_plus

from requests.exceptions import HTTPError

from ..exceptions import IdentityFreeError
from ..utils.logging import add_log_record_guard
from ..utils.url_redaction import scrub_url_userinfo
from .alias_roundtrip import resolved_aliases_in_call
from .error_templates import active_error_template_catalog
from .upstream_errors import (
    MAX_ITEMS,
    REDACTED,
    SlotGuard,
    UnmatchedText,
    bounded_error_text,
    error_body,
    note_unmatched,
)

_MAX_JIRA_MESSAGES = 3

_privacy_runtime_active: ContextVar[bool] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_identity_privacy_active",
    default=False,
)


_mention_alias_resolver: ContextVar[Callable[[str], str | None] | None] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_mention_alias_resolver",
    default=None,
)


def begin_mention_alias_resolver(
    resolver: Callable[[str], str | None],
) -> Token[Callable[[str], str | None] | None]:
    """Expose login-to-alias resolution to preprocessing for this tool call."""
    return _mention_alias_resolver.set(resolver)


def reset_mention_alias_resolver(
    token: Token[Callable[[str], str | None] | None],
) -> None:
    """Restore the preceding mention alias resolver."""
    _mention_alias_resolver.reset(token)


def resolve_mention_alias(login: str) -> str | None:
    """Return the pseudonymous alias for a login, or None when unavailable."""
    resolver = _mention_alias_resolver.get()
    return resolver(login) if resolver is not None else None


def begin_identity_privacy_runtime() -> Token[bool]:
    """Mark the current tool invocation as privacy protected."""
    return _privacy_runtime_active.set(True)


def reset_identity_privacy_runtime(token: Token[bool]) -> None:
    """Restore the preceding privacy runtime state."""
    _privacy_runtime_active.reset(token)


def is_identity_privacy_runtime_active() -> bool:
    """Return whether the current execution is inside an enabled privacy guard."""
    return _privacy_runtime_active.get()


def error_details_redacted() -> bool:
    """Return whether error texts must be reduced to the exception type.

    Response data is always pseudonymized while privacy mode is active. Error
    texts are redacted by default. Set
    ``IDENTITY_PRIVACY_REDACT_ERRORS=false`` only for explicitly opted-in
    diagnostic environments.
    """
    if not is_identity_privacy_runtime_active():
        return False
    setting = os.getenv("IDENTITY_PRIVACY_REDACT_ERRORS", "").strip().lower()
    return setting not in {"0", "false", "no", "off"}


def _withheld_traceback(error: BaseException | None) -> str:
    """Name the exception types of a chain in place of the traceback."""
    names: list[str] = []
    seen: set[int] = set()
    current = error
    while current is not None and id(current) not in seen and len(names) < 5:
        seen.add(id(current))
        names.append(type(current).__name__)
        current = current.__cause__ or current.__context__
    chain = " <- ".join(names) or "exception"
    return f"Traceback withheld under identity privacy: {chain}"


def _identifier_spellings(identifier: str) -> set[str]:
    """Return the ways a log line can spell a raw identifier.

    URLs carry it percent-encoded as a path segment or a query value, and a
    JSON text escapes characters outside ASCII. The request line of the Jira
    and Confluence library encodes an already encoded JSON body once more,
    which doubles each backslash of those escapes.
    """
    escaped = json.dumps(identifier)[1:-1]
    spellings = {
        identifier,
        quote(identifier, safe=""),
        quote(identifier),
        quote_plus(identifier),
        escaped,
        json.dumps(escaped)[1:-1],
    }
    return {spelling for spelling in spellings if spelling}


def _replace_resolved_identifiers(text: str, resolved: dict[str, str]) -> str:
    """Put back the alias for each raw identifier resolved in this call.

    A case-insensitive pattern compares single characters only, so it never
    matches "ß" against the "ss" of its case-folded form. The pattern therefore
    holds each spelling as written and case-folded, and only the lookup of the
    alias folds the matched text.
    """
    forms: dict[str, str] = {}
    for identifier, alias in resolved.items():
        for spelling in _identifier_spellings(identifier):
            forms.setdefault(spelling, alias)
            forms.setdefault(spelling.casefold(), alias)
    if not forms:
        return text
    by_folded: dict[str, str] = {}
    for form, alias in forms.items():
        by_folded.setdefault(form.casefold(), alias)
    alternatives = "|".join(
        re.escape(form) for form in sorted(forms, key=len, reverse=True)
    )
    pattern = re.compile(
        rf"(?<![0-9A-Za-z])(?:{alternatives})(?![0-9A-Za-z])", re.IGNORECASE
    )

    def alias_of(match: re.Match[str]) -> str:
        found = match.group(0)
        alias = by_folded.get(found.casefold())
        if alias is not None:
            return alias
        return next(
            (
                candidate
                for form, candidate in forms.items()
                if re.fullmatch(re.escape(form), found, re.IGNORECASE)
            ),
            REDACTED,
        )

    return pattern.sub(alias_of, text)


# The Jira and Confluence library logs each response body at DEBUG. That body
# is the raw upstream answer: it has the names and logins that the tool result
# pseudonymizes, and an identifier that a resolved alias is looked up to before
# the lookup returns it (a user key answered with the login, for instance).
_RESPONSE_BODY_LOGGER = "atlassian"
_RESPONSE_BODY_MESSAGE = "HTTP: Response text"


def _is_response_body_record(record: logging.LogRecord) -> bool:
    return (
        record.name == _RESPONSE_BODY_LOGGER
        or record.name.startswith(f"{_RESPONSE_BODY_LOGGER}.")
    ) and str(record.msg).startswith(_RESPONSE_BODY_MESSAGE)


def guard_log_record(record: logging.LogRecord) -> None:
    """Keep upstream text and resolved identities out of a tool call's log.

    Inside the identity privacy runtime a traceback repeats the message of
    every exception in the chain, which can quote names and logins from the
    upstream answer. While error redaction is active it is replaced by the
    names of the exception types. A raw identifier that an alias resolved to
    in the current call is put back as that alias in the message, the
    traceback and the stack text, in any of the spellings URLs and JSON give
    it. This covers the request lines of the HTTP libraries too. The response
    bodies that the Jira and Confluence library logs are withheld.

    Args:
        record: The log record, changed in place.
    """
    if not is_identity_privacy_runtime_active():
        return
    if _is_response_body_record(record):
        record.msg = f"{_RESPONSE_BODY_MESSAGE} withheld under identity privacy"
        record.args = None
    if record.exc_info and error_details_redacted():
        record.exc_text = _withheld_traceback(record.exc_info[1])
        record.exc_info = None
    resolved = resolved_aliases_in_call()
    if not resolved:
        return
    try:
        message = record.getMessage()
    except (TypeError, ValueError):
        return  # the formatter reports the broken record itself
    replaced = _replace_resolved_identifiers(message, resolved)
    if replaced != message:
        record.msg = replaced
        record.args = None
    if record.exc_info:
        record.exc_text = "".join(traceback.format_exception(*record.exc_info))
        record.exc_text = record.exc_text.rstrip("\n")
        record.exc_info = None
    if record.exc_text:
        record.exc_text = _replace_resolved_identifiers(record.exc_text, resolved)
    if record.stack_info:
        record.stack_info = _replace_resolved_identifiers(record.stack_info, resolved)


add_log_record_guard(guard_log_record)


def privacy_safe_value(value: object) -> str:
    """Return a redacted diagnostic value while privacy mode is active."""
    return "<redacted>" if is_identity_privacy_runtime_active() else str(value)


def privacy_safe_exception_detail(error: BaseException) -> str:
    """Return only the exception type while error redaction is active."""
    if error_details_redacted():
        return type(error).__name__
    # Library errors echo proxy URLs with their userinfo.
    return scrub_url_userinfo(str(error)).strip() or type(error).__name__


def privacy_safe_http_error_body(error: BaseException) -> str:
    """Return the upstream answer of an HTTP error unless redaction is active.

    Error answers of the upstream service quote names, titles and logins, so
    they stay out of logs while error redaction is active.
    """
    if error_details_redacted():
        return "<body withheld>"
    response = getattr(error, "response", None)
    text = getattr(response, "text", "") if response is not None else ""
    return scrub_url_userinfo(str(text)).strip()


def safe_jira_message(message: object, *, field: str = "", status: int = 0) -> str:
    """Return a Jira error message through its closed template, else redacted.

    The fixed text of a matching template is shown; each placeholder value
    only if it is safe on its own (a number, an issue key, a field id), as no
    caller arguments are at hand here. A message without template is noted
    for the operator's record of the current tool call. Like on the main
    path, only the first ``MAX_TEXT`` characters are matched and noted.
    """
    if not isinstance(message, str):
        return REDACTED
    message = bounded_error_text(message)
    match = active_error_template_catalog().match("jira", message)
    if match is None:
        note_unmatched(
            UnmatchedText(
                kind="field_error" if field else "message", text=message, field=field
            ),
            status,
        )
        return REDACTED
    return match.render(SlotGuard())


def privacy_safe_jira_error_reason(error: BaseException) -> str:
    """Say why Jira refused a request, without echoing identity-bearing text.

    Outside identity privacy this is the full error text. Inside it, the HTTP
    status of the first HTTP error in the cause chain and the Jira messages
    that match a closed, identity-free template, a field error after its
    field key; every other message is shown as ``<redacted>``. An error
    without an HTTP answer gives its type name.
    The reason can reach the caller, so the diagnostic switch
    ``IDENTITY_PRIVACY_REDACT_ERRORS`` does not widen it.

    Args:
        error: The exception raised by the Jira client or a wrapper of it.

    Returns:
        A short reason that is safe to show while identity privacy is active.
    """
    if isinstance(error, IdentityFreeError):
        return str(error)
    if not is_identity_privacy_runtime_active():
        return privacy_safe_exception_detail(error)
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, HTTPError) and current.response is not None:
            status = current.response.status_code
            shown = []
            for field, message in _jira_error_messages(current.response)[
                :_MAX_JIRA_MESSAGES
            ]:
                text = safe_jira_message(message, field=field, status=status)
                shown.append(f"{field}: {text}" if field else text)
            suffix = f": {'; '.join(dict.fromkeys(shown))}" if shown else ""
            return f"HTTP {status}{suffix}"
        current = current.__cause__ or current.__context__
    return type(error).__name__


def _jira_error_messages(response: object) -> list[tuple[str, object]]:
    """Return the ``errorMessages`` and the ``errors`` by field of a Jira answer.

    A field key is a Jira field id, which names no person. Like on the main
    path, an answer larger than ``MAX_BODY_BYTES`` gives none, and at most
    ``MAX_ITEMS`` messages and field errors each are read.
    """
    payload = error_body(response)
    if not isinstance(payload, dict):
        return []
    messages = payload.get("errorMessages")
    errors = payload.get("errors")
    found: list[tuple[str, object]] = (
        [("", message) for message in messages[:MAX_ITEMS]]
        if isinstance(messages, list)
        else []
    )
    if isinstance(errors, dict):
        found.extend(
            (str(field)[:100], message)
            for field, message in list(errors.items())[:MAX_ITEMS]
            if isinstance(field, str)
        )
    return found
