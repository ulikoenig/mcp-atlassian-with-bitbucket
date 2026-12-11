"""Request-local helpers for privacy-safe runtime diagnostics."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from contextvars import ContextVar, Token

from requests.exceptions import HTTPError

from ..exceptions import IdentityFreeError
from ..utils.url_redaction import scrub_url_userinfo

# Jira error messages that name only a field id or a fixed text, never a
# person. Any other Jira message can quote names, logins or titles.
JIRA_INVALID_ISSUE_TYPE_MESSAGES = frozenset(
    {
        "Der ausgew\u00e4hlte Vorgangstyp ist ung\u00fcltig.",
        "The issue type selected is invalid.",
    }
)
JIRA_SCREEN_ERROR = re.compile(
    r"Field '(?:security|summary|description|issuetype|priority|components|labels|"
    r"project|assignee|reporter|fixVersions|versions|parent|duedate|environment|"
    r"resolution|customfield_[0-9]+)' cannot be set\. "
    r"It is not on the appropriate screen, or unknown\."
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


def is_identity_free_jira_message(message: object) -> bool:
    """Return whether a Jira error message matches a closed, identity-free template."""
    return isinstance(message, str) and (
        message in JIRA_INVALID_ISSUE_TYPE_MESSAGES
        or JIRA_SCREEN_ERROR.fullmatch(message) is not None
    )


def privacy_safe_jira_error_reason(error: BaseException) -> str:
    """Say why Jira refused a request, without echoing identity-bearing text.

    Outside identity privacy this is the full error text. Inside it, the HTTP
    status of the first HTTP error in the cause chain and the Jira messages
    that match a closed, identity-free template; every other message is shown
    as ``<redacted>``. An error without an HTTP answer gives its type name.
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
            messages = _jira_error_messages(current.response)
            shown = [
                message if is_identity_free_jira_message(message) else "<redacted>"
                for message in messages[:_MAX_JIRA_MESSAGES]
            ]
            suffix = f": {'; '.join(dict.fromkeys(shown))}" if shown else ""
            return f"HTTP {current.response.status_code}{suffix}"
        current = current.__cause__ or current.__context__
    return type(error).__name__


def _jira_error_messages(response: object) -> list[object]:
    """Return the ``errorMessages`` and ``errors`` values of a Jira answer."""
    try:
        payload = response.json()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - an answer that is not JSON has none
        return []
    if not isinstance(payload, dict):
        return []
    messages = payload.get("errorMessages")
    errors = payload.get("errors")
    found: list[object] = list(messages) if isinstance(messages, list) else []
    if isinstance(errors, dict):
        found.extend(errors.values())
    return found
