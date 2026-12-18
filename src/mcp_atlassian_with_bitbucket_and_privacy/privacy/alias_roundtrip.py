"""Caller- and tenant-isolated identity alias roundtrip support."""

from __future__ import annotations

import hashlib
import math
import threading
from collections import OrderedDict
from collections.abc import Callable
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from .config import IdentityPrivacyConfig
from .current_user import CurrentIdentityResolver
from .registry import ToolService
from .types import PrivacyMode

_ALIAS_PREFIXES = ("pid:v1:", "pid:v2:")
_DEFAULT_MAX_ENTRIES = 10_000


class AliasResolutionError(ValueError):
    """Raised when an identity alias is unknown, expired, or unauthorized."""


@dataclass(frozen=True, slots=True)
class AliasCallerBinding:
    """Hashed request caller and tenant binding."""

    digest: str = field(repr=False)
    instance: str


@dataclass(frozen=True, slots=True)
class _AliasRecord:
    login: str | None = field(default=None, repr=False)
    local_id: str | None = field(default=None, repr=False)
    expires_at: float = 0.0
    #: Two different identities were registered under the alias.
    ambiguous: bool = False


def _same_or_missing(first: str | None, second: str | None) -> bool:
    return first is None or second is None or first.casefold() == second.casefold()


_AliasCallerMap = dict[ToolService, AliasCallerBinding]
_current_alias_callers: ContextVar[_AliasCallerMap | None] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_identity_alias_callers",
    default=None,
)


_registration_suspended: ContextVar[bool] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_alias_registration_suspended",
    default=False,
)


def suspend_alias_registration() -> Token[bool]:
    """Stop alias registration for output that never reaches the caller."""
    return _registration_suspended.set(True)


def resume_alias_registration(token: Token[bool]) -> None:
    """Restore alias registration as it was before the suspension."""
    _registration_suspended.reset(token)


def begin_alias_caller_scope() -> Token[_AliasCallerMap | None]:
    """Start an empty caller-binding scope for one tool invocation."""
    return _current_alias_callers.set({})


def reset_alias_caller_scope(token: Token[_AliasCallerMap | None]) -> None:
    """Restore the preceding caller-binding scope."""
    _current_alias_callers.reset(token)


def _frame(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return len(encoded).to_bytes(4, "big") + encoded


def _normalize_instance(instance: str) -> str:
    stripped = instance.strip().rstrip("/")
    if not stripped:
        return ""
    parsed = urlsplit(stripped)
    if not parsed.scheme or not parsed.netloc:
        return stripped.casefold()
    normalized_netloc = parsed.hostname.casefold() if parsed.hostname else ""
    if parsed.port is not None:
        normalized_netloc = f"{normalized_netloc}:{parsed.port}"
    return urlunsplit(
        (
            parsed.scheme.casefold(),
            normalized_netloc,
            parsed.path.rstrip("/"),
            parsed.query,
            "",
        )
    )


def record_alias_caller(
    service: ToolService,
    instance: str,
    *credential_parts: object,
) -> None:
    """Record a one-way caller fingerprint while an alias scope is active."""
    callers = _current_alias_callers.get()
    if callers is None:
        return
    material = tuple(
        part.strip()
        for part in credential_parts
        if isinstance(part, str) and part.strip()
    )
    if not material:
        return

    normalized_instance = _normalize_instance(instance)
    digest = hashlib.sha256(
        b"mcp-alias-caller-v1"
        + _frame(service.value)
        + _frame(normalized_instance)
        + b"".join(_frame(part) for part in material)
    ).hexdigest()
    updated = dict(callers)
    updated[service] = AliasCallerBinding(
        digest=digest,
        instance=normalized_instance,
    )
    _current_alias_callers.set(updated)


def _current_caller_binding(
    service: ToolService,
    instance: str,
) -> AliasCallerBinding | None:
    callers = _current_alias_callers.get()
    if callers is not None and service in callers:
        return callers[service]

    current_identity = CurrentIdentityResolver().resolve(service)
    if current_identity is None:
        return None
    normalized_instance = _normalize_instance(instance)
    digest = hashlib.sha256(
        b"mcp-alias-current-identity-v1"
        + _frame(service.value)
        + _frame(normalized_instance)
        + b"".join(_frame(value) for value in sorted(current_identity.identifiers))
    ).hexdigest()
    return AliasCallerBinding(
        digest=digest,
        instance=normalized_instance,
    )


def current_alias_caller_key(service: str, instance: str) -> str:
    """Return an opaque key of the caller and upstream of the current call.

    The key is the hashed caller binding of the running tool call: its
    credentials and the upstream instance they were sent to. Calls without a
    binding (no request credentials and no resolved current identity) use the
    server's own credentials and share the empty key.

    Args:
        service: ``jira``, ``bitbucket`` or ``confluence``.
        instance: The adapter's instance, used when no request binding exists.

    Returns:
        The key, or an empty string without a caller binding.
    """
    try:
        tool_service = ToolService(service)
    except ValueError:
        return ""
    binding = _current_caller_binding(tool_service, instance)
    if binding is None:
        return ""
    return f"{binding.instance}\x00{binding.digest}"


def is_identity_alias(value: object) -> bool:
    """Return whether a value uses the pseudonym alias wire format."""
    return isinstance(value, str) and value.startswith(_ALIAS_PREFIXES)


class AliasRoundtripRegistry:
    """Store short-lived raw identifiers behind caller-bound aliases."""

    def __init__(
        self,
        config: IdentityPrivacyConfig,
        *,
        clock: Callable[[], datetime] | None = None,
        max_entries: int = _DEFAULT_MAX_ENTRIES,
    ) -> None:
        if (
            config.alias_roundtrip_enabled
            and config.mode is not PrivacyMode.PSEUDONYMIZE
        ):
            raise ValueError("Alias roundtrip requires pseudonymize mode")
        if max_entries < 1:
            raise ValueError("Alias roundtrip max_entries must be positive")
        self._enabled = config.alias_roundtrip_enabled
        self._rotation_seconds = config.rotation_hours * 60 * 60
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._max_entries = max_entries
        self._records: OrderedDict[
            tuple[str, str, str, str],
            _AliasRecord,
        ] = OrderedDict()
        # Never above the smallest ``expires_at`` of the stored records.
        self._earliest_expiry = math.inf
        self._lock = threading.RLock()

    @property
    def enabled(self) -> bool:
        """Return whether roundtrip registration and resolution are active."""
        return self._enabled

    def register(
        self,
        *,
        service: ToolService,
        instance: str,
        alias: str,
        login: str | None,
        local_id: str | None,
    ) -> None:
        """Register an alias only within the active caller and tenant scope."""
        if not self._enabled or not is_identity_alias(alias) or not (login or local_id):
            return
        if _registration_suspended.get():
            return
        caller = _current_caller_binding(service, instance)
        if caller is None:
            return
        now = self._timestamp()
        record = _AliasRecord(
            login=login,
            local_id=local_id,
            expires_at=self._next_epoch_boundary(now),
        )
        key = (service.value, caller.instance, caller.digest, alias)
        with self._lock:
            self._remove_expired(now)
            previous = self._records.pop(key, None)
            if previous is not None:
                # One alias, two accounts (a colliding nickname, a hash
                # collision): it must resolve to neither, not to the last.
                conflict = previous.ambiguous or not (
                    _same_or_missing(previous.login, login)
                    and _same_or_missing(previous.local_id, local_id)
                )
                record = _AliasRecord(
                    login=None if conflict else (login or previous.login),
                    local_id=None if conflict else (local_id or previous.local_id),
                    expires_at=record.expires_at,
                    ambiguous=conflict,
                )
            while len(self._records) >= self._max_entries:
                self._records.popitem(last=False)
            self._records[key] = record
            self._earliest_expiry = min(self._earliest_expiry, record.expires_at)

    def resolve(
        self,
        *,
        service: ToolService,
        instance: str,
        alias: str,
        prefer_local_id: bool,
    ) -> str:
        """Resolve an alias or reject it without exposing mapping details."""
        if not self._enabled or not is_identity_alias(alias):
            return alias
        caller = _current_caller_binding(service, instance)
        if caller is None:
            raise AliasResolutionError("Identity alias is unknown or unauthorized")

        now = self._timestamp()
        key = (service.value, caller.instance, caller.digest, alias)
        with self._lock:
            self._remove_expired(now)
            record = self._records.get(key)
            if record is None:
                raise AliasResolutionError(
                    "Identity alias is unknown, expired, or unauthorized"
                )
            self._records.move_to_end(key)
        if record.ambiguous:
            raise AliasResolutionError(
                "Identity alias names more than one account; use the account id"
            )

        resolved = (
            record.local_id or record.login
            if prefer_local_id
            else record.login or record.local_id
        )
        if not resolved:
            raise AliasResolutionError("Identity alias has no writable identifier")
        return resolved

    def _timestamp(self) -> float:
        current = self._clock()
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("Alias roundtrip clock must be timezone-aware")
        return current.timestamp()

    def _next_epoch_boundary(self, timestamp: float) -> float:
        epoch = int(timestamp // self._rotation_seconds)
        return float((epoch + 1) * self._rotation_seconds)

    def _remove_expired(self, now: float) -> None:
        # Every register and resolve call comes here; scanning all records each
        # time made a body with many mentions quadratic. Records expire at
        # epoch boundaries, so skip the scan until the earliest one is due.
        if now < self._earliest_expiry:
            return
        expired = [
            key for key, record in self._records.items() if record.expires_at <= now
        ]
        for key in expired:
            self._records.pop(key, None)
        self._earliest_expiry = min(
            (record.expires_at for record in self._records.values()),
            default=math.inf,
        )


_active_registry: ContextVar[AliasRoundtripRegistry | None] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_active_alias_roundtrip_registry",
    default=None,
)


def begin_alias_roundtrip_registry_scope(
    registry: AliasRoundtripRegistry | None,
) -> Token[AliasRoundtripRegistry | None]:
    """Bind one server's alias registry to the current tool invocation."""
    return _active_registry.set(registry)


def reset_alias_roundtrip_registry_scope(
    token: Token[AliasRoundtripRegistry | None],
) -> None:
    """Restore the preceding request-local alias registry."""
    _active_registry.reset(token)


# The raw identifiers that aliases resolved to in the current tool call, with
# the alias each came from. An upstream error can echo such an identifier
# ("User 'login' cannot be assigned"); the privacy guard puts the alias back.
_resolved_in_call: ContextVar[dict[str, str] | None] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_resolved_aliases",
    default=None,
)


def begin_resolved_alias_scope() -> Token[dict[str, str] | None]:
    """Start collecting the aliases resolved during one tool invocation."""
    return _resolved_in_call.set({})


def reset_resolved_alias_scope(token: Token[dict[str, str] | None]) -> None:
    """Forget the aliases resolved during the finished tool invocation."""
    _resolved_in_call.reset(token)


def resolved_aliases_in_call() -> dict[str, str]:
    """Return raw identifier -> alias for the aliases this invocation resolved."""
    return dict(_resolved_in_call.get() or {})


def resolve_identity_alias(
    value: str,
    *,
    service: ToolService,
    instance: str,
    prefer_local_id: bool,
) -> str:
    """Resolve one write argument through the active registry when needed."""
    registry = _active_registry.get()
    if registry is None:
        return value
    resolved = registry.resolve(
        service=service,
        instance=instance,
        alias=value,
        prefer_local_id=prefer_local_id,
    )
    collected = _resolved_in_call.get()
    if collected is not None and resolved != value and is_identity_alias(value):
        collected[resolved] = value
    return resolved
