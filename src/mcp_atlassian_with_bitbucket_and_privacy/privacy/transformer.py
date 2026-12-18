"""Service-adapter dispatch for identity response transformations."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
from types import MappingProxyType
from typing import Any, Protocol

from .alias_roundtrip import AliasRoundtripRegistry
from .config import IdentityPrivacyConfig
from .current_user import CurrentIdentity
from .person_index import PersonIndex
from .registry import ToolResponsePolicy, ToolService


class PrivacyTransformationError(RuntimeError):
    """Raised when a protected response cannot be transformed safely."""


class IdentityResponseAdapter(Protocol):
    """Contract implemented by Jira, Confluence, and Bitbucket adapters."""

    def transform(
        self,
        *,
        tool_name: str,
        policy: ToolResponsePolicy,
        value: Any,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        """Return a protected copy of one canonical tool response."""
        ...


class IdentityResponseTransformer:
    """Dispatch canonical responses to explicitly registered service adapters."""

    def __init__(
        self,
        adapters: Mapping[ToolService, IdentityResponseAdapter] | None = None,
    ) -> None:
        self._adapters = MappingProxyType(dict(adapters or {}))

    @classmethod
    def from_config(
        cls,
        config: IdentityPrivacyConfig,
        *,
        clock: Callable[[], datetime] | None = None,
        alias_roundtrip_registry: AliasRoundtripRegistry | None = None,
        person_index: PersonIndex | None = None,
    ) -> IdentityResponseTransformer:
        """Build the adapters currently available in the privacy MVP."""
        from .bitbucket_adapter import BitbucketIdentityAdapter
        from .confluence_adapter import ConfluenceIdentityAdapter
        from .jira_adapter import JiraIdentityAdapter

        return cls(
            {
                ToolService.JIRA: JiraIdentityAdapter(
                    config,
                    clock=clock,
                    alias_roundtrip_registry=alias_roundtrip_registry,
                    person_index=person_index,
                ),
                ToolService.BITBUCKET: BitbucketIdentityAdapter(
                    config,
                    clock=clock,
                    alias_roundtrip_registry=alias_roundtrip_registry,
                    person_index=person_index,
                ),
                ToolService.CONFLUENCE: ConfluenceIdentityAdapter(
                    config,
                    clock=clock,
                    alias_roundtrip_registry=alias_roundtrip_registry,
                    person_index=person_index,
                ),
            }
        )

    def person_alias(self, service: ToolService, text: str) -> str | None:
        """Return the alias of a known person a whole text names, or None."""
        method = getattr(self._adapters.get(service), "person_alias", None)
        alias = method(text) if callable(method) else None
        return alias if isinstance(alias, str) else None

    def replace_known_persons(
        self,
        service: ToolService,
        text: str,
        *,
        unresolved: str,
        all_callers: bool = False,
    ) -> str:
        """Replace each known person a text names by the person's alias.

        ``all_callers`` also uses people seen by other callers; only for text
        that never reaches a caller.
        """
        method = getattr(self._adapters.get(service), "replace_known_persons", None)
        if not callable(method):
            return text
        replaced = method(text, unresolved=unresolved, all_callers=all_callers)
        return replaced if isinstance(replaced, str) else text

    def alias_for_login(self, service: ToolService, login: str) -> str | None:
        """Return the alias a service's adapter gives a login used in mentions.

        A mention in a Jira text gets the Jira alias and one in a Confluence
        page the Confluence alias, so that at ``connector`` and ``instance``
        correlation scope a mention carries the same alias as the person's
        user object in that service and none of another service. A service
        without login aliases gives None (the mention becomes neutral).
        """
        method = getattr(self._adapters.get(service), "alias_for_login", None)
        alias = method(login) if callable(method) else None
        return alias if isinstance(alias, str) else None

    def transform(
        self,
        *,
        tool_name: str,
        policy: ToolResponsePolicy,
        value: Any,
        current_identity: CurrentIdentity | None = None,
    ) -> Any:
        """Transform a response or fail closed when no adapter is available."""
        adapter = self._adapters.get(policy.service)
        if adapter is None:
            message = (
                "No identity privacy adapter registered for service: "
                f"{policy.service.value}"
            )
            raise PrivacyTransformationError(message)
        return adapter.transform(
            tool_name=tool_name,
            policy=policy,
            value=value,
            current_identity=current_identity,
        )
