"""Case-insensitive replacement of known identities inside URL-shaped strings.

A Bitbucket personal project (Server/DC key ``~LOGIN``) or personal workspace
(Cloud slug, uuid) names its owner in the enclosing repository and pull-request
URLs as well. The adapter collects the owner's identifiers per response and
uses :class:`IdentityScrub` to replace them wherever they appear in a URL or an
identifier field, whatever their letter case or percent-encoding.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, quote_plus, unquote

from ..exceptions import IdentityFreeError

PERSONAL_PROJECT_NAME_PLACEHOLDER = "Personal project"
PERSONAL_WORKSPACE_NAME_PLACEHOLDER = "Personal workspace"

# A token is replaced only as a whole word: a login inside a longer word
# stays. The character before a Server/DC key may be the ``~`` or its
# percent-encoding ``%7E``; a uuid inside an encoded brace follows ``%7B``.
_LEFT = r"(?:(?<![A-Za-z0-9])|(?<=%7[BbEe]))"
_RIGHT = r"(?![A-Za-z0-9])"


@dataclass
class IdentityScrub:
    """Identifiers of the personal owners found in one Bitbucket response."""

    #: casefolded identifier (login, slug, uuid, display name) -> replacement
    replacements: dict[str, str] = field(default_factory=dict)
    #: casefolded login or workspace slug -> protected identifier
    logins: dict[str, str] = field(default_factory=dict)
    #: casefolded slugs of workspaces that belong to a protected person
    workspace_slugs: set[str] = field(default_factory=set)
    #: first ``full_name`` segment of every repository object without owner
    stub_heads: list[str] = field(default_factory=list)
    #: casefolded login, slug or uuid (no ``~``, no braces) that names a
    #: personal project or workspace whose owner is protected
    personal_heads: set[str] = field(default_factory=set)
    #: the same for repositories owned by a Cloud team, which is no person
    team_heads: set[str] = field(default_factory=set)
    _pattern: re.Pattern[str] | None = field(default=None, repr=False)

    def add(self, raw: str, replacement: str) -> None:
        """Register an identifier and its encoded variants."""
        text = raw.strip()
        if not text or not replacement:
            return
        if text.startswith("{") and text.endswith("}"):
            text = text[1:-1].strip()  # uuid: also matches %7B..%7D
        if not text:
            return
        for variant in (text, quote(text, safe=""), quote_plus(text)):
            self.replacements.setdefault(variant.casefold(), replacement)
        # A replacement already in the text (the walk substituted it) maps to
        # itself, so a token inside it is not replaced a second time.
        self.replacements.setdefault(replacement.casefold(), replacement)
        self._pattern = None

    def __bool__(self) -> bool:
        return bool(self.replacements or self.logins or self.workspace_slugs)

    def apply(self, text: str) -> str:
        """Return ``text`` with every registered identifier replaced."""
        if not self.replacements:
            return text
        if self._pattern is None:
            tokens = sorted(self.replacements, key=len, reverse=True)
            self._pattern = re.compile(
                _LEFT
                + "("
                + "|".join(re.escape(token) for token in tokens)
                + ")"
                + _RIGHT,
                re.IGNORECASE,
            )
        return self._pattern.sub(
            lambda match: self.replacements[match.group(1).casefold()], text
        )

    def apply_full_name(self, text: str) -> str:
        """Scrub a ``workspace/repository`` name, also by its first segment."""
        head, separator, tail = text.partition("/")
        replacement = self.logins.get(head.casefold())
        if separator and replacement is not None:
            return replacement + separator + self.apply(tail)
        return self.apply(text)


# --- caller addressing of personal projects and workspaces --------------------

#: Tool arguments that name a Bitbucket project or workspace.
_ADDRESS_ARGUMENTS = (
    "workspace",
    "target_workspace",
    "project_key",
    "target_project_key",
)
#: ``project:KEY`` and ``repo:KEY/slug`` modifiers of a code search query.
_SEARCH_MODIFIER = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?:project|repo)\s*:\s*"
    r"(?:\"([^\"]*)\"|'([^']*)'|(\S+))"
)
_addressed: ContextVar[frozenset[str] | None] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_bitbucket_addressed", default=None
)


class PersonalAddressingError(IdentityFreeError):
    """A call addressed a personal project or workspace by its owner's login."""


def _decoded(value: str) -> str:
    text = value
    for _ in range(5):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return text.strip()


def normalize_owner_head(value: str) -> str:
    """Return the comparable form of a project key, workspace slug or uuid.

    Percent-encoding is removed, then a leading ``~`` and enclosing braces,
    and the result is casefolded.
    """
    text = _decoded(value)
    if text.startswith("~"):
        text = text[1:]
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1]
    return text.strip().casefold()


def _addressed_values(arguments: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Return ``(argument, value)`` for each project or workspace the caller named."""
    values: list[tuple[str, str]] = []
    for name in _ADDRESS_ARGUMENTS:
        value = arguments.get(name)
        if isinstance(value, str) and value.strip():
            values.append((name, value))
    repo_slug = arguments.get("repo_slug")
    if isinstance(repo_slug, str) and "/" in _decoded(repo_slug):
        values.append(("repo_slug", _decoded(repo_slug).partition("/")[0]))
    query = arguments.get("query")
    if isinstance(query, str):
        for match in _SEARCH_MODIFIER.finditer(_decoded(query)):
            value = next(group for group in match.groups() if group is not None)
            values.append(("query", value.strip().partition("/")[0]))
    return values


def refuse_personal_addressing(arguments: Mapping[str, Any] | None) -> None:
    """Refuse a personal project key (``~LOGIN``) typed by the caller.

    A Server/DC personal project is keyed by its owner's login. Its key, owner
    and links come back as the owner's alias, so a call that names it by login
    would tell the caller which alias belongs to that login. The key is
    refused before any upstream request, in any letter case and
    percent-encoding, in a project or workspace argument, in a
    ``PROJECT/slug`` repository and in the ``project:`` and ``repo:``
    modifiers of a code search.

    Raises:
        PersonalAddressingError: A personal project key was passed.
    """
    for name, value in _addressed_values(arguments or {}):
        if _decoded(value).startswith("~"):
            raise PersonalAddressingError(
                f"{name}: personal projects ('~' keys) cannot be addressed "
                "while identity privacy is enabled, because their key names "
                "the owner"
            )


def begin_addressed_scope(
    arguments: Mapping[str, Any] | None,
) -> Token[frozenset[str] | None]:
    """Remember the projects and workspaces the current tool call named."""
    heads = frozenset(
        head
        for _, value in _addressed_values(arguments or {})
        if (head := normalize_owner_head(value))
    )
    return _addressed.set(heads)


def reset_addressed_scope(token: Token[frozenset[str] | None]) -> None:
    """Forget the projects and workspaces of the finished tool call."""
    _addressed.reset(token)


def addressed_heads() -> frozenset[str]:
    """Return the normalized projects and workspaces the current call named."""
    return _addressed.get() or frozenset()
