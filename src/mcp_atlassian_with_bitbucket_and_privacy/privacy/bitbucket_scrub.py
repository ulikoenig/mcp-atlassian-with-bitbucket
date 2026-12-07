"""Case-insensitive replacement of known identities inside URL-shaped strings.

A Bitbucket personal project (Server/DC key ``~LOGIN``) or personal workspace
(Cloud slug, uuid) names its owner in the enclosing repository and pull-request
URLs as well. The adapter collects the owner's identifiers per response and
uses :class:`IdentityScrub` to replace them wherever they appear in a URL or an
identifier field, whatever their letter case or percent-encoding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote, quote_plus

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
