"""Protection of git identities inside free commit text.

A squash or merge commit lists the commits it combines in its message, each
with an ``Author: Name <user@host>`` line, and many messages end with
trailers such as ``Co-authored-by:`` or ``Signed-off-by:``. The people named
there need not appear anywhere else in the response, so a replacement of the
identities a response knows from its structured fields leaves them in clear.

:func:`protect_git_identities` finds them by their shape instead: a trailer
line, a ``Name <address>`` pair anywhere in the text and, as a last pass, any
remaining mail address.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from ..utils.url_redaction import scrub_url_userinfo
from .mentions import NEUTRAL_EMAIL

#: Trailer keys git and the common forges write before a person.
_TRAILER_KEYS = (
    "author",
    "committer",
    "co-authored-by",
    "signed-off-by",
    "reviewed-by",
    "acked-by",
    "tested-by",
    "reported-by",
    "suggested-by",
    "helped-by",
)
#: Every line break ``str.splitlines`` knows: ``\n``, ``\r\n``, a lone ``\r``
#: and the rarer separators.
_LINE_BREAK = "\\r\\n\\x0b\\x0c\\x1c-\\x1e\\x85\\u2028\\u2029"
#: A trailer line. The anchors are spelled out, as ``^`` of ``re.MULTILINE``
#: knows only ``\n``. A trailer starts after every line break, but its value
#: runs to ``\r`` or ``\n`` only, so a rarer separator inside a name cannot cut
#: the name short. The replacement strips trailing blanks.
_TRAILER = re.compile(
    rf"(?:\A|(?<=[{_LINE_BREAK}]))(?P<lead>[ \t>*-]*(?:"
    + "|".join(re.escape(key) for key in _TRAILER_KEYS)
    + r")[ \t]*:[ \t]*)(?P<value>[^\r\n]*)",
    re.IGNORECASE,
)
_ADDRESS = r"[^<>@\s]{1,64}@[^<>\s]{1,255}"
#: ``Name <address>`` in running text: at most four words of name directly
#: before the address, none of them crossing a line, a bracket or a colon.
_INLINE_IDENTITY = re.compile(
    r"(?P<name>(?:[^\s<>:;()\[\]\"]+[ \t]+){0,3}[^\s<>:;()\[\]\"]+)?[ \t]*"
    r"<(?P<address>" + _ADDRESS + r")>"
)
_IDENTITY_VALUE = re.compile(r"^(?P<name>[^<>]*?)[ \t]*<(?P<address>[^<>]*)>$")
#: A bare mail address; ``scheme://user@host`` is the userinfo of a URL.
_LOOSE_ADDRESS = re.compile(
    r"(?<![\w.%+\-/])(?<!://)[\w.%+\-]{1,64}@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+"
)
_PROTECTED_PREFIXES = ("pid:", "anon:")


def protect_git_identities(text: str, alias: Callable[[str], str]) -> str:
    """Replace the people a free commit text names by their alias.

    Each person becomes ``alias(name)``, derived from the name only, so the
    alias matches the one the response gives an author of the same name. A
    value without a name is derived from its address. Addresses that remain
    become the neutral address placeholder.

    Args:
        text: Commit message, pull-request description or comment text.
        alias: Returns the protected identifier of a person's name.

    Returns:
        The text with trailer values, ``Name <address>`` pairs and mail
        addresses replaced; everything else unchanged.
    """
    if not text:
        return text
    if "://" in text and "@" in text:
        # URL userinfo first: the address rules below would take the tail of
        # ``user:password@host`` for a mail address, consume its ``@`` and so
        # hide the login and the password from the userinfo scrubber.
        text = scrub_url_userinfo(text)
    text = _TRAILER.sub(
        lambda match: match.group("lead") + _alias_of_value(match["value"], alias),
        text,
    )
    if "<" in text:
        text = _INLINE_IDENTITY.sub(
            lambda match: _alias_of_value(match.group(0).strip(), alias), text
        )
    if "@" in text:
        text = _LOOSE_ADDRESS.sub(NEUTRAL_EMAIL, text)
    return text


def _alias_of_value(value: str, alias: Callable[[str], str]) -> str:
    """Alias of a trailer value: ``Name <address>``, a name or an address."""
    value = value.strip()
    identity = _IDENTITY_VALUE.match(value)
    if identity is not None:
        value = identity["name"].strip() or identity["address"].strip()
    if not value or value.startswith(_PROTECTED_PREFIXES) or value == NEUTRAL_EMAIL:
        # Already protected; a protected name drops its address.
        return value
    return alias(value)
