"""Protection of git identities inside free commit text.

A squash or merge commit lists the commits it combines in its message, each
with an ``Author: Name <user@host>`` line, and many messages end with
trailers such as ``Co-authored-by:`` or ``Signed-off-by:``. The people named
there need not appear anywhere else in the response, so a replacement of the
identities a response knows from its structured fields leaves them in clear.

:func:`protect_git_identities` finds them by their shape instead: a trailer
line, a ``Name <address>`` pair anywhere in the text and, as a last pass, any
remaining mail address.

The text comes from anyone who can write a commit message or a comment, so
every pass takes time linear in its length: no pattern lets two unbounded
quantifiers compete for the same characters, and the name before an address
is found by walking back from the address instead of trying every offset.
A text longer than ``MAX_TEXT_LENGTH`` is withheld as a whole, so that one
response cannot hold the shared event loop for long either.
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
#: ``<address>`` of a ``Name <address>`` pair in running text.
_BRACKETED_ADDRESS = re.compile(r"<(?P<address>" + _ADDRESS + r")>")
#: A character of a name word: no blank, bracket, colon or quote.
_NAME_CHARACTER = re.compile(r"[^\s<>:;()\[\]\"]")
#: Words of a name directly before the address, none of them crossing a line,
#: a bracket or a colon.
_MAX_NAME_WORDS = 4
_IDENTITY_VALUE = re.compile(r"^(?P<name>[^<>]*)<(?P<address>[^<>]*)>$")
#: A bare mail address; ``scheme://user@host`` is the userinfo of a URL.
_LOOSE_ADDRESS = re.compile(
    r"(?<![\w.%+\-/])(?<!://)[\w.%+\-]{1,64}@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+"
)
_PROTECTED_PREFIXES = ("pid:", "anon:")
#: Longer texts are withheld instead of protected (fail closed).
MAX_TEXT_LENGTH = 256 * 1024
#: Replacement for a text longer than ``MAX_TEXT_LENGTH``.
WITHHELD_TEXT = "[withheld: text too long for identity protection]"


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
        addresses replaced; everything else unchanged. A text longer than
        ``MAX_TEXT_LENGTH`` becomes ``WITHHELD_TEXT``.
    """
    if not text:
        return text
    if len(text) > MAX_TEXT_LENGTH:
        return WITHHELD_TEXT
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
        text = _replace_inline_identities(text, alias)
    if "@" in text:
        text = _LOOSE_ADDRESS.sub(NEUTRAL_EMAIL, text)
    return text


def _replace_inline_identities(text: str, alias: Callable[[str], str]) -> str:
    """Replace each ``Name <address>`` pair, with up to four words of name."""
    parts: list[str] = []
    done = 0
    for match in _BRACKETED_ADDRESS.finditer(text):
        start = _name_start(text, match.start(), done)
        parts.append(text[done:start])
        parts.append(_alias_of_value(text[start : match.end()], alias))
        done = match.end()
    if not parts:
        return text
    parts.append(text[done:])
    return "".join(parts)


def _name_start(text: str, bracket: int, lower: int) -> int:
    """Return where the name before ``text[bracket]`` starts, not before ``lower``.

    The name is up to ``_MAX_NAME_WORDS`` words separated by spaces or tabs;
    blanks between name and bracket belong to the pair. Without a name the
    pair starts with those blanks. Each character is looked at once, as
    ``lower`` is the end of the previous pair.
    """
    position = _skip_blanks(text, bracket, lower)
    start = position
    for _ in range(_MAX_NAME_WORDS):
        word = position
        while word > lower and _NAME_CHARACTER.match(text[word - 1]):
            word -= 1
        if word == position:
            break
        start = word
        position = _skip_blanks(text, word, lower)
        if position == word:
            break
    return start


def _skip_blanks(text: str, position: int, lower: int) -> int:
    """Return the start of the run of spaces and tabs ending at ``position``."""
    while position > lower and text[position - 1] in " \t":
        position -= 1
    return position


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
