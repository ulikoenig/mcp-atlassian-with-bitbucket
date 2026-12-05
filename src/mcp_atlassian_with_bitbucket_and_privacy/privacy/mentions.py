"""Protect Jira wiki-markup user mentions inside free text.

Jira renders a mention as ``[~login]`` (Server/DC) or ``[~accountid:ID]``
(Cloud). Both carry a real identifier, so identity privacy must replace every
one of them before text leaves the server, whichever read path produced it.
The helper here is service-agnostic on purpose: callers pass the function that
turns a login into a pseudonymous alias, so the same code serves the privacy
adapter and the text preprocessors (and later ADF or HTML mention handling).
"""

from __future__ import annotations

import re
from collections.abc import Callable

NEUTRAL_MENTION = "@Nutzer"

#: A user profile URL, lower-cased and percent-decoded: Server/DC personal
#: spaces and profile actions, and Cloud ``/people/<account ID>`` pages.
USER_PROFILE_URL = re.compile(
    r"/(?:display/~|spaces/~|(?:users/)?(?:viewuserprofile|userinfo|viewuser)"
    r"\.action|secure/viewprofile\.jspa"
    r"|people/(?:\d+:[0-9a-f-]{20,}|[0-9a-f]{24})(?:[/?#]|$))"
)
_OPENER = "[~"
_ACCOUNT_ID_PREFIX = "accountid:"
_CLOSER = re.compile(r"\]")
_PLAUSIBLE_LOGIN = re.compile(r"[A-Za-z0-9._@+\-]+")


class _NextIndex:
    """Cached "next match at or after pos" for rising start positions."""

    def __init__(self, text: str, pattern: re.Pattern[str]) -> None:
        self._text = text
        self._pattern = pattern
        self._searched_from = 0
        self._found = -1

    def __call__(self, pos: int) -> int:
        if self._searched_from <= pos <= self._found:
            return self._found
        match = self._pattern.search(self._text, pos)
        self._searched_from = pos
        self._found = match.start() if match else len(self._text)
        return self._found


def protect_jira_mentions(
    text: str,
    alias_for_login: Callable[[str], str | None],
) -> str:
    """Replace every ``[~...]`` mention with an alias or a neutral placeholder.

    ``[~accountid:...]`` mentions and mentions without a stable alias become
    ``@Nutzer``; a login mention becomes ``@<alias>``. A mention is matched up
    to the first ``]``, whatever it contains, so no identifier survives;
    unclosed openers are left alone. Only plausible logins are looked up, once
    per call. Runs in linear time.

    Args:
        text: Free text that may contain mentions.
        alias_for_login: Returns the pseudonymous alias for a login, or None.

    Returns:
        The text without any mention identifier.
    """
    if _OPENER not in text:
        return text
    close = _NextIndex(text, _CLOSER)
    any_closer = text.rfind("]")
    aliases: dict[str, str | None] = {}
    parts: list[str] = []
    copied = pos = 0
    while (start := text.find(_OPENER, pos)) != -1:
        body = start + len(_OPENER)
        if start > any_closer:
            break
        if text[body : body + len(_ACCOUNT_ID_PREFIX)].casefold() == (
            _ACCOUNT_ID_PREFIX
        ):
            end = text.find("]", body, len(text))
            replacement = NEUTRAL_MENTION
        else:
            end = close(body)
            if end == len(text):
                break
            login = text[body:end]
            alias = None
            if _PLAUSIBLE_LOGIN.fullmatch(login):
                if login not in aliases:
                    aliases[login] = alias_for_login(login)
                alias = aliases[login]
            replacement = f"@{alias}" if alias else NEUTRAL_MENTION
        if end == -1:
            break
        parts.append(text[copied:start])
        parts.append(replacement)
        copied = pos = end + 1
    parts.append(text[copied:])
    return "".join(parts)
