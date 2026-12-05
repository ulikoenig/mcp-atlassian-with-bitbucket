"""Protect Jira wiki-markup user mentions inside free text.

Jira renders a mention as ``[~login]`` (Server/DC) or ``[~accountid:ID]``
(Cloud). Both carry a real identifier, so identity privacy must replace every
one of them before text leaves the server, whichever read path produced it.
The helper here is service-agnostic on purpose: callers pass the function that
turns a login into a pseudonymous alias, so the same code serves the privacy
adapter and the text preprocessors (and later ADF or HTML mention handling).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

NEUTRAL_MENTION = "@Nutzer"

#: A user profile URL, lower-cased and percent-decoded: Server/DC personal
#: spaces and profile actions, and Cloud ``/people/<account ID>`` pages.
USER_PROFILE_URL = re.compile(
    r"/(?:display/~|spaces/~|(?:users/)?(?:viewuserprofile|userinfo|viewuser)"
    r"\.action|secure/viewprofile\.jspa"
    r"|people/(?:\d+:[0-9a-f-]{20,}|[0-9a-f]{24})(?:[/?#]|$))"
)


def is_user_profile_url(value: Any) -> bool:
    """Tell whether a value is a string that is a user profile page URL."""
    return isinstance(value, str) and bool(
        USER_PROFILE_URL.search(unquote(value).casefold())
    )


_ADF_CARD_TYPES = frozenset({"inlineCard", "blockCard", "embedCard"})


def contains_user_profile_url(value: Any) -> bool:
    """Tell whether any string inside a JSON-like value is a profile URL."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif is_user_profile_url(item):
            return True
    return False


def neutral_adf_node(node: dict[str, Any]) -> dict[str, Any] | None:
    """Return the neutral replacement of an ADF node that names a person.

    A mention node holds the display name and account ID, whatever shape its
    attributes have. A smart link holds the profile URL and often the name of
    the person it points at. A text node that links to a profile page shows
    the person's name. None means the node does not name a person.
    """
    node_type = node.get("type")
    if not isinstance(node_type, str):
        return None
    if node_type == "mention" or (
        node_type in _ADF_CARD_TYPES and contains_user_profile_url(node.get("attrs"))
    ):
        return {"type": "mention", "attrs": {"text": NEUTRAL_MENTION}}
    marks = node.get("marks")
    if node_type == "text" and isinstance(marks, list):
        for mark in marks:
            if (
                isinstance(mark, dict)
                and mark.get("type") == "link"
                and contains_user_profile_url(mark.get("attrs"))
            ):
                return {"type": "text", "text": NEUTRAL_MENTION}
    return None


def neutralise_adf_json(text: str) -> str:
    """Replace the persons in an ADF document held as a JSON string.

    A string field can carry a whole ADF document as JSON text. Only a string
    that parses as a JSON object or array is touched, and only when it names
    a person; any other string comes back unchanged. A document too deeply
    nested to inspect is replaced by the neutral placeholder. A string inside
    the document that is JSON text again is inspected the same way.
    """
    if text.lstrip()[:1] not in ("{", "[", '"'):
        return text
    try:
        document = json.loads(text)
        neutral = _neutralise_adf(document)
        if neutral == document:
            return text
        return json.dumps(neutral, ensure_ascii=False)
    except ValueError:
        return text
    except RecursionError:
        return NEUTRAL_MENTION


def _neutralise_adf(value: Any) -> Any:
    if isinstance(value, dict):
        replacement = neutral_adf_node(value)
        if replacement is not None:
            return replacement
        return {key: _neutralise_adf(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_neutralise_adf(item) for item in value]
    if isinstance(value, str):
        return neutralise_adf_json(value)
    return value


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
