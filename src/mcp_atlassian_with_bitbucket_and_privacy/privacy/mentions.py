"""Protect Jira wiki-markup user mentions inside free text.

Jira renders a mention as ``[~login]`` (Server/DC) or ``[~accountid:ID]``
(Cloud). Both carry a real identifier, so identity privacy must replace every
one of them before text leaves the server, whichever read path produced it.
The helper here is service-agnostic on purpose: callers pass the function that
turns a login into a pseudonymous alias, so the same code serves the privacy
adapter and the text preprocessors (and later ADF or HTML mention handling).
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable, Iterable
from contextvars import ContextVar, Token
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


_JIRA_PROFILE_PREFIX = re.compile(r"secure/viewprofile\.jspa\?")
_JIRA_PROFILE_PREFIX_ANY_CASE = re.compile(_JIRA_PROFILE_PREFIX.pattern, re.IGNORECASE)


def jira_profile_login(url: str, *, ignore_case: bool = False) -> str | None:
    """Return the raw ``name`` parameter of a Jira ``viewprofile.jspa`` URL.

    The query of the first profile prefix is read once and split on ``&``, so
    the time is linear in the URL length however often the prefix repeats. The
    last ``name=`` parameter wins, as in the pattern this replaces.
    """
    prefix = _JIRA_PROFILE_PREFIX_ANY_CASE if ignore_case else _JIRA_PROFILE_PREFIX
    match = prefix.search(url)
    if match is None:
        return None
    query = url[match.end() :].partition("#")[0]
    for param in reversed(query.split("&")):
        key, sep, value = param.partition("=")
        if sep and value and (key.casefold() if ignore_case else key) == "name":
            return value
    return None


def is_user_profile_url(value: Any) -> bool:
    """Tell whether a value is a string that is a user profile page URL."""
    return isinstance(value, str) and bool(
        USER_PROFILE_URL.search(unquote(value).casefold())
    )


_ADF_CARD_TYPES = frozenset({"inlineCard", "blockCard", "embedCard"})


def _contains_url(value: Any, is_wanted: Callable[[Any], bool]) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif is_wanted(item):
            return True
    return False


def contains_user_profile_url(value: Any) -> bool:
    """Tell whether any string inside a JSON-like value is a profile URL."""
    return _contains_url(value, is_user_profile_url)


NEUTRAL_EMAIL = "[E-Mail-Adresse]"

_MAILTO = "mailto:"
#: Characters a browser drops in front of a URL before it reads the scheme.
_URL_LEADING = "".join(map(chr, range(0x21)))
_URL_STRIPPED = re.compile(r"[\t\r\n]+")


def is_mailto_url(value: Any) -> bool:
    """Tell whether a value is a string that is a ``mailto:`` URL."""
    if not isinstance(value, str):
        return False
    # Browsers drop tab, CR and LF anywhere in a URL.
    head = _URL_STRIPPED.sub("", value.lstrip(_URL_LEADING)[:64])
    if head[: len(_MAILTO)].casefold() != _MAILTO:
        return False
    # A card title such as "Mailto: foo" is no link: it needs an address.
    return "@" in value or "%40" in value.casefold()


def contains_mailto_url(value: Any) -> bool:
    """Tell whether any string inside a JSON-like value is a ``mailto:`` URL."""
    return _contains_url(value, is_mailto_url)


#: Words in a smart link's ``@type`` (JSON-LD) that mark it as a person; whole
#: words only, so ``UserStory`` or ``Accounting`` do not count.
_PERSON_CARD_TYPE = re.compile(r"(?<![a-z])(?:person|user|account)(?![a-z])")


def _is_person_card(attrs: Any) -> bool:
    """Tell whether the attributes of a smart link describe a person.

    A Person smart link holds the name in ``data`` and usually the profile URL,
    which :func:`contains_user_profile_url` finds. Without a URL two shapes
    remain: ``data["@type"]`` (or ``type``) names a person or user, and a
    ``data.name`` with no URL anywhere, which no link to a document has. The
    second is a fail-closed guess: an unresolved card that shows only a title
    is hidden too.
    """
    if not isinstance(attrs, dict):
        return False
    data = attrs.get("data")
    if not isinstance(data, dict):
        return False
    for key in ("@type", "type"):
        declared = data.get(key)
        for item in declared if isinstance(declared, list) else (declared,):
            if isinstance(item, str) and _PERSON_CARD_TYPE.search(item.casefold()):
                return True
    has_url = any(
        isinstance(source.get("url"), str) and source["url"].strip()
        for source in (attrs, data)
    )
    name = data.get("name")
    return not has_url and isinstance(name, str) and bool(name.strip())


def neutral_adf_node(node: dict[str, Any]) -> dict[str, Any] | None:
    """Return the neutral replacement of an ADF node that names a person.

    A mention node holds the display name and account ID, whatever shape its
    attributes have. A smart link holds the profile URL and often the name of
    the person it points at; a smart link that declares itself a person, or
    shows a name and no URL, names one too. A text node that links to a
    profile page shows the person's name. A smart link or link text whose
    target is a ``mailto:`` URL holds an address and becomes the neutral
    e-mail placeholder. None means the node does not name a person.
    """
    node_type = node.get("type")
    if not isinstance(node_type, str):
        return None
    is_card = node_type in _ADF_CARD_TYPES
    if node_type == "mention" or (
        is_card
        and (
            contains_user_profile_url(node.get("attrs"))
            or _is_person_card(node.get("attrs"))
        )
    ):
        return {"type": "mention", "attrs": {"text": NEUTRAL_MENTION}}
    if is_card and contains_mailto_url(node.get("attrs")):
        return {"type": "text", "text": NEUTRAL_EMAIL}
    marks = node.get("marks")
    if node_type == "text" and isinstance(marks, list):
        for mark in marks:
            if isinstance(mark, dict) and mark.get("type") == "link":
                if contains_user_profile_url(mark.get("attrs")):
                    return {"type": "text", "text": NEUTRAL_MENTION}
                if contains_mailto_url(mark.get("attrs")):
                    return {"type": "text", "text": NEUTRAL_EMAIL}
    return None


def neutral_node_text(replacement: dict[str, Any]) -> str:
    """Return the plain text of a node that ``neutral_adf_node`` returned."""
    text = replacement.get("text")
    return text if isinstance(text, str) else NEUTRAL_MENTION


def neutralise_adf_json(text: str) -> str:
    """Replace the persons in an ADF document held as a JSON string.

    A string field can carry a whole ADF document as JSON text. Only a string
    that parses as a JSON object or array is touched, and only when it names
    a person; any other string comes back unchanged. A document too deeply
    nested to inspect is replaced by the neutral placeholder. A string inside
    the document that is JSON text again is inspected the same way.
    """
    if text.lstrip()[:1] in ("{", "[", '"'):
        try:
            document = json.loads(text)
        except ValueError:
            return _neutralise_embedded_adf(text)
        except RecursionError:
            return NEUTRAL_MENTION
        try:
            neutral = _neutralise_adf(document)
        except RecursionError:
            return NEUTRAL_MENTION
        if neutral == document:
            return text
        return json.dumps(neutral, ensure_ascii=False)
    return _neutralise_embedded_adf(text)


#: Start of an ADF-looking JSON object or array: ``{"type":``, ``[{"version":``.
_EMBEDDED_ADF_START = re.compile(
    r'[\[{]\s*(?:\{\s*)?"(?:type|version|attrs|content|marks|text)"\s*:'
)
#: Failed parse attempts per string; keeps the scan linear in the text.
_MAX_EMBEDDED_ATTEMPTS = 64


def _neutralise_embedded_adf(text: str) -> str:
    """Replace the persons in ADF JSON that follows prose in a string.

    Comments and descriptions exported by other tools hold ADF behind a
    sentence. Each ADF-looking opening bracket is tried as the start of a JSON
    value (at most ``_MAX_EMBEDDED_ATTEMPTS`` failed tries per string, which
    keeps the cost linear); a value that parses and names a person is replaced
    by its neutral form, everything else stays byte for byte. A value too
    deeply nested to read, and the rest of a text after the last allowed
    failed try, are replaced by the neutral placeholder (fail closed).
    """
    if _EMBEDDED_ADF_START.search(text) is None:
        return text
    decoder = json.JSONDecoder()
    parts: list[str] = []
    copied = pos = failures = 0
    while True:
        found = _EMBEDDED_ADF_START.search(text, pos)
        if found is None:
            break
        start = found.start()
        if failures >= _MAX_EMBEDDED_ATTEMPTS:
            # Too many candidates that are no JSON to inspect them all: fail
            # closed, the remainder (which may hold a person) is not passed on.
            parts.append(text[copied:start])
            parts.append(NEUTRAL_MENTION)
            return "".join(parts)
        try:
            document, end = decoder.raw_decode(text, start)
            neutral = _neutralise_adf(document)
        except ValueError:
            failures += 1
            pos = start + 1
            continue
        except RecursionError:
            return text[:start] + NEUTRAL_MENTION
        pos = end
        if neutral != document:
            parts.append(text[copied:start])
            parts.append(json.dumps(neutral, ensure_ascii=False))
            copied = end
    parts.append(text[copied:])
    return "".join(parts)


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


#: ``mailto:`` with the tab, CR and LF a browser ignores between its letters.
_MAILTO_PATTERN = re.compile(
    r"[\t\r\n]*".join(re.escape(char) for char in _MAILTO), re.IGNORECASE
)
#: End of an unquoted mail target; an apostrophe belongs to the address.
_TARGET_STOP = re.compile(r"[\s\"<>()\[\]|{}`]")
#: End of a mail target inside a quoted attribute value.
_QUOTED_TARGET_STOP = {
    '"': re.compile(r"[\"<>\n]"),
    "'": re.compile(r"['<>\n]"),
}
_TARGET_TRAILING = ",.;:!?"
_ADDRESS_SEPARATORS = re.compile(r"[,;]")

_EMAIL_KEYS = frozenset({"email", "emailAddress"})
_MAX_LOCAL_PART = 64
_MAX_DOMAIN = 255
_LOCAL_EXTRA = frozenset("._%+-'")
_DOMAIN_EXTRA = frozenset(".-")
_LEADING_TRIM = "'.-"
_TRAILING_TRIM = ".-"


def _mailto_target_end(text: str, start: int, body: int) -> int:
    quote = text[start - 1] if start else ""
    stop = _QUOTED_TARGET_STOP.get(quote, _TARGET_STOP).search(text, body)
    end = stop.start() if stop else len(text)
    if quote not in _QUOTED_TARGET_STOP:
        # Sentence punctuation after an unquoted URL is not part of it.
        while end > body and text[end - 1] in _TARGET_TRAILING:
            end -= 1
    return end


def _mailto_addresses(target: str) -> set[str]:
    addresses = unquote(target.partition("?")[0])
    return {
        part.strip().casefold()
        for part in _ADDRESS_SEPARATORS.split(addresses)
        if "@" in part
    }


def protect_mailto_links(text: str) -> str:
    """Replace every ``mailto:`` target in free text by a neutral placeholder.

    A mail link names an address as its target, whatever markup carries it:
    an HTML anchor, a Markdown or wiki link, an autolink or a bare URL. The
    target (address, further recipients and query such as a subject) up to the
    next delimiter becomes ``[E-Mail-Adresse]``; the label of the link stays,
    except where it repeats an address of the target, which is replaced
    everywhere in the text. A bare address that no ``mailto:`` target names is
    free text and stays. Runs in linear time: each match consumes its target.

    Args:
        text: Free text that may contain mail links.

    Returns:
        The text without any mail link target.
    """
    if "&" in text and not _MAILTO_PATTERN.search(text):
        # A scheme written with character references (``&#109;ailto:``) is
        # the same link once a browser or Markdown renderer reads it.
        decoded = html.unescape(text)
        if decoded != text and _MAILTO_PATTERN.search(decoded):
            text = decoded
    if not _MAILTO_PATTERN.search(text):
        return text
    parts: list[str] = []
    seen: set[str] = set()
    copied = pos = 0
    while match := _MAILTO_PATTERN.search(text, pos):
        end = _mailto_target_end(text, match.start(), match.end())
        if end == match.end():
            # The bare word "mailto:" names no address.
            pos = match.end()
            continue
        seen |= _mailto_addresses(text[match.end() : end])
        parts.append(text[copied : match.start()])
        parts.append(NEUTRAL_EMAIL)
        copied = pos = end
    parts.append(text[copied:])
    return mask_known_emails("".join(parts), frozenset(seen))


def collect_known_emails(value: Any, extra: Iterable[str] = ()) -> frozenset[str]:
    """Collect the addresses a response gives as the e-mail of a user.

    Every string under an ``email`` or ``emailAddress`` key of a JSON-like
    value counts, plus ``extra`` (identifiers of the caller). The addresses
    are lower-cased; they identify a person, so the same address in text is
    that person's identity too.
    """
    known = {candidate.strip().casefold() for candidate in extra if "@" in candidate}
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if key in _EMAIL_KEYS and isinstance(child, str) and "@" in child:
                    known.add(child.strip().casefold())
                elif isinstance(child, dict | list):
                    stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)
    return frozenset(known)


_known_emails: ContextVar[frozenset[str]] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_known_emails",
    default=frozenset(),
)


def begin_known_emails(known: frozenset[str]) -> Token[frozenset[str]]:
    """Make the addresses of one response known to ``mask_response_emails``."""
    return _known_emails.set(known)


def reset_known_emails(token: Token[frozenset[str]]) -> None:
    """Forget the addresses of the response that has been transformed."""
    _known_emails.reset(token)


def mask_response_emails(text: str) -> str:
    """Mask the addresses the current response gives as a user's e-mail."""
    return mask_known_emails(text, _known_emails.get())


def mask_known_emails(text: str, known: frozenset[str]) -> str:
    """Replace every whole address in ``known`` (lower-case) by a placeholder.

    Addresses are found around each ``@`` with a bounded walk to both sides
    (64 characters of local part, 255 of domain), so the scan is linear in
    the text; the comparison ignores letter case. An address that only
    contains a known one (``joann@...`` for ``ann@...``) is not replaced.
    """
    if not known or "@" not in text:
        return text
    parts: list[str] = []
    copied = pos = 0
    size = len(text)
    while (at := text.find("@", pos)) != -1:
        pos = at + 1
        start = at
        while (
            start > copied
            and at - start < _MAX_LOCAL_PART
            and (text[start - 1].isalnum() or text[start - 1] in _LOCAL_EXTRA)
        ):
            start -= 1
        end = at + 1
        while (
            end < size
            and end - at <= _MAX_DOMAIN
            and (text[end].isalnum() or text[end] in _DOMAIN_EXTRA)
        ):
            end += 1
        while start < at and text[start] in _LEADING_TRIM:
            start += 1
        while end > at + 1 and text[end - 1] in _TRAILING_TRIM:
            end -= 1
        if start == at or end == at + 1:
            continue
        if text[start:end].casefold() in known:
            parts.append(text[copied:start])
            parts.append(NEUTRAL_EMAIL)
            copied = pos = end
    parts.append(text[copied:])
    return "".join(parts)
