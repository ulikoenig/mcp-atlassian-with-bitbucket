"""Hide personal-space identifiers from tool responses.

A personal Confluence space is keyed ``~username`` (Server/Data Center) or
``~accountId`` (Cloud) and is named after its owner by default. Its key, name
and every URL that embeds the key therefore identify a real person, next to
the pseudonymized author of the same object. The helpers here are pure and
service-agnostic (Bitbucket personal projects use the same ``~`` convention),
so the service adapters share one definition of "personal" and one placeholder.
"""

from __future__ import annotations

import re
from typing import Any

PERSONAL_SPACE_KEY_PLACEHOLDER = "~personal-space"
PERSONAL_SPACE_NAME_PLACEHOLDER = "Personal space"

#: The space-key position of a Confluence URL: ``/display/~user``,
#: ``/spaces/~id/pages/1``, ``/rest/api/space/~user`` and the query values
#: ``spaceKey=~user`` or ``key=~user``; ``~`` may be percent-encoded as ``%7E``.
#: Other ``~`` segments (a global page titled ``~notes``) are not touched.
_PERSONAL_URL_SEGMENT = re.compile(
    r"(?i)(/(?:display|spaces|space)/|[?&;](?:spaceKey|space|key)=)"
    r"(?:~|%7e)[^/?#&\s\"'<>]*"
)
_URL_START = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.\-]*://|/)")
#: A page UI path in a personal space: ``/display/~user/<title>`` or
#: ``/spaces/~id/pages/1/<title>``. Group 2 is the path after the key up to
#: the query or fragment; it can carry the page title, which for the home page
#: is the owner's name by default.
_PERSONAL_PAGE_PATH = re.compile(
    r"(?i)(/(?:display|spaces)/)(?:~|%7e)[^/?#&\s\"'<>]*([^?#]*)"
)
#: Path segments after a personal key that cannot carry a title.
_STRUCTURAL_PATH_SEGMENT = re.compile(r"(?i)\d+|pages|blog")
#: A ``title=`` query value, as in ``viewpage.action?spaceKey=~user&title=``.
_TITLE_QUERY_VALUE = re.compile(r"(?i)([?&;]title=)[^&;#]*")
_TITLE_QUERY_PLACEHOLDER = "Personal%20space"


def _structural_path(path: str) -> str:
    """Keep the leading segments of ``path`` that cannot carry a page title."""
    kept: list[str] = []
    for segment in path.split("/")[1:]:
        if not _STRUCTURAL_PATH_SEGMENT.fullmatch(segment):
            break
        kept.append(segment)
    return "".join(f"/{segment}" for segment in kept)


def is_personal_space_key(value: Any) -> bool:
    """Return whether a value is a personal-space key (``~...``, ``%7E...``)."""
    if not isinstance(value, str):
        return False
    text = value.strip()
    return text.startswith("~") or text[:3].lower() == "%7e"


def is_personal_space_mapping(value: dict[str, Any]) -> bool:
    """Return whether a mapping describes a personal space.

    A mapping counts when its ``key`` is a personal-space key, or when it is
    typed ``personal`` and carries a key.
    """
    key = value.get("key")
    if is_personal_space_key(key):
        return True
    return (
        isinstance(key, str)
        and bool(key.strip())
        and str(value.get("type", "")).lower() == "personal"
    )


def looks_like_url(value: str) -> bool:
    """Return whether a string starts like an absolute URL or a path."""
    return _URL_START.match(value) is not None


def scrub_personal_space_url(value: str) -> str:
    """Replace personal-space segments in a URL or path by the key placeholder.

    Args:
        value: A URL, path or query string. Non-URL text is returned as is.

    Returns:
        The value with every personal-space key segment or query value
        replaced. The page title that a personal-space URL can carry, in the
        path after the key or as ``title=`` query value, is removed or
        replaced; the rest of the URL is kept.
    """
    has_marker = "~" in value or "%7" in value.lower()
    if not has_marker or not looks_like_url(value):
        return value
    if not _PERSONAL_URL_SEGMENT.search(value):
        return value
    value = _PERSONAL_PAGE_PATH.sub(
        lambda match: (
            match.group(1)
            + PERSONAL_SPACE_KEY_PLACEHOLDER
            + _structural_path(match.group(2))
        ),
        value,
    )
    value = _PERSONAL_URL_SEGMENT.sub(
        lambda match: match.group(1) + PERSONAL_SPACE_KEY_PLACEHOLDER, value
    )
    return _TITLE_QUERY_VALUE.sub(
        lambda match: match.group(1) + _TITLE_QUERY_PLACEHOLDER, value
    )


def protect_personal_space_mapping(value: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a personal-space mapping without owner-bearing fields.

    The key and the name (which defaults to the owner's full name, or to
    ``Space <key>`` for partial objects) are replaced. Other fields are kept;
    callers still scrub their URLs.
    """
    result = dict(value)
    result["key"] = PERSONAL_SPACE_KEY_PLACEHOLDER
    for field in ("name", "title", "displayName", "display_name"):
        if field in result:
            result[field] = PERSONAL_SPACE_NAME_PLACEHOLDER
    return result


def title_names_space(title: Any, name: Any) -> bool:
    """Return whether a page title equals or contains the space name."""
    if not isinstance(title, str) or not isinstance(name, str) or not name.strip():
        return False
    return name.strip().casefold() in title.casefold()


#: What the Cloud v2 adapter puts where a page's space could not be read.
_UNRESOLVED_SPACE_KEYS = frozenset({"unknown", "none", "null"})


def is_resolved_space_key(value: Any) -> bool:
    """Return whether a value is the key of a space that was positively read.

    An empty key, ``unknown`` (a page without a space ID) and a purely numeric
    value (the space ID the v2 adapter falls back to when the space lookup
    fails) name no space. Privacy decisions must not read them as a global
    space. A genuine all-digit space key is treated as unresolved too, which
    errs on the side of hiding a title.
    """
    if not isinstance(value, str):
        return False
    text = value.strip()
    return (
        bool(text)
        and not text.isdigit()
        and text.casefold() not in (_UNRESOLVED_SPACE_KEYS)
    )


def hide_owner_title(title: str | None, space_key: Any) -> str | None:
    """Return the placeholder instead of a page title that may name a person.

    For tools that return only a page title (diff, page views), where the
    space name is not at hand to compare against. A home page is titled after
    its owner by default. The title is kept only when the space is positively
    known and not personal; a missing or unresolved key gives the placeholder.
    """
    if title and (
        is_personal_space_key(space_key) or not is_resolved_space_key(space_key)
    ):
        return PERSONAL_SPACE_NAME_PLACEHOLDER
    return title
