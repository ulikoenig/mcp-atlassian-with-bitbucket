"""Safe construction of Bitbucket REST paths from untrusted tool arguments.

Tool arguments such as repository slugs, branch names or file paths are
chosen by the model, and therefore by anyone whose text the model has read.
Interpolated into a URL path as raw text, ``..``, ``/``, ``?``, ``#`` and their
percent-encoded forms would move the request to another endpoint of the
Bitbucket host, which the victim's credentials can reach.

Every argument is therefore encoded into exactly one path segment
(:func:`path_segment`) or, for file paths and ref names that legitimately
contain slashes, into a sequence of segments below its position
(:func:`path_tail`). :func:`ensure_within_base` is the last line of defence for
the finished URL.
"""

from __future__ import annotations

import re
from urllib.parse import quote, unquote, urlsplit

# Decoding stages tried when looking for a dot segment. A proxy or server that
# decodes more than once must not be able to turn a harmless value into one.
_DECODE_STAGES = 5

_FORBIDDEN_IN_PATH = re.compile(r"[?#\\\x00-\x20\x7f]")
_SEPARATORS = re.compile(r"[/\\]")


def has_dot_segment(path: str) -> bool:
    """Check whether *path* contains a ``.`` or ``..`` segment at any decoding stage.

    Args:
        path: URL path, possibly percent-encoded.

    Returns:
        ``True`` if the path, or a repeatedly percent-decoded form of it, has a
        segment that is ``.`` or ``..`` (ignoring surrounding whitespace).
    """
    current = path
    for _ in range(_DECODE_STAGES):
        if any(part.strip() in {".", ".."} for part in _SEPARATORS.split(current)):
            return True
        decoded = unquote(current)
        if decoded == current:
            return False
        current = decoded
    return True


def path_segment(value: object) -> str:
    """Encode *value* as exactly one URL path segment.

    Args:
        value: Argument to place in a path segment.

    Returns:
        The percent-encoded segment; ``/``, ``?``, ``#`` and ``\\`` are encoded.

    Raises:
        ValueError: If the value is empty or is, at any decoding stage, a ``.``
            or ``..`` segment.
    """
    text = str(value)
    if not text.strip():
        message = "A Bitbucket path argument must not be empty"
        raise ValueError(message)
    if has_dot_segment(text):
        message = f"Invalid Bitbucket path argument: {text!r}"
        raise ValueError(message)
    return quote(text, safe="")


def path_tail(value: object) -> str:
    """Encode *value* as slash-separated segments that can only extend a path.

    Used for file paths and ref names, which may contain ``/``. Every part is
    encoded like :func:`path_segment`, so no part can be a dot segment or leave
    the path.

    Args:
        value: File path or ref name; leading slashes are ignored.

    Returns:
        The encoded path with its slashes kept; empty for an empty value.

    Raises:
        ValueError: If a part in the middle is empty or any part is, at any
            decoding stage, a ``.`` or ``..`` segment.
    """
    text = str(value).lstrip("/")
    if not text:
        return ""
    parts = text.split("/")
    # A trailing slash (directory) is kept, but an empty part in the middle
    # would collapse two segments into one.
    trailing = parts[-1] == ""
    if trailing:
        parts.pop()
    if not parts or any(not part.strip() for part in parts):
        message = f"Invalid Bitbucket path argument: {text!r}"
        raise ValueError(message)
    encoded = "/".join(path_segment(part) for part in parts)
    return f"{encoded}/" if trailing else encoded


def ensure_relative_path(path: str) -> None:
    """Refuse a relative API path that could leave its template.

    Args:
        path: API path appended to a base URL.

    Raises:
        ValueError: If the path has a query or fragment marker, a backslash, a
            control character or space, or a dot segment at any decoding stage.
    """
    if _FORBIDDEN_IN_PATH.search(path) or has_dot_segment(path):
        message = f"Refusing unsafe Bitbucket API path: {path!r}"
        raise ValueError(message)


def ensure_within_base(url: str, base_url: str, *, allow_query: bool = False) -> None:
    """Refuse a request URL that is not below the configured API base path.

    Args:
        url: Full URL about to be requested.
        base_url: API base URL the request must stay below.
        allow_query: Whether the URL may carry a query, as a pagination link
            does. A URL built from the base and a relative path has none.

    Raises:
        ValueError: If the base URL has a query, fragment or user info, the URL
            has a fragment or an unexpected query, another origin, no path
            below the base path, or a dot segment at any decoding stage.
    """
    target = urlsplit(url)
    base = urlsplit(base_url)
    base_path = base.path.rstrip("/")
    # A query or fragment in the base would take in the REST prefix and the
    # tool path, so the path compared below would be the attacker's own.
    clean_base = "?" not in base_url and "#" not in base_url and "@" not in base.netloc
    clean_target = "#" not in url and (allow_query or "?" not in url)
    same_origin = (target.scheme.lower(), target.netloc.lower()) == (
        base.scheme.lower(),
        base.netloc.lower(),
    )
    below_base = target.path.startswith(f"{base_path}/") and bool(
        target.path[len(base_path) + 1 :]
    )
    if (
        not clean_base
        or not clean_target
        or not same_origin
        or not below_base
        or has_dot_segment(target.path)
    ):
        message = "Refusing Bitbucket request outside the API base path"
        raise ValueError(message)
