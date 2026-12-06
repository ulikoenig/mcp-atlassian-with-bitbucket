"""Remove URL credentials from text that is logged or shown to a client.

A proxy or PAC URL can carry ``user:password@``. Library errors echo such URLs
(``requests`` puts the whole text into ``InvalidURL: Failed to parse: ...``),
so everything that formats a URL or a third-party exception goes through the
helpers here. The module has no imports from the rest of the package, so
logging, decorators and the privacy runtime can all use it.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit, urlunsplit

_URL_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)[^/\s]*@")
_URL_AUTHORITY_RE = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<authority>[^/?#]*)(?P<rest>.*)",
    re.DOTALL,
)
INVALID_URL = "<invalid URL>"


def split_url_credentials(url: str) -> tuple[str, str | None, str | None] | None:
    """Split userinfo off an absolute URL without trusting ``urlsplit``.

    ``urlsplit`` ends the authority at an unencoded ``#``, ``?`` or ``/`` in a
    password, which would leave part of the password in the "host". Such
    URLs, and URLs without ``scheme://``, are rejected instead of guessed.

    Args:
        url: The configured URL.

    Returns:
        ``(url_without_userinfo, username, password)`` with decoded
        credentials (``None`` when absent), or ``None`` when the URL is
        ambiguous or not absolute.
    """
    match = _URL_AUTHORITY_RE.fullmatch(url)
    if match is None or "@" in match["rest"]:
        return None
    authority = match["authority"]
    if "@" not in authority:
        return url, None, None
    userinfo, _, host_port = authority.rpartition("@")
    username, _, password = userinfo.partition(":")
    clean = f"{match['scheme']}://{host_port}{match['rest']}"
    return clean, unquote(username), unquote(password) if ":" in userinfo else None


def redact_url(url: str) -> str:
    """Return a URL that is safe to log or show to a client.

    Userinfo (``user:password@``), query and fragment can carry credentials or
    tokens, so only scheme, host, port and path are kept. Fails closed.

    Args:
        url: The URL to redact.

    Returns:
        The URL without userinfo, query and fragment, or a placeholder when
        the URL cannot be split reliably.
    """
    parts = split_url_credentials(url)
    if parts is None:
        return INVALID_URL
    try:
        split = urlsplit(parts[0])
    except ValueError:
        return INVALID_URL
    return urlunsplit((split.scheme, split.netloc, split.path, "", ""))


def scrub_url_userinfo(text: str) -> str:
    """Remove the userinfo of every absolute URL in a text.

    Use for error text from third-party libraries (for example ``requests``
    echoing a proxy URL) before it is logged or returned to a client.

    Args:
        text: Text that may contain URLs with ``user:password@``.

    Returns:
        The text with every URL userinfo replaced by ``<redacted>``.
    """
    return _URL_USERINFO_RE.sub(r"\g<scheme><redacted>@", text)


def scrub_secret_url(text: str, url: str) -> str:
    """Remove a configured URL and any URL userinfo from an error text.

    Args:
        text: Error text, possibly produced by a third-party library.
        url: The configured URL whose raw form must not survive.

    Returns:
        The text with the raw URL replaced by its redacted form and the
        userinfo of every remaining URL removed.
    """
    if url:
        text = text.replace(url, redact_url(url))
    return scrub_url_userinfo(text)
