"""Shared proxy utilities for Jira and Confluence clients."""

from __future__ import annotations

import logging
import os
import re
from functools import lru_cache
from typing import Any, Protocol, cast
from urllib.parse import unquote, urlsplit, urlunsplit

from requests import Session
from requests.utils import should_bypass_proxies

try:
    from pypac import PACSession, get_pac
    from pypac.parser import MalformedPacError
except ImportError:  # pragma: no cover - exercised without the wpad extra
    PACSession = Session  # type: ignore[assignment,misc]
    get_pac: Any = None  # type: ignore[no-redef]

    class MalformedPacError(ValueError):  # type: ignore[no-redef]
        """Fallback exception when the optional PAC dependency is unavailable."""


from .env import is_env_truthy
from .logging import log_config_param
from .ssrf_adapter import _refuse_dot_segments

DEFAULT_PROXY_WPAD_URL = "http://wpad/wpad.dat"
PAC_ALLOWED_CONTENT_TYPES = (
    "application/x-ns-proxy-autoconfig",
    "application/x-javascript-config",
    "application/x-javascript",
    "text/plain",
)
PAC_FETCH_TIMEOUT_SECONDS = 10
_URL_USERINFO_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)[^/\s]*@")
_URL_AUTHORITY_RE = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<authority>[^/?#]*)(?P<rest>.*)",
    re.DOTALL,
)
_INVALID_URL = "<invalid URL>"


def _split_url_credentials(url: str) -> tuple[str, str | None, str | None] | None:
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


def _redact_url(url: str) -> str:
    """Return a URL that is safe to log or show to a client.

    Userinfo (``user:password@``), query and fragment can carry credentials or
    tokens, so only scheme, host, port and path are kept. Fails closed.

    Args:
        url: The URL to redact.

    Returns:
        The URL without userinfo, query and fragment, or a placeholder when
        the URL cannot be split reliably.
    """
    parts = _split_url_credentials(url)
    if parts is None:
        return _INVALID_URL
    try:
        split = urlsplit(parts[0])
    except ValueError:
        return _INVALID_URL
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


def _scrub_secret_url(text: str, url: str) -> str:
    """Remove a configured URL and any URL userinfo from an error text.

    Args:
        text: Error text, possibly produced by a third-party library.
        url: The configured URL whose raw form must not survive.

    Returns:
        The text with the raw URL replaced by its redacted form and the
        userinfo of every remaining URL removed.
    """
    if url:
        text = text.replace(url, _redact_url(url))
    return scrub_url_userinfo(text)


class ProxyConfigProtocol(Protocol):
    """Shared proxy settings used by Jira and Confluence configs."""

    http_proxy: str | None
    https_proxy: str | None
    no_proxy: str | None
    socks_proxy: str | None
    proxy_wpad_enable: bool
    proxy_wpad_url: str | None


class _NoProxyAwarePACSession(PACSession):
    """PAC-enabled session that preserves explicit NO_PROXY bypasses."""

    def __init__(self, pac: Any, no_proxy: str | None) -> None:
        super().__init__(pac=pac)
        self._no_proxy = no_proxy

    def request(
        self,
        method: str,
        url: str,
        proxies: Any = None,
        **kwargs: Any,
    ) -> Any:
        if (
            self._no_proxy
            and not proxies
            and should_bypass_proxies(url, no_proxy=self._no_proxy)
        ):
            proxies = {"http": None, "https": None}
        return super().request(method, url, proxies=proxies, **kwargs)


@lru_cache(maxsize=16)
def _load_pac_file(
    pac_url: str,
    *,
    verify: bool | str,
    cert: str | tuple[str, str] | None,
    trust_env: bool,
) -> Any:
    """Load and cache a PAC file for later session reuse."""
    if get_pac is None:
        msg = (
            "PAC/WPAD support requires the optional 'wpad' dependency; "
            "install mcp-atlassian-with-bitbucket-and-privacy[wpad] to enable it"
        )
        raise ValueError(msg)

    # The credentials go to the HTTP layer via session auth, never through
    # the URL: pypac logs the URL it downloads from.
    credential_parts = _split_url_credentials(pac_url)
    if credential_parts is None:
        msg = (
            "The PAC URL is not a valid absolute URL; percent-encode special "
            "characters (such as '@', '#', '?' or '/') in its credentials"
        )
        raise ValueError(msg)
    fetch_url, username, password = credential_parts

    bootstrap_session = Session()
    if username is not None:
        bootstrap_session.auth = (username, password or "")
    bootstrap_session.verify = verify
    bootstrap_session.cert = cert
    bootstrap_session.trust_env = trust_env

    pac = get_pac(
        url=fetch_url,
        session=bootstrap_session,
        timeout=PAC_FETCH_TIMEOUT_SECONDS,
        allowed_content_types=list(PAC_ALLOWED_CONTENT_TYPES),
    )
    if pac is None:
        msg = f"Unable to fetch PAC file from {_redact_url(fetch_url)}"
        raise ValueError(msg)
    return pac


def get_proxy_settings_from_env(service_prefix: str) -> dict[str, str | bool | None]:
    """Load proxy settings with service-specific overrides."""
    service_http = f"{service_prefix}_HTTP_PROXY"
    service_https = f"{service_prefix}_HTTPS_PROXY"
    service_no_proxy = f"{service_prefix}_NO_PROXY"
    service_socks = f"{service_prefix}_SOCKS_PROXY"
    service_wpad_enable = f"{service_prefix}_PROXY_WPAD_ENABLE"
    service_wpad_url = f"{service_prefix}_PROXY_WPAD_URL"

    global_wpad_enable = is_env_truthy("ATLASSIAN_PROXY_WPAD_ENABLE")
    wpad_enable = (
        is_env_truthy(service_wpad_enable)
        if service_wpad_enable in os.environ
        else global_wpad_enable
    )
    configured_wpad_url = os.getenv(
        service_wpad_url, os.getenv("ATLASSIAN_PROXY_WPAD_URL")
    )

    return {
        "http_proxy": os.getenv(service_http, os.getenv("HTTP_PROXY")),
        "https_proxy": os.getenv(service_https, os.getenv("HTTPS_PROXY")),
        "no_proxy": os.getenv(service_no_proxy, os.getenv("NO_PROXY")),
        "socks_proxy": os.getenv(service_socks, os.getenv("SOCKS_PROXY")),
        "proxy_wpad_enable": wpad_enable,
        "proxy_wpad_url": (
            configured_wpad_url or DEFAULT_PROXY_WPAD_URL
            if wpad_enable
            else configured_wpad_url
        ),
    }


def get_explicit_proxy_map(config: ProxyConfigProtocol) -> dict[str, str]:
    """Return explicit proxy settings configured for a service."""
    proxies: dict[str, str] = {}
    if config.http_proxy:
        proxies["http"] = config.http_proxy
    if config.https_proxy:
        proxies["https"] = config.https_proxy
    if config.socks_proxy:
        proxies["socks"] = config.socks_proxy
    return proxies


def apply_proxy_configuration(
    *,
    logger: logging.Logger,
    service_name: str,
    session: Session,
    config: ProxyConfigProtocol,
    target_url: str,
) -> Session:
    """Apply static proxy or PAC/WPAD configuration to an existing session."""
    explicit_proxies = get_explicit_proxy_map(config)

    if config.no_proxy and isinstance(config.no_proxy, str):
        os.environ["NO_PROXY"] = config.no_proxy
        log_config_param(logger, service_name, "NO_PROXY", config.no_proxy)

    if explicit_proxies:
        session.proxies.update(explicit_proxies)
        for scheme, proxy_url in explicit_proxies.items():
            log_config_param(
                logger,
                service_name,
                f"{scheme.upper()}_PROXY",
                proxy_url,
                sensitive=True,
            )
        return session

    if not config.proxy_wpad_enable:
        return session

    pac_url = config.proxy_wpad_url or DEFAULT_PROXY_WPAD_URL
    safe_pac_url = _redact_url(pac_url)
    log_config_param(
        logger,
        service_name,
        "PROXY_WPAD_URL",
        safe_pac_url,
    )

    try:
        pac = _load_pac_file(
            pac_url=pac_url,
            verify=session.verify,
            cert=session.cert,
            trust_env=session.trust_env,
        )
        _validate_pac_for_target_url(pac=pac, target_url=target_url)
    except MalformedPacError as e:
        # "from None": the chained exception text would carry the raw URL into
        # logged tracebacks.
        detail = _scrub_secret_url(str(e), pac_url)
        msg = f"{service_name} PAC file at {safe_pac_url} is malformed: {detail}"
        raise ValueError(msg) from None
    except Exception as e:  # noqa: BLE001 - defensive wrapper around pypac
        detail = _scrub_secret_url(str(e), pac_url)
        msg = (
            f"{service_name} WPAD/PAC configuration failed for {safe_pac_url}: {detail}"
        )
        raise ValueError(msg) from None

    pac_session = _NoProxyAwarePACSession(pac=pac, no_proxy=config.no_proxy)
    _copy_session_state(source=session, target=pac_session)
    logger.info(
        "%s PAC/WPAD routing enabled for %s",
        service_name,
        urlsplit(target_url).hostname or target_url,
    )
    return pac_session


def _copy_session_state(source: Session, target: Session) -> None:
    """Copy relevant requests.Session state when upgrading to PACSession."""
    target.headers.clear()
    target.headers.update(source.headers)
    target.cookies.update(source.cookies)
    target.auth = source.auth
    target.verify = source.verify
    target.cert = source.cert
    target.proxies.update(source.proxies)
    target.hooks = source.hooks
    target.params = dict(cast(dict[str, Any], source.params))
    target.stream = source.stream
    target.trust_env = source.trust_env
    target.max_redirects = source.max_redirects

    for prefix, adapter in source.adapters.items():
        target.mount(prefix, adapter)
    # The dot-segment refusal is a per-instance override of prepare_request.
    if getattr(source.prepare_request, "refuses_dot_segments", False):
        _refuse_dot_segments(target)


def _validate_pac_for_target_url(*, pac: Any, target_url: str) -> None:
    """Validate that a loaded PAC file can be evaluated for the target host."""
    host = urlsplit(target_url).hostname
    if not host:
        msg = f"Target URL {target_url!r} is missing a hostname"
        raise ValueError(msg)
    pac.find_proxy_for_url(target_url, host)
