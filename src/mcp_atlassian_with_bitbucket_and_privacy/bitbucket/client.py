"""Base client module for Bitbucket API interactions.

Supports both Bitbucket Cloud (REST API 2.0) and Server/Data Center (REST API 1.0)
with automatic platform detection based on URL.
"""

import errno
import json
import logging
import math
import os
import re
import secrets
import ssl
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from mcp_atlassian_with_bitbucket_and_privacy.privacy.runtime import (
    is_identity_privacy_runtime_active,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.env import get_int_env
from mcp_atlassian_with_bitbucket_and_privacy.utils.http import (
    DEFAULT_RETRY_MAX_RETRY_AFTER,
    current_call_budget,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.io import get_file_root
from mcp_atlassian_with_bitbucket_and_privacy.utils.ssrf_adapter import url_origin

from .config import BitbucketConfig
from .paths import (
    ensure_relative_path,
    ensure_within_base,
    has_dot_segment,
)
from .paths import (
    path_segment as _seg,
)
from .paths import (
    path_tail as _tail,
)
from .transport import install_bounded_transport

# Retry configuration
_MAX_RETRIES = 3
_RETRY_STATUS_CODES = {429, 500, 502, 503, 504}
_RETRY_BASE_DELAY = 1.0  # seconds

# Saved diffs live in this subdirectory of the confined file root
_DIFF_DIR_NAME = "bitbucket-diffs"
# Saved diffs older than this are removed on the next save
_DIFF_MAX_AGE_SECONDS = 24 * 60 * 60
_DIFF_CREATE_ATTEMPTS = 5
# Ceilings for everything in the diff directory; the oldest files go first.
_DIFF_MAX_BYTES_ENV = "BITBUCKET_DIFF_MAX_BYTES"
_DIFF_MAX_FILES_ENV = "BITBUCKET_DIFF_MAX_FILES"
_DIFF_MAX_BYTES_DEFAULT = 256 * 1024 * 1024
_DIFF_MAX_FILES_DEFAULT = 200

# Pagination follows at most this many pages per call
_MAX_PAGES = 100

# Server/DC search returns at most this many hits per request
_SERVER_SEARCH_PAGE_SIZE = 25

logger = logging.getLogger("mcp-atlassian-with-bitbucket-and-privacy.bitbucket.client")


def _bbql_name_filter(text: str) -> str:
    """Return a Cloud BBQL filter that matches ``text`` in the name only.

    Backslash and double quote are escaped, so the text cannot close the
    string literal and add predicates of its own.
    """
    escaped = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'name ~ "{escaped}"'


def _retry_after_seconds(value: str | None) -> float | None:
    """Parse a ``Retry-After`` delay in seconds, or None if unusable.

    The value comes from the upstream, which may be hostile: negative and
    non-finite values are ignored, and the result is capped at
    ``ATLASSIAN_RETRY_MAX_RETRY_AFTER`` like the Jira and Confluence clients.
    """
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    if not math.isfinite(seconds) or seconds < 0:
        return None
    cap = max(
        0, get_int_env("ATLASSIAN_RETRY_MAX_RETRY_AFTER", DEFAULT_RETRY_MAX_RETRY_AFTER)
    )
    return min(seconds, float(cap))


def _pause(seconds: float) -> None:
    """Wait for a retry, ending early with an error if the call is stopped."""
    budget = current_call_budget()
    if budget is None:
        time.sleep(seconds)
    else:
        budget.sleep(seconds)


def _origin(url: httpx.URL | str) -> tuple[str, str, int | None]:
    """Return scheme, host and effective port of *url*, lower-cased."""
    parsed = httpx.URL(str(url))
    port = parsed.port
    if port is None:
        port = {"http": 80, "https": 443}.get(parsed.scheme)
    return (parsed.scheme.lower(), parsed.host.lower(), port)


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _environment_ca_context() -> ssl.SSLContext | bool:
    """Build the TLS context a request-named host is verified with.

    httpx reads CA locations from the environment only with ``trust_env``,
    which is off for such hosts, so the same variables are read here:
    ``REQUESTS_CA_BUNDLE``, ``CURL_CA_BUNDLE`` and ``SSL_CERT_FILE`` (a file or
    a directory) and ``SSL_CERT_DIR``. Unreadable locations fall back to the
    default trust store; the host is verified either way.
    """
    location = (
        os.environ.get("REQUESTS_CA_BUNDLE")
        or os.environ.get("CURL_CA_BUNDLE")
        or os.environ.get("SSL_CERT_FILE")
    )
    directory = os.environ.get("SSL_CERT_DIR")
    try:
        if location and os.path.isdir(location):
            return ssl.create_default_context(capath=location)
        if location:
            return ssl.create_default_context(cafile=location)
        if directory:
            return ssl.create_default_context(capath=directory)
    except (OSError, ssl.SSLError):
        logger.warning("Ignoring unreadable CA location from the environment")
    return True


def _is_operator_url(url: str) -> bool:
    """Whether *url* has the exact origin of a service the operator configured.

    The origin of ``BITBUCKET_URL`` comes from the server environment, which a
    request cannot influence. A URL from a request header gets no such trust
    unless it names exactly that origin.
    """
    origin = url_origin(url)
    return origin is not None and origin == url_origin(os.environ.get("BITBUCKET_URL"))


def _origin_guard(config: BitbucketConfig) -> Callable[[httpx.Request], None]:
    """Build a request hook that keeps credentials on the API origin.

    The credential is set on the shared client, so httpx would attach it to a
    request for any host, including a URL taken from a response body. The hook
    removes the ``Authorization`` header and the configured custom headers
    from every request, redirects included, whose origin is not the API's.

    Args:
        config: Client configuration naming the API origin.

    Returns:
        The hook to register for ``request`` events.
    """
    api_origin = _origin(config.api_base_url)
    private = {"authorization", "proxy-authorization"} | {
        name.lower() for name in (config.custom_headers or {})
    }

    def guard(request: httpx.Request) -> None:
        if _origin(request.url) == api_origin:
            return
        for name in list(request.headers):
            if name.lower() in private:
                del request.headers[name]

    return guard


def _refuse_dot_segments(request: httpx.Request) -> None:
    """Refuse any request whose path has an encoded dot segment.

    Defence in depth on the transport, also for redirects. httpx resolves
    literal ``.`` and ``..`` segments before this hook runs, so those are
    stopped earlier, in ``_build_url``; this hook sees the percent-encoded
    forms that a server would decode and resolve itself.

    Args:
        request: Outgoing request.

    Raises:
        ValueError: If the path contains a ``.`` or ``..`` segment.
    """
    raw_path = request.url.raw_path.decode("ascii", "replace").split("?", 1)[0]
    if has_dot_segment(raw_path):
        raise ValueError("Refusing Bitbucket request with a dot segment in its path")


def _open_private_diff_dir() -> tuple[Path, int]:
    """Return the owner-only directory for saved diffs and a descriptor for it.

    The descriptor (``-1`` where directories cannot be opened, i.e. Windows) is
    opened without following links, so the later file creation, pruning and
    permission change act on the directory that was checked even if the path is
    swapped for a link afterwards. The caller closes it.

    Raises:
        ValueError: If the directory is a link, not a directory, or owned by
            another account.
    """
    root = Path(get_file_root())
    root.mkdir(parents=True, exist_ok=True)
    directory = root / _DIFF_DIR_NAME
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    msg = f"Refusing to save a diff through {directory}"
    if not hasattr(os, "geteuid"):
        info = os.lstat(directory)
        reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISDIR(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & reparse
        ):
            raise ValueError(msg)
        return directory, -1
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(directory, flags)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError(msg) from e
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(msg)
        if info.st_uid != os.geteuid():
            msg = f"{directory} is owned by another account"
            raise ValueError(msg)
        if stat.S_IMODE(info.st_mode) & 0o077:
            os.chmod(fd, 0o700)
    except BaseException:
        os.close(fd)
        raise
    return directory, fd


def _diff_limits() -> tuple[int, int]:
    """Return the ceiling of saved diff bytes and files; ``0`` turns one off."""
    return (
        max(get_int_env(_DIFF_MAX_BYTES_ENV, _DIFF_MAX_BYTES_DEFAULT), 0),
        max(get_int_env(_DIFF_MAX_FILES_ENV, _DIFF_MAX_FILES_DEFAULT), 0),
    )


def _prune_saved_diffs(
    directory: Path, dir_fd: int, suffix: str, incoming_bytes: int = 0
) -> None:
    """Make room for one more saved diff of ``incoming_bytes``.

    Removes files older than ``_DIFF_MAX_AGE_SECONDS``, then the oldest files
    until the directory, with the new file, stays within the byte and file
    ceilings of ``_diff_limits``.

    Raises:
        ValueError: If the new diff alone is larger than the byte ceiling.
    """
    max_bytes, max_files = _diff_limits()
    if max_bytes and incoming_bytes > max_bytes:
        msg = (
            f"Diff of {incoming_bytes} bytes is larger than the {max_bytes} "
            f"byte limit for saved diffs ({_DIFF_MAX_BYTES_ENV})"
        )
        raise ValueError(msg)
    cutoff = time.time() - _DIFF_MAX_AGE_SECONDS
    kept: list[tuple[float, str, int]] = []
    stale: list[str] = []
    try:
        with (
            os.scandir(dir_fd) if dir_fd >= 0 else os.scandir(str(directory))
        ) as entries:
            for entry in entries:
                if not entry.name.startswith("bitbucket-") or not entry.is_file(
                    follow_symlinks=False
                ):
                    continue
                info = entry.stat(follow_symlinks=False)
                if entry.name.endswith(suffix) and info.st_mtime < cutoff:
                    stale.append(entry.name)
                else:
                    kept.append((info.st_mtime, entry.name, info.st_size))
    except OSError:
        return
    kept.sort()
    total = sum(size for _, _, size in kept)
    # Oldest first, until the new file fits within both ceilings.
    while kept and (
        (max_files and len(kept) + 1 > max_files)
        or (max_bytes and total + incoming_bytes > max_bytes)
    ):
        _, name, size = kept.pop(0)
        total -= size
        stale.append(name)
    for name in stale:
        try:
            if dir_fd >= 0:
                os.unlink(name, dir_fd=dir_fd)
            else:
                os.unlink(directory / name)
        except OSError:
            continue


class BitbucketClient:
    """Unified Bitbucket API client supporting Cloud and Server/DC.

    Uses httpx for HTTP requests. Automatically routes requests to the
    correct API version based on configuration.
    """

    config: BitbucketConfig
    _http: httpx.Client

    def __init__(self, config: BitbucketConfig | None = None) -> None:
        """Initialize the Bitbucket client.

        Args:
            config: Optional configuration (uses env vars if not provided).

        Raises:
            ValueError: If configuration is invalid.
        """
        self.config = config or BitbucketConfig.from_env()
        self._http = self._create_http_client()
        self._validate_connection()

    def _create_http_client(self) -> httpx.Client:
        """Create an httpx client with proper authentication and settings."""
        headers: dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

        if self.config.custom_headers:
            headers.update(self.config.custom_headers)

        auth: httpx.BasicAuth | None = None
        if self.config.auth_type == "basic":
            auth = httpx.BasicAuth(
                username=self.config.username or "",
                password=self.config.app_password or "",
            )
        elif self.config.auth_type == "pat":
            headers["Authorization"] = f"Bearer {self.config.personal_token}"
        elif self.config.auth_type == "oauth" and self.config.oauth_config:
            access_token = getattr(self.config.oauth_config, "access_token", None)
            if access_token:
                headers["Authorization"] = f"Bearer {access_token}"

        proxy_url = (
            self.config.https_proxy or self.config.http_proxy or self.config.socks_proxy
        )

        # Connection pooling for performance
        pool_limits = httpx.Limits(
            max_connections=20,
            max_keepalive_connections=10,
            keepalive_expiry=30,
        )

        operator = _is_operator_url(self.config.url)
        verify: bool | ssl.SSLContext = self.config.ssl_verify
        if not operator:
            # A host named by a request header may not use the deployment's
            # proxy (the proxy would resolve the target, past the address
            # check) and is always verified. httpx would otherwise pick up
            # proxies and CA bundles from the environment, so those are read
            # here and passed explicitly.
            proxy_url = None
            verify = _environment_ca_context()

        client = httpx.Client(
            auth=auth,
            headers=headers,
            timeout=httpx.Timeout(self.config.timeout),
            verify=verify,
            proxy=proxy_url,
            trust_env=operator,
            follow_redirects=True,
            limits=pool_limits,
            event_hooks={"request": [_origin_guard(self.config), _refuse_dot_segments]},
        )
        # Only the operator's own Bitbucket may live on a private network.
        api = httpx.URL(self.config.api_base_url)
        install_bounded_transport(
            client,
            trusted=[(api.host, api.port or _DEFAULT_PORTS[api.scheme])]
            if operator
            else [],
        )
        return client

    def _validate_connection(self) -> None:
        """Validate connection by making a lightweight API call."""
        try:
            if self.config.is_cloud:
                self.get_current_user()
            else:
                # Server/DC: check application properties
                self._request("GET", "/application-properties")
            logger.debug("Bitbucket connection validated successfully")
        except Exception as e:
            logger.warning(f"Bitbucket connection validation failed: {e}")

    def _build_url(self, path: str, base_url: str | None = None) -> str:
        """Build full URL from relative path.

        Args:
            path: API path (e.g., /repositories/{workspace}/{repo_slug}).
            base_url: Optional base URL to use instead of the default API base
                URL. Needed for APIs that live outside /rest/api/1.0 on
                Server/DC, such as the search, build status, or branch
                permissions APIs.

        Returns:
            Full URL with base API path prepended.
        """
        base = (base_url or self.config.api_base_url).rstrip("/")
        path = path.lstrip("/")
        # Callers encode every argument; this refuses whatever slipped through.
        ensure_relative_path(path)
        url = f"{base}/{path}"
        ensure_within_base(url, base)
        return url

    def _request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | None = None,
        raw_response: bool = False,
        base_url: str | None = None,
    ) -> Any:
        """Make an HTTP request to the Bitbucket API.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE).
            path: API path relative to base URL.
            params: Query parameters.
            json_data: JSON body for POST/PUT requests.
            raw_response: If True, return the httpx.Response object.
            base_url: Optional base URL to use instead of the default API base
                URL.

        Returns:
            Parsed JSON response or raw response object.

        Raises:
            httpx.HTTPStatusError: On HTTP error responses.
        """
        url = self._build_url(path, base_url=base_url)
        logger.debug(f"Bitbucket API {method} {url}")

        last_exc: Exception | None = None
        for attempt in range(_MAX_RETRIES):
            try:
                response = self._http.request(
                    method=method,
                    url=url,
                    params=params,
                    json=json_data,
                )
                if (
                    response.status_code in _RETRY_STATUS_CODES
                    and attempt < _MAX_RETRIES - 1
                ):
                    delay = _RETRY_BASE_DELAY * (2**attempt)
                    # Respect Retry-After header if present
                    retry_after = _retry_after_seconds(
                        response.headers.get("Retry-After")
                    )
                    if retry_after is not None:
                        delay = max(delay, retry_after)
                    logger.warning(
                        f"Bitbucket API {method} {url} returned {response.status_code}, "
                        f"retrying in {delay:.1f}s (attempt {attempt + 1}/{_MAX_RETRIES})"
                    )
                    _pause(delay)
                    continue

                response.raise_for_status()

                if raw_response:
                    return response

                if response.status_code == 204:
                    return None

                content_type = response.headers.get("content-type", "")
                if "application/json" in content_type:
                    return response.json()
                return response.text

            except httpx.ConnectError as e:
                last_exc = e
                if attempt < _MAX_RETRIES - 1:
                    delay = _RETRY_BASE_DELAY * (2**attempt)
                    logger.warning(
                        f"Bitbucket API connection error: {e}, "
                        f"retrying in {delay:.1f}s (attempt {attempt + 1}/{_MAX_RETRIES})"
                    )
                    _pause(delay)
                    continue
                raise

        # Should not reach here, but just in case
        if last_exc:
            raise last_exc
        raise RuntimeError("Retry loop exhausted without result")

    def _paginate(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        max_results: int = 100,
        base_url: str | None = None,
    ) -> list[dict[str, Any]]:
        """Paginate through API results.

        Handles both Cloud (next URL) and Server/DC (start/limit) pagination.

        Args:
            path: API path.
            params: Query parameters.
            max_results: Maximum total results to return.
            base_url: Optional base URL to use instead of the default API base
                URL.

        Returns:
            List of result items.
        """
        params = dict(params or {})
        results: list[dict[str, Any]] = []

        if self.config.is_cloud:
            page_params: dict[str, Any] | None = params
            params.setdefault("pagelen", min(max_results, 100))
            url = self._build_url(path, base_url=base_url)

            pages = 0
            while url and len(results) < max_results and pages < _MAX_PAGES:
                pages += 1
                response = self._http.get(url, params=page_params)
                response.raise_for_status()
                values, url = self._cloud_page(
                    response, url, base_url or self.config.api_base_url
                )
                results.extend(values)
                # The next URL carries its query; any params would replace it.
                page_params = None
        else:
            # Server/DC uses start/limit pagination
            params.setdefault("limit", min(max_results, 25))
            start = params.get("start", 0)

            pages = 0
            while len(results) < max_results and pages < _MAX_PAGES:
                pages += 1
                params["start"] = start
                data = self._request("GET", path, params=params, base_url=base_url)

                values = data.get("values", [])
                if not values:
                    break

                results.extend(values)

                if data.get("isLastPage", True):
                    break

                next_start = data.get("nextPageStart", start + len(values))
                if not isinstance(next_start, int) or next_start <= start:
                    break
                start = next_start

        return results[:max_results]

    @staticmethod
    def _cloud_page(
        response: httpx.Response, request_url: str, base_url: str
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Read one Cloud pagination page and check where it points.

        Only a JSON API response of the expected shape is a page. Raw file
        content that the ``src`` endpoint returns for a file path is not, and
        none of its fields may drive a further request.

        Args:
            response: Response to a page request.
            request_url: URL that was requested; the next page is the same
                endpoint, so a body cannot point to another resource.
            base_url: API base URL the next page must stay below.

        Returns:
            The page's values and the URL of the next page, if any.

        Raises:
            ValueError: If the response is not a Bitbucket JSON page, or its
                ``next`` URL leaves the API origin or base path.
        """
        content_type = response.headers.get("content-type", "").lower()
        if "json" not in content_type:
            raise ValueError("Bitbucket response is not a JSON pagination page")
        data = response.json()
        values = data.get("values") if isinstance(data, dict) else None
        if not isinstance(values, list):
            raise ValueError("Bitbucket response is not a JSON pagination page")
        next_url = data.get("next")
        if next_url is None:
            return values, None
        if not isinstance(next_url, str):
            raise ValueError("Bitbucket pagination link is not a URL")
        ensure_within_base(next_url, base_url)
        if urlsplit(next_url).path != urlsplit(request_url).path:
            raise ValueError("Bitbucket pagination link points to another resource")
        return values, next_url

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    # ------------------------------------------------------------------
    # User operations
    # ------------------------------------------------------------------

    def get_current_user(self) -> dict[str, Any]:
        """Get the currently authenticated user.

        Returns:
            User profile data.
        """
        if self.config.is_cloud:
            return self._request("GET", "/user")
        return self._request("GET", "/users", params={"filter": "@me"})

    # ------------------------------------------------------------------
    # Repository operations
    # ------------------------------------------------------------------

    def list_repositories(
        self,
        workspace: str | None = None,
        project_key: str | None = None,
        query: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List repositories.

        Args:
            workspace: Workspace slug (Cloud) or project key (Server/DC).
            project_key: Project key filter (Server/DC).
            query: Search query string.
            max_results: Maximum results to return.

        Returns:
            List of repository objects.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            path = f"/repositories/{_seg(workspace)}"
            if query:
                # Raw BBQL could filter on person fields (owner, ...) and
                # return the matches as aliases; under identity privacy the
                # query is a repository name.
                params["q"] = (
                    _bbql_name_filter(query)
                    if is_identity_privacy_runtime_active()
                    else query
                )
        else:
            project = project_key or self.config.project_key
            if project:
                path = f"/projects/{_seg(project)}/repos"
            else:
                path = "/repos"
            if query:
                params["name"] = query

        return self._paginate(path, params=params, max_results=max_results)

    def create_repository(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        is_private: bool = True,
        description: str = "",
        fork_policy: str = "allow_forks",
        language: str = "",
        has_wiki: bool = False,
        has_issues: bool = False,
    ) -> dict[str, Any]:
        """Create a new repository.

        Args:
            repo_slug: Repository slug (URL-friendly name).
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            is_private: Whether the repository is private.
            description: Repository description.
            fork_policy: Fork policy (Cloud: allow_forks, no_public_forks, no_forks).
            language: Programming language.
            has_wiki: Enable wiki (Cloud only).
            has_issues: Enable issue tracker (Cloud only).

        Returns:
            Created repository details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body: dict[str, Any] = {
                "scm": "git",
                "is_private": is_private,
                "description": description,
                "fork_policy": fork_policy,
                "has_wiki": has_wiki,
                "has_issues": has_issues,
            }
            if language:
                body["language"] = language
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "name": repo_slug,
                "scmId": "git",
                "public": not is_private,
                "description": description,
            }
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos",
                json_data=body,
            )

    def update_repository(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        description: str | None = None,
        is_private: bool | None = None,
        fork_policy: str | None = None,
        language: str | None = None,
        has_wiki: bool | None = None,
        has_issues: bool | None = None,
    ) -> dict[str, Any]:
        """Update repository settings.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            description: New description.
            is_private: Change visibility.
            fork_policy: Change fork policy (Cloud only).
            language: Change language.
            has_wiki: Toggle wiki (Cloud only).
            has_issues: Toggle issues (Cloud only).

        Returns:
            Updated repository details.
        """
        workspace = workspace or self.config.workspace
        body: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            if description is not None:
                body["description"] = description
            if is_private is not None:
                body["is_private"] = is_private
            if fork_policy is not None:
                body["fork_policy"] = fork_policy
            if language is not None:
                body["language"] = language
            if has_wiki is not None:
                body["has_wiki"] = has_wiki
            if has_issues is not None:
                body["has_issues"] = has_issues
            return self._request(
                "PUT",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            if description is not None:
                body["description"] = description
            if is_private is not None:
                body["public"] = not is_private
            return self._request(
                "PUT",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}",
                json_data=body,
            )

    def delete_repository(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> None:
        """Delete a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            self._request(
                "DELETE",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            self._request(
                "DELETE",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}",
            )

    def fork_repository(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        new_name: str | None = None,
        target_workspace: str | None = None,
        target_project_key: str | None = None,
    ) -> dict[str, Any]:
        """Fork a repository.

        Args:
            repo_slug: Source repository slug.
            workspace: Source workspace slug (Cloud).
            project_key: Source project key (Server/DC).
            new_name: Name for the forked repo (defaults to same name).
            target_workspace: Target workspace for fork (Cloud only).
            target_project_key: Target project for fork (Server/DC only).

        Returns:
            Forked repository details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body: dict[str, Any] = {}
            if new_name:
                body["name"] = new_name
            if target_workspace:
                body["workspace"] = {"slug": target_workspace}
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/forks",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {}
            if new_name:
                body["name"] = new_name
            if target_project_key:
                body["project"] = {"key": target_project_key}
            slug = new_name or repo_slug
            body["slug"] = slug
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}",
                json_data=body,
            )

    def list_forks(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List forks of a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of forked repository objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/forks",
                max_results=max_results,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._paginate(
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/forks",
                max_results=max_results,
            )

    def get_repository(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Get a single repository.

        Args:
            repo_slug: Repository slug/name.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Repository details.
        """
        workspace = workspace or self.config.workspace
        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "GET",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}",
            )

    # ------------------------------------------------------------------
    # Pull Request operations
    # ------------------------------------------------------------------

    def list_pull_requests(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        state: str = "OPEN",
        max_results: int = 25,
        compact: bool = False,
    ) -> list[dict[str, Any]]:
        """List pull requests for a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            state: Filter by state (OPEN, MERGED, DECLINED, SUPERSEDED).
            max_results: Maximum results.
            compact: Return only essential fields per PR (~90% smaller).

        Returns:
            List of pull request objects.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {"state": state}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests"
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            path = f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests"

        results = self._paginate(path, params=params, max_results=max_results)
        if compact:
            return [self._compact_pull_request(pr, list_row=True) for pr in results]
        return results

    @staticmethod
    def _compact_pull_request(
        data: dict[str, Any], *, list_row: bool = False
    ) -> dict[str, Any]:
        """Extract essential PR fields, stripping verbose nested objects.

        Reads Cloud (``source``/``destination``) and Server/DC
        (``fromRef``/``toRef``) pull requests. ``list_row`` gives the short
        form of a list: counts instead of the description and reviewers.
        """

        def _user_name(user_obj: Any) -> str | None:
            if not user_obj or not isinstance(user_obj, dict):
                return None
            return (
                user_obj.get("display_name")
                or user_obj.get("nickname")
                or user_obj.get("name")
            )

        def _compact_user_source(user_obj: Any) -> dict[str, Any] | None:
            if not user_obj or not isinstance(user_obj, dict):
                return None
            identity_keys = {
                "type",
                "display_name",
                "displayName",
                "nickname",
                "name",
                "username",
                "userName",
                "account_id",
                "accountId",
                "uuid",
                "id",
                "slug",
                "key",
                "email",
                "emailAddress",
                "active",
                "links",
                "self",
                "avatar",
                "avatar_url",
                "avatarUrl",
            }
            return {
                key: value for key, value in user_obj.items() if key in identity_keys
            }

        def _compact_identity(user_obj: Any) -> Any:
            if is_identity_privacy_runtime_active():
                return _compact_user_source(user_obj)
            return _user_name(user_obj)

        def _branch_info(ref: Any) -> dict[str, str | None] | None:
            """Branch, repository and head commit of a Cloud or Server/DC ref."""
            if not ref or not isinstance(ref, dict):
                return None
            branch = ref.get("branch")
            name = branch.get("name") if isinstance(branch, dict) else None
            ref_id = ref.get("id")
            if not name:
                name = ref.get("displayId") or (
                    ref_id.removeprefix("refs/heads/")
                    if isinstance(ref_id, str)
                    else None
                )
            repo = ref.get("repository")
            repo_name = None
            if isinstance(repo, dict):
                project = repo.get("project")
                project_key = project.get("key") if isinstance(project, dict) else None
                repo_name = repo.get("full_name") or (
                    f"{project_key}/{repo.get('slug')}"
                    if project_key and repo.get("slug")
                    else repo.get("slug")
                )
            commit = ref.get("commit")
            head = (
                commit.get("hash") if isinstance(commit, dict) else None
            ) or ref.get("latestCommit")
            return {
                "branch": name,
                "repo": repo_name,
                "commit": str(head or "")[:12],
            }

        def _approved(entry: dict[str, Any]) -> bool:
            status = entry.get("status")
            return bool(entry.get("approved")) or (
                isinstance(status, str) and status.casefold() == "approved"
            )

        reviewers = [r for r in data.get("reviewers") or [] if isinstance(r, dict)]
        participants = [
            p for p in data.get("participants") or [] if isinstance(p, dict)
        ]
        author = data.get("author", {})
        author_user = (
            author.get("user") if isinstance(author, dict) else None
        ) or author

        # Server/DC keeps the approvals of reviewers on the reviewers, Cloud on
        # the participants; a person in both lists counts once.
        approvers: list[Any] = []
        seen: set[str] = set()
        for entry in (*participants, *reviewers):
            if not _approved(entry):
                continue
            user = entry.get("user") or entry
            marker = json.dumps(user, sort_keys=True, default=str)
            if marker not in seen:
                seen.add(marker)
                approvers.append(user)

        properties = data.get("properties")
        properties = properties if isinstance(properties, dict) else {}
        links = data.get("links") or {}
        self_links = links.get("self") if isinstance(links, dict) else None
        html = (
            (links.get("html", {}) or {}).get("href")
            if isinstance(links, dict)
            else None
        )
        if not html and isinstance(self_links, list) and self_links:
            first = self_links[0]
            html = first.get("href") if isinstance(first, dict) else None
        source = _branch_info(data.get("source") or data.get("fromRef"))
        destination = _branch_info(data.get("destination") or data.get("toRef"))
        summary = {
            "id": data.get("id"),
            "title": data.get("title"),
            "state": data.get("state"),
            "draft": data.get("draft"),
            "author": _compact_identity(author_user),
            "source": source,
            "destination": destination,
            "created_on": data.get("created_on") or data.get("createdDate"),
            "updated_on": data.get("updated_on") or data.get("updatedDate"),
            "comment_count": data.get("comment_count", properties.get("commentCount")),
            "task_count": data.get("task_count", properties.get("openTaskCount")),
        }
        if list_row:
            # One row of a list: enough to pick a pull request, without the
            # description and the reviewer objects that made lists huge.
            return {
                **summary,
                "reviewer_count": len(reviewers),
                "approval_count": len(approvers),
                "links": {"html": html},
            }
        return {
            **summary,
            "description": data.get("description")
            or (data.get("summary") or {}).get("raw", ""),
            "reviewers": [_compact_identity(r.get("user") or r) for r in reviewers],
            "approved_by": [_compact_identity(user) for user in approvers],
            "merge_commit": (data.get("merge_commit") or {}).get("hash"),
            "close_source_branch": data.get("close_source_branch"),
            "links": {"html": html},
        }

    @staticmethod
    def _save_content_to_file(
        content: str,
        prefix: str = "bitbucket",
        suffix: str = ".txt",
    ) -> dict[str, Any]:
        """Write content to a private file, return metadata instead of content.

        The file goes into a ``bitbucket-diffs`` directory under the confined
        file root (see ``get_file_root``), not into the shared system temp
        directory. Its name carries a random part and it is created
        exclusively with owner-only permissions, so it is neither guessable nor
        written through a pre-existing file or link, and no two saves share
        one. Files older than a day are removed on the next save, and so are the
        oldest files once the directory would pass the ceilings of
        ``BITBUCKET_DIFF_MAX_BYTES`` and ``BITBUCKET_DIFF_MAX_FILES``.
        """
        directory, dir_fd = _open_private_diff_dir()
        try:
            data = content.encode("utf-8")
            _prune_saved_diffs(directory, dir_fd, suffix, len(data))
            safe_prefix = re.sub(r"[^A-Za-z0-9._-]", "_", prefix)
            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_BINARY", 0)
            )
            for _ in range(_DIFF_CREATE_ATTEMPTS):
                name = f"{safe_prefix}-{secrets.token_urlsafe(16)}{suffix}"
                try:
                    if dir_fd >= 0:
                        fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
                    else:
                        fd = os.open(directory / name, flags, 0o600)
                except FileExistsError:
                    continue
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(data)
                except BaseException:
                    if dir_fd >= 0:
                        os.unlink(name, dir_fd=dir_fd)
                    else:
                        os.unlink(directory / name)
                    raise
                break
            else:
                raise OSError("Could not create a unique file for the saved diff")
        finally:
            if dir_fd >= 0:
                os.close(dir_fd)
        tmp = directory / name
        line_count = content.count("\n") + (
            1 if content and not content.endswith("\n") else 0
        )
        return {
            "file_path": str(tmp),
            "size_bytes": len(data),
            "lines": line_count,
            "message": f"Content saved to {tmp}. Use Read tool to access it.",
        }

    def get_pull_request(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
        compact: bool = False,
    ) -> dict[str, Any]:
        """Get a single pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            compact: If True, return only essential fields (title, author,
                     branches, state, description, reviewers) instead of the
                     full API response.  Reduces token usage by ~90%.

        Returns:
            Pull request details (full or compact).
        """
        workspace = workspace or self.config.workspace
        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            result = self._request(
                "GET",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            result = self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}",
            )

        if compact:
            return self._compact_pull_request(result)
        return result

    def create_pull_request(
        self,
        repo_slug: str,
        title: str,
        source_branch: str,
        destination_branch: str,
        description: str = "",
        workspace: str | None = None,
        project_key: str | None = None,
        reviewers: list[str] | None = None,
        close_source_branch: bool = False,
    ) -> dict[str, Any]:
        """Create a pull request.

        Args:
            repo_slug: Repository slug.
            title: PR title.
            source_branch: Source branch name.
            destination_branch: Target branch name.
            description: PR description.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            reviewers: List of reviewer usernames/UUIDs.
            close_source_branch: Whether to close source branch on merge.

        Returns:
            Created pull request details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body: dict[str, Any] = {
                "title": title,
                "description": description,
                "source": {"branch": {"name": source_branch}},
                "destination": {"branch": {"name": destination_branch}},
                "close_source_branch": close_source_branch,
            }
            if reviewers:
                body["reviewers"] = [{"uuid": r} for r in reviewers]
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "title": title,
                "description": description,
                "fromRef": {
                    "id": f"refs/heads/{source_branch}",
                    "repository": {"slug": repo_slug, "project": {"key": project}},
                },
                "toRef": {
                    "id": f"refs/heads/{destination_branch}",
                    "repository": {"slug": repo_slug, "project": {"key": project}},
                },
            }
            if reviewers:
                body["reviewers"] = [{"user": {"name": r}} for r in reviewers]
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests",
                json_data=body,
            )

    def merge_pull_request(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
        merge_strategy: str | None = None,
        message: str | None = None,
    ) -> dict[str, Any]:
        """Merge a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            merge_strategy: Merge strategy (merge_commit, squash, fast_forward).
            message: Merge commit message.

        Returns:
            Merged pull request details.
        """
        workspace = workspace or self.config.workspace
        body: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            if merge_strategy:
                body["merge_strategy"] = merge_strategy
            if message:
                body["message"] = message
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/merge",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Get current PR version for optimistic locking
            pr = self.get_pull_request(repo_slug, pr_id, project_key=project)
            body["version"] = pr.get("version", 0)
            if message:
                body["message"] = message
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/merge",
                json_data=body,
            )

    def add_pull_request_comment(
        self,
        repo_slug: str,
        pr_id: int,
        content: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Add a comment to a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            content: Comment text.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Created comment details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body: dict[str, Any] = {"content": {"raw": content}}
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/comments",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body_server: dict[str, Any] = {"text": content}
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/comments",
                json_data=body_server,
            )

    def update_pull_request(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
        title: str | None = None,
        description: str | None = None,
        destination_branch: str | None = None,
        reviewers: list[str] | None = None,
    ) -> dict[str, Any]:
        """Update a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            title: New title.
            description: New description.
            destination_branch: New destination branch.
            reviewers: New list of reviewer usernames/UUIDs.

        Returns:
            Updated pull request details.
        """
        workspace = workspace or self.config.workspace
        body: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            if title is not None:
                body["title"] = title
            if description is not None:
                body["description"] = description
            if destination_branch is not None:
                body["destination"] = {"branch": {"name": destination_branch}}
            if reviewers is not None:
                body["reviewers"] = [{"uuid": r} for r in reviewers]
            return self._request(
                "PUT",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Get current version for optimistic locking
            pr = self.get_pull_request(repo_slug, pr_id, project_key=project)
            body["version"] = pr.get("version", 0)
            if title is not None:
                body["title"] = title
            if description is not None:
                body["description"] = description
            if destination_branch is not None:
                body["toRef"] = {"id": f"refs/heads/{destination_branch}"}
            if reviewers is not None:
                body["reviewers"] = [{"user": {"name": r}} for r in reviewers]
            return self._request(
                "PUT",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}",
                json_data=body,
            )

    def decline_pull_request(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Decline a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Declined pull request details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/decline",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            pr = self.get_pull_request(repo_slug, pr_id, project_key=project)
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/decline",
                json_data={"version": pr.get("version", 0)},
            )

    def approve_pull_request(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Approve a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Approval details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/approve",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/approve",
            )

    def unapprove_pull_request(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> None:
        """Remove approval from a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            self._request(
                "DELETE",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/approve",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            self._request(
                "DELETE",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/approve",
            )

    def request_changes_pull_request(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Request changes on a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Request changes details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/request-changes",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Server/DC uses "needs work" status
            return self._request(
                "PUT",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/participants/@me",
                json_data={"status": "NEEDS_WORK"},
            )

    def get_pull_request_commits(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 100,
    ) -> list[dict[str, Any]]:
        """Get commits in a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of commit objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/commits",
                max_results=max_results,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._paginate(
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/commits",
                max_results=max_results,
            )

    def list_pull_request_comments(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 100,
    ) -> list[dict[str, Any]]:
        """List comments on a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of comment objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/comments",
                max_results=max_results,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Server/DC: activities endpoint includes comments
            return self._paginate(
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/activities",
                max_results=max_results,
            )

    def add_inline_comment(
        self,
        repo_slug: str,
        pr_id: int,
        content: str,
        file_path: str,
        line: int,
        workspace: str | None = None,
        project_key: str | None = None,
        side: str = "new",
    ) -> dict[str, Any]:
        """Add an inline comment to a pull request on a specific file/line.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            content: Comment text.
            file_path: File path to comment on.
            line: Line number.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            side: Which side of the diff: 'new' or 'old' (Cloud only).

        Returns:
            Created comment details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            inline: dict[str, Any] = {"path": file_path}
            if side == "new":
                inline["to"] = line
            else:
                inline["from"] = line
            body: dict[str, Any] = {
                "content": {"raw": content},
                "inline": inline,
            }
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/comments",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "text": content,
                "anchor": {
                    "path": file_path,
                    "line": line,
                    "lineType": "ADDED" if side == "new" else "REMOVED",
                    "fileType": "TO" if side == "new" else "FROM",
                },
            }
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/comments",
                json_data=body,
            )

    def reply_to_comment(
        self,
        repo_slug: str,
        pr_id: int,
        comment_id: int,
        content: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Reply to a pull request comment.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            comment_id: Parent comment ID to reply to.
            content: Reply text.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Created reply details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body: dict[str, Any] = {
                "content": {"raw": content},
                "parent": {"id": comment_id},
            }
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/comments",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "text": content,
                "parent": {"id": comment_id},
            }
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/comments",
                json_data=body,
            )

    def update_comment(
        self,
        repo_slug: str,
        pr_id: int,
        comment_id: int,
        content: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Update a pull request comment.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            comment_id: Comment ID to update.
            content: New comment text.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Updated comment details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body: dict[str, Any] = {"content": {"raw": content}}
            return self._request(
                "PUT",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/comments/{_seg(comment_id)}",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Get current version for optimistic locking
            comment = self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/comments/{_seg(comment_id)}",
            )
            body = {
                "text": content,
                "version": comment.get("version", 0),
            }
            return self._request(
                "PUT",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/comments/{_seg(comment_id)}",
                json_data=body,
            )

    def delete_comment(
        self,
        repo_slug: str,
        pr_id: int,
        comment_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> None:
        """Delete a pull request comment.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            comment_id: Comment ID to delete.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            self._request(
                "DELETE",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/comments/{_seg(comment_id)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Get current version for optimistic locking
            comment = self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/comments/{_seg(comment_id)}",
            )
            self._request(
                "DELETE",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/comments/{_seg(comment_id)}",
                params={"version": comment.get("version", 0)},
            )

    def list_pull_request_statuses(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List build statuses for a pull request.

        On Server/DC build statuses live at the commit, not the pull request,
        and are served from a dedicated REST namespace outside of
        /rest/api/1.0 (/rest/build-status/latest), because the only endpoint
        under /rest/api/... is for a single, named build status and requires
        a "key" that is not available here.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of build status objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/statuses",
                max_results=max_results,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Server/DC: resolve the PR to its source commit, then list that
            # commit's build statuses.
            pr = self.get_pull_request(repo_slug, pr_id, project_key=project)
            source_hash = pr.get("fromRef", {}).get("latestCommit") or pr.get(
                "fromRef", {}
            ).get("id", "")
            if source_hash:
                return self._paginate(
                    f"/commits/{_seg(source_hash)}",
                    max_results=max_results,
                    base_url=self.config.build_status_api_base_url,
                )
            return []

    def get_pull_request_diff(
        self,
        repo_slug: str,
        pr_id: int,
        workspace: str | None = None,
        project_key: str | None = None,
        save_to_file: bool = False,
    ) -> str | dict[str, Any]:
        """Get the diff for a pull request.

        Args:
            repo_slug: Repository slug.
            pr_id: Pull request ID.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            save_to_file: If True, write the diff to a temp file and return
                          a small metadata dict (file_path, size, lines)
                          instead of the raw diff text.  Avoids flooding the
                          LLM context with large diffs.

        Returns:
            Diff text, or file metadata dict when save_to_file is True.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            response = self._http.get(
                self._build_url(
                    f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/pullrequests/{_seg(pr_id)}/diff"
                ),
            )
            response.raise_for_status()
            diff_text = response.text
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # Server/DC embeds comment threads (with author user objects) in
            # the diff by default; a diff tool must not hand out people data.
            diff_text = self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/pull-requests/{_seg(pr_id)}/diff",
                params={"withComments": "false"},
            )

        if save_to_file:
            if isinstance(diff_text, dict):
                import json

                diff_text = json.dumps(diff_text, indent=2)
            return self._save_content_to_file(
                content=diff_text,
                prefix=f"bitbucket-pr-{pr_id}-diff",
                suffix=".txt",
            )
        return diff_text

    # ------------------------------------------------------------------
    # Branch operations
    # ------------------------------------------------------------------

    def list_branches(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        query: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List branches for a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            query: Filter by branch name.
            max_results: Maximum results.

        Returns:
            List of branch objects.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/refs/branches"
            if query:
                params["q"] = _bbql_name_filter(query)
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            path = f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/branches"
            if query:
                params["filterText"] = query

        return self._paginate(path, params=params, max_results=max_results)

    def create_branch(
        self,
        repo_slug: str,
        branch_name: str,
        start_point: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Create a branch.

        Args:
            repo_slug: Repository slug.
            branch_name: New branch name.
            start_point: Commit hash or branch name to branch from.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Created branch details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body = {
                "name": branch_name,
                "target": {"hash": start_point},
            }
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/refs/branches",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "name": branch_name,
                "startPoint": start_point,
            }
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/branches",
                json_data=body,
            )

    def delete_branch(
        self,
        repo_slug: str,
        branch_name: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> None:
        """Delete a branch.

        On Server/DC branch deletion is exposed from a dedicated REST
        namespace outside of /rest/api/1.0, at /rest/branch-utils/latest.

        Args:
            repo_slug: Repository slug.
            branch_name: Branch name to delete.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            self._request(
                "DELETE",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/refs/branches/{_tail(branch_name)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            self._request(
                "DELETE",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/branches",
                json_data={"name": branch_name},
                base_url=self.config.branch_utils_api_base_url,
            )

    def get_branching_model(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Get the branching model for a repository.

        On Server/DC the branch model configuration is exposed from a
        dedicated REST namespace outside of /rest/api/1.0, at
        /rest/branch-utils/latest.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Branching model configuration.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "GET",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/branching-model",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/branchmodel/configuration",
                base_url=self.config.branch_utils_api_base_url,
            )

    def list_branch_restrictions(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List branch restrictions/permissions for a repository.

        On Server/DC branch permissions are exposed from a dedicated REST
        namespace outside of /rest/api/1.0, at /rest/branch-permissions/2.0.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of branch restriction objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/branch-restrictions",
                max_results=max_results,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._paginate(
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/restrictions",
                max_results=max_results,
                base_url=self.config.branch_permissions_api_base_url,
            )

    # ------------------------------------------------------------------
    # Commit operations
    # ------------------------------------------------------------------

    def list_commits(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        branch: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List commits for a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            branch: Branch to list commits from.
            max_results: Maximum results.

        Returns:
            List of commit objects.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/commits"
            if branch:
                path = (
                    f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}"
                    f"/commits/{_tail(branch)}"
                )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            path = f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/commits"
            if branch:
                params["until"] = branch

        return self._paginate(path, params=params, max_results=max_results)

    def get_commit(
        self,
        repo_slug: str,
        commit_hash: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Get a single commit.

        Args:
            repo_slug: Repository slug.
            commit_hash: Commit SHA hash.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Commit details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "GET",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/commit/{_seg(commit_hash)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/commits/{_seg(commit_hash)}",
            )

    def compare_commits(
        self,
        repo_slug: str,
        source: str,
        destination: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Compare two commits or refs (branches/tags).

        Args:
            repo_slug: Repository slug.
            source: Source commit hash, branch, or tag.
            destination: Destination commit hash, branch, or tag.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Comparison details with diff stats.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "GET",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/diff/{_tail(source)}..{_tail(destination)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._request(
                "GET",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/compare/diff",
                params={"from": source, "to": destination},
            )

    def list_commit_statuses(
        self,
        repo_slug: str,
        commit_hash: str,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List build statuses for a specific commit.

        On Server/DC build statuses are served from a dedicated REST
        namespace outside of /rest/api/1.0 (/rest/build-status/latest),
        because the only endpoint under /rest/api/... is for a single,
        named build status and requires a "key" that is not available here.

        Args:
            repo_slug: Repository slug.
            commit_hash: Commit SHA hash.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of build status objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/commit/{_seg(commit_hash)}/statuses",
                max_results=max_results,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._paginate(
                f"/commits/{_seg(commit_hash)}",
                max_results=max_results,
                base_url=self.config.build_status_api_base_url,
            )

    def create_commit_status(
        self,
        repo_slug: str,
        commit_hash: str,
        state: str,
        key: str,
        url: str,
        workspace: str | None = None,
        project_key: str | None = None,
        name: str = "",
        description: str = "",
    ) -> dict[str, Any]:
        """Create a build status for a commit.

        Args:
            repo_slug: Repository slug.
            commit_hash: Commit SHA hash.
            state: Build state (SUCCESSFUL, FAILED, INPROGRESS, STOPPED).
            key: Unique key for this build status.
            url: URL for the build.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            name: Display name for the build.
            description: Build description.

        Returns:
            Created build status details.
        """
        workspace = workspace or self.config.workspace
        body: dict[str, Any] = {
            "state": state,
            "key": key,
            "url": url,
        }
        if name:
            body["name"] = name
        if description:
            body["description"] = description

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/commit/{_seg(commit_hash)}/statuses/build",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/commits/{_seg(commit_hash)}/builds",
                json_data=body,
            )

    def add_commit_comment(
        self,
        repo_slug: str,
        commit_hash: str,
        content: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Add a comment to a commit.

        Args:
            repo_slug: Repository slug.
            commit_hash: Commit SHA hash.
            content: Comment text.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Created comment details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body: dict[str, Any] = {"content": {"raw": content}}
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/commit/{_seg(commit_hash)}/comments",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {"text": content}
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/commits/{_seg(commit_hash)}/comments",
                json_data=body,
            )

    # ------------------------------------------------------------------
    # Tag operations
    # ------------------------------------------------------------------

    def list_tags(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List tags for a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of tag objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/refs/tags"
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            path = f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/tags"

        return self._paginate(path, max_results=max_results)

    def create_tag(
        self,
        repo_slug: str,
        tag_name: str,
        target_hash: str,
        message: str = "",
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Create a tag.

        Args:
            repo_slug: Repository slug.
            tag_name: Tag name.
            target_hash: Commit hash to tag.
            message: Tag message.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Created tag details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body = {
                "name": tag_name,
                "target": {"hash": target_hash},
            }
            if message:
                body["message"] = message
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/refs/tags",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "name": tag_name,
                "startPoint": target_hash,
                "message": message,
            }
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/tags",
                json_data=body,
            )

    def delete_tag(
        self,
        repo_slug: str,
        tag_name: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> None:
        """Delete a tag.

        On Server/DC tag deletion is exposed from a dedicated REST
        namespace outside of /rest/api/1.0, at /rest/git/latest (unlike tag
        creation, which works fine under /rest/api/1.0).

        Args:
            repo_slug: Repository slug.
            tag_name: Tag name to delete.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            self._request(
                "DELETE",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/refs/tags/{_tail(tag_name)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            self._request(
                "DELETE",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/tags/{_tail(tag_name)}",
                base_url=self.config.git_api_base_url,
            )

    # ------------------------------------------------------------------
    # File/Source operations
    # ------------------------------------------------------------------

    def get_file_content(
        self,
        repo_slug: str,
        file_path: str,
        ref: str | None = None,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> str:
        """Get file content from a repository.

        Args:
            repo_slug: Repository slug.
            file_path: Path to the file.
            ref: Branch, tag, or commit hash (defaults to default branch).
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            File content as string.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/src"
            if ref:
                path = f"{path}/{_seg(ref)}/{_tail(file_path)}"
            else:
                path = f"{path}/HEAD/{_tail(file_path)}"
            response = self._http.get(self._build_url(path), params=params)
            response.raise_for_status()
            return response.text
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            # /browse returns the file in pages of lines (500 by default) and
            # would silently truncate longer files; /raw returns it whole.
            path = (
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}"
                f"/raw/{_tail(file_path)}"
            )
            if ref:
                params["at"] = ref
            response = self._request("GET", path, params=params, raw_response=True)
            return str(response.text)

    def browse_directory(
        self,
        repo_slug: str,
        path: str = "",
        ref: str | None = None,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 100,
    ) -> list[dict[str, Any]]:
        """Browse directory contents in a repository.

        Args:
            repo_slug: Repository slug.
            path: Directory path (empty for root).
            ref: Branch, tag, or commit hash.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of file/directory entry objects.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            src_path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/src"
            if ref:
                ref_path = f"{src_path}/{_seg(ref)}/"
                src_path = f"{ref_path}{_tail(path)}" if path else ref_path
            else:
                head_path = f"{src_path}/HEAD/"
                src_path = f"{head_path}{_tail(path)}" if path else head_path
            return self._paginate(src_path, params=params, max_results=max_results)
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            browse_path = f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/browse"
            if path:
                browse_path = f"{browse_path}/{_tail(path)}"
            if ref:
                params["at"] = ref
            data = self._request("GET", browse_path, params=params)
            # Server returns children.values or files.values
            if isinstance(data, dict):
                children = data.get("children", {})
                return children.get("values", [])[:max_results]
            return []

    def search_code(
        self,
        query: str,
        repo_slug: str | None = None,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """Search for code in repositories.

        Both platforms scope a search through modifiers inside the query
        string rather than through dedicated endpoints or query parameters.

        Args:
            query: Search query string.
            repo_slug: Optional repository slug to limit search. On Server/DC
                this requires a project as well, either via project_key or by
                passing the slug as "PROJECT/repository".
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC). Optional; without it the
                search covers every project the user can see.
            max_results: Maximum results.

        Returns:
            List of search result objects.

        Raises:
            ValueError: If required scope information is missing.
        """
        if self.config.is_cloud:
            workspace = workspace or self.config.workspace
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            search_query = query if not repo_slug else f"{query} repo:{repo_slug}"
            return self._paginate(
                f"/workspaces/{_seg(workspace)}/search/code",
                params={"search_query": search_query},
                max_results=max_results,
            )

        return self._search_code_server(
            query,
            repo_slug=repo_slug,
            project_key=project_key or self.config.project_key,
            max_results=max_results,
        )

    def _search_code_server(
        self,
        query: str,
        repo_slug: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """Search for code on Bitbucket Server/DC.

        Server/DC exposes search as a POST endpoint in its own REST namespace
        (/rest/search/latest/search) that takes the query and the requested
        entities as a JSON body, and returns hits under "code".

        Args:
            query: Search query string.
            repo_slug: Optional repository slug, or "PROJECT/repository".
            project_key: Optional project key.
            max_results: Maximum results.

        Returns:
            List of code search result objects.

        Raises:
            ValueError: If a repository is given without a project.
        """
        search_query = self._build_server_search_query(query, project_key, repo_slug)

        results: list[dict[str, Any]] = []
        start = 0
        pages = 0
        while len(results) < max_results and pages < _MAX_PAGES:
            pages += 1
            payload = {
                "query": search_query,
                "entities": {
                    "code": {
                        "start": start,
                        "limit": min(
                            max_results - len(results), _SERVER_SEARCH_PAGE_SIZE
                        ),
                    }
                },
            }
            data = self._request(
                "POST",
                "/search",
                json_data=payload,
                base_url=self.config.search_api_base_url,
            )
            code = (data or {}).get("code") or {}
            values = code.get("values") or []
            if not values:
                break

            results.extend(values)
            if code.get("isLastPage", True):
                break

            next_start = code.get("nextStart")
            if not isinstance(next_start, int) or next_start <= start:
                break
            start = next_start

        return results[:max_results]

    @staticmethod
    def _build_server_search_query(
        query: str, project_key: str | None, repo_slug: str | None
    ) -> str:
        """Build a Server/DC search query including scope modifiers.

        Args:
            query: Search query string.
            project_key: Optional project key.
            repo_slug: Optional repository slug, or "PROJECT/repository".

        Returns:
            Query string with project/repo modifiers appended.

        Raises:
            ValueError: If a bare repository slug is given without a project.
                Bitbucket rejects such a query with HTTP 400.
        """
        terms = [query]
        if project_key:
            terms.append(f"project:{project_key}")
        if repo_slug:
            if not project_key and "/" not in repo_slug:
                raise ValueError(
                    "Bitbucket Server/DC only accepts the 'repo:' modifier "
                    "together with a project. Pass project_key, or use "
                    "'PROJECT/repository' as repo_slug."
                )
            terms.append(f"repo:{repo_slug}")
        return " ".join(term for term in terms if term)

    def get_file_blame(
        self,
        repo_slug: str,
        file_path: str,
        ref: str | None = None,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> Any:
        """Get blame information for a file.

        Args:
            repo_slug: Repository slug.
            file_path: Path to the file.
            ref: Branch, tag, or commit hash.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Blame data with line-by-line authorship.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            # Cloud: annotation endpoint for blame
            path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/src"
            if ref:
                path = f"{path}/{_seg(ref)}/{_tail(file_path)}"
            else:
                path = f"{path}/HEAD/{_tail(file_path)}"
            params["annotate"] = "true"
            return self._request("GET", path, params=params)
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            path = (
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}"
                f"/browse/{_tail(file_path)}"
            )
            if ref:
                params["at"] = ref
            params["blame"] = ""
            return self._request("GET", path, params=params)

    def get_file_history(
        self,
        repo_slug: str,
        file_path: str,
        ref: str | None = None,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """Get commit history for a specific file.

        Args:
            repo_slug: Repository slug.
            file_path: Path to the file.
            ref: Branch, tag, or commit hash.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of commits that modified the file.
        """
        workspace = workspace or self.config.workspace
        params: dict[str, Any] = {"path": file_path}

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            path = f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/filehistory"
            if ref:
                path = f"{path}/{_seg(ref)}/{_tail(file_path)}"
            else:
                path = f"{path}/HEAD/{_tail(file_path)}"
            # filehistory endpoint doesn't use path param, it's in the URL
            return self._paginate(path, max_results=max_results)
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            commit_path = f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/commits"
            if ref:
                params["until"] = ref
            return self._paginate(commit_path, params=params, max_results=max_results)

    # ------------------------------------------------------------------
    # Webhook operations (Cloud only)
    # ------------------------------------------------------------------

    def list_webhooks(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """List webhooks for a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            List of webhook objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/hooks",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._paginate(
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/webhooks",
            )

    def create_webhook(
        self,
        repo_slug: str,
        url: str,
        events: list[str],
        description: str = "",
        active: bool = True,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Create a webhook.

        Args:
            repo_slug: Repository slug.
            url: Webhook URL.
            events: List of event types to trigger on.
            description: Webhook description.
            active: Whether the webhook is active.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Created webhook details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            body = {
                "description": description,
                "url": url,
                "active": active,
                "events": events,
            }
            return self._request(
                "POST",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/hooks",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "name": description,
                "url": url,
                "active": active,
                "events": events,
            }
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/webhooks",
                json_data=body,
            )

    def update_webhook(
        self,
        repo_slug: str,
        webhook_id: str,
        workspace: str | None = None,
        project_key: str | None = None,
        url: str | None = None,
        events: list[str] | None = None,
        description: str | None = None,
        active: bool | None = None,
    ) -> dict[str, Any]:
        """Update a webhook.

        Args:
            repo_slug: Repository slug.
            webhook_id: Webhook UUID (Cloud) or ID (Server).
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            url: New webhook URL.
            events: New event list.
            description: New description.
            active: Enable/disable webhook.

        Returns:
            Updated webhook details.
        """
        workspace = workspace or self.config.workspace
        body: dict[str, Any] = {}
        if url is not None:
            body["url"] = url
        if active is not None:
            body["active"] = active

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            if events is not None:
                body["events"] = events
            if description is not None:
                body["description"] = description
            return self._request(
                "PUT",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/hooks/{_seg(webhook_id)}",
                json_data=body,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            if events is not None:
                body["events"] = events
            if description is not None:
                body["name"] = description
            return self._request(
                "PUT",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/webhooks/{_seg(webhook_id)}",
                json_data=body,
            )

    def delete_webhook(
        self,
        repo_slug: str,
        webhook_id: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> None:
        """Delete a webhook.

        Args:
            repo_slug: Repository slug.
            webhook_id: Webhook UUID (Cloud) or ID (Server).
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            self._request(
                "DELETE",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/hooks/{_seg(webhook_id)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            self._request(
                "DELETE",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/webhooks/{_seg(webhook_id)}",
            )

    # ------------------------------------------------------------------
    # Pipeline operations (Cloud only)
    # ------------------------------------------------------------------

    def _require_cloud(self, operation: str) -> None:
        """Raise error if not connected to Cloud."""
        if not self.config.is_cloud:
            raise ValueError(f"{operation} is only available on Bitbucket Cloud")

    def list_pipelines(
        self,
        repo_slug: str,
        workspace: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List pipeline runs for a repository (Cloud only).

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug.
            max_results: Maximum results.

        Returns:
            List of pipeline run objects.
        """
        self._require_cloud("list_pipelines")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        return self._paginate(
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines",
            params={"sort": "-created_on"},
            max_results=max_results,
        )

    def get_pipeline(
        self,
        repo_slug: str,
        pipeline_uuid: str,
        workspace: str | None = None,
    ) -> dict[str, Any]:
        """Get a specific pipeline run (Cloud only).

        Args:
            repo_slug: Repository slug.
            pipeline_uuid: Pipeline UUID.
            workspace: Workspace slug.

        Returns:
            Pipeline run details.
        """
        self._require_cloud("get_pipeline")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        return self._request(
            "GET",
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines/{_seg(pipeline_uuid)}",
        )

    def trigger_pipeline(
        self,
        repo_slug: str,
        branch: str,
        workspace: str | None = None,
        variables: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Trigger a new pipeline run (Cloud only).

        Args:
            repo_slug: Repository slug.
            branch: Branch to run pipeline on.
            workspace: Workspace slug.
            variables: Pipeline variables as key-value pairs.

        Returns:
            Triggered pipeline run details.
        """
        self._require_cloud("trigger_pipeline")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        body: dict[str, Any] = {
            "target": {
                "type": "pipeline_ref_target",
                "ref_type": "branch",
                "ref_name": branch,
            }
        }
        if variables:
            body["variables"] = [{"key": k, "value": v} for k, v in variables.items()]
        return self._request(
            "POST",
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines",
            json_data=body,
        )

    def stop_pipeline(
        self,
        repo_slug: str,
        pipeline_uuid: str,
        workspace: str | None = None,
    ) -> None:
        """Stop a running pipeline (Cloud only).

        Args:
            repo_slug: Repository slug.
            pipeline_uuid: Pipeline UUID.
            workspace: Workspace slug.
        """
        self._require_cloud("stop_pipeline")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        self._request(
            "POST",
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines/{_seg(pipeline_uuid)}/stopPipeline",
        )

    def get_pipeline_step_log(
        self,
        repo_slug: str,
        pipeline_uuid: str,
        step_uuid: str,
        workspace: str | None = None,
    ) -> str:
        """Get log output for a pipeline step (Cloud only).

        Args:
            repo_slug: Repository slug.
            pipeline_uuid: Pipeline UUID.
            step_uuid: Step UUID.
            workspace: Workspace slug.

        Returns:
            Log output as text.
        """
        self._require_cloud("get_pipeline_step_log")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        response = self._http.get(
            self._build_url(
                f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines/{_seg(pipeline_uuid)}"
                f"/steps/{_seg(step_uuid)}/log"
            ),
        )
        response.raise_for_status()
        return response.text

    def list_pipeline_variables(
        self,
        repo_slug: str,
        workspace: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List pipeline variables for a repository (Cloud only).

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug.
            max_results: Maximum results.

        Returns:
            List of pipeline variable objects.
        """
        self._require_cloud("list_pipeline_variables")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        return self._paginate(
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines_config/variables",
            max_results=max_results,
        )

    def create_pipeline_variable(
        self,
        repo_slug: str,
        key: str,
        value: str,
        secured: bool = False,
        workspace: str | None = None,
    ) -> dict[str, Any]:
        """Create a pipeline variable (Cloud only).

        Args:
            repo_slug: Repository slug.
            key: Variable key.
            value: Variable value.
            secured: Whether the variable is encrypted.
            workspace: Workspace slug.

        Returns:
            Created variable details.
        """
        self._require_cloud("create_pipeline_variable")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        body = {"key": key, "value": value, "secured": secured}
        return self._request(
            "POST",
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines_config/variables",
            json_data=body,
        )

    def get_pipeline_config(
        self,
        repo_slug: str,
        workspace: str | None = None,
    ) -> dict[str, Any]:
        """Get pipeline configuration for a repository (Cloud only).

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug.

        Returns:
            Pipeline configuration details.
        """
        self._require_cloud("get_pipeline_config")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        return self._request(
            "GET",
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/pipelines_config",
        )

    # ------------------------------------------------------------------
    # Deployment operations (Cloud only)
    # ------------------------------------------------------------------

    def list_environments(
        self,
        repo_slug: str,
        workspace: str | None = None,
    ) -> list[dict[str, Any]]:
        """List deployment environments (Cloud only).

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug.

        Returns:
            List of environment objects.
        """
        self._require_cloud("list_environments")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        return self._paginate(
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/environments",
        )

    def get_deployment(
        self,
        repo_slug: str,
        environment_uuid: str,
        workspace: str | None = None,
    ) -> dict[str, Any]:
        """Get deployment details for an environment (Cloud only).

        Args:
            repo_slug: Repository slug.
            environment_uuid: Environment UUID.
            workspace: Workspace slug.

        Returns:
            Latest deployment details for the environment.
        """
        self._require_cloud("get_deployment")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        return self._request(
            "GET",
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/environments/{_seg(environment_uuid)}",
        )

    def list_deployment_releases(
        self,
        repo_slug: str,
        environment_uuid: str,
        workspace: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List deployment releases for an environment (Cloud only).

        Args:
            repo_slug: Repository slug.
            environment_uuid: Environment UUID.
            workspace: Workspace slug.
            max_results: Maximum results.

        Returns:
            List of deployment release objects.
        """
        self._require_cloud("list_deployment_releases")
        ws = workspace or self.config.workspace
        if not ws:
            raise ValueError("Workspace is required for Bitbucket Cloud")
        return self._paginate(
            f"/repositories/{_seg(ws)}/{_seg(repo_slug)}/deployments",
            params={"environment": environment_uuid},
            max_results=max_results,
        )

    # ------------------------------------------------------------------
    # Workspace/Project operations
    # ------------------------------------------------------------------

    def list_workspaces(
        self,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List workspaces (Cloud) or projects (Server/DC).

        Args:
            max_results: Maximum results.

        Returns:
            List of workspace/project objects.
        """
        if self.config.is_cloud:
            return self._paginate("/workspaces", max_results=max_results)
        else:
            return self._paginate("/projects", max_results=max_results)

    def get_workspace(
        self,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Get workspace (Cloud) or project (Server/DC) details.

        Args:
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Workspace/project details.
        """
        if self.config.is_cloud:
            ws = workspace or self.config.workspace
            if not ws:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request("GET", f"/workspaces/{_seg(ws)}")
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._request("GET", f"/projects/{_seg(project)}")

    def list_workspace_members(
        self,
        workspace: str | None = None,
        project_key: str | None = None,
        max_results: int = 25,
    ) -> list[dict[str, Any]]:
        """List workspace members (Cloud) or project permissions (Server/DC).

        Args:
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).
            max_results: Maximum results.

        Returns:
            List of member/permission objects.
        """
        if self.config.is_cloud:
            ws = workspace or self.config.workspace
            if not ws:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/workspaces/{_seg(ws)}/members",
                max_results=max_results,
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._paginate(
                f"/projects/{_seg(project)}/permissions/users",
                max_results=max_results,
            )

    def get_default_reviewers(
        self,
        repo_slug: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> list[dict[str, Any]]:
        """Get default reviewers for a repository.

        Args:
            repo_slug: Repository slug.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            List of default reviewer objects.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._paginate(
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/default-reviewers",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            return self._paginate(
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/conditions",
            )

    def add_default_reviewer(
        self,
        repo_slug: str,
        username: str,
        workspace: str | None = None,
        project_key: str | None = None,
    ) -> dict[str, Any]:
        """Add a default reviewer to a repository.

        Args:
            repo_slug: Repository slug.
            username: Username or UUID of the reviewer.
            workspace: Workspace slug (Cloud).
            project_key: Project key (Server/DC).

        Returns:
            Added reviewer details.
        """
        workspace = workspace or self.config.workspace

        if self.config.is_cloud:
            if not workspace:
                raise ValueError("Workspace is required for Bitbucket Cloud")
            return self._request(
                "PUT",
                f"/repositories/{_seg(workspace)}/{_seg(repo_slug)}/default-reviewers/{_seg(username)}",
            )
        else:
            project = project_key or self.config.project_key
            if not project:
                raise ValueError("Project key is required for Bitbucket Server/DC")
            body = {
                "reviewers": [{"name": username}],
                "sourceMatcher": {"id": "any", "type": {"id": "ANY_REF"}},
                "targetMatcher": {"id": "any", "type": {"id": "ANY_REF"}},
                "requiredApprovals": 0,
            }
            return self._request(
                "POST",
                f"/projects/{_seg(project)}/repos/{_seg(repo_slug)}/conditions",
                json_data=body,
            )
