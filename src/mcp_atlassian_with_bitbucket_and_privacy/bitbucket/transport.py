"""Bounded httpx transport for the Bitbucket client.

A Bitbucket upstream named by a request header is chosen by whoever sends the
request. It must not be able to hold a worker thread past the call's deadline
or to make the server buffer an unbounded response. This transport therefore

* caps every connect, read, write and pool timeout of a request at the time
  left in the current :class:`~utils.http.CallBudget`, and refuses the request
  once the call was stopped or ran out of time;
* caps the timeout of every socket operation, also while the status line and
  headers are still being read, at the time left in the budget, so a server
  that drips one byte at a time cannot keep a thread past the deadline;
* resolves every host once, refuses the connection if any address is not
  globally routable, and connects to a validated address, so neither a
  redirect nor a rebinding name can reach an internal service;
* decodes ``Content-Encoding`` itself, in small steps, and stops reading when
  the decoded body passes ``ATLASSIAN_MAX_RESPONSE_BYTES`` or the call budget
  ends, so a small compressed body cannot expand into memory.

It sits below httpx's redirect handling, so every hop is covered, including
the redirect bodies that httpx reads.
"""

from __future__ import annotations

import logging
import socket
import ssl
import zlib
from collections.abc import Iterable, Iterator
from typing import Any

import httpcore
import httpx

from mcp_atlassian_with_bitbucket_and_privacy.utils.http import (
    CallBudget,
    ResponseTooLargeError,
    current_call_budget,
    max_response_bytes,
    resolve_address,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.logging import (
    error_details_redacted,
)
from mcp_atlassian_with_bitbucket_and_privacy.utils.urls import (
    _check_ip_address,
    _get_domain_allowlist,
    _hostname_matches_allowlist,
)

logger = logging.getLogger(__name__)

# Bytes of decoded output produced per decoder call.
_DECODE_STEP = 16 * 1024

_GZIP = {"gzip", "x-gzip"}
_TIMEOUT_KEYS = ("connect", "read", "write", "pool")


def _too_large(limit: int) -> ResponseTooLargeError:
    return ResponseTooLargeError(
        f"Response body passed the {limit} byte limit "
        "(set ATLASSIAN_MAX_RESPONSE_BYTES to change it)"
    )


class _Decoder:
    """Incremental gzip or deflate decoder with a bounded output per step."""

    def __init__(self, encoding: str) -> None:
        self._gzip = encoding in _GZIP
        self._obj: Any = None
        self._head = b""
        self._done = False
        self._fresh = False

    def _start(self) -> bool:
        if self._gzip:
            self._obj = zlib.decompressobj(zlib.MAX_WBITS | 16)
            return True
        if len(self._head) < 2:
            return False
        first = self._head[0]
        zlib_wrapped = first & 0x0F == 8 and ((first << 8) + self._head[1]) % 31 == 0
        self._obj = zlib.decompressobj(zlib.MAX_WBITS if zlib_wrapped else -15)
        return True

    def feed(self, data: bytes) -> Iterator[bytes]:
        """Yield decoded pieces of at most ``_DECODE_STEP`` bytes."""
        pending = data
        try:
            while pending and not self._done:
                if self._obj is None:
                    self._head += pending
                    if not self._start():
                        return
                    pending, self._head = self._head, b""
                out = self._obj.decompress(pending, _DECODE_STEP)
                self._fresh = False
                if out:
                    yield out
                if self._obj.eof:
                    pending = self._obj.unused_data
                    self._obj = None
                    self._fresh = True
                    # Further gzip members may follow; a deflate stream ends.
                    self._done = not self._gzip
                    continue
                pending = self._obj.unconsumed_tail
        except zlib.error as exc:
            if self._fresh:
                # Bytes after the last complete member that do not start another
                # one are ignored, as httpx ignores them.
                self._done = True
                return
            raise httpx.DecodingError(str(exc)) from exc


class _BoundedStream(httpx.SyncByteStream):
    """Decoded, size-limited and budget-checked body of one response."""

    def __init__(
        self,
        response: httpx.Response,
        encoding: str | None,
        limit: int,
        budget: CallBudget | None,
    ) -> None:
        self._response = response
        self._encoding = encoding
        self._limit = limit
        self._budget = budget

    def _check(self) -> None:
        if self._budget is not None:
            # Raises once the call is aborted or past its deadline.
            self._budget.remaining()

    def __iter__(self) -> Iterator[bytes]:
        decoder = _Decoder(self._encoding) if self._encoding else None
        total = 0
        for chunk in self._response.stream:  # type: ignore[union-attr]
            self._check()
            for piece in decoder.feed(chunk) if decoder else (chunk,):
                total += len(piece)
                if self._limit and total > self._limit:
                    raise _too_large(self._limit)
                if self._budget is not None:
                    self._budget.add_bytes(len(piece))
                yield piece
                self._check()

    def close(self) -> None:
        self._response.close()


def _bounded_response(
    request: httpx.Request,
    response: httpx.Response,
    limit: int,
    budget: CallBudget | None,
) -> httpx.Response:
    if (
        request.method == "HEAD"
        or response.status_code in (204, 304)
        or response.status_code < 200
    ):
        # No body follows these, whatever the headers announce.
        return response
    encodings = [
        coding
        for part in response.headers.get("content-encoding", "").split(",")
        if (coding := part.strip().lower()) and coding != "identity"
    ]
    if len(encodings) > 1 or (encodings and encodings[0] not in _GZIP | {"deflate"}):
        raise httpx.DecodingError(
            "Unsupported Content-Encoding in Bitbucket response; "
            "only gzip and deflate are decoded"
        )
    encoding = encodings[0] if encodings else None

    headers = httpx.Headers(response.headers)
    if encoding:
        # The decoded length differs from what the server announced.
        del headers["content-encoding"]
        headers.pop("content-length", None)
    elif limit:
        announced = headers.get("content-length", "")
        if announced.isdigit() and int(announced) > limit:
            raise _too_large(limit)

    return httpx.Response(
        status_code=response.status_code,
        headers=headers,
        stream=_BoundedStream(response, encoding, limit, budget),
        extensions=response.extensions,
    )


def _remaining_timeout(timeout: float | None) -> float | None:
    """Cap ``timeout`` at the time left in the current call budget.

    Raises:
        UpstreamCallAborted: The call was stopped.
        TimeoutError: The deadline has passed.
    """
    budget = current_call_budget()
    if budget is None:
        return timeout
    left = budget.remaining()
    if left is None:
        return timeout
    return left if timeout is None else min(timeout, left)


class _BudgetStream(httpcore.NetworkStream):
    """Socket stream whose every operation honours the call budget."""

    def __init__(self, inner: httpcore.NetworkStream) -> None:
        self._inner = inner

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, _remaining_timeout(timeout))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, _remaining_timeout(timeout))

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        return _BudgetStream(
            self._inner.start_tls(
                ssl_context, server_hostname, _remaining_timeout(timeout)
            )
        )

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _BudgetBackend(httpcore.NetworkBackend):
    """Network backend that bounds connects and socket reads by the budget."""

    def __init__(self, inner: httpcore.NetworkBackend) -> None:
        self._inner = inner

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        stream = self._inner.connect_tcp(
            host,
            port,
            _remaining_timeout(timeout),
            local_address,
            socket_options,
        )
        return _BudgetStream(stream)

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        stream = self._inner.connect_unix_socket(
            path, _remaining_timeout(timeout), socket_options
        )
        return _BudgetStream(stream)

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class _PinnedBackend(httpcore.NetworkBackend):
    """Network backend that connects only to validated addresses.

    The host of a request, and of every redirect hop, is resolved here exactly
    once. If any resulting address is loopback, private, link-local or
    otherwise not global, no connection is made; otherwise the connection goes
    to one of those addresses. httpcore takes the name for TLS from the
    request, so certificates are still verified against the hostname.

    Hosts in ``trusted`` (the operator-configured Bitbucket, which may live on
    a private network) are exempt, and hosts under ``MCP_ALLOWED_URL_DOMAINS``
    may use private-network addresses but never loopback or metadata ones.
    """

    def __init__(
        self, inner: httpcore.NetworkBackend, trusted: Iterable[tuple[str, int]] = ()
    ) -> None:
        self._inner = inner
        self._trusted = {(host.lower(), port) for host, port in trusted}

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        if (host.lower(), port) in self._trusted:
            return self._inner.connect_tcp(
                host, port, timeout, local_address, socket_options
            )
        allow_private = _hostname_matches_allowlist(
            host.lower(), _get_domain_allowlist() or []
        )
        budget = current_call_budget()
        bounded = budget is not None and budget.deadline is not None
        try:
            infos = resolve_address(host, port, timeout, bounded=bounded)
        except (socket.gaierror, UnicodeError) as exc:
            # "Name unknown" must not be told apart from "resolves to a blocked
            # address" by whoever supplied the host.
            logger.warning(
                "Lookup of %r failed: %s",
                host,
                type(exc).__name__ if error_details_redacted() else exc,
            )
            message = f"SSRF blocked: connection to {host} refused"
            raise httpcore.ConnectError(message) from None
        except OSError as exc:
            logger.warning("Lookup of %r failed (%s)", host, type(exc).__name__)
            message = f"SSRF blocked: connection to {host} refused"
            raise httpcore.ConnectError(message) from None
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
        for address in addresses:
            # A scope id ("fe80::1%eth0") would make the literal unparseable.
            if _check_ip_address(address.split("%", 1)[0], allow_private=allow_private):
                logger.warning(
                    "SSRF blocked: %r resolves to non-global address %s",
                    host,
                    address,
                )
                message = f"SSRF blocked: connection to {host} refused"
                raise httpcore.ConnectError(message)
        error: Exception | None = None
        for address in addresses:
            try:
                return self._inner.connect_tcp(
                    address, port, timeout, local_address, socket_options
                )
            except httpcore.ConnectError as exc:
                error = exc
            except httpcore.ConnectTimeout as exc:
                # The type is kept (callers retry or give up by it), the text
                # of the failure is not: it names the cause of the failure.
                self._log_connect_failure(host, exc)
                message = f"SSRF blocked: connection to {host} refused"
                raise httpcore.ConnectTimeout(message) from None
            # Outside the except block: a stopped call must not carry the
            # connect error (errno, address) along as its context.
            if budget is not None:
                budget.check()
        if error is not None:
            self._log_connect_failure(host, error)
        message = f"SSRF blocked: connection to {host} refused"
        raise httpcore.ConnectError(message) from None

    @staticmethod
    def _log_connect_failure(host: str, error: BaseException) -> None:
        """Log that a connection failed, without the cause (errno, address)."""
        logger.warning("Connection to %r failed (%s)", host, type(error).__name__)

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("Unix sockets are not allowed")

    def sleep(self, seconds: float) -> None:
        self._inner.sleep(seconds)


class BoundedTransport(httpx.BaseTransport):
    """Wrap a transport so its requests and responses stay within bounds."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Send ``request`` within the current call budget and size limit."""
        budget = current_call_budget()
        if budget is not None:
            left = budget.remaining()
            if left is not None:
                timeouts = request.extensions.get("timeout") or {}
                request.extensions["timeout"] = {
                    key: left if timeouts.get(key) is None else min(timeouts[key], left)
                    for key in _TIMEOUT_KEYS
                }
        response = self._inner.handle_request(request)
        try:
            return _bounded_response(request, response, max_response_bytes(), budget)
        except BaseException:
            response.close()
            raise

    def close(self) -> None:
        """Close the wrapped transport."""
        self._inner.close()


def _uses_proxy(pool: Any) -> bool:
    """Whether connections of ``pool`` go to a proxy, which resolves for us."""
    return isinstance(pool, httpcore.HTTPProxy | httpcore.SOCKSProxy)


def install_bounded_transport(
    client: httpx.Client, *, trusted: Iterable[tuple[str, int]] | None = None
) -> None:
    """Route every request of ``client``, proxied or not, through the bounds.

    httpx builds the default transport and one per proxy itself, and ignores
    environment proxies when given a transport, so the ones it built are
    wrapped in place. The connection pools of those transports also get a
    network backend that bounds each socket operation by the call budget.

    Args:
        client: Client created with its default transports.
        trusted: ``(host, port)`` endpoints exempt from the address check, such
            as the operator-configured Bitbucket. ``None`` turns pinning off;
            an empty collection pins every host.
    """
    transports = [client._transport]  # noqa: SLF001
    transports += [t for t in client._mounts.values() if t is not None]  # noqa: SLF001
    for transport in transports:
        pool = getattr(transport, "_pool", None)
        backend = getattr(pool, "_network_backend", None)
        if backend is not None:
            if trusted is not None and not _uses_proxy(pool):
                backend = _PinnedBackend(backend, trusted)
            pool._network_backend = _BudgetBackend(backend)  # noqa: SLF001
    client._transport = BoundedTransport(client._transport)  # noqa: SLF001
    client._mounts = {  # noqa: SLF001
        pattern: None if transport is None else BoundedTransport(transport)
        for pattern, transport in client._mounts.items()  # noqa: SLF001
    }
