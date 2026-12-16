"""Upstream error texts without a template, recorded for the operator.

A text without template is withheld from the caller. So that a template can
be written for it later, the server records the text in a small SQLite file
(``MCP_ATLASSIAN_IDENTITY_UNMATCHED_ERROR_STORE``): protected (identifiers,
quoted parts and known people replaced, see ``protect_error_texts``), with a
template proposal and metadata, one row per fingerprint with a counter. The
raw text is never written, and the record never reaches a caller; it is meant
for an evaluation by a processor approved for personal data (see
``error_template_tools``).

The file keeps rows for 90 days after their last occurrence and at most 5,000
of them (the oldest go first). At start-up rows that a template now matches
are deleted. Without a configured file each new text is logged once a day
instead.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .error_templates import ErrorTemplateCatalog
from .upstream_errors import REDACTED, replace_quoted

logger = logging.getLogger(
    "mcp-atlassian-with-bitbucket-and-privacy.privacy.unmatched_errors"
)

RETENTION_DAYS = 90
MAX_ROWS = 5000
FINGERPRINT_LENGTH = 16
_CLEANUP_INTERVAL = timedelta(days=1)
_ALIAS = re.compile(
    r"(?:pid:v1:|pid:v2:[A-Za-z0-9._-]{1,32}:)[A-Za-z0-9_-]+|anon:[\w:]+"
)
# Issue keys and numbers (also version-like) vary between occurrences.
_VARIABLE_TOKEN = re.compile(
    r"(?<![\w{}.-])(?:[A-Z][A-Z0-9_]+-\d+|\d+(?:\.\d+)*)(?![\w}-])"
)
_MAX_LOGGED_PER_DAY = 10_000
_SCHEMA = """
CREATE TABLE IF NOT EXISTS unmatched_error (
    fingerprint TEXT PRIMARY KEY,
    service TEXT NOT NULL,
    tool TEXT NOT NULL,
    status INTEGER NOT NULL,
    kind TEXT NOT NULL,
    field TEXT NOT NULL,
    exception TEXT NOT NULL,
    text TEXT NOT NULL,
    proposal TEXT NOT NULL,
    count INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS unmatched_error_last_seen ON unmatched_error (last_seen);
"""
_COLUMNS = (
    "fingerprint",
    "service",
    "tool",
    "status",
    "kind",
    "field",
    "exception",
    "text",
    "proposal",
    "count",
    "first_seen",
    "last_seen",
)

Clock = Callable[[], datetime]


def propose_template(text: str) -> str:
    """Return a template proposal for a protected text.

    Braces are escaped; an alias becomes ``{person}``; ``<redacted>``, every
    other quoted part, issue keys and numbers become ``{value}``. The
    proposal is a start for a person who writes the template, never a
    template by itself.
    """
    proposal = " ".join(text.split()).replace("{", "{{").replace("}", "}}")
    proposal = _ALIAS.sub("{person}", proposal)
    proposal = proposal.replace(REDACTED, "{value}")
    proposal = _VARIABLE_TOKEN.sub("{value}", proposal)
    return replace_quoted(
        proposal,
        lambda inside: inside if inside in ("{person}", "{value}") else "{value}",
    )


def fingerprint(service: str, kind: str, proposal: str) -> str:
    """Return the stable fingerprint of a proposal; it never reaches a caller."""
    digest = hashlib.sha256(
        "\x1f".join(("unmatched-error-v1", service, kind, proposal)).encode("utf-8")
    ).hexdigest()
    return digest[:FINGERPRINT_LENGTH]


@dataclass(frozen=True, slots=True)
class UnmatchedRecord:
    """One protected upstream text without template, with its context."""

    service: str
    tool: str
    status: int
    kind: str
    field: str
    exception: str
    text: str

    @property
    def proposal(self) -> str:
        """Return the template proposal of the text."""
        return propose_template(self.text)

    @property
    def fingerprint(self) -> str:
        """Return the fingerprint of the proposal."""
        return fingerprint(self.service, self.kind, self.proposal)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class UnmatchedErrorStore:
    """The SQLite file of upstream error texts without template."""

    def __init__(
        self,
        path: Path,
        *,
        clock: Clock | None = None,
        retention_days: int = RETENTION_DAYS,
        max_rows: int = MAX_ROWS,
    ) -> None:
        self._path = path
        self._clock = clock or _utc_now
        self._retention = timedelta(days=retention_days)
        self._max_rows = max_rows
        self._lock = threading.Lock()
        self._next_cleanup: datetime | None = None
        if not path.exists():
            # Owner-only, as the texts may still hold a name.
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        self._connection = sqlite3.connect(
            str(path), check_same_thread=False, isolation_level=None
        )
        self._connection.executescript(_SCHEMA)

    @property
    def path(self) -> Path:
        """Return the file of the store."""
        return self._path

    def close(self) -> None:
        """Close the file."""
        with self._lock:
            self._connection.close()

    def record(self, record: UnmatchedRecord) -> tuple[str, bool]:
        """Count one occurrence of ``record``.

        Returns:
            The fingerprint, and whether it is new.
        """
        now = self._clock()
        stamp = _stamp(now)
        key = record.fingerprint
        with self._lock:
            existed = (
                self._connection.execute(
                    "SELECT 1 FROM unmatched_error WHERE fingerprint = ?", (key,)
                ).fetchone()
                is not None
            )
            self._connection.execute(
                "INSERT INTO unmatched_error (fingerprint, service, tool, status, "
                "kind, field, exception, text, proposal, count, first_seen, "
                "last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?) "
                "ON CONFLICT(fingerprint) DO UPDATE SET count = count + 1, "
                "tool = excluded.tool, status = excluded.status, "
                "field = excluded.field, exception = excluded.exception, "
                "text = excluded.text, last_seen = excluded.last_seen",
                (
                    key,
                    record.service,
                    record.tool,
                    record.status,
                    record.kind,
                    record.field,
                    record.exception,
                    record.text,
                    record.proposal,
                    stamp,
                    stamp,
                ),
            )
            if self._next_cleanup is None or now >= self._next_cleanup:
                self._expire(now)
        return key, not existed

    def cleanup(self, catalog: ErrorTemplateCatalog | None = None) -> int:
        """Delete old rows, rows over the bound and rows a template matches.

        Args:
            catalog: The current templates; rows whose text one of them
                matches are deleted.

        Returns:
            The number of deleted rows.
        """
        with self._lock:
            deleted = self._expire(self._clock())
            if catalog is None:
                return deleted
            matched = [
                (key,)
                for key, service, text in self._connection.execute(
                    "SELECT fingerprint, service, text FROM unmatched_error"
                ).fetchall()
                if catalog.match(service, text) is not None
            ]
            self._connection.executemany(
                "DELETE FROM unmatched_error WHERE fingerprint = ?", matched
            )
            return deleted + len(matched)

    def rows(self) -> list[dict[str, Any]]:
        """Return all rows, the most frequent first."""
        with self._lock:
            found = self._connection.execute(
                f"SELECT {', '.join(_COLUMNS)} FROM unmatched_error "  # noqa: S608
                "ORDER BY count DESC, last_seen DESC"
            ).fetchall()
        return [dict(zip(_COLUMNS, row, strict=True)) for row in found]

    def _expire(self, now: datetime) -> int:
        cutoff = _stamp(now - self._retention)
        deleted = self._connection.execute(
            "DELETE FROM unmatched_error WHERE last_seen < ?", (cutoff,)
        ).rowcount
        deleted += self._connection.execute(
            "DELETE FROM unmatched_error WHERE fingerprint NOT IN ("
            "SELECT fingerprint FROM unmatched_error "
            "ORDER BY last_seen DESC LIMIT ?)",
            (self._max_rows,),
        ).rowcount
        self._next_cleanup = now + _CLEANUP_INTERVAL
        return max(deleted, 0)


def open_unmatched_error_store(
    path: Path | None,
    catalog: ErrorTemplateCatalog | None = None,
) -> UnmatchedErrorStore | None:
    """Open the configured store and clean it; a failure leaves none.

    The store is an aid for the operator: a file that cannot be opened is
    logged and the server runs without it.
    """
    if path is None:
        return None
    try:
        store = UnmatchedErrorStore(path)
        deleted = store.cleanup(catalog)
    except (OSError, sqlite3.Error) as exc:
        logger.error(
            "Upstream error store %s is unusable (%s); texts without template "
            "are logged instead",
            path,
            type(exc).__name__,
        )
        return None
    if deleted:
        logger.info("Upstream error store %s: %d rows deleted", path, deleted)
    return store


class UnmatchedErrorRecorder:
    """Record texts without template: in the store, or else in the log.

    The log names a fingerprint once a day; without store it names the
    protected text and the proposal too.
    """

    def __init__(
        self,
        store: UnmatchedErrorStore | None,
        *,
        clock: Clock | None = None,
    ) -> None:
        self._store = store
        self._clock = clock or _utc_now
        self._logged: set[str] = set()
        self._logged_day = ""
        self._lock = threading.Lock()

    def record(self, record: UnmatchedRecord) -> None:
        """Record one occurrence; a failure is logged and otherwise ignored."""
        key = record.fingerprint
        if self._store is not None:
            try:
                key, _ = self._store.record(record)
            except sqlite3.Error as exc:
                logger.warning(
                    "Upstream error text %s not recorded after %s",
                    key,
                    type(exc).__name__,
                )
        if not self._first_today(key):
            return
        if self._store is not None:
            logger.info(
                "Upstream error text without template recorded: fingerprint=%s "
                "service=%s tool=%s status=%s kind=%s field=%s",
                key,
                record.service,
                record.tool,
                record.status,
                record.kind,
                record.field,
            )
        else:
            logger.info(
                "Upstream error text without template: fingerprint=%s service=%s "
                "tool=%s status=%s kind=%s field=%s text=%r proposal=%r",
                key,
                record.service,
                record.tool,
                record.status,
                record.kind,
                record.field,
                record.text,
                record.proposal,
            )

    def _first_today(self, key: str) -> bool:
        day = self._clock().astimezone(timezone.utc).strftime("%Y-%m-%d")
        with self._lock:
            if day != self._logged_day or len(self._logged) >= _MAX_LOGGED_PER_DAY:
                self._logged_day = day
                self._logged.clear()
            if key in self._logged:
                return False
            self._logged.add(key)
            return True
