"""Operator tools: derive error templates from the recorded texts, check them.

``--error-template-report`` turns the store of upstream error texts without
template (``unmatched_errors``) into prompts for a processor approved for
personal data: a static script, no model involved. Texts with the same
proposal are grouped; texts that differ in one span only are aligned, the span
marked ``{?}``. The prompts ask for templates in the format of the operator's
template file. A person reviews the answer before it is used.

``--check-error-templates`` checks such an answer: the rules of the template
file (``error_templates``), and that each template matches at least one
recorded text, so that no template is invented.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .error_templates import (
    ErrorTemplate,
    ErrorTemplateCatalog,
    TemplateProblem,
    parse_template_entries,
)

#: Default size of one prompt part, in characters.
DEFAULT_PART_SIZE = 12_000
_MAX_EXAMPLES = 5
_UNKNOWN = "{?}"

_INSTRUCTIONS = """\
You derive closed templates of error messages for a privacy filter. The
filter shows an error message to an AI assistant only if a template matches
it: the fixed wording of one message, with placeholders for its variable
parts.

Rules:
1. A template is the exact wording of one message. Mark each variable part:
   {person} for a person (a name, login, mail address or user id), {value}
   for any other value (a field, version, file, branch, number).
2. Never leave a person's name, login, mail address or id in the fixed text.
   If a word could be part of a name, make it a placeholder; if unsure, use
   {person}. If the same name appears in every example, it is still a
   variable part.
3. In the examples <redacted> and aliases (pid:v1:...) are values replaced
   already: write {value} for <redacted> and {person} for an alias. {?}
   marks a part that differs between the examples: replace it by {person}
   or {value}.
4. Write literal braces as {{ and }}. Two placeholders in a row are not
   allowed. Keep the wording and punctuation exactly; only whitespace may
   change.
5. Set "target" to "builtin" for a core message of Jira, Bitbucket or
   Confluence that names no company, add-on, workflow or custom field;
   else "internal".
6. Leave out a group you cannot turn into a safe template.

Answer only with JSON in this form:
{"version": 1, "templates": [{"service": "jira", "template": "...",
  "target": "builtin", "note": "groups G1"}]}
"""


@dataclass
class TextGroup:
    """Recorded texts of one service that one proposal covers."""

    service: str
    proposal: str
    count: int = 0
    fingerprints: list[str] = field(default_factory=list)
    kinds: set[str] = field(default_factory=set)
    fields: set[str] = field(default_factory=set)
    exceptions: set[str] = field(default_factory=set)
    examples: list[tuple[str, int]] = field(default_factory=list)

    def add(self, row: dict[str, Any]) -> None:
        """Add one recorded row to the group."""
        self.count += int(row.get("count") or 0)
        self.fingerprints.append(str(row.get("fingerprint", "")))
        self.kinds.add(str(row.get("kind", "")))
        if row.get("field"):
            self.fields.add(str(row["field"]))
        for name in str(row.get("exception") or "").split(","):
            if name.strip():
                self.exceptions.add(name.strip().rsplit(".", 1)[-1])
        self.examples.append((str(row.get("text", "")), int(row.get("count") or 0)))


def _align(first: list[str], second: list[str]) -> list[str] | None:
    """Return the tokens shared at both ends, the differing span as ``{?}``."""
    shortest = min(len(first), len(second))
    prefix = 0
    while prefix < shortest and first[prefix] == second[prefix]:
        prefix += 1
    suffix = 0
    while (
        suffix < shortest - prefix
        and first[len(first) - 1 - suffix] == second[len(second) - 1 - suffix]
    ):
        suffix += 1
    shared = prefix + suffix
    if prefix + suffix >= len(first) or prefix + suffix >= len(second):
        return None
    # Two shared words ("nicht gültig") join different messages too easily.
    if shared < 3 or shared * 2 < shortest:
        return None
    return [*first[:prefix], _UNKNOWN, *first[len(first) - suffix :]]


def _covers(candidate: str, proposal: str) -> bool:
    head, unknown, tail = candidate.partition(_UNKNOWN)
    if not unknown:
        return candidate == proposal
    return (
        len(proposal) > len(head) + len(tail)
        and proposal.startswith(head)
        and proposal.endswith(tail)
    )


def group_rows(rows: Iterable[dict[str, Any]]) -> list[TextGroup]:
    """Group recorded rows by proposal, and align proposals differing in a span.

    Args:
        rows: Rows of the store (``UnmatchedErrorStore.rows``).

    Returns:
        The groups, the most frequent first.
    """
    by_proposal: dict[tuple[str, str], TextGroup] = {}
    for row in rows:
        key = (str(row.get("service", "")), str(row.get("proposal", "")))
        group = by_proposal.setdefault(key, TextGroup(service=key[0], proposal=key[1]))
        group.add(row)
    ordered = sorted(by_proposal.values(), key=lambda group: -group.count)
    merged: list[TextGroup] = []
    by_end: dict[tuple[str, str, str], list[TextGroup]] = {}
    for group in ordered:
        tokens = group.proposal.split(" ")
        target: TextGroup | None = None
        candidates = [
            *by_end.get((group.service, "first", tokens[0]), []),
            *by_end.get((group.service, "last", tokens[-1]), []),
        ]
        for other in candidates:
            if _covers(other.proposal, group.proposal):
                target = other
                break
            aligned = _align(other.proposal.split(" "), tokens)
            if aligned is not None and _UNKNOWN not in other.proposal:
                other.proposal = " ".join(aligned)
                target = other
                break
        if target is None:
            merged.append(group)
            by_end.setdefault((group.service, "first", tokens[0]), []).append(group)
            by_end.setdefault((group.service, "last", tokens[-1]), []).append(group)
            continue
        target.count += group.count
        target.fingerprints.extend(group.fingerprints)
        target.kinds |= group.kinds
        target.fields |= group.fields
        target.exceptions |= group.exceptions
        target.examples.extend(group.examples)
    for group in merged:
        group.examples.sort(key=lambda example: -example[1])
    return sorted(merged, key=lambda group: -group.count)


def _render_group(number: int, group: TextGroup) -> str:
    lines = [
        f"[G{number}] service={group.service} count={group.count} "
        f"kinds={','.join(sorted(group.kinds))} "
        f"fields={','.join(sorted(group.fields)) or '-'} "
        f"exceptions={','.join(sorted(group.exceptions)) or '-'}",
        f"proposal: {group.proposal}",
        "examples:",
    ]
    lines.extend(
        f"  ({count}x) {text}" for text, count in group.examples[:_MAX_EXAMPLES]
    )
    lines.append(f"fingerprints: {', '.join(group.fingerprints[:10])}")
    return "\n".join(lines)


def build_report(
    rows: Iterable[dict[str, Any]], *, part_size: int = DEFAULT_PART_SIZE
) -> list[str]:
    """Return the prompt parts for the recorded texts; none without texts.

    Each part holds the instructions and as many groups as fit into
    ``part_size`` characters (at least one).
    """
    groups = group_rows(rows)
    rendered = [_render_group(number, group) for number, group in enumerate(groups, 1)]
    bodies: list[list[str]] = []
    current: list[str] = []
    size = len(_INSTRUCTIONS)
    for block in rendered:
        if current and size + len(block) + 2 > part_size:
            bodies.append(current)
            current = []
            size = len(_INSTRUCTIONS)
        current.append(block)
        size += len(block) + 2
    if current:
        bodies.append(current)
    total = len(bodies)
    return [
        f"===== Part {index} of {total} =====\n{_INSTRUCTIONS}\nGroups:\n\n"
        + "\n\n".join(body)
        for index, body in enumerate(bodies, 1)
    ]


def read_store_rows(path: Path) -> list[dict[str, Any]]:
    """Read the rows of a store file without changing it.

    Raises:
        OSError: If the file does not exist.
        sqlite3.Error: If it is no store.
    """
    if not path.is_file():
        raise FileNotFoundError(path)
    uri = f"{path.resolve().as_uri()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    try:
        connection.row_factory = sqlite3.Row
        found = connection.execute(
            "SELECT * FROM unmatched_error ORDER BY count DESC, last_seen DESC"
        ).fetchall()
    finally:
        connection.close()
    return [dict(row) for row in found]


def check_templates(
    document: object, rows: list[dict[str, Any]] | None
) -> list[TemplateProblem]:
    """Check a template document, and its templates against recorded texts.

    Args:
        document: The decoded JSON.
        rows: The recorded rows, or None to skip the match test.

    Returns:
        Every problem; a template that matches no recorded text is an error.
    """
    entries, problems = parse_template_entries(document, source="file")
    found = list(problems)
    if rows is None:
        return found
    for index, template in entries:
        if not _matches_a_row(template, rows):
            found.append(
                TemplateProblem(
                    index,
                    "error",
                    "matches no recorded text; check the wording against the "
                    "examples (an invented template is not allowed)",
                )
            )
    return sorted(found, key=lambda problem: problem.index)


def _matches_a_row(template: ErrorTemplate, rows: list[dict[str, Any]]) -> bool:
    catalog = ErrorTemplateCatalog([template])
    return any(
        catalog.match(template.service, str(row.get("text", ""))) is not None
        for row in rows
        if row.get("service") == template.service
    )


def run_report(store: str | None, part_size: int) -> tuple[int, str]:
    """Return the exit code and the output of ``--error-template-report``."""
    if not store:
        return 2, (
            "No store: set MCP_ATLASSIAN_IDENTITY_UNMATCHED_ERROR_STORE or pass "
            "--error-store."
        )
    try:
        rows = read_store_rows(Path(store))
    except (OSError, sqlite3.Error) as exc:
        return 2, f"Store {store} is unreadable: {type(exc).__name__}"
    parts = build_report(rows, part_size=max(part_size, 1000))
    if not parts:
        return 0, "No upstream error texts without template are recorded."
    return 0, "\n\n".join(parts)


def run_check(path: str, store: str | None) -> tuple[int, str]:
    """Return the exit code and the output of ``--check-error-templates``."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return 2, f"Template file {path} is unreadable: {exc}"
    rows: list[dict[str, Any]] | None = None
    note = "match test skipped: no store"
    if store:
        try:
            rows = read_store_rows(Path(store))
            note = f"match test against {len(rows)} recorded texts"
        except (OSError, sqlite3.Error) as exc:
            note = f"match test skipped: store unreadable ({type(exc).__name__})"
    problems = check_templates(document, rows)
    errors = sum(problem.severity == "error" for problem in problems)
    warnings = len(problems) - errors
    lines = [str(problem) for problem in problems]
    lines.append(f"{errors} errors, {warnings} warnings; {note}")
    return (1 if errors else 0), "\n".join(lines)
