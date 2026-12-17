"""Closed templates of upstream error messages.

Under identity privacy an upstream error text reaches the caller only if it
matches a template: the fixed text of one product message, with placeholders
for its variable parts. ``{person}`` marks a person and ``{value}`` any other
value; ``upstream_errors.SlotGuard`` decides what each placeholder value may
show. A text without a template is withheld from the caller.

Templates come from two sources: the built-in catalog of Atlassian core
messages (``error_template_catalog``) and an optional operator file for
plugin, validator and merge-check messages
(``MCP_ATLASSIAN_IDENTITY_ERROR_TEMPLATES_FILE``). Every template is the
wording of an observed message, never a guess.

Syntax: literal text, ``{person}`` and ``{value}``; ``{{`` and ``}}`` stand for
literal braces. Whitespace runs count as one space, and a final period is
optional on both sides. When several templates match, the one with the most
fixed text wins, and on a tie an entry of the operator file.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Any, Literal

PERSON = "person"
VALUE = "value"
SLOT_KINDS = frozenset({PERSON, VALUE})
SERVICES = ("jira", "bitbucket", "confluence")
#: Upper bound of one placeholder value.
MAX_SLOT = 300
#: Upper bound of one template and of one hint.
MAX_TEMPLATE = 1000
MAX_HINT = 300
#: Upper bound of the entries of one template file.
MAX_ENTRIES = 5000

Source = Literal["builtin", "file"]
Severity = Literal["error", "warning"]

#: Shapes that identify a person wherever they stand: mail addresses, Atlassian
#: Cloud account ids (with and without the numeric prefix), Confluence
#: Server/DC user keys, Jira Server/DC user keys and UUIDs (Bitbucket Cloud
#: writes them in braces). The local part and the domain of a mail address are
#: bounded to their maximum lengths (64 and 253 characters), so that a long run
#: of address characters without ``@`` takes linear, not quadratic, time.
IDENTIFIER_SHAPES = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}"
    r"|(?<![\w-])\d{6}:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{12}(?![\w-])"
    r"|(?<![\w-])[0-9a-f]{24}(?![\w-])"
    r"|(?<![\w-])[0-9a-f]{32}(?![\w-])"
    r"|(?<![\w-])JIRAUSER\d+(?![\w-])"
    r"|\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}"
    r"|(?<![\w{-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{12}(?![\w}-])"
)

_ENTRY_KEYS = frozenset({"service", "template", "hint", "target", "note"})
_TOKEN = re.compile(r"\{\{|\}\}|\{([^{}]*)\}|[{}]")
_WORD = re.compile(r"[^\W\d_]{3,}")
_MARKERS = ("pid:v1:", "pid:v2:", "anon:", "<redacted>", "<withheld")
# Two capitalized words in a row, the first not at the start of a sentence,
# can be a person's name in what should be fixed text.
_NAME_LIKE = re.compile(r"\b[A-ZÄÖÜ][a-zäöüß]+\s+[A-ZÄÖÜ][a-zäöüß]+\b")


class TemplateSyntaxError(ValueError):
    """Raised for a template that cannot be used."""


def normalize_message(text: str) -> str:
    """Return ``text`` with every whitespace run as one space, stripped."""
    return " ".join(text.split())


def _parse(template: str) -> tuple[list[str], list[str]]:
    """Split a normalized template into fixed pieces and placeholder kinds."""
    pieces: list[str] = []
    slots: list[str] = []
    current: list[str] = []
    position = 0
    for match in _TOKEN.finditer(template):
        current.append(template[position : match.start()])
        braces = match.group(0)
        if braces == "{{":
            current.append("{")
        elif braces == "}}":
            current.append("}")
        elif match.group(1) in SLOT_KINDS:
            pieces.append("".join(current))
            current = []
            slots.append(match.group(1))
        elif match.group(1) == "?":
            raise TemplateSyntaxError(
                "unresolved placeholder {?}: choose {person} or {value}"
            )
        elif match.group(1) is not None:
            raise TemplateSyntaxError(
                f"unknown placeholder {braces}: only {{person}} and {{value}} exist"
            )
        else:
            raise TemplateSyntaxError("a single brace must be written as {{ or }}")
        position = match.end()
    current.append(template[position:])
    pieces.append("".join(current))
    return pieces, slots


def _compile(pieces: list[str]) -> re.Pattern[str]:
    last = len(pieces) - 1
    parts: list[str] = []
    for index, piece in enumerate(pieces):
        literal = piece[:-1] if index == last and piece.endswith(".") else piece
        parts.append(re.escape(literal))
        if index < last:
            parts.append(f"(.{{1,{MAX_SLOT}}}?)")
    return re.compile("".join(parts) + r"\.?")


@dataclass(frozen=True, slots=True)
class ErrorTemplate:
    """One closed template of an upstream error message."""

    service: str
    template: str
    hint: str = ""
    source: Source = "builtin"
    pieces: tuple[str, ...] = field(init=False, repr=False, compare=False)
    slots: tuple[str, ...] = field(init=False, repr=False, compare=False)
    pattern: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Parse and compile the template, or raise ``TemplateSyntaxError``."""
        if self.service not in SERVICES:
            raise TemplateSyntaxError(f"service must be one of: {', '.join(SERVICES)}")
        normalized = normalize_message(self.template)
        if not normalized:
            raise TemplateSyntaxError("template is empty")
        if len(normalized) > MAX_TEMPLATE:
            raise TemplateSyntaxError(f"template is longer than {MAX_TEMPLATE}")
        pieces, slots = _parse(normalized)
        if any(not piece for piece in pieces[1:-1]):
            raise TemplateSyntaxError("two placeholders in a row cannot be told apart")
        if not _WORD.search(" ".join(pieces)):
            raise TemplateSyntaxError("fixed text needs a word of three letters")
        object.__setattr__(self, "pieces", tuple(pieces))
        object.__setattr__(self, "slots", tuple(slots))
        object.__setattr__(self, "pattern", _compile(pieces))

    @property
    def literal_length(self) -> int:
        """Return the length of the fixed text."""
        return sum(len(piece) for piece in self.pieces)

    @property
    def fixed_text(self) -> str:
        """Return the fixed text, one space where a placeholder stands."""
        return " ".join(piece.strip() for piece in self.pieces if piece.strip())


@dataclass(frozen=True, slots=True)
class TemplateMatch:
    """A message that matched a template, with its placeholder spans."""

    template: ErrorTemplate
    text: str
    spans: tuple[tuple[int, int], ...]

    @property
    def values(self) -> tuple[str, ...]:
        """Return the placeholder values in order."""
        return tuple(self.text[start:end] for start, end in self.spans)

    def render(self, protect: Callable[[str, str], str]) -> str:
        """Return the message with each placeholder value as ``protect`` says.

        Args:
            protect: Called with the placeholder kind and its value.

        Returns:
            The message with its fixed text unchanged.
        """
        parts: list[str] = []
        position = 0
        for (start, end), kind in zip(self.spans, self.template.slots, strict=True):
            parts.append(self.text[position:start])
            parts.append(protect(kind, self.text[start:end]))
            position = end
        parts.append(self.text[position:])
        return "".join(parts)


class ErrorTemplateCatalog:
    """The templates of all services, ordered for matching."""

    def __init__(self, templates: Iterable[ErrorTemplate] = ()) -> None:
        by_service: dict[str, list[ErrorTemplate]] = {name: [] for name in SERVICES}
        for template in templates:
            by_service[template.service].append(template)
        for items in by_service.values():
            items.sort(
                key=lambda item: (
                    -item.literal_length,
                    0 if item.source == "file" else 1,
                )
            )
        self._by_service = {name: tuple(items) for name, items in by_service.items()}

    def __len__(self) -> int:
        return sum(len(items) for items in self._by_service.values())

    def __iter__(self) -> Iterator[ErrorTemplate]:
        for items in self._by_service.values():
            yield from items

    def match(self, service: str, text: str) -> TemplateMatch | None:
        """Return the best template match of ``text``, or None.

        Args:
            service: ``jira``, ``bitbucket`` or ``confluence``.
            text: One upstream error text.

        Returns:
            The match of the template with the most fixed text, or None.
        """
        normalized = normalize_message(text)
        if not normalized:
            return None
        for template in self._by_service.get(service, ()):
            found = template.pattern.fullmatch(normalized)
            if found is not None:
                spans = tuple(
                    found.span(index) for index in range(1, len(template.slots) + 1)
                )
                return TemplateMatch(template=template, text=normalized, spans=spans)
        return None


@dataclass(frozen=True, slots=True)
class TemplateProblem:
    """A finding about one entry of a template document."""

    index: int
    severity: Severity
    message: str

    def __str__(self) -> str:
        return f"entry {self.index}: {self.severity}: {self.message}"


def _forbidden_content(text: str) -> str | None:
    """Name what may not stand in fixed text or a hint, or None."""
    folded = text.casefold()
    for marker in _MARKERS:
        if marker in folded:
            return f"contains {marker!r}; write a placeholder instead"
    if IDENTIFIER_SHAPES.search(text):
        return "contains a mail address, account id or user key"
    return None


def _name_warnings(template: ErrorTemplate) -> list[str]:
    found: list[str] = []
    for piece in template.pieces:
        for match in _NAME_LIKE.finditer(piece):
            before = piece[: match.start()].rstrip()
            if not before or before.endswith((".", "!", "?", ":")):
                continue
            found.append(f"possible name in fixed text: {match.group(0)!r}")
    return found


def _check_entry(
    index: int, entry: object, source: Source
) -> tuple[ErrorTemplate | None, list[TemplateProblem]]:
    problems: list[TemplateProblem] = []

    def error(message: str) -> tuple[None, list[TemplateProblem]]:
        problems.append(TemplateProblem(index, "error", message))
        return None, problems

    if not isinstance(entry, dict):
        return error("must be a JSON object")
    unknown = set(entry).difference(_ENTRY_KEYS)
    if unknown:
        return error(f"unknown fields: {', '.join(sorted(map(str, unknown)))}")
    text = entry.get("template")
    if not isinstance(text, str):
        return error("template must be a string")
    hint = entry.get("hint", "")
    if not isinstance(hint, str) or len(hint) > MAX_HINT:
        return error(f"hint must be a string of at most {MAX_HINT} characters")
    for key in ("target", "note"):
        if key in entry and not isinstance(entry[key], str):
            return error(f"{key} must be a string")
    service = entry.get("service")
    try:
        template = ErrorTemplate(
            service=service if isinstance(service, str) else "",
            template=text,
            hint=hint.strip(),
            source=source,
        )
    except TemplateSyntaxError as exc:
        return error(str(exc))
    for part, name in ((" ".join(template.pieces), "fixed text"), (hint, "hint")):
        reason = _forbidden_content(part)
        if reason is not None:
            return error(f"{name} {reason}")
    problems.extend(
        TemplateProblem(index, "warning", message)
        for message in _name_warnings(template)
    )
    return template, problems


def parse_template_document(
    document: object, *, source: Source = "file"
) -> tuple[tuple[ErrorTemplate, ...], tuple[TemplateProblem, ...]]:
    """Check a template document and return its usable templates.

    The document is ``{"version": 1, "templates": [...]}`` or a bare list of
    entries; an entry has ``service``, ``template`` and optionally ``hint``,
    ``target`` and ``note`` (the last two are notes for people).

    Args:
        document: The decoded JSON.
        source: ``builtin`` or ``file``.

    Returns:
        The templates without errors, and every problem found.
    """
    entries, problems = parse_template_entries(document, source=source)
    return tuple(template for _, template in entries), problems


def parse_template_entries(
    document: object, *, source: Source = "file"
) -> tuple[tuple[tuple[int, ErrorTemplate], ...], tuple[TemplateProblem, ...]]:
    """Like ``parse_template_document``, each template with its entry index."""
    problems: list[TemplateProblem] = []
    if isinstance(document, dict):
        unknown = set(document).difference({"version", "templates"})
        if unknown or document.get("version") != 1:
            problems.append(
                TemplateProblem(
                    -1, "error", 'expected {"version": 1, "templates": [...]}'
                )
            )
            return (), tuple(problems)
        entries = document.get("templates")
    else:
        entries = document
    if not isinstance(entries, list):
        problems.append(TemplateProblem(-1, "error", "templates must be a list"))
        return (), tuple(problems)
    if len(entries) > MAX_ENTRIES:
        problems.append(
            TemplateProblem(-1, "error", f"more than {MAX_ENTRIES} templates")
        )
        return (), tuple(problems)
    templates: list[tuple[int, ErrorTemplate]] = []
    seen: set[tuple[str, str]] = set()
    for index, entry in enumerate(entries):
        template, found = _check_entry(index, entry, source)
        problems.extend(found)
        if template is None:
            continue
        key = (template.service, normalize_message(template.template))
        if key in seen:
            problems.append(TemplateProblem(index, "error", "duplicate template"))
            continue
        seen.add(key)
        templates.append((index, template))
    return tuple(templates), tuple(problems)


def load_template_file(path: Path) -> tuple[ErrorTemplate, ...]:
    """Read the operator's template file; any error stops the start.

    Args:
        path: The JSON file.

    Returns:
        The templates of the file.

    Raises:
        ValueError: If the file cannot be read or holds an invalid entry.
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unable to read error template file: {path}") from exc
    try:
        document: Any = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Error template file is not valid JSON: {exc}") from exc
    templates, problems = parse_template_document(document, source="file")
    errors = [str(problem) for problem in problems if problem.severity == "error"]
    if errors:
        shown = "; ".join(errors[:5])
        more = f" (and {len(errors) - 5} more)" if len(errors) > 5 else ""
        raise ValueError(f"Error template file {path} is invalid: {shown}{more}")
    return templates


@cache
def builtin_templates() -> tuple[ErrorTemplate, ...]:
    """Return the built-in templates; an invalid one is a programming error."""
    from .error_template_catalog import BUILTIN_TEMPLATES

    templates, problems = parse_template_document(
        list(BUILTIN_TEMPLATES), source="builtin"
    )
    errors = [str(problem) for problem in problems if problem.severity == "error"]
    if errors:
        raise RuntimeError(f"Built-in error templates are invalid: {errors}")
    return templates


def default_catalog(extra: Iterable[ErrorTemplate] = ()) -> ErrorTemplateCatalog:
    """Return the built-in templates together with ``extra`` ones."""
    return ErrorTemplateCatalog((*builtin_templates(), *extra))


@cache
def _builtin_catalog() -> ErrorTemplateCatalog:
    return default_catalog()


_active_catalog: ContextVar[ErrorTemplateCatalog | None] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_error_template_catalog",
    default=None,
)


def begin_error_template_scope(
    catalog: ErrorTemplateCatalog,
) -> Token[ErrorTemplateCatalog | None]:
    """Make ``catalog`` the one of the current tool invocation."""
    return _active_catalog.set(catalog)


def reset_error_template_scope(token: Token[ErrorTemplateCatalog | None]) -> None:
    """Restore the preceding catalog."""
    _active_catalog.reset(token)


def active_error_template_catalog() -> ErrorTemplateCatalog:
    """Return the catalog of the current invocation, else the built-in one."""
    return _active_catalog.get() or _builtin_catalog()
