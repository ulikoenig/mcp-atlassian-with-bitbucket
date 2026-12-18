"""Error fields of a failed upstream answer, for callers under identity privacy.

An upstream answer that refuses a call usually says why: Jira names the field a
workflow validator requires, Bitbucket the merge veto, Confluence the version
conflict. Without that reason a caller cannot fix its call. This module reads
the error fields of such an answer into a small, bounded and neutral shape
(keys ``field``, ``message``, ``summary``, ``detail``, which no identity
adapter treats as a person) and renders them for the caller.

A text reaches the caller only if it matches a closed template
(``error_templates``): its fixed text as it is, and each placeholder value as
``SlotGuard`` decides. ``{person}`` becomes the alias of a known person or
``<redacted>``; ``{value}`` stays only if it is safe (an alias, a number, an
issue key, a field id, or something the caller itself passed), else it is
``<redacted>``. A text without a template is replaced by ``<withheld: no
template>``; field keys and exception names stay.

``protect_error_texts`` keeps the older, wider rules (identifiers, aliases and
quoted parts) for the operator's record of texts without a template; their
result never reaches the caller.
"""

from __future__ import annotations

import html
import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from contextvars import ContextVar, Token
from dataclasses import dataclass
from dataclasses import replace as dataclass_replace
from typing import Any, Literal
from urllib.parse import unquote_plus

from .alias_roundtrip import is_identity_alias
from .error_templates import IDENTIFIER_SHAPES, PERSON, ErrorTemplateCatalog

#: Upper bound of an error body that is read at all.
MAX_BODY_BYTES = 64 * 1024
#: Upper bound of messages, field errors and vetoes passed on.
MAX_ITEMS = 20
#: Upper bound of one text passed on.
MAX_TEXT = 500
#: Upper bound of the one-line summary in the error message.
MAX_SUMMARY = 800
#: Replacement for a quoted part or placeholder value that may name a person.
REDACTED = "<redacted>"
#: Replacement for an upstream text that matches no template.
WITHHELD = "<withheld: no template>"

_EXCEPTION_NAME = re.compile(r"[A-Za-z_][\w.$]{0,200}")
#: A straight single quote next to a letter is an apostrophe ("don't"), not a
#: quote, so it neither opens nor closes a quoted part.
_QUOTED = re.compile(
    r"(?<!\w)'([^'\n]{1,300})'(?!\w)"
    r"|\"([^\"\n]{1,300})\""
    r"|„([^“”\n]{1,300})[“”]"
    r"|“([^”\n]{1,300})”"
    r"|‚([^‘’\n]{1,300})[‘’]"
    r"|‘([^’\n]{1,300})’"
    r"|»([^«\n]{1,300})«"
    r"|«([^»\n]{1,300})»"
)
#: Numbers, issue keys, custom field ids (also as JQL ``cf[n]``) and
#: version-like numbers name no one.
_SAFE_TOKEN = re.compile(
    r"\d+"
    r"|[A-Z][A-Z0-9_]+-\d+"
    r"|customfield_\d+"
    r"|cf\[\d+\]"
    r"|\d+(?:\.\d+)+"
)
_PART_SEPARATOR = re.compile(r"[/:,;\s]+")
_IDENTIFIER = IDENTIFIER_SHAPES
#: Jira system field ids; quoted in messages such as "Field 'x' is required".
_JIRA_SYSTEM_FIELDS = frozenset(
    {
        "aggregateprogress",
        "assignee",
        "attachment",
        "comment",
        "components",
        "created",
        "creator",
        "description",
        "duedate",
        "environment",
        "fixversions",
        "issuelinks",
        "issuetype",
        "labels",
        "lastviewed",
        "parent",
        "priority",
        "progress",
        "project",
        "reporter",
        "resolution",
        "resolutiondate",
        "security",
        "status",
        "subtasks",
        "summary",
        "timeestimate",
        "timeoriginalestimate",
        "timetracking",
        "updated",
        "versions",
        "votes",
        "watches",
        "worklog",
        "workratio",
    }
)


def error_fields(response: object) -> dict[str, Any]:
    """Return the error fields of a failed answer in the neutral shape.

    Reads Jira (``errorMessages``, ``errors`` by field), Bitbucket Server/DC
    (``errors`` with ``message``, ``context``, ``exceptionName``, ``vetoes``),
    Bitbucket Cloud (``error``) and Confluence (``message``, ``data.errors``).

    Args:
        response: The ``requests`` or ``httpx`` response of the failed call.

    Returns:
        A dict with any of ``messages``, ``field_errors``, ``exceptions`` and
        ``vetoes``; empty if the answer carries none or is not JSON.
    """
    body = _json_body(response)
    collected = _Collected()
    if isinstance(body, dict):
        collected.read_object(body)
    elif isinstance(body, list):
        collected.texts(collected.messages, body)
    return collected.as_dict()


def protect_error_texts(
    value: Any,
    *,
    resolved: Mapping[str, str],
    caller_values: Iterable[object],
) -> Any:
    """Apply the identifier, alias and quoted-part rules to every text.

    In this order: mail addresses and account ids the caller did not pass
    become ``<redacted>`` (a resolved identifier is left for the next step);
    identifiers that aliases resolved to in this call become those aliases;
    quoted parts that may name a person become ``<redacted>``.

    Args:
        value: The neutral error fields after the identity adapter.
        resolved: Raw identifier -> alias of the aliases resolved in this call.
        caller_values: The arguments of the call; what the caller passed may
            be echoed back to it.

    Returns:
        A protected copy of ``value``.
    """
    known = _caller_texts(caller_values)
    resolved_folded = {raw.casefold() for raw in resolved if raw}
    replacements = [
        (_identifier_pattern(raw), alias)
        for raw, alias in sorted(resolved.items(), key=lambda item: -len(item[0]))
        if raw
    ]

    def protect(text: str) -> str:
        text = _withhold_identifiers(text, known, keep=resolved_folded)
        for pattern, alias in replacements:
            text = pattern.sub(alias, text)
        return _withhold_quoted(text, known)

    return _map_texts(value, protect)


def summary(fields: Mapping[str, Any]) -> str:
    """Return the error fields as one short line for the error message."""
    parts: list[str] = [str(text) for text in fields.get("messages", [])]
    for item in fields.get("field_errors", []):
        parts.append(f"{item.get('field', '')}: {item.get('message', '')}")
    for veto in fields.get("vetoes", []):
        head = veto.get("summary", "")
        detail = veto.get("detail", "")
        parts.append(f"{head} ({detail})" if detail and detail != head else head)
    if not parts:
        parts = [str(name).rsplit(".", 1)[-1] for name in fields.get("exceptions", [])]
    line = "; ".join(dict.fromkeys(part for part in parts if part))
    if len(line) > MAX_SUMMARY:
        return line[: MAX_SUMMARY - 1] + "…"
    return line


TextKind = Literal["message", "field_error", "veto_summary", "veto_detail"]


class SlotGuard:
    """Decide what a placeholder value of a matched template may show.

    ``{person}``: an alias stays; an identifier that a caller's alias resolved
    to in this call becomes that alias; what the caller typed itself stays as
    typed; a person the server knows becomes its alias; anything else becomes
    ``<redacted>``. ``{value}``: a resolved identifier becomes its alias; a
    safe value stays (an alias, a number, an issue key, a field id,
    punctuation, or something the caller passed); a known person becomes its
    alias; anything else becomes ``<redacted>``.

    A value the caller may have passed in another spelling never becomes a
    person's alias, as that would tie a name of the caller's choice to it:
    the server decodes JSON text and the upstream unescapes query text, and
    the template match collapses whitespace. Such a value is ``<redacted>``.
    """

    def __init__(
        self,
        *,
        caller_values: Iterable[object] = (),
        resolved: Mapping[str, str] | None = None,
        person_alias: Callable[[str], str | None] | None = None,
    ) -> None:
        self._caller_values = tuple(caller_values)
        self._caller_texts = _caller_texts(self._caller_values)
        self._caller_skeletons: list[str] | None = None
        self._skeletons_built = False
        self._resolved = {
            raw.casefold(): alias for raw, alias in (resolved or {}).items() if raw
        }
        self._person_alias = person_alias

    def __call__(self, kind: str, value: str) -> str:
        """Return what a placeholder value of ``kind`` may show."""
        return self.person(value) if kind == PERSON else self.value(value)

    def person(self, value: str) -> str:
        """Return the alias, the caller's own text, or ``<redacted>``."""
        text = value.strip()
        if not text:
            return REDACTED
        if is_identity_alias(text):
            return value
        folded = text.casefold()
        if folded in self._resolved:
            return self._resolved[folded]
        if self._typed_by_caller(folded):
            return value
        if self._spelled_by_caller(text):
            return REDACTED
        return self._known_person(text) or REDACTED

    def value(self, value: str) -> str:
        """Return a safe value, an alias, or ``<redacted>``."""
        text = value.strip()
        folded = text.casefold()
        if folded in self._resolved:
            return self._resolved[folded]
        if _is_safe_quote(text, self._caller_texts):
            return value
        if self._spelled_by_caller(text):
            return REDACTED
        return self._known_person(text) or REDACTED

    def _spelled_by_caller(self, text: str) -> bool:
        """Return whether the caller may have passed ``text`` in any spelling."""
        wanted = _skeleton(text)
        if not wanted:
            return False
        if not self._skeletons_built:
            self._caller_skeletons = _caller_skeletons(self._caller_values)
            self._skeletons_built = True
        if self._caller_skeletons is None:
            return True
        return any(wanted in skeleton for skeleton in self._caller_skeletons)

    def _typed_by_caller(self, folded: str) -> bool:
        pattern = re.compile(rf"(?<!\w){re.escape(folded)}(?!\w)")
        return any(pattern.search(text) for text in self._caller_texts)

    def _known_person(self, text: str) -> str | None:
        if self._person_alias is None:
            return None
        alias = self._person_alias(text)
        return alias if alias and is_identity_alias(alias) else None


@dataclass(frozen=True, slots=True)
class UnmatchedText:
    """An upstream text without a template; kept in memory for the record."""

    kind: TextKind
    text: str
    field: str = ""


_pending_unmatched: ContextVar[list[tuple[UnmatchedText, int]] | None] = ContextVar(
    "mcp_atlassian_with_bitbucket_and_privacy_pending_unmatched_errors",
    default=None,
)


def begin_unmatched_scope() -> Token[list[tuple[UnmatchedText, int]] | None]:
    """Start collecting texts without template noted during one tool call."""
    return _pending_unmatched.set([])


def reset_unmatched_scope(token: Token[list[tuple[UnmatchedText, int]] | None]) -> None:
    """Forget the texts of the finished tool call."""
    _pending_unmatched.reset(token)


def note_unmatched(item: UnmatchedText, status: int) -> None:
    """Note a text without template, with its HTTP status, for the record.

    The text is cut to ``MAX_TEXT`` characters, as on the main path.
    """
    pending = _pending_unmatched.get()
    if pending is not None and len(pending) < MAX_ITEMS * 5:
        if len(item.text) > MAX_TEXT:
            item = dataclass_replace(item, text=bounded_error_text(item.text))
        pending.append((item, status))


def take_unmatched() -> list[tuple[UnmatchedText, int]]:
    """Return and clear the texts noted in the current tool call."""
    pending = _pending_unmatched.get()
    if not pending:
        return []
    taken = list(pending)
    pending.clear()
    return taken


@dataclass(frozen=True, slots=True)
class RenderedErrors:
    """The error fields as the caller may see them."""

    fields: dict[str, Any]
    hints: tuple[str, ...]
    unmatched: tuple[UnmatchedText, ...]


def render_error_fields(
    fields: Mapping[str, Any],
    *,
    service: str,
    catalog: ErrorTemplateCatalog,
    guard: Callable[[str, str], str],
) -> RenderedErrors:
    """Render each text of the neutral error fields through the templates.

    Args:
        fields: The neutral error fields (``error_fields``).
        service: ``jira``, ``bitbucket`` or ``confluence``.
        catalog: The templates to match.
        guard: Decides each placeholder value (see ``SlotGuard``).

    Returns:
        The fields with every text rendered or withheld, the hints of the
        matched templates, and the texts that matched no template.
    """
    hints: list[str] = []
    unmatched: list[UnmatchedText] = []

    def render(text: str, kind: TextKind, field: str = "") -> str:
        if not text:
            return text
        match = catalog.match(service, text)
        if match is None:
            unmatched.append(UnmatchedText(kind=kind, text=text, field=field))
            return WITHHELD
        if match.template.hint:
            hints.append(match.template.hint)
        return match.render(guard)

    rendered: dict[str, Any] = {}
    if fields.get("messages"):
        rendered["messages"] = [
            render(str(text), "message") for text in fields["messages"]
        ]
    if fields.get("field_errors"):
        rendered["field_errors"] = [
            {
                "field": str(item.get("field", "")),
                "message": render(
                    str(item.get("message", "")),
                    "field_error",
                    str(item.get("field", "")),
                ),
            }
            for item in fields["field_errors"]
        ]
    if fields.get("exceptions"):
        rendered["exceptions"] = list(fields["exceptions"])
    if fields.get("vetoes"):
        rendered["vetoes"] = [
            {
                "summary": render(str(veto.get("summary", "")), "veto_summary"),
                "detail": render(str(veto.get("detail", "")), "veto_detail"),
            }
            for veto in fields["vetoes"]
        ]
    return RenderedErrors(
        fields=rendered,
        hints=tuple(dict.fromkeys(hints)),
        unmatched=tuple(unmatched),
    )


def bounded_error_text(text: str) -> str:
    """Return ``text`` cut to ``MAX_TEXT`` characters.

    A cut text also drops its last, incomplete word, so that the rest of a
    mail address or account id the cut ran through cannot slip past the
    identifier rules, which no longer recognize it.
    """
    if len(text) <= MAX_TEXT:
        return text
    cut = MAX_TEXT - 1
    if not text[cut].isspace():
        while cut > 0 and not text[cut - 1].isspace():
            cut -= 1
    return text[:cut] + "…"


def error_body(response: object) -> Any:
    """Return the decoded JSON of an answer of at most ``MAX_BODY_BYTES``."""
    return _json_body(response)


def _json_body(response: object) -> Any:
    """Return the decoded JSON of a small answer body, else None."""
    if response is None:
        return None
    try:
        content = response.content  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - an unread or broken body has no fields
        return None
    if not isinstance(content, bytes | bytearray) or not content:
        return None
    if len(content) > MAX_BODY_BYTES:
        return None
    try:
        return json.loads(content)
    except (ValueError, RecursionError):
        return None


def _text(value: object) -> str | None:
    """Return a bounded, stripped text, or None for anything else."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    return bounded_error_text(text)


class _Collected:
    """The error fields found so far, each list bounded."""

    def __init__(self) -> None:
        self.messages: list[str] = []
        self.field_errors: list[dict[str, str]] = []
        self.exceptions: list[str] = []
        self.vetoes: list[dict[str, str]] = []

    def text(self, target: list[str], value: object) -> None:
        text = _text(value)
        if text is not None and len(target) < MAX_ITEMS and text not in target:
            target.append(text)

    def texts(self, target: list[str], values: object) -> None:
        if isinstance(values, list):
            for value in values[:MAX_ITEMS]:
                self.text(target, value)

    def field_error(self, field: object, message: object) -> None:
        name = _text(field)
        if isinstance(message, list):
            parts = [text for item in message[:5] if (text := _text(item))]
            text = _text("; ".join(parts))
        else:
            text = _text(message)
        if name is None or text is None or len(self.field_errors) >= MAX_ITEMS:
            return
        self.field_errors.append({"field": name[:100], "message": text})

    def read_object(self, body: dict[str, Any]) -> None:
        # Jira (and Confluence in places): general and per-field messages.
        self.texts(self.messages, body.get("errorMessages"))
        errors = body.get("errors")
        if isinstance(errors, dict):
            for field, message in list(errors.items())[:MAX_ITEMS]:
                self.field_error(field, message)
        elif isinstance(errors, list):
            for item in errors[:MAX_ITEMS]:
                if isinstance(item, dict):
                    self.read_error_item(item)
                else:
                    self.text(self.messages, item)
        # Bitbucket Cloud.
        cloud = body.get("error")
        if isinstance(cloud, dict):
            self.text(self.messages, cloud.get("message"))
            self.text(self.messages, cloud.get("detail"))
            fields = cloud.get("fields")
            if isinstance(fields, dict):
                for field, message in list(fields.items())[:MAX_ITEMS]:
                    self.field_error(field, message)
        # Confluence Server/DC.
        self.text(self.messages, body.get("message"))
        data = body.get("data")
        if isinstance(data, dict) and isinstance(data.get("errors"), list):
            for item in data["errors"][:MAX_ITEMS]:
                message = item.get("message") if isinstance(item, dict) else None
                if isinstance(message, dict):
                    message = message.get("translation") or message.get("key")
                self.text(self.messages, message)

    def read_error_item(self, item: dict[str, Any]) -> None:
        """Read one Bitbucket Server/DC (or Confluence Cloud) error object."""
        context = _text(item.get("context"))
        if context is not None:
            self.field_error(context, item.get("message"))
        else:
            self.text(self.messages, item.get("message"))
        self.text(self.messages, item.get("title"))
        self.text(self.messages, item.get("detail"))
        name = item.get("exceptionName")
        if (
            isinstance(name, str)
            and _EXCEPTION_NAME.fullmatch(name)
            and name not in self.exceptions
            and len(self.exceptions) < MAX_ITEMS
        ):
            self.exceptions.append(name)
        vetoes = item.get("vetoes")
        if isinstance(vetoes, list):
            for veto in vetoes[:MAX_ITEMS]:
                if not isinstance(veto, dict) or len(self.vetoes) >= MAX_ITEMS:
                    continue
                head = _text(veto.get("summaryMessage")) or ""
                detail = _text(veto.get("detailedMessage")) or ""
                if head or detail:
                    self.vetoes.append({"summary": head, "detail": detail})
        # A reviewer error names the reviewer as its context; keep the message
        # only, under the field it concerns.
        reviewer_errors = item.get("reviewerErrors")
        if isinstance(reviewer_errors, list):
            for reviewer_error in reviewer_errors[:MAX_ITEMS]:
                if isinstance(reviewer_error, dict):
                    self.field_error("reviewers", reviewer_error.get("message"))

    def as_dict(self) -> dict[str, Any]:
        found: dict[str, Any] = {}
        if self.messages:
            found["messages"] = self.messages
        if self.field_errors:
            found["field_errors"] = self.field_errors
        if self.exceptions:
            found["exceptions"] = self.exceptions
        if self.vetoes:
            found["vetoes"] = self.vetoes
        return found


def _caller_texts(values: Iterable[object]) -> list[str]:
    """Return every text the caller passed, keys included, case-folded."""
    found: list[str] = []

    def collect(value: object, depth: int) -> None:
        if depth > 20 or len(found) > 2000:
            return
        if isinstance(value, str):
            found.append(value.casefold())
        elif isinstance(value, Mapping):
            for key, item in value.items():
                collect(key, depth + 1)
                collect(item, depth + 1)
        elif isinstance(value, list | tuple | set | frozenset):
            for item in value:
                collect(item, depth + 1)

    for value in values:
        collect(value, 0)
    return found


_ESCAPE = re.compile(
    r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})|(.))", re.DOTALL
)
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f"}
_MAX_SKELETON_CHARS = 1024 * 1024


def _skeleton(text: str) -> str:
    """Return the letters and digits of ``text`` in compatibility form.

    Whitespace, punctuation, case and Unicode-equivalent spellings do not
    change the skeleton.
    """
    normalized = unicodedata.normalize("NFKC", text).casefold()
    return "".join(char for char in normalized if char.isalnum())


def _unescape(text: str) -> str:
    """Resolve backslash escapes as JSON, JQL and Python strings write them."""

    def replace(match: re.Match[str]) -> str:
        code = match.group(1) or match.group(2) or match.group(3)
        if code is not None:
            number = int(code, 16)
            return chr(number) if number <= 0x10FFFF else ""
        char = match.group(4)
        return _SIMPLE_ESCAPES.get(char, char)

    return _ESCAPE.sub(replace, text)


def _json_texts(text: str) -> list[str]:
    """Return the keys and strings of ``text`` read as JSON, if it is JSON."""
    if not text.lstrip().startswith(("{", "[", '"')):
        return []
    try:
        decoded = json.loads(text)
    except (ValueError, RecursionError):
        return []
    found: list[str] = []
    _collect_strings(decoded, found, 0)
    return found


_MAX_COLLECTED = 2000


def _collect_strings(value: object, found: list[str], depth: int) -> None:
    """Append the keys and strings of ``value``; past the limits add a marker."""
    if depth > 20 or len(found) > _MAX_COLLECTED:
        found.extend([""] * (_MAX_COLLECTED + 1 - len(found)))
        return
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _collect_strings(key, found, depth + 1)
            _collect_strings(item, found, depth + 1)
    elif isinstance(value, list | tuple | set | frozenset):
        for item in value:
            _collect_strings(item, found, depth + 1)


def _caller_skeletons(values: Iterable[object]) -> list[str] | None:
    """Return the skeleton of every text the caller passed, in every decoding.

    The server reads JSON text arguments and reviewer lists, the upstream
    unescapes query text, and a URL or a page may carry percent or HTML
    escapes. Each text is taken as it is and decoded up to three times.
    Returns ``None`` when the texts exceed the work budget, so the caller
    treats every value as one the caller may have passed.
    """
    texts: list[str] = []
    _collect_strings(tuple(values), texts, 0)
    if len(texts) > _MAX_COLLECTED:
        return None
    skeletons: set[str] = set()
    pending = texts
    seen: set[str] = set()
    budget = _MAX_SKELETON_CHARS
    for _round in range(4):
        decoded: list[str] = []
        for text in pending:
            if text in seen:
                continue
            budget -= len(text)
            if budget < 0 or len(seen) >= 5000:
                return None
            seen.add(text)
            skeletons.add(_skeleton(text))
            from_json = _json_texts(text)
            if len(from_json) > _MAX_COLLECTED:
                return None
            decoded.extend(from_json)
            decoded.extend(
                variant
                for variant in (
                    _unescape(text),
                    unquote_plus(text),
                    html.unescape(text),
                )
                if variant != text
            )
        pending = decoded
    skeletons.discard("")
    return sorted(skeletons)


def _identifier_pattern(raw: str) -> re.Pattern[str]:
    """Match a raw identifier as a whole word, ignoring case."""
    return re.compile(rf"(?<![\w.@-]){re.escape(raw)}(?![\w-])", re.IGNORECASE)


def _is_safe_part(part: str, caller_texts: list[str]) -> bool:
    candidate = part.strip()
    if not candidate or candidate == REDACTED or is_identity_alias(candidate):
        return True
    if _SAFE_TOKEN.fullmatch(candidate):
        return True
    # Operators and other punctuation, such as a JQL "~", spell no name.
    if not any(char.isalnum() for char in candidate):
        return True
    folded = candidate.casefold()
    if folded in _JIRA_SYSTEM_FIELDS:
        return True
    return len(folded) >= 2 and any(folded in text for text in caller_texts)


def _is_safe_quote(fragment: str, caller_texts: list[str]) -> bool:
    """Return whether a quoted part may be shown: it names no unknown party."""
    if _is_safe_part(fragment, caller_texts):
        return True
    parts = [part for part in _PART_SEPARATOR.split(fragment) if part]
    return len(parts) > 1 and all(_is_safe_part(part, caller_texts) for part in parts)


def _withhold_identifiers(text: str, caller_texts: list[str], *, keep: set[str]) -> str:
    """Replace mail addresses and account ids the caller did not pass itself.

    Identifiers in ``keep`` stay; they are resolved aliases and become the
    alias in the next step.
    """

    def replace(match: re.Match[str]) -> str:
        found = match.group(0)
        folded = found.casefold()
        if folded in keep or any(folded in known for known in caller_texts):
            return found
        return REDACTED

    return _IDENTIFIER.sub(replace, text)


def _withhold_quoted(text: str, caller_texts: list[str]) -> str:
    """Replace the inside of each quoted part that may name a person."""
    return replace_quoted(
        text,
        lambda inside: inside if _is_safe_quote(inside, caller_texts) else REDACTED,
    )


def replace_quoted(text: str, replace_inside: Callable[[str], str]) -> str:
    """Replace the inside of each quoted part by what ``replace_inside`` says."""

    def replace(match: re.Match[str]) -> str:
        index = next(i for i, group in enumerate(match.groups(), 1) if group)
        start, end = match.span(index)
        whole_start = match.start(0)
        whole = match.group(0)
        inside = replace_inside(match.group(index))
        return whole[: start - whole_start] + inside + whole[end - whole_start :]

    return _QUOTED.sub(replace, text)


def _map_texts(value: Any, transform: Any) -> Any:
    """Apply ``transform`` to every string value; the fixed keys stay as they are."""
    if isinstance(value, str):
        return transform(value)
    if isinstance(value, list):
        return [_map_texts(item, transform) for item in value]
    if isinstance(value, dict):
        return {key: _map_texts(item, transform) for key, item in value.items()}
    return value
