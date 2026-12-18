"""Resolve Jira identifiers to projects and enforce JIRA_PROJECTS_FILTER.

Every check resolves the identifier through the Jira API instead of trusting
its spelling: an issue key such as ``ALLOWED-1`` keeps resolving after the
issue is moved to another project, and numeric IDs carry no project prefix.
A check that cannot resolve the identifier denies it.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from ..exceptions import ScopeViolationError
from ..models.jira.changelog_identity import field_metadata_identity_kinds
from ..models.jira.issue import field_metadata_kinds, normalize_field_name
from ..privacy.runtime import privacy_safe_exception_detail
from ..utils.urls import ensure_single_segment_id, path_segment
from .client import JiraClient

logger = logging.getLogger("mcp-jira")

_FILTER_NAME = "JIRA_PROJECTS_FILTER"


def allowed_project_keys(config: object) -> frozenset[str] | None:
    """Return the upper-cased JIRA_PROJECTS_FILTER keys of ``config``, or None."""
    raw = getattr(config, "projects_filter", None)
    if not isinstance(raw, str):
        return None
    keys = frozenset(k.strip().upper() for k in raw.split(",") if k.strip())
    return keys or None


def _denied(kind: str, value: object) -> ScopeViolationError:
    return ScopeViolationError(
        f"Jira {kind} '{value}' is outside the configured {_FILTER_NAME} "
        "or could not be verified."
    )


@contextmanager
def _denied_as(kind: str, value: object) -> Iterator[None]:
    """Report a denial of a resolved parent as a denial of the caller's value.

    The denial text names only what the caller passed, so it reads the same
    whether the object is missing or resolves outside the allowlist.
    """
    try:
        yield
    except ScopeViolationError:
        raise _denied(kind, value) from None


def _issue_references(value: object) -> list[object]:
    """Return every issue key or ID a parent/epic value points at.

    ``None`` and ``""`` clear a reference and yield nothing. A dict yields
    both its ``key`` and its ``id``, because Jira may act on either, so each
    must be checked. A dict with any other member, or without an identifier,
    is returned unchanged so the check denies it.
    """
    if value is None or value == "":
        return []
    if isinstance(value, dict):
        if not value or set(value) - {"key", "id"}:
            return [value]
        refs: list[object] = []
        for name in ("key", "id"):
            member = value.get(name)
            if member is None or member == "":
                continue
            is_int = isinstance(member, int) and not isinstance(member, bool)
            refs.append(str(member) if is_int else member)
        return refs or [value]
    if isinstance(value, int) and not isinstance(value, bool):
        return [str(value)]
    return [value]


def _linked_issue_references(value: object) -> list[object]:
    """Return every issue a Linked issues field value names.

    A list is read item by item. A link names its issue in ``inwardIssue``,
    ``outwardIssue`` or ``issue``; an item may also be the issue itself (key,
    ID or ``{"key"|"id"}``). Any other shape is returned unchanged so the
    check denies it.
    """
    if isinstance(value, list):
        return [ref for item in value for ref in _linked_issue_references(item)]
    if isinstance(value, dict):
        sides = [
            value[n] for n in ("inwardIssue", "outwardIssue", "issue") if n in value
        ]
        if sides:
            return [ref for side in sides for ref in _issue_references(side)]
    return _issue_references(value)


_REFERENCE_VERBS = ("set", "add", "edit")

# What the field metadata says a custom field holds, for a write payload.
# "issue" and "plain" are the labels of ``field_metadata_kinds``; its "drop"
# label is a sprint field, "unknown" is a field the metadata does not classify.
_SPRINT_KIND = "drop"
_KEY_SHAPED = re.compile(r"\b[A-Za-z][A-Za-z0-9_]*-\d+\b")
# Jira Software field types that are neither Epic Link nor Sprint (Epic Name,
# Epic Status, Epic Color, Rank...) hold no reference.
_PLAIN_VENDOR = "com.pyxis.greenhopper.jira:"


def _sprint_references(value: object) -> list[object]:
    """Return every sprint id a Sprint field value points at.

    ``None``, ``""`` and an empty list clear the field and yield nothing. An
    int or a ``{"id": ...}`` object yields its id, a list yields each item.
    Anything else is returned unchanged so the check denies it.
    """
    if value is None or value == "" or value == []:
        return []
    refs: list[object] = []
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, dict) and set(item) == {"id"}:
            item = item["id"]
        is_int = isinstance(item, int) and not isinstance(item, bool)
        refs.append(str(item) if is_int else item)
    return refs


def _shape_references(value: object) -> tuple[list[str], bool]:
    """Find what looks like an issue reference in a value of unknown type.

    Returns the issue keys found in the strings of ``value`` (nested lists and
    objects are searched) and whether it holds a number or digit string, which
    could be an issue or sprint id.
    """
    keys: list[str] = []
    numeric = False
    stack: list[object] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list | tuple):
            stack.extend(node)
        elif isinstance(node, str):
            text = node.strip()
            found = _KEY_SHAPED.findall(text)
            keys.extend(found)
            if not found and text.isdigit():
                numeric = True
        elif isinstance(node, int | float) and not isinstance(node, bool):
            numeric = True
    return keys, numeric


_BOARD_PROJECT_PAGES = 20


def board_project_keys(jira: Any, board_id: object) -> frozenset[str] | None:
    """Return every project key associated with a board, or None.

    Used for boards that have no ``location.projectKey`` (boards located in a
    user profile, or whose filter spans projects). ``/board/{id}/project``
    lists the projects the board's filter references or whose issues are on
    the board. None means the list is empty, incomplete or could not be read,
    which callers treat as "deny".

    Args:
        jira: The Atlassian client (``self.jira``).
        board_id: The board ID.
    """
    path = f"rest/agile/1.0/board/{path_segment(board_id)}/project"
    keys: set[str] = set()
    start = 0
    try:
        for _ in range(_BOARD_PROJECT_PAGES):
            page = jira.get(path, params={"startAt": start, "maxResults": 50})
            if not isinstance(page, dict):
                return None
            values = page.get("values")
            if not isinstance(values, list):
                return None
            for project in values:
                key = project.get("key") if isinstance(project, dict) else None
                if not isinstance(key, str) or not key.strip():
                    return None
                keys.add(key.strip().upper())
            if page.get("isLast") is True:
                return frozenset(keys) or None
            if not values:
                return None
            start += len(values)
    except Exception as e:  # noqa: BLE001 - any failure denies
        logger.warning(
            f"Could not list projects of Jira board {board_id!r}: {privacy_safe_exception_detail(e)}"
        )
        return None
    return None


def board_in_scope(jira: Any, board: dict[str, Any], allowed: frozenset[str]) -> bool:
    """Return True when ``board`` lies inside the project allowlist.

    A board located in a project is in scope when that project is allowed.
    A board with no location project is in scope only when every project
    associated with it is allowed.
    """
    project_key = (board.get("location") or {}).get("projectKey")
    if isinstance(project_key, str) and project_key.strip():
        return project_key.strip().upper() in allowed
    board_id = board.get("id")
    if board_id is None:
        return False
    keys = board_project_keys(jira, board_id)
    return keys is not None and keys <= allowed


# --- JQL references ------------------------------------------------------------
#
# The allowlist is ANDed into every query, but Jira still evaluates the
# caller's predicate: ``issue in linkedIssues("X-1")`` or ``parent = X-1``
# selects in-scope issues by their relation to an out-of-scope one. Only the
# places where JQL names an issue are checked: operands of issue fields and the
# issue arguments of issue functions. Values of other fields (labels, versions,
# sprints, users, text) are left alone however they look.

_JQL_ISSUE_FIELDS = frozenset({"key", "issuekey", "issue", "id", "parent", "issuelink"})
# Without field metadata these names are still taken as issue references.
_JQL_ISSUE_FIELD_NAMES = frozenset({"epic link", "parent link"})
# Jira system fields whose values are not issues.
_JQL_STANDARD_FIELDS = frozenset(
    {
        "affectedversion", "approvals", "approver", "assignee", "attachments",
        "category", "comment", "component", "created", "createddate", "creator",
        "description", "due", "duedate", "environment", "filter",
        "fixversion", "issuelinktype", "issuetype", "type", "labels",
        "lastviewed", "level", "organizations", "originalestimate",
        "timeoriginalestimate", "priority", "project", "projecttype",
        "remainingestimate", "timeestimate", "reporter", "resolution",
        "resolutiondate", "resolved", "sprint", "status", "statuscategory",
        "summary", "text", "timespent", "updated", "updateddate", "voter",
        "votes", "watcher", "watchers", "worklogauthor", "worklogcomment",
        "worklogdate", "workratio", "development", "team", "request",
        "requesttype", "requestchannel", "epic name", "story points",
        "story point estimate", "rank", "flagged", "start date", "progress",
        "aggregateprogress", "aggregatetimespent", "aggregatetimeestimate",
        "aggregatetimeoriginalestimate", "fixversions", "components",
        "affectedversions", "time tracking",
    }
)  # fmt: skip
# Issue functions and the positions of their issue arguments.
_JQL_ISSUE_FUNCTIONS: dict[str, tuple[int, ...]] = {
    "linkedissues": (0,),
    "parentepic": (0,),
    "portfoliochildissuesof": (0,),
    "portfolioparentissuesof": (0,),
    "childissuesof": (0,),
}
# Issue functions that take no issue argument and name no issue.
_JQL_PLAIN_ISSUE_FUNCTIONS = frozenset({"issuehistory", "watchedissues", "votedissues"})
# Issue functions whose first argument is a JQL query, checked recursively.
_JQL_SUBQUERY_FUNCTIONS = frozenset({"issuesinepics", "epicsof"})
# Words that are never function names, so "AND (" is a group, not a call.
_JQL_RESERVED = frozenset(
    {"and", "or", "not", "in", "is", "was", "changed", "empty", "null",
     "order", "by", "asc", "desc", "from", "to", "before", "after", "during",
     "on"}
)  # fmt: skip
_JQL_OPERATOR_CHARS = "=!<>~"
_JQL_LOGIC_CHARS = "|&"
# Unicode-aware on purpose: a project part such as "ſECRET" upper-cases to an
# ASCII key, so a lookalike must reach the allowlist test instead of passing as
# "not an issue key".
_ISSUE_KEY_FULL_RE = re.compile(r"([^\W\d]\w*)-(\d+)")
# Entity properties (``issue.property[x].y``) hold no issue.
_JQL_PROPERTY_PREFIXES = ("issue.property[", "project.property[")
_CF_RE = re.compile(r"cf\s*\[\s*(\d+)\s*\]", re.IGNORECASE)
# What ``cf[N]`` can look like while its pieces are still being joined, and
# when it is complete. JQL lets whitespace stand between the pieces.
_CF_PARTIAL_RE = re.compile(r"cf(\[(\d+\]?)?)?", re.IGNORECASE)
_CF_FULL_RE = re.compile(r"cf\[\d+\]", re.IGNORECASE)
_CF_MAX_PIECES = 4
_JQL_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", " ": " "}
_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}")


def _jql_escape(jql: str, j: int) -> tuple[str, int]:
    """Decode the escape at ``jql[j]`` (a backslash that is not the last char).

    Returns the character it stands for and the index after the escape.
    """
    nxt = jql[j + 1]
    if nxt == "u" and _HEX4_RE.fullmatch(jql[j + 2 : j + 6]):
        return chr(int(jql[j + 2 : j + 6], 16)), j + 6
    return _JQL_ESCAPES.get(nxt, nxt), j + 2


def _join_cf_references(tokens: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Join the words of a spaced ``cf [N]`` or ``cf[ N ]`` into ``cf[N]``."""
    joined: list[tuple[str, str]] = []
    i, n = 0, len(tokens)
    while i < n:
        kind, text = tokens[i]
        if kind == "word" and _CF_PARTIAL_RE.fullmatch(text):
            piece, j = text, i
            while (
                not _CF_FULL_RE.fullmatch(piece)
                and j + 1 < n
                and j - i + 1 < _CF_MAX_PIECES
                and tokens[j + 1][0] == "word"
                and _CF_PARTIAL_RE.fullmatch(piece + tokens[j + 1][1])
            ):
                piece += tokens[j + 1][1]
                j += 1
            if _CF_FULL_RE.fullmatch(piece):
                joined.append(("word", piece))
                i = j + 1
                continue
        joined.append(tokens[i])
        i += 1
    return joined


def _jql_tokens(jql: str) -> list[tuple[str, str]]:
    """Split JQL into ("str"|"word"|"op"|"punct", text) tokens, in one pass.

    Quoted strings and unquoted words are unescaped as JQL does (``\\"``,
    ``\\uXXXX``, ...), so a token holds the value Jira evaluates. A spaced
    ``cf [N]`` becomes one ``cf[N]`` word.
    """
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(jql)
    while i < n:
        c = jql[i]
        if c.isspace():
            i += 1
        elif c in "\"'":
            j = i + 1
            buf: list[str] = []
            while j < n and jql[j] != c:
                if jql[j] == "\\" and j + 1 < n:
                    char, j = _jql_escape(jql, j)
                    buf.append(char)
                    continue
                buf.append(jql[j])
                j += 1
            tokens.append(("str", "".join(buf)))
            i = j + 1
        elif c in "(),":
            tokens.append(("punct", c))
            i += 1
        elif c in _JQL_LOGIC_CHARS:
            # ``|``, ``||``, ``&`` and ``&&`` are OR and AND in JQL and end
            # an unquoted word, with or without whitespace around them.
            j = i
            while j < n and jql[j] == c:
                j += 1
            tokens.append(("word", "or" if c == "|" else "and"))
            i = j
        elif c in _JQL_OPERATOR_CHARS:
            j = i
            while j < n and jql[j] in _JQL_OPERATOR_CHARS:
                j += 1
            tokens.append(("op", jql[i:j]))
            i = j
        else:
            j = i
            word: list[str] = []
            while j < n:
                if jql[j] == "\\" and j + 1 < n:
                    char, j = _jql_escape(jql, j)
                    word.append(char)
                    continue
                if (
                    jql[j].isspace()
                    or jql[j] in "(),\"'"
                    or jql[j] in _JQL_OPERATOR_CHARS
                    or jql[j] in _JQL_LOGIC_CHARS
                ):
                    break
                word.append(jql[j])
                j += 1
            tokens.append(("word", "".join(word)))
            i = j
    return _join_cf_references(tokens)


def _normalize_field(name: str) -> str:
    cf = _CF_RE.fullmatch(name.strip())
    if cf:
        return f"customfield_{cf.group(1)}"
    return normalize_field_name(name)


def _out_of_scope_issue_value(value: str, allowed: frozenset[str]) -> bool:
    value = value.strip()
    if value.isdigit():
        return True
    match = _ISSUE_KEY_FULL_RE.fullmatch(value)
    return bool(match) and match.group(1).upper() not in allowed


def _recognized_issue_value(value: str, allowed: frozenset[str]) -> bool:
    """Tell whether an operand of an issue field is positively acceptable.

    Only a key of an allowed project, or an empty/null keyword, is accepted.
    Any other shape cannot be attributed to a project.
    """
    value = value.strip()
    if not value or value.lower() in ("empty", "null"):
        return True
    match = _ISSUE_KEY_FULL_RE.fullmatch(value)
    return bool(match) and match.group(1).upper() in allowed


def refuse_out_of_scope_jql_references(
    jql: str,
    allowed: frozenset[str],
    field_kinds: Callable[[], dict[str, Any] | None] | None = None,
) -> None:
    """Refuse JQL whose issue positions name an issue outside the allowlist.

    Issue positions are operands of ``key``, ``issuekey``, ``issue``, ``id``,
    ``parent``, ``issueLink`` and of custom fields that the field metadata types
    as issue references (Epic Link, Parent Link), by name or ``cf[N]``; and the
    issue arguments of issue functions such as ``linkedIssues``, also inside a
    list. Escapes (``\\u0053``, ``\\-``) are decoded in unquoted words as in
    quoted strings, a function name may be quoted, and ``cf [N]`` may contain
    whitespace, as in Jira. An issue ID there is refused, since its project is
    not known without a lookup. A key-shaped or numeric operand of a field that
    is neither a known issue field nor known to hold no issue (a custom field
    the metadata does not describe, or any field when the metadata cannot be
    read) is refused. The ``FROM`` and ``TO`` operands of ``CHANGED`` are
    operands of that field, and the arguments of functions nested in function
    arguments are checked by their own positions. A value that holds a control
    character (an escape such as ``\\b`` or ``\\f``, which this reader cannot
    confirm Jira decodes alike) is refused where an issue is expected. Saved
    filters and app functions are not checked.

    Args:
        jql: Caller JQL.
        allowed: Upper-cased JIRA_PROJECTS_FILTER keys.
        field_kinds: Returns custom reference field kinds, or None when the
            metadata cannot be read; called at most once.

    Raises:
        ScopeViolationError: For the first out-of-scope issue position.
    """
    tokens = _jql_tokens(jql)
    n = len(tokens)
    kinds_cache: list[dict[str, Any] | None] = []

    def kinds() -> dict[str, Any] | None:
        if not kinds_cache:
            kinds_cache.append(field_kinds() if field_kinds else None)
        return kinds_cache[0]

    def field_role(name: str) -> str:
        """Return "issue", "unverified", "unknown" or "other" for a field name."""
        field = _normalize_field(name)
        if field in _JQL_ISSUE_FIELDS:
            return "issue"
        if field in _JQL_STANDARD_FIELDS or field.startswith(_JQL_PROPERTY_PREFIXES):
            return "other"
        known = kinds()
        if known is None:
            return "issue" if field in _JQL_ISSUE_FIELD_NAMES else "unverified"
        kind = known.get(field)
        if kind is None:
            # Not a field known to hold no issue (for example ``issueLink`` or
            # an app field type), so a key-shaped value is checked.
            return "unknown"
        return "issue" if kind == "issue" else "other"

    def check(value: str, role: str) -> None:
        if role == "issue" and any(ord(char) < 32 for char in value.strip()):
            # A control character comes from an escape (backspace, form feed)
            # that Jira may read differently from this reader; no key has one.
            raise ScopeViolationError(
                "JQL issue value holds a control character and cannot be checked "
                f"against the configured {_FILTER_NAME}."
            )
        if role == "other":
            return
        if not _out_of_scope_issue_value(value, allowed):
            if role == "issue" and not _recognized_issue_value(value, allowed):
                raise ScopeViolationError(
                    f"JQL issue value '{value}' is not a key of a project in the "
                    f"configured {_FILTER_NAME}; it cannot be checked."
                )
            return
        if role == "unverified":
            raise ScopeViolationError(
                f"JQL value '{value}' could not be checked against the configured "
                f"{_FILTER_NAME}: the field metadata is not available."
            )
        if role == "unknown":
            raise ScopeViolationError(
                f"JQL value '{value}' could not be checked against the configured "
                f"{_FILTER_NAME}: the field is not known to hold no issue."
            )
        if value.strip().isdigit():
            raise ScopeViolationError(
                f"JQL issue ID '{value}' cannot be checked against the configured "
                f"{_FILTER_NAME}. Use issue keys while the filter is set."
            )
        raise ScopeViolationError(
            f"JQL references issue '{value}' outside the configured "
            f"{_FILTER_NAME} or could not be verified."
        )

    def is_call(i: int) -> bool:
        return (
            i + 1 < n
            and tokens[i][0] in ("word", "str")
            and tokens[i][1].lower() not in _JQL_RESERVED
            and tokens[i + 1] == ("punct", "(")
        )

    def skip_call(i: int) -> int:
        """Check the issue arguments of the call at ``i``; return its end.

        Calls nested in the arguments are checked by their own positions. A
        parenthesised group inside an argument counts as that argument. The
        nesting is tracked on a stack, so a deeply nested query cannot exhaust
        the interpreter's recursion limit.
        """
        # Each level: (issue argument positions or None for a group, whether a
        # group's enclosing argument is an issue argument, current argument).
        stack: list[list[Any]] = [
            [_JQL_ISSUE_FUNCTIONS.get(tokens[i][1].lower(), ()), False, 0]
        ]
        if tokens[i][1].lower() in _JQL_SUBQUERY_FUNCTIONS and i + 2 < n:
            # The first argument is a JQL query; its issue positions count too.
            if tokens[i + 2][0] == "str":
                refuse_out_of_scope_jql_references(
                    tokens[i + 2][1], allowed, field_kinds
                )
        j = i + 2
        while j < n and stack:
            kind, text = tokens[j]
            top = stack[-1]
            checked = top[1] if top[0] is None else top[2] in top[0]
            if (kind, text) == ("punct", "("):
                stack.append([None, checked, 0])
            elif (kind, text) == ("punct", ")"):
                stack.pop()
            elif (kind, text) == ("punct", ",") and top[0] is not None:
                top[2] += 1
            elif is_call(j):
                stack.append([_JQL_ISSUE_FUNCTIONS.get(text.lower(), ()), False, 0])
                j += 1
            elif checked and kind in ("str", "word"):
                check(text, "issue")
            j += 1
        return j

    def check_call(i: int, role: str) -> None:
        """Refuse a function that takes the place of an issue operand and is
        not known to name no issue, or check its JQL argument."""
        name = tokens[i][1].lower()
        if role != "issue":
            return
        if name in _JQL_ISSUE_FUNCTIONS or name in _JQL_SUBQUERY_FUNCTIONS:
            return
        if name not in _JQL_PLAIN_ISSUE_FUNCTIONS:
            raise ScopeViolationError(
                f"JQL function '{tokens[i][1]}' in an issue position cannot be "
                f"checked against the configured {_FILTER_NAME}."
            )

    def operand_list(i: int, role: str) -> int:
        """Check a parenthesised operand list that starts after its ``(``.

        Lists may nest; every operand at any depth is checked. Returns the
        index after the matching ``)``.
        """
        depth = 1
        while i < n and depth:
            if is_call(i):
                check_call(i, role)
                i = skip_call(i)
                continue
            token = tokens[i]
            if token == ("punct", "("):
                depth += 1
            elif token == ("punct", ")"):
                depth -= 1
            elif token[0] in ("str", "word"):
                check(token[1], role)
            i += 1
        return i

    def operator_end(i: int) -> int | None:
        """Return where the operand starts if an operator begins at ``i``."""
        kind, text = tokens[i]
        word = text.lower() if kind == "word" else ""
        if kind == "op":
            return i + 1
        if word in ("in",):
            return i + 1
        if word == "not" and i + 1 < n and tokens[i + 1][1].lower() == "in":
            return i + 2
        if word in ("is", "was"):
            j = i + 1
            while j < n and tokens[j][1].lower() in ("not", "in"):
                j += 1
            return j
        return None

    def changed_clause(i: int, role: str) -> int:
        """Check the operands of ``CHANGED [FROM x] [TO y] [BY ...]`` at ``i``.

        ``FROM`` and ``TO`` take values of the changed field; ``BY``, ``AFTER``,
        ``BEFORE``, ``ON`` and ``DURING`` take users and dates. Returns where
        the clause ends.
        """
        while i < n:
            word = tokens[i][1].lower() if tokens[i][0] == "word" else ""
            if word not in ("from", "to", "by", "after", "before", "on", "during"):
                return i
            operand_role = role if word in ("from", "to") else "other"
            i += 1
            if i >= n:
                return i
            if is_call(i):
                check_call(i, operand_role)
                i = skip_call(i)
            elif tokens[i] == ("punct", "("):
                i = operand_list(i + 1, operand_role)
            else:
                if tokens[i][0] == "str" or (
                    tokens[i][0] == "word" and tokens[i][1].lower() not in _JQL_RESERVED
                ):
                    check(tokens[i][1], operand_role)
                i += 1
        return i

    i = 0
    field: tuple[str, str] | None = None
    while i < n:
        if is_call(i):
            i = skip_call(i)
            field = None
            continue
        if tokens[i][0] == "op" and set(tokens[i][1]) == {"!"}:
            # A bare ``!`` negates the clause that follows; it is no operator.
            i += 1
            continue
        start = operator_end(i)
        if start is None:
            kind, text = tokens[i]
            if kind == "word" and text.lower() == "changed":
                role = (
                    field_role(field[1])
                    if field is not None and field[1].lower() not in _JQL_RESERVED
                    else "other"
                )
                field = None
                i = changed_clause(i + 1, role)
                continue
            field = (kind, text) if kind in ("str", "word") else None
            i += 1
            continue
        role = (
            field_role(field[1])
            if field is not None and field[1].lower() not in _JQL_RESERVED
            else "other"
        )
        field = None
        i = start
        if i >= n:
            break
        if is_call(i):
            check_call(i, role)
            i = skip_call(i)
        elif tokens[i] == ("punct", "("):
            i = operand_list(i + 1, role)
        else:
            if tokens[i][0] == "str" or (
                tokens[i][0] == "word" and tokens[i][1].lower() not in _JQL_RESERVED
            ):
                check(tokens[i][1], role)
            i += 1


def output_scope_kwargs(fetcher: Any) -> dict[str, Any]:
    """Return the model keyword arguments that apply the allowlist to output.

    ``changelog_field_kinds`` reads the field metadata only when a model has
    changelogs to filter, and returns None when the metadata cannot be read.
    ``changelog_identity_kinds`` does the same for the identity privacy guard,
    which needs to know which changed fields hold a person.

    Args:
        fetcher: A Jira fetcher (``config`` and, when available, ``get_fields``).
    """

    # One answer per call: a failed read is not retried for every issue.
    memo: list[dict[str, Any] | None] = []

    def field_kinds() -> dict[str, Any] | None:
        # None means the metadata could not be read; the filter then drops
        # custom-field changes it cannot classify.
        if memo:
            return memo[0]
        get_fields = getattr(fetcher, "get_fields", None)
        result: dict[str, Any] | None = None
        if callable(get_fields):
            try:
                result = field_metadata_kinds(get_fields(raise_errors=True))
            except Exception:  # noqa: BLE001 - any failure means "unknown"
                result = None
        memo.append(result)
        return result

    identity_memo: list[dict[str, str] | None] = []

    def identity_kinds() -> dict[str, str] | None:
        # None means the metadata could not be read; custom fields are then
        # treated as holding a person.
        if identity_memo:
            return identity_memo[0]
        get_fields = getattr(fetcher, "get_fields", None)
        identity: dict[str, str] | None = None
        if callable(get_fields):
            try:
                identity = field_metadata_identity_kinds(get_fields(raise_errors=True))
            except Exception:  # noqa: BLE001 - any failure means "unknown"
                identity = None
        identity_memo.append(identity)
        return identity

    return {
        "allowed_projects": allowed_project_keys(fetcher.config),
        "changelog_field_kinds": field_kinds,
        "changelog_identity_kinds": identity_kinds,
    }


class ScopeMixin(JiraClient):
    """Project-allowlist checks shared by every Jira tool."""

    def allowed_projects(self) -> frozenset[str] | None:
        """Return the upper-cased JIRA_PROJECTS_FILTER keys, or None if unset."""
        return allowed_project_keys(self.config)

    def _get_json(self, path: str) -> dict[str, Any]:
        data = self.jira.get(path)
        if not isinstance(data, dict):
            msg = f"Unexpected response type for {path}: {type(data).__name__}"
            raise TypeError(msg)
        return data

    def ensure_project_allowed(self, project_key: object) -> None:
        """Raise ScopeViolationError if ``project_key`` is not allowlisted."""
        allowed = self.allowed_projects()
        if allowed is None:
            return
        if not isinstance(project_key, str) or project_key.strip().upper() not in (
            allowed
        ):
            raise _denied("project", project_key)

    def ensure_project_id_allowed(self, project_id: object) -> None:
        """Resolve a numeric project ID and check its key."""
        if self.allowed_projects() is None:
            return
        try:
            project = self._get_json(f"rest/api/2/project/{path_segment(project_id)}")
            key = project.get("key")
        except Exception as e:  # noqa: BLE001 - any failure denies
            logger.warning(
                f"Could not resolve Jira project {project_id!r}: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("project", project_id) from e
        if not isinstance(key, str):
            raise _denied("project", project_id)
        with _denied_as("project", project_id):
            self.ensure_project_allowed(key)

    def ensure_issue_allowed(self, issue_key: object) -> None:
        """Resolve an issue key or ID to its current project and check it."""
        allowed = self.allowed_projects()
        if allowed is None:
            return
        if not isinstance(issue_key, str) or not issue_key.strip():
            raise _denied("issue", issue_key)
        try:
            # The key goes into a REST path; anything but one plain segment denies.
            ensure_single_segment_id(issue_key.strip(), "issue_key")
            issue = self.jira.issue(issue_key.strip(), fields="project")
            project = ((issue or {}).get("fields") or {}).get("project") or {}
            project_key = project.get("key")
        except Exception as e:  # noqa: BLE001 - any failure denies
            logger.warning(
                f"Could not resolve Jira issue {issue_key!r}: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("issue", issue_key) from e
        if not isinstance(project_key, str) or project_key.upper() not in allowed:
            raise _denied("issue", issue_key)

    def _epic_link_field_id(self) -> str | None:
        """Return the ID of the Epic Link field, or None if the instance has none.

        Raises:
            ScopeViolationError: When the field metadata could not be read, so
                "no Epic Link field" cannot be told from "unknown". Callers
                must not treat that as "nothing to check".
        """
        try:
            field_ids = self.get_field_ids_to_epic(  # type: ignore[attr-defined]
                raise_errors=True
            )
        except Exception as e:  # noqa: BLE001 - any failure is "unknown"
            logger.warning(
                f"Could not discover the Epic Link field: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("custom field", "Epic Link") from e
        field_id = field_ids.get("epic_link") if isinstance(field_ids, dict) else None
        return field_id if isinstance(field_id, str) and field_id else None

    def _drop_unverified_reference_values(self, fields: dict[str, Any]) -> None:
        """Remove custom field values that may name an out-of-scope issue.

        For a returned issue whose Epic Link field could not be discovered. The
        custom fields the metadata classifies as issue references are checked
        by the keys in their values; without metadata every custom field is, so
        that an Epic Link value cannot be returned just because the lookup
        failed.

        Args:
            fields: The ``fields`` of the issue returned by Jira (mutated).
        """
        allowed = self.allowed_projects()
        if allowed is None:
            return
        kinds = self._write_field_kinds()
        for name, value in list(fields.items()):
            if not str(name).startswith("customfield_"):
                continue
            kind = (kinds or {}).get(normalize_field_name(str(name)))
            if kind is not None and kind != "issue":
                continue
            keys, numeric = _shape_references(value)
            # A number in an issue reference field is an issue ID, whose
            # project is not known here.
            out = numeric and kind == "issue"
            for key in keys:
                match = _ISSUE_KEY_FULL_RE.fullmatch(key)
                out = out or match is None or match.group(1).upper() not in allowed
            if out:
                logger.info("Dropping a custom field value outside the filter")
                fields.pop(name, None)

    def ensure_issue_relations_allowed(
        self,
        fields: dict[str, Any] | None,
        update: dict[str, Any] | None = None,
    ) -> None:
        """Check the issues and sprints a create, update or transition payload names.

        ``parent``, the ``issuelinks`` operations of an ``update`` payload and
        every custom field the field metadata classifies as an issue reference
        (Epic Link, Parent Link) each name another issue. Sprint custom fields
        name a sprint. Writing them would attach the issue to an object
        outside the allowlist, so every named issue must be allowed and every
        named sprint must come from an allowed board. Clearing a reference
        (``None``) is allowed.

        A custom field the metadata does not classify is checked by the shape
        of its value: a key-shaped string must name an allowed issue. When the
        metadata cannot be read, a custom field holding a number or digit
        string is refused too, because it could be an issue or sprint id.

        Args:
            fields: The ``fields`` payload sent to Jira.
            update: The ``update`` payload sent to Jira, if any.
        """
        if self.allowed_projects() is None:
            return
        fields = fields or {}
        update = update or {}
        kinds: dict[str, str] | None = {}
        epic_link = None
        names = {normalize_field_name(str(k)) for k in (*fields, *update)}
        if names - {"parent", "issuelinks"}:
            try:
                epic_link = self._epic_link_field_id()
            except ScopeViolationError:
                # Without the Epic Link ID its value is found only by what the
                # field metadata says or by the shape of the value, and a
                # failed lookup must not look like an instance without one.
                epic_link = None
            kinds = self._write_field_kinds()

        refs: list[object] = []
        sprints: list[object] = []

        def collect(name: object, value: object) -> None:
            label = normalize_field_name(str(name))
            # Any spelling of "parent" is checked, not only the exact key.
            if name == epic_link or label == "parent":
                refs.extend(_issue_references(value))
                return
            kind = (kinds or {}).get(label)
            if kind == "issue":
                refs.extend(_issue_references(value))
            elif kind == _SPRINT_KIND:
                sprints.extend(_sprint_references(value))
            elif kind is None and label.startswith("customfield_"):
                keys, numeric = _shape_references(value)
                refs.extend(keys)
                # A bare number could be an issue or sprint id of an app field
                # the metadata does not describe, however well it is readable.
                if numeric:
                    raise _denied("custom field", name)

        for name, value in fields.items():
            collect(name, value)
        for name, operations in update.items():
            ops = operations if isinstance(operations, list) else [operations]
            for op in ops:
                if not isinstance(op, dict):
                    continue
                for verb in _REFERENCE_VERBS:
                    if verb not in op:
                        continue
                    value = op[verb]
                    if name == "issuelinks":
                        if isinstance(value, dict):
                            for side in ("inwardIssue", "outwardIssue"):
                                if side in value:
                                    refs.extend(_issue_references(value[side]))
                    else:
                        collect(name, value)
        for ref in refs:
            if ref is not None:
                self.ensure_issue_allowed(ref)
        for sprint in sprints:
            self.ensure_sprint_allowed(sprint)

    def ensure_request_field_references_allowed(
        self, field_values: dict[str, Any] | None
    ) -> None:
        """Check the issues and sprints a service desk request payload names.

        The ``requestFieldValues`` of a customer request are fields of the new
        issue, so they get the check of an issue create
        (:meth:`ensure_issue_relations_allowed`): parent, Epic Link, Parent
        Link, Sprint and the shape check of unclassified custom fields, which
        fails closed without field metadata. A Linked issues field
        (``issuelinks``) names further issues, and each must be allowed too.

        Args:
            field_values: The ``requestFieldValues`` sent to Jira.
        """
        if self.allowed_projects() is None:
            return
        values = dict(field_values or {})
        links = [
            values.pop(name)
            for name in list(values)
            if normalize_field_name(str(name)) == "issuelinks"
        ]
        self.ensure_issue_relations_allowed(values)
        for link in links:
            for ref in _linked_issue_references(link):
                self.ensure_issue_allowed(ref)

    def _write_field_kinds(self) -> dict[str, str] | None:
        """Classify the custom fields of the instance from its field metadata.

        Same classification as the read-side filter (``field_metadata_kinds``),
        keyed by normalised field id and name; the other Jira Software field
        types (Epic Name, Story Points...) hold no reference and count as
        plain. None means the metadata could not be read or is empty.
        """
        get_fields = getattr(self, "get_fields", None)
        if not callable(get_fields):
            return None
        try:
            fields = get_fields(raise_errors=True)
            if not fields:
                return None
            kinds: dict[str, str] = dict(field_metadata_kinds(fields))
            for field in fields:
                custom = str((field.get("schema") or {}).get("custom") or "")
                key = normalize_field_name(str(field.get("id") or ""))
                if key and key not in kinds and custom.startswith(_PLAIN_VENDOR):
                    kinds[key] = "plain"
            return kinds
        except Exception as e:  # noqa: BLE001 - any failure means "unknown"
            logger.warning(
                f"Could not read the Jira field metadata: {privacy_safe_exception_detail(e)}"
            )
            return None

    def ensure_issues_allowed(self, issue_keys: object) -> None:
        """Check every issue in a list or comma-separated string."""
        if self.allowed_projects() is None:
            return
        if isinstance(issue_keys, str):
            items: list[object] = [k for k in issue_keys.split(",") if k.strip()]
        elif isinstance(issue_keys, list | tuple | set):
            items = list(issue_keys)
        else:
            raise _denied("issue", issue_keys)
        if not items:
            # Downstream code would call Jira with no key to check.
            raise _denied("issue", issue_keys)
        for item in items:
            self.ensure_issue_allowed(item.strip() if isinstance(item, str) else item)

    def ensure_board_allowed(self, board_id: object) -> None:
        """Check the project a board is located in.

        A board without a location project (for example one located in a
        user profile) is allowed only when every project associated with it
        is allowlisted.
        """
        allowed = self.allowed_projects()
        if allowed is None:
            return
        try:
            board = self._get_json(f"rest/agile/1.0/board/{path_segment(board_id)}")
            project_key = (board.get("location") or {}).get("projectKey")
        except Exception as e:  # noqa: BLE001 - any failure denies
            logger.warning(
                f"Could not resolve Jira board {board_id!r}: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("board", board_id) from e
        if isinstance(project_key, str):
            with _denied_as("board", board_id):
                self.ensure_project_allowed(project_key)
            return
        keys = board_project_keys(self.jira, board_id)
        if keys is None or not keys <= allowed:
            raise _denied("board", board_id)

    def ensure_sprint_allowed(self, sprint_id: object) -> None:
        """Check the project of the board a sprint was created on."""
        if self.allowed_projects() is None:
            return
        try:
            sprint = self._get_json(f"rest/agile/1.0/sprint/{path_segment(sprint_id)}")
            board_id = sprint.get("originBoardId")
        except Exception as e:  # noqa: BLE001 - any failure denies
            logger.warning(
                f"Could not resolve Jira sprint {sprint_id!r}: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("sprint", sprint_id) from e
        if board_id is None:
            raise _denied("sprint", sprint_id)
        with _denied_as("sprint", sprint_id):
            self.ensure_board_allowed(board_id)

    def ensure_version_allowed(self, version_id: object) -> None:
        """Check the project a fix version belongs to."""
        if self.allowed_projects() is None:
            return
        try:
            version = self._get_json(f"rest/api/2/version/{path_segment(version_id)}")
            project_id = version.get("projectId")
        except Exception as e:  # noqa: BLE001 - any failure denies
            logger.warning(
                f"Could not resolve Jira version {version_id!r}: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("version", version_id) from e
        if project_id is None:
            raise _denied("version", version_id)
        with _denied_as("version", version_id):
            self.ensure_project_id_allowed(project_id)

    def ensure_issue_link_allowed(self, link_id: object) -> None:
        """Check both issues joined by an issue link."""
        if self.allowed_projects() is None:
            return
        try:
            link = self._get_json(f"rest/api/2/issueLink/{path_segment(link_id)}")
            keys = [
                (link.get(side) or {}).get("key")
                for side in ("inwardIssue", "outwardIssue")
            ]
        except Exception as e:  # noqa: BLE001 - any failure denies
            logger.warning(
                f"Could not resolve Jira issue link {link_id!r}: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("issue link", link_id) from e
        with _denied_as("issue link", link_id):
            for key in keys:
                self.ensure_issue_allowed(key)

    def ensure_service_desk_allowed(self, service_desk_id: object) -> None:
        """Check the project behind a Jira Service Management service desk."""
        if self.allowed_projects() is None:
            return
        try:
            desk = self._get_json(
                f"rest/servicedeskapi/servicedesk/{path_segment(service_desk_id)}"
            )
            project_key = desk.get("projectKey")
        except Exception as e:  # noqa: BLE001 - any failure denies
            logger.warning(
                f"Could not resolve service desk {service_desk_id!r}: {privacy_safe_exception_detail(e)}"
            )
            raise _denied("service desk", service_desk_id) from e
        if not isinstance(project_key, str):
            raise _denied("service desk", service_desk_id)
        with _denied_as("service desk", service_desk_id):
            self.ensure_project_allowed(project_key)
