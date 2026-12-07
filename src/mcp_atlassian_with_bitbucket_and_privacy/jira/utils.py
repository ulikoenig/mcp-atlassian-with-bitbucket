"""Utility functions specific to Jira operations."""

import logging
import re

from .constants import RESERVED_JQL_WORDS

logger = logging.getLogger(__name__)


def quote_jql_identifier_if_needed(identifier: str) -> str:
    """Quotes a Jira identifier for safe use in JQL literals if required.

    Handles:
    - Identifiers matching reserved JQL words (case-insensitive).
    - Identifiers starting with a number.
    - Escapes internal quotes ('"') and backslashes ('\\') within the identifier
      before quoting.

    Args:
        identifier: The identifier string (e.g., project key).

    Returns:
        The identifier, correctly quoted and escaped if necessary,
        otherwise the original identifier.
    """
    needs_quoting = False
    identifier_lower = identifier.lower()

    # Rule 1: Is a reserved word (case-insensitive check)
    if identifier_lower in RESERVED_JQL_WORDS:
        needs_quoting = True
        logger.debug(f"Identifier '{identifier}' needs quoting (reserved word).")

    # Rule 2: Starts with a number
    elif identifier and identifier[0].isdigit():
        needs_quoting = True
        logger.debug(f"Identifier '{identifier}' needs quoting (starts with digit).")

    # Rule 3: Only plain identifier characters are safe without quotes. Quoting
    # everything else keeps whitespace and JQL operators inside one literal.
    elif not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", identifier):
        needs_quoting = True
        logger.debug(f"Identifier '{identifier}' needs quoting (contains JQL syntax).")

    if needs_quoting:
        # Escape internal backslashes first, then double quotes
        escaped_identifier = identifier.replace("\\", "\\\\").replace('"', '\\"')
        quoted_escaped = f'"{escaped_identifier}"'
        logger.debug(f"Quoted and escaped identifier: {quoted_escaped}")
        return quoted_escaped
    else:
        logger.debug(f"Identifier '{identifier}' does not need quoting.")
        return identifier


# Upper bound for a JQL string handed to the sanitizer. Real queries are far
# shorter; the bound keeps the work for one request small.
MAX_JQL_LENGTH = 100_000

_JQL_SPECIAL = re.compile(r"""["'pP]""")
_JQL_PROJECT_EQ = re.compile(r"(project\s*(?:!=|=)\s*)(\w+)", re.IGNORECASE)
_JQL_PROJECT_IN = re.compile(r"project\s+(?:NOT\s+)?IN\s*\(", re.IGNORECASE)
_JQL_WORD = re.compile(r"\w+")
_JQL_LIST_TOKEN = re.compile(r"""["'\w]""")


def _closing_quote_table(text: str, quote: str) -> list[int]:
    """Return, for every offset, where a quoted string scanned from it ends.

    Entry ``p`` is the index of the closing ``quote`` when scanning from ``p``
    with backslash escapes (a backslash escapes any character except a line
    feed), or ``-1`` when the string is unterminated. Filling the table from
    the right keeps the whole lookup linear in ``len(text)``, whereas
    re-scanning for each opening quote is quadratic.
    """
    length = len(text)
    table = [-1] * (length + 2)
    for pos in range(length - 1, -1, -1):
        char = text[pos]
        if char == quote:
            table[pos] = pos
        elif char == "\\":
            escaped = pos + 1 < length and text[pos + 1] != "\n"
            table[pos] = table[pos + 2] if escaped else -1
        else:
            table[pos] = table[pos + 1]
    return table


class _QuoteScanner:
    """Finds quoted string literals in linear time, building tables lazily."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._tables: dict[str, list[int]] = {}

    def end_of_literal(self, start: int) -> int:
        """Return the index of the closing quote of the literal at ``start``.

        Returns ``-1`` when the quote at ``start`` is never closed.
        """
        quote = self._text[start]
        table = self._tables.get(quote)
        if table is None:
            table = _closing_quote_table(self._text, quote)
            self._tables[quote] = table
        return table[start + 1]


def sanitize_jql_reserved_words(jql: str | None) -> str | None:
    """Sanitize JQL by quoting reserved words used as project key values.

    Scans for ``project = VALUE`` and ``project IN (...)`` patterns in the JQL
    string and quotes any unquoted values that are JQL reserved words.

    String literals (content inside double or single quotes) are left untouched
    so that patterns like ``summary ~ "project = IF"`` are not modified. An
    unterminated quote is treated as an ordinary character.

    The scan is a single left-to-right pass that takes time linear in the
    length of the input for every input.

    Args:
        jql: Raw JQL query string, or None.

    Returns:
        The sanitized JQL string with reserved project key values quoted,
        or the original value if no changes were needed.

    Raises:
        ValueError: If the JQL is longer than ``MAX_JQL_LENGTH``.
    """
    if not jql:
        return jql
    if len(jql) > MAX_JQL_LENGTH:
        message = f"JQL is too long: {len(jql)} characters (maximum {MAX_JQL_LENGTH})"
        raise ValueError(message)

    scanner = _QuoteScanner(jql)
    parts: list[str] = []
    pos = 0
    length = len(jql)
    # Offset from which no ")" exists, so IN (...) lists cannot be closed.
    no_close_from = length + 1

    while pos < length:
        special = _JQL_SPECIAL.search(jql, pos)
        if special is None:
            parts.append(jql[pos:])
            break
        start = special.start()
        parts.append(jql[pos:start])
        pos = start
        char = jql[start]

        if char in "\"'":
            end = scanner.end_of_literal(start)
            if end != -1:  # quoted string — pass through unchanged
                parts.append(jql[start : end + 1])
                pos = end + 1
            else:
                parts.append(char)
                pos = start + 1
            continue

        match_eq = _JQL_PROJECT_EQ.match(jql, start)
        if match_eq:  # project = VALUE
            parts.append(match_eq.group(1) + _quote_if_reserved(match_eq.group(2)))
            pos = match_eq.end()
            continue

        match_in = _JQL_PROJECT_IN.match(jql, start)
        if match_in and match_in.end() < no_close_from:
            close = jql.find(")", match_in.end())
            if close == -1:
                no_close_from = match_in.end()
            else:  # project [NOT] IN (...)
                parts.append(
                    match_in.group(0)
                    + _quote_in_list_values(jql[match_in.end() : close])
                    + ")"
                )
                pos = close + 1
                continue

        parts.append(char)
        pos = start + 1

    return "".join(parts)


def _quote_if_reserved(value: str) -> str:
    """Quote a single identifier value if it's a JQL reserved word."""
    if value.lower() in RESERVED_JQL_WORDS:
        return f'"{value}"'
    return value


def _quote_in_list_values(values_str: str) -> str:
    """Quote reserved words within an IN (...) value list.

    Handles already-quoted values by leaving them untouched. Runs in time
    linear in the length of the list.
    """
    scanner = _QuoteScanner(values_str)
    parts: list[str] = []
    pos = 0
    length = len(values_str)

    while pos < length:
        found = _JQL_LIST_TOKEN.search(values_str, pos)
        if found is None:
            parts.append(values_str[pos:])
            break
        start = found.start()
        parts.append(values_str[pos:start])
        char = values_str[start]
        if char in "\"'":
            end = scanner.end_of_literal(start)
            if end != -1:  # already quoted (single or double) → leave as is
                parts.append(values_str[start : end + 1])
                pos = end + 1
            else:
                parts.append(char)
                pos = start + 1
            continue
        word = _JQL_WORD.match(values_str, start)
        word_end = word.end() if word else start + 1
        parts.append(_quote_if_reserved(values_str[start:word_end]))
        pos = word_end

    return "".join(parts)


class MarkdownImageDetector:
    r"""Detects Markdown image syntax ``![alt](target)`` in linear time.

    ``search`` answers like ``re.search(r"!\[[^\]]*\]\([^)]+\)", text)`` used
    as a truth test, but repeated unterminated ``![`` openers cannot drive it
    quadratic.
    """

    @staticmethod
    def search(text: str) -> bool:
        """Return whether ``text`` contains Markdown image syntax."""
        opener = text.find("![")
        close = -1  # last "]" found, still valid while close >= opener + 2
        while opener != -1:
            if close < opener + 2:
                close = text.find("]", opener + 2)
                if close == -1:
                    return False  # no later opener can be closed either
            if text[close + 1 : close + 2] == "(":
                end = text.find(")", close + 2)
                if end == -1:
                    return False  # no later "](...)" can be closed either
                if end > close + 2:
                    return True
            opener = text.find("![", opener + 1)
        return False
