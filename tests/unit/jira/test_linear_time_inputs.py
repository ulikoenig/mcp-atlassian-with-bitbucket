"""JQL and Markdown tool arguments are handled in linear time.

The reference implementations below are the earlier regex versions; the
production code must return the same results on every input but stay fast on
inputs that make those regexes backtrack quadratically.
"""

import random
import re
import time

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.jira.constants import (
    RESERVED_JQL_WORDS,
)
from mcp_atlassian_with_bitbucket_and_privacy.jira.utils import (
    MAX_JQL_LENGTH,
    MarkdownImageDetector,
    sanitize_jql_reserved_words,
)
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.adf import (
    _inline_matches,
    markdown_to_adf,
)

# --- reference implementations (regex versions) ---------------------------

_REF_JQL = re.compile(
    r"""("(?:[^"\\]|\\.)*")"""
    r"|('(?:[^'\\]|\\.)*')"
    r"|(project\s*(?:!=|=)\s*)(\w+)"
    r"|(project\s+(?:NOT\s+)?IN\s*\()([^)]*)\)",
    re.IGNORECASE,
)
_REF_TOKEN = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\w+)""")
_REF_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
_REF_INLINE = re.compile(
    r"\[~accountid:(?P<wiki_mention_id>[^\]]+)\]"
    r"|@\[(?P<display_mention_text>[^\]]+)\]"
    r"\(accountid:(?P<display_mention_id>[^)]+)\)"
    r"|`(?P<code_inner>[^`]+)`"
    r"|\{status:(?:color=(?P<status_color>\w+)\|)?"
    r"title=(?P<status_title>[^}]+)\}"
    r"|\*\*(?P<bold_inner>.+?)\*\*"
    r"|~~(?P<strike_inner>.+?)~~"
    r"|\[(?P<link_text>[^\]]+)\]\((?P<link_href>[^)]+)\)"
    r"|(?<!\*)\*(?!\*)(?P<italic_inner>.+?)(?<!\*)\*(?!\*)"
)


def _ref_quote(value: str) -> str:
    return f'"{value}"' if value.lower() in RESERVED_JQL_WORDS else value


def _ref_sanitize(jql: str) -> str:
    def replace_token(m: re.Match[str]) -> str:
        token = m.group(0)
        if token[0] in "\"'":
            return token
        return _ref_quote(token)

    def replacer(m: re.Match[str]) -> str:
        if m.group(1) or m.group(2):
            return m.group(0)
        if m.group(3):
            return m.group(3) + _ref_quote(m.group(4))
        return m.group(5) + _REF_TOKEN.sub(replace_token, m.group(6)) + ")"

    return _REF_JQL.sub(replacer, jql)


# --- equivalence ------------------------------------------------------------

JQL_PIECES = [
    "project", "PROJECT", " ", " ", "=", "!=", "in", "IN", "not", "NOT", "(", ")",
    '"', "'", "\\", "\n", "a", "IF", "AND", "key", "1", ",", "~", "x y",
]  # fmt: skip
MD_PIECES = [
    "![", "[", "]", "(", ")", "a", " ", "\n", "!", "](", "x", "![a](b)",
]  # fmt: skip
INLINE_PIECES = [
    "[~accountid:", "@[", "](accountid:", "](", "[", "]", "(", ")", "`", "{status:",
    "color=", "title=", "|", "}", "**", "~~", "*", "a", "b", " ", "red", "-",
]  # fmt: skip


def _random_string(rng: random.Random, pieces: list[str], max_len: int) -> str:
    return "".join(rng.choice(pieces) for _ in range(rng.randint(0, max_len)))


def test_sanitize_matches_regex_reference() -> None:
    rng = random.Random(3)
    for _ in range(30000):
        jql = _random_string(rng, JQL_PIECES, 14)
        assert sanitize_jql_reserved_words(jql) == _ref_sanitize(jql), repr(jql)


def test_sanitize_keeps_documented_behaviour() -> None:
    jql = 'project = IF AND summary ~ "project = AND" AND project in (AND, "OR", x)'
    assert sanitize_jql_reserved_words(jql) == (
        'project = "IF" AND summary ~ "project = AND" AND project in ("AND", "OR", x)'
    )
    assert sanitize_jql_reserved_words(None) is None
    assert sanitize_jql_reserved_words("") == ""


def test_image_detector_matches_regex_reference() -> None:
    rng = random.Random(4)
    for _ in range(50000):
        text = _random_string(rng, MD_PIECES, 12)
        expected = _REF_IMAGE.search(text) is not None
        assert MarkdownImageDetector.search(text) is expected, repr(text)


def test_inline_matches_equal_regex_reference() -> None:
    rng = random.Random(5)
    for _ in range(50000):
        text = _random_string(rng, INLINE_PIECES, 12)
        expected = [
            (m.start(), m.end(), {k: v for k, v in m.groupdict().items() if v})
            for m in _REF_INLINE.finditer(text)
        ]
        actual = [
            (m.start, m.end, {k: v for k, v in m.groups.items() if v})
            for m in _inline_matches(text)
        ]
        assert actual == expected, repr(text)


# --- linear time ------------------------------------------------------------

SIZE = 100_000
BUDGET = 3.0


def _elapsed(call, *args) -> float:  # noqa: ANN001, ANN002
    start = time.perf_counter()
    call(*args)
    return time.perf_counter() - start


@pytest.mark.parametrize(
    "unit",
    [
        '\\"',
        '"',
        "'",
        "project in (",
        'project in ("a\\"',
        "project = ",
        "project  ",
        "project in (a, 'b",
    ],
)
def test_sanitize_is_fast_on_adversarial_jql(unit: str) -> None:
    jql = (unit * (SIZE // len(unit)))[:SIZE]
    assert _elapsed(sanitize_jql_reserved_words, jql) < BUDGET


def test_sanitize_rejects_oversized_jql() -> None:
    with pytest.raises(ValueError, match="too long"):
        sanitize_jql_reserved_words("a" * (MAX_JQL_LENGTH + 1))


@pytest.mark.parametrize("unit", ["![a", "![", "![a]", "![a](", "![a](b", "]("])
def test_image_detector_is_fast_on_adversarial_markdown(unit: str) -> None:
    text = unit * (200_000 // len(unit))
    assert _elapsed(MarkdownImageDetector.search, text) < BUDGET


@pytest.mark.parametrize(
    "unit",
    [
        "![a",
        "[a",
        "[a](b",
        "[~accountid:a",
        "@[a",
        "@[a](accountid:b",
        "{status:title=a",
        "{status:color=red|title=a",
        "**a",
        "~~a",
        "`a",
        "*a",
    ],
)
def test_markdown_to_adf_is_fast_on_unterminated_openers(unit: str) -> None:
    """The Cloud path converts the text that the image detector let through."""
    text = unit * (60_000 // len(unit))
    assert _elapsed(markdown_to_adf, text) < BUDGET
