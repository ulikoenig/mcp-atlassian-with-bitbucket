"""HTML-to-Markdown whitespace handling: equivalence with markdownify, linear time."""

import random
import time

import pytest
from markdownify import STRIP, STRIP_ONE
from markdownify import markdownify as reference_md

from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.base import md
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.jira import (
    JiraPreprocessor,
)

ALPHABET = [" ", " ", "\t", "\n", "\r", "a", "b", "-", "#", "1", "."]
WRAPPERS = [
    "<p>{}</p>",
    "<div>{}</div>",
    "<pre>{}</pre>",
    "<pre><code>{}</code></pre>",
    "<ul><li>{}</li></ul>",
    "<blockquote>{}</blockquote>",
    "<b>{}</b>x",
    "x<i>{}</i>",
]


def _random_text(rng: random.Random) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 40)))


@pytest.mark.parametrize("options", [{}, {"wrap": True}])
def test_text_and_pre_output_matches_markdownify(options: dict[str, bool]) -> None:
    rng = random.Random(11)
    for _ in range(3000):
        html = rng.choice(WRAPPERS).format(_random_text(rng))
        assert md(html, **options) == reference_md(html, **options), html


@pytest.mark.parametrize("strip_pre", [STRIP, STRIP_ONE, None])
def test_pre_stripping_matches_markdownify(strip_pre: str | None) -> None:
    rng = random.Random(5)
    for _ in range(3000):
        html = f"<pre>{_random_text(rng)}</pre>"
        assert md(html, strip_pre=strip_pre) == reference_md(
            html, strip_pre=strip_pre
        ), html


def test_invalid_strip_pre_still_raises() -> None:
    with pytest.raises(ValueError):
        md("<pre>x</pre>", strip_pre="bogus")


def _shapes(size: int) -> list[str]:
    return [
        f"<p>a{' ' * size}b</p>",
        f"<p>a{chr(9) * size}b</p>",
        f"a{' ' * size}b <b>x</b>",
        f"<pre>a{' ' * size}x</pre>",
        f"<pre>a{chr(10) * size}x</pre>",
        f"<pre>x{' ' + chr(10)}{(chr(10) + ' ') * (size // 2)}y</pre>",
    ]


@pytest.mark.parametrize("index", range(6))
def test_whitespace_runs_are_linear(index: int) -> None:
    """The unpatched converter needs about a minute for 128 KiB of blanks."""
    html = _shapes(128 * 1024)[index]
    confluence = ConfluencePreprocessor(base_url="https://example.atlassian.net")
    jira = JiraPreprocessor(base_url="https://example.atlassian.net")
    for convert in (
        md,
        confluence.process_html_content,
        jira.clean_jira_text,
    ):
        start = time.perf_counter()
        convert(html)
        assert time.perf_counter() - start < 5.0
