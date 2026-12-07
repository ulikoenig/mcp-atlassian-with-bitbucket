"""Profile-link scrubbing does bounded work per opener and parses URLs once."""

from __future__ import annotations

import time

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.preprocessing import jira as jira_pre
from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import (
    jira_profile_login,
)

PREFIX = "secure/viewprofile.jspa?"


@pytest.fixture
def examined(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Lengths of every link target that is checked for being a profile URL."""
    lengths: list[int] = []
    real = jira_pre.is_user_profile_url

    def counting(value: object) -> bool:
        lengths.append(len(value) if isinstance(value, str) else 0)
        return real(value)

    monkeypatch.setattr(jira_pre, "is_user_profile_url", counting)
    return lengths


def _budget(text: str) -> int:
    """Generous bound that is still far below quadratic work."""
    return 4 * len(text) + 2 * jira_pre._MAX_PROFILE_TARGET * 4


@pytest.mark.security_regression
@pytest.mark.parametrize("count", [4_000, 16_000])
def test_repeated_pipe_openers_before_one_closer(
    examined: list[int], count: int
) -> None:
    text = "viewuser " + "[|" * count + "]"
    jira_pre._sub_profile_links(text)
    # Each target longer than the bound is refused without being examined; the
    # rest are at most the bound long, so the total does not grow with count^2.
    assert max(examined, default=0) <= jira_pre._MAX_PROFILE_TARGET
    assert sum(examined) <= len(examined) * jira_pre._MAX_PROFILE_TARGET
    assert len(examined) <= jira_pre._MAX_PROFILE_TARGET


@pytest.mark.security_regression
def test_many_openers_before_one_wiki_target(examined: list[int]) -> None:
    text = "viewuser " + "[" * 20_000 + "|" + "%41" * 3_000 + "]"
    jira_pre._sub_profile_links(text)
    assert sum(examined) <= _budget(text)


@pytest.mark.security_regression
def test_work_does_not_grow_with_input_size() -> None:
    def cost(count: int) -> float:
        text = "viewuser " + "[|%41" * count + "]"
        start = time.process_time()
        jira_pre._sub_profile_links(text)
        return time.process_time() - start

    small, large = cost(8_000), cost(32_000)
    # Quadratic work would be 16 times slower for 4 times the input.
    assert large < max(small * 10, 0.5)


@pytest.mark.security_regression
def test_repeated_profile_prefixes_are_parsed_once() -> None:
    url = PREFIX * 50_000
    start = time.process_time()
    assert jira_profile_login(url) is None
    assert jira_profile_login(url, ignore_case=True) is None
    assert time.process_time() - start < 0.5


def test_real_profile_link_is_still_replaced() -> None:
    text = f"see [Jane](https://jira.example/{PREFIX}name=jdoe) and [|https://x/{PREFIX}name=a]"
    result = jira_pre._sub_profile_links(text)
    assert "jdoe" not in result
    assert "Jane" not in result


@pytest.mark.parametrize(
    ("url", "ignore_case", "expected"),
    [
        (f"{PREFIX}name=jdoe", False, "jdoe"),
        (f"{PREFIX}a=1&name=jdoe", False, "jdoe"),
        (f"{PREFIX}name=a&name=b", False, "b"),
        (f"{PREFIX}name=jdoe#frag&name=x", False, "jdoe"),
        (f"{PREFIX}username=jdoe", False, None),
        (f"{PREFIX}name=", False, None),
        ("SECURE/VIEWPROFILE.JSPA?NAME=jdoe", True, "jdoe"),
        ("SECURE/VIEWPROFILE.JSPA?NAME=jdoe", False, None),
    ],
)
def test_profile_login_parameter(
    url: str, ignore_case: bool, expected: str | None
) -> None:
    assert jira_profile_login(url, ignore_case=ignore_case) == expected
