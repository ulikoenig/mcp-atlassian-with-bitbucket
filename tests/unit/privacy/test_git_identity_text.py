"""People named in free commit text: squash ``Author:`` lines and trailers."""

import json
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    BitbucketIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    JiraIdentityAdapter,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    HTML_WITHHELD,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.git_identity_text import (
    MAX_TEXT_LENGTH,
    WITHHELD_TEXT,
    protect_git_identities,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import NEUTRAL_EMAIL

# Built with _AT, so that no URL with a password is spelled out.
_AT = "@"
_NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
_AUTHOR = "Canary Author"
_SQUASHED = "Canary Squashed"
_COAUTHOR = "Canary Coauthor"
_SIGNER = "Canary Signer"
_CANARIES = (
    "canary author",
    "canary squashed",
    "canary coauthor",
    "canary signer",
    "canary-",
    "example.test",
)
_SQUASH_MESSAGE = (
    "PROJ-1 Adjust the result\n"
    "\n"
    "* commit 'abc':\n"
    "  PROJ-1 First step\n"
    "\n"
    f"  Author: {_AUTHOR} <canary-author@example.test>\n"
    "\n"
    "* commit 'def':\n"
    "  PROJ-1 Second step\n"
    "\n"
    f"  Author: {_SQUASHED} <canary-squashed@example.test>\n"
    "\n"
    f"Co-authored-by: {_COAUTHOR} <canary-coauthor@example.test>\n"
    f"signed-off-by: {_SIGNER}\n"
)


def _alias(person: str) -> str:
    return "pid:test:" + person.replace(" ", "_").replace("@", "_at_").casefold()


def _assert_no_canary(value: Any) -> None:
    serialized = json.dumps(value).casefold()
    for canary in _CANARIES:
        assert canary not in serialized


def _config(mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=mode,
        policy=IdentityPolicy.from_mapping({"human_username_max_length": 20}),
        pseudonym_key=b"k" * 32 if mode is PrivacyMode.PSEUDONYMIZE else None,
        correlation_domain="test-deployment",
        rotation_hours=24,
    )


def test_squash_author_lines_and_trailers_become_aliases() -> None:
    result = protect_git_identities(_SQUASH_MESSAGE, _alias)

    _assert_no_canary(result)
    assert result.startswith("PROJ-1 Adjust the result\n")
    assert "  Author: pid:test:canary_author\n" in result
    assert "  Author: pid:test:canary_squashed\n" in result
    assert "Co-authored-by: pid:test:canary_coauthor\n" in result
    assert "signed-off-by: pid:test:canary_signer\n" in result
    assert "  PROJ-1 Second step\n" in result


@pytest.mark.parametrize(
    "terminator",
    ["\r\n", "\r", " \t\r\n", " \r"],
    ids=["crlf", "cr", "blanks-crlf", "blanks-cr"],
)
def test_trailers_are_found_for_every_line_terminator(terminator: str) -> None:
    text = _SQUASH_MESSAGE.replace("\n", terminator)

    result = protect_git_identities(text, _alias)

    _assert_no_canary(result)
    # Blanks after a trailer value go with it, as they do before "\n".
    line_end = terminator.lstrip(" \t")
    assert f"  Author: pid:test:canary_author{line_end}" in result
    assert f"signed-off-by: pid:test:canary_signer{line_end}" in result
    assert result.count(line_end) == text.count(line_end)


@pytest.mark.parametrize("separator", ["\x0c", "\x85", "\u2028"])
def test_a_rare_separator_starts_a_trailer_but_never_cuts_a_name(
    separator: str,
) -> None:
    text = f"Fix{separator}Signed-off-by: Jane{separator}Roe\nReviewed-by: jroe"

    result = protect_git_identities(text, _alias)

    assert result == (
        f"Fix{separator}Signed-off-by: pid:test:jane{separator}roe\n"
        "Reviewed-by: pid:test:jroe"
    )


def test_trailers_are_found_with_mixed_terminators_and_kept_as_they_were() -> None:
    text = (
        "Fix\r\n\r\n"
        "Reviewed-by: canaryrev\r"
        "signed-off-by: Canary Signer   \n"
        "Co-authored-by: Roe, Canary (Dept X) <canary-x@example.test>\r\n"
        'Acked-by: "Canary Five Word Long Name" <canary-y@example.test>'
    )

    result = protect_git_identities(text, _alias)

    _assert_no_canary(result)
    assert result == (
        "Fix\r\n\r\n"
        "Reviewed-by: pid:test:canaryrev\r"
        "signed-off-by: pid:test:canary_signer\n"
        "Co-authored-by: pid:test:roe,_canary_(dept_x)\r\n"
        'Acked-by: pid:test:"canary_five_word_long_name"'
    )


def test_identity_inside_a_sentence_and_a_loose_address_are_replaced() -> None:
    text = (
        "Thanks Canary Author <canary-author@example.test>; "
        "ask canary-signer@example.test."
    )

    result = protect_git_identities(text, _alias)

    _assert_no_canary(result)
    assert result.endswith(f"; ask {NEUTRAL_EMAIL}.")


def test_address_only_value_is_derived_from_the_address() -> None:
    result = protect_git_identities("Reviewed-by: <canary-signer@example.test>", _alias)

    assert result == "Reviewed-by: pid:test:canary-signer_at_example.test"


def test_text_without_people_is_unchanged() -> None:
    text = (
        "PROJ-2 Use List<String> where a < b > c\n"
        "See https://git.example/projects/P/repos/r and "
        "ssh://git@git.example:7999/p/r.git\n"
        "Author information follows below."
    )

    # Only the URL userinfo goes, as in every other Bitbucket string.
    assert protect_git_identities(text, _alias) == text.replace(
        "ssh://git@", "ssh://<redacted>@"
    )


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            f"https://jroe:s3cret{_AT}git.example/r.git",
            "https://<redacted>@git.example/r.git",
        ),
        (
            f"https://jroe:a=b!c{_AT}git.example/r.git",
            "https://<redacted>@git.example/r.git",
        ),
        ("https://jroe@git.example/r.git", "https://<redacted>@git.example/r.git"),
    ],
)
def test_url_userinfo_is_removed_before_the_address_rules(
    url: str, expected: str
) -> None:
    result = protect_git_identities(f"Clone {url} or mail jroe@corp.example", _alias)

    assert result == f"Clone {expected} or mail {NEUTRAL_EMAIL}"


def test_already_protected_value_drops_its_address() -> None:
    result = protect_git_identities(
        "Author: pid:v1:abc <canary-author@example.test>", _alias
    )

    assert result == "Author: pid:v1:abc"


def test_name_of_up_to_four_words_before_an_address_is_replaced() -> None:
    text = (
        "Thanks to one two three four <canary-a@example.test>, "
        "x:Solo <canary-b@example.test> and\nLine <canary-c@example.test>"
    )

    result = protect_git_identities(text, _alias)

    assert result == (
        "Thanks to pid:test:one_two_three_four, x:pid:test:solo and\npid:test:line"
    )


def _seconds(text: str) -> float:
    started = time.perf_counter()
    protect_git_identities(text, _alias)
    return time.perf_counter() - started


@pytest.mark.parametrize(
    "make",
    [
        lambda n: "a" * n + " <",
        lambda n: "a" + " " * n + "b <",
        lambda n: "a" + "\t" * n + "b <c",
        lambda n: "Author: a" + " " * n + "b\r\n",
        lambda n: "Signed-off-by:" + " " * n + "\r\n",
        lambda n: "Co-authored-by: a" + " " * n + "b <c@d.e>",
        lambda n: "a" * n + " <a@b.c>",
        lambda n: "a" + " " * n + "<a@b.c>",
        lambda n: "x y <a@b.c>" * (n // 11),
    ],
    ids=[
        "token",
        "spaces",
        "tabs",
        "trailer_blank_run",
        "trailer_blank_after_colon",
        "trailer_value_blank_run",
        "token_before_address",
        "spaces_before_address",
        "many_pairs",
    ],
)
def test_time_grows_linearly_with_long_runs(make: Callable[[int], str]) -> None:
    """Long runs with a single ``<`` take linear, not quadratic, time."""
    _seconds(make(1_000))
    small = min(_seconds(make(50_000)) for _ in range(3))
    large = min(_seconds(make(100_000)) for _ in range(3))
    assert large < 0.5
    assert large < small * 3 + 0.05


def test_a_text_longer_than_the_limit_is_withheld() -> None:
    text = "Author: Max <canary@example.test>\n" + "a" * MAX_TEXT_LENGTH

    assert protect_git_identities(text, _alias) == WITHHELD_TEXT
    name = "a" * (MAX_TEXT_LENGTH - 6)
    assert protect_git_identities(f"{name} <a@b>", _alias) == _alias(name)


def _dev_info(message: str) -> dict[str, Any]:
    return {
        "issue_key": "PROJ-1",
        "pullRequests": [],
        "branches": [],
        "commits": [
            {
                "id": "abc",
                "message": message,
                "author": _AUTHOR,
                "url": "https://git.example/projects/P/repos/r/commits/abc",
                "repository": "r",
            }
        ],
        "repositories": [],
    }


def _jira_transform(value: Any, mode: PrivacyMode) -> Any:
    adapter = JiraIdentityAdapter(
        _config(mode), instance="https://jira.example", clock=lambda: _NOW
    )
    return adapter.transform(
        tool_name="jira_get_issue_development_info",
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.STRUCTURED
        ),
        value=value,
        current_identity=None,
    )


@pytest.mark.parametrize("mode", [PrivacyMode.PSEUDONYMIZE, PrivacyMode.ANONYMIZE])
def test_jira_dev_info_commit_message_names_no_one(mode: PrivacyMode) -> None:
    result = _jira_transform(_dev_info(_SQUASH_MESSAGE), mode)

    _assert_no_canary(result)
    commit = result["commits"][0]
    assert commit["message"].startswith("PROJ-1 Adjust the result\n")


def test_jira_dev_info_author_line_gets_the_alias_of_the_author_field() -> None:
    result = _jira_transform(_dev_info(_SQUASH_MESSAGE), PrivacyMode.PSEUDONYMIZE)

    commit = result["commits"][0]
    assert commit["author"].startswith("pid:v1:")
    assert f"  Author: {commit['author']}\n" in commit["message"]


def test_jira_dev_info_known_author_is_replaced_in_running_text() -> None:
    result = _jira_transform(
        _dev_info(f"PROJ-1 Pair work with {_AUTHOR}"), PrivacyMode.PSEUDONYMIZE
    )

    commit = result["commits"][0]
    assert commit["message"] == f"PROJ-1 Pair work with {commit['author']}"


def _bitbucket_transform(value: Any) -> Any:
    return BitbucketIdentityAdapter(
        _config(), instance="https://bitbucket.example"
    ).transform(
        tool_name="bitbucket_list_commits",
        policy=ToolResponsePolicy(
            service=ToolService.BITBUCKET, category=ResponseCategory.STRUCTURED
        ),
        value=value,
        current_identity=None,
    )


def test_bitbucket_commit_message_and_pull_request_text_name_no_one() -> None:
    value = {
        "values": [
            {
                "id": "abc",
                "displayId": "abc",
                "author": {
                    "name": "human01",
                    "emailAddress": "canary-author@example.test",
                    "displayName": _AUTHOR,
                },
                "message": _SQUASH_MESSAGE,
            }
        ],
        "pullRequest": {
            "title": "PROJ-1 Adjust the result",
            "description": (
                f"Co-authored-by: {_COAUTHOR} <canary-coauthor@example.test>"
            ),
            "comments": [{"text": f"Signed-off-by: {_SIGNER}"}],
        },
    }

    result = _bitbucket_transform(value)

    _assert_no_canary(result)
    assert result["values"][0]["message"].startswith("PROJ-1 Adjust the result\n")
    assert result["pullRequest"]["title"] == "PROJ-1 Adjust the result"
    assert result["pullRequest"]["description"].startswith("Co-authored-by: pid:v1:")


def _cloud_text(raw: str) -> dict[str, Any]:
    html = raw.replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br>")
    return {"type": "rendered", "raw": raw, "markup": "markdown", "html": html}


def test_bitbucket_cloud_text_bodies_name_no_one() -> None:
    commit = {
        "type": "commit",
        "hash": "abc",
        "message": _SQUASH_MESSAGE,
        "summary": _cloud_text(_SQUASH_MESSAGE),
        "rendered": {"message": _cloud_text(_SQUASH_MESSAGE)},
        "author": {"type": "author", "raw": f"{_AUTHOR} <canary-author@example.test>"},
    }
    pull_request = {
        "type": "pullrequest",
        "id": 7,
        "title": "PROJ-1 Adjust the result",
        "description": _SQUASH_MESSAGE,
        "summary": _cloud_text(_SQUASH_MESSAGE),
        "rendered": {
            "title": _cloud_text("PROJ-1 Adjust the result"),
            "description": _cloud_text(_SQUASH_MESSAGE),
        },
    }
    comment = {
        "type": "pullrequest_comment",
        "id": 9,
        "content": _cloud_text(
            f"Signed-off-by: {_SIGNER}\n"
            f"Thanks {_COAUTHOR} <canary-coauthor@example.test>"
        ),
    }

    result = _bitbucket_transform(
        {"values": [commit], "pullrequest": pull_request, "comments": [comment]}
    )

    _assert_no_canary(result)
    summary = result["values"][0]["summary"]
    assert summary["raw"].startswith("PROJ-1 Adjust the result\n")
    assert "  Author: pid:v1:" in summary["raw"]
    assert summary["markup"] == "markdown"
    assert summary["html"] == HTML_WITHHELD
    assert result["values"][0]["author"]["raw"].startswith("pid:v1:")
    content = result["comments"][0]["content"]
    assert content["raw"].startswith("Signed-off-by: pid:v1:")
    assert content["html"] == HTML_WITHHELD


@pytest.mark.parametrize(
    "body",
    [
        {"type": "rendered", "raw": None, "markup": "markdown", "html": "X"},
        {"type": "rendered", "html": "X"},
    ],
    ids=["raw-null", "rendered-html"],
)
def test_bitbucket_cloud_html_is_withheld_without_raw(body: dict[str, Any]) -> None:
    html = f"{_COAUTHOR} &lt;canary-coauthor@example.test&gt;"
    body = {**body, "html": html}

    result = _bitbucket_transform({"summary": body, "content": dict(body)})

    _assert_no_canary(result)
    assert result["summary"]["html"] == HTML_WITHHELD


def test_bitbucket_server_previous_description_names_no_one() -> None:
    result = _bitbucket_transform(
        {
            "values": [
                {
                    "action": "UPDATED",
                    "previousDescription": _SQUASH_MESSAGE,
                    "reason": f"Declined, ask {_COAUTHOR} <canary-c@example.test>",
                }
            ]
        }
    )

    _assert_no_canary(result)
