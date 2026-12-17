"""People the server pseudonymized recently, recognized in error texts."""

from __future__ import annotations

import time
from typing import Any

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    BitbucketIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.config import (
    IdentityPrivacyConfig,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.confluence_adapter import (
    ConfluenceIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.jira_adapter import (
    JiraIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.person_index import (
    DEFAULT_MAX_KEYS,
    DEFAULT_TTL_SECONDS,
    MAX_CANDIDATES,
    MAX_KEY_LENGTH,
    MAX_KEYS_PER_PERSON,
    MAX_REPLACE_TEXT_LENGTH,
    PersonIndex,
    known_person_alias,
    name_variants,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.policy import IdentityPolicy
from mcp_atlassian_with_bitbucket_and_privacy.privacy.registry import (
    ToolService,
    get_tool_response_policy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.types import PrivacyMode

JIRA = "https://jira.example"


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _index(clock: _Clock | None = None, *, max_persons: int = 10) -> PersonIndex:
    return PersonIndex(clock=clock or _Clock(), max_persons=max_persons)


def _observe(index: PersonIndex, login: str, name: str, **kwargs: Any) -> None:
    index.observe(
        "jira",
        JIRA,
        login=login,
        local_id=kwargs.pop("local_id", None),
        display_names=[name],
        emails=kwargs.pop("emails", ()),
    )


# --- Recording and finding -----------------------------------------------------


def test_display_names_are_known_in_both_orders() -> None:
    assert name_variants("Max  Mustermann") == {"max mustermann", "mustermann, max"}
    assert name_variants("Mustermann, Max") == {"mustermann, max", "max mustermann"}
    assert name_variants("Anna Maria Muster") == {
        "anna maria muster",
        "muster, anna maria",
    }
    assert name_variants("Bo") == set()


@pytest.mark.parametrize(
    "text",
    [
        "Max Mustermann",
        "max   mustermann",
        "Mustermann, Max",
        "mmuster",
        "MMUSTER",
        "max.mustermann@example.com",
        "JIRAUSER12345",
    ],
)
def test_a_person_is_found_by_each_name(text: str) -> None:
    index = _index()
    _observe(
        index,
        "mmuster",
        "Max Mustermann",
        local_id="JIRAUSER12345",
        emails=["max.mustermann@example.com"],
    )
    assert index.lookup("jira", JIRA, text) == ("mmuster", "JIRAUSER12345")


@pytest.mark.parametrize("text", ["Max", "Mustermann", "Max Mustermann jr", "mm"])
def test_parts_and_other_texts_are_not_found(text: str) -> None:
    index = _index()
    _observe(index, "mmuster", "Max Mustermann")
    assert index.lookup("jira", JIRA, text) is None
    assert not index.is_person("jira", JIRA, text)


def test_short_logins_are_not_recorded() -> None:
    index = _index()
    _observe(index, "mm", "Max Mustermann")
    assert index.lookup("jira", JIRA, "mm") is None
    assert index.lookup("jira", JIRA, "Max Mustermann") == ("mm", None)


def test_a_person_without_login_or_local_id_is_not_recorded() -> None:
    index = _index()
    index.observe("jira", JIRA, login=None, local_id=" ", display_names=["Max M"])
    assert len(index) == 0


def test_services_and_instances_are_kept_apart() -> None:
    index = _index()
    _observe(index, "mmuster", "Max Mustermann")
    assert index.lookup("jira", "HTTPS://JIRA.EXAMPLE/", "Max Mustermann") is not None
    assert index.lookup("jira", "https://other.example", "Max Mustermann") is None
    assert index.lookup("bitbucket", JIRA, "Max Mustermann") is None


def test_entries_expire_a_day_after_they_were_last_seen() -> None:
    clock = _Clock()
    index = _index(clock)
    _observe(index, "mmuster", "Max Mustermann")
    clock.now += DEFAULT_TTL_SECONDS - 1
    _observe(index, "mmuster", "Max Mustermann")
    clock.now += DEFAULT_TTL_SECONDS - 1
    assert index.lookup("jira", JIRA, "Max Mustermann") is not None
    clock.now += 1
    assert index.lookup("jira", JIRA, "Max Mustermann") is None
    assert len(index) == 0


def test_the_least_recently_seen_person_goes_first() -> None:
    clock = _Clock()
    index = _index(clock, max_persons=2)
    for login, name in (("aaa", "Anna A"), ("bbb", "Bert B"), ("ccc", "Carl C")):
        clock.now += 1
        _observe(index, login, name)
    assert index.lookup("jira", JIRA, "Anna A") is None
    assert index.lookup("jira", JIRA, "aaa") is None
    assert index.lookup("jira", JIRA, "Bert B") == ("bbb", None)
    assert index.lookup("jira", JIRA, "Carl C") == ("ccc", None)


def test_a_name_of_two_people_is_a_person_without_alias() -> None:
    index = _index()
    _observe(index, "mmuster", "Max Mustermann")
    _observe(index, "mmuste2", "Max Mustermann")
    assert index.lookup("jira", JIRA, "Max Mustermann") is None
    assert index.is_person("jira", JIRA, "Max Mustermann")
    assert index.lookup("jira", JIRA, "mmuste2") == ("mmuste2", None)
    # Seeing one of them again does not end the ambiguity.
    _observe(index, "mmuster", "Max Mustermann")
    assert index.lookup("jira", JIRA, "Max Mustermann") is None


# --- Replacing in text ---------------------------------------------------------


def _alias(login: str | None, local_id: str | None) -> str | None:
    return f"pid:v1:{login}"


def test_known_people_are_replaced_as_whole_words() -> None:
    index = _index()
    _observe(index, "mmuster", "Max Mustermann", emails=["max@example.com"])
    text = (
        "Max  Mustermann and MUSTERMANN, MAX (max@example.com) asked mmuster, "
        "not Max Mustermannson or xmmuster."
    )
    assert index.replace("jira", JIRA, text, _alias, unresolved="<redacted>") == (
        "pid:v1:mmuster and pid:v1:mmuster (pid:v1:mmuster) asked pid:v1:mmuster, "
        "not Max Mustermannson or xmmuster."
    )


def test_an_ambiguous_name_is_replaced_by_the_placeholder() -> None:
    index = _index()
    _observe(index, "mmuster", "Max Mustermann")
    _observe(index, "mmuste2", "Max Mustermann")
    assert (
        index.replace(
            "jira", JIRA, "Max Mustermann wrote", _alias, unresolved="<redacted>"
        )
        == "<redacted> wrote"
    )


def test_a_person_without_alias_is_replaced_by_the_placeholder() -> None:
    index = _index()
    _observe(index, "mmuster", "Max Mustermann")
    assert (
        index.replace(
            "jira", JIRA, "Max Mustermann wrote", lambda *_: None, unresolved="<x>"
        )
        == "<x> wrote"
    )


def test_without_index_nobody_is_known() -> None:
    assert known_person_alias(None, "jira", JIRA, "Max Mustermann", _alias) is None


# --- Bounds against upstream content ----------------------------------------------


def test_a_key_longer_than_the_limit_is_not_recorded() -> None:
    index = _index()
    long_name = "Max " + "x" * MAX_KEY_LENGTH
    _observe(index, "mmuster", long_name, emails=["m" * MAX_KEY_LENGTH + "@x.de"])
    assert not index.is_person("jira", JIRA, long_name)
    assert index.lookup("jira", JIRA, "mmuster") == ("mmuster", None)


def test_a_person_with_a_login_or_id_longer_than_the_limit_is_not_recorded() -> None:
    index = _index()
    _observe(index, "l" * (MAX_KEY_LENGTH + 1), "Max Mustermann")
    _observe(index, "mmuster", "Erika Muster", local_id="i" * (MAX_KEY_LENGTH + 1))
    assert len(index) == 0
    assert not index.is_person("jira", JIRA, "Max Mustermann")


def test_the_key_heads_follow_expiry_eviction_and_ambiguity() -> None:
    clock = _Clock()
    index = PersonIndex(clock=clock, max_persons=3)
    for number in range(10):
        clock.now += 1000
        _observe(index, f"login{number}", f"Max{number % 4} Muster")
    clock.now += DEFAULT_TTL_SECONDS - 2500
    _observe(index, "other", "Erika Muster")
    expected: dict[Any, Any] = {}
    for scope, scoped in index._keys.items():
        for key in scoped:
            heads = expected.setdefault(scope, {})
            heads[key[:3]] = heads.get(key[:3], 0) + 1
    actual = {scope: dict(heads) for scope, heads in index._heads.items() if heads}
    assert actual == {scope: heads for scope, heads in expected.items() if heads}


def test_new_names_of_one_login_do_not_grow_the_index() -> None:
    index = _index()
    for number in range(200):
        _observe(index, "mmuster", f"Name{number:03d} Person")
    known = sum(
        index.is_person("jira", JIRA, f"Name{number:03d} Person")
        for number in range(200)
    )
    # The login and the first names are kept, the later names refused.
    assert index.lookup("jira", JIRA, "mmuster") == ("mmuster", None)
    assert 0 < known < MAX_KEYS_PER_PERSON
    assert not index.is_person("jira", JIRA, "Name199 Person")


def test_the_key_limit_of_all_scopes_evicts_the_least_recently_seen() -> None:
    clock = _Clock()
    index = PersonIndex(clock=clock, max_persons=1000, max_keys=MAX_KEYS_PER_PERSON)
    clock.now += 1
    _observe(index, "aaa", "Anna A")
    clock.now += 1
    index.observe(
        "bitbucket",
        JIRA,
        login="bbb",
        local_id=None,
        display_names=[f"Bert{number} B" for number in range(20)],
    )
    assert index.lookup("jira", JIRA, "aaa") is None
    assert index.lookup("bitbucket", JIRA, "bbb") == ("bbb", None)
    with pytest.raises(ValueError):
        PersonIndex(max_keys=MAX_KEYS_PER_PERSON - 1)


def test_a_text_longer_than_the_limit_is_withheld() -> None:
    index = _index()
    _observe(index, "mmuster", "Max Mustermann")
    text = "Max Mustermann " + "a" * MAX_REPLACE_TEXT_LENGTH
    assert index.replace("jira", JIRA, text, _alias, unresolved="<x>") == "<x>"


def test_a_text_naming_too_many_keys_is_withheld() -> None:
    index = PersonIndex(max_persons=1000)
    names = [f"Pers{number:03d} Name" for number in range(MAX_CANDIDATES + 1)]
    for number, name in enumerate(names):
        _observe(index, f"login{number:03d}", name)
    fits = ", ".join(names[: MAX_CANDIDATES // 2])
    assert "pid:v1:login000" in index.replace(
        "jira", JIRA, fits, _alias, unresolved="<x>"
    )
    text = ", ".join(names)
    assert index.replace("jira", JIRA, text, _alias, unresolved="<x>") == "<x>"


def test_replacing_takes_bounded_time_with_a_full_index() -> None:
    """A full index of maximum-length keys does not slow down a failed call."""
    index = PersonIndex()
    names = []
    for number in range(DEFAULT_MAX_KEYS // MAX_KEYS_PER_PERSON):
        base = f"n{number:05d} " + "x" * (MAX_KEY_LENGTH - 8)
        names.append(base)
        index.observe(
            "jira",
            JIRA,
            login=f"login{number:05d}",
            local_id=None,
            display_names=[base, *(f"{base[:-2]}{k:02d}" for k in range(20))],
        )
    texts = [" ".join(names[k : k + 4])[:500] for k in range(0, 320, 4)]
    started = time.perf_counter()
    for text in texts:
        index.replace("jira", JIRA, text, _alias, unresolved="<x>")
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, f"80 texts took {elapsed:.2f}s"


def test_texts_without_a_known_beginning_cost_little() -> None:
    index = PersonIndex()
    for number in range(DEFAULT_MAX_KEYS // MAX_KEYS_PER_PERSON):
        _observe(index, f"login{number:05d}", f"Max{number:05d} Muster")
    started = time.perf_counter()
    for _ in range(80):
        index.replace("jira", JIRA, "!" * 500, _alias, unresolved="<x>")
    elapsed = time.perf_counter() - started
    assert elapsed < 0.5, f"80 texts took {elapsed:.2f}s"


# --- The adapters record the people they protect --------------------------------


def _config(*, expose_service: bool = False) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy(
            human_username_max_length=8,
            expose_service_display_name_and_login=expose_service,
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
        rotation_hours=24,
    )


def _transform(adapter: Any, tool: str, value: dict[str, Any]) -> Any:
    return adapter.transform(
        tool_name=tool,
        policy=get_tool_response_policy(tool),
        value=value,
        current_identity=None,
    )


def test_the_jira_adapter_records_and_finds_a_person() -> None:
    index = PersonIndex()
    adapter = JiraIdentityAdapter(_config(), instance=JIRA, person_index=index)
    issue = _transform(
        adapter,
        "jira_get_issue",
        {
            "key": "PROJ-1",
            "assignee": {
                "name": "mmuster",
                "displayName": "Max Mustermann",
                "emailAddress": "max@example.com",
            },
        },
    )
    alias = issue["assignee"]["name"]
    assert alias.startswith("pid:")
    for text in ("Max Mustermann", "Mustermann, Max", "max@example.com", "mmuster"):
        assert adapter.person_alias(text) == alias
    assert adapter.person_alias("Someone Else") is None
    assert (
        adapter.replace_known_persons("Max Mustermann wrote", unresolved="<r>")
        == f"{alias} wrote"
    )


def test_a_service_account_shown_in_clear_is_not_recorded() -> None:
    index = PersonIndex()
    adapter = JiraIdentityAdapter(
        _config(expose_service=True), instance=JIRA, person_index=index
    )
    issue = _transform(
        adapter,
        "jira_get_issue",
        {
            "key": "PROJ-1",
            "assignee": {"name": "build-robot-01", "displayName": "Build Robot"},
        },
    )
    assert issue["assignee"]["name"] == "build-robot-01"
    assert adapter.person_alias("Build Robot") is None


def test_without_index_the_adapter_knows_nobody() -> None:
    adapter = JiraIdentityAdapter(_config(), instance=JIRA)
    _transform(
        adapter,
        "jira_get_issue",
        {"key": "PROJ-1", "assignee": {"name": "mmuster", "displayName": "Max M"}},
    )
    assert adapter.person_alias("Max M") is None
    assert adapter.replace_known_persons("Max M", unresolved="<r>") == "Max M"


def test_the_bitbucket_adapter_records_a_reviewer() -> None:
    index = PersonIndex()
    adapter = BitbucketIdentityAdapter(
        _config(), instance="https://bitbucket.example", person_index=index
    )
    pull_request = _transform(
        adapter,
        "bitbucket_get_pull_request",
        {
            "id": 7,
            "reviewers": [
                {
                    "user": {
                        "name": "mmuster",
                        "displayName": "Max Mustermann",
                        "slug": "mmuster",
                        "id": 4711,
                    }
                }
            ],
        },
    )
    alias = pull_request["reviewers"][0]["user"]["name"]
    assert alias.startswith("pid:")
    assert adapter.person_alias("Max Mustermann") == alias


def test_the_confluence_adapter_records_an_author() -> None:
    index = PersonIndex()
    adapter = ConfluenceIdentityAdapter(
        _config(), instance="https://confluence.example", person_index=index
    )
    page = _transform(
        adapter,
        "confluence_get_page",
        {
            "id": "123",
            "author": {"username": "mmuster", "displayName": "Max Mustermann"},
        },
    )
    alias = page["author"]["username"]
    assert alias.startswith("pid:")
    assert adapter.person_alias("Max Mustermann") == alias
    assert index.lookup(ToolService.CONFLUENCE.value, "x", "Max Mustermann") is None


def test_a_text_needing_too_many_lookups_is_withheld_quickly() -> None:
    index = PersonIndex()
    for number in range(DEFAULT_MAX_KEYS // MAX_KEYS_PER_PERSON):
        index.observe(
            "jira",
            JIRA,
            login=f"login{number:05d}",
            local_id=None,
            display_names=["!" * length for length in range(3, 129, 9)],
        )
    started = time.perf_counter()
    for _ in range(80):
        assert index.replace("jira", JIRA, "!" * 500, _alias, unresolved="<x>") == (
            "<x>"
        )
    elapsed = time.perf_counter() - started
    assert elapsed < 0.5, f"80 texts took {elapsed:.2f}s"
