"""Clone links must not carry the caller's login as URL userinfo."""

from typing import Any

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    BitbucketIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.jira_adapter import (
    JiraIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.registry import (
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
)

# Built with _AT, so that no URL with a password is spelled out.
_AT = "@"
_LOGIN = "canary.login"


def _adapter() -> BitbucketIdentityAdapter:
    return BitbucketIdentityAdapter(
        IdentityPrivacyConfig(
            mode=PrivacyMode.PSEUDONYMIZE,
            policy=IdentityPolicy.from_mapping({}),
            pseudonym_key=b"k" * 32,
            correlation_domain="t",
        ),
        instance="https://bb.example",
    )


def _run(value: Any) -> str:
    policy = ToolResponsePolicy(
        service=ToolService.BITBUCKET, category=ResponseCategory.STRUCTURED
    )
    result = _adapter().transform(
        tool_name="bitbucket_get_repository",
        policy=policy,
        value=value,
        current_identity=None,
    )
    return str(result)


_HTTP = f"https://{_LOGIN}@bb.example/scm/proj/repo.git"


@pytest.mark.parametrize(
    "shape",
    [
        {"links": {"clone": [{"name": "http", "href": _HTTP}]}},
        {"project": {"key": "PROJ"}, "links": {"clone": [{"href": _HTTP}]}},
        {"fromRef": {"repository": {"links": {"clone": [{"href": _HTTP}]}}}},
        {
            "values": [
                {"links": {"clone": [{"href": _HTTP}]}, "origin": {"href": _HTTP}}
            ]
        },
        {
            "links": {
                "clone": [{"href": f"https://{_LOGIN}:" + "pw" + "@bb.example/r.git"}]
            }
        },
    ],
)
def test_clone_link_userinfo_is_removed(shape: dict[str, Any]) -> None:
    text = _run(shape)

    assert _LOGIN not in text
    assert "bb.example" in text


def test_links_without_userinfo_are_untouched() -> None:
    plain = "https://bb.example/scm/proj/repo.git"

    assert plain in _run({"links": {"clone": [{"href": plain}]}})


_SECRET = "canarySecret"
_FREE_TEXT_URLS = [
    f"https://{_LOGIN}@bb.example/scm/proj/repo.git",
    f"https://{_LOGIN}:{_SECRET}{_AT}bb.example/r.git",
    f"https://{_LOGIN}:{_SECRET}{_AT}bb.example:8443/r.git",
    f"https://{_LOGIN}:{_SECRET}{_AT}bbhost/r.git",
    f"https://{_LOGIN}:{_SECRET}=x!y$z~w*v,u{_AT}bb.example/r.git",
    f"https://{_LOGIN}:{_SECRET}/a{_AT}b{_AT}bb.example/r.git",
    f"https://{_LOGIN}:{_SECRET}%40more{_AT}bb.example/r.git",
    f"ssh://{_LOGIN}:{_SECRET}{_AT}bb.example:7999/p/r.git",
    f"https://canary-mail%40example.test:{_SECRET}{_AT}bb.example/r.git",
]


@pytest.mark.parametrize("key", ["message", "description", "text"])
@pytest.mark.parametrize("url", _FREE_TEXT_URLS)
def test_url_userinfo_in_free_text_is_removed(key: str, url: str) -> None:
    text = _run({"values": [{key: f"Cloned from {url} in CI"}]})

    assert _LOGIN not in text
    assert "canary-mail" not in text
    assert "canary" not in text.casefold()
    assert "://<redacted>@" in text


def test_url_userinfo_in_jira_dev_info_message_is_removed() -> None:
    url = f"https://{_LOGIN}:{_SECRET}=x!y{_AT}bb.example/r.git"
    adapter = JiraIdentityAdapter(
        IdentityPrivacyConfig(
            mode=PrivacyMode.PSEUDONYMIZE,
            policy=IdentityPolicy.from_mapping({}),
            pseudonym_key=b"k" * 32,
            correlation_domain="t",
        ),
        instance="https://jira.example",
    )
    result = adapter.transform(
        tool_name="jira_get_issue_development_info",
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.STRUCTURED
        ),
        value={
            "issue_key": "PROJ-1",
            "commits": [{"id": "abc", "message": f"Pushed to {url}, ask a@b.example"}],
        },
        current_identity=None,
    )

    message = result["commits"][0]["message"]
    assert "canary" not in message.casefold()
    assert "https://<redacted>@bb.example/r.git" in message
    assert "a@b.example" not in message
