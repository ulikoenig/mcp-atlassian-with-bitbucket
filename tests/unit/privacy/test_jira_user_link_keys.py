"""Links and pictures of a person under keys no fixed list names."""

import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.jira.development import (
    DevelopmentMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    JiraIdentityAdapter,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    install_identity_privacy,
)

_NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
_LOGIN = "canary1"
_ACCOUNT = "canary-account-id"
_HASH = "canaryhash0123456789"
_CANARIES = (_LOGIN, _ACCOUNT, _HASH)


def _config(mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=mode,
        policy=IdentityPolicy.from_mapping(
            {
                "human_username_max_length": 8,
                "expose_service_display_name_and_login": True,
                "internal_logins": ["service-account"],
            }
        ),
        pseudonym_key=b"k" * 32 if mode is PrivacyMode.PSEUDONYMIZE else None,
        correlation_domain="test-deployment",
        rotation_hours=24,
    )


def _transform(value: Any, tool_name: str = "jira_get_issue") -> Any:
    adapter = JiraIdentityAdapter(
        _config(), instance="https://jira.example", clock=lambda: _NOW
    )
    return adapter.transform(
        tool_name=tool_name,
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.STRUCTURED
        ),
        value=value,
        current_identity=None,
    )


def _dev_status_payload() -> dict[str, Any]:
    """A dev-status response as a Bitbucket Server application link sends it."""
    avatar = f"https://git.example/users/{_LOGIN}/avatar.png?s=48"
    gravatar = f"https://www.gravatar.com/avatar/{_HASH}"
    author = {"name": _LOGIN, "avatar": avatar}
    return {
        "detail": [
            {
                "_instance": {"name": "Bitbucket", "baseUrl": "https://git.example"},
                "pullRequests": [
                    {
                        "id": "1",
                        "name": "PR",
                        "status": "OPEN",
                        "url": "https://git.example/pull-requests/1",
                        "source": {"branch": "f", "repository": {"name": "app"}},
                        "destination": {"branch": "main"},
                        "author": dict(author),
                        "reviewers": [
                            {"name": _LOGIN, "avatar": gravatar, "approved": 1}
                        ],
                        "lastUpdate": "2026-01-01",
                    }
                ],
                "branches": [
                    {
                        "name": "f",
                        "url": "https://git.example/browse?at=f",
                        "lastCommit": {"id": "abc", "author": dict(author)},
                    }
                ],
                "repositories": [
                    {
                        "name": "app",
                        "url": "https://git.example/repos/app",
                        "avatar": "https://git.example/repos/app/avatar.png",
                        "commits": [
                            {
                                "id": "abc",
                                "displayId": "abc",
                                "message": "fix",
                                "author": dict(author),
                                "authorTimestamp": "2026-01-01",
                                "url": "https://git.example/commits/abc",
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _parsed_dev_info() -> dict[str, Any]:
    """Run the real producer over the raw dev-status payload."""
    mixin = object.__new__(DevelopmentMixin)
    mixin.config = MagicMock()
    return mixin._parse_development_info(_dev_status_payload(), "TEST-1")


async def _through_middleware(tool_name: str, payload: Any) -> Any:
    server = FastMCP("jira-dev-info")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return json.dumps(payload)

    result = await server.call_tool(tool_name, {})
    assert result.structured_content is not None
    return json.loads(result.structured_content["result"])


def _assert_no_canary(value: Any) -> None:
    serialized = json.dumps(value)
    for canary in _CANARIES:
        assert canary not in serialized


@pytest.mark.anyio
async def test_development_info_has_no_identity_url() -> None:
    protected = await _through_middleware(
        "jira_get_issue_development_info", _parsed_dev_info()
    )

    _assert_no_canary(protected)
    assert "detail" not in protected
    assert protected["pullRequests"][0]["author"].startswith("pid:v1:")
    assert protected["pullRequests"][0]["name"] == "PR"
    assert protected["commits"][0]["message"] == "fix"
    assert protected["repositories"][0]["avatar"].endswith("/repos/app/avatar.png")


@pytest.mark.anyio
async def test_batch_development_info_drops_raw_detail() -> None:
    protected = await _through_middleware(
        "jira_get_issues_development_info",
        [_parsed_dev_info(), _parsed_dev_info()],
    )

    _assert_no_canary(protected)
    assert len(protected) == 2
    assert all("detail" not in item for item in protected)
    assert all(item["pullRequests"] for item in protected)


def test_raw_dev_status_objects_are_safe_even_outside_the_dev_info_tools() -> None:
    result = _transform(_parsed_dev_info(), tool_name="jira_get_issue")

    _assert_no_canary(result)
    assert result["detail"]


@pytest.mark.parametrize("name", [_LOGIN, "service-account"])
def test_user_object_keeps_no_link_under_unlisted_keys(name: str) -> None:
    user = {
        "name": name,
        "displayName": "Canary Person",
        "avatar": f"https://git.example/users/{_LOGIN}/avatar.png",
        "_links": {"self": {"href": f"https://jsm.example/user/{_ACCOUNT}"}},
        "profile": {"url": f"https://git.example/users/{_LOGIN}"},
        "photo": f"https://cdn.example/{_HASH}.png",
        "thumbnails": {"small": f"https://cdn.example/{_HASH}-s.png"},
        "homepage": f" https://git.example/~{_LOGIN} ",
        "icon": f"//git.example/users/{_LOGIN}/a.png",
        "owner_thumb": f"/secure/useravatar?ownerId={_LOGIN}",
        "active": True,
        "timeZone": "Europe/Berlin",
    }

    result = _transform({"approvers": [{"approver": user}]})["approvers"][0]["approver"]

    serialized = json.dumps(result)
    for canary in (_LOGIN, _ACCOUNT, _HASH):
        assert canary not in serialized
    assert result["avatar"] is None
    assert result["_links"] is None
    assert result["profile"] is None
    assert result["photo"] is None
    assert result["thumbnails"] is None
    assert result["homepage"] is None
    assert result["icon"] is None
    assert result["owner_thumb"] is None
    assert result["active"] is True
    assert result["timeZone"] == "Europe/Berlin"


def test_non_url_text_of_a_user_hinted_dict_is_kept() -> None:
    result = _transform(
        {
            "accountId": _ACCOUNT,
            "displayName": "Canary Person",
            "note": "see https://wiki.example/page for details",
            "tags": ["a", "https://tag.example/x"],
        }
    )

    assert result["note"] == "see https://wiki.example/page for details"
    assert result["tags"] == ["a", None]
