"""Logins in the URL lists of the development-info tools and in {name, avatar}."""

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
_OWNER = "canaryowner"
_OTHER = "canaryother"
_CANARIES = (_OWNER, _OTHER, _OWNER.upper(), _OTHER.upper())
_TOOL = "jira_get_issue_development_info"


def _config(mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=mode,
        policy=IdentityPolicy.from_mapping({"human_username_max_length": 20}),
        pseudonym_key=b"k" * 32 if mode is PrivacyMode.PSEUDONYMIZE else None,
        correlation_domain="test-deployment",
        rotation_hours=24,
    )


def _transform(
    value: Any, tool_name: str = "jira_get_issue", *, mode: PrivacyMode | None = None
) -> Any:
    adapter = JiraIdentityAdapter(
        _config(mode or PrivacyMode.PSEUDONYMIZE),
        instance="https://jira.example",
        clock=lambda: _NOW,
    )
    return adapter.transform(
        tool_name=tool_name,
        policy=ToolResponsePolicy(
            service=ToolService.JIRA, category=ResponseCategory.STRUCTURED
        ),
        value=value,
        current_identity=None,
    )


def _payload() -> dict[str, Any]:
    """Dev-status of a personal Server/DC repo and a personal Cloud repo."""
    server = f"https://git.example/users/{_OWNER}/repos/app"
    server_upper = f"https://git.example/projects/~{_OWNER.upper()}/repos/app"
    cloud = f"https://bitbucket.org/{_OWNER}/app"
    other = f"https://git.example/users/{_OTHER}/repos/lib"
    author = {"name": _OWNER, "avatar": f"https://git.example/users/{_OWNER}/a.png"}
    return {
        "detail": [
            {
                "_instance": {"name": "Bitbucket", "baseUrl": "https://git.example"},
                "pullRequests": [
                    {
                        "id": "1",
                        "name": "PR",
                        "status": "OPEN",
                        "url": f"{server}/pull-requests/1",
                        "source": {
                            "branch": "f",
                            "repository": {"name": "app", "url": server},
                        },
                        "destination": {"branch": "main"},
                        "author": dict(author),
                        "reviewers": [],
                        "lastUpdate": "2026-01-01",
                    },
                    {
                        "id": "2",
                        "name": "PR2",
                        "status": "OPEN",
                        "url": f"{other}/pull-requests/2",
                        "source": {
                            "branch": "g",
                            "repository": {"name": "lib", "url": other},
                        },
                        "destination": {"branch": "main"},
                        "author": dict(author),
                        "reviewers": [],
                        "lastUpdate": "2026-01-01",
                    },
                ],
                "branches": [
                    {
                        "name": "f",
                        "url": f"{server_upper}/browse?at=f",
                        "createPullRequestUrl": (
                            f"{cloud}/pull-requests/new?source=f&owner=%7E{_OWNER}"
                        ),
                    }
                ],
                "repositories": [
                    {
                        "name": "app",
                        "url": server,
                        "avatar": f"{server_upper}/avatar.png?s=64",
                        "commits": [
                            {
                                "id": "abc",
                                "displayId": "abc",
                                "message": "fix",
                                "author": dict(author),
                                "authorTimestamp": "2026-01-01",
                                "url": f"{server}/commits/abc",
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _parsed() -> dict[str, Any]:
    mixin = object.__new__(DevelopmentMixin)
    mixin.config = MagicMock()
    return mixin._parse_development_info(_payload(), "TEST-1")


async def _through_middleware(payload: Any) -> Any:
    server = FastMCP("jira-dev-info-urls")
    install_identity_privacy(server, config=_config())

    @server.tool(name=_TOOL)
    async def tool() -> str:
        return json.dumps(payload)

    result = await server.call_tool(_TOOL, {})
    assert result.structured_content is not None
    return json.loads(result.structured_content["result"])


@pytest.mark.anyio
async def test_known_owner_login_is_scrubbed_from_every_url_list() -> None:
    protected = await _through_middleware(_parsed())

    serialized = json.dumps(protected)
    assert _OWNER not in serialized.casefold()
    first = protected["pullRequests"][0]
    assert first["author"].startswith("pid:v1:")
    assert first["author"] in first["url"]
    assert first["author"] in first["repositoryUrl"]
    assert first["repositoryUrl"].endswith("/repos/app")
    assert protected["branches"] == [
        {
            "name": "f",
            "url": protected["branches"][0]["url"],
            "createPullRequestUrl": protected["branches"][0]["createPullRequestUrl"],
            "instance": "Bitbucket",
        }
    ]
    assert protected["commits"][0]["url"].endswith("/commits/abc")
    assert protected["repositories"][0]["avatar"].endswith("/avatar.png?s=64")


@pytest.mark.anyio
async def test_personal_path_of_an_unknown_owner_is_scrubbed_too() -> None:
    protected = await _through_middleware(_parsed())

    serialized = json.dumps(protected).casefold()
    assert _OTHER not in serialized
    second = protected["pullRequests"][1]
    assert "/users/pid:v1:" in second["url"]
    assert second["url"].endswith("/repos/lib/pull-requests/2")


@pytest.mark.parametrize("mode", [PrivacyMode.PSEUDONYMIZE, PrivacyMode.ANONYMIZE])
def test_both_modes_leave_no_login_in_dev_info_urls(mode: PrivacyMode) -> None:
    result = _transform(_parsed(), _TOOL, mode=mode)

    serialized = json.dumps(result).casefold()
    assert _OWNER not in serialized
    assert _OTHER not in serialized


def test_regular_repository_urls_are_untouched() -> None:
    value = {
        "issue_key": "T-1",
        "pullRequests": [
            {
                "id": "1",
                "name": "PR",
                "url": "https://git.example/projects/PROJ/repos/app/pull-requests/1",
                "repositoryUrl": "https://git.example/projects/PROJ/repos/app",
                "author": "someone",
            }
        ],
        "branches": [
            {"name": "f", "url": "https://git.example/projects/PROJ/repos/app"}
        ],
        "commits": [],
        "repositories": [],
    }

    result = _transform(value, _TOOL)

    assert result["pullRequests"][0]["url"] == value["pullRequests"][0]["url"]
    assert (
        result["pullRequests"][0]["repositoryUrl"]
        == value["pullRequests"][0]["repositoryUrl"]
    )
    assert result["branches"] == value["branches"]


@pytest.mark.parametrize("field", ["committer", "contributor", "merged_by", "owner"])
def test_name_and_avatar_object_is_a_user_under_any_field_name(field: str) -> None:
    value = {
        field: {"name": _OWNER, "avatar": f"https://git.example/users/{_OWNER}/a.png"}
    }

    result = _transform(value)

    assert _OWNER not in json.dumps(result)
    assert result[field]["name"].startswith("pid:v1:")
    assert result[field]["avatar"] is None


def test_name_and_avatar_objects_in_lists_are_users() -> None:
    value = {
        "contributors": [
            {"name": _OWNER, "gravatar": f"https://gravatar.example/{_OWNER}"},
            {"name": _OTHER, "photo": "x"},
        ]
    }

    result = _transform(value)

    assert _OWNER not in json.dumps(result)
    assert _OTHER not in json.dumps(result)


def test_non_user_shapes_with_name_and_icon_or_avatar_stay() -> None:
    value = {
        "status": {"name": "Open", "iconUrl": "https://jira.example/open.png"},
        "project": {"name": "Proj", "avatar": "https://jira.example/p.png"},
        "repositories": [
            {"name": "app", "url": "https://git.example/r", "avatar": "https://x/a"}
        ],
    }

    assert _transform(value) == value


def test_short_known_names_do_not_mangle_host_and_path() -> None:
    value = {
        "pullRequests": [
            {
                "url": "https://git.dev.example/projects/PRJ/repos/dev/pull-requests/1",
                "repositoryUrl": "https://git.dev.example/projects/PRJ/repos/dev",
                "author": "dev-x",
                "repository": "dev",
                "reviewers": ["pr", "repo", "gi"],
            }
        ],
        "branches": [],
        "commits": [],
        "repositories": [],
    }

    result = _transform(value, _TOOL)["pullRequests"][0]

    assert result["url"] == value["pullRequests"][0]["url"]
    assert result["repositoryUrl"] == value["pullRequests"][0]["repositoryUrl"]
    assert result["repository"] == "dev"


def test_known_author_as_whole_path_segment_is_still_scrubbed() -> None:
    value = {
        "pullRequests": [
            {
                "url": "https://bitbucket.org/canaryowner/app/pull-requests/1",
                "repository": "canaryowner/app",
                "author": "canaryowner",
                "reviewers": [],
            }
        ],
        "branches": [],
        "commits": [],
        "repositories": [],
    }

    result = _transform(value, _TOOL)["pullRequests"][0]

    assert _OWNER not in json.dumps(result)
    assert result["url"].endswith("/app/pull-requests/1")
    assert result["repository"].endswith("/app")


def test_dev_info_lists_inside_a_wrapper_are_scrubbed() -> None:
    value = {
        "results": [
            {
                "pullRequests": [
                    {
                        "url": f"https://h.example/users/{_OTHER}/repos/r/pull-requests/1",
                        "author": "someone",
                    }
                ]
            }
        ]
    }

    assert _OTHER not in json.dumps(_transform(value, _TOOL))
