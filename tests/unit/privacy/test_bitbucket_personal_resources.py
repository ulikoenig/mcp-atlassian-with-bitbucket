"""Personal Bitbucket projects and workspaces must not name their owner.

A Server/DC personal project (key ``~LOGIN``, name = display name) and a Cloud
personal workspace (name, slug, uuid) identify a real person. The identifiers
sit on the project, on the enclosing repository and pull-request objects (clone
and browse URLs) and, on Cloud, on workspace-membership links. Every one of
them has to be replaced, in any letter case, next to the pseudonymized owner.
"""

import json
from datetime import datetime, timezone
from typing import Any

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import BitbucketClient
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    BitbucketIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    reset_identity_privacy_runtime,
)

_NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
_HOST = "https://bitbucket.example"
_CANARIES = (
    "human01",
    "canary",
    "janedoe",
    "jane-ws",
    "11111111-2222",
    "557058",
)


def _config(mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=mode,
        policy=IdentityPolicy.from_mapping(
            {
                "human_username_max_length": 8,
                "internal_logins": ["human01"],
            }
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _transform(value: Any, tool_name: str = "bitbucket_get_repository") -> Any:
    adapter = BitbucketIdentityAdapter(
        _config(),
        instance=_HOST,
        clock=lambda: _NOW,
    )
    return adapter.transform(
        tool_name=tool_name,
        policy=ToolResponsePolicy(
            service=ToolService.BITBUCKET,
            category=ResponseCategory.STRUCTURED,
        ),
        value=value,
        current_identity=None,
    )


def _assert_clean(value: Any) -> None:
    text = json.dumps(value, ensure_ascii=False).casefold()
    for canary in _CANARIES:
        assert canary not in text, canary


def _dc_owner() -> dict[str, Any]:
    return {
        "id": 42,
        "name": "human01",
        "slug": "human01",
        "displayName": "CANARY DC HUMAN",
        "emailAddress": "canary@example.test",
        "active": True,
        "type": "NORMAL",
        "links": {"self": [{"href": f"{_HOST}/users/human01"}]},
    }


def _dc_personal_project(*, owner: bool = True) -> dict[str, Any]:
    project: dict[str, Any] = {
        "key": "~HUMAN01",
        "id": 7,
        "name": "CANARY DC HUMAN",
        "type": "PERSONAL",
        "links": {"self": [{"href": f"{_HOST}/users/human01"}]},
    }
    if owner:
        project["owner"] = _dc_owner()
    return project


def _dc_repository(
    slug: str = "repo", *, project: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "slug": slug,
        "id": 11,
        "name": slug,
        "scmId": "git",
        "state": "AVAILABLE",
        "forkable": True,
        "project": project if project is not None else _dc_personal_project(),
        "public": False,
        "links": {
            "clone": [
                {
                    "href": f"ssh://git@bitbucket.example:7999/~human01/{slug}.git",
                    "name": "ssh",
                },
                {"href": f"{_HOST}/scm/~HUMAN01/{slug}.git", "name": "http"},
            ],
            "self": [{"href": f"{_HOST}/users/human01/repos/{slug}/browse"}],
        },
    }


def _dc_shared_repository() -> dict[str, Any]:
    return {
        "slug": "upstream",
        "id": 3,
        "name": "upstream",
        "project": {"key": "PROJ", "id": 1, "name": "Shared Project"},
        "links": {
            "clone": [{"href": f"{_HOST}/scm/proj/upstream.git", "name": "http"}],
            "self": [{"href": f"{_HOST}/projects/PROJ/repos/upstream/browse"}],
        },
    }


def _cloud_owner() -> dict[str, Any]:
    uuid = "{11111111-2222-3333-4444-555555555555}"
    encoded = "%7B11111111-2222-3333-4444-555555555555%7D"
    return {
        "type": "user",
        "uuid": uuid,
        "account_id": "557058:canary-account",
        "nickname": "janedoe",
        "display_name": "Jane Canary",
        "links": {
            "self": {"href": f"https://api.bitbucket.org/2.0/users/{encoded}"},
            "html": {"href": f"https://bitbucket.org/{encoded}/"},
            "avatar": {
                "href": "https://avatar.example/557058:canary-account/avatar.png"
            },
        },
    }


def _cloud_workspace() -> dict[str, Any]:
    return {
        "type": "workspace",
        "uuid": "{99999999-8888-7777-6666-555555555555}",
        "name": "Jane Canary",
        "slug": "jane-ws",
        "links": {
            "self": {"href": "https://api.bitbucket.org/2.0/workspaces/jane-ws"},
            "html": {"href": "https://bitbucket.org/jane-ws/"},
        },
    }


def test_dc_get_repository_hides_personal_project_identity() -> None:
    result = _transform(_dc_repository())

    _assert_clean(result)
    project = result["project"]
    assert project["key"].startswith("~pid:v1:")
    assert project["name"] != "CANARY DC HUMAN"
    assert project["owner"]["name"].startswith("pid:v1:")
    assert project["key"] == f"~{project['owner']['name']}"
    assert result["slug"] == "repo"
    assert "/repo.git" in result["links"]["clone"][0]["href"]


def test_dc_list_repositories_and_search_hits_hide_personal_project() -> None:
    page = {
        "size": 2,
        "values": [_dc_repository("one"), _dc_repository("two")],
    }
    result = _transform(page, "bitbucket_list_repositories")

    _assert_clean(result)
    assert [item["slug"] for item in result["values"]] == ["one", "two"]


def test_dc_list_forks_hides_personal_project() -> None:
    result = _transform(
        {"values": [_dc_repository("fork")]},
        "bitbucket_list_forks",
    )

    _assert_clean(result)


def test_dc_fork_sourced_pull_request_hides_personal_project() -> None:
    pull_request = {
        "id": 7,
        "title": "Add feature",
        "author": {"user": _dc_owner(), "role": "AUTHOR"},
        "fromRef": {
            "id": "refs/heads/feature",
            "displayId": "feature",
            "repository": _dc_repository("fork"),
        },
        "toRef": {
            "id": "refs/heads/main",
            "displayId": "main",
            "repository": _dc_shared_repository(),
        },
        "links": {
            "self": [{"href": f"{_HOST}/projects/PROJ/repos/upstream/pull-requests/7"}]
        },
    }

    result = _transform(pull_request, "bitbucket_get_pull_request")

    _assert_clean(result)
    # The shared target repository is not personal and stays readable.
    assert result["toRef"]["repository"]["project"]["name"] == "Shared Project"
    assert result["links"]["self"][0]["href"].endswith("/upstream/pull-requests/7")
    assert result["toRef"]["repository"]["links"]["clone"][0]["href"].endswith(
        "/scm/proj/upstream.git"
    )


def test_dc_pull_request_inside_personal_repository_hides_self_link() -> None:
    pull_request = {
        "id": 8,
        "title": "Own work",
        "fromRef": {"displayId": "a", "repository": _dc_repository("repo")},
        "toRef": {"displayId": "main", "repository": _dc_repository("repo")},
        "links": {
            "self": [{"href": f"{_HOST}/users/human01/repos/repo/pull-requests/8"}]
        },
    }

    result = _transform(pull_request, "bitbucket_get_pull_request")

    _assert_clean(result)
    assert result["links"]["self"][0]["href"].endswith("/repos/repo/pull-requests/8")


def test_dc_personal_project_without_owner_object_is_hidden() -> None:
    with_owner = _transform(_dc_repository())
    without_owner = _transform(
        _dc_repository(project=_dc_personal_project(owner=False))
    )

    _assert_clean(without_owner)
    assert without_owner["project"]["key"] == with_owner["project"]["key"]


def test_dc_percent_encoded_key_and_name_are_hidden() -> None:
    repository = _dc_repository()
    repository["links"]["self"] = [
        {
            "href": (
                f"{_HOST}/projects/%7EHuman01/repos/repo/browse"
                "?owner=CANARY%20DC%20HUMAN"
            )
        }
    ]

    result = _transform(repository)

    _assert_clean(result)


def test_dc_shared_project_is_unchanged() -> None:
    repository = _dc_shared_repository()

    assert _transform(repository) == repository


def test_dc_token_inside_longer_word_is_not_rewritten() -> None:
    repository = _dc_repository()
    repository["links"]["self"] = [
        {"href": f"{_HOST}/projects/PROJ/repos/human0100/browse"}
    ]

    result = _transform(repository)

    assert result["links"]["self"][0]["href"].endswith("/repos/human0100/browse")


def test_cloud_personal_workspace_of_repository_owner_is_hidden() -> None:
    repository = {
        "type": "repository",
        "name": "repo",
        "slug": "repo",
        "full_name": "jane-ws/repo",
        "owner": _cloud_owner(),
        "workspace": _cloud_workspace(),
        "links": {
            "self": {"href": "https://api.bitbucket.org/2.0/repositories/jane-ws/repo"},
            "html": {"href": "https://bitbucket.org/jane-ws/repo"},
            "clone": [{"href": "git@bitbucket.org:jane-ws/repo.git", "name": "ssh"}],
        },
    }

    result = _transform(repository)

    _assert_clean(result)
    assert result["workspace"]["type"] == "workspace"
    assert result["slug"] == "repo"


def test_cloud_workspace_members_hide_uuids_in_membership_links() -> None:
    member = _cloud_owner()
    membership = {
        "type": "workspace_membership",
        "user": member,
        "workspace": {
            "type": "workspace",
            "uuid": "{aaaaaaaa-0000-0000-0000-000000000000}",
            "name": "Acme Team",
            "slug": "acme",
        },
        "links": {
            "self": {
                "href": (
                    "https://api.bitbucket.org/2.0/workspaces/acme/members/"
                    "%7B11111111-2222-3333-4444-555555555555%7D"
                )
            }
        },
    }

    result = _transform({"values": [membership]}, "bitbucket_list_workspace_members")

    _assert_clean(result)
    # A team workspace is not personal and keeps its slug.
    assert result["values"][0]["workspace"]["slug"] == "acme"
    assert result["values"][0]["workspace"]["name"] == "Acme Team"


def test_cloud_personal_workspace_matching_a_user_login_is_hidden() -> None:
    owner = _cloud_owner()
    owner["nickname"] = "jane-ws"
    payload = {
        "values": [
            {
                "type": "workspace_membership",
                "user": owner,
                "workspace": _cloud_workspace(),
            }
        ]
    }

    result = _transform(payload, "bitbucket_list_workspace_members")

    _assert_clean(result)


@pytest.mark.anyio
async def test_dc_search_hit_personal_project_is_hidden_in_both_channels() -> None:
    server = FastMCP("personal-project")
    install_identity_privacy(server, config=_config())
    hits = [
        {
            "file": "src/app.ts",
            "hitContexts": [{"lines": [{"line": 1, "text": "code"}]}],
            "repository": _dc_repository(),
        }
    ]

    @server.tool(name="bitbucket_search_code")
    async def tool() -> str:
        return json.dumps(hits, indent=2, ensure_ascii=False)

    result = await server.call_tool("bitbucket_search_code", {})

    assert result.structured_content is not None
    _assert_clean(result.content[0].text)
    _assert_clean(result.structured_content["result"])


@pytest.mark.parametrize(
    ("mode", "login"),
    [(PrivacyMode.ANONYMIZE, "human"), (PrivacyMode.PSEUDONYMIZE, "pid")],
)
def test_replacement_is_not_replaced_a_second_time(
    mode: PrivacyMode, login: str
) -> None:
    owner = {**_dc_owner(), "name": login, "slug": login, "displayName": "U"}
    project = {
        "key": f"~{login}",
        "name": "U",
        "type": "PERSONAL",
        "owner": owner,
        "links": {"self": [{"href": f"{_HOST}/users/{login}"}]},
    }
    adapter = BitbucketIdentityAdapter(
        _config(mode), instance=_HOST, clock=lambda: _NOW
    )

    result = adapter.transform(
        tool_name="bitbucket_get_repository",
        policy=ToolResponsePolicy(
            service=ToolService.BITBUCKET,
            category=ResponseCategory.STRUCTURED,
        ),
        value={"slug": "r", "project": project},
        current_identity=None,
    )

    protected = result["project"]["owner"]["name"]
    assert result["project"]["key"] == f"~{protected}"
    assert result["project"]["links"]["self"][0]["href"] == f"{_HOST}/users/{protected}"


def test_cloud_owner_without_workspace_object_hides_workspace_slug() -> None:
    repository = {
        "type": "repository",
        "slug": "repo",
        "full_name": "jane-ws/repo",
        "owner": _cloud_owner(),
        "links": {
            "html": {"href": "https://bitbucket.org/jane-ws/repo"},
            "clone": [{"href": "git@bitbucket.org:jane-ws/repo.git"}],
        },
    }

    result = _transform(repository)

    _assert_clean(result)
    assert result["full_name"].endswith("/repo")


def _dc_pull_request_for_compact(
    owner_key: str, *, author: dict[str, Any] | None, inside: bool
) -> dict[str, Any]:
    """A Server/DC pull request from a personal fork or inside a personal repo."""
    login = owner_key[1:] if owner_key.startswith("~") else owner_key[3:]
    personal = {
        "slug": "fork",
        "project": {"key": owner_key, "type": "PERSONAL", "name": "CANARY"},
        "links": {"self": [{"href": f"{_HOST}/users/{login}/repos/fork/browse"}]},
    }
    target = personal if inside else _dc_shared_repository()
    self_href = (
        f"{_HOST}/users/{login.lower()}/repos/fork/pull-requests/9"
        if inside
        else f"{_HOST}/projects/PROJ/repos/upstream/pull-requests/9"
    )
    pull_request: dict[str, Any] = {
        "id": 9,
        "title": "Change",
        "state": "OPEN",
        "fromRef": {"displayId": "feature", "repository": personal},
        "toRef": {"displayId": "main", "repository": target},
        "links": {"self": [{"href": self_href}]},
    }
    if author is not None:
        pull_request["author"] = {"user": author, "role": "AUTHOR"}
    return pull_request


def _compact(pull_request: dict[str, Any], *, list_row: bool) -> dict[str, Any]:
    token = begin_identity_privacy_runtime()
    try:
        return BitbucketClient._compact_pull_request(pull_request, list_row=list_row)
    finally:
        reset_identity_privacy_runtime(token)


_OTHER_AUTHOR = {"id": 5, "name": "dev02", "slug": "dev02", "displayName": "Dev"}


@pytest.mark.parametrize("list_row", [True, False])
@pytest.mark.parametrize("inside", [True, False])
@pytest.mark.parametrize("owner_key", ["~HUMAN01", "~human01", "%7EHUMAN01"])
@pytest.mark.parametrize("author", ["owner", "other", "none"])
def test_dc_compact_pull_request_hides_personal_project_login(
    *, list_row: bool, inside: bool, owner_key: str, author: str
) -> None:
    author_user = {"owner": _dc_owner(), "other": _OTHER_AUTHOR, "none": None}[author]
    compact = _compact(
        _dc_pull_request_for_compact(owner_key, author=author_user, inside=inside),
        list_row=list_row,
    )
    # The compact form flattens the personal project to a bare string.
    assert compact["source"]["repo"] == f"{owner_key}/fork"

    result = _transform(compact, "bitbucket_get_pull_request")

    _assert_clean(result)
    assert result["source"]["repo"].endswith("/fork")
    prefix = "~" if owner_key.startswith("~") else owner_key[:3]
    assert result["source"]["repo"].startswith(prefix)
    if author == "owner":
        # The same person gets the same pseudonym as the author.
        protected = result["author"]["name"]
        assert result["source"]["repo"] == f"{prefix}{protected}/fork"
    if inside:
        assert result["destination"]["repo"] == result["source"]["repo"]
        assert result["links"]["html"].endswith("/repos/fork/pull-requests/9")
    else:
        assert result["destination"]["repo"] == "PROJ/upstream"
        assert result["links"]["html"] == (
            f"{_HOST}/projects/PROJ/repos/upstream/pull-requests/9"
        )


def test_dc_compact_pull_request_hides_an_unknown_personal_login() -> None:
    compact = _compact(
        _dc_pull_request_for_compact("~JANEDOE", author=None, inside=True),
        list_row=True,
    )

    result = _transform(compact, "bitbucket_list_pull_requests")

    _assert_clean(result)
    assert result["source"]["repo"].startswith("~")


# --- the caller addresses a personal project or workspace by its owner -------


def _cloud_personal_repository() -> dict[str, Any]:
    return {
        "type": "repository",
        "name": "repo",
        "slug": "repo",
        "full_name": "jane-ws/repo",
        "owner": _cloud_owner(),
        "workspace": _cloud_workspace(),
        "links": {"html": {"href": "https://bitbucket.org/jane-ws/repo"}},
    }


def _cloud_team_repository() -> dict[str, Any]:
    return {
        "type": "repository",
        "name": "repo",
        "slug": "repo",
        "full_name": "team-ws/repo",
        "owner": {
            "type": "team",
            "username": "team-ws",
            "display_name": "Team",
            "uuid": "{aaaaaaaa-0000-0000-0000-000000000001}",
        },
        "workspace": {
            "type": "workspace",
            "slug": "team-ws",
            "uuid": "{aaaaaaaa-0000-0000-0000-000000000002}",
            "name": "Team",
        },
        "links": {"html": {"href": "https://bitbucket.org/team-ws/repo"}},
    }


def _addressing_server(payload: Any, calls: list[dict[str, Any]]) -> FastMCP:
    server = FastMCP("personal-addressing")
    install_identity_privacy(server, config=_config())

    @server.tool(name="bitbucket_list_repositories")
    async def list_repositories(
        workspace: str | None = None,
        project_key: str | None = None,
        query: str | None = None,
    ) -> str:
        calls.append({"workspace": workspace, "project_key": project_key})
        return json.dumps(payload)

    @server.tool(name="bitbucket_search_code")
    async def search_code(
        query: str, repo_slug: str | None = None, project_key: str | None = None
    ) -> str:
        calls.append({"query": query})
        return json.dumps(payload)

    @server.tool(name="bitbucket_fork_repository")
    async def fork_repository(
        repo_slug: str,
        project_key: str | None = None,
        target_project_key: str | None = None,
    ) -> str:
        calls.append({"repo_slug": repo_slug})
        return json.dumps(payload)

    return server


@pytest.mark.security_regression
@pytest.mark.anyio
@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("bitbucket_list_repositories", {"project_key": "~HUMAN01"}),
        ("bitbucket_list_repositories", {"project_key": "~human01"}),
        ("bitbucket_list_repositories", {"project_key": " %7Ehuman01"}),
        ("bitbucket_list_repositories", {"project_key": "%257ehuman01"}),
        ("bitbucket_list_repositories", {"workspace": "~human01"}),
        ("bitbucket_search_code", {"query": "foo project:~human01"}),
        ("bitbucket_search_code", {"query": 'foo PROJECT: "~human01"'}),
        ("bitbucket_search_code", {"query": "foo repo:~human01/repo"}),
        ("bitbucket_search_code", {"query": "foo repo:%7Ehuman01/repo"}),
        ("bitbucket_search_code", {"query": "x", "repo_slug": "~human01/repo"}),
        ("bitbucket_fork_repository", {"repo_slug": "r", "project_key": "~a"}),
        (
            "bitbucket_fork_repository",
            {"repo_slug": "r", "target_project_key": "~human01"},
        ),
    ],
)
async def test_personal_project_key_is_refused_before_the_request(
    tool: str, arguments: dict[str, Any]
) -> None:
    from fastmcp.exceptions import ToolError

    calls: list[dict[str, Any]] = []
    server = _addressing_server([_dc_repository()], calls)

    with pytest.raises(ToolError, match="personal projects"):
        await server.call_tool(tool, arguments)

    assert calls == []


@pytest.mark.security_regression
@pytest.mark.anyio
@pytest.mark.parametrize(
    "workspace",
    [
        "jane-ws",
        "JANE-WS",
        "jane%2Dws",
        "{99999999-8888-7777-6666-555555555555}",
        "%7B11111111-2222-3333-4444-555555555555%7D",
    ],
)
async def test_cloud_personal_workspace_named_by_the_caller_is_withheld(
    workspace: str,
) -> None:
    from fastmcp.exceptions import ToolError

    calls: list[dict[str, Any]] = []
    server = _addressing_server([_cloud_personal_repository()], calls)

    with pytest.raises(ToolError, match="personal workspace") as raised:
        await server.call_tool("bitbucket_list_repositories", {"workspace": workspace})

    assert "pid:" not in str(raised.value)
    assert len(calls) == 1


@pytest.mark.security_regression
@pytest.mark.anyio
async def test_cloud_answer_without_owner_is_withheld_when_a_nickname_names_it() -> (
    None
):
    # A branch answer carries its repository without owner; the workspace is
    # recognised as personal only through a user whose nickname is the slug.
    server = FastMCP("personal-addressing-branches")
    install_identity_privacy(server, config=_config())
    branch = {
        "type": "branch",
        "name": "main",
        "target": {
            "type": "commit",
            "hash": "abc123",
            "author": {
                "type": "author",
                "raw": "Jane Doe <jane@example.invalid>",
                "user": {
                    "type": "user",
                    "nickname": "jane-ws",
                    "display_name": "Jane Doe",
                    "uuid": "{11111111-2222-3333-4444-555555555555}",
                    "account_id": "557058:canary",
                },
            },
            "repository": {
                "type": "repository",
                "name": "repo",
                "full_name": "jane-ws/repo",
            },
        },
    }

    @server.tool(name="bitbucket_list_branches")
    async def list_branches(workspace: str, repo_slug: str) -> str:
        return json.dumps({"values": [branch]})

    from fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="personal workspace") as raised:
        await server.call_tool(
            "bitbucket_list_branches", {"workspace": "jane-ws", "repo_slug": "repo"}
        )

    assert "pid:" not in str(raised.value)


@pytest.mark.anyio
async def test_team_and_shared_addressing_is_unchanged() -> None:
    calls: list[dict[str, Any]] = []
    team = _addressing_server([_cloud_team_repository()], calls)
    result = await team.call_tool(
        "bitbucket_list_repositories", {"workspace": "team-ws"}
    )
    assert result.structured_content is not None

    shared = _addressing_server([_dc_shared_repository()], calls)
    result = await shared.call_tool(
        "bitbucket_list_repositories", {"project_key": "PROJ"}
    )
    assert "Shared Project" in result.content[0].text

    # A personal repository found without naming its owner stays protected.
    found = _addressing_server([_dc_repository()], calls)
    result = await found.call_tool("bitbucket_search_code", {"query": "code"})
    _assert_clean(result.content[0].text)
