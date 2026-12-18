"""Cloud repository stubs without owner, identity lists and bare strings.

A fork source in a pull request, the repository of a pipeline or a webhook
carry ``full_name`` and links but no ``owner``. Their workspace is hidden when
the response names the same person elsewhere or the policy knows the login.
Lists of identity strings under ``tagger`` or ``author`` are protected like the
reviewer lists, and a bare string never gets the service-account exception or
a human/service label from its length.
"""

import json
from datetime import datetime, timezone
from typing import Any

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    BitbucketIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.current_user import (
    CurrentIdentity,
)

_NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
_SERVICE = "service-account"


def _config(mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE) -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=mode,
        policy=IdentityPolicy.from_mapping(
            {
                "human_username_max_length": 8,
                "expose_service_display_name_and_login": True,
                "internal_logins": ["human01", _SERVICE],
            }
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _transform(
    value: Any,
    *,
    mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE,
    current: CurrentIdentity | None = None,
    tool_name: str = "bitbucket_get_pull_request",
) -> Any:
    return BitbucketIdentityAdapter(
        _config(mode),
        instance="https://bitbucket.example",
        clock=lambda: _NOW,
    ).transform(
        tool_name=tool_name,
        policy=ToolResponsePolicy(
            service=ToolService.BITBUCKET,
            category=ResponseCategory.STRUCTURED,
        ),
        value=value,
        current_identity=current,
    )


def _stub(workspace: str) -> dict[str, Any]:
    return {
        "type": "repository",
        "name": "repo",
        "full_name": f"{workspace}/repo",
        "uuid": "{aaaaaaaa-0000-0000-0000-000000000001}",
        "links": {
            "self": {
                "href": f"https://api.bitbucket.org/2.0/repositories/{workspace}/repo"
            },
            "html": {"href": f"https://bitbucket.org/{workspace}/repo"},
        },
    }


def _author(nickname: str) -> dict[str, Any]:
    return {
        "type": "user",
        "display_name": "Canary Person",
        "nickname": nickname,
        "account_id": "557058:canary-account",
        "uuid": "{bbbbbbbb-0000-0000-0000-000000000002}",
    }


def test_stub_workspace_named_by_another_object_is_hidden() -> None:
    pull_request = {
        "author": _author("janedoe"),
        "source": {"repository": _stub("janedoe")},
    }

    result = _transform(pull_request)

    text = json.dumps(result).casefold()
    assert "janedoe" not in text
    assert result["source"]["repository"]["full_name"].endswith("/repo")
    assert result["source"]["repository"]["links"]["html"]["href"].endswith("/repo")


def test_stub_visited_before_the_person_is_hidden_too() -> None:
    pull_request = {
        "source": {"repository": _stub("janedoe")},
        "author": _author("janedoe"),
    }

    assert "janedoe" not in json.dumps(_transform(pull_request)).casefold()


def test_stub_workspace_known_to_the_policy_is_hidden_alone() -> None:
    result = _transform({"source": {"repository": _stub("human01")}})

    assert "human01" not in json.dumps(result).casefold()
    assert result["source"]["repository"]["full_name"].endswith("/repo")


def test_team_workspace_stub_stays_readable() -> None:
    result = _transform(
        {"author": _author("janedoe"), "source": {"repository": _stub("acme")}}
    )

    repository = result["source"]["repository"]
    assert repository["full_name"] == "acme/repo"
    assert repository["links"]["html"]["href"] == "https://bitbucket.org/acme/repo"


def test_service_looking_stub_workspace_of_the_policy_is_hidden_too() -> None:
    """A bare workspace name is no login read from an account object."""
    result = _transform({"source": {"repository": _stub(_SERVICE)}})

    assert _SERVICE not in json.dumps(result)
    assert result["source"]["repository"]["full_name"].endswith("/repo")


def _owned_repository(owner: dict[str, Any], workspace: str) -> dict[str, Any]:
    return {**_stub(workspace), "owner": owner}


@pytest.mark.parametrize(
    ("current", "is_you"),
    [
        # The account id names the caller; a nickname anyone can choose
        # does not.
        ("557058:canary-account", True),
        ("human01", False),
    ],
)
def test_repository_of_the_current_user_hides_the_workspace(
    current: str, is_you: bool
) -> None:
    owner = {
        "type": "user",
        "display_name": "Canary Person",
        "nickname": "human01",
        "account_id": "557058:canary-account",
    }

    result = _transform(
        {"repository": _owned_repository(owner, "human01")},
        current=CurrentIdentity.from_values(current),
    )

    text = json.dumps(result).casefold()
    assert "human01" not in text
    assert "canary" not in text
    assert (result["repository"]["owner"]["display_name"] == "You") is is_you


def test_repository_of_a_service_account_owner_stays_readable() -> None:
    owner = {
        "type": "team",
        "username": _SERVICE,
        "display_name": "Service Account",
        "uuid": "{cccccccc-0000-0000-0000-000000000003}",
    }

    result = _transform({"repository": _owned_repository(owner, _SERVICE)})

    repository = result["repository"]
    assert repository["owner"]["username"] == _SERVICE
    assert repository["full_name"] == f"{_SERVICE}/repo"
    assert repository["links"]["html"]["href"].endswith(f"/{_SERVICE}/repo")


@pytest.mark.parametrize("key", ["tagger", "author", "committer"])
def test_list_of_identity_strings_is_protected(key: str) -> None:
    result = _transform({key: ["Jane Doe <jane@example.test>", _SERVICE]})

    text = json.dumps(result)
    assert "Jane" not in text
    assert "jane@example" not in text
    assert _SERVICE not in text
    assert all(item.startswith("pid:v1:") for item in result[key])


def test_list_under_an_identity_key_keeps_objects_protected() -> None:
    result = _transform({"tagger": [_author("janedoe"), "Jane Doe"]})

    assert "janedoe" not in json.dumps(result)
    assert "Jane Doe" not in json.dumps(result)


def test_bare_string_gets_no_actor_type_by_length() -> None:
    result = _transform(
        {"reviewers": [_SERVICE, "human01"], "closed_by": _SERVICE},
        mode=PrivacyMode.ANONYMIZE,
    )

    assert result["reviewers"] == ["anon:bitbucket:user:internal:unknown"] * 2
    assert result["closed_by"] == "anon:bitbucket:user:internal:unknown"


@pytest.mark.anyio
async def test_real_tool_boundary_protects_service_looking_bare_strings() -> None:
    server = FastMCP("bitbucket-bare-strings")
    install_identity_privacy(server, config=_config())

    @server.tool(name="bitbucket_get_pull_request")
    async def get_pull_request() -> dict[str, Any]:
        return {
            "reviewers": [_SERVICE],
            "participants": [_SERVICE],
            "tagger": [_SERVICE],
            "closed_by": _SERVICE,
        }

    result = await server.call_tool("bitbucket_get_pull_request", {})

    assert _SERVICE not in json.dumps(result.structured_content)
    assert _SERVICE not in result.content[0].text


def _compact_pull_request(workspace: str, nickname: str) -> dict[str, Any]:
    """The shape ``compact=true`` yields for a fork-sourced Cloud pull request."""
    return {
        "id": 7,
        "author": _author(nickname),
        "source": {"branch": "f", "repo": f"{workspace}/repo", "commit": "abc"},
        "destination": {"branch": "main", "repo": "acme/repo", "commit": "def"},
        "links": {"html": f"https://bitbucket.org/{workspace}/repo/pull-requests/7"},
    }


def test_compact_pull_request_hides_the_fork_workspace() -> None:
    result = _transform(_compact_pull_request("janedoe", "janedoe"))

    assert "janedoe" not in json.dumps(result).casefold()
    assert result["source"]["repo"].endswith("/repo")


def test_compact_pull_request_hides_a_workspace_known_to_the_policy() -> None:
    result = _transform(_compact_pull_request("human01", "someoneelse"))

    assert "human01" not in json.dumps(result).casefold()


def test_compact_pull_request_keeps_a_team_workspace_readable() -> None:
    result = _transform(_compact_pull_request("acme", "janedoe"))

    assert result["source"]["repo"] == "acme/repo"
    assert result["destination"]["repo"] == "acme/repo"
