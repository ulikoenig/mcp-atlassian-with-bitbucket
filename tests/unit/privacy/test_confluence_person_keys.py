"""Confluence person keys beyond the first account-ID keys.

Responses name people by bare strings under many more keys (``userId``,
``assigneeId``, ``lastModifiedBy``, ``createdBy`` as a string), in lists
(``accountIds``, ``userKeys``, ``principals``), as objects under ``creator``
or ``owner`` and, rarely, as numbers or nested objects under an ID key. The
service-account exception needs a login read from a structured user object, so
it never reaches a bare string, and a bare string gets no human/service verdict
by its length.
"""

import json
from datetime import datetime, timezone
from typing import Any

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    ConfluenceIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
    install_identity_privacy,
)

_NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
_CANARY = "CANARY-PERSON-0123456789"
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


def _transform(value: Any, mode: PrivacyMode = PrivacyMode.PSEUDONYMIZE) -> Any:
    return ConfluenceIdentityAdapter(
        _config(mode),
        instance="https://confluence.example",
        clock=lambda: _NOW,
    ).transform(
        tool_name="confluence_get_page",
        policy=ToolResponsePolicy(
            service=ToolService.CONFLUENCE,
            category=ResponseCategory.STRUCTURED,
        ),
        value=value,
        current_identity=None,
    )


@pytest.mark.parametrize(
    "key",
    [
        "userId",
        "assigneeId",
        "reporterId",
        "lastModifiedById",
        "created_by_id",
        "lastModifiedBy",
        "createdBy",
        "modifiedBy",
        "updatedBy",
        "resolvedBy",
        "creator",
        "owner",
        "lastOwner",
        "assignee",
    ],
)
def test_bare_string_under_a_person_key_is_protected(key: str) -> None:
    result = _transform({"id": "1", "title": "Page", key: _CANARY})

    assert _CANARY not in json.dumps(result)
    assert result[key].startswith("pid:v1:")
    assert result["title"] == "Page"


@pytest.mark.parametrize("key", ["accountIds", "userKeys", "userIds", "watchers"])
def test_list_of_bare_ids_is_protected(key: str) -> None:
    result = _transform({key: [_CANARY, _CANARY + "-2"]})

    assert "CANARY" not in json.dumps(result)
    assert all(item.startswith("pid:v1:") for item in result[key])


def test_principals_list_hides_user_ids_but_not_group_ids() -> None:
    result = _transform(
        {
            "principals": [
                {"type": "user", "id": _CANARY},
                {"type": "group", "id": "group-id-stays-readable"},
            ]
        }
    )

    assert _CANARY not in json.dumps(result)
    assert result["principals"][0]["id"].startswith("pid:v1:")
    assert result["principals"][1]["id"] == "group-id-stays-readable"


@pytest.mark.parametrize("key", ["creator", "owner", "lastOwner", "lastModifier"])
def test_object_under_a_person_key_is_a_user(key: str) -> None:
    result = _transform({key: {"name": "bob01", "type": "known"}})

    assert "bob01" not in json.dumps(result)
    assert result[key]["name"].startswith("pid:v1:")


@pytest.mark.parametrize(
    "value",
    [
        1234567890123,
        [_CANARY, 98765432101234],
        {"accountId": _CANARY},
        {"accountId": _CANARY, "type": "known"},
    ],
)
def test_non_string_value_under_an_id_key_does_not_pass(value: Any) -> None:
    result = _transform({"authorId": value, "version": {"authorId": value}})

    serialized = json.dumps(result)
    assert _CANARY not in serialized
    assert "1234567890123" not in serialized
    assert "98765432101234" not in serialized


def test_space_or_group_object_under_a_person_key_is_no_user() -> None:
    value = {
        "owner": {"type": "space", "key": "DOCS"},
        "creator": {"type": "group", "id": "group-id-stays-readable"},
    }

    assert _transform(value) == value


def test_booleans_and_null_under_an_id_key_stay() -> None:
    result = _transform({"authorId": None, "ownerId": True})

    assert result == {"authorId": None, "ownerId": True}


def test_service_user_keeps_its_login_but_not_a_further_person_scalar() -> None:
    result = _transform(
        {
            "author": {
                "username": _SERVICE,
                "displayName": "Service Account",
                "userId": _CANARY,
                "lastModifiedBy": _CANARY,
                "type": "known",
            }
        }
    )

    author = result["author"]
    assert author["username"] == _SERVICE
    assert _CANARY not in json.dumps(result)
    assert author["type"] == "known"


@pytest.mark.parametrize(
    "payload",
    [
        {"users": [_SERVICE]},
        {"members": [_SERVICE]},
        {"authorId": _SERVICE},
        {"lastModifiedBy": _SERVICE},
        {"accountIds": [_SERVICE]},
    ],
)
def test_service_exception_never_reaches_a_bare_string(payload: dict[str, Any]) -> None:
    result = _transform(payload)

    assert _SERVICE not in json.dumps(result)


def test_bare_string_gets_no_actor_type_by_length() -> None:
    result = _transform(
        {"users": [_SERVICE, "human01"], "authorId": _SERVICE},
        PrivacyMode.ANONYMIZE,
    )

    assert result["users"] == [
        "anon:confluence:user:internal:unknown",
        "anon:confluence:user:internal:unknown",
    ]
    assert result["authorId"] == "anon:confluence:user:unknown:unknown"


@pytest.mark.anyio
async def test_real_tool_boundary_protects_service_looking_bare_strings() -> None:
    server = FastMCP("person-keys")
    install_identity_privacy(server, config=_config())

    @server.tool(name="confluence_get_page")
    async def get_page() -> dict[str, Any]:
        return {
            "id": "1",
            "users": [_SERVICE],
            "watchers": [_SERVICE],
            "lastModifiedBy": _SERVICE,
            "userId": _CANARY,
            "principals": [{"type": "user", "id": _CANARY}],
        }

    result = await server.call_tool("confluence_get_page", {})

    assert result.structured_content is not None
    serialized = json.dumps(result.structured_content)
    assert _SERVICE not in serialized
    assert _CANARY not in serialized
    assert _SERVICE not in result.content[0].text
    assert _CANARY not in result.content[0].text
