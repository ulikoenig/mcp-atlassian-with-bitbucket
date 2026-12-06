"""Cloud account IDs in Confluence permission and attachment responses."""

import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, PropertyMock, patch

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.confluence.attachments import (
    AttachmentsMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.confluence.permissions import (
    PermissionsMixin,
)
from mcp_atlassian_with_bitbucket_and_privacy.confluence.v2_adapter import (
    ConfluenceV2Adapter,
)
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
_USER_ID = "CANARY-USER-ACCOUNT-ID-0123456789"
_OWNER_ID = "CANARY-OWNER-ACCOUNT-ID-012345678"
_LAST_OWNER_ID = "CANARY-LASTOWNER-ACCOUNT-ID-0123"
_AUTHOR_ID = "CANARY-AUTHOR-ACCOUNT-ID-01234567"
_GROUP_ID = "group-id-that-stays-readable"


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping(
            {
                "human_username_max_length": 8,
                "expose_service_display_name_and_login": True,
                "internal_logins": ["human01", "service-account"],
            }
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _transform(value: Any, tool_name: str = "confluence_get_page") -> Any:
    return ConfluenceIdentityAdapter(
        _config(),
        instance="https://confluence.example",
        clock=lambda: _NOW,
    ).transform(
        tool_name=tool_name,
        policy=ToolResponsePolicy(
            service=ToolService.CONFLUENCE,
            category=ResponseCategory.STRUCTURED,
        ),
        value=value,
        current_identity=None,
    )


async def _call(tool_name: str, payload: Any) -> tuple[str, Any]:
    server = FastMCP(f"account-ids-{tool_name}")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return json.dumps(payload)

    result = await server.call_tool(tool_name, {})
    return result.content[0].text, result.structured_content


def _cloud_permissions_mixin(payload: dict[str, Any]) -> Any:
    mixin = MagicMock(spec=PermissionsMixin)
    mixin.confluence = MagicMock()
    mixin.confluence.url = "https://company.atlassian.net/wiki"
    mixin.config = MagicMock()
    mixin.config.auth_type = "basic"
    mixin.config.is_cloud = True
    mixin.config.url = "https://company.atlassian.net"
    mixin._require_cloud_permissions_api = lambda: None
    mixin._permissions_rest_base_url = lambda: "https://company.atlassian.net/wiki"
    response = MagicMock()
    response.json.return_value = payload
    mixin.confluence._session.get.return_value = response
    return mixin


@pytest.mark.anyio
async def test_space_permissions_hide_user_principal_account_ids() -> None:
    mixin = _cloud_permissions_mixin(
        {
            "results": [
                {
                    "id": "1",
                    "principal": {"type": "user", "id": _USER_ID},
                    "operation": {
                        "key": "read",
                        "targetType": "space",
                        "target": "space",
                    },
                },
                {
                    "id": "2",
                    "principal": {"type": "group", "id": _GROUP_ID},
                    "operation": {"key": "read", "targetType": "space"},
                },
                {
                    "id": "3",
                    "principal": {"type": "role", "id": "role-id"},
                    "operation": {"key": "read", "targetType": "space"},
                },
            ]
        }
    )

    result = PermissionsMixin.get_space_permissions(mixin, "98304")
    text, structured = await _call("confluence_get_space_permissions", result)

    assert "CANARY" not in text
    assert "CANARY" not in json.dumps(structured)
    shaped = json.loads(structured["result"])["results"]
    assert shaped[0]["principal"]["type"] == "user"
    assert shaped[0]["principal"]["id"].startswith("pid:v1:")
    assert shaped[1]["principal"] == {"type": "group", "id": _GROUP_ID}
    assert shaped[2]["principal"] == {"type": "role", "id": "role-id"}


def test_user_principal_without_type_is_protected() -> None:
    result = _transform({"principal": {"id": _USER_ID}})

    assert _USER_ID not in json.dumps(result)


def test_same_account_id_gets_the_same_alias_in_every_shape() -> None:
    result = _transform(
        {
            "principal": {"type": "user", "id": _USER_ID},
            "authorId": _USER_ID,
            "author": {"accountId": _USER_ID, "displayName": "CANARY NAME"},
        }
    )

    assert (
        result["principal"]["id"] == result["authorId"] == result["author"]["accountId"]
    )
    assert result["authorId"].startswith("pid:v1:")


@pytest.mark.anyio
async def test_v2_attachment_listing_hides_version_author_id() -> None:
    session = MagicMock()
    response = MagicMock()
    response.json.return_value = {
        "results": [
            {
                "id": "att1",
                "title": "report.pdf",
                "mediaType": "application/pdf",
                "fileSize": 10,
                "version": {
                    "number": 3,
                    "createdAt": "2026-10-05T12:00:00Z",
                    "authorId": _AUTHOR_ID,
                },
                "_links": {"download": "/download/attachments/1/report.pdf"},
            }
        ]
    }
    session.get.return_value = response
    adapter = ConfluenceV2Adapter(session=session, base_url="https://x.test/wiki")
    mixin = AttachmentsMixin.__new__(AttachmentsMixin)

    with patch.object(
        AttachmentsMixin,
        "_v2_adapter",
        new_callable=PropertyMock,
        return_value=adapter,
    ):
        result = mixin.get_content_attachments("123")
    text, structured = await _call("confluence_get_attachments", result)

    assert result["attachments"][0]["version"]["authorId"] == _AUTHOR_ID
    assert "CANARY" not in text
    assert "CANARY" not in json.dumps(structured)
    attachment = json.loads(structured["result"])["attachments"][0]
    assert attachment["version"]["authorId"].startswith("pid:v1:")
    assert attachment["version"]["number"] == 3
    assert attachment["title"] == "report.pdf"


@pytest.mark.anyio
async def test_v1_attachment_listing_hides_raw_user_object_leftovers() -> None:
    payload = {
        "success": True,
        "attachments": [
            {
                "id": "att1",
                "version": {
                    "number": 1,
                    "by": {
                        "type": "known",
                        "accountId": _USER_ID,
                        "accountType": "atlassian",
                        "publicName": "CANARY PUBLIC NAME",
                        "displayName": "CANARY DISPLAY NAME",
                        "profilePicture": {"path": "/wiki/aa/CANARY-PIC"},
                        "personalSpace": {
                            "key": "~CANARY-SPACE-KEY",
                            "name": "CANARY PERSONAL SPACE",
                        },
                        "_links": {"self": f"https://x.test/wiki/rest/{_USER_ID}"},
                    },
                },
            }
        ],
    }

    text, structured = await _call("confluence_get_attachments", payload)

    assert "CANARY" not in text
    assert "CANARY" not in json.dumps(structured)
    by = json.loads(structured["result"])["attachments"][0]["version"]["by"]
    assert by["accountType"] == "atlassian"


@pytest.mark.parametrize("key", ["ownerId", "lastOwnerId", "authorId", "creatorId"])
def test_v2_account_id_scalars_are_protected(key: str) -> None:
    result = _transform(
        {"id": "1", "title": "Page", key: _OWNER_ID, "version": {key: _AUTHOR_ID}}
    )

    assert _OWNER_ID not in json.dumps(result)
    assert _AUTHOR_ID not in json.dumps(result)
    assert result[key].startswith("pid:v1:")
    assert result["title"] == "Page"


def test_page_shape_with_all_v2_scalars_keeps_no_account_id() -> None:
    result = _transform(
        [
            {
                "id": "1",
                "authorId": _AUTHOR_ID,
                "ownerId": _OWNER_ID,
                "lastOwnerId": _LAST_OWNER_ID,
                "version": {"authorId": _AUTHOR_ID, "number": 2},
            }
        ]
    )

    serialized = json.dumps(result)
    for canary in (_AUTHOR_ID, _OWNER_ID, _LAST_OWNER_ID):
        assert canary not in serialized


def test_long_account_id_string_is_not_a_service_account() -> None:
    result = _transform(
        {"read": {"users": [_USER_ID, "service-account"], "groups": ["g"]}}
    )

    assert _USER_ID not in json.dumps(result)
    assert "service-account" not in result["read"]["users"]
    assert all(user.startswith("pid:v1:") for user in result["read"]["users"])
    assert result["read"]["groups"] == ["g"]


def test_cloud_user_with_long_account_id_is_not_a_service_account() -> None:
    result = _transform(
        {
            "history": {
                "createdBy": {
                    "accountId": _USER_ID,
                    "displayName": "CANARY A VERY LONG PERSONAL NAME",
                    "email": "canary@example.test",
                }
            }
        }
    )

    created_by = result["history"]["createdBy"]
    assert "CANARY" not in json.dumps(result)
    assert created_by["identity_class"]["actor_type"] == "unknown"


def test_name_that_repeats_display_name_is_not_a_login() -> None:
    result = _transform(
        {
            "author": {
                "name": "CANARY LONG DISPLAY NAME",
                "displayName": "CANARY LONG DISPLAY NAME",
            }
        }
    )

    assert "CANARY" not in json.dumps(result)
    assert result["author"]["identity_class"]["actor_type"] == "unknown"


def test_name_beside_account_id_is_not_a_login() -> None:
    result = _transform(
        {"author": {"name": "canary-long-nickname", "accountId": _USER_ID}}
    )

    assert "canary-long-nickname" not in json.dumps(result)
    assert result["author"]["identity_class"]["actor_type"] == "unknown"


def test_dc_service_login_keeps_the_clear_text_exception() -> None:
    result = _transform(
        {"author": {"username": "service-account", "displayName": "Build Robot"}}
    )

    assert result["author"]["username"] == "service-account"
    assert result["author"]["identity_class"]["actor_type"] == "service"
