"""Cloud ``raw`` git-identity strings stay hidden whatever key carries them."""

import json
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
from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    HTML_WITHHELD,
)

_RAW = "CANARY Tagger <canary-tagger@example.test>"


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


def _cloud_user() -> dict[str, Any]:
    return {
        "type": "user",
        "display_name": "CANARY Cloud Person",
        "nickname": "human01",
        "account_id": "cloud-account-id",
        "uuid": "{cloud-user-uuid}",
        "links": {"self": {"href": "https://api.example/user"}},
    }


def _transform(value: Any) -> Any:
    return BitbucketIdentityAdapter(
        _config(), instance="https://bitbucket.example"
    ).transform(
        tool_name="bitbucket_list_tags",
        policy=ToolResponsePolicy(
            service=ToolService.BITBUCKET,
            category=ResponseCategory.STRUCTURED,
        ),
        value=value,
        current_identity=None,
    )


def _assert_clean(result: Any) -> None:
    text = json.dumps(result)
    assert "CANARY" not in text
    assert "example.test" not in text


@pytest.mark.parametrize("with_user", [True, False])
def test_tag_tagger_raw_is_protected(*, with_user: bool) -> None:
    tagger: dict[str, Any] = {"type": "author", "raw": _RAW}
    if with_user:
        tagger["user"] = _cloud_user()
    result = _transform(
        {
            "values": [
                {
                    "type": "tag",
                    "name": "v1.0",
                    "message": "Release notes are kept",
                    "tagger": tagger,
                    "target": {
                        "type": "commit",
                        "hash": "abc123",
                        "author": {"raw": _RAW, "user": _cloud_user()},
                    },
                }
            ]
        }
    )

    tag = result["values"][0]
    _assert_clean({"tagger": tag["tagger"], "target": tag["target"]})
    assert tag["name"] == "v1.0"
    assert tag["message"].startswith("Release notes")


def test_author_typed_wrapper_under_unknown_key_is_protected() -> None:
    result = _transform(
        {
            "pushed_by": {"type": "author", "raw": _RAW},
            "signer": {"type": "author", "raw": _RAW, "user": _cloud_user()},
        }
    )

    _assert_clean(result)


def test_wrapper_with_user_and_raw_under_unknown_key_is_protected() -> None:
    result = _transform({"releaser": {"raw": _RAW, "user": _cloud_user()}})

    _assert_clean(result)


@pytest.mark.parametrize(
    "value",
    [
        {"foo": {"type": "author", "raw": _RAW, "display_name": "CANARY X"}},
        {"tagger": {"raw": _RAW, "display_name": "CANARY Z"}},
        {"author": {"type": "author", "raw": _RAW, "markup": "x"}},
        {"tagger": {"raw": _RAW, "html": "<p/>"}},
        {"foo": {"raw": _RAW}},
        {"foo": {"type": "user", "raw": _RAW}},
        {"foo": {"raw": _RAW, "user": None}},
        {"x": {"user": {**_cloud_user(), "raw": _RAW}}},
        {"tagger": {"type": "author", "raw": [_RAW]}},
    ],
    ids=range(9),
)
def test_raw_identity_variants_never_leak(value: dict[str, Any]) -> None:
    _assert_clean(_transform(value))


def test_plain_raw_text_objects_are_kept() -> None:
    value = {
        "message": {"raw": "fix: thing"},
        "content": {"raw": "def f(): pass"},
        "note": {"raw": "see <b> maybe", "markup": "markdown"},
    }

    assert _transform(value) == value


def test_a_text_body_is_free_text_and_names_no_address() -> None:
    result = _transform({"note": {"raw": "see <a@b> maybe", "markup": "markdown"}})

    assert result["note"]["markup"] == "markdown"
    assert "a@b" not in result["note"]["raw"]
    assert result["note"]["raw"].endswith(" maybe")


def test_wrappers_in_lists_are_protected() -> None:
    result = _transform(
        {"contributors": [{"type": "author", "raw": _RAW, "user": _cloud_user()}]}
    )

    _assert_clean(result)


def test_commit_branch_and_pull_request_shapes_stay_protected() -> None:
    commit = {
        "hash": "abc123",
        "author": {"type": "author", "raw": _RAW, "user": _cloud_user()},
        "committer": {"type": "author", "raw": _RAW},
        "summary": {"raw": "CANARY free text", "markup": "markdown", "html": "<p/>"},
    }
    result = _transform(
        {
            "values": [
                {
                    "name": "main",
                    "target": commit,
                },
                {
                    "id": 1,
                    "source": {"commit": commit},
                    "merge_commit": commit,
                },
            ]
        }
    )

    text = json.dumps(result)
    assert "canary-tagger" not in text
    assert "CANARY Tagger" not in text
    assert result["values"][0]["target"]["summary"]["raw"] == "CANARY free text"


def test_comment_and_summary_raw_text_is_not_treated_as_identity() -> None:
    content = {"raw": "Plain comment text", "markup": "markdown", "html": "<p/>"}
    result = _transform(
        {
            "id": 9,
            "content": content,
            "summary": dict(content),
            "tagger": {"type": "author", "raw": _RAW},
        }
    )

    # The raw text stays; its rendered HTML is withheld, not read as identity.
    assert result["content"] == {**content, "html": HTML_WITHHELD}
    assert result["summary"] == {**content, "html": HTML_WITHHELD}
    _assert_clean(result["tagger"])


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", ["bitbucket_list_tags", "bitbucket_create_tag"])
async def test_tag_tools_hide_tagger_raw_at_client_boundary(tool_name: str) -> None:
    server = FastMCP(f"tagger-{tool_name}")
    install_identity_privacy(server, config=_config())
    tag = {
        "type": "tag",
        "name": "v1.0",
        "tagger": {"type": "author", "raw": _RAW, "user": _cloud_user()},
    }

    @server.tool(name=tool_name)
    async def tag_tool() -> dict[str, Any]:
        return {"values": [tag]} if tool_name.endswith("tags") else tag

    result = await server.call_tool(tool_name, {})

    assert result.structured_content is not None
    _assert_clean(result.structured_content)
    assert json.loads(result.content[0].text) == result.structured_content
