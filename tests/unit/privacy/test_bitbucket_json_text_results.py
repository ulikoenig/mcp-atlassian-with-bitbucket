"""Bitbucket tools that return serialised upstream JSON as a string.

``bitbucket_get_pull_request_diff`` and ``bitbucket_search_code`` are declared
``-> str`` but return ``json.dumps(...)`` of the upstream Server/DC payload.
The final-response guard has to parse that JSON and hand it to the Bitbucket
adapter; genuine plain text has to stay byte-identical.
"""

import json
from typing import Any

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    install_identity_privacy,
)

_DIFF_LINE = '{"displayName": "SOURCE LINE MARKER", "emailAddress": "x@y.test"}'
_SNIPPET = "const author = { displayName: 'SOURCE SNIPPET MARKER' };"
_CANARIES = (
    "CANARY",
    "human01",
    "canary@example.test",
    "/users/human01",
    "C:\\Users\\CANARY",
)


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping(
            {
                "human_username_max_length": 8,
                "internal_logins": ["human01"],
            }
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _dc_user() -> dict[str, Any]:
    return {
        "id": 42,
        "name": "human01",
        "slug": "human01",
        "displayName": "CANARY DC HUMAN",
        "emailAddress": "canary@example.test",
        "active": True,
        "type": "NORMAL",
        "links": {"self": [{"href": "https://bitbucket.example/users/human01"}]},
    }


def _dc_diff() -> dict[str, Any]:
    return {
        "fromHash": "a" * 40,
        "toHash": "b" * 40,
        "diffs": [
            {
                "hunks": [
                    {
                        "segments": [
                            {
                                "type": "ADDED",
                                "lines": [
                                    {
                                        "source": 1,
                                        "destination": 1,
                                        "line": _DIFF_LINE,
                                    }
                                ],
                            }
                        ]
                    }
                ],
                "lineComments": [
                    {
                        "id": 1,
                        "text": "inline remark",
                        "author": _dc_user(),
                        "comments": [{"id": 2, "text": "reply", "author": _dc_user()}],
                    }
                ],
                "fileComments": [
                    {"id": 3, "text": "file remark", "author": _dc_user()}
                ],
            }
        ],
    }


def _dc_search_hits() -> list[dict[str, Any]]:
    return [
        {
            "file": "src/app.ts",
            "hitContexts": [{"lines": [{"line": 1, "text": _SNIPPET}]}],
            "repository": {
                "slug": "repo",
                "project": {
                    "key": "~HUMAN01",
                    "type": "PERSONAL",
                    "owner": _dc_user(),
                    "links": {
                        "self": [{"href": "https://bitbucket.example/users/human01"}]
                    },
                },
            },
        }
    ]


def _server(tool_name: str, payload: Any) -> FastMCP:
    server = FastMCP(f"json-text-{tool_name}")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        if isinstance(payload, str):
            return payload
        return json.dumps(payload, indent=2, ensure_ascii=False)

    return server


def _assert_clean(text: str) -> None:
    for canary in _CANARIES:
        assert canary not in text, canary


@pytest.mark.anyio
async def test_dc_diff_comment_authors_are_pseudonymized_in_both_channels() -> None:
    server = _server("bitbucket_get_pull_request_diff", _dc_diff())

    result = await server.call_tool("bitbucket_get_pull_request_diff", {})

    assert result.structured_content is not None
    structured = json.loads(result.structured_content["result"])
    text = json.loads(result.content[0].text)
    assert structured == text
    _assert_clean(result.content[0].text)
    _assert_clean(result.structured_content["result"])
    diff = structured["diffs"][0]
    assert diff["lineComments"][0]["author"]["name"].startswith("pid:v1:")
    assert diff["lineComments"][0]["comments"][0]["author"]["name"].startswith(
        "pid:v1:"
    )
    assert diff["fileComments"][0]["author"]["name"].startswith("pid:v1:")
    line = diff["hunks"][0]["segments"][0]["lines"][0]["line"]
    assert line == _DIFF_LINE


@pytest.mark.anyio
async def test_dc_search_hit_repository_owner_is_pseudonymized() -> None:
    server = _server("bitbucket_search_code", _dc_search_hits())

    result = await server.call_tool("bitbucket_search_code", {})

    assert result.structured_content is not None
    structured = json.loads(result.structured_content["result"])
    assert json.loads(result.content[0].text) == structured
    _assert_clean(result.content[0].text)
    _assert_clean(result.structured_content["result"])
    hit = structured[0]
    assert hit["repository"]["project"]["owner"]["name"].startswith("pid:v1:")
    assert hit["hitContexts"][0]["lines"][0]["text"] == _SNIPPET


@pytest.mark.anyio
async def test_saved_diff_metadata_redacts_server_local_path() -> None:
    path = "C:\\Users\\CANARY\\AppData\\Local\\Temp\\bitbucket-pr-7-diff.txt"
    server = _server(
        "bitbucket_get_pull_request_diff",
        {
            "file_path": path,
            "size_bytes": 10,
            "lines": 2,
            "message": f"Content saved to {path}. Use Read tool to access it.",
        },
    )

    result = await server.call_tool("bitbucket_get_pull_request_diff", {})

    assert result.structured_content is not None
    structured = json.loads(result.structured_content["result"])
    _assert_clean(result.content[0].text)
    _assert_clean(result.structured_content["result"])
    assert structured["file_path"] is None
    assert structured["file_name"] == "bitbucket-pr-7-diff.txt"
    assert structured["size_bytes"] == 10


@pytest.mark.anyio
@pytest.mark.parametrize(
    "tool_name", ["bitbucket_get_pull_request_diff", "bitbucket_search_code"]
)
async def test_plain_text_result_is_returned_unchanged(tool_name: str) -> None:
    diff_text = (
        "diff --git a/a.json b/a.json\n"
        "--- a/a.json\n+++ b/a.json\n"
        '@@ -1 +1 @@\n+{"displayName": "SOURCE LINE MARKER"}\n'
    )
    server = _server(tool_name, diff_text)

    result = await server.call_tool(tool_name, {})

    assert result.content[0].text == diff_text
    assert result.structured_content == {"result": diff_text}
