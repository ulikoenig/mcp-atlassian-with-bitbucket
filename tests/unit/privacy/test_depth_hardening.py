"""Deeply nested JSON must fail closed in every privacy adapter and channel.

A hostile or broken upstream response (or a tool result carrying one) can nest
thousands of levels. ``json.loads`` and the recursive adapter walks raise
``RecursionError`` on such input; the guard has to replace the too deep subtree
(or, when the text cannot even be parsed, the whole text) with a neutral marker
and never hand the raw content back.
"""

from __future__ import annotations

import json
from typing import Any

import mcp.types as mt
import pytest
from fastmcp import FastMCP
from fastmcp.tools import ToolResult

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    IdentityResponseTransformer,
    PrivacyFilterMiddleware,
    PrivacyMode,
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.depth import (
    DEPTH_WITHHELD,
    MAX_DEPTH,
    bound_depth,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.registry import (
    get_tool_response_policy,
)

_CANARY = "CANARY-LEAF-MARKER"
_TOOLS = (
    "jira_get_issue",
    "confluence_get_page",
    "bitbucket_get_pull_request",
)


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping(
            {"human_username_max_length": 8, "internal_logins": ["human01"]}
        ),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


def _deep_dict(depth: int, leaf: Any = _CANARY) -> dict[str, Any]:
    root: dict[str, Any] = {}
    node = root
    for _ in range(depth):
        child: dict[str, Any] = {}
        node["next"] = child
        node = child
    node["leaf"] = leaf
    return root


def _deep_text(depth: int) -> str:
    return '{"next":' * depth + f'"{_CANARY}"' + "}" * depth


def _levels(value: Any) -> int:
    count = 0
    while isinstance(value, dict) and "next" in value:
        value = value["next"]
        count += 1
    return count


def _assert_bounded_json(text: str) -> None:
    assert _CANARY not in text
    parsed = json.loads(text)
    assert _levels(parsed) <= MAX_DEPTH + 1


def test_shared_helper_replaces_too_deep_subtree() -> None:
    result = bound_depth({"key": "T-1", "deep": _deep_dict(MAX_DEPTH + 50)})

    assert result["key"] == "T-1"
    assert _levels(result) == 0
    assert _CANARY not in json.dumps(result)
    assert DEPTH_WITHHELD in json.dumps(result)


def test_shared_helper_leaves_ordinary_values_untouched() -> None:
    value = {"a": [1, {"b": _deep_dict(20)}]}

    assert bound_depth(value) is value


@pytest.mark.parametrize("depth", [MAX_DEPTH + 5, 5000, 100000])
@pytest.mark.parametrize("tool_name", _TOOLS)
def test_adapters_withhold_too_deep_subtrees(tool_name: str, depth: int) -> None:
    transformer = IdentityResponseTransformer.from_config(_config())
    policy = get_tool_response_policy(tool_name)
    value = {"id": "1", "body": _deep_dict(depth)}

    result = transformer.transform(tool_name=tool_name, policy=policy, value=value)

    assert result["id"] == "1"
    _assert_bounded_json(json.dumps(result))


@pytest.mark.parametrize("depth", [MAX_DEPTH + 5, 5000, 100000])
@pytest.mark.parametrize("tool_name", _TOOLS)
def test_adapters_withhold_too_deep_lists(tool_name: str, depth: int) -> None:
    transformer = IdentityResponseTransformer.from_config(_config())
    policy = get_tool_response_policy(tool_name)
    leaf: Any = [_CANARY]
    for _ in range(depth):
        leaf = [leaf]

    result = transformer.transform(
        tool_name=tool_name, policy=policy, value={"items": leaf}
    )

    assert _CANARY not in json.dumps(result)


def _server(tool_name: str, payload: str) -> FastMCP:
    server = FastMCP(f"deep-{tool_name}")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return payload

    return server


@pytest.mark.anyio
@pytest.mark.parametrize("depth", [MAX_DEPTH + 5, 600, 5000, 100000])
@pytest.mark.parametrize("tool_name", _TOOLS)
async def test_deep_json_text_result_is_withheld_in_both_channels(
    tool_name: str, depth: int
) -> None:
    server = _server(tool_name, _deep_text(depth))

    result = await server.call_tool(tool_name, {})

    text = result.content[0].text
    assert result.structured_content is not None
    inner = result.structured_content["result"]
    for channel in (text, inner):
        assert _CANARY not in channel
        assert DEPTH_WITHHELD in channel
        if channel.lstrip().startswith("{"):
            _assert_bounded_json(channel)


def _middleware() -> PrivacyFilterMiddleware:
    config = _config()
    return PrivacyFilterMiddleware(
        config=config,
        transformer=IdentityResponseTransformer.from_config(config),
    )


@pytest.mark.parametrize("depth", [MAX_DEPTH + 5, 5000, 100000])
@pytest.mark.parametrize("tool_name", _TOOLS)
def test_deep_structured_dict_channel_is_withheld(tool_name: str, depth: int) -> None:
    deep = {"id": "1", "body": _deep_dict(depth)}
    original = ToolResult(content=[mt.TextContent(type="text", text="{}")])
    original.structured_content = deep
    original.content = [
        mt.TextContent(type="text", text='{"id":"1","body":' + _deep_text(depth) + "}")
    ]

    result = _middleware()._filter_result(
        tool_name,
        get_tool_response_policy(tool_name),
        original,
        current_identity=None,
    )

    assert result.structured_content is not None
    assert result.structured_content == {"result": DEPTH_WITHHELD}
    assert [block.text for block in result.content] == [DEPTH_WITHHELD]


@pytest.mark.parametrize("depth", [MAX_DEPTH + 5, 5000, 100000])
@pytest.mark.parametrize("tool_name", _TOOLS)
def test_deep_json_string_in_structured_wrapper_is_withheld(
    tool_name: str, depth: int
) -> None:
    raw = _deep_text(depth)
    original = ToolResult(content=[mt.TextContent(type="text", text=raw)])
    original.structured_content = {"result": raw}

    result = _middleware()._filter_result(
        tool_name,
        get_tool_response_policy(tool_name),
        original,
        current_identity=None,
    )

    assert result.structured_content is not None
    assert _CANARY not in result.structured_content["result"]
    assert _CANARY not in result.content[0].text
    assert DEPTH_WITHHELD in result.structured_content["result"]


def test_shared_helper_bounds_nesting_that_runs_through_tuples() -> None:
    value: object = _CANARY
    for _ in range(MAX_DEPTH + 50):
        value = ({"k": value},)

    result = bound_depth({"key": "T-1", "deep": value})

    assert result["key"] == "T-1"
    assert _CANARY not in json.dumps(result)
    assert DEPTH_WITHHELD in json.dumps(result)
