"""Mentions take the alias of the tool's own service.

At ``connector`` and ``instance`` correlation scope the connector and instance
are part of a person's identity: the same login has one alias in Jira and
another in Confluence. A login mention or profile link in a Jira text must
therefore get the Jira alias, the one the person's Jira user object gets, and
not the Confluence alias.
"""

import json
import re
from datetime import datetime, timezone
from typing import Any

import pytest
from fastmcp import FastMCP
from mcp.types import TextContent

from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.jira import (
    JiraPreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    ConfluenceIdentityAdapter,
    IdentityPolicy,
    IdentityPrivacyConfig,
    IdentityResponseTransformer,
    JiraIdentityAdapter,
    PrivacyMode,
    ToolService,
    install_identity_privacy,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.types import CorrelationScope

_NOW = datetime(2026, 10, 5, 12, tzinfo=timezone.utc)
_LOGIN = "canarylogin"
_JIRA = "https://jira.example.com"
_CONFLUENCE = "https://wiki.example.com"
_ALIAS = re.compile(r"pid:v\d:[A-Za-z0-9_-]+")


def _server(scope: CorrelationScope) -> FastMCP:
    config = IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_scope=scope,
        correlation_domain="test-deployment",
    )
    transformer = IdentityResponseTransformer(
        {
            ToolService.JIRA: JiraIdentityAdapter(
                config, instance=_JIRA, clock=lambda: _NOW
            ),
            ToolService.CONFLUENCE: ConfluenceIdentityAdapter(
                config, instance=_CONFLUENCE, clock=lambda: _NOW
            ),
        }
    )
    server = FastMCP(f"mention-scope-{scope.value}")
    install_identity_privacy(server, config=config, transformer=transformer)
    preprocessor = JiraPreprocessor(base_url=_JIRA)

    @server.tool(name="jira_get_issue")
    async def jira_get_issue() -> str:
        return json.dumps(
            {
                "description": preprocessor.clean_jira_text(
                    f"Please ask [~{_LOGIN}] or "
                    f"[him|{_JIRA}/secure/ViewProfile.jspa?name={_LOGIN}]."
                ),
                "assignee": {"name": _LOGIN, "display_name": "Canary Person"},
            }
        )

    @server.tool(name="confluence_get_page")
    async def confluence_get_page() -> str:
        return json.dumps(
            {"author": {"username": _LOGIN, "display_name": "Canary Person"}}
        )

    return server


async def _call(server: FastMCP, tool_name: str) -> dict[str, Any]:
    result = await server.call_tool(tool_name, {})
    content = result.content[0]
    assert isinstance(content, TextContent)
    value = json.loads(content.text)
    assert isinstance(value, dict)
    return value


@pytest.mark.anyio
@pytest.mark.parametrize(
    "scope",
    [
        CorrelationScope.DEPLOYMENT,
        CorrelationScope.CONNECTOR,
        CorrelationScope.INSTANCE,
    ],
)
async def test_jira_text_mentions_get_the_jira_alias(scope: CorrelationScope) -> None:
    server = _server(scope)

    issue = await _call(server, "jira_get_issue")
    page = await _call(server, "confluence_get_page")

    jira_alias = issue["assignee"]["name"]
    assert _ALIAS.fullmatch(jira_alias)
    # The wiki-to-Markdown step renders "_x_" inside an alias as "*x*".
    description = issue["description"].replace("*", "_")
    mentioned = _ALIAS.findall(description)
    assert mentioned == [jira_alias, jira_alias]
    assert _LOGIN not in json.dumps(issue)

    confluence_alias = page["author"]["username"]
    assert _ALIAS.fullmatch(confluence_alias)
    if scope is CorrelationScope.DEPLOYMENT:
        assert confluence_alias == jira_alias
    else:
        assert confluence_alias != jira_alias
        assert confluence_alias not in description


def test_transformer_resolves_login_aliases_per_service() -> None:
    config = IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_scope=CorrelationScope.CONNECTOR,
        correlation_domain="test-deployment",
    )
    jira = JiraIdentityAdapter(config, instance=_JIRA, clock=lambda: _NOW)
    confluence = ConfluenceIdentityAdapter(
        config, instance=_CONFLUENCE, clock=lambda: _NOW
    )
    transformer = IdentityResponseTransformer(
        {ToolService.JIRA: jira, ToolService.CONFLUENCE: confluence}
    )

    assert transformer.alias_for_login(ToolService.JIRA, _LOGIN) == (
        jira.alias_for_login(_LOGIN)
    )
    assert transformer.alias_for_login(ToolService.CONFLUENCE, _LOGIN) == (
        confluence.alias_for_login(_LOGIN)
    )
    assert transformer.alias_for_login(ToolService.BITBUCKET, _LOGIN) is None
