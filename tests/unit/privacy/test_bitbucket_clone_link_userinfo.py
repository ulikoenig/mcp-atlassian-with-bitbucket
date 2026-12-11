"""Clone links must not carry the caller's login as URL userinfo."""

from typing import Any

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.bitbucket_adapter import (
    BitbucketIdentityAdapter,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.registry import (
    ResponseCategory,
    ToolResponsePolicy,
    ToolService,
)

_LOGIN = "canary.login"


def _adapter() -> BitbucketIdentityAdapter:
    return BitbucketIdentityAdapter(
        IdentityPrivacyConfig(
            mode=PrivacyMode.PSEUDONYMIZE,
            policy=IdentityPolicy.from_mapping({}),
            pseudonym_key=b"k" * 32,
            correlation_domain="t",
        ),
        instance="https://bb.example",
    )


def _run(value: Any) -> str:
    policy = ToolResponsePolicy(
        service=ToolService.BITBUCKET, category=ResponseCategory.STRUCTURED
    )
    result = _adapter().transform(
        tool_name="bitbucket_get_repository",
        policy=policy,
        value=value,
        current_identity=None,
    )
    return str(result)


_HTTP = f"https://{_LOGIN}@bb.example/scm/proj/repo.git"


@pytest.mark.parametrize(
    "shape",
    [
        {"links": {"clone": [{"name": "http", "href": _HTTP}]}},
        {"project": {"key": "PROJ"}, "links": {"clone": [{"href": _HTTP}]}},
        {"fromRef": {"repository": {"links": {"clone": [{"href": _HTTP}]}}}},
        {
            "values": [
                {"links": {"clone": [{"href": _HTTP}]}, "origin": {"href": _HTTP}}
            ]
        },
        {
            "links": {
                "clone": [{"href": f"https://{_LOGIN}:" + "pw" + "@bb.example/r.git"}]
            }
        },
    ],
)
def test_clone_link_userinfo_is_removed(shape: dict[str, Any]) -> None:
    text = _run(shape)

    assert _LOGIN not in text
    assert "bb.example" in text


def test_links_without_userinfo_are_untouched() -> None:
    plain = "https://bb.example/scm/proj/repo.git"

    assert plain in _run({"links": {"clone": [{"href": plain}]}})
