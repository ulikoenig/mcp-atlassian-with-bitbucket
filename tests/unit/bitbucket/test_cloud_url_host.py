"""Bitbucket Cloud is recognized by host, not by a substring."""

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import (
    _is_bitbucket_cloud_url,
)


@pytest.mark.parametrize(
    "url",
    [
        "https://bitbucket.org",
        "https://bitbucket.org/",
        "https://api.bitbucket.org/2.0",
        "https://BITBUCKET.ORG/ws/repo",
        "bitbucket.org",
    ],
)
def test_bitbucket_cloud_hosts_are_cloud(url: str) -> None:
    assert _is_bitbucket_cloud_url(url)


@pytest.mark.parametrize(
    "url",
    [
        None,
        "",
        "https://bitbucket.org.evil.example",
        "https://evil-bitbucket.org.example/x",
        "https://bitbucket.company.com/projects/bitbucket.org",
        "https://git.example.com/?next=bitbucket.org",
        "https://notbitbucket.org",
    ],
)
def test_other_hosts_are_not_cloud(url: str | None) -> None:
    assert not _is_bitbucket_cloud_url(url)
