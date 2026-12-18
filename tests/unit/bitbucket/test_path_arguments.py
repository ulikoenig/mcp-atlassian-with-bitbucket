"""Tool arguments must not change the endpoint of a Bitbucket request."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import (
    BitbucketClient,
    _refuse_dot_segments,
)
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import BitbucketConfig
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.paths import (
    ensure_relative_path,
    ensure_within_base,
    has_dot_segment,
    path_segment,
    path_tail,
)

HOSTILE_VALUES = [
    "..",
    "../..",
    "a/../b",
    "a/b",
    "%2e%2e",
    "%2E%2E%2Fadmin",
    "a%2f..%2fb",
    "%252e%252e",
    "repo?x=1",
    "repo#",
    "repo\\..\\x",
    "a\nb",
]

# Arguments that become part of a URL path, with a harmless value for each.
PATH_ARGUMENTS: dict[str, Any] = {
    "workspace": "ws",
    "project_key": "PROJ",
    "repo_slug": "repo",
    "pr_id": 7,
    "comment_id": 3,
    "commit_hash": "abc123",
    "branch": "main",
    "branch_name": "main",
    "tag_name": "v1",
    "file_path": "dir/file.txt",
    "path": "dir/sub",
    "ref": "main",
    "source": "main",
    "destination": "dev",
    "webhook_id": "hook",
    "pipeline_uuid": "{p-1}",
    "step_uuid": "{s-1}",
    "environment_uuid": "{e-1}",
    "username": "alice",
}

# Arguments that may legitimately contain slashes and extend the path below
# their position.
TAIL_ARGUMENTS = {
    "file_path",
    "path",
    "branch",
    "branch_name",
    "tag_name",
    "source",
    "destination",
}


def _make_client(config: BitbucketConfig, requests: list[httpx.Request]) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={"values": [], "isLastPage": True, "size": 0},
        )

    client = BitbucketClient.__new__(BitbucketClient)
    client.config = config
    client._http = httpx.Client(
        transport=httpx.MockTransport(handler),
        event_hooks={"request": [_refuse_dot_segments]},
    )
    return client


def _benign(parameter: inspect.Parameter) -> Any:
    annotation = str(parameter.annotation)
    if "bool" in annotation:
        return False
    if "int" in annotation:
        return 1
    if "list" in annotation:
        return []
    if "dict" in annotation:
        return {}
    return "x"


def _call_arguments(
    method: Callable[..., Any], overrides: dict[str, Any]
) -> dict[str, Any] | None:
    arguments: dict[str, Any] = {}
    parameters = {
        name: parameter
        for name, parameter in inspect.signature(method).parameters.items()
        if name != "self"
    }
    for name, parameter in parameters.items():
        if name in overrides:
            arguments[name] = overrides[name]
        elif name in PATH_ARGUMENTS:
            arguments[name] = PATH_ARGUMENTS[name]
        elif parameter.default is inspect.Parameter.empty:
            arguments[name] = _benign(parameter)
    unknown = set(overrides) - set(parameters)
    return None if unknown else arguments


def _run(client: Any, name: str, arguments: dict[str, Any]) -> None:
    try:
        getattr(client, name)(**arguments)
    except Exception:  # noqa: BLE001 - only the requests that were sent matter
        pass


def _query_names(url: httpx.URL | str) -> list[str]:
    return sorted(parse_qs(urlsplit(str(url)).query, keep_blank_values=True))


def _segments(url: httpx.URL | str) -> list[str]:
    return [part for part in urlsplit(str(url)).path.split("/") if part]


PUBLIC_METHODS = sorted(
    name
    for name, member in inspect.getmembers(BitbucketClient, inspect.isfunction)
    if not name.startswith("_") and name not in {"close"}
)

CONFIGS = {
    "cloud": BitbucketConfig(
        url="https://bitbucket.org",
        auth_type="basic",
        username="u",
        app_password="p",
        workspace="ws",
    ),
    "server": BitbucketConfig(
        url="https://bitbucket.company.com",
        auth_type="pat",
        personal_token="t",
        project_key="PROJ",
    ),
}


class TestHelpers:
    @pytest.mark.parametrize("value", HOSTILE_VALUES)
    def test_segment_is_one_safe_segment(self, value: str) -> None:
        try:
            encoded = path_segment(value)
        except ValueError:
            return
        assert "/" not in encoded
        assert not any(char in encoded for char in "?#\\ \n")
        assert not has_dot_segment(encoded)

    @pytest.mark.parametrize("value", ["", " ", ".", "..", "%2e", "%2E%2e", "%252e"])
    def test_segment_refuses_empty_and_dot_values(self, value: str) -> None:
        with pytest.raises(ValueError):
            path_segment(value)

    def test_segment_encodes_reserved_characters(self) -> None:
        assert path_segment("a/b?c#d") == "a%2Fb%3Fc%23d"
        assert path_segment(12) == "12"
        assert path_segment("{uuid}") == "%7Buuid%7D"

    @pytest.mark.parametrize(
        "value", ["../x", "a/../b", "a/./b", "a//b", "%2e%2e/x", "a/%2e%2e/b", "a/.."]
    )
    def test_tail_refuses_traversal_and_empty_parts(self, value: str) -> None:
        with pytest.raises(ValueError):
            path_tail(value)

    def test_tail_keeps_structure(self) -> None:
        assert path_tail("src/my file.py") == "src/my%20file.py"
        assert path_tail("/src/a") == "src/a"
        assert path_tail("src/") == "src/"
        assert path_tail("") == ""
        assert path_tail("a..b/c") == "a..b/c"

    @pytest.mark.parametrize(
        "path", ["a/../b", "a?x", "a#b", "a\\b", "a/%2e%2e/b", "a b", "%252e%252e/b"]
    )
    def test_relative_path_refused(self, path: str) -> None:
        with pytest.raises(ValueError):
            ensure_relative_path(path)

    def test_within_base(self) -> None:
        base = "https://api.bitbucket.org/2.0"
        ensure_within_base(f"{base}/repositories/ws?page=2", base, allow_query=True)
        ensure_within_base(f"{base}/repositories/ws", base)
        for url in [
            "https://api.bitbucket.org/2.0",
            "https://api.bitbucket.org/2.0/",
            "https://api.bitbucket.org/2.0/../1.0/x",
            "https://api.bitbucket.org/2.0/a/%2e%2e/b",
            "https://api.bitbucket.org/2.0x/y",
            "https://evil.example/2.0/y",
            "http://api.bitbucket.org/2.0/y",
            "https://api.bitbucket.org/2.0/repositories/ws?page=2",
            "https://api.bitbucket.org/2.0/repositories/ws#x",
        ]:
            with pytest.raises(ValueError):
                ensure_within_base(url, base)

    @pytest.mark.parametrize("marker", ["?", "?x=1", "#", "#frag"])
    def test_base_with_query_or_fragment_refused(self, marker: str) -> None:
        # The REST prefix and the tool path would sit in the query or fragment,
        # and the target path would equal the slash-terminated base path.
        base = f"https://internal.example/admin/{marker}/rest/api/1.0"
        with pytest.raises(ValueError):
            ensure_within_base(f"{base}/projects", base)
        with pytest.raises(ValueError):
            ensure_within_base(f"{base}/projects", base, allow_query=True)

    def test_base_with_user_info_refused(self) -> None:
        base = "https://u:p@bitbucket.example/rest/api/1.0"
        with pytest.raises(ValueError):
            ensure_within_base(f"{base}/projects", base)

    @pytest.mark.parametrize("marker", ["?", "?x=1", "#frag"])
    def test_client_refuses_header_url_with_query(self, marker: str) -> None:
        client = BitbucketClient.__new__(BitbucketClient)
        client.config = BitbucketConfig(
            url=f"https://internal.example/admin/{marker}",
            auth_type="pat",
            personal_token="t",
        )
        with pytest.raises(ValueError):
            client._build_url("/projects")


class TestTransport:
    def test_real_http_client_registers_the_hook(self) -> None:
        client = BitbucketClient.__new__(BitbucketClient)
        client.config = CONFIGS["server"]
        http = client._create_http_client()
        assert _refuse_dot_segments in http.event_hooks["request"]
        http.close()

    @pytest.mark.parametrize(
        "link",
        [
            "https://api.bitbucket.org/1.0/x",
            "https://api.bitbucket.org/2.0/a/%2e%2e/b",
        ],
    )
    def test_cloud_next_link_with_wrong_base_or_dots_is_refused(
        self, link: str
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"values": [{}], "next": link})

        client = _make_client(CONFIGS["cloud"], [])
        client._http = httpx.Client(transport=httpx.MockTransport(handler))
        with pytest.raises(ValueError):
            client._paginate("/repositories/ws", max_results=50)

    @pytest.mark.parametrize(
        "url",
        [
            "https://h/rest/api/1.0/a/%2e%2e/b",
            "https://h/rest/api/1.0/a/%2E%2E%2Fb",
            "https://h/rest/api/1.0/a/%252e%252e/b",
        ],
    )
    def test_dot_segments_are_refused_before_sending(self, url: str) -> None:
        sent: list[httpx.Request] = []
        client = _make_client(CONFIGS["server"], sent)
        with pytest.raises(ValueError):
            client._http.get(url)
        assert sent == []

    def test_build_url_refuses_query_and_fragment(self) -> None:
        client = _make_client(CONFIGS["cloud"], [])
        for path in ["/repositories/ws/repo#", "/repositories/ws/repo?x=1"]:
            with pytest.raises(ValueError):
                client._build_url(path)

    def test_build_url_refuses_dot_segments_for_other_bases(self) -> None:
        client = _make_client(CONFIGS["server"], [])
        with pytest.raises(ValueError):
            client._build_url(
                "/../../api/1.0/x", base_url=client.config.search_api_base_url
            )

    def test_cloud_next_link_outside_the_api_is_refused(self) -> None:
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(
                200, json={"values": [{}], "next": "https://evil.example/2.0/x"}
            )

        client = _make_client(CONFIGS["cloud"], [])
        client._http = httpx.Client(transport=httpx.MockTransport(handler))
        with pytest.raises(ValueError):
            client._paginate("/repositories/ws", max_results=50)
        assert len(sent) == 1


@pytest.mark.parametrize("platform", sorted(CONFIGS))
@pytest.mark.parametrize("method", PUBLIC_METHODS)
def test_hostile_path_arguments_keep_the_template(platform: str, method: str) -> None:
    """A hostile value yields an error or a request of the exact same shape."""
    config = CONFIGS[platform]
    baseline_requests: list[httpx.Request] = []
    base_client = _make_client(config, baseline_requests)
    function = getattr(BitbucketClient, method)
    baseline_arguments = _call_arguments(function, {})
    assert baseline_arguments is not None
    _run(base_client, method, baseline_arguments)

    for argument in inspect.signature(function).parameters:
        if argument not in PATH_ARGUMENTS:
            continue
        for value in HOSTILE_VALUES:
            overrides = {argument: value}
            arguments = _call_arguments(function, overrides)
            assert arguments is not None
            sent: list[httpx.Request] = []
            _run(_make_client(config, sent), method, arguments)
            for index, request in enumerate(sent):
                raw_path = request.url.raw_path.decode().split("?", 1)[0]
                assert not has_dot_segment(raw_path), (argument, value, request.url)
                if index >= len(baseline_requests):
                    pytest.fail(f"unexpected extra request {request.url}")
                expected = baseline_requests[index]
                assert request.method == expected.method
                # Values of query parameters may differ, their names may not.
                assert _query_names(request.url) == _query_names(expected.url), (
                    argument,
                    value,
                    request.url,
                )
                base_segments = _segments(expected.url)
                got = _segments(request.url)
                if argument in TAIL_ARGUMENTS:
                    # May only extend the path below its position.
                    own = str(PATH_ARGUMENTS[argument]).count("/") + 1
                    prefix = base_segments[: len(base_segments) - own]
                    assert got[: len(prefix)] == prefix, (argument, value, request.url)
                else:
                    assert len(got) == len(base_segments), (
                        argument,
                        value,
                        request.url,
                    )
