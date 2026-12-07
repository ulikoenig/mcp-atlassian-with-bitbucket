"""Cloud pagination must not follow response-supplied URLs off the API."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.client import (
    _MAX_PAGES,
    BitbucketClient,
    _origin_guard,
)
from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.config import BitbucketConfig

API = "https://api.bitbucket.org/2.0"


def _config(**extra: Any) -> BitbucketConfig:
    return BitbucketConfig(
        url="https://bitbucket.org",
        auth_type="basic",
        username="u",
        app_password="secret",
        workspace="ws",
        **extra,
    )


def _client(
    handler: Callable[[httpx.Request], httpx.Response],
) -> tuple[Any, list[httpx.Request]]:
    sent: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return handler(request)

    config = _config(custom_headers={"X-Tenant": "t"})
    client = BitbucketClient.__new__(BitbucketClient)
    client.config = config
    client._http = httpx.Client(
        transport=httpx.MockTransport(recording),
        auth=httpx.BasicAuth("u", "secret"),
        headers={"Authorization": "Bearer token", "X-Tenant": "t"},
        event_hooks={"request": [_origin_guard(config)]},
    )
    return client, sent


def _page(**body: Any) -> httpx.Response:
    return httpx.Response(200, json=body)


class TestNextLink:
    @pytest.mark.parametrize(
        "link",
        [
            "https://evil.example/collect",
            "http://api.bitbucket.org/2.0/x",
            "https://api.bitbucket.org:8443/2.0/x",
            "https://api.bitbucket.org/1.0/x",
            "https://api.bitbucket.org/2.0/../1.0/x",
            "//evil.example/x",
            "https://api.bitbucket.org.evil.example/2.0/x",
            "https://user@evil.example/2.0/x",
        ],
    )
    def test_foreign_next_link_sends_nothing(self, link: str) -> None:
        client, sent = _client(lambda r: _page(values=[{"a": 1}], next=link))
        with pytest.raises(ValueError):
            client._paginate("/repositories/ws", max_results=50)
        assert [str(r.url.host) for r in sent] == ["api.bitbucket.org"]

    def test_same_origin_next_link_is_followed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if "page=2" in str(request.url):
                return _page(values=[{"n": 2}])
            return _page(values=[{"n": 1}], next=f"{API}/repositories/ws?page=2")

        client, _ = _client(handler)
        assert client._paginate("/repositories/ws", max_results=50) == [
            {"n": 1},
            {"n": 2},
        ]

    def test_pagination_stops_after_a_bounded_number_of_pages(self) -> None:
        client, sent = _client(
            lambda r: _page(values=[], next=f"{API}/repositories/ws?page=x")
        )
        assert client._paginate("/repositories/ws", max_results=50) == []
        assert len(sent) == 100
        assert _MAX_PAGES == 100

    def test_next_link_to_another_resource_is_refused(self) -> None:
        link = f"{API}/user/emails?page=2"
        client, sent = _client(lambda r: _page(values=[{"a": 1}], next=link))
        with pytest.raises(ValueError):
            client._paginate("/repositories/ws/r/src/main/a.json", max_results=50)
        assert len(sent) == 1


class TestPageShape:
    def test_plain_text_page_with_valid_shape_is_refused(self) -> None:
        raw = httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            content=b'{"values": [{"a": 1}]}',
        )
        client, _ = _client(lambda r: raw)
        with pytest.raises(ValueError):
            client._paginate("/repositories/ws", max_results=50)

    def test_raw_file_content_is_not_a_page(self) -> None:
        raw = httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            content=b'{"values": [], "next": "https://evil.example/x"}',
        )
        client, sent = _client(lambda r: raw)
        with pytest.raises(ValueError):
            client._paginate("/repositories/ws/r/src/main/f.json", max_results=50)
        assert len(sent) == 1

    @pytest.mark.parametrize(
        "body",
        [
            {"next": "https://api.bitbucket.org/2.0/x"},
            {"values": "x"},
            {"values": [], "next": 5},
            {"values": [], "next": ["https://api.bitbucket.org/2.0/x"]},
            [1, 2],
        ],
    )
    def test_wrong_shape_is_refused(self, body: Any) -> None:
        client, _ = _client(lambda r: httpx.Response(200, json=body))
        with pytest.raises(ValueError):
            client._paginate("/repositories/ws", max_results=50)


class TestCredentialBinding:
    def test_credentials_never_leave_the_api_origin(self) -> None:
        client, sent = _client(lambda r: _page(values=[]))
        client._http.get("https://evil.example/x")
        client._http.get("http://api.bitbucket.org/2.0/x")
        client._http.get(f"{API}/x")
        foreign, downgraded, own = sent
        for request in (foreign, downgraded):
            assert "authorization" not in request.headers
            assert "x-tenant" not in request.headers
        assert own.headers["authorization"]
        assert own.headers["x-tenant"] == "t"

    def test_redirect_hops_are_guarded(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "api.bitbucket.org":
                return httpx.Response(
                    302, headers={"Location": "https://cdn.example/f"}
                )
            return httpx.Response(200, json={})

        client, sent = _client(handler)
        client._http.follow_redirects = True
        client._http.get(f"{API}/x")
        assert sent[-1].url.host == "cdn.example"
        assert "authorization" not in sent[-1].headers
        assert "x-tenant" not in sent[-1].headers

    def test_server_search_origin_keeps_credentials(self) -> None:
        config = BitbucketConfig(
            url="https://bitbucket.company.com:7990",
            auth_type="pat",
            personal_token="t",
            project_key="P",
        )
        client = BitbucketClient.__new__(BitbucketClient)
        client.config = config
        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={})

        http = httpx.Client(
            transport=httpx.MockTransport(handler),
            headers={"Authorization": "Bearer t"},
            event_hooks={"request": [_origin_guard(config)]},
        )
        http.get(config.search_api_base_url + "/x")
        assert sent[0].headers["authorization"] == "Bearer t"


class TestRealClientWiring:
    def test_created_client_strips_credentials_off_origin(self) -> None:
        from mcp_atlassian_with_bitbucket_and_privacy.bitbucket.transport import (
            BoundedTransport,
        )

        sent: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={})

        client = BitbucketClient.__new__(BitbucketClient)
        client.config = _config(custom_headers={"X-Tenant": "t"})
        http = client._create_http_client()
        http._transport = BoundedTransport(httpx.MockTransport(handler))
        http._mounts = {}
        http.get("https://evil.example/x")
        http.get(f"{API}/x")
        foreign, own = sent
        assert "authorization" not in foreign.headers
        assert "x-tenant" not in foreign.headers
        assert own.headers["authorization"].startswith("Basic ")
        http.close()
