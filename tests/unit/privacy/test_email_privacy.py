"""Mail links and known-identity addresses in text under identity privacy.

A ``mailto:`` target is structured identity data: the address is the link
target, whatever markup carries it (rendered HTML, Markdown, wiki link, ADF
link mark or smart link). An address that equals one the same response gives
as the ``email`` / ``emailAddress`` of a user is that user's identity too.
Both are neutralised. A bare address in prose that no identity of the response
owns is free text and, like names in prose, stays (documented limit).

The tests run each shape through the real preprocessors, models and the
privacy middleware and look for canary addresses.
"""

import json
import time
from typing import Any

import pytest
from fastmcp import FastMCP

from mcp_atlassian_with_bitbucket_and_privacy.models.jira.adf import adf_to_text
from mcp_atlassian_with_bitbucket_and_privacy.models.jira.issue import JiraIssue
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.confluence import (
    ConfluencePreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.preprocessing.jira import (
    JiraPreprocessor,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy import (
    IdentityPolicy,
    IdentityPrivacyConfig,
    PrivacyMode,
    begin_identity_privacy_runtime,
    install_identity_privacy,
    reset_identity_privacy_runtime,
)
from tests.utils.timing import budget

_MAIL = "canary.person@corp.example"
_LOCAL = "canary.person"
_SUBJECT = "secret-subject-canary"
_BARE = "someone.else@elsewhere.example"
_CANARIES = (_MAIL, _LOCAL, _SUBJECT, "%40corp")
_HOST = "https://jira.example.com"

_JIRA_TEXT_SHAPES = [
    f"[Contact us|mailto:{_MAIL}]",
    f"[mailto:{_MAIL}]",
    f"[{_MAIL}|mailto:{_MAIL}]",
    f"[Contact us](mailto:{_MAIL})",
    f"[{_MAIL}](mailto:{_MAIL})",
    f"[Contact us](mailto:{_MAIL}?subject={_SUBJECT})",
    f"<mailto:{_MAIL}>",
    f"mailto:{_MAIL}",
    f"MAILTO:{_MAIL.upper()}",
    f"[Contact us](mailto:canary.person%40corp.example?cc={_SUBJECT})",
    f'<a href="mailto:{_MAIL}">Contact us</a>',
    f"<a href='mailto:{_MAIL}?subject={_SUBJECT}'>{_MAIL}</a>",
    f'<A HREF="MailTo:{_MAIL}">Contact us</A>',
]


def _under_privacy(func: Any, *args: Any) -> Any:
    token = begin_identity_privacy_runtime()
    try:
        return func(*args)
    finally:
        reset_identity_privacy_runtime(token)


def _clean(text: str, *, disable_translation: bool = False) -> str:
    preprocessor = JiraPreprocessor(
        base_url=_HOST, disable_translation=disable_translation
    )
    return _under_privacy(preprocessor.clean_jira_text, text)


def _assert_clean(*outputs: str) -> None:
    for output in outputs:
        lowered = output.casefold()
        for canary in _CANARIES:
            assert canary.casefold() not in lowered, output


@pytest.mark.parametrize("disable_translation", [False, True])
@pytest.mark.parametrize("link", _JIRA_TEXT_SHAPES)
def test_jira_text_mail_links_are_neutral_under_privacy(
    link: str, disable_translation: bool
) -> None:
    text = _clean(
        f"Please write {link} before Friday.", disable_translation=disable_translation
    )

    _assert_clean(text)
    assert text.startswith("Please write ")
    assert text.endswith(" before Friday.")


def test_jira_text_mail_link_uses_the_neutral_email_placeholder() -> None:
    text = _clean(f"Ask [Support|mailto:{_MAIL}] now")

    assert "[E-Mail-Adresse]" in text
    assert "Ask " in text
    assert " now" in text


@pytest.mark.parametrize("link", _JIRA_TEXT_SHAPES)
def test_jira_text_mail_links_are_unchanged_without_privacy(link: str) -> None:
    preprocessor = JiraPreprocessor(base_url=_HOST)

    text = preprocessor.clean_jira_text(f"Please write {link} before Friday.")

    # The angle-bracket form is dropped as an HTML tag, whatever the mode.
    if not link.startswith("<mailto:"):
        assert _LOCAL.casefold() in text.casefold()
    assert "[E-Mail-Adresse]" not in text


def test_bare_address_in_prose_is_free_text_and_stays() -> None:
    text = _clean(f"Forward it to {_BARE}, thanks.")

    assert _BARE in text


def test_ordinary_links_are_unchanged_under_privacy() -> None:
    link = "[docs](https://docs.example.com/mailto-guide) and mailto-notes"

    assert _clean(link) == link


def _confluence(html: str) -> tuple[str, str]:
    preprocessor = ConfluencePreprocessor(base_url="https://wiki.example.com")
    return _under_privacy(preprocessor.process_html_content, html, "S")


@pytest.mark.parametrize(
    "anchor",
    [
        f'<a href="mailto:{_MAIL}">Contact us</a>',
        f'<a href="mailto:{_MAIL}">{_MAIL}</a>',
        f'<a href="MAILTO:{_MAIL}?subject={_SUBJECT}">Contact us</a>',
        '<a href="mailto:canary.person%40corp.example">Contact us</a>',
        f'<a class="external-link" rel="nofollow" href="mailto:{_MAIL}">'
        f"<strong>Contact us</strong></a>",
    ],
)
def test_confluence_mailto_anchors_are_neutral_under_privacy(anchor: str) -> None:
    html, markdown = _confluence(f"<p>Write {anchor} today.</p>")

    _assert_clean(html, markdown)
    assert "Write " in markdown
    assert " today." in markdown
    assert "[E-Mail-Adresse]" in markdown


def test_confluence_mailto_anchor_is_unchanged_without_privacy() -> None:
    preprocessor = ConfluencePreprocessor(base_url="https://wiki.example.com")

    html, markdown = preprocessor.process_html_content(
        f'<p>Write <a href="mailto:{_MAIL}">Contact us</a> today.</p>', "S"
    )

    assert _MAIL in html
    assert _MAIL in markdown


def test_confluence_bare_address_and_web_links_stay() -> None:
    _, markdown = _confluence(
        f'<p>{_BARE} and <a href="https://example.com/a">site</a></p>'
    )

    assert _BARE in markdown
    assert "https://example.com/a" in markdown


def _doc(*inline: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "type": "doc",
        "content": [
            {
                "type": "paragraph",
                "content": [{"type": "text", "text": "Ping "}, *inline],
            }
        ],
    }


_ADF_SHAPES: list[dict[str, Any]] = [
    {
        "type": "text",
        "text": "Contact us",
        "marks": [{"type": "link", "attrs": {"href": f"mailto:{_MAIL}"}}],
    },
    {
        "type": "text",
        "text": _MAIL,
        "marks": [
            {"type": "strong"},
            {"type": "link", "attrs": {"href": f"MAILTO:{_MAIL}?subject={_SUBJECT}"}},
        ],
    },
    {"type": "inlineCard", "attrs": {"url": f"mailto:{_MAIL}"}},
    {"type": "inlineCard", "attrs": {"data": {"url": f"mailto:{_MAIL}"}}},
    {"type": "blockCard", "attrs": {"url": f"mailto:{_MAIL}"}},
]


@pytest.mark.parametrize("node", _ADF_SHAPES)
def test_adf_to_text_hides_mail_links_under_privacy(node: dict[str, Any]) -> None:
    text = _under_privacy(adf_to_text, _doc(node))

    assert text is not None
    assert text.startswith("Ping ")
    _assert_clean(text)


def test_adf_mail_link_survives_without_privacy() -> None:
    text = adf_to_text(_doc(_ADF_SHAPES[2])) or ""

    assert _MAIL in text


def test_adf_web_link_and_bare_address_text_survive_under_privacy() -> None:
    doc = _doc(
        {
            "type": "text",
            "text": "the docs",
            "marks": [{"type": "link", "attrs": {"href": "https://x.test/a"}}],
        },
        {"type": "text", "text": f" {_BARE}"},
    )

    text = _under_privacy(adf_to_text, doc) or ""

    assert "the docs" in text
    assert _BARE in text


def _config() -> IdentityPrivacyConfig:
    return IdentityPrivacyConfig(
        mode=PrivacyMode.PSEUDONYMIZE,
        policy=IdentityPolicy.from_mapping({}),
        pseudonym_key=b"k" * 32,
        correlation_domain="test-deployment",
    )


async def _call(tool_name: str, produce: Any) -> str:
    server = FastMCP("email-privacy")
    install_identity_privacy(server, config=_config())

    @server.tool(name=tool_name)
    async def tool() -> str:
        return json.dumps(produce())

    result = await server.call_tool(tool_name, {})
    assert result.structured_content is not None
    return json.dumps(result.structured_content) + result.content[0].text


@pytest.mark.anyio
@pytest.mark.parametrize("node", _ADF_SHAPES)
async def test_raw_adf_mail_links_are_clean_through_the_middleware(
    node: dict[str, Any],
) -> None:
    payload = {
        "issues": [
            {
                "key": "T-1",
                "fields": {
                    "description": _doc(node),
                    "customfield_7": {"value": _doc(node), "name": "Notes"},
                    "worklog": {"worklogs": [{"id": "1", "comment": _doc(node)}]},
                },
            }
        ]
    }

    output = await _call("jira_search", lambda: payload)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
@pytest.mark.parametrize("node", _ADF_SHAPES)
async def test_adf_mail_links_in_a_json_string_are_clean(node: dict[str, Any]) -> None:
    payload = {
        "issues": [
            {
                "key": "T-1",
                "fields": {"customfield_7": json.dumps(_doc(node), indent=2)},
                "description": json.dumps(_doc(node), ensure_ascii=False),
            }
        ]
    }

    output = await _call("jira_search", lambda: payload)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
@pytest.mark.parametrize("node", _ADF_SHAPES)
async def test_jira_issue_model_with_mail_links_is_clean_through_the_middleware(
    node: dict[str, Any],
) -> None:
    raw = {
        "id": "10",
        "key": "T-1",
        "fields": {
            "summary": "s",
            "description": _doc(node),
            "comment": {"comments": [{"id": "1", "body": _doc(node)}]},
        },
    }

    def produce() -> dict[str, Any]:
        issue = JiraIssue.from_api_response(raw).to_simplified_dict()
        return {"issues": [issue], "total": 1}

    output = await _call("jira_search", produce)

    _assert_clean(output)
    assert "Ping" in output


@pytest.mark.anyio
@pytest.mark.parametrize("link", _JIRA_TEXT_SHAPES)
async def test_jira_text_mail_links_are_clean_through_the_middleware(
    link: str,
) -> None:
    def produce() -> dict[str, Any]:
        preprocessor = JiraPreprocessor(base_url=_HOST)
        body = preprocessor.clean_jira_text(f"Please write {link} soon.")
        return {"issues": [{"key": "T-1", "description": body}]}

    # The middleware begins the privacy runtime around the tool itself.
    output = await _call("jira_search", produce)

    _assert_clean(output)
    assert "Please write" in output


@pytest.mark.anyio
@pytest.mark.parametrize("link", _JIRA_TEXT_SHAPES)
async def test_raw_jira_wiki_text_mail_links_are_clean_through_the_middleware(
    link: str,
) -> None:
    payload = {
        "issues": [
            {
                "key": "T-1",
                "fields": {"description": f"Please write {link} soon."},
                "description": f"Please write {link} soon.",
            }
        ]
    }

    output = await _call("jira_search", lambda: payload)

    _assert_clean(output)
    assert "Please write" in output
    assert "soon." in output


@pytest.mark.anyio
async def test_jira_known_identity_address_is_hidden_in_text() -> None:
    payload = {
        "key": "T-1",
        "reporter": {
            "display_name": "Zebulon Quarkenstein",
            "email": _MAIL,
            "account_id": "557058:5b1c3d2e-aaaa-4bbb-8ccc-1234567890ab",
        },
        "description": f"Reach the reporter at {_MAIL.upper()} or {_BARE}.",
        "comments": [{"body": f"cc <{_MAIL}>"}],
    }

    output = await _call("jira_get_issue", lambda: payload)

    _assert_clean(output)
    assert "Reach the reporter at" in output
    assert _BARE in output


@pytest.mark.anyio
async def test_jira_address_without_known_identity_stays() -> None:
    payload = {"key": "T-1", "description": f"Reach us at {_BARE}."}

    output = await _call("jira_get_issue", lambda: payload)

    assert _BARE in output


@pytest.mark.anyio
async def test_jira_email_address_key_marks_the_identity_too() -> None:
    payload = {
        "key": "T-1",
        "assignee": {
            "displayName": "Zebulon Quarkenstein",
            "emailAddress": _MAIL,
            "accountId": "557058:5b1c3d2e-aaaa-4bbb-8ccc-1234567890ab",
        },
        "description": f"Reach the assignee at {_MAIL}.",
    }

    output = await _call("jira_get_issue", lambda: payload)

    _assert_clean(output)
    assert "Reach the assignee at" in output


@pytest.mark.anyio
async def test_confluence_known_identity_address_is_hidden_in_text() -> None:
    payload = {
        "metadata": {
            "version": {
                "by": {
                    "display_name": "Zebulon Quarkenstein",
                    "email": _MAIL,
                    "account_id": "557058:5b1c3d2e-aaaa-4bbb-8ccc-1234567890ab",
                }
            }
        },
        "content": {"value": f"Owner: {_MAIL}, other: {_BARE}"},
    }

    output = await _call("confluence_get_page", lambda: payload)

    _assert_clean(output)
    assert "Owner: " in output
    assert _BARE in output


@pytest.mark.anyio
async def test_confluence_address_without_known_identity_stays() -> None:
    payload = {"content": {"value": f"Mail {_BARE}"}}

    output = await _call("confluence_get_page", lambda: payload)

    assert _BARE in output


@pytest.mark.anyio
async def test_known_addresses_do_not_leak_into_the_next_response() -> None:
    server = FastMCP("email-privacy-scope")
    install_identity_privacy(server, config=_config())
    known = {
        "key": "T-1",
        "reporter": {"display_name": "Zed", "email": _MAIL, "account_id": "a:1"},
    }

    @server.tool(name="jira_get_issue")
    async def issue(with_user: bool) -> str:
        body = {"key": "T-1", "description": f"Mail {_MAIL}"}
        return json.dumps({**body, **known} if with_user else body)

    first = await server.call_tool("jira_get_issue", {"with_user": True})
    second = await server.call_tool("jira_get_issue", {"with_user": False})

    assert _MAIL not in json.dumps(first.structured_content)
    assert _MAIL in json.dumps(second.structured_content)


def test_mask_helpers_are_linear_on_adversarial_input() -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import (
        mask_known_emails,
        protect_mailto_links,
    )

    size = 200_000
    inputs = [
        "a" * size,
        "@" * size,
        "a@" * size,
        "mailto:" * (size // 7),
        "mailto:a" + "@a" * (size // 2),
        "a." * (size // 2) + "@",
        "@" + "a." * (size // 2),
        "[" * size,
        "<a href=" * (size // 8),
        'mailto:"' * (size // 8),
    ]
    known = frozenset({_MAIL})
    started = time.perf_counter()
    for text in inputs:
        mask_known_emails(text, known)
        protect_mailto_links(text)
    elapsed = time.perf_counter() - started

    assert elapsed < budget(5.0)


def test_many_mail_links_are_processed_in_linear_time() -> None:
    text = " ".join(f"[m{n}](mailto:user{n}@corp.example)" for n in range(20_000))

    started = time.perf_counter()
    output = _clean(text)
    elapsed = time.perf_counter() - started

    assert "corp.example" not in output
    assert elapsed < budget(10.0)


def test_many_confluence_mail_anchors_are_processed_in_linear_time() -> None:
    html = "<p>" + " ".join(
        f'<a href="mailto:user{n}@corp.example">m{n}</a>' for n in range(4_000)
    )

    started = time.perf_counter()
    _, markdown = _confluence(html + "</p>")
    elapsed = time.perf_counter() - started

    assert "corp.example" not in markdown
    assert elapsed < budget(10.0)


def test_mask_known_emails_matches_whole_addresses_only() -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import (
        mask_known_emails,
    )

    known = frozenset({"ann@corp.example"})

    assert mask_known_emails("x Ann@Corp.Example. y", known) == (
        "x [E-Mail-Adresse]. y"
    )
    assert mask_known_emails("(ann@corp.example)", known) == "([E-Mail-Adresse])"
    assert mask_known_emails("joann@corp.example", known) == "joann@corp.example"
    assert mask_known_emails("ann@corp.example.org", known) == "ann@corp.example.org"
    assert mask_known_emails("ann@corp.example", frozenset()) == "ann@corp.example"


def test_scheme_split_by_control_characters_is_still_a_mail_link() -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import (
        neutral_adf_node,
        protect_mailto_links,
    )

    html = f'<a href="mai\nlto:{_MAIL}">x</a>'
    node = {
        "type": "text",
        "text": "x",
        "marks": [{"type": "link", "attrs": {"href": f"ma\til\rto:{_MAIL}"}}],
    }

    assert _MAIL not in protect_mailto_links(html)
    assert neutral_adf_node(node) is not None


def test_bare_word_and_sentence_punctuation_are_kept() -> None:
    from mcp_atlassian_with_bitbucket_and_privacy.privacy.mentions import (
        neutral_adf_node,
        protect_mailto_links,
    )

    assert protect_mailto_links("use mailto: links here") == "use mailto: links here"
    assert protect_mailto_links(f"mail me: mailto:{_MAIL}, thanks.") == (
        "mail me: [E-Mail-Adresse], thanks."
    )
    card = {
        "type": "inlineCard",
        "attrs": {"url": "https://x.test/a", "data": {"name": "Mailto: foo"}},
    }
    assert neutral_adf_node(card) is None
