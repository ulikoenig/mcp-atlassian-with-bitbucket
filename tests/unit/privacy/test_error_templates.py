"""Closed templates of upstream error messages."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from mcp_atlassian_with_bitbucket_and_privacy.privacy.config import (
    ERROR_TEMPLATES_FILE_ENV,
    IdentityPrivacyConfig,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.error_templates import (
    IDENTIFIER_SHAPES,
    ErrorTemplate,
    ErrorTemplateCatalog,
    TemplateSyntaxError,
    active_error_template_catalog,
    begin_error_template_scope,
    builtin_templates,
    default_catalog,
    load_template_file,
    parse_template_document,
    reset_error_template_scope,
)
from mcp_atlassian_with_bitbucket_and_privacy.privacy.upstream_errors import (
    REDACTED,
    SlotGuard,
)


def _template(
    text: str, *, service: str = "jira", source: str = "file"
) -> ErrorTemplate:
    return ErrorTemplate(service=service, template=text, source=source)  # type: ignore[arg-type]


# --- Syntax --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("", "empty"),
        ("   ", "empty"),
        ("{name} is unknown", "unknown placeholder"),
        ("{?} has not approved yet", "unresolved placeholder"),
        ("Value { is odd", "single brace"),
        ("Value } is odd", "single brace"),
        ("Between {value}{person} nothing", "in a row"),
        ("{value}: {value}", "word of three letters"),
        ("x" * 1001, "longer than"),
    ],
)
def test_unusable_templates_are_refused(text: str, reason: str) -> None:
    with pytest.raises(TemplateSyntaxError, match=reason):
        _template(text)


def test_an_unknown_service_is_refused() -> None:
    with pytest.raises(TemplateSyntaxError, match="service"):
        _template("Some text", service="crowd")


def test_escaped_braces_are_literal() -> None:
    template = _template("Set {{x}} to '{value}' first")
    assert template.slots == ("value",)
    match = ErrorTemplateCatalog([template]).match("jira", "Set {x} to '3' first")
    assert match is not None
    assert match.values == ("3",)


def test_whitespace_and_a_final_period_do_not_matter() -> None:
    catalog = ErrorTemplateCatalog([_template("Field   '{value}' is required.")])
    for text in (
        "Field 'a' is required.",
        "Field 'a' is required",
        "  Field\n'a'   is required. ",
    ):
        match = catalog.match("jira", text)
        assert match is not None, text
        assert match.values == ("a",)
    assert catalog.match("jira", "Field 'a' is required!") is None
    assert catalog.match("jira", "The Field 'a' is required.") is None


def test_rendering_keeps_the_fixed_text_and_the_own_period() -> None:
    catalog = ErrorTemplateCatalog([_template("User '{person}' left on {value}.")])
    match = catalog.match("jira", "User 'Max Mustermann' left on 2026")
    assert match is not None
    assert match.render(SlotGuard()) == f"User '{REDACTED}' left on 2026"


def test_a_placeholder_value_is_bounded() -> None:
    catalog = ErrorTemplateCatalog([_template("Value '{value}' refused")])
    assert catalog.match("jira", f"Value '{'x' * 300}' refused") is not None
    assert catalog.match("jira", f"Value '{'x' * 301}' refused") is None


# --- Choosing among templates ----------------------------------------------------


def test_the_template_with_more_fixed_text_wins() -> None:
    catalog = ErrorTemplateCatalog(
        [
            _template("{value} is required."),
            _template("Lösungsversion(en) ist erforderlich."),
            _template("{value} ist erforderlich."),
        ]
    )
    match = catalog.match("jira", "Lösungsversion(en) ist erforderlich.")
    assert match is not None
    assert match.template.template == "Lösungsversion(en) ist erforderlich."
    match = catalog.match("jira", "Kostenstelle ist erforderlich.")
    assert match is not None
    assert match.template.template == "{value} ist erforderlich."


def test_the_operator_file_wins_a_tie_with_a_builtin_template() -> None:
    builtin = ErrorTemplate(
        service="jira", template="Merge refused", hint="builtin", source="builtin"
    )
    own = ErrorTemplate(
        service="jira", template="Merge refused", hint="file", source="file"
    )
    for order in ([builtin, own], [own, builtin]):
        match = ErrorTemplateCatalog(order).match("jira", "Merge refused")
        assert match is not None
        assert match.template.hint == "file"


def test_the_catalog_of_the_invocation_is_active() -> None:
    assert active_error_template_catalog().match("jira", "Custom text") is None
    token = begin_error_template_scope(ErrorTemplateCatalog([_template("Custom text")]))
    try:
        assert active_error_template_catalog().match("jira", "Custom text") is not None
    finally:
        reset_error_template_scope(token)
    assert active_error_template_catalog().match("jira", "Custom text") is None


# --- The built-in catalog --------------------------------------------------------


def test_the_builtin_templates_are_valid() -> None:
    templates = builtin_templates()
    assert templates
    assert all(template.source == "builtin" for template in templates)
    assert len(default_catalog()) == len(templates)


@pytest.mark.parametrize(
    "message",
    [
        "The issue type selected is invalid.",
        "Der ausgewählte Vorgangstyp ist ungültig.",
        "Field 'security' cannot be set. It is not on the appropriate screen, or "
        "unknown.",
        "Lösungsversion(en) ist erforderlich.",
        "Feld 'Epic Link' existiert nicht.",
        "Der Wert 'NOSUCHPRJ42' existiert nicht für das Feld 'project'.",
        "Der Operator '~' wird nicht von dem 'labels' Feld unterstützt.",
        "The value 'NOSUCHPRJ42' does not exist for the field 'project'.",
        "The operator '~' is not supported by the 'labels' field.",
        "valid issue type is required",
        "Sie müssen eine Zusammenfassung des Vorgangs angeben.",
        "Der Namen'Gibt-es-nicht' der Komponente ist nicht gültig",
        'Versionsname "Gibt-es-nicht"ist nicht gültig',
        'Prioritätsname "Gibt-es-nicht" ist ungültig',
        "Error parsing date string: kein-datum",
        "Die ausgewählte Lösung kann während dieser Aktion nicht ausgewählt werden.",
        "DER VORGANG EXISTIERT NICHT.",
    ],
)
def test_observed_messages_match_a_builtin_template(message: str) -> None:
    assert default_catalog().match("jira", message) is not None


def test_observed_bitbucket_messages_match_a_builtin_template() -> None:
    match = default_catalog().match(
        "bitbucket", 'Das Projekt "GIBTESNICHT" existiert nicht.'
    )
    assert match is not None
    guard = SlotGuard(caller_values=[{"project_key": "GIBTESNICHT"}])
    assert match.render(guard) == 'Das Projekt "GIBTESNICHT" existiert nicht.'
    assert match.render(SlotGuard()) == f'Das Projekt "{REDACTED}" existiert nicht.'


# --- Template documents ----------------------------------------------------------


def _problems(document: object) -> list[str]:
    _, problems = parse_template_document(document)
    return [str(problem) for problem in problems]


def test_a_document_is_an_object_with_version_or_a_list() -> None:
    entry = {"service": "jira", "template": "Field '{value}' is required."}
    for document in ({"version": 1, "templates": [entry]}, [entry]):
        templates, problems = parse_template_document(document)
        assert [template.template for template in templates] == [entry["template"]]
        assert problems == ()
    assert _problems({"version": 2, "templates": [entry]})
    assert _problems({"templates": [entry]})
    assert _problems({"version": 1, "templates": {}})


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        ("text", "JSON object"),
        ({"service": "jira"}, "template must be a string"),
        ({"service": "jira", "template": "A text", "extra": 1}, "unknown fields"),
        ({"service": "crowd", "template": "A text"}, "service"),
        ({"service": "jira", "template": "A text", "hint": 3}, "hint"),
        ({"service": "jira", "template": "A text", "note": 3}, "note"),
        ({"service": "jira", "template": "User pid:v1:abc left"}, "'pid:v1:'"),
        ({"service": "jira", "template": "User <redacted> left"}, "'<redacted>'"),
        (
            {"service": "jira", "template": "Text <withheld: no template> here"},
            "'<withheld'",
        ),
        ({"service": "jira", "template": "Mail max@example.com left"}, "mail address"),
        (
            {"service": "jira", "template": "Text", "hint": "ask max@example.com"},
            "hint contains",
        ),
        ({"service": "jira", "template": "{?} has not approved yet"}, "{?}"),
    ],
)
def test_invalid_entries_are_errors(entry: object, reason: str) -> None:
    templates, problems = parse_template_document([entry])
    assert templates == ()
    assert any(
        problem.severity == "error" and reason in problem.message
        for problem in problems
    ), problems


def test_a_duplicate_template_is_an_error() -> None:
    entry = {"service": "jira", "template": "Field '{value}' is required."}
    templates, problems = parse_template_document([entry, dict(entry)])
    assert len(templates) == 1
    assert [problem.message for problem in problems] == ["duplicate template"]


def test_a_possible_name_in_fixed_text_is_a_warning() -> None:
    templates, problems = parse_template_document(
        [
            {
                "service": "bitbucket",
                "template": "Locked by Max Mustermann since {value}",
            },
            {"service": "jira", "template": "Der Wert '{value}' fehlt."},
        ]
    )
    assert len(templates) == 2
    assert [(problem.index, problem.severity) for problem in problems] == [
        (0, "warning")
    ]
    assert "Max Mustermann" in problems[0].message


def test_target_and_note_are_accepted_as_notes() -> None:
    templates, problems = parse_template_document(
        [
            {
                "service": "jira",
                "template": "Field '{value}' is required.",
                "target": "builtin",
                "note": "seen 3 times",
            }
        ]
    )
    assert len(templates) == 1
    assert problems == ()


# --- The operator's file ---------------------------------------------------------


def test_the_file_is_loaded(tmp_path: Path) -> None:
    path = tmp_path / "templates.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "templates": [
                    {
                        "service": "bitbucket",
                        "template": "Requires {value} approvals",
                        "hint": "ask a reviewer",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (template,) = load_template_file(path)
    assert template.source == "file"
    assert template.hint == "ask a reviewer"


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (None, "Unable to read"),
        ("{not json", "not valid JSON"),
        ('[{"service": "jira", "template": "{x}"}]', "unknown placeholder"),
    ],
)
def test_an_unusable_file_stops_the_start(
    tmp_path: Path, content: str | None, reason: str
) -> None:
    path = tmp_path / "templates.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=reason):
        load_template_file(path)
    with pytest.raises(ValueError, match=reason):
        IdentityPrivacyConfig.from_env(
            {
                "MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE": "anonymize",
                ERROR_TEMPLATES_FILE_ENV: str(path),
            }
        )


def test_the_configuration_reads_the_file(tmp_path: Path) -> None:
    path = tmp_path / "templates.json"
    path.write_text(
        '[{"service": "jira", "template": "Custom text"}]', encoding="utf-8"
    )
    config = IdentityPrivacyConfig.from_env(
        {
            "MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE": "anonymize",
            ERROR_TEMPLATES_FILE_ENV: str(path),
        }
    )
    assert config.error_templates_file == path
    assert [template.template for template in config.error_templates] == ["Custom text"]
    assert (
        IdentityPrivacyConfig.from_env(
            {"MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE": "anonymize"}
        ).error_templates
        == ()
    )


# --- Identifier shapes -----------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("8a7f808a5e6b8b7c015e6b8c3f1b0000", True),
        ("f1c3a6b0-2b7e-4c3d-9a1e-0123456789ab", True),
        ("{f1c3a6b0-2b7e-4c3d-9a1e-0123456789ab}", True),
        ("5b10ac8d82e05b22cc7d4ef5", True),
        # A commit id names no one.
        ("0123456789abcdef0123456789abcdef01234567", False),
        ("PROJ-12", False),
    ],
)
def test_identifier_shapes(text: str, found: bool) -> None:
    assert bool(IDENTIFIER_SHAPES.search(f"see {text} here")) is found


def test_identifier_shapes_take_linear_time_on_a_run_without_at() -> None:
    """A long run of address characters without ``@`` is no quadratic case."""

    def elapsed(length: int) -> float:
        text = "a" * length
        started = time.perf_counter()
        IDENTIFIER_SHAPES.sub("<redacted>", text)
        return time.perf_counter() - started

    elapsed(1_000)
    small = min(elapsed(100_000) for _ in range(3))
    large = min(elapsed(200_000) for _ in range(3))
    assert large < 1.0
    assert large < small * 4


def test_a_mail_address_is_still_found_after_a_long_run() -> None:
    text = "x" * 10_000 + " max.mustermann@example.com and a" * 2
    assert IDENTIFIER_SHAPES.sub("<r>", text) == "x" * 10_000 + " <r> and a" * 2
