"""Built-in templates of Atlassian core error messages.

Each entry is the wording of a message observed from Jira, Bitbucket or
Confluence (English or German profile), never a guess. Messages of plugins,
workflow validators and merge checks, which can carry names of a company or
its fields, belong in the operator's template file instead
(``MCP_ATLASSIAN_IDENTITY_ERROR_TEMPLATES_FILE``). See ``error_templates`` for
the syntax.
"""

from __future__ import annotations

_ISSUE_TYPE_HINT = (
    "issue type name not accepted; pass the id from jira_get_project_issue_types"
)
_SCREEN_HINT = (
    "the field is not on the screen of this operation; for a new issue see "
    "jira_get_create_fields, for a transition jira_get_transitions"
)

BUILTIN_TEMPLATES: tuple[dict[str, str], ...] = (
    # Jira: creating an issue.
    {
        "service": "jira",
        "template": "The issue type selected is invalid.",
        "hint": _ISSUE_TYPE_HINT,
    },
    {
        "service": "jira",
        "template": "Der ausgewählte Vorgangstyp ist ungültig.",
        "hint": _ISSUE_TYPE_HINT,
    },
    {
        "service": "jira",
        "template": (
            "Field '{value}' cannot be set. It is not on the appropriate screen, "
            "or unknown."
        ),
        "hint": _SCREEN_HINT,
    },
    {
        "service": "jira",
        "template": "valid issue type is required",
        "hint": _ISSUE_TYPE_HINT,
    },
    # Jira: fields of an issue.
    {"service": "jira", "template": "Lösungsversion(en) ist erforderlich."},
    {
        "service": "jira",
        "template": "Sie müssen eine Zusammenfassung des Vorgangs angeben.",
    },
    {
        "service": "jira",
        "template": "Der Namen'{value}' der Komponente ist nicht gültig",
        "hint": "use a component of the project, see jira_get_project_components",
    },
    {
        "service": "jira",
        "template": 'Versionsname "{value}"ist nicht gültig',
        "hint": "use a version of the project, see jira_get_project_versions",
    },
    {"service": "jira", "template": 'Prioritätsname "{value}" ist ungültig'},
    {"service": "jira", "template": "Error parsing date string: {value}"},
    {
        "service": "jira",
        "template": (
            "Die ausgewählte Lösung kann während dieser Aktion nicht ausgewählt werden."
        ),
        "hint": (
            "pass a resolution the transition allows, see jira_get_transitions "
            "with expand_fields"
        ),
    },
    # Jira: issues.
    {"service": "jira", "template": "DER VORGANG EXISTIERT NICHT."},
    # Jira: JQL queries.
    {
        "service": "jira",
        "template": (
            "Field '{value}' does not exist or you do not have permission to view it."
        ),
    },
    {"service": "jira", "template": "Feld '{value}' existiert nicht."},
    {
        "service": "jira",
        "template": "JQL-Funktion '{value}' kann nicht gefunden werden.",
    },
    {
        "service": "jira",
        "template": "The operator '{value}' is not supported by the '{value}' field.",
    },
    {
        "service": "jira",
        "template": (
            "Der Operator '{value}' wird nicht von dem '{value}' Feld unterstützt."
        ),
    },
    {
        "service": "jira",
        "template": "The value '{value}' does not exist for the field '{value}'.",
    },
    {
        "service": "jira",
        "template": "Der Wert '{value}' existiert nicht für das Feld '{value}'.",
    },
    # Bitbucket: projects and repositories.
    {"service": "bitbucket", "template": 'Das Projekt "{value}" existiert nicht.'},
)
